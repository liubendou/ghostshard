mod storage;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use ghostshard_core::{
    DEFAULT_THRESHOLD_K, DEFAULT_TOTAL_SHARDS_N, GetShardRequest, Session, ShardCoordinate,
    SubstrateAdapter, SubstrateId, ThresholdConfig,
};
use ghostshard_substrates::{
    BlindCourierAdapter, BlindCourierConfig, BlindRelayConfig, BlindRelayPoolAdapter,
    DEFAULT_LAN_MULTICAST_ADDR, DEFAULT_PUBLIC_BLIND_RELAYS, FaultProfile, LanGossipAdapter,
    LanGossipConfig, MainlineDhtAdapter, MainlineDhtConfig, MemoryFaultySubstrate,
    PlacementStrategy, RouterConfig, ShardDispatchStatus, ShardRouter, probe_bittorrent_dht,
    probe_blind_relays,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// GhostShard: Zero-server, post-quantum, erasure-coded coordinate-hopping messaging CLI.
#[derive(Parser, Debug)]
#[command(name = "ghostshard", version, about)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Out-of-band zero-server pairing (generate or join a `gs1:...` invite).
    Pair {
        #[command(subcommand)]
        action: PairAction,
    },
    /// Inspect sanitized session state metadata (never prints keys or plaintext).
    Inspect {
        /// Path to encrypted `.gs` session file.
        #[arg(long)]
        state: PathBuf,
        /// Passphrase unlocking the state file (or set GHOSTSHARD_PASSPHRASE).
        #[arg(long, env = "GHOSTSHARD_PASSPHRASE", default_value = "")]
        passphrase: String,
    },
    /// Encrypt, shred into `n` uniform 846B shards, and dispatch across zero-server carriers.
    Send {
        /// Path to encrypted `.gs` session file.
        #[arg(long)]
        state: PathBuf,
        /// UTF-8 message plaintext to send.
        #[arg(long)]
        message: String,
        /// Carrier mode (`live`, `relay-only`, `pure-p2p`, `lan`, or `courier`).
        #[arg(long, value_enum, default_value_t = CarrierMode::Live)]
        mode: CarrierMode,
        /// Optional comma-separated override list of public NIP-01 relay URLs.
        #[arg(long, value_delimiter = ',')]
        relays: Option<Vec<String>>,
        /// Optional comma-separated self-hosted Blind Courier HTTP(S) URLs (3rd TCP carrier).
        #[arg(long, value_delimiter = ',')]
        couriers: Option<Vec<String>>,
        /// Passphrase unlocking the state file (or set GHOSTSHARD_PASSPHRASE).
        #[arg(long, env = "GHOSTSHARD_PASSPHRASE", default_value = "")]
        passphrase: String,
    },
    /// Probe active hopping coordinates, early-terminate at `k` shards, and decrypt messages.
    Recv {
        /// Path to encrypted `.gs` session file.
        #[arg(long)]
        state: PathBuf,
        /// Carrier mode matching sender.
        #[arg(long, value_enum, default_value_t = CarrierMode::Live)]
        mode: CarrierMode,
        /// Optional comma-separated override list of public NIP-01 relay URLs.
        #[arg(long, value_delimiter = ',')]
        relays: Option<Vec<String>>,
        /// Optional comma-separated self-hosted Blind Courier HTTP(S) URLs (3rd TCP carrier).
        #[arg(long, value_delimiter = ',')]
        couriers: Option<Vec<String>>,
        /// Keep polling continuously until Ctrl-C.
        #[arg(long)]
        watch: bool,
        /// Polling interval in milliseconds when `--watch` is enabled.
        #[arg(long, default_value_t = 3000)]
        interval_ms: u64,
        /// Passphrase unlocking the state file (or set GHOSTSHARD_PASSPHRASE).
        #[arg(long, env = "GHOSTSHARD_PASSPHRASE", default_value = "")]
        passphrase: String,
    },
    /// Run multi-round end-to-end latency, survival, and adversarial fault benchmark.
    Bench {
        /// Number of alternating bidirectional rounds (`2 * rounds` total messages).
        #[arg(long, default_value_t = 5)]
        rounds: usize,
        /// Benchmark carrier mode (`sim`, `lan`, or `live`).
        #[arg(long, value_enum, default_value_t = BenchMode::Sim)]
        mode: BenchMode,
        /// Simulated packet drop rate `[0.0..1.0]` (`--mode sim` only).
        #[arg(long, default_value_t = 0.20)]
        drop: f64,
        /// Simulated active Byzantine poison rate `[0.0..1.0]` (`--mode sim` only).
        #[arg(long, default_value_t = 0.30)]
        poison: f64,
        /// Simulate total outage of one carrier (`a` or `b`) in `--mode sim`.
        #[arg(long, value_enum)]
        kill_carrier: Option<KillCarrier>,
        /// Threshold `k`.
        #[arg(long, default_value_t = DEFAULT_THRESHOLD_K)]
        k: u8,
        /// Total shards `n`.
        #[arg(long, default_value_t = DEFAULT_TOTAL_SHARDS_N)]
        n: u8,
        /// Optional comma-separated override list of public NIP-01 relay URLs for `--mode live`.
        #[arg(long, value_delimiter = ',')]
        relays: Option<Vec<String>>,
    },
    /// Live-probe public blind relays and global BitTorrent Mainline DHT reachability.
    Health {
        /// Optional comma-separated override list of public NIP-01 relay URLs.
        #[arg(long, value_delimiter = ',')]
        relays: Option<Vec<String>>,
        /// Per-endpoint timeout in seconds.
        #[arg(long, default_value_t = 6)]
        timeout_secs: u64,
    },
    /// Overnight (2h / 8h / 24h) retention probe: drop a real shard now, verify survival later.
    Retention {
        #[command(subcommand)]
        action: RetentionAction,
    },
}

#[derive(Subcommand, Debug)]
enum PairAction {
    /// Create a new Initiator session and output an out-of-band `gs1:...` invite string.
    Init {
        /// Output path for encrypted `.gs` state file.
        #[arg(long)]
        out: PathBuf,
        /// Threshold `k`.
        #[arg(long, default_value_t = DEFAULT_THRESHOLD_K)]
        k: u8,
        /// Total shards `n`.
        #[arg(long, default_value_t = DEFAULT_TOTAL_SHARDS_N)]
        n: u8,
        /// Emit legacy full 1,670-char `gs1:` invite instead of 12x compact 134-char `gs2:` invite.
        #[arg(long)]
        full_invite: bool,
        /// Passphrase protecting the state file (or set GHOSTSHARD_PASSPHRASE).
        #[arg(long, env = "GHOSTSHARD_PASSPHRASE", default_value = "")]
        passphrase: String,
    },
    /// Join an existing Initiator's `gs2:...` or `gs1:...` invite and save the Responder state file.
    Join {
        /// Out-of-band `gs1:...` pairing invite string.
        #[arg(long)]
        invite: String,
        /// Output path for encrypted `.gs` state file.
        #[arg(long)]
        out: PathBuf,
        /// Threshold `k` (must match Initiator).
        #[arg(long, default_value_t = DEFAULT_THRESHOLD_K)]
        k: u8,
        /// Total shards `n` (must match Initiator).
        #[arg(long, default_value_t = DEFAULT_TOTAL_SHARDS_N)]
        n: u8,
        /// Passphrase protecting the state file (or set GHOSTSHARD_PASSPHRASE).
        #[arg(long, env = "GHOSTSHARD_PASSPHRASE", default_value = "")]
        passphrase: String,
    },
}

#[derive(Subcommand, Debug)]
enum RetentionAction {
    /// Drop a real 3-of-9 test message to public carriers and save a check receipt file.
    Drop {
        /// Output JSON receipt file to check 2h/8h/24h later.
        #[arg(long)]
        out: PathBuf,
        /// Carrier mode (`live` or `relay-only`).
        #[arg(long, value_enum, default_value_t = CarrierMode::Live)]
        mode: CarrierMode,
        /// Optional comma-separated override list of public NIP-01 relay URLs.
        #[arg(long, value_delimiter = ',')]
        relays: Option<Vec<String>>,
    },
    /// Re-probe previously dropped coordinates to measure elapsed-time survival rate.
    Check {
        /// Path to the JSON receipt produced by `retention drop`.
        #[arg(long, name = "in")]
        input: PathBuf,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum CarrierMode {
    Live,
    RelayOnly,
    PureP2p,
    Lan,
    Courier,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum BenchMode {
    Sim,
    Lan,
    Live,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum KillCarrier {
    A,
    B,
}

#[derive(Serialize, Deserialize)]
struct RetentionReceipt {
    dropped_unix_secs: u64,
    mode: String,
    relays: Vec<String>,
    threshold_k: u8,
    total_n: u8,
    shards: Vec<RetentionShardRecord>,
}

#[derive(Serialize, Deserialize)]
struct RetentionShardRecord {
    shard_index: u8,
    substrate_id: String,
    coordinate_hex: String,
    ephemeral_vk_hex: String,
    #[serde(default)]
    ephemeral_schnorr_xonly_hex: String,
    route_seed_hex: String,
    expected_blob_blake3_hex: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let json_mode = cli.json;
    match cli.command {
        Commands::Pair { action } => match action {
            PairAction::Init {
                out,
                k,
                n,
                full_invite,
                passphrase,
            } => {
                warn_if_empty_passphrase(&passphrase, json_mode);
                let _lock = storage::StateFileLock::acquire(&out)?;
                let cfg = ThresholdConfig::new(k, n).map_err(|e| e.to_string())?;
                let (session, invite) = Session::new_initiator(cfg).map_err(|e| e.to_string())?;
                let invite_str = if full_invite {
                    storage::encode_full_invite(&invite)?
                } else {
                    let compact = invite.to_compact().map_err(|e| e.to_string())?;
                    storage::encode_compact_invite(&compact)
                };
                storage::save_sealed_session(&session, &out, passphrase.as_bytes())?;
                if json_mode {
                    println!(
                        "{}",
                        json!({
                            "role": "Initiator",
                            "state_file": out.display().to_string(),
                            "threshold_k": k,
                            "total_n": n,
                            "safety_fingerprint": session.safety_fingerprint(),
                            "invite": invite_str
                        })
                    );
                } else {
                    println!(
                        "Initiator state saved (0600, Argon2id + AEAD): {}",
                        out.display()
                    );
                    println!("Threshold: {k}-of-{n} | Wire shard size: 846 bytes");
                    println!("Safety Fingerprint: {}", session.safety_fingerprint());
                    println!("\nShare this one-time out-of-band pairing invite:\n{invite_str}");
                }
                Ok(())
            }
            PairAction::Join {
                invite,
                out,
                k,
                n,
                passphrase,
            } => {
                warn_if_empty_passphrase(&passphrase, json_mode);
                let _lock = storage::StateFileLock::acquire(&out)?;
                let cfg = ThresholdConfig::new(k, n).map_err(|e| e.to_string())?;
                let session = match storage::decode_invite(&invite)? {
                    storage::DecodedInvite::Full(full) => {
                        Session::from_invite(&full, cfg).map_err(|e| e.to_string())?
                    }
                    storage::DecodedInvite::Compact(compact) => {
                        Session::from_compact_invite(&compact, cfg).map_err(|e| e.to_string())?
                    }
                };
                storage::save_sealed_session(&session, &out, passphrase.as_bytes())?;
                if json_mode {
                    println!(
                        "{}",
                        json!({
                            "role": "Responder",
                            "state_file": out.display().to_string(),
                            "threshold_k": k,
                            "total_n": n,
                            "safety_fingerprint": session.safety_fingerprint()
                        })
                    );
                } else {
                    println!(
                        "Responder state saved (0600, Argon2id + AEAD): {}",
                        out.display()
                    );
                    println!("Safety Fingerprint: {}", session.safety_fingerprint());
                    println!("Paired successfully! Ready for zero-server post-quantum messaging.");
                }
                Ok(())
            }
        },
        Commands::Inspect { state, passphrase } => {
            let session = storage::load_sealed_session(&state, passphrase.as_bytes())?;
            let summary = session.summary();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
            } else {
                println!("Session File:   {}", state.display());
                println!("Role:           {:?}", summary.role);
                println!("Safety Number:  {}", summary.safety_fingerprint);
                println!(
                    "Threshold:      {}-of-{} (846B uniform shards)",
                    summary.threshold_k, summary.total_n
                );
                println!(
                    "TX Ratchet:     epoch={} next_seq={}",
                    summary.tx_epoch, summary.tx_next_seq
                );
                println!(
                    "RX Ratchet:     epoch={} next_expected_seq={} (active_probes={})",
                    summary.rx_epoch, summary.rx_next_expected_seq, summary.active_probe_slots
                );
            }
            Ok(())
        }
        Commands::Send {
            state,
            message,
            mode,
            relays,
            couriers,
            passphrase,
        } => {
            let _lock = storage::StateFileLock::acquire(&state)?;
            let mut session = storage::load_sealed_session(&state, passphrase.as_bytes())?;
            let router = build_router(mode, relays, couriers).await?;
            let report = router
                .send_message(&mut session, message.as_bytes(), unix_now())
                .await
                .map_err(|e| e.to_string())?;
            storage::save_sealed_session(&session, &state, passphrase.as_bytes())?;

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Dispatched epoch={} seq={} | stored={}/{} (need {}) | pq_ratchet={} | total={}ms",
                    report.epoch,
                    report.seq,
                    report.stored_count,
                    report.total_n,
                    report.threshold_k,
                    report.carried_pq_ratchet,
                    report.total_latency_ms
                );
                for o in &report.outcomes {
                    let status_str = match &o.status {
                        ShardDispatchStatus::Stored {
                            replicas_confirmed,
                            latency_ms,
                        } => format!("STORED (replicas={replicas_confirmed}, {latency_ms}ms)"),
                        ShardDispatchStatus::Failed { error, latency_ms } => {
                            format!("FAILED ({latency_ms}ms): {error}")
                        }
                        ShardDispatchStatus::TimedOut { latency_ms } => {
                            format!("TIMEOUT ({latency_ms}ms)")
                        }
                    };
                    println!(
                        "  shard[{}] {:<16} coord={} -> {}",
                        o.shard_index,
                        o.substrate_id.as_str(),
                        o.coordinate_label,
                        status_str
                    );
                }
            }
            Ok(())
        }
        Commands::Recv {
            state,
            mode,
            relays,
            couriers,
            watch,
            interval_ms,
            passphrase,
        } => {
            let router = build_router(mode, relays, couriers).await?;

            loop {
                let poll = {
                    let _lock = storage::StateFileLock::acquire(&state)?;
                    let mut session = storage::load_sealed_session(&state, passphrase.as_bytes())?;
                    let p = router
                        .poll_receive(&mut session)
                        .await
                        .map_err(|e| e.to_string())?;
                    if !p.delivered_messages.is_empty() {
                        storage::save_sealed_session(&session, &state, passphrase.as_bytes())?;
                    }
                    p
                };

                if json_mode {
                    let msgs: Vec<_> = poll
                        .delivered_messages
                        .iter()
                        .map(|m| {
                            json!({
                                "epoch": m.epoch,
                                "seq": m.seq,
                                "sent_unix_secs": m.sent_unix_secs,
                                "used_shard_indices": m.used_shard_indices,
                                "advanced_pq_ratchet": m.advanced_pq_ratchet,
                                "text": String::from_utf8_lossy(&m.plaintext),
                            })
                        })
                        .collect();
                    println!(
                        "{}",
                        json!({
                            "probed_slots": poll.probed_slots,
                            "fetched_candidates": poll.fetched_candidates,
                            "rejected_candidates": poll.rejected_candidates,
                            "latency_ms": poll.latency_ms,
                            "messages": msgs
                        })
                    );
                } else if poll.delivered_messages.is_empty() {
                    if !watch {
                        println!(
                            "No new messages (probed {} slots, {} candidates, {} rejected, {}ms).",
                            poll.probed_slots,
                            poll.fetched_candidates,
                            poll.rejected_candidates,
                            poll.latency_ms
                        );
                    }
                } else {
                    for msg in &poll.delivered_messages {
                        let text = String::from_utf8_lossy(&msg.plaintext);
                        println!(
                            "[epoch={} seq={} shards={:?} pq_advanced={}] {}",
                            msg.epoch,
                            msg.seq,
                            msg.used_shard_indices,
                            msg.advanced_pq_ratchet,
                            text
                        );
                    }
                }

                if !watch {
                    break;
                }
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms.max(200))) => {}
                }
            }
            Ok(())
        }
        Commands::Bench {
            rounds,
            mode,
            drop,
            poison,
            kill_carrier,
            k,
            n,
            relays,
        } => {
            run_bench(
                rounds,
                mode,
                drop,
                poison,
                kill_carrier,
                k,
                n,
                relays,
                json_mode,
            )
            .await
        }
        Commands::Health {
            relays,
            timeout_secs,
        } => {
            let relay_list = resolve_relays(relays);
            let timeout = Duration::from_secs(timeout_secs.max(1));
            let (dht_entry, relay_entries) = tokio::join!(
                probe_bittorrent_dht(timeout),
                probe_blind_relays(&relay_list, timeout)
            );
            let mut all = vec![dht_entry];
            all.extend(relay_entries);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?
                );
            } else {
                println!("GhostShard Live Carrier Health Check:");
                for e in &all {
                    let tag = if e.healthy { "OK  " } else { "FAIL" };
                    println!(
                        "  [{tag}] {:<14} {:<32} {:>5}ms  {}",
                        e.carrier, e.endpoint, e.latency_ms, e.detail
                    );
                }
            }
            Ok(())
        }
        Commands::Retention { action } => match action {
            RetentionAction::Drop { out, mode, relays } => {
                let cfg = ThresholdConfig::default();
                let (mut alice, _invite) =
                    Session::new_initiator(cfg).map_err(|e| e.to_string())?;
                let relay_list = resolve_relays(relays.clone());
                let router = build_router(mode, Some(relay_list.clone()), None).await?;

                let outbound = alice
                    .seal_message(b"ghostshard-overnight-retention-probe", unix_now())
                    .map_err(|e| e.to_string())?;
                let mut records = Vec::new();
                let mut stored_count = 0usize;

                for shard in outbound.shards {
                    let cidx = router.substrate_index_for(shard.shard_index, cfg.total_n());
                    let adapter = &router.substrates()[cidx];
                    let blob_hash = hex::encode(ghostshard_core::kdf::hash32(
                        shard.put_request.blob.as_bytes(),
                    ));
                    let coord_hex = hex::encode(shard.put_request.coordinate.as_bytes());
                    let vk_hex = hex::encode(shard.put_request.write_auth.verifying_key());
                    let xonly_hex = hex::encode(shard.put_request.write_auth.schnorr_xonly_key());
                    let route_hex = hex::encode(shard.put_request.substrate_route_seed);
                    if adapter.put_shard(shard.put_request).await.is_ok() {
                        stored_count += 1;
                        records.push(RetentionShardRecord {
                            shard_index: shard.shard_index,
                            substrate_id: adapter.id().as_str().to_string(),
                            coordinate_hex: coord_hex,
                            ephemeral_vk_hex: vk_hex,
                            ephemeral_schnorr_xonly_hex: xonly_hex,
                            route_seed_hex: route_hex,
                            expected_blob_blake3_hex: blob_hash,
                        });
                    }
                }
                let receipt = RetentionReceipt {
                    dropped_unix_secs: unix_now(),
                    mode: format!("{mode:?}"),
                    relays: relay_list,
                    threshold_k: cfg.threshold_k(),
                    total_n: cfg.total_n(),
                    shards: records,
                };
                let bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
                storage::write_atomic_private(&out, &bytes)?;
                if json_mode {
                    println!(
                        "{}",
                        json!({
                            "receipt_file": out.display().to_string(),
                            "stored_shards": stored_count,
                            "threshold_k": cfg.threshold_k()
                        })
                    );
                } else {
                    println!(
                        "Dropped {stored_count}/{} retention shards. Receipt saved to {}",
                        cfg.total_n(),
                        out.display()
                    );
                    println!(
                        "Run `ghostshard retention check --in {}` 2h / 8h / 24h later to measure survival.",
                        out.display()
                    );
                }
                Ok(())
            }
            RetentionAction::Check { input } => {
                let raw = std::fs::read(&input).map_err(|e| e.to_string())?;
                let receipt: RetentionReceipt =
                    serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                let elapsed_secs = unix_now().saturating_sub(receipt.dropped_unix_secs);

                let relay_adapter = BlindRelayPoolAdapter::new(BlindRelayConfig {
                    relay_urls: receipt.relays.clone(),
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?;
                let dht_adapter = MainlineDhtAdapter::new(MainlineDhtConfig::default()).ok();
                if let Some(ref dht) = dht_adapter
                    && receipt
                        .shards
                        .iter()
                        .any(|r| r.substrate_id != "blind-relay-pool")
                {
                    let _ = dht.wait_bootstrapped(Duration::from_secs(4)).await;
                }

                let mut survived = 0usize;
                for rec in &receipt.shards {
                    let coord_arr: [u8; 32] = hex::decode(&rec.coordinate_hex)
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "invalid coord hex".to_string())?;
                    let vk_arr: [u8; 32] = hex::decode(&rec.ephemeral_vk_hex)
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "invalid vk hex".to_string())?;
                    let xonly_arr: [u8; 32] = if rec.ephemeral_schnorr_xonly_hex.is_empty() {
                        [0u8; 32]
                    } else {
                        hex::decode(&rec.ephemeral_schnorr_xonly_hex)
                            .map_err(|e| e.to_string())?
                            .try_into()
                            .map_err(|_| "invalid schnorr xonly hex".to_string())?
                    };
                    let route_arr: [u8; 32] = hex::decode(&rec.route_seed_hex)
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "invalid route seed hex".to_string())?;

                    let req = GetShardRequest {
                        coordinate: ShardCoordinate::from_bytes(coord_arr),
                        ephemeral_verifying_key: vk_arr,
                        ephemeral_schnorr_xonly_key: xonly_arr,
                        ratchet_epoch: 0,
                        msg_seq: 0,
                        shard_index: rec.shard_index,
                        substrate_route_seed: route_arr,
                    };
                    let fetched = if rec.substrate_id == "blind-relay-pool" {
                        relay_adapter.get_shard(req).await.ok()
                    } else if let Some(ref dht) = dht_adapter {
                        dht.get_shard(req).await.ok()
                    } else {
                        None
                    };
                    let ok = fetched.is_some_and(|blobs| {
                        blobs.iter().any(|f| {
                            hex::encode(ghostshard_core::kdf::hash32(f.blob.as_bytes()))
                                == rec.expected_blob_blake3_hex
                        })
                    });
                    if ok {
                        survived += 1;
                    }
                }
                let reconstructable = survived >= usize::from(receipt.threshold_k);
                if json_mode {
                    println!(
                        "{}",
                        json!({
                            "elapsed_secs": elapsed_secs,
                            "dropped_shards": receipt.shards.len(),
                            "survived_shards": survived,
                            "threshold_k": receipt.threshold_k,
                            "reconstructable": reconstructable
                        })
                    );
                } else {
                    println!(
                        "Retention Check after {}s ({:.2}h): {survived}/{} shards survived (need {}) -> {}",
                        elapsed_secs,
                        (elapsed_secs as f64) / 3600.0,
                        receipt.shards.len(),
                        receipt.threshold_k,
                        if reconstructable {
                            "RECONSTRUCTABLE (100%)"
                        } else {
                            "EXPIRED (< k)"
                        }
                    );
                }
                Ok(())
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_bench(
    rounds: usize,
    mode: BenchMode,
    drop: f64,
    poison: f64,
    kill_carrier: Option<KillCarrier>,
    k: u8,
    n: u8,
    relays: Option<Vec<String>>,
    json_mode: bool,
) -> Result<(), String> {
    let cfg = ThresholdConfig::new(k, n).map_err(|e| e.to_string())?;
    let (mut alice, invite) = Session::new_initiator(cfg).map_err(|e| e.to_string())?;
    let mut bob = Session::from_invite(&invite, cfg).map_err(|e| e.to_string())?;

    let (alice_router, bob_router) = match mode {
        BenchMode::Sim => {
            let kill_a = kill_carrier == Some(KillCarrier::A);
            let kill_b = kill_carrier == Some(KillCarrier::B);
            let sim_a = Arc::new(MemoryFaultySubstrate::new(
                SubstrateId::from_static("sim-bt-dht"),
                FaultProfile {
                    offline: kill_a,
                    drop_rate: drop.clamp(0.0, 1.0),
                    poison_rate: poison.clamp(0.0, 1.0),
                    seed: 0xA11C_E001,
                    ..Default::default()
                },
            ));
            let sim_b = Arc::new(MemoryFaultySubstrate::new(
                SubstrateId::from_static("sim-blind-relay"),
                FaultProfile {
                    offline: kill_b,
                    drop_rate: drop.clamp(0.0, 1.0),
                    poison_rate: poison.clamp(0.0, 1.0),
                    seed: 0xB0B0_0002,
                    ..Default::default()
                },
            ));
            let rcfg = RouterConfig {
                put_timeout: Duration::from_secs(2),
                get_timeout: Duration::from_secs(2),
                post_quorum_grace: Duration::from_millis(50),
                placement: PlacementStrategy::BalancedHeterogeneous,
            };
            let ra = ShardRouter::new(vec![sim_a.clone(), sim_b.clone()], rcfg.clone())
                .map_err(|e| e.to_string())?;
            let rb = ShardRouter::new(vec![sim_a, sim_b], rcfg).map_err(|e| e.to_string())?;
            (ra, rb)
        }
        BenchMode::Lan => {
            let lcfg = LanGossipConfig {
                multicast_addr: DEFAULT_LAN_MULTICAST_ADDR,
                port: 47_383,
                get_timeout: Duration::from_millis(800),
                loopback: true,
                interface_addr: Ipv4Addr::LOCALHOST,
            };
            let la = Arc::new(LanGossipAdapter::new(lcfg.clone()).map_err(|e| e.to_string())?);
            let lb = Arc::new(LanGossipAdapter::new(lcfg).map_err(|e| e.to_string())?);
            let rcfg = RouterConfig {
                post_quorum_grace: Duration::from_millis(100),
                ..Default::default()
            };
            let ra = ShardRouter::new(vec![la], rcfg.clone()).map_err(|e| e.to_string())?;
            let rb = ShardRouter::new(vec![lb], rcfg).map_err(|e| e.to_string())?;
            (ra, rb)
        }
        BenchMode::Live => {
            let ra = build_router(CarrierMode::Live, relays.clone(), None).await?;
            let rb = build_router(CarrierMode::Live, relays, None).await?;
            (ra, rb)
        }
    };

    let total_msgs = rounds * 2;
    let mut delivered_msgs = 0usize;
    let mut total_rejected_poison = 0usize;
    let mut send_latencies_ms: Vec<u64> = Vec::with_capacity(total_msgs);
    let mut recv_latencies_ms: Vec<u64> = Vec::with_capacity(total_msgs);
    let wall_start = Instant::now();

    for r in 0..rounds {
        // Bob -> Alice
        let msg_b = format!("bench-bob-{r}");
        let disp_b = bob_router
            .send_message(&mut bob, msg_b.as_bytes(), unix_now())
            .await;
        if let Ok(rep) = disp_b {
            send_latencies_ms.push(rep.total_latency_ms);
            for _ in 0..3 {
                if let Ok(p) = alice_router.poll_receive(&mut alice).await {
                    total_rejected_poison += p.rejected_candidates;
                    if p.delivered_messages
                        .iter()
                        .any(|m| m.plaintext == msg_b.as_bytes())
                    {
                        recv_latencies_ms.push(p.latency_ms);
                        delivered_msgs += 1;
                        break;
                    }
                }
            }
        }

        // Alice -> Bob
        let msg_a = format!("bench-alice-{r}");
        let disp_a = alice_router
            .send_message(&mut alice, msg_a.as_bytes(), unix_now())
            .await;
        if let Ok(rep) = disp_a {
            send_latencies_ms.push(rep.total_latency_ms);
            for _ in 0..3 {
                if let Ok(p) = bob_router.poll_receive(&mut bob).await {
                    total_rejected_poison += p.rejected_candidates;
                    if p.delivered_messages
                        .iter()
                        .any(|m| m.plaintext == msg_a.as_bytes())
                    {
                        recv_latencies_ms.push(p.latency_ms);
                        delivered_msgs += 1;
                        break;
                    }
                }
            }
        }
    }

    let wall_ms = wall_start.elapsed().as_millis() as u64;
    let p50_send = percentile(&mut send_latencies_ms, 50);
    let p95_send = percentile(&mut send_latencies_ms, 95);
    let p50_recv = percentile(&mut recv_latencies_ms, 50);
    let p95_recv = percentile(&mut recv_latencies_ms, 95);
    let delivery_rate = if total_msgs > 0 {
        (delivered_msgs as f64) * 100.0 / (total_msgs as f64)
    } else {
        0.0
    };

    if json_mode {
        println!(
            "{}",
            json!({
                "mode": format!("{mode:?}"),
                "threshold_k": k,
                "total_n": n,
                "total_messages": total_msgs,
                "delivered_messages": delivered_msgs,
                "delivery_rate_pct": delivery_rate,
                "rejected_poison_blobs": total_rejected_poison,
                "alice_tx_pq_epoch": alice.tx_epoch(),
                "bob_tx_pq_epoch": bob.tx_epoch(),
                "send_p50_ms": p50_send,
                "send_p95_ms": p95_send,
                "recv_p50_ms": p50_recv,
                "recv_p95_ms": p95_recv,
                "total_wall_ms": wall_ms
            })
        );
    } else {
        println!("GhostShard Benchmark ({mode:?} | {k}-of-{n} | 846B shards)");
        println!(
            "  Delivery:   {delivered_msgs}/{total_msgs} ({delivery_rate:.1}%) | Poison Rejected: {total_rejected_poison}"
        );
        println!(
            "  PQ Ratchet: alice_tx_epoch={} bob_tx_epoch={}",
            alice.tx_epoch(),
            bob.tx_epoch()
        );
        println!("  Send RTT:   p50={p50_send}ms  p95={p95_send}ms");
        println!("  Recv RTT:   p50={p50_recv}ms  p95={p95_recv}ms  (wall={wall_ms}ms)");
    }
    Ok(())
}

fn percentile(vals: &mut [u64], pct: usize) -> u64 {
    if vals.is_empty() {
        return 0;
    }
    vals.sort_unstable();
    let idx = ((vals.len() - 1) * pct) / 100;
    vals[idx]
}

fn resolve_relays(override_relays: Option<Vec<String>>) -> Vec<String> {
    override_relays.unwrap_or_else(|| {
        DEFAULT_PUBLIC_BLIND_RELAYS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    })
}

async fn build_router(
    mode: CarrierMode,
    relays: Option<Vec<String>>,
    couriers: Option<Vec<String>>,
) -> Result<ShardRouter, String> {
    let relay_urls = resolve_relays(relays);
    let mut substrates: Vec<Arc<dyn SubstrateAdapter>> = match mode {
        CarrierMode::Live => {
            let dht = Arc::new(
                MainlineDhtAdapter::new(MainlineDhtConfig::default()).map_err(|e| e.to_string())?,
            );
            let _ = dht.wait_bootstrapped(Duration::from_secs(4)).await;
            let relay = Arc::new(
                BlindRelayPoolAdapter::new(BlindRelayConfig {
                    relay_urls,
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?,
            );
            vec![dht, relay]
        }
        CarrierMode::RelayOnly => {
            let relay = Arc::new(
                BlindRelayPoolAdapter::new(BlindRelayConfig {
                    relay_urls,
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?,
            );
            vec![relay]
        }
        CarrierMode::PureP2p => {
            let dht = Arc::new(
                MainlineDhtAdapter::new(MainlineDhtConfig::default()).map_err(|e| e.to_string())?,
            );
            let _ = dht.wait_bootstrapped(Duration::from_secs(10)).await;
            vec![dht]
        }
        CarrierMode::Lan => {
            let lan = Arc::new(
                LanGossipAdapter::new(LanGossipConfig::default()).map_err(|e| e.to_string())?,
            );
            vec![lan]
        }
        CarrierMode::Courier => Vec::new(),
    };

    if let Some(endpoints) = couriers
        && !endpoints.is_empty()
    {
        let courier = Arc::new(
            BlindCourierAdapter::new(BlindCourierConfig {
                endpoints,
                ..Default::default()
            })
            .map_err(|e| e.to_string())?,
        );
        substrates.push(courier);
    }

    if substrates.is_empty() {
        return Err("mode `courier` requires at least one `--couriers <URL>` endpoint".into());
    }

    ShardRouter::new(substrates, RouterConfig::default()).map_err(|e| e.to_string())
}

fn warn_if_empty_passphrase(passphrase: &str, json_mode: bool) {
    if passphrase.is_empty() && !json_mode {
        eprintln!(
            "warning: using empty passphrase for state file encryption; set --passphrase or GHOSTSHARD_PASSPHRASE for stronger at-rest protection"
        );
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
