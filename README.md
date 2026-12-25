# GhostShard

**Zero-Server, Post-Quantum, Erasure-Coded Coordinate-Hopping Private Messaging.**

GhostShard eliminates proprietary messaging servers, phone numbers, static accounts, and centralized metadata graphs. Every message is encrypted with a hybrid post-quantum double ratchet (**FIPS 203 ML-KEM-768 + X25519 + XChaCha20-Poly1305**), padded to a fixed envelope size, threshold-shredded via **constant-time GF(256) Shamir $(k, n)$ + SIMD Reed-Solomon $(k, n)$** into **$n$ strictly uniform 846-byte IND\$-CPA shards**, and scattered across heterogeneous zero-server public networks using one-time, clock-drift-free **Coordinate Hopping**.

- **Zero proprietary servers**: No company infrastructure to seize, log, subpoena, or shut down.
- **Survives total carrier blackouts**: Default `3-of-9` balanced placement splits shards as `4x BitTorrent Mainline DHT (BEP-44)` + `5x Rotating Public NIP-01/78 Blind Relays`, so losing 100% of either carrier still leaves `4` or `5` shards above the `k = 3` reconstruction quorum.
- **Zero-knowledge on `< k` shards**: Any adversary capturing `1` or `2` shards learns mathematically **0 bits** of the envelope mask key (GF(256) Shamir threshold), sees zero magic bytes, zero plaintext length, and zero static user identity.
- **Zero-internet local fallback**: Includes a LAN/Wi-Fi UDP multicast gossip substrate (`lan-udp-gossip`) for air-gapped local exchange.

---

## Architecture

```mermaid
flowchart LR
    P["Plaintext (<= 2,102 B)"] --> R["Hybrid PQ Ratchet<br/>ML-KEM-768 + X25519<br/>XChaCha20-Poly1305"]
    R --> E["Fixed 2,208 B Envelope<br/>(Constant wire length)"]
    E --> S["GF(256) Shamir (3,9)<br/>+ SIMD Reed-Solomon (3,9)<br/>+ Per-Slot AEAD"]
    S --> H["Coordinate Hopping Ratchet<br/>One-Time Coord + Ed25519 + BIP-340"]
    H --> CA["Carrier A: 4 Shards (#0-#3)<br/>BitTorrent Mainline DHT (BEP-44)"]
    H --> CB["Carrier B: 5 Shards (#4-#8)<br/>Rotating Public Blind Relays (WSS)"]
    CA --> Q["Early-Termination Quorum<br/>Any k=3 Verified Shards"]
    CB --> Q
    Q --> D["AEAD Unseal + BLAKE3 Verify<br/>+ PQ Epoch Advance"]
```

### Workspace Crates (Strictly Acyclic)

| Crate | Purpose | Key Invariants |
| :--- | :--- | :--- |
| [`crates/ghostshard-core`](crates/ghostshard-core) | Pure cryptography & protocol state machine (`ml-kem`, `x25519-dalek`, `chacha20poly1305`, `blake3`, `ed25519-dalek`, `k256`, `reed-solomon-simd`, `argon2`, `zeroize`) | **Zero network/FS/tokio I/O deps**, `unsafe_code = "forbid"`, zero `unwrap`/`expect`/`panic`, strict 846-byte shards, Argon2id state-at-rest sealing |
| [`crates/ghostshard-substrates`](crates/ghostshard-substrates) | Pluggable carrier adapters & concurrent `ShardRouter` | `MainlineDhtAdapter` (BEP-44), `BlindRelayPoolAdapter` (NIP-01/78 with one-time BIP-340 author pinning & HTTP CONNECT proxy support), `LanGossipAdapter` (UDP multicast), `MemoryFaultySubstrate` (fault/poison simulator) |
| [`crates/ghostshard-cli`](crates/ghostshard-cli) | Production CLI for out-of-band pairing, encrypted `.gs` persistence (`0600`), live send/recv, health probing, benchmarks, and 2h/8h/24h retention checks | Random-suffixed `create_new` atomic writes (`0600`), Argon2id at-rest encryption, `--json` automation support |
| [`crates/ghostshard-viz`](crates/ghostshard-viz) | Local zero-CDN cryptographic war-room web workbench (`127.0.0.1:8787`) | Strict CSP (zero `unsafe-inline`), DNS-rebinding `Host` guard, cross-site CSRF guards, pure `textContent` DOM rendering, interactive `< k` threshold proof executing real `ghostshard-core` reconstruction |

---

## Threat Model & Cryptographic Properties

| Threat | Defense in GhostShard |
| :--- | :--- |
| **Harvest-now, decrypt-later quantum adversary** | Hybrid `X25519` (contributory-checked) + `FIPS 203 ML-KEM-768` automatic rekeying across conversational turns, mixed into domain-separated `next_epoch_seed` roots. |
| **Compromise of state file / RAM after Epoch 0** | Initial `root_secret` is zeroized and dropped immediately after bootstrap (never stored in `HybridRatchet` or persisted snapshots); per-message `chain_key` ratchets one-way per message; `.gs` files sealed with Argon2id (19 MiB RAM, 2 iterations) + `XChaCha20-Poly1305`. |
| **Single carrier seized, firewalled, or shut down** | Balanced `4 + 5` placement across independent public protocols (`BT DHT` + `Blind Relays`) with `k = 3`; 100% outage of either carrier still delivers seamlessly. |
| **Active poisoning / bit-flipping / `#d`-tag eclipsing** | Every 846-byte shard is bound to `(coord, epoch, seq, shard_index)` via `XChaCha20-Poly1305` AAD + BLAKE3 envelope commitment; BEP-44 writes use one-time Ed25519 signatures and blind-relay queries pin one-time BIP-340 `authors` keys. |
| **Traffic length / handshake fingerprinting** | Empty messages, 2 KB text, 1,088 B ML-KEM ciphertexts, and 1,184 B ML-KEM encapsulation keys all serialize into identical `2,208 B` envelopes and `846 B` uniform shards (measured Shannon entropy `~7.76 / 8.00 bits/byte`, zero magic prefix). |
| **Concurrent async bursts / dropped PQ turns** | Idempotent per-epoch KEM retransmission after 2 stale ACKs + domain-separated `next_epoch_seed` eliminates split-brain and self-heals dropped KEM/EK packets without clock sync. |

---

## Quickstart

Requires Rust 1.85+ (edition 2024).

### 1. Launch the Local Zero-CDN Cryptographic Workbench

```bash
cargo run --release -p ghostshard-viz -- --bind 127.0.0.1 --port 8787
```

Open `http://127.0.0.1:8787` to:
- Send encrypted Alice/Bob messages over deterministic Sandbox carriers or switch to **Live public net**;
- Cut Carrier A (BT DHT) or Carrier B (Blind Relays) completely offline and dial active poisoning up to 100%;
- Inspect any 846-byte wire shard's full 64-char BLAKE3 coordinate, Shannon entropy, and hex dump;
- Run real Rust `< k` threshold proofs (select 2 shards vs 3 shards, or flip 1 bit to verify AEAD rejection).

### 2. Cross-Process Encrypted Messaging via `ghostshard-cli`

```bash
# Alice initializes a pairing session (saved with 0600 permissions, Argon2id + XChaCha20-Poly1305)
cargo run --release -p ghostshard-cli -- pair init --out alice.gs --passphrase "alice-secret"
# -> outputs a one-time out-of-band `gs1:...` invite string

# Bob imports Alice's invite
cargo run --release -p ghostshard-cli -- pair join --invite "gs1:..." --out bob.gs --passphrase "bob-secret"

# Bob encrypts, shreds into 9 uniform 846B shards, and scatters over public carriers
cargo run --release -p ghostshard-cli -- send --state bob.gs --passphrase "bob-secret" --mode live \
  --message "Zero-server post-quantum message"

# Alice probes hopping coordinates and reconstructs as soon as any k=3 shards verify
cargo run --release -p ghostshard-cli -- recv --state alice.gs --passphrase "alice-secret" --mode live

# Probe live public relay & BT DHT reachability
cargo run --release -p ghostshard-cli -- health

# Run adversarial chaos benchmark (Carrier A 100% offline + 20% drop + 40% active poisoning)
cargo run --release -p ghostshard-cli -- bench --mode sim --rounds 10 --drop 0.20 --poison 0.40 --kill-carrier a
```

---

## Verified Benchmarks & Empirical Measurements

All numbers below were measured directly on this codebase (no projected or synthetic figures):

| Test / Benchmark | Observed Result | Conditions |
| :--- | :--- | :--- |
| **Core Crypto Throughput** (`cargo test --release -p ghostshard-core --test persistence`) | **~0.88 ms/msg (~1,141 msg/s)** (50 full 3-of-9 seal + unseal + decrypt cycles in ~43.8 ms) | Single-threaded CPU, `--release`, full ML-KEM-768 + X25519 + GF(256) Shamir + SIMD RS |
| **Wire Shard Randomness** | **> 7.50 bits/byte** (typical `7.76 / 8.00 bits/byte`) even on repetitive `AAAA...` input | Strictly constant `846 B` wire blobs, `0` magic bytes |
| **Hostile Chaos Simulation** (`--kill-carrier a --drop 0.20 --poison 0.40`, 10 rounds / 20 msgs) | **19/20 delivered (95.0%)**, 21 poisoned blobs rejected, `alice_tx_epoch=3, bob_tx_epoch=6` | Carrier A 100% dead (5 shards left), matching binomial ceiling `94.2%` with zero ratchet desync |
| **Local UDP BEP-44 Testnet** (8-node `mainline::Testnet`) | **100% roundtrip delivery** | Real UDP BEP-44 mutable items signed with one-time Ed25519 keys |
| **Zero-Internet LAN Multicast** (`lan-udp-gossip`) | **~120 ms roundtrip delivery** | Two independent local nodes, zero internet access |
| **Live Public Internet E2E** (`live_dual_substrate_end_to_end_3_of_9_message` & CLI `send`/`recv`) | **Round 1 recv `1.28 s`**, **Round 2 reply recv `1.68 s`** (`bob_tx_epoch=1, alice_rx_epoch=1`) | Verified live across 4 public NIP-01/78 relays with one-time BIP-340 `authors` pinning (`wss://nos.lol`, `wss://relay.primal.net`, `wss://relay.snort.social`, `wss://nostr.bitcoiner.social`) even while host UDP 6881 BT DHT was firewalled (`0/4` DHT, `5/5` relays) |

---

## Known Limitations & Honest Scope Boundaries

- **UDP Firewalling on BitTorrent DHT**: In networks that block outbound UDP 6881 / STUN (as observed on the test host), `bt-dht-bep44` stores `0/4` shards; GhostShard remains fully operational via the `5/5` blind-relay shards (`5 >= 3`), though carrier redundancy degrades from dual-carrier to single-carrier until UDP is available or a 3rd TCP-friendly substrate (e.g., IPFS/libp2p over WSS) is added.
- **24-Hour Overnight Retention**: `ghostshard retention drop` / `retention check` is implemented and ready to measure 2h/8h/24h public carrier TTL empirically, but a full 24-hour wall-clock soak test has not yet been run to completion.
- **1v1 Messaging Scope (V1)**: V1 focuses strictly on 1v1 human messaging (`<= 2,102 B` plaintext per message; multi-chunk file attachments and MLS group chats are deferred to V2).
- **External Network Timing Metadata**: While GhostShard eliminates proprietary accounts, static public keys, and message-size signatures, a global ISP-level observer monitoring your home IP can still observe connection timing to public relays unless routed over Tor/VPN.

---

## Verification Suite

```bash
# Format, strict Clippy (-D warnings, forbid unsafe/unwrap/expect/panic), all unit + integration tests, and docs
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Opt-in live public internet verification
cargo test -p ghostshard-substrates --test live_network -- --ignored --nocapture
```

## License

Licensed under the [MIT License](LICENSE).
