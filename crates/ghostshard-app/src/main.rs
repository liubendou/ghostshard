use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use ghostshard_app::runtime::AppRuntime;
use ghostshard_app::server::build_app_router;
use ghostshard_app::vault::{VaultCarrierMode, VaultTransportConfig};

#[derive(ValueEnum, Debug, Clone, Copy)]
enum CliCarrierMode {
    Live,
    RelayOnly,
    Courier,
    Lan,
}

impl From<CliCarrierMode> for VaultCarrierMode {
    fn from(m: CliCarrierMode) -> Self {
        match m {
            CliCarrierMode::Live => Self::Live,
            CliCarrierMode::RelayOnly => Self::RelayOnly,
            CliCarrierMode::Courier => Self::Courier,
            CliCarrierMode::Lan => Self::Lan,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ghostshard-app",
    version,
    about = "Cross-device zero-server post-quantum encrypted messenger with multi-contact vault & QR pairing"
)]
struct Args {
    /// Local loopback IP address to bind (default 127.0.0.1).
    #[arg(long, default_value = "127.0.0.1")]
    bind: IpAddr,

    /// Local TCP port for the web client UI.
    #[arg(long, default_value_t = 8790)]
    port: u16,

    /// Directory holding the encrypted `vault.enc` and exclusive advisory lock.
    #[arg(long, default_value = "./ghostshard-vault")]
    data_dir: PathBuf,

    /// Default carrier mode for a newly created vault (`live`, `relay-only`, `courier`, `lan`).
    #[arg(long, value_enum, default_value_t = CliCarrierMode::Live)]
    mode: CliCarrierMode,

    /// Optional comma-separated self-hosted Blind Courier HTTP(S) URLs for new vaults.
    #[arg(long, value_delimiter = ',')]
    couriers: Option<Vec<String>>,

    /// Background sync and outbox retry polling interval in milliseconds.
    #[arg(long, default_value_t = 2500)]
    poll_ms: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    if !args.bind.is_loopback() {
        eprintln!(
            "refusing to bind ghostshard-app to non-loopback address `{}` (local vault UI must listen on 127.0.0.1 or ::1 only)",
            args.bind
        );
        return ExitCode::FAILURE;
    }
    let addr = SocketAddr::new(args.bind, args.port);

    let mut default_transport = VaultTransportConfig {
        mode: args.mode.into(),
        ..Default::default()
    };
    if let Some(couriers) = args.couriers {
        default_transport.courier_urls = couriers;
    }

    let runtime = match AppRuntime::new(args.data_dir.clone(), default_transport) {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize vault runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Spawn background sync + offline outbox auto-retry worker.
    let bg_rt = runtime.clone();
    let poll_interval = Duration::from_millis(args.poll_ms.clamp(500, 60_000));
    let bg_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let st = bg_rt.status().await;
            if st.unlocked && !st.contacts.is_empty() {
                let _ = bg_rt.sync_now().await;
            }
        }
    });

    let app = build_app_router(runtime);
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind {addr}: {err}");
            bg_task.abort();
            return ExitCode::FAILURE;
        }
    };

    println!(
        "GhostShard Messenger running at http://{addr} (vault={})",
        args.data_dir.display()
    );
    println!("Zero-server | Argon2id vault | gs2 QR pairing | Auto outbox retry");

    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    bg_task.abort();

    if let Err(err) = serve_res {
        eprintln!("app server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
