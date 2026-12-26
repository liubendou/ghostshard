use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use ghostshard_courier::{CourierServerConfig, CourierStore, build_courier_router};

#[derive(Parser, Debug)]
#[command(
    name = "ghostshard-courier",
    version,
    about = "Zero-knowledge, zero-account HTTP blind dead-drop courier node for GhostShard"
)]
struct Args {
    /// IP address to bind (use 0.0.0.0 behind a TLS reverse proxy like Caddy/Nginx in production).
    #[arg(long, env = "GHOSTSHARD_COURIER_BIND", default_value = "127.0.0.1")]
    bind: IpAddr,

    /// TCP port to listen on.
    #[arg(long, env = "GHOSTSHARD_COURIER_PORT", default_value_t = 8799)]
    port: u16,

    /// Maximum number of 846-byte uniform shards stored in RAM before FIFO eviction.
    #[arg(long, env = "GHOSTSHARD_COURIER_MAX_SHARDS", default_value_t = 50_000)]
    max_shards: usize,

    /// Shard retention TTL in hours (default 72 hours for multi-day offline delivery).
    #[arg(long, env = "GHOSTSHARD_COURIER_TTL_HOURS", default_value_t = 72)]
    ttl_hours: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let addr = SocketAddr::new(args.bind, args.port);
    let max_shards = args.max_shards.max(100);
    let ttl_hours = args.ttl_hours.clamp(1, 720);
    let store = CourierStore::new(CourierServerConfig {
        max_shards,
        ttl: Duration::from_secs(ttl_hours * 3600),
    });

    let app = build_courier_router(store);
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind {addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "GhostShard Zero-Knowledge Blind Courier listening on http://{addr} (max_shards={max_shards}, ttl={ttl_hours}h)"
    );
    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    {
        eprintln!("courier server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
