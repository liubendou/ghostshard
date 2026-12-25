use std::net::SocketAddr;
use std::process::ExitCode;

use clap::Parser;
use ghostshard_viz::server::build_router;
use ghostshard_viz::state::WorkbenchState;

#[derive(Parser, Debug)]
#[command(
    name = "ghostshard-viz",
    version,
    about = "Local zero-CDN cryptographic war-room and fault-injection workbench for GhostShard"
)]
struct Args {
    /// Local address to bind (defaults strictly to loopback 127.0.0.1).
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,

    /// TCP port to listen on.
    #[arg(long, default_value_t = 8787)]
    port: u16,

    /// Skip seeding the initial introductory message on startup.
    #[arg(long)]
    no_seed: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let addr: SocketAddr = match format!("{}:{}", args.bind, args.port).parse() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("invalid bind address: {err}");
            return ExitCode::FAILURE;
        }
    };

    let state = match WorkbenchState::new() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to initialize workbench state: {err}");
            return ExitCode::FAILURE;
        }
    };
    if !args.no_seed
        && let Err(err) = state.seed_demo_message().await
    {
        eprintln!("warning: initial demo seed skipped: {err}");
    }

    let app = build_router(state);
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind {addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    println!("GhostShard Cryptographic Workbench running at http://{addr}");
    println!("Zero external CDNs | Strict CSP | Local-only loopback binding");

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
