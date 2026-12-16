use std::io;
use std::net::SocketAddr;

use clap::Parser;
use pingbb_api::{AppState, Config, router};
use tokio::net::TcpListener;
use tracing::info;

#[derive(Parser)]
#[command(name = "pingbb-api", version, about)]
struct Cli {
    /// Address to listen on. There is no authentication or rate limiting
    /// yet, so keep it on a private interface.
    #[arg(long, value_name = "ADDRESS", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    let state = AppState::new(Config::default());
    state.spawn_sweeper();

    let listener = TcpListener::bind(cli.listen).await?;
    info!(address = %listener.local_addr()?, "listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
}

async fn shutdown_signal() {
    // If the handler cannot be installed, never resolve: the process then
    // stops the default way, on the signal itself.
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
    info!("shutting down");
}
