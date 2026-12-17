use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use pingbb_api::auth::{NewToken, Role, TokenSet, validate_name};
use pingbb_api::locations::ProbeLocations;
use pingbb_api::{AppState, Auth, Config, router};
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Parser)]
#[command(
    name = "pingbb-api",
    version,
    about,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Args)]
struct ServeArgs {
    /// Address to listen on. The API speaks plain HTTP: put a TLS-terminating
    /// reverse proxy in front of it before exposing it.
    #[arg(long, value_name = "ADDRESS", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    /// File listing the tokens of probes and clients, one
    /// '<role> <name> <sha256>' per line (see the 'token' command)
    #[arg(long, value_name = "FILE", conflicts_with = "no_auth")]
    tokens: Option<PathBuf>,

    /// Let anyone connect as a probe and create measurements (local
    /// development only)
    #[arg(long)]
    no_auth: bool,

    /// JSON file saying where each probe is, by the name of its token:
    /// '{"tokyo-1": {"country": "JP", "city": "Tokyo"}}'. Measurements can
    /// only ask for probes by location if their location is listed here
    #[arg(long, value_name = "FILE")]
    locations: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a token and print the line to add to the tokens file
    Token {
        /// Who the token is for: 'probe' or 'client'
        role: Role,
        /// Name to list the token under, e.g. 'tokyo-1'
        name: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(Command::Token { role, name }) = cli.command {
        return new_token(role, &name);
    }

    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    let auth = match (&cli.serve.tokens, cli.serve.no_auth) {
        (Some(path), _) => match load_tokens(path) {
            Ok(tokens) => Auth::Tokens(tokens),
            Err(problem) => {
                eprintln!("pingbb-api: {}: {problem}", path.display());
                return ExitCode::from(2);
            }
        },
        (None, true) => {
            warn!("authentication is disabled: anyone who can reach the API can use it");
            Auth::Disabled
        }
        (None, false) => {
            eprintln!(
                "pingbb-api: pass --tokens <FILE> to say who may use the API, or --no-auth for \
                 local development"
            );
            return ExitCode::from(2);
        }
    };

    let locations = match &cli.serve.locations {
        Some(path) => match load_locations(path, &auth) {
            Ok(locations) => locations,
            Err(problem) => {
                eprintln!("pingbb-api: {}: {problem}", path.display());
                return ExitCode::from(2);
            }
        },
        None => ProbeLocations::default(),
    };

    match serve(cli.serve.listen, auth, locations).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pingbb-api: {error}");
            ExitCode::FAILURE
        }
    }
}

fn new_token(role: Role, name: &str) -> ExitCode {
    if let Err(problem) = validate_name(name) {
        eprintln!("pingbb-api: {problem}");
        return ExitCode::from(2);
    }
    let token = match NewToken::generate() {
        Ok(token) => token,
        Err(error) => {
            eprintln!("pingbb-api: no random numbers available: {error}");
            return ExitCode::FAILURE;
        }
    };

    println!("Token for {role} '{name}'. It is not stored anywhere and cannot be shown again:");
    println!();
    println!("  {}", token.secret);
    println!();
    println!("Add this line to the API's tokens file, then restart the API:");
    println!();
    println!("  {role} {name} {}", token.digest);
    ExitCode::SUCCESS
}

fn load_tokens(path: &Path) -> Result<TokenSet, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let tokens = TokenSet::parse(&text).map_err(|error| error.to_string())?;

    let (probes, clients) = (tokens.count(Role::Probe), tokens.count(Role::Client));
    info!(probes, clients, "tokens loaded");
    if probes == 0 {
        warn!("the tokens file lists no probe: no probe will be able to connect");
    }
    if clients == 0 {
        warn!("the tokens file lists no client: nobody will be able to create measurements");
    }
    Ok(tokens)
}

fn load_locations(path: &Path, auth: &Auth) -> Result<ProbeLocations, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let locations = ProbeLocations::parse(&text).map_err(|error| error.to_string())?;
    info!(probes = locations.len(), "probe locations loaded");

    // A location only reaches a probe through the name of its token.
    match auth {
        Auth::Tokens(tokens) => {
            for name in locations.names() {
                if !tokens.has(Role::Probe, name) {
                    warn!(name, "a location is listed for a probe that has no token");
                }
            }
        }
        Auth::Disabled => {
            warn!("probes have no names without authentication, so no location will apply");
        }
    }
    Ok(locations)
}

async fn serve(listen: SocketAddr, auth: Auth, locations: ProbeLocations) -> io::Result<()> {
    let state = AppState::with_locations(Config::default(), auth, locations);
    state.spawn_sweeper();

    let listener = TcpListener::bind(listen).await?;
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
