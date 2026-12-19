use std::env;
use std::io::{self, IsTerminal};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use axum::http::HeaderName;
use clap::{Args, Parser, Subcommand};
use pingbb_api::auth::{NewToken, ProxySecret, Role, TokenSet, validate_name};
use pingbb_api::follow::FollowedFile;
use pingbb_api::geoip::{self, GeoIpFiles};
use pingbb_api::limits::Limits;
use pingbb_api::locations::ProbeLocations;
use pingbb_api::storage::{Storage, unix_now};
use pingbb_api::{
    AppState, Auth, Config, Contact, PublicProbes, PublicUrl, metrics_router, router,
};
use pingbb_proto::blocklist::Blocklist;
use pingbb_proto::rate::Rate;
use pingbb_proto::version::Version;
use pingbb_proto::wire::{ApiMessage, MAX_API_MESSAGE_BYTES};
use tokio::net::TcpListener;
use tracing::{info, warn};

/// How long measurements are kept, and how many tests of them, when they
/// live in memory and when they live in a database file.
const KEPT_IN_MEMORY_HOURS: u32 = 1;
const KEPT_IN_MEMORY_TESTS: u32 = 50_000;
const KEPT_ON_DISK_HOURS: u32 = 7 * 24;
const KEPT_ON_DISK_TESTS: u32 = 1_000_000;
const KEPT_IN_MEMORY_MEBIBYTES: u32 = 256;
const KEPT_ON_DISK_MEBIBYTES: u32 = 4096;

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
    /// '<role> <name> <sha256>' per line (see the 'token' command). A client's
    /// line may end in 'limit=<tests per hour>' to give it its own allowance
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

    /// SQLite database to keep measurements and used allowances in; it is
    /// created if it does not exist. Without it both live in memory and are
    /// gone when the API stops
    #[arg(long, value_name = "FILE")]
    database: Option<PathBuf>,

    /// Hours a measurement stays readable [default: 1, or 168 with
    /// --database]
    #[arg(long, value_name = "HOURS", value_parser = clap::value_parser!(u32).range(1..=8760))]
    retention_hours: Option<u32>,

    /// Tests kept at most, over all measurements together; past this the
    /// oldest measurements go first [default: 50000, or 1000000 with
    /// --database]
    #[arg(long, value_name = "TESTS", value_parser = clap::value_parser!(u32).range(1..))]
    max_stored_tests: Option<u32>,

    /// Mebibytes the kept measurements take at most, as the text they are
    /// stored as; past this the oldest go first as well. The database file
    /// is about a third larger [default: 256, or 4096 with --database]
    #[arg(long, value_name = "MEBIBYTES", value_parser = clap::value_parser!(u32).range(1..))]
    max_stored_mb: Option<u32>,

    /// File listing the targets that must not be measured, one hostname, IP
    /// address or network ('192.0.2.0/24') per line. A hostname covers every
    /// name under it. The file is read again whenever it changes
    #[arg(long, value_name = "FILE")]
    blocklist: Option<PathBuf>,

    /// Let clients create measurements without a token, each address at the
    /// --anonymous-limit. This is what opens the web page to everyone
    #[arg(long, conflicts_with = "no_auth")]
    anonymous: bool,

    /// Tests per hour each client token may run. One test is one probe
    /// running one measurement
    #[arg(long, value_name = "TESTS", default_value_t = 1000, value_parser = clap::value_parser!(u32).range(1..))]
    client_limit: u32,

    /// Tests per hour each address may run without a token. An IPv6 address
    /// counts as its /64
    #[arg(long, value_name = "TESTS", default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    anonymous_limit: u32,

    /// Tests per hour that all the addresses of one IPv6 /48 may run
    /// without a token, together: a /48 is what one site or tunnel is
    /// given, and holds 65,536 of the /64s that count as an address.
    /// [default: four times --anonymous-limit]
    #[arg(long, value_name = "TESTS", value_parser = clap::value_parser!(u32).range(1..))]
    anonymous_limit_per_48: Option<u32>,

    /// The same for one IPv6 /32, which is what a provider is given.
    /// [default: 64 times --anonymous-limit]
    #[arg(long, value_name = "TESTS", value_parser = clap::value_parser!(u32).range(1..))]
    anonymous_limit_per_32: Option<u32>,

    /// Tests per minute that all callers together may aim at one target
    #[arg(long, value_name = "TESTS", default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    target_limit: u32,

    /// Address to serve 'GET /metrics' on, in the text format of Prometheus,
    /// e.g. 127.0.0.1:9100. The counts say how much the API is used, so
    /// this should not be an address the public can reach
    #[arg(long, value_name = "ADDRESS")]
    metrics_listen: Option<SocketAddr>,

    /// Requests per minute each client token, or each address without one,
    /// may send to the API, whatever they ask
    #[arg(long, value_name = "REQUESTS", default_value_t = 600, value_parser = clap::value_parser!(u32).range(1..))]
    request_limit: u32,

    /// Where people can reach whoever runs this API: an email address or an
    /// https:// URL. It is shown on the terms, privacy and abuse pages, which
    /// is where someone who is measured through this API looks for it
    #[arg(long, value_name = "ADDRESS")]
    contact: Option<Contact>,

    /// Days the log of this API is kept before it is deleted, for the
    /// privacy page to say so. The log names who asked for each
    /// measurement, and the API does not delete it: give the time that the
    /// journal, or whatever else holds the log, is set to. Without this the
    /// page says the log is kept for as long as it is needed
    #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=3650))]
    log_retention_days: Option<u32>,

    /// Days a backup of the database is kept before it is deleted, for the
    /// privacy page to say so: a measurement that the API has deleted is
    /// still in the backups made while it was stored. The API makes no
    /// backup and deletes none: give the time that whatever does is set to.
    /// Without this the page mentions no backup
    #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=3650))]
    backup_retention_days: Option<u32>,

    /// The address people reach this API's pages at, e.g.
    /// 'https://ping.example'. Probes name its abuse page in the HTTP
    /// requests they send, so that a server that receives one can find out
    /// what it was and how to have it stopped
    #[arg(long, value_name = "URL")]
    public_url: Option<PublicUrl>,

    /// Header in which the reverse proxy in front of the API reports the
    /// client's address, e.g. 'X-Forwarded-For'; its last address is used.
    /// Set it only if the API can be reached through that proxy alone:
    /// anyone else could put any address there
    #[arg(long, value_name = "NAME")]
    client_ip_header: Option<HeaderName>,

    /// File holding a secret the reverse proxy sends with every request, in
    /// the 'X-Pingbb-Proxy-Secret' header. The address in --client-ip-header
    /// is then believed only on requests that carry it, so that nothing else
    /// on the machine can claim to be any address by connecting to the API
    /// directly
    #[arg(long, value_name = "FILE", requires = "client_ip_header")]
    proxy_secret_file: Option<PathBuf>,

    /// Let anyone run a probe: one that connects without a token is taken
    /// in, known by nothing but the address it connects from. It gets no
    /// name, is located by --geoip-city, and is marked 'public' wherever it
    /// is shown. One address has one such probe, and a /24 (IPv6: a /48)
    /// has four. Behind a reverse proxy this needs --client-ip-header, or
    /// every probe seems to come from the proxy
    #[arg(long, conflicts_with = "no_auth")]
    public_probes: bool,

    /// Probes without a token that may be connected at once
    #[arg(long, value_name = "PROBES", default_value_t = 500, value_parser = clap::value_parser!(u32).range(1..))]
    max_public_probes: u32,

    /// Probes without a token that may be connected at once from one IPv6
    /// /32, which is what a provider is given
    #[arg(long, value_name = "PROBES", default_value_t = 16, value_parser = clap::value_parser!(u32).range(1..))]
    max_public_probes_per_32: u32,

    /// Database saying which country and city an address is in, in
    /// MaxMind's format (GeoLite2 City or Country, DB-IP City Lite). Probes
    /// without a token are located with it. The file is read again when it
    /// is replaced, and may appear after the API has started
    #[arg(long, value_name = "FILE")]
    geoip_city: Option<PathBuf>,

    /// Database saying whose network an address is in, in MaxMind's format
    /// (GeoLite2 ASN, DB-IP ASN Lite), for the network of probes without a
    /// token. Read again like --geoip-city
    #[arg(long, value_name = "FILE")]
    geoip_asn: Option<PathBuf>,

    /// ip2region database (an .xdb file) for addresses in mainland China:
    /// an address that --geoip-city places there gets its province, city
    /// and operator from this file, in Chinese as the file writes them.
    /// Every other address is left to --geoip-city and --geoip-asn. Give
    /// the option twice to have a file of IPv4 addresses and one of IPv6
    /// addresses. Read again like --geoip-city
    #[arg(long, value_name = "FILE", requires = "geoip_city")]
    ip2region: Vec<PathBuf>,

    /// File listing the addresses and networks no probe without a token is
    /// taken from, one per line. The file is read again whenever it
    /// changes, and a connected probe that it then lists is dropped
    #[arg(long, value_name = "FILE")]
    banned_probes: Option<PathBuf>,

    /// The oldest probe to work with, e.g. '0.2.0'. An older one is turned
    /// away and told to upgrade, with a token or without: a probe ignores
    /// the options it is too old to know, and measures something else
    #[arg(long, value_name = "VERSION")]
    min_probe_version: Option<Version>,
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

    // Color is for someone reading a terminal. A service manager's journal
    // or a log file would keep the escape codes as text.
    let color = io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();
    tracing_subscriber::fmt()
        .with_ansi(color)
        .with_max_level(tracing::Level::INFO)
        .init();

    let mut tokens_file = None;
    let auth = match (&cli.serve.tokens, cli.serve.no_auth) {
        (Some(path), _) => match FollowedFile::open(path, parse_tokens) {
            Ok((file, tokens)) => {
                describe_tokens(&tokens, "tokens loaded");
                tokens_file = Some(file);
                Auth::Tokens(tokens)
            }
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

    let mut locations_file = None;
    let locations = match &cli.serve.locations {
        Some(path) => match FollowedFile::open(path, parse_locations) {
            Ok((file, locations)) => {
                describe_locations(&locations, &auth);
                locations_file = Some(file);
                locations
            }
            Err(problem) => {
                eprintln!("pingbb-api: {}: {problem}", path.display());
                return ExitCode::from(2);
            }
        },
        None => ProbeLocations::default(),
    };

    let blocklist = match &cli.serve.blocklist {
        Some(path) => match FollowedFile::open(path, parse_blocklist) {
            Ok((file, list)) => {
                let (names, networks) = (list.domain_count(), list.networks().len());
                info!(names, networks, "blocklist loaded");
                Some((file, list))
            }
            Err(problem) => {
                eprintln!("pingbb-api: {}: {problem}", path.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let banned_probes = match &cli.serve.banned_probes {
        Some(path) => match FollowedFile::open(path, parse_banned_probes) {
            Ok((file, list)) => {
                info!(networks = list.networks().len(), "banned probes loaded");
                Some((file, list))
            }
            Err(problem) => {
                eprintln!("pingbb-api: {}: {problem}", path.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    // The port is taken before the database is opened: an API started a
    // second time by mistake stops here, and not after it has failed the
    // tests the first one is still waiting for.
    let listener = match TcpListener::bind(cli.serve.listen).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("pingbb-api: cannot listen on {}: {error}", cli.serve.listen);
            return ExitCode::FAILURE;
        }
    };

    let metrics_listener = match cli.serve.metrics_listen {
        Some(address) => match TcpListener::bind(address).await {
            Ok(listener) => Some(listener),
            Err(error) => {
                eprintln!("pingbb-api: cannot listen on {address} for metrics: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    // A disk holds more than memory should, and holds it for longer.
    let (default_hours, default_tests, default_mebibytes) = match &cli.serve.database {
        Some(_) => (
            KEPT_ON_DISK_HOURS,
            KEPT_ON_DISK_TESTS,
            KEPT_ON_DISK_MEBIBYTES,
        ),
        None => (
            KEPT_IN_MEMORY_HOURS,
            KEPT_IN_MEMORY_TESTS,
            KEPT_IN_MEMORY_MEBIBYTES,
        ),
    };
    let max_stored_mb = cli.serve.max_stored_mb.unwrap_or(default_mebibytes);
    let retention_hours = cli.serve.retention_hours.unwrap_or(default_hours);
    let max_stored_tests = cli.serve.max_stored_tests.unwrap_or(default_tests);
    let (storage, database) = match &cli.serve.database {
        Some(path) => match Storage::open(path, unix_now()) {
            Ok(storage) => (storage, path.display().to_string()),
            Err(problem) => {
                eprintln!("pingbb-api: {}: {problem}", path.display());
                // A full disk may have room the next time: that is not the
                // status that tells a service manager to give up.
                return match problem.may_pass() {
                    true => ExitCode::FAILURE,
                    false => ExitCode::from(2),
                };
            }
        },
        None => (Storage::in_memory(), "memory".to_owned()),
    };

    let proxy_secret = match &cli.serve.proxy_secret_file {
        Some(path) => {
            let read = std::fs::read_to_string(path).map_err(|error| error.to_string());
            let parsed =
                read.and_then(|text| ProxySecret::parse(&text).map_err(|error| error.to_string()));
            match parsed {
                Ok(secret) => Some(secret),
                Err(problem) => {
                    eprintln!("pingbb-api: {}: {problem}", path.display());
                    return ExitCode::from(2);
                }
            }
        }
        None => None,
    };

    let serve_args = &cli.serve;
    let config = Config {
        limits: Limits {
            client: Rate::per_hour(serve_args.client_limit),
            anonymous: Rate::per_hour(serve_args.anonymous_limit),
            anonymous_per_48: Rate::per_hour(
                serve_args
                    .anonymous_limit_per_48
                    .unwrap_or(serve_args.anonymous_limit.saturating_mul(4)),
            ),
            anonymous_per_32: Rate::per_hour(
                serve_args
                    .anonymous_limit_per_32
                    .unwrap_or(serve_args.anonymous_limit.saturating_mul(64)),
            ),
            target: Rate::per_minute(serve_args.target_limit),
            requests: Rate::per_minute(serve_args.request_limit),
        },
        // Without authentication nobody has a token to present.
        anonymous: serve_args.anonymous || serve_args.no_auth,
        client_ip_header: serve_args.client_ip_header.clone(),
        proxy_secret,
        contact: serve_args.contact.clone(),
        log_retention: serve_args
            .log_retention_days
            .map(|days| Duration::from_secs(u64::from(days) * 24 * 60 * 60)),
        backup_retention: serve_args
            .backup_retention_days
            .map(|days| Duration::from_secs(u64::from(days) * 24 * 60 * 60)),
        public_url: serve_args.public_url.clone(),
        public_probes: serve_args.public_probes.then(|| PublicProbes {
            max: serve_args.max_public_probes as usize,
            max_per_32: serve_args.max_public_probes_per_32 as usize,
            ..PublicProbes::default()
        }),
        min_probe_version: serve_args.min_probe_version,
        retention: Duration::from_secs(u64::from(retention_hours) * 60 * 60),
        max_stored_tests: max_stored_tests as usize,
        max_stored_bytes: u64::from(max_stored_mb) * 1024 * 1024,
        ..Config::default()
    };
    describe_limits(&config, serve_args);
    describe_probes(&config, serve_args);

    let state = AppState::with_storage(config, auth, locations, storage);
    let (measurements, tests, interrupted) = state.stored();
    info!(
        database = %database,
        measurements,
        tests,
        megabytes = state.stored_bytes() / (1024 * 1024),
        retention_hours,
        max_stored_tests,
        max_stored_mb,
        "storage ready"
    );
    if interrupted > 0 {
        warn!(
            tests = interrupted,
            "tests were in progress when the API last stopped; they have been failed"
        );
    }
    if let Some((file, list)) = blocklist {
        state.set_blocklist(list);
        let state = state.clone();
        file.follow("blocklist", move |list| {
            let (names, networks) = (list.domain_count(), list.networks().len());
            // Not if only a comment changed.
            if state.set_blocklist(list) {
                info!(names, networks, "blocklist reloaded");
            }
        });
    }
    if let Some((file, list)) = banned_probes {
        state.set_banned_probes(list);
        let state = state.clone();
        file.follow("banned probes", move |list| {
            let networks = list.networks().len();
            if let Some(dropped) = state.set_banned_probes(list) {
                info!(networks, dropped, "banned probes reloaded");
            }
        });
    }
    if serve_args.geoip_city.is_some() || serve_args.geoip_asn.is_some() {
        let files = GeoIpFiles::new(
            serve_args.geoip_city.clone(),
            serve_args.geoip_asn.clone(),
            serve_args.ip2region.clone(),
        );
        follow_geoip(files, state.clone()).await;
    }
    if let Some(file) = tokens_file {
        let state = state.clone();
        file.follow("tokens", move |tokens| {
            let described = tokens.clone();
            if let Some(dropped) = state.set_tokens(tokens) {
                describe_tokens(&described, "tokens reloaded");
                if dropped > 0 {
                    info!(
                        probes = dropped,
                        "probes disconnected: their tokens are no longer listed"
                    );
                }
            }
        });
    }
    if let Some(file) = locations_file {
        let state = state.clone();
        file.follow("locations", move |locations| {
            let probes = locations.len();
            if state.set_locations(locations) {
                info!(probes, "probe locations reloaded");
            }
        });
    }

    if let Some(listener) = metrics_listener {
        serve_metrics(listener, state.clone());
    }

    let served = serve(listener, state.clone()).await;
    // What was used since the sweeper last saved it.
    state.save_allowances();
    match served {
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

    // The token and the line for the tokens file are the only indented lines,
    // in this order: deploy/README.md takes them apart by that, to add a probe
    // without showing its token.
    println!("Token for {role} '{name}'. It is not stored anywhere and cannot be shown again:");
    println!();
    println!("  {}", token.secret);
    println!();
    println!("Add this line to the API's tokens file. A running API picks it up within seconds:");
    println!();
    println!("  {role} {name} {}", token.digest);
    ExitCode::SUCCESS
}

fn parse_tokens(text: &str) -> Result<TokenSet, String> {
    TokenSet::parse(text).map_err(|error| error.to_string())
}

fn parse_locations(text: &str) -> Result<ProbeLocations, String> {
    ProbeLocations::parse(text).map_err(|error| error.to_string())
}

fn parse_blocklist(text: &str) -> Result<Blocklist, String> {
    let list = Blocklist::parse(text).map_err(|error| error.to_string())?;
    // A probe hangs up on a longer message, and would on every reconnect.
    let message = ApiMessage::Blocklist {
        networks: list.networks().to_vec(),
    };
    let fits =
        serde_json::to_string(&message).is_ok_and(|text| text.len() <= MAX_API_MESSAGE_BYTES);
    if !fits {
        return Err(format!(
            "its {} addresses and networks are more than a probe takes in one message ({} \
             bytes): list wider networks in place of the addresses in them",
            list.networks().len(),
            MAX_API_MESSAGE_BYTES,
        ));
    }
    Ok(list)
}

/// The same lines as the blocklist, but a probe has no name to go by.
fn parse_banned_probes(text: &str) -> Result<Blocklist, String> {
    let list = Blocklist::parse(text).map_err(|error| error.to_string())?;
    if list.domain_count() > 0 {
        return Err(
            "only addresses and networks can be listed: a probe is known by its address, not \
             by a name"
                .to_owned(),
        );
    }
    Ok(list)
}

/// Reads the databases that say where an address is, and starts the task
/// that reads them again when their files are replaced. A file that is
/// missing or broken does not keep the API from starting: until it is
/// there, probes without a token are simply nowhere.
async fn follow_geoip(mut files: GeoIpFiles, state: AppState) {
    // Off the async threads: the files are tens of megabytes.
    let look = |mut files: GeoIpFiles| async move {
        let looked = tokio::task::spawn_blocking(move || {
            let found = files.check();
            (files, found)
        });
        looked.await.expect("reading the databases does not panic")
    };
    let apply = |found, state: &AppState, event: &'static str| match found {
        Ok(Some(databases)) => {
            let databases: geoip::GeoIp = databases;
            let described = databases.describe();
            let moved = state.set_geoip(databases);
            info!(databases = %described, probes_moved = moved, "{event}");
        }
        Ok(None) => {}
        Err(problem) => tracing::error!(
            %problem,
            "a database of addresses cannot be used; keeping what was read before"
        ),
    };

    let found;
    (files, found) = look(files).await;
    apply(found, &state, "databases of addresses loaded");
    for path in files.missing() {
        warn!(
            file = %path.display(),
            "this database of addresses is not there yet; it is read once it appears"
        );
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(geoip::RELOAD_INTERVAL);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let found;
            (files, found) = look(files).await;
            apply(found, &state, "databases of addresses reloaded");
        }
    });
}

/// Logs who may connect a probe, and what looks like a mistake in it.
fn describe_probes(config: &Config, args: &ServeArgs) {
    if let Some(oldest) = config.min_probe_version {
        info!(%oldest, "probes older than this are turned away");
    }
    let Some(public) = config.public_probes else {
        if args.banned_probes.is_some() {
            warn!("--banned-probes does nothing without --public-probes");
        }
        return;
    };
    info!(
        at_once = public.max,
        per_network = public.max_per_network,
        per_ipv6_32 = public.max_per_32,
        "probes are taken without a token: anyone can run one"
    );
    if args.geoip_city.is_none() {
        warn!(
            "probes without a token have no location without --geoip-city: measurements \
             cannot ask for them by place"
        );
    }
    if config.client_ip_header.is_none() && args.listen.ip().is_loopback() {
        warn!(
            "probes without a token are told apart by address, and behind a reverse proxy \
             they all have the proxy's: only one will get in. Pass --client-ip-header"
        );
    }
}

/// Logs how many tokens there are, and what looks like a mistake in them.
fn describe_tokens(tokens: &TokenSet, event: &'static str) {
    let (probes, clients) = (tokens.count(Role::Probe), tokens.count(Role::Client));
    info!(probes, clients, "{event}");
    if probes == 0 {
        warn!(
            "the tokens file lists no probe: only probes without a token can connect, and \
             only with --public-probes"
        );
    }
    if clients == 0 {
        warn!("the tokens file lists no client: nobody will be able to create measurements");
    }
}

fn describe_locations(locations: &ProbeLocations, auth: &Auth) {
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
}

/// Logs who may use the API how much, and what looks like a mistake in it.
fn describe_limits(config: &Config, args: &ServeArgs) {
    let listen = args.listen;
    let limits = &config.limits;
    info!(
        per_client_per_hour = limits.client.tests,
        per_address_per_hour = limits.anonymous.tests,
        per_ipv6_48_per_hour = limits.anonymous_per_48.tests,
        per_ipv6_32_per_hour = limits.anonymous_per_32.tests,
        per_target_per_minute = limits.target.tests,
        requests_per_caller_per_minute = limits.requests.tests,
        anonymous = config.anonymous,
        "rate limits"
    );
    match &config.client_ip_header {
        Some(header) if !listen.ip().is_loopback() => warn!(
            %header,
            "the client's address is taken from a header, but the API does not listen on \
             loopback only: whoever reaches it directly can claim any address"
        ),
        Some(header) if config.proxy_secret.is_none() => warn!(
            %header,
            "the client's address is taken from a header on any request: everything on this \
             machine that can connect to the API can claim any address. Pass \
             --proxy-secret-file and have the reverse proxy send the secret"
        ),
        Some(header) => info!(
            %header,
            "the client's address is taken from a header, on requests that carry the proxy's \
             secret"
        ),
        // On loopback and open to everyone: most likely behind a proxy.
        None if args.anonymous && listen.ip().is_loopback() => warn!(
            "clients without a token are told apart by address, and behind a reverse proxy \
             every client has the proxy's: pass --client-ip-header to tell them apart"
        ),
        None => {}
    }
    match &config.contact {
        Some(contact) => info!(%contact, "contact shown on the terms, privacy and abuse pages"),
        // Whoever is open to everyone will be asked to stop measuring someone.
        None if args.anonymous => warn!(
            "clients need no token, but the pages name nobody to turn to: pass --contact so \
             that someone who is measured through this API can ask for it to stop"
        ),
        None => {}
    }
    if let Some(days) = args.log_retention_days {
        // The API only says it: deleting the log is the operator's part.
        info!(
            days,
            "the privacy page says the log is deleted after this long"
        );
    }
    if let Some(days) = args.backup_retention_days {
        // The same goes for the backups.
        info!(
            days,
            "the privacy page says a backup is deleted after this long"
        );
    }
    if let Some(url) = &config.public_url {
        info!(page = %url.abuse_page(), "probes name this page in their HTTP requests");
    }
}

/// Serves the metrics until the process ends. They are read by one
/// monitoring system every few seconds, and nothing waits on an answer that
/// is cut short, so there is no graceful shutdown to do.
fn serve_metrics(listener: TcpListener, state: AppState) {
    match listener.local_addr() {
        Ok(address) if !address.ip().is_loopback() => warn!(
            %address,
            "metrics are served on an address other machines can reach: make sure only the \
             monitoring system can"
        ),
        Ok(address) => info!(%address, "serving metrics"),
        Err(_) => {}
    }
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, metrics_router(state)).await {
            warn!(%error, "the metrics listener stopped");
        }
    });
}

async fn serve(listener: TcpListener, state: AppState) -> io::Result<()> {
    state.spawn_sweeper();

    info!(address = %listener.local_addr()?, "listening");
    // The peer address is how callers without a token are told apart.
    let service = router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(shutdown_signal())
        .await
}

/// Resolves on Ctrl-C or, where there is such a thing, on the signal a
/// service manager stops a process with.
async fn shutdown_signal() {
    // If a handler cannot be installed, never resolve: the process then
    // stops the default way, on the signal itself.
    let interrupted = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminated = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                terminate.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminated = std::future::pending::<()>();

    tokio::select! {
        () = interrupted => {}
        () = terminated => {}
    }
    info!("shutting down");
}
