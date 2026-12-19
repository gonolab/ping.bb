//! The ping.bb probe.
//!
//! `run` connects to the API and runs the measurements it hands out. `ping`,
//! `traceroute`, `mtr`, `dns` and `http` run a single measurement from the
//! command line, without an API.

#[cfg(not(unix))]
compile_error!("pingbb-probe currently supports Unix-like systems only");

// First, for its macros.
#[macro_use]
mod output;

mod admission;
mod agent;
mod dns;
mod dns_trace;
mod http;
mod icmp;
mod measure;
mod mtr;
mod ping;
mod socket;
mod target;
mod throttle;
mod tls;
mod tracer;
mod traceroute;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use pingbb_proto::dns::{DnsOptions, DnsProtocol, DnsRecord, DnsResult, QueryType};
use pingbb_proto::http::{HttpMethod, HttpOptions, HttpProtocol, HttpResult, HttpVersion};
use pingbb_proto::mtr::{self as mtr_proto, MtrHop, MtrOptions, MtrResult};
use pingbb_proto::ping::{self as proto, IpVersion, PacketOutcome, PingOptions, PingResult};
use pingbb_proto::traceroute::{
    self as trace, HopProbe, TraceProtocol, TracerouteOptions, TracerouteResult,
};

use pingbb_proto::wire::MAX_PROBE_ADDRESSES;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use crate::admission::Admission;
use crate::agent::AgentConfig;
use crate::target::TargetPolicy;

#[derive(Parser)]
#[command(name = "pingbb-probe", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Connect to the API and run the measurements it hands out
    Run(RunArgs),
    /// Send ICMP echo requests to a target and report each reply
    Ping(PingArgs),
    /// Show the routers on the path to a target
    Traceroute(TracerouteArgs),
    /// Probe the path to a target several times and report loss and delay
    /// at every hop
    Mtr(MtrArgs),
    /// Ask a resolver for the DNS records of a name
    Dns(DnsArgs),
    /// Make an HTTP request and report the response and its timings
    Http(HttpArgs),
}

#[derive(Args)]
struct RunArgs {
    /// Base URL of the API, starting with wss:// (TLS) or ws://
    #[arg(long, value_name = "URL", default_value = "ws://127.0.0.1:8080")]
    api: String,

    /// File holding this probe's token. Without it the token is read from
    /// the PINGBB_PROBE_TOKEN environment variable. With neither, or with
    /// an empty file, the probe connects without a token, which an API
    /// that takes probes from anyone accepts
    #[arg(long, value_name = "FILE")]
    token_file: Option<PathBuf>,

    /// PEM file of certificates to trust for wss:// instead of the built-in
    /// public roots, for an API behind a private certificate authority
    #[arg(long, value_name = "FILE")]
    ca_file: Option<PathBuf>,

    /// Send the token over ws:// to a host other than this machine (only on
    /// a network you trust: anyone on the path can read the token)
    #[arg(long)]
    allow_plaintext: bool,

    /// Allow private and reserved targets (local development only)
    #[arg(long)]
    allow_private: bool,

    /// An address of this machine that none of its interfaces has: the
    /// public address a router in front of it holds, as on most cloud
    /// machines. The probe does not measure its own addresses and keeps
    /// the routers next to them out of its results; this one it has to be
    /// told, and it tells the API. May be given up to 8 times
    #[arg(long = "own-address", value_name = "ADDRESS")]
    own_addresses: Vec<IpAddr>,
}

#[derive(Args)]
struct PingArgs {
    /// Hostname or IP address to ping
    target: String,

    /// Number of packets to send
    #[arg(short = 'c', long, default_value_t = proto::DEFAULT_PACKETS)]
    packets: u16,

    /// Time between packets
    #[arg(short, long, value_name = "MS", default_value_t = proto::DEFAULT_INTERVAL_MS)]
    interval: u64,

    /// How long to wait for each reply
    #[arg(short = 'W', long, value_name = "MS", default_value_t = proto::DEFAULT_TIMEOUT_MS)]
    timeout: u64,

    /// Payload bytes per packet, not counting the 8-byte ICMP header
    #[arg(short, long, value_name = "BYTES", default_value_t = proto::DEFAULT_PAYLOAD_SIZE)]
    size: u16,

    /// TTL (hop limit) of outgoing packets
    #[arg(short, long, default_value_t = proto::DEFAULT_TTL)]
    ttl: u8,

    /// Use IPv4 only
    #[arg(short = '4', long, conflicts_with = "ipv6")]
    ipv4: bool,

    /// Use IPv6 only
    #[arg(short = '6', long)]
    ipv6: bool,

    /// Print the result as JSON
    #[arg(long)]
    json: bool,

    /// Allow private and reserved targets (local development only)
    #[arg(long)]
    allow_private: bool,
}

#[derive(Args)]
struct TracerouteArgs {
    /// Hostname or IP address to trace the path to
    target: String,

    /// Stop at this TTL even if the target has not answered
    #[arg(short, long, value_name = "HOPS", default_value_t = trace::MAX_HOPS)]
    max_hops: u8,

    /// Packets to send per hop
    #[arg(short, long, default_value_t = trace::DEFAULT_QUERIES)]
    queries: u8,

    /// How long to wait for the answers of one hop
    #[arg(short = 'W', long, value_name = "MS", default_value_t = trace::DEFAULT_TIMEOUT_MS)]
    timeout: u64,

    /// Use IPv4 only
    #[arg(short = '4', long, conflicts_with = "ipv6")]
    ipv4: bool,

    /// Use IPv6 only
    #[arg(short = '6', long)]
    ipv6: bool,

    /// Send UDP datagrams, to port 33434, instead of ICMP echo requests
    #[arg(short = 'U', long, conflicts_with = "tcp")]
    udp: bool,

    /// Send TCP connection attempts instead of ICMP echo requests
    #[arg(short = 'T', long)]
    tcp: bool,

    /// Port to connect to with --tcp (default 80)
    #[arg(short, long, value_name = "PORT", requires = "tcp")]
    port: Option<u16>,

    /// Print the result as JSON
    #[arg(long)]
    json: bool,

    /// Allow private and reserved targets, and name the private routers on
    /// the path (local development only)
    #[arg(long)]
    allow_private: bool,
}

#[derive(Args)]
struct MtrArgs {
    /// Hostname or IP address to probe the path to
    target: String,

    /// Packets to send to every hop, one per second
    #[arg(short = 'c', long, default_value_t = mtr_proto::DEFAULT_PACKETS)]
    packets: u8,

    /// Do not probe hops beyond this TTL even if the target has not answered
    #[arg(short, long, value_name = "HOPS", default_value_t = trace::MAX_HOPS)]
    max_hops: u8,

    /// How long to wait for the answers of one round
    #[arg(
        short = 'W',
        long,
        value_name = "MS",
        default_value_t = mtr_proto::DEFAULT_TIMEOUT_MS
    )]
    timeout: u64,

    /// Use IPv4 only
    #[arg(short = '4', long, conflicts_with = "ipv6")]
    ipv4: bool,

    /// Use IPv6 only
    #[arg(short = '6', long)]
    ipv6: bool,

    /// Send UDP datagrams, to port 33434, instead of ICMP echo requests
    #[arg(short = 'U', long, conflicts_with = "tcp")]
    udp: bool,

    /// Send TCP connection attempts instead of ICMP echo requests
    #[arg(short = 'T', long)]
    tcp: bool,

    /// Port to connect to with --tcp (default 80)
    #[arg(short, long, value_name = "PORT", requires = "tcp")]
    port: Option<u16>,

    /// Print the result as JSON
    #[arg(long)]
    json: bool,

    /// Allow private and reserved targets, and name the private routers on
    /// the path (local development only)
    #[arg(long)]
    allow_private: bool,
}

#[derive(Args)]
struct DnsArgs {
    /// Name to look up; with '-t PTR' also an IP address
    target: String,

    /// Record type to ask for: A, AAAA, CAA, CNAME, DNSKEY, DS, HTTPS, MX,
    /// NS, NSEC, NSEC3PARAM, PTR, RRSIG, SOA, SRV, SVCB or TXT
    #[arg(short = 't', long = "type", value_name = "TYPE", default_value_t = QueryType::A)]
    query_type: QueryType,

    /// Hostname or IP address of the resolver to ask instead of the system's
    #[arg(short, long, value_name = "HOST")]
    resolver: Option<String>,

    /// Port the resolver named with --resolver listens on, if not 53
    #[arg(short, long, value_name = "PORT", requires = "resolver")]
    port: Option<u16>,

    /// Ask over TCP instead of UDP
    #[arg(long)]
    tcp: bool,

    /// Ask for the DNSSEC records that go with the answer, such as its
    /// signatures
    #[arg(long)]
    dnssec: bool,

    /// Follow the delegations from a root server to the answer instead of
    /// asking a resolver, and show every server on the way
    #[arg(long, conflicts_with = "resolver")]
    trace: bool,

    /// How long to wait for the answer; with --trace, for each one
    #[arg(
        short = 'W',
        long,
        value_name = "MS",
        default_value_t = pingbb_proto::dns::DEFAULT_TIMEOUT_MS
    )]
    timeout: u64,

    /// Reach a resolver given by hostname over IPv4 only
    #[arg(short = '4', long, conflicts_with = "ipv6")]
    ipv4: bool,

    /// Reach a resolver given by hostname over IPv6 only
    #[arg(short = '6', long)]
    ipv6: bool,

    /// Print the result as JSON
    #[arg(long)]
    json: bool,

    /// Allow private resolvers, reverse lookups of private addresses and
    /// private addresses in answers (local development only)
    #[arg(long)]
    allow_private: bool,
}

#[derive(Args)]
struct HttpArgs {
    /// URL to request, such as https://ping.bb/status, or just a hostname or
    /// IP address, which is asked for '/' over https
    url: String,

    /// Request method: HEAD, GET or OPTIONS
    #[arg(short = 'X', long, value_name = "METHOD", default_value = "HEAD", value_parser = parse_method)]
    method: HttpMethod,

    /// Name to ask the server for, in the Host header and the TLS handshake,
    /// instead of the one in the URL
    #[arg(long, value_name = "NAME")]
    host: Option<String>,

    /// Speak HTTP/1.1 even if the server prefers HTTP/2
    #[arg(long = "http1.1", conflicts_with = "http2")]
    http1: bool,

    /// Speak HTTP/2, and fail if the server does not
    #[arg(long)]
    http2: bool,

    /// How long the whole request may take
    #[arg(
        short = 'W',
        long,
        value_name = "MS",
        default_value_t = pingbb_proto::http::DEFAULT_TIMEOUT_MS
    )]
    timeout: u64,

    /// Use IPv4 only
    #[arg(short = '4', long, conflicts_with = "ipv6")]
    ipv4: bool,

    /// Use IPv6 only
    #[arg(short = '6', long)]
    ipv6: bool,

    /// Print the result as JSON
    #[arg(long)]
    json: bool,

    /// Allow private and reserved targets (local development only)
    #[arg(long)]
    allow_private: bool,
}

fn parse_method(method: &str) -> Result<HttpMethod, String> {
    [HttpMethod::Head, HttpMethod::Get, HttpMethod::Options]
        .into_iter()
        .find(|known| known.as_str().eq_ignore_ascii_case(method))
        .ok_or_else(|| "expected HEAD, GET or OPTIONS".to_owned())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let command = Cli::parse().command;
    if !matches!(command, Command::Run(_)) {
        // Rust ignores SIGPIPE, which turns `pingbb-probe ... | head` into a
        // panic on the first line nobody reads. A command that prints one
        // result should end quietly there, like any other filter. The agent
        // keeps the default: its output is a log, and losing the reader of
        // a log is no reason to stop measuring.
        //
        // SAFETY: this only resets a signal to its default action, before
        // anything else in the process could depend on it.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    match command {
        Command::Run(args) => run_agent(args).await,
        Command::Ping(args) => run_ping(args).await,
        Command::Traceroute(args) => run_traceroute(args).await,
        Command::Mtr(args) => run_mtr(args).await,
        Command::Dns(args) => run_dns(args).await,
        Command::Http(args) => run_http(args).await,
    }
}

fn ip_version(ipv4: bool, ipv6: bool) -> Option<IpVersion> {
    match (ipv4, ipv6) {
        (true, _) => Some(IpVersion::V4),
        (_, true) => Some(IpVersion::V6),
        _ => None,
    }
}

fn target_policy(allow_private: bool) -> TargetPolicy {
    if allow_private {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    }
}

/// The name of the environment variable that can hold the probe's token.
const TOKEN_VARIABLE: &str = "PINGBB_PROBE_TOKEN";

async fn run_agent(args: RunArgs) -> ExitCode {
    let config = match agent_config(&args) {
        Ok(config) => config,
        Err(problem) => {
            log!("pingbb-probe: {problem}");
            return ExitCode::from(2);
        }
    };
    let (stop, stopping) = watch::channel(false);
    tokio::spawn(async move {
        stop_signal().await;
        // Fails only once the agent is gone, which is what was asked for.
        let _ = stop.send(true);
    });
    agent::run(config, stopping).await;
    ExitCode::SUCCESS
}

/// Resolves on Ctrl-C or on the signal a service manager stops a process
/// with.
async fn stop_signal() {
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(error) => {
            log!("pingbb-probe: cannot wait for the stop signal: {error}");
            return std::future::pending().await;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

fn agent_config(args: &RunArgs) -> Result<AgentConfig, String> {
    if args.own_addresses.len() > MAX_PROBE_ADDRESSES {
        return Err(format!(
            "--own-address was given {} times, and the API takes {MAX_PROBE_ADDRESSES} at most",
            args.own_addresses.len()
        ));
    }
    target::declare_own(&args.own_addresses);
    let token = read_token(args.token_file.as_deref())?;
    let tls = tls::client_config(args.ca_file.as_deref()).map_err(|error| error.to_string())?;
    AgentConfig::new(
        &args.api,
        token.as_deref(),
        args.allow_plaintext,
        tls,
        target_policy(args.allow_private),
    )
    .map_err(|error| error.to_string())
}

/// Reads the token from the file if one is given, else from the environment.
/// There is deliberately no command-line option for the token itself: other
/// users of the machine can see a process's arguments.
///
/// An empty file, or an empty variable, is no token: the probe then
/// connects as a stranger, to an API that takes such probes. That lets a
/// service be installed the same way with a token and without.
fn read_token(file: Option<&Path>) -> Result<Option<String>, String> {
    let token = match file {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read the token from {}: {error}", path.display()))?,
        None => match std::env::var(TOKEN_VARIABLE) {
            Ok(token) => token,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("{TOKEN_VARIABLE} is not valid UTF-8"));
            }
        },
    };
    let token = token.trim();
    Ok((!token.is_empty()).then(|| token.to_owned()))
}

/// Exits with 0 if any reply arrived, 1 if none did, and 2 if the measurement
/// could not run, matching `ping`.
async fn run_ping(args: PingArgs) -> ExitCode {
    let options = PingOptions {
        target: args.target,
        packets: args.packets,
        interval_ms: args.interval,
        timeout_ms: args.timeout,
        payload_size: args.size,
        ttl: args.ttl,
        ip_version: ip_version(args.ipv4, args.ipv6),
    };
    let policy = target_policy(args.allow_private);

    let result = match ping::measure(&options, policy, &Admission::unrestricted()).await {
        Ok(result) => result,
        Err(error) => {
            log!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json = serde_json::to_string_pretty(&result).expect("a ping result is valid JSON");
        say!("{json}");
    } else {
        print_report(&result, &options);
    }

    if result.stats.received > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn print_report(result: &PingResult, options: &PingOptions) {
    let address = result.resolved_address;
    say!(
        "PING {} ({address}): {} data bytes",
        result.target,
        options.payload_size
    );

    for packet in &result.packets {
        let seq = packet.seq;
        match &packet.outcome {
            PacketOutcome::Reply { rtt_ms, ttl, bytes } => {
                let ttl = ttl.map(|ttl| format!(" ttl={ttl}")).unwrap_or_default();
                say!("{bytes} bytes from {address}: icmp_seq={seq}{ttl} time={rtt_ms:.3} ms");
            }
            PacketOutcome::Timeout => say!("Request timeout for icmp_seq {seq}"),
            PacketOutcome::Unreachable { from, code } => {
                let from = router_name(*from);
                say!("From {from}: icmp_seq={seq} Destination unreachable (code {code})");
            }
            PacketOutcome::TimeExceeded { from } => {
                let from = router_name(*from);
                say!("From {from}: icmp_seq={seq} Time to live exceeded");
            }
        }
    }

    let stats = &result.stats;
    say!("\n--- {} ping statistics ---", result.target);
    say!(
        "{} packets transmitted, {} received, {}% packet loss",
        stats.sent,
        stats.received,
        stats.loss_percent
    );
    if let Some(rtt) = &stats.rtt {
        say!(
            "round-trip min/avg/max/mdev = {:.3}/{:.3}/{:.3}/{:.3} ms",
            rtt.min_ms,
            rtt.avg_ms,
            rtt.max_ms,
            rtt.mdev_ms
        );
    }
}

/// How a router is shown: by address, unless the probe withholds it.
fn router_name(address: Option<IpAddr>) -> String {
    address.map_or_else(|| "(private)".to_owned(), |address| address.to_string())
}

/// Exits with 0 if the target answered, 1 if the trace ended without
/// reaching it, and 2 if the measurement could not run.
async fn run_traceroute(args: TracerouteArgs) -> ExitCode {
    let options = TracerouteOptions {
        target: args.target,
        max_hops: args.max_hops,
        queries: args.queries,
        timeout_ms: args.timeout,
        ip_version: ip_version(args.ipv4, args.ipv6),
        protocol: trace_protocol(args.udp, args.tcp),
        port: args.port,
    };
    let policy = target_policy(args.allow_private);

    let result = match traceroute::measure(&options, policy, &Admission::unrestricted()).await {
        Ok(result) => result,
        Err(error) => {
            log!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json =
            serde_json::to_string_pretty(&result).expect("a traceroute result is valid JSON");
        say!("{json}");
    } else {
        print_trace(&result, &options);
    }

    if result.reached {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// The kind of packet the `--udp` and `--tcp` flags ask for.
fn trace_protocol(udp: bool, tcp: bool) -> TraceProtocol {
    match (udp, tcp) {
        (true, _) => TraceProtocol::Udp,
        (_, true) => TraceProtocol::Tcp,
        _ => TraceProtocol::Icmp,
    }
}

/// Names the packets a traceroute or an MTR sends: "ICMP packets" or "TCP
/// packets to port 443".
fn packets_name(protocol: TraceProtocol, port: Option<u16>) -> String {
    let name = protocol.as_str().to_uppercase();
    match port.or(protocol.default_port()) {
        Some(port) => format!("{name} packets to port {port}"),
        None => format!("{name} packets"),
    }
}

/// Prints one line per hop in the style of `traceroute`: the router's address
/// is named once and again whenever a packet was answered by another one.
fn print_trace(result: &TracerouteResult, options: &TracerouteOptions) {
    say!(
        "traceroute to {} ({}), {} hops max, {}",
        result.target,
        result.resolved_address,
        options.max_hops,
        packets_name(options.protocol, options.port)
    );

    for hop in &result.hops {
        let mut line = format!("{:2} ", hop.ttl);
        // `None` until a router was named; `Some(None)` after a private one.
        let mut named: Option<Option<IpAddr>> = None;
        for probe in &hop.probes {
            let (from, hostname, rtt_ms, note) = match probe {
                HopProbe::Timeout => {
                    line.push_str(" *");
                    continue;
                }
                HopProbe::Reply {
                    from,
                    hostname,
                    rtt_ms,
                } => (*from, hostname, *rtt_ms, String::new()),
                HopProbe::Unreachable {
                    from,
                    hostname,
                    rtt_ms,
                    code,
                } => (*from, hostname, *rtt_ms, format!(" !{code}")),
            };
            if named != Some(from) {
                match hostname {
                    Some(hostname) => {
                        line.push_str(&format!(" {hostname} ({})", router_name(from)))
                    }
                    None => line.push_str(&format!(" {}", router_name(from))),
                }
                named = Some(from);
            }
            line.push_str(&format!("  {rtt_ms:.3} ms{note}"));
        }
        say!("{line}");
    }
}

/// Exits with 0 if the target answered, 1 if it did not, and 2 if the
/// measurement could not run.
async fn run_mtr(args: MtrArgs) -> ExitCode {
    let options = MtrOptions {
        target: args.target,
        packets: args.packets,
        max_hops: args.max_hops,
        timeout_ms: args.timeout,
        ip_version: ip_version(args.ipv4, args.ipv6),
        protocol: trace_protocol(args.udp, args.tcp),
        port: args.port,
    };
    let policy = target_policy(args.allow_private);

    let result = match mtr::measure(&options, policy, &Admission::unrestricted()).await {
        Ok(result) => result,
        Err(error) => {
            log!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json = serde_json::to_string_pretty(&result).expect("an MTR result is valid JSON");
        say!("{json}");
    } else {
        print_mtr_report(&result, &options);
    }

    if result.reached {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Prints one line per hop in the style of `mtr --report`, and one more for
/// every further router that answered at the same hop.
fn print_mtr_report(result: &MtrResult, options: &MtrOptions) {
    say!(
        "mtr to {} ({}), {} packets per hop, {}",
        result.target,
        result.resolved_address,
        options.packets,
        packets_name(options.protocol, options.port)
    );

    let labels: Vec<Vec<String>> = result.hops.iter().map(host_labels).collect();
    let width = labels
        .iter()
        .flatten()
        .map(|label| label.chars().count())
        .max()
        .unwrap_or(0)
        .max("Host".len());

    say!(
        "    {:width$}  {:>6}  {:>3}  {:>8}  {:>8}  {:>8}  {:>8}  {:>7}",
        "Host",
        "Loss%",
        "Snt",
        "Last",
        "Avg",
        "Best",
        "Wrst",
        "StDev"
    );
    for (hop, labels) in result.hops.iter().zip(&labels) {
        let stats = &hop.stats;
        let mut line = format!(
            "{:2}. {:width$}  {:5.1}%  {:3}",
            hop.ttl, labels[0], stats.loss_percent, stats.sent
        );
        if let Some(rtt) = &stats.rtt {
            let last = hop.rtts_ms.iter().rev().flatten().next().copied();
            line.push_str(&format!(
                "  {:8.1}  {:8.1}  {:8.1}  {:8.1}  {:7.1}",
                last.unwrap_or(rtt.avg_ms),
                rtt.avg_ms,
                rtt.min_ms,
                rtt.max_ms,
                rtt.mdev_ms
            ));
        }
        say!("{}", line.trim_end());
        for label in &labels[1..] {
            say!("    {label}");
        }
    }
}

/// How the routers of a hop are named in a report; always at least one line.
fn host_labels(hop: &MtrHop) -> Vec<String> {
    if hop.stats.received == 0 {
        return vec!["???".to_owned()];
    }
    if hop.hosts.is_empty() {
        return vec![router_name(None)];
    }
    hop.hosts
        .iter()
        .map(|host| match &host.hostname {
            Some(hostname) => format!("{hostname} ({})", host.address),
            None => host.address.to_string(),
        })
        .collect()
}

/// Exits with 0 if the resolver answered with at least one record, 1 if it
/// answered without any (or with an error code), and 2 if the measurement
/// could not run.
async fn run_dns(args: DnsArgs) -> ExitCode {
    let options = DnsOptions {
        target: args.target,
        query_type: args.query_type,
        resolver: args.resolver,
        port: args.port,
        protocol: if args.tcp {
            DnsProtocol::Tcp
        } else {
            DnsProtocol::Udp
        },
        dnssec: args.dnssec,
        trace: args.trace,
        timeout_ms: args.timeout,
        ip_version: ip_version(args.ipv4, args.ipv6),
    };
    let policy = target_policy(args.allow_private);

    let result = match dns::measure(&options, policy, &Admission::unrestricted()).await {
        Ok(result) => result,
        Err(error) => {
            log!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json = serde_json::to_string_pretty(&result).expect("a DNS result is valid JSON");
        say!("{json}");
    } else {
        print_answer(&result);
    }

    if result.rcode == "NOERROR" && !result.answers.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Prints the servers a trace asked, each with the zone it was asked for
/// and, unless it is the last, the name servers it referred to.
fn print_trace_steps(result: &DnsResult) {
    for (index, step) in result.trace.iter().enumerate() {
        let server = step.server_name.as_deref().unwrap_or("a server");
        // The last step is the answer, which is printed in full below.
        let Some(next) = result.trace.get(index + 1) else {
            say!("{:<12} {server} ({}) answers:", step.zone, step.server);
            break;
        };
        let mut referred: Vec<&str> = step
            .authority
            .iter()
            .filter(|record| record.record_type == "NS")
            .map(|record| record.value.as_str())
            .collect();
        referred.sort_unstable();
        say!(
            "{:<12} {server} ({}) in {:.3} ms: ask the servers of {}",
            step.zone,
            step.server,
            step.rtt_ms,
            next.zone
        );
        say!("{:<12} {}", "", referred.join(" "));
    }
}

fn print_answer(result: &DnsResult) {
    if !result.trace.is_empty() {
        print_trace_steps(result);
    }
    let resolver = result.resolver.map_or_else(
        || "the system resolver".to_owned(),
        |address| address.to_string(),
    );
    say!(
        "{} {} from {resolver} over {}: {} in {:.3} ms",
        result.query_name,
        result.query_type,
        result.protocol.as_str(),
        result.rcode,
        result.rtt_ms
    );
    if result.flags.truncated {
        say!("The answer was truncated; ask again with --tcp for all of it.");
    }

    print_records("ANSWER", &result.answers);
    print_records("AUTHORITY", &result.authority);
    if result.records_truncated {
        say!("\nThe response held more records than are shown.");
    }
}

fn print_records(section: &str, records: &[DnsRecord]) {
    if records.is_empty() {
        return;
    }
    say!("\n{section}");
    for record in records {
        let cut = if record.truncated {
            "... (cut short)"
        } else {
            ""
        };
        say!(
            "{}\t{}\t{}\t{}{cut}",
            record.name,
            record.ttl,
            record.record_type,
            record.value
        );
    }
}

/// Splits what was given on the command line into the options of an HTTP
/// measurement: `[http://|https://]host[:port][/path]`. The scheme defaults
/// to https and the path to `/`. An IPv6 address needs brackets to carry a
/// port; a fragment is not sent to servers and is dropped.
fn http_options_from_url(url: &str) -> Result<HttpOptions, String> {
    let (protocol, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (HttpProtocol::Https, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (HttpProtocol::Http, rest)
    } else if url.contains("://") {
        return Err("only http:// and https:// URLs are supported".to_owned());
    } else {
        (HttpProtocol::Https, url)
    };

    let rest = rest.split('#').next().unwrap_or_default();
    let (authority, path) = match rest.find(['/', '?']) {
        Some(at) if rest[at..].starts_with('?') => (&rest[..at], format!("/{}", &rest[at..])),
        Some(at) => (&rest[..at], rest[at..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.contains('@') {
        return Err("a URL with a user name or password is not supported".to_owned());
    }

    let bad_port = || "the port must be a number between 1 and 65535".to_owned();
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or("the IPv6 address is missing its closing bracket")?;
        match after.strip_prefix(':') {
            Some(port) => (host, Some(port.parse::<u16>().map_err(|_| bad_port())?)),
            None if after.is_empty() => (host, None),
            None => return Err("unexpected text after the IPv6 address".to_owned()),
        }
    } else if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        // A bare IPv6 address: its colons are not a port separator.
        (authority, None)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port.parse::<u16>().map_err(|_| bad_port())?)),
            None => (authority, None),
        }
    };

    Ok(HttpOptions {
        target: host.to_owned(),
        protocol,
        port,
        path,
        ..HttpOptions::default()
    })
}

/// Exits with 0 if the server answered with a status below 400, 1 if it
/// answered with an error status or its certificate did not verify, and 2 if
/// the measurement could not run.
async fn run_http(args: HttpArgs) -> ExitCode {
    let mut options = match http_options_from_url(&args.url) {
        Ok(options) => options,
        Err(problem) => {
            log!("pingbb-probe: {problem}");
            return ExitCode::from(2);
        }
    };
    options.method = args.method;
    options.host = args.host;
    options.http_version = match (args.http1, args.http2) {
        (true, _) => HttpVersion::Http1,
        (_, true) => HttpVersion::Http2,
        _ => HttpVersion::Auto,
    };
    options.timeout_ms = args.timeout;
    options.ip_version = ip_version(args.ipv4, args.ipv6);
    let policy = target_policy(args.allow_private);

    let result = match http::measure(
        &options,
        policy,
        &Admission::unrestricted(),
        &http::user_agent(None),
    )
    .await
    {
        Ok(result) => result,
        Err(error) => {
            log!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json = serde_json::to_string_pretty(&result).expect("an HTTP result is valid JSON");
        say!("{json}");
    } else {
        print_response(options.method, &result);
    }

    let trusted = result.tls.as_ref().is_none_or(|tls| tls.verified);
    if result.status < 400 && trusted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn print_response(method: HttpMethod, result: &HttpResult) {
    say!(
        "{} {} ({})",
        method.as_str(),
        result.url,
        result.resolved_address
    );

    if let Some(tls) = &result.tls {
        let verdict = match &tls.error {
            None => "certificate verified".to_owned(),
            Some(error) => format!("certificate NOT verified: {}", printable(error)),
        };
        say!("{} {}, {verdict}", tls.version, tls.cipher_suite);
        if let Some(certificate) = &tls.certificate {
            say!(
                "certificate: {}, issued by {}, valid {} to {}",
                printable(&certificate.subject),
                printable(&certificate.issuer),
                certificate.not_before,
                certificate.not_after
            );
        }
    }

    say!("\nHTTP/{} {}", result.http_version, result.status);
    for header in &result.headers {
        say!("{}: {}", header.name, printable(&header.value));
    }
    if result.headers_truncated {
        say!("(more headers were left out)");
    }

    if !result.body.is_empty() {
        say!("\n{}", printable(&result.body).trim_end());
        if result.body_truncated {
            say!("(the body continues; only its start is downloaded)");
        }
    }

    let timings = &result.timings;
    let tls = timings
        .tls_ms
        .map(|tls_ms| format!("  tls {tls_ms:.1} ms"))
        .unwrap_or_default();
    say!(
        "\ndns {:.1} ms  tcp {:.1} ms{tls}  first byte {:.1} ms  download {:.1} ms  total {:.1} ms",
        timings.dns_ms,
        timings.tcp_ms,
        timings.first_byte_ms,
        timings.download_ms,
        timings.total_ms
    );
}

/// Text from a server, made safe to print: control characters other than
/// line breaks and tabs could otherwise rewrite the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_is_split_into_http_options() {
        let options = http_options_from_url("https://ping.bb").unwrap();
        assert_eq!(options, HttpOptions::new("ping.bb"));

        let options = http_options_from_url("ping.bb").unwrap();
        assert_eq!(options, HttpOptions::new("ping.bb"));

        let options = http_options_from_url("http://ping.bb:8080/a/b?c=d#top").unwrap();
        assert_eq!(options.protocol, HttpProtocol::Http);
        assert_eq!(options.target, "ping.bb");
        assert_eq!(options.port, Some(8080));
        assert_eq!(options.path, "/a/b?c=d");

        let options = http_options_from_url("https://ping.bb?c=d").unwrap();
        assert_eq!(options.target, "ping.bb");
        assert_eq!(options.path, "/?c=d");

        let options = http_options_from_url("1.1.1.1:8443/x").unwrap();
        assert_eq!(options.target, "1.1.1.1");
        assert_eq!(options.port, Some(8443));
        assert_eq!(options.path, "/x");
    }

    #[test]
    fn ipv6_addresses_in_urls_are_understood() {
        let options = http_options_from_url("http://[2606:4700:4700::1111]:8080/").unwrap();
        assert_eq!(options.target, "2606:4700:4700::1111");
        assert_eq!(options.port, Some(8080));

        let options = http_options_from_url("https://[2606:4700:4700::1111]/x").unwrap();
        assert_eq!(options.target, "2606:4700:4700::1111");
        assert_eq!(options.port, None);
        assert_eq!(options.path, "/x");

        let options = http_options_from_url("2606:4700:4700::1111").unwrap();
        assert_eq!(options.target, "2606:4700:4700::1111");
        assert_eq!(options.port, None);
    }

    #[test]
    fn urls_that_cannot_be_requested_are_refused() {
        for url in [
            "ftp://ping.bb/",
            "https://user:secret@ping.bb/",
            "https://ping.bb:0x50/",
            "https://ping.bb:99999/",
            "https://[::1/",
            "https://[::1]x/",
        ] {
            assert!(http_options_from_url(url).is_err(), "{url}");
        }
        // Left for the options' own validation to refuse.
        assert!(
            http_options_from_url("https:///path")
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn methods_are_read_without_regard_to_case() {
        assert_eq!(parse_method("get"), Ok(HttpMethod::Get));
        assert_eq!(parse_method("HEAD"), Ok(HttpMethod::Head));
        assert!(parse_method("POST").is_err());
    }

    #[test]
    fn control_characters_from_a_server_are_not_printed() {
        assert_eq!(
            printable("a\u{1b}[2Jb\r\n\tc"),
            "a\u{fffd}[2Jb\u{fffd}\n\tc"
        );
    }

    #[test]
    fn an_empty_token_file_means_no_token() {
        let path = std::env::temp_dir().join(format!("pingbb-token-{}", fastrand::u64(..)));

        std::fs::write(&path, " \n").unwrap();
        assert_eq!(read_token(Some(&path)), Ok(None));
        std::fs::write(&path, "  secret-0123456789\n").unwrap();
        assert_eq!(
            read_token(Some(&path)),
            Ok(Some("secret-0123456789".to_owned()))
        );
        std::fs::remove_file(&path).unwrap();
        // A file that was asked for and is not there is a mistake, not a
        // probe without a token.
        assert!(read_token(Some(&path)).is_err());
    }
}
