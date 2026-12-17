//! The ping.bb probe.
//!
//! `run` connects to the API and runs the measurements it hands out. `ping`,
//! `traceroute` and `dns` run a single measurement from the command line,
//! without an API.

#[cfg(not(unix))]
compile_error!("pingbb-probe currently supports Unix-like systems only");

mod agent;
mod dns;
mod icmp;
mod measure;
mod ping;
mod socket;
mod target;
mod tls;
mod traceroute;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use pingbb_proto::dns::{DnsOptions, DnsProtocol, DnsRecord, DnsResult, QueryType};
use pingbb_proto::ping::{self as proto, IpVersion, PacketOutcome, PingOptions, PingResult};
use pingbb_proto::traceroute::{self as trace, HopProbe, TracerouteOptions, TracerouteResult};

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
    /// Ask a resolver for the DNS records of a name
    Dns(DnsArgs),
}

#[derive(Args)]
struct RunArgs {
    /// Base URL of the API, starting with wss:// (TLS) or ws://
    #[arg(long, value_name = "URL", default_value = "ws://127.0.0.1:8080")]
    api: String,

    /// File holding this probe's token. Without it the token is read from
    /// the PINGBB_PROBE_TOKEN environment variable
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

    /// Record type to ask for: A, AAAA, CAA, CNAME, HTTPS, MX, NS, PTR, SOA,
    /// SRV, SVCB or TXT
    #[arg(short = 't', long = "type", value_name = "TYPE", default_value_t = QueryType::A)]
    query_type: QueryType,

    /// Hostname or IP address of the resolver to ask instead of the system's
    #[arg(short, long, value_name = "HOST")]
    resolver: Option<String>,

    /// Ask over TCP instead of UDP
    #[arg(long)]
    tcp: bool,

    /// How long to wait for the answer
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Run(args) => run_agent(args).await,
        Command::Ping(args) => run_ping(args).await,
        Command::Traceroute(args) => run_traceroute(args).await,
        Command::Dns(args) => run_dns(args).await,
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
            eprintln!("pingbb-probe: {problem}");
            return ExitCode::from(2);
        }
    };
    match agent::run(config).await {}
}

fn agent_config(args: &RunArgs) -> Result<AgentConfig, String> {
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
    Ok(Some(token.trim().to_owned()))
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

    let result = match ping::measure(&options, policy).await {
        Ok(result) => result,
        Err(error) => {
            eprintln!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json = serde_json::to_string_pretty(&result).expect("a ping result is valid JSON");
        println!("{json}");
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
    println!(
        "PING {} ({address}): {} data bytes",
        result.target, options.payload_size
    );

    for packet in &result.packets {
        let seq = packet.seq;
        match &packet.outcome {
            PacketOutcome::Reply { rtt_ms, ttl, bytes } => {
                let ttl = ttl.map(|ttl| format!(" ttl={ttl}")).unwrap_or_default();
                println!("{bytes} bytes from {address}: icmp_seq={seq}{ttl} time={rtt_ms:.3} ms");
            }
            PacketOutcome::Timeout => println!("Request timeout for icmp_seq {seq}"),
            PacketOutcome::Unreachable { from, code } => {
                let from = router_name(*from);
                println!("From {from}: icmp_seq={seq} Destination unreachable (code {code})");
            }
            PacketOutcome::TimeExceeded { from } => {
                let from = router_name(*from);
                println!("From {from}: icmp_seq={seq} Time to live exceeded");
            }
        }
    }

    let stats = &result.stats;
    println!("\n--- {} ping statistics ---", result.target);
    println!(
        "{} packets transmitted, {} received, {}% packet loss",
        stats.sent, stats.received, stats.loss_percent
    );
    if let Some(rtt) = &stats.rtt {
        println!(
            "round-trip min/avg/max/mdev = {:.3}/{:.3}/{:.3}/{:.3} ms",
            rtt.min_ms, rtt.avg_ms, rtt.max_ms, rtt.mdev_ms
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
    };
    let policy = target_policy(args.allow_private);

    let result = match traceroute::measure(&options, policy).await {
        Ok(result) => result,
        Err(error) => {
            eprintln!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json =
            serde_json::to_string_pretty(&result).expect("a traceroute result is valid JSON");
        println!("{json}");
    } else {
        print_trace(&result, &options);
    }

    if result.reached {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Prints one line per hop in the style of `traceroute`: the router's address
/// is named once and again whenever a packet was answered by another one.
fn print_trace(result: &TracerouteResult, options: &TracerouteOptions) {
    println!(
        "traceroute to {} ({}), {} hops max",
        result.target, result.resolved_address, options.max_hops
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
        println!("{line}");
    }
}

/// Exits with 0 if the resolver answered with at least one record, 1 if it
/// answered without any (or with an error code), and 2 if the measurement
/// could not run.
async fn run_dns(args: DnsArgs) -> ExitCode {
    let options = DnsOptions {
        target: args.target,
        query_type: args.query_type,
        resolver: args.resolver,
        protocol: if args.tcp {
            DnsProtocol::Tcp
        } else {
            DnsProtocol::Udp
        },
        timeout_ms: args.timeout,
        ip_version: ip_version(args.ipv4, args.ipv6),
    };
    let policy = target_policy(args.allow_private);

    let result = match dns::measure(&options, policy).await {
        Ok(result) => result,
        Err(error) => {
            eprintln!("pingbb-probe: {error}");
            return ExitCode::from(2);
        }
    };

    if args.json {
        let json = serde_json::to_string_pretty(&result).expect("a DNS result is valid JSON");
        println!("{json}");
    } else {
        print_answer(&result);
    }

    if result.rcode == "NOERROR" && !result.answers.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn print_answer(result: &DnsResult) {
    let resolver = result.resolver.map_or_else(
        || "the system resolver".to_owned(),
        |address| address.to_string(),
    );
    println!(
        "{} {} from {resolver} over {}: {} in {:.3} ms",
        result.query_name,
        result.query_type,
        result.protocol.as_str(),
        result.rcode,
        result.rtt_ms
    );
    if result.flags.truncated {
        println!("The answer was truncated; ask again with --tcp for all of it.");
    }

    print_records("ANSWER", &result.answers);
    print_records("AUTHORITY", &result.authority);
}

fn print_records(section: &str, records: &[DnsRecord]) {
    if records.is_empty() {
        return;
    }
    println!("\n{section}");
    for record in records {
        println!(
            "{}\t{}\t{}\t{}",
            record.name, record.ttl, record.record_type, record.value
        );
    }
}
