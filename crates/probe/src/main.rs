//! The ping.bb probe.
//!
//! For now it runs measurements from the command line. Later the same
//! measurement functions will be driven by the API over a WebSocket.

#[cfg(not(unix))]
compile_error!("pingbb-probe currently supports Unix-like systems only");

mod icmp;
mod ping;
mod socket;
mod target;

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use pingbb_proto::ping::{self as proto, IpVersion, PacketOutcome, PingOptions, PingResult};

use crate::target::TargetPolicy;

#[derive(Parser)]
#[command(name = "pingbb-probe", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Send ICMP echo requests to a target and report each reply
    Ping(PingArgs),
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Ping(args) => run_ping(args).await,
    }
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
        ip_version: match (args.ipv4, args.ipv6) {
            (true, _) => Some(IpVersion::V4),
            (_, true) => Some(IpVersion::V6),
            _ => None,
        },
    };
    let policy = if args.allow_private {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    };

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
                println!("From {from}: icmp_seq={seq} Destination unreachable (code {code})");
            }
            PacketOutcome::TimeExceeded { from } => {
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
