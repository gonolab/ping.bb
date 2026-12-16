//! The ping measurement: send ICMP echo requests, match the answers.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use pingbb_proto::ping::{
    OptionsError, PacketOutcome, PingOptions, PingPacket, PingResult, PingStats,
};
use tokio::time::{Instant, MissedTickBehavior};

use crate::icmp::{self, Family, Kind};
use crate::socket::IcmpSocket;
use crate::target::{self, TargetError, TargetPolicy};

/// Large enough for the biggest reply we can provoke plus its IP header.
const RECEIVE_BUFFER_LEN: usize = 2048;

#[derive(Debug, thiserror::Error)]
pub enum MeasureError {
    #[error("invalid options: {0}")]
    Options(#[from] OptionsError),
    #[error(transparent)]
    Target(#[from] TargetError),
    #[error("ICMP socket: {0}")]
    Socket(#[from] io::Error),
}

/// Runs a complete ping measurement: validate, resolve, ping, summarise.
pub async fn measure(
    options: &PingOptions,
    policy: TargetPolicy,
) -> Result<PingResult, MeasureError> {
    options.validate()?;
    let address = target::resolve(&options.target, options.ip_version, policy).await?;
    let packets = ping(address, options).await?;

    Ok(PingResult {
        target: options.target.clone(),
        resolved_address: address,
        stats: PingStats::from_packets(&packets),
        packets,
    })
}

/// Sends `options.packets` echo requests to `address` at a fixed interval and
/// returns the outcome of each, ordered by sequence number.
async fn ping(address: IpAddr, options: &PingOptions) -> io::Result<Vec<PingPacket>> {
    let family = Family::of(address);
    let socket = IcmpSocket::open(family)?;
    socket.set_ttl(options.ttl)?;

    let id = next_identifier();
    let payload: Vec<u8> = (0..options.payload_size).map(|i| i as u8).collect();
    let count = usize::from(options.packets);
    let timeout = Duration::from_millis(options.timeout_ms);

    // Indexed by sequence number.
    let mut sent_at: Vec<Option<Instant>> = vec![None; count];
    let mut outcomes: Vec<Option<PacketOutcome>> = vec![None; count];
    let mut next_seq = 0;

    let mut ticker = tokio::time::interval(Duration::from_millis(options.interval_ms));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut buffer = [0u8; RECEIVE_BUFFER_LEN];

    loop {
        let all_sent = next_seq == count;
        if all_sent && outcomes.iter().all(Option::is_some) {
            break;
        }
        // When the oldest unanswered packet times out.
        let deadline = sent_at
            .iter()
            .zip(&outcomes)
            .filter_map(|(sent, outcome)| sent.filter(|_| outcome.is_none()))
            .min()
            .map(|sent| sent + timeout);

        tokio::select! {
            _ = ticker.tick(), if !all_sent => {
                let packet = icmp::encode_echo_request(family, id, next_seq as u16, &payload);
                sent_at[next_seq] = Some(Instant::now());
                next_seq += 1;
                socket.send_to(&packet, address).await?;
            }

            received = socket.recv(&mut buffer) => {
                let received = received?;
                let now = Instant::now();
                let Some(message) = icmp::decode(family, &buffer[..received.len]) else {
                    continue;
                };
                if socket.preserves_identifier() && message.id != id {
                    continue;
                }
                let seq = usize::from(message.seq);
                let Some(sent) = sent_at.get(seq).copied().flatten() else {
                    continue;
                };
                // Duplicates and replies that arrive after the timeout are dropped.
                if outcomes[seq].is_some() {
                    continue;
                }
                // The kernel reports a sender for every ICMP datagram; the
                // fallback only covers an address family we cannot parse.
                let from = received.source.unwrap_or(address);
                outcomes[seq] = Some(match message.kind {
                    Kind::EchoReply => PacketOutcome::Reply {
                        rtt_ms: millis(now - sent),
                        ttl: message.ttl.or(received.hop_limit),
                        bytes: message.len,
                    },
                    Kind::Unreachable { code } => PacketOutcome::Unreachable { from, code },
                    Kind::TimeExceeded => PacketOutcome::TimeExceeded { from },
                });
            }

            // The future is built even while the branch is disabled, hence the
            // fallback instead of an unwrap.
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)),
                if deadline.is_some() =>
            {
                let now = Instant::now();
                for (sent, outcome) in sent_at.iter().zip(&mut outcomes) {
                    if outcome.is_none() && sent.is_some_and(|sent| now >= sent + timeout) {
                        *outcome = Some(PacketOutcome::Timeout);
                    }
                }
            }
        }
    }

    Ok(outcomes
        .into_iter()
        .zip(0u16..)
        .map(|(outcome, seq)| PingPacket {
            seq,
            outcome: outcome.expect("the loop ends only once every packet has an outcome"),
        })
        .collect())
}

/// Identifiers differ between concurrent measurements in this process and are
/// offset by the process ID so separate probe processes rarely collide.
fn next_identifier() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    (std::process::id() as u16).wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Milliseconds with microsecond precision.
fn millis(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 1_000_000.0).round() / 1_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn millis_keeps_microsecond_precision() {
        assert_eq!(millis(Duration::from_micros(4_123)), 4.123);
        assert_eq!(millis(Duration::from_nanos(1_499)), 0.001);
        assert_eq!(millis(Duration::from_secs(2)), 2000.0);
    }

    #[test]
    fn identifiers_are_handed_out_in_sequence() {
        let first = next_identifier();
        assert_eq!(next_identifier(), first.wrapping_add(1));
    }
}
