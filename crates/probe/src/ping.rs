//! The ping measurement: send ICMP echo requests, match the answers.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use pingbb_proto::measurement::OptionsError;
use pingbb_proto::ping::{PacketOutcome, PingOptions, PingPacket, PingResult, PingStats};
use tokio::time::{Instant, MissedTickBehavior};

use crate::admission::Admission;
use crate::icmp::{self, Family, Kind};
use crate::measure::{MeasureError, RECEIVE_BUFFER_LEN, millis, random_identifier};
use crate::socket::IcmpSocket;
use crate::target::{self, TargetPolicy};

/// Runs a complete ping measurement: validate, resolve, ping, summarise.
pub async fn measure(
    options: &PingOptions,
    policy: TargetPolicy,
    admission: &Admission,
) -> Result<PingResult, MeasureError> {
    options.validate().map_err(OptionsError::from)?;
    let address = target::resolve(&options.target, options.ip_version, policy).await?;
    admission.admit(address)?;
    let packets = ping(address, options, policy).await?;

    Ok(PingResult {
        target: options.target.clone(),
        resolved_address: address,
        stats: PingStats::from_packets(&packets),
        packets,
    })
}

/// Sends `options.packets` echo requests to `address` at a fixed interval and
/// returns the outcome of each, ordered by sequence number.
async fn ping(
    address: IpAddr,
    options: &PingOptions,
    policy: TargetPolicy,
) -> io::Result<Vec<PingPacket>> {
    let family = Family::of(address);
    let socket = IcmpSocket::open(family)?;
    socket.set_ttl(options.ttl)?;

    let id = random_identifier();
    let own = target::own_networks();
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
                if !message.answers(address, received.source) {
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
                // With a low TTL the errors come from the routers nearest to
                // the probe, and those inside its own network stay anonymous.
                let from = received
                    .source
                    .filter(|&router| target::names_router(router, address, policy, &own));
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
