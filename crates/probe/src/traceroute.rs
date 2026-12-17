//! The traceroute measurement: echo requests with a growing TTL.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use pingbb_proto::measurement::OptionsError;
use pingbb_proto::traceroute::{Hop, HopProbe, TracerouteOptions, TracerouteResult};
use tokio::time::Instant;

use crate::admission::Admission;
use crate::dns;
use crate::icmp::{self, Family, Kind, Message};
use crate::measure::{MeasureError, RECEIVE_BUFFER_LEN, millis, next_identifier};
use crate::socket::IcmpSocket;
use crate::target::{self, TargetPolicy};

/// Enough to tell the packets apart on the wire; routers only quote the
/// first bytes of a packet anyway.
pub(crate) const PAYLOAD: [u8; 24] = [0; 24];

/// Time between two packets. Sent back to back, all but the first
/// come back measurably late (about 2 ms on the network this was tried on),
/// which would skew the round-trip times; a short gap avoids that and is
/// gentler on routers that rate-limit their ICMP answers.
pub(crate) const QUERY_GAP: Duration = Duration::from_millis(20);

/// Runs a complete traceroute measurement: validate, resolve, trace.
pub async fn measure(
    options: &TracerouteOptions,
    policy: TargetPolicy,
    admission: &Admission,
) -> Result<TracerouteResult, MeasureError> {
    options.validate().map_err(OptionsError::from)?;
    let address = target::resolve(&options.target, options.ip_version, policy).await?;
    admission.admit(address)?;
    let (mut hops, reached) = trace(address, options, policy).await?;
    let names = dns::reverse_names(&named_addresses(&hops)).await;
    name_hops(&mut hops, &names);

    Ok(TracerouteResult {
        target: options.target.clone(),
        resolved_address: address,
        reached,
        hops,
    })
}

/// Probes one TTL after the other until the target answers, a router reports
/// it unreachable, or `options.max_hops` is exhausted. Returns the hops and
/// whether the target answered.
///
/// The packets of one hop are sent in quick succession and waited for
/// together, so a silent hop costs one timeout rather than one per packet.
async fn trace(
    address: IpAddr,
    options: &TracerouteOptions,
    policy: TargetPolicy,
) -> io::Result<(Vec<Hop>, bool)> {
    let family = Family::of(address);
    let socket = IcmpSocket::open_reporting_errors(family)?;
    let id = next_identifier();
    let timeout = Duration::from_millis(options.timeout_ms);
    let mut buffer = [0u8; RECEIVE_BUFFER_LEN];

    let mut hops = Vec::new();
    let mut next_seq: u16 = 0;
    for ttl in 1..=options.max_hops {
        socket.set_ttl(ttl)?;

        let mut round = Round::new(next_seq, address, policy);
        let mut unsent = options.queries;
        let mut next_send = Instant::now();
        // Set once the round's last packet is out.
        let mut deadline = None;
        while unsent > 0 || !round.is_complete() {
            tokio::select! {
                _ = tokio::time::sleep_until(next_send), if unsent > 0 => {
                    let packet = icmp::encode_echo_request(family, id, next_seq, &PAYLOAD);
                    next_seq = next_seq.wrapping_add(1);
                    round.sent(Instant::now());
                    socket.send_to(&packet, address).await?;

                    unsent -= 1;
                    next_send += QUERY_GAP;
                    if unsent == 0 {
                        deadline = Some(Instant::now() + timeout);
                    }
                }

                received = socket.recv(&mut buffer) => {
                    let received = received?;
                    let now = Instant::now();
                    let Some(message) = icmp::decode(family, &buffer[..received.len]) else {
                        continue;
                    };
                    // A raw socket sees every ICMP message the host receives.
                    if socket.preserves_identifier() && message.id != id {
                        continue;
                    }
                    round.record(&message, received.source, now);
                }

                // The future is built even while the branch is disabled, hence
                // the fallback instead of an unwrap.
                _ = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)),
                    if deadline.is_some() => break,
            }
        }

        let (hop, end) = round.finish(ttl);
        hops.push(hop);
        match end {
            Some(End::Reached) => return Ok((hops, true)),
            Some(End::Unreachable) => return Ok((hops, false)),
            None => {}
        }
    }
    Ok((hops, false))
}

/// The distinct addresses the hops name.
fn named_addresses(hops: &[Hop]) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = hops
        .iter()
        .flat_map(|hop| &hop.probes)
        .filter_map(|probe| match probe {
            HopProbe::Reply { from, .. } | HopProbe::Unreachable { from, .. } => *from,
            HopProbe::Timeout => None,
        })
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Adds the hostname to every answer whose address has one in `names`.
fn name_hops(hops: &mut [Hop], names: &HashMap<IpAddr, String>) {
    for probe in hops.iter_mut().flat_map(|hop| &mut hop.probes) {
        if let HopProbe::Reply { from, hostname, .. }
        | HopProbe::Unreachable { from, hostname, .. } = probe
        {
            *hostname = from.and_then(|address| names.get(&address).cloned());
        }
    }
}

/// Why a trace stops before `max_hops`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// The target answered.
    Reached,
    /// A router or the target reported the target unreachable.
    Unreachable,
}

/// A run of packets that are waited for together, and what came back for
/// each: for a traceroute the packets sent with one TTL, for MTR one packet
/// for each TTL.
pub(crate) struct Round {
    /// Sequence number of the round's first packet; the others follow it.
    first_seq: u16,
    target: IpAddr,
    policy: TargetPolicy,
    sent_at: Vec<Instant>,
    outcomes: Vec<Option<HopProbe>>,
    /// For each packet, whether its answer showed the end of the path.
    ends: Vec<Option<End>>,
}

impl Round {
    pub(crate) fn new(first_seq: u16, target: IpAddr, policy: TargetPolicy) -> Self {
        Self {
            first_seq,
            target,
            policy,
            sent_at: Vec::new(),
            outcomes: Vec::new(),
            ends: Vec::new(),
        }
    }

    /// Notes that the round's next packet went out at `at`.
    pub(crate) fn sent(&mut self, at: Instant) {
        self.sent_at.push(at);
        self.outcomes.push(None);
        self.ends.push(None);
    }

    /// How many packets have been sent.
    pub(crate) fn len(&self) -> usize {
        self.outcomes.len()
    }

    fn is_complete(&self) -> bool {
        self.is_complete_up_to(self.len())
    }

    /// Whether the first `count` packets have all been answered.
    pub(crate) fn is_complete_up_to(&self, count: usize) -> bool {
        self.outcomes.iter().take(count).all(Option::is_some)
    }

    /// Why the path ends with this round, if it does. The target answering
    /// any packet counts as reached, whatever was reported for the others.
    pub(crate) fn end(&self) -> Option<End> {
        self.end_index().and_then(|index| self.ends[index])
    }

    /// The position of the first packet whose answer showed the end of the
    /// path: the first one the target answered or, if it answered none, the
    /// first one for which it was reported unreachable.
    pub(crate) fn end_index(&self) -> Option<usize> {
        let first = |end| self.ends.iter().position(|&mark| mark == Some(end));
        first(End::Reached).or_else(|| first(End::Unreachable))
    }

    /// Files an ICMP message that arrived at `now` from `source`. Answers to
    /// other rounds, which arrive after their round gave up on them, and
    /// duplicates are dropped.
    pub(crate) fn record(&mut self, message: &Message, source: Option<IpAddr>, now: Instant) {
        let index = usize::from(message.seq.wrapping_sub(self.first_seq));
        let Some(outcome) = self.outcomes.get_mut(index) else {
            return;
        };
        if outcome.is_some() {
            return;
        }
        let rtt_ms = millis(now - self.sent_at[index]);
        // Routers inside the probe's own network stay anonymous.
        let router = source.filter(|&address| target::is_visible(address, self.policy));

        *outcome = Some(match message.kind {
            Kind::TimeExceeded => HopProbe::Reply {
                from: router,
                hostname: None,
                rtt_ms,
            },
            Kind::EchoReply => {
                self.ends[index] = Some(End::Reached);
                HopProbe::Reply {
                    // The target passed the policy when it was resolved.
                    from: Some(self.target),
                    hostname: None,
                    rtt_ms,
                }
            }
            Kind::Unreachable { code } => {
                self.ends[index] = Some(End::Unreachable);
                HopProbe::Unreachable {
                    from: router,
                    hostname: None,
                    rtt_ms,
                    code,
                }
            }
        });
    }

    /// Closes the round: whatever has not been answered timed out.
    pub(crate) fn into_probes(self) -> Vec<HopProbe> {
        self.outcomes
            .into_iter()
            .map(|outcome| outcome.unwrap_or(HopProbe::Timeout))
            .collect()
    }

    /// Closes a round whose packets were all sent with `ttl`.
    fn finish(self, ttl: u8) -> (Hop, Option<End>) {
        let end = self.end();
        let probes = self.into_probes();
        (Hop { ttl, probes }, end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real public addresses: the documentation ranges count as reserved and
    // would be hidden like private ones. Nothing is sent to them.
    const TARGET: &str = "1.1.1.1";
    const PUBLIC_ROUTER: &str = "62.115.0.1";
    const PRIVATE_ROUTER: &str = "192.168.1.1";

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    fn message(kind: Kind, seq: u16) -> Message {
        Message {
            kind,
            id: 7,
            seq,
            ttl: None,
            len: 32,
        }
    }

    /// A round of three packets starting at `first_seq`, all sent at the
    /// returned instant.
    fn round(first_seq: u16, policy: TargetPolicy) -> (Round, Instant) {
        let start = Instant::now();
        let mut round = Round::new(first_seq, ip(TARGET), policy);
        for _ in 0..3 {
            round.sent(start);
        }
        (round, start)
    }

    #[test]
    fn answers_are_filed_by_sequence_number() {
        let (mut round, start) = round(10, TargetPolicy::PublicOnly);
        let router = Some(ip(PUBLIC_ROUTER));

        round.record(
            &message(Kind::TimeExceeded, 12),
            router,
            start + Duration::from_millis(30),
        );
        round.record(
            &message(Kind::TimeExceeded, 10),
            router,
            start + Duration::from_millis(10),
        );

        assert!(!round.is_complete());
        let (hop, end) = round.finish(4);
        assert_eq!(end, None);
        assert_eq!(
            hop,
            Hop {
                ttl: 4,
                probes: vec![
                    HopProbe::Reply {
                        from: router,
                        hostname: None,
                        rtt_ms: 10.0
                    },
                    HopProbe::Timeout,
                    HopProbe::Reply {
                        from: router,
                        hostname: None,
                        rtt_ms: 30.0
                    },
                ],
            }
        );
    }

    #[test]
    fn answers_to_other_rounds_and_duplicates_are_dropped() {
        let (mut round, start) = round(10, TargetPolicy::PublicOnly);
        let router = Some(ip(PUBLIC_ROUTER));
        let later = start + Duration::from_millis(5);

        // Late answers to the previous round, and one from the future.
        round.record(&message(Kind::TimeExceeded, 9), router, later);
        round.record(&message(Kind::TimeExceeded, 13), router, later);
        round.record(&message(Kind::EchoReply, 7), router, later);
        // The first answer to a packet wins.
        round.record(&message(Kind::TimeExceeded, 11), router, later);
        round.record(
            &message(Kind::EchoReply, 11),
            router,
            later + Duration::from_millis(5),
        );

        let (hop, end) = round.finish(1);
        assert_eq!(end, None);
        assert_eq!(
            hop.probes,
            vec![
                HopProbe::Timeout,
                HopProbe::Reply {
                    from: router,
                    hostname: None,
                    rtt_ms: 5.0
                },
                HopProbe::Timeout,
            ]
        );
    }

    #[test]
    fn sequence_numbers_may_wrap_within_a_round() {
        let (mut round, start) = round(u16::MAX, TargetPolicy::PublicOnly);

        round.record(&message(Kind::TimeExceeded, 0), None, start);
        round.record(&message(Kind::TimeExceeded, 1), None, start);
        round.record(&message(Kind::TimeExceeded, u16::MAX), None, start);

        assert!(round.is_complete());
    }

    #[test]
    fn a_private_router_stays_anonymous_unless_the_policy_allows_it() {
        let hidden = {
            let (mut round, start) = round(0, TargetPolicy::PublicOnly);
            round.record(
                &message(Kind::TimeExceeded, 0),
                Some(ip(PRIVATE_ROUTER)),
                start,
            );
            round.finish(1).0.probes.remove(0)
        };
        let shown = {
            let (mut round, start) = round(0, TargetPolicy::AllowPrivate);
            round.record(
                &message(Kind::TimeExceeded, 0),
                Some(ip(PRIVATE_ROUTER)),
                start,
            );
            round.finish(1).0.probes.remove(0)
        };

        // The hop is still reported, with its round-trip time.
        assert_eq!(
            hidden,
            HopProbe::Reply {
                from: None,
                hostname: None,
                rtt_ms: 0.0
            }
        );
        assert_eq!(
            shown,
            HopProbe::Reply {
                from: Some(ip(PRIVATE_ROUTER)),
                hostname: None,
                rtt_ms: 0.0
            }
        );
    }

    #[test]
    fn an_echo_reply_means_the_target_was_reached() {
        let (mut round, start) = round(0, TargetPolicy::PublicOnly);

        // The kernel may not report a source; the reply is the target's.
        round.record(&message(Kind::EchoReply, 0), None, start);

        let (hop, end) = round.finish(9);
        assert_eq!(end, Some(End::Reached));
        assert_eq!(
            hop.probes[0],
            HopProbe::Reply {
                from: Some(ip(TARGET)),
                hostname: None,
                rtt_ms: 0.0
            }
        );
    }

    #[test]
    fn destination_unreachable_ends_the_trace() {
        let (mut round, start) = round(0, TargetPolicy::PublicOnly);
        let router = Some(ip(PUBLIC_ROUTER));

        round.record(&message(Kind::Unreachable { code: 1 }, 1), router, start);

        let (hop, end) = round.finish(6);
        assert_eq!(end, Some(End::Unreachable));
        assert_eq!(
            hop.probes[1],
            HopProbe::Unreachable {
                from: router,
                hostname: None,
                rtt_ms: 0.0,
                code: 1
            }
        );
    }

    #[test]
    fn reaching_the_target_outweighs_an_unreachable_in_the_same_round() {
        for order in [[0, 1], [1, 0]] {
            let (mut round, start) = round(0, TargetPolicy::PublicOnly);
            let kinds = [Kind::EchoReply, Kind::Unreachable { code: 3 }];

            for index in order {
                round.record(&message(kinds[index], index as u16), None, start);
            }

            assert_eq!(round.finish(2).1, Some(End::Reached), "order {order:?}");
        }
    }

    #[test]
    fn hops_are_given_the_names_of_their_addresses() {
        let reply = |from: Option<&str>| HopProbe::Reply {
            from: from.map(ip),
            hostname: None,
            rtt_ms: 1.0,
        };
        let mut hops = vec![
            Hop {
                ttl: 1,
                probes: vec![reply(None), HopProbe::Timeout],
            },
            Hop {
                ttl: 2,
                probes: vec![reply(Some(PUBLIC_ROUTER)), reply(Some(PUBLIC_ROUTER))],
            },
            Hop {
                ttl: 3,
                probes: vec![
                    reply(Some(TARGET)),
                    HopProbe::Unreachable {
                        from: Some(ip(PUBLIC_ROUTER)),
                        hostname: None,
                        rtt_ms: 1.0,
                        code: 1,
                    },
                ],
            },
        ];

        // Each address is looked up once, and anonymous hops not at all.
        assert_eq!(named_addresses(&hops), [ip(TARGET), ip(PUBLIC_ROUTER)]);

        let names = HashMap::from([(ip(PUBLIC_ROUTER), "router.example".to_owned())]);
        name_hops(&mut hops, &names);

        let hostnames: Vec<Option<&str>> = hops
            .iter()
            .flat_map(|hop| &hop.probes)
            .map(|probe| match probe {
                HopProbe::Reply { hostname, .. } | HopProbe::Unreachable { hostname, .. } => {
                    hostname.as_deref()
                }
                HopProbe::Timeout => None,
            })
            .collect();
        let named = Some("router.example");
        assert_eq!(hostnames, [None, None, named, named, None, named]);
    }

    #[test]
    fn the_end_of_a_round_is_at_the_first_packet_the_target_answered() {
        let (mut round, start) = round(0, TargetPolicy::PublicOnly);
        let router = Some(ip(PUBLIC_ROUTER));
        let later = start + Duration::from_millis(5);
        assert_eq!(round.end_index(), None);
        assert_eq!(round.end(), None);

        round.record(&message(Kind::Unreachable { code: 1 }, 0), router, later);
        assert_eq!(round.end_index(), Some(0));
        assert_eq!(round.end(), Some(End::Unreachable));

        // The target answering counts over a report that it is unreachable,
        // and the earliest answer of its own is where the path ends.
        round.record(&message(Kind::EchoReply, 2), None, later);
        assert_eq!(round.end_index(), Some(2));
        round.record(&message(Kind::EchoReply, 1), None, later);
        assert_eq!(round.end_index(), Some(1));
        assert_eq!(round.end(), Some(End::Reached));

        assert!(round.is_complete_up_to(3));
        assert_eq!(round.len(), 3);
    }

    #[test]
    fn a_round_can_be_complete_up_to_a_packet() {
        let (mut round, start) = round(0, TargetPolicy::PublicOnly);
        let router = Some(ip(PUBLIC_ROUTER));

        round.record(&message(Kind::TimeExceeded, 0), router, start);
        round.record(&message(Kind::TimeExceeded, 1), router, start);

        assert!(round.is_complete_up_to(0));
        assert!(round.is_complete_up_to(2));
        assert!(!round.is_complete_up_to(3));
        assert!(!round.is_complete());
    }
}
