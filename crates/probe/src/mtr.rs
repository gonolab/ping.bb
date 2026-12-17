//! The MTR measurement: the path to a target, probed round after round.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use pingbb_proto::measurement::OptionsError;
use pingbb_proto::mtr::{MtrHop, MtrHost, MtrOptions, MtrResult};
use pingbb_proto::ping::PingStats;
use pingbb_proto::traceroute::HopProbe;
use tokio::time::Instant;

use crate::admission::Admission;
use crate::dns;
use crate::icmp::{self, Family};
use crate::measure::{MeasureError, RECEIVE_BUFFER_LEN, next_identifier};
use crate::socket::IcmpSocket;
use crate::target::{self, TargetPolicy};
use crate::traceroute::{End, PAYLOAD, QUERY_GAP, Round};

/// Time from the start of one round to the start of the next, as in `mtr`.
/// Routers limit how many ICMP errors they send per second, so rounds in
/// quick succession would show loss that ordinary traffic does not suffer.
const ROUND_INTERVAL: Duration = Duration::from_secs(1);

/// While the target has not answered, the path is followed this many hops
/// past the last one that did: enough to show that it goes quiet there
/// without probing every TTL up to the maximum in every round.
const SILENT_TAIL: usize = 3;

/// Runs a complete MTR measurement: validate, resolve, probe, summarise.
pub async fn measure(
    options: &MtrOptions,
    policy: TargetPolicy,
    admission: &Admission,
) -> Result<MtrResult, MeasureError> {
    options.validate().map_err(OptionsError::from)?;
    let address = target::resolve(&options.target, options.ip_version, policy).await?;
    admission.admit(address)?;
    let (hops, reached) = probe_path(address, options, policy).await?;
    let names = dns::reverse_names(&answering_addresses(&hops)).await;

    Ok(MtrResult {
        target: options.target.clone(),
        resolved_address: address,
        reached,
        hops: (1..)
            .zip(&hops)
            .map(|(ttl, probes)| summarise(ttl, probes, &names))
            .collect(),
    })
}

/// Sends `options.packets` rounds of echo requests, one per TTL, and returns
/// what came back for each TTL and whether the target answered.
async fn probe_path(
    address: IpAddr,
    options: &MtrOptions,
    policy: TargetPolicy,
) -> io::Result<(Vec<Vec<HopProbe>>, bool)> {
    let family = Family::of(address);
    let socket = IcmpSocket::open_reporting_errors(family)?;
    let id = next_identifier();
    let timeout = Duration::from_millis(options.timeout_ms);
    let mut buffer = [0u8; RECEIVE_BUFFER_LEN];

    let mut path = Path::new(options.max_hops);
    let mut next_seq: u16 = 0;
    for round_number in 0..options.packets {
        let started = Instant::now();

        let mut round = Round::new(next_seq, address, policy);
        let mut next_send = started;
        let mut last_send = started;
        loop {
            // Once the end of the path has answered, the TTLs above its own
            // have nothing more to show.
            let last_ttl = round
                .end_index()
                .map_or(path.length, |index| path.length.min(index + 1));
            let sending = round.len() < last_ttl;
            if !sending && round.is_complete_up_to(last_ttl) {
                break;
            }

            tokio::select! {
                _ = tokio::time::sleep_until(next_send), if sending => {
                    // Fits: `round.len()` is below `max_hops`, which is a `u8`.
                    socket.set_ttl(round.len() as u8 + 1)?;
                    let packet = icmp::encode_echo_request(family, id, next_seq, &PAYLOAD);
                    next_seq = next_seq.wrapping_add(1);
                    last_send = Instant::now();
                    round.sent(last_send);
                    socket.send_to(&packet, address).await?;
                    next_send += QUERY_GAP;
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

                _ = tokio::time::sleep_until(last_send + timeout), if !sending => break,
            }
        }

        let end = round.end_index().zip(round.end());
        path.add_round(round.into_probes(), end);

        if round_number + 1 < options.packets {
            tokio::time::sleep_until(started + ROUND_INTERVAL).await;
        }
    }
    Ok(path.finish())
}

/// What is known about the path so far.
struct Path {
    /// What each round's packet brought back, per TTL: `hops[0]` is TTL 1.
    hops: Vec<Vec<HopProbe>>,
    /// The TTL the next round goes up to.
    length: usize,
    /// Whether `length` is where the path ends, rather than a guess.
    ended: bool,
    reached: bool,
}

impl Path {
    fn new(max_hops: u8) -> Self {
        Self {
            hops: vec![Vec::new(); usize::from(max_hops)],
            length: usize::from(max_hops),
            ended: false,
            reached: false,
        }
    }

    /// Files the answers of one round, `probes[0]` being that of TTL 1, and
    /// shortens the path to what the round showed of its end: the position in
    /// `probes` of the answer that ended it, and how.
    fn add_round(&mut self, probes: Vec<HopProbe>, end: Option<(usize, End)>) {
        for (hop, probe) in self.hops.iter_mut().zip(probes) {
            hop.push(probe);
        }

        match end {
            Some((index, end)) => {
                self.length = self.length.min(index + 1);
                self.ended = true;
                self.reached |= end == End::Reached;
            }
            None if !self.ended => {
                let answered = self
                    .hops
                    .iter()
                    .rposition(|hop| hop.iter().any(|probe| *probe != HopProbe::Timeout))
                    .map_or(0, |index| index + 1);
                self.length = self.length.min(answered + SILENT_TAIL);
            }
            // The end is known from an earlier round; this one lost a packet.
            None => {}
        }
    }

    /// The answers per TTL up to the end of the path, and whether the target
    /// answered. Packets that went past the end before it was known are
    /// dropped.
    fn finish(mut self) -> (Vec<Vec<HopProbe>>, bool) {
        self.hops.truncate(self.length);
        (self.hops, self.reached)
    }
}

/// The address an answer came from, unless it is hidden.
fn source(probe: &HopProbe) -> Option<IpAddr> {
    match probe {
        HopProbe::Reply { from, .. } | HopProbe::Unreachable { from, .. } => *from,
        HopProbe::Timeout => None,
    }
}

/// The distinct addresses that answered anywhere on the path.
fn answering_addresses(hops: &[Vec<HopProbe>]) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = hops.iter().flatten().filter_map(source).collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Turns the answers to one TTL's packets into the hop's entry in the result.
/// A router's report that the target is unreachable counts as an answer.
fn summarise(ttl: u8, probes: &[HopProbe], names: &HashMap<IpAddr, String>) -> MtrHop {
    let mut hosts: Vec<MtrHost> = Vec::new();
    for address in probes.iter().filter_map(source) {
        if hosts.iter().all(|host| host.address != address) {
            hosts.push(MtrHost {
                address,
                hostname: names.get(&address).cloned(),
            });
        }
    }

    let rtts_ms: Vec<Option<f64>> = probes
        .iter()
        .map(|probe| match probe {
            HopProbe::Reply { rtt_ms, .. } | HopProbe::Unreachable { rtt_ms, .. } => Some(*rtt_ms),
            HopProbe::Timeout => None,
        })
        .collect();
    let answered: Vec<f64> = rtts_ms.iter().flatten().copied().collect();

    MtrHop {
        ttl,
        hosts,
        stats: PingStats::from_rtts(probes.len(), &answered),
        rtts_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real public addresses: the documentation ranges count as reserved and
    // would be hidden like private ones. Nothing is sent to them.
    const TARGET: &str = "1.1.1.1";
    const ROUTER: &str = "62.115.0.1";
    const OTHER_ROUTER: &str = "62.115.0.2";

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    fn reply(from: Option<&str>, rtt_ms: f64) -> HopProbe {
        HopProbe::Reply {
            from: from.map(ip),
            hostname: None,
            rtt_ms,
        }
    }

    /// A round's answers: `r` a router, `t` the target, `.` nothing.
    fn round(pattern: &str) -> Vec<HopProbe> {
        pattern
            .chars()
            .map(|c| match c {
                'r' => reply(Some(ROUTER), 1.0),
                't' => reply(Some(TARGET), 1.0),
                '.' => HopProbe::Timeout,
                other => panic!("unknown answer {other:?}"),
            })
            .collect()
    }

    /// How many packets each hop of a finished path was sent.
    fn sent(hops: &[Vec<HopProbe>]) -> Vec<usize> {
        hops.iter().map(Vec::len).collect()
    }

    #[test]
    fn the_path_ends_where_the_target_answers() {
        let mut path = Path::new(8);
        assert_eq!(path.length, 8);

        // The packets with TTL 4 and 5 were on their way before the answer
        // to the one with TTL 3 came back.
        path.add_round(round("rrttt"), Some((2, End::Reached)));
        assert_eq!(path.length, 3);
        path.add_round(round("r.t"), Some((2, End::Reached)));

        let (hops, reached) = path.finish();
        assert!(reached);
        assert_eq!(sent(&hops), [2, 2, 2]);
        assert_eq!(hops[1], [reply(Some(ROUTER), 1.0), HopProbe::Timeout]);
    }

    #[test]
    fn a_lost_packet_to_the_target_does_not_lengthen_the_path_again() {
        let mut path = Path::new(8);
        path.add_round(round("rrt"), Some((2, End::Reached)));
        path.add_round(round("rr."), None);

        assert_eq!(path.length, 3);
        let (hops, reached) = path.finish();
        assert!(reached);
        assert_eq!(sent(&hops), [2, 2, 2]);
    }

    #[test]
    fn a_target_found_closer_in_a_later_round_shortens_the_path() {
        let mut path = Path::new(8);
        // The target missed the packet with TTL 3 and answered the next one.
        path.add_round(round("rr.tt"), Some((3, End::Reached)));
        assert_eq!(path.length, 4);
        path.add_round(round("rrt"), Some((2, End::Reached)));

        let (hops, reached) = path.finish();
        assert!(reached);
        assert_eq!(sent(&hops), [2, 2, 2]);
    }

    #[test]
    fn a_silent_target_leaves_a_short_tail_of_silent_hops() {
        let mut path = Path::new(30);
        path.add_round(round(&format!("r.r{}", ".".repeat(27))), None);
        assert_eq!(path.length, 3 + SILENT_TAIL);

        // A hop in the tail answering later does not lengthen the path again.
        path.add_round(round("rrr..r"), None);
        assert_eq!(path.length, 6);

        let (hops, reached) = path.finish();
        assert!(!reached);
        assert_eq!(sent(&hops), [2; 6]);
    }

    #[test]
    fn a_path_on_which_nothing_answers_is_cut_short_too() {
        let mut path = Path::new(30);
        path.add_round(round(&".".repeat(30)), None);

        assert_eq!(path.length, SILENT_TAIL);
        let (hops, reached) = path.finish();
        assert!(!reached);
        assert_eq!(sent(&hops), [1; SILENT_TAIL]);
    }

    #[test]
    fn the_tail_never_reaches_past_the_maximum() {
        let mut path = Path::new(4);
        path.add_round(round("rrr."), None);

        assert_eq!(path.length, 4);
    }

    #[test]
    fn an_unreachable_report_ends_the_path_without_reaching_the_target() {
        let unreachable = HopProbe::Unreachable {
            from: Some(ip(ROUTER)),
            hostname: None,
            rtt_ms: 2.0,
            code: 1,
        };
        let mut path = Path::new(8);
        path.add_round(
            vec![reply(Some(ROUTER), 1.0), unreachable.clone()],
            Some((1, End::Unreachable)),
        );

        assert_eq!(path.length, 2);
        let (hops, reached) = path.finish();
        assert!(!reached);
        assert_eq!(hops[1], [unreachable]);
    }

    #[test]
    fn a_hop_is_summarised_with_its_hosts_and_statistics() {
        let probes = [
            reply(Some(ROUTER), 10.0),
            HopProbe::Timeout,
            reply(Some(OTHER_ROUTER), 30.0),
            reply(Some(ROUTER), 20.0),
        ];
        let names = HashMap::from([(ip(ROUTER), "router.example".to_owned())]);

        let hop = summarise(7, &probes, &names);

        assert_eq!(hop.ttl, 7);
        assert_eq!(
            hop.hosts,
            [
                MtrHost {
                    address: ip(ROUTER),
                    hostname: Some("router.example".into())
                },
                MtrHost {
                    address: ip(OTHER_ROUTER),
                    hostname: None
                },
            ]
        );
        assert_eq!(hop.rtts_ms, [Some(10.0), None, Some(30.0), Some(20.0)]);
        assert_eq!(hop.stats.sent, 4);
        assert_eq!(hop.stats.received, 3);
        assert_eq!(hop.stats.loss_percent, 25.0);
        let rtt = hop.stats.rtt.unwrap();
        assert_eq!((rtt.min_ms, rtt.avg_ms, rtt.max_ms), (10.0, 20.0, 30.0));
    }

    #[test]
    fn a_private_hop_answers_without_naming_anyone() {
        let hop = summarise(1, &[reply(None, 3.0), reply(None, 4.0)], &HashMap::new());

        assert_eq!(hop.hosts, []);
        assert_eq!(hop.stats.received, 2);
        assert_eq!(hop.stats.loss_percent, 0.0);
    }

    #[test]
    fn a_silent_hop_has_no_hosts_and_no_round_trip_times() {
        let hop = summarise(9, &[HopProbe::Timeout, HopProbe::Timeout], &HashMap::new());

        assert_eq!(hop.hosts, []);
        assert_eq!(hop.rtts_ms, [None, None]);
        assert_eq!(hop.stats.received, 0);
        assert_eq!(hop.stats.loss_percent, 100.0);
        assert_eq!(hop.stats.rtt, None);
    }

    #[test]
    fn every_answering_address_is_looked_up_once() {
        let hops = vec![
            vec![reply(None, 1.0), HopProbe::Timeout],
            vec![reply(Some(ROUTER), 1.0), reply(Some(ROUTER), 1.0)],
            vec![reply(Some(TARGET), 1.0), reply(Some(OTHER_ROUTER), 1.0)],
        ];

        assert_eq!(
            answering_addresses(&hops),
            [ip(TARGET), ip(ROUTER), ip(OTHER_ROUTER)]
        );
    }
}
