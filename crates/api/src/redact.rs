//! Keeps the place a probe sits at out of what it reports.
//!
//! A probe's address is never shown, but the routers next to a probe give
//! most of it away: the first hop of a path is the probe's own gateway, and
//! a router in the probe's network shares the front of its address. So
//! before a result is stored, the addresses and names of such routers are
//! taken out of it, the way a probe leaves out private ones itself.
//!
//! This is done here and not by the probe because the API is who knows the
//! address a probe connects from, and because it then holds for every
//! probe, whatever its version and whoever runs it.
//!
//! A ping that is sent with a TTL of 1 gets no further than that gateway
//! either, which then says who it is; see [`own_gateway`].
//!
//! Two things it does not do. A probe that connects over IPv4 and traces a
//! path over IPv6, or the other way round, has an address the API never
//! saw: of that path the API takes out the first hop only. The probe takes
//! out the routers around the public addresses of its own interfaces, in
//! both families, which leaves the address a probe has behind a router in
//! the family it does not connect with. And nothing hides a probe from the
//! target of a measurement, which sees where the packets come from.

use std::net::IpAddr;

use pingbb_proto::measurement::{MeasurementRequest, MeasurementResult};
use pingbb_proto::mtr::MtrResult;
use pingbb_proto::ping::{PacketOutcome, PingResult};
use pingbb_proto::traceroute::{HopProbe, TracerouteResult};

use crate::state::network_of;

/// Takes out of `result` who answered next to the probe that connects from
/// `probe`:
///
/// - at the first hop of a traceroute or MTR path, which is the probe's
///   gateway whatever address it has, and whichever of IPv4 and IPv6 the
///   path was traced over;
/// - at any hop, and for a ping's packet that a router turned back, a
///   router in the probe's own network: the /24 of an IPv4 address, the /48
///   of an IPv6 address.
///
/// The round-trip times stay, and so does the target's own address, which
/// the result names anyway.
pub(crate) fn own_network(result: &mut MeasurementResult, probe: IpAddr) {
    let near = Near {
        network: network_of(probe),
    };
    match result {
        MeasurementResult::Ping(result) => ping(result, near),
        MeasurementResult::Traceroute(result) => traceroute(result, near),
        MeasurementResult::Mtr(result) => mtr(result, near),
        // Neither names a router on the way.
        MeasurementResult::Dns(_) | MeasurementResult::Http(_) => {}
    }
}

/// Takes out of the result of a ping who turned its packets back, if
/// `request` had them sent with a TTL of 1: that is the probe's gateway,
/// as the first hop of a traceroute is, whatever network it is in. A ping
/// with a longer leash names a router further away, as any traceroute does.
pub(crate) fn own_gateway(result: &mut MeasurementResult, request: &MeasurementRequest) {
    let (MeasurementResult::Ping(result), MeasurementRequest::Ping(options)) = (result, request)
    else {
        return;
    };
    if options.ttl != 1 {
        return;
    }
    let target = result.resolved_address.to_canonical();
    for packet in &mut result.packets {
        if let PacketOutcome::TimeExceeded { from } = &mut packet.outcome
            && from.is_some_and(|address| address.to_canonical() != target)
        {
            *from = None;
        }
    }
}

/// What counts as next to the probe.
#[derive(Clone, Copy)]
struct Near {
    /// The network the probe connects from, as [`network_of`] cuts it.
    network: IpAddr,
}

impl Near {
    /// Whether `address`, which answered at the hop `ttl` on the way to
    /// `target`, must not be shown. `None` for a hop whose distance is not
    /// known.
    fn hides(self, address: IpAddr, ttl: Option<u8>, target: IpAddr) -> bool {
        let address = address.to_canonical();
        if address == target.to_canonical() {
            return false;
        }
        ttl == Some(1) || network_of(address) == self.network
    }
}

fn ping(result: &mut PingResult, near: Near) {
    let target = result.resolved_address;
    for packet in &mut result.packets {
        if let PacketOutcome::Unreachable { from, .. } | PacketOutcome::TimeExceeded { from } =
            &mut packet.outcome
            && from.is_some_and(|address| near.hides(address, None, target))
        {
            *from = None;
        }
    }
}

fn traceroute(result: &mut TracerouteResult, near: Near) {
    let target = result.resolved_address;
    for hop in &mut result.hops {
        for probe in &mut hop.probes {
            if let HopProbe::Reply { from, hostname, .. }
            | HopProbe::Unreachable { from, hostname, .. } = probe
                && from.is_some_and(|address| near.hides(address, Some(hop.ttl), target))
            {
                *from = None;
                *hostname = None;
            }
        }
    }
}

fn mtr(result: &mut MtrResult, near: Near) {
    let target = result.resolved_address;
    for hop in &mut result.hops {
        hop.hosts
            .retain(|host| !near.hides(host.address, Some(hop.ttl), target));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// `result` as the API stores it for a probe that connects from `probe`.
    fn redacted(probe: &str, result: Value) -> Value {
        let mut result: MeasurementResult = serde_json::from_value(result).unwrap();
        own_network(&mut result, probe.parse().unwrap());
        serde_json::to_value(result).unwrap()
    }

    fn reply(from: &str) -> Value {
        json!({ "status": "reply", "from": from, "hostname": format!("router-{from}.example"), "rttMs": 1.5 })
    }

    /// What is left of [`reply`] once who answered is taken out.
    fn hidden() -> Value {
        json!({ "status": "reply", "rttMs": 1.5 })
    }

    fn traceroute_to(target: &str, hops: &[&[Value]]) -> Value {
        let hops: Vec<Value> = hops
            .iter()
            .zip(1..)
            .map(|(probes, ttl)| json!({ "ttl": ttl, "probes": probes }))
            .collect();
        json!({
            "type": "traceroute",
            "target": "example.com",
            "resolvedAddress": target,
            "reached": true,
            "hops": hops,
        })
    }

    #[test]
    fn the_first_hop_of_a_traceroute_is_nameless_whatever_its_address() {
        // The gateway is in another network than the probe, as with a
        // provider that routes each address by itself.
        let result = traceroute_to(
            "192.0.2.1",
            &[
                &[reply("203.0.113.1"), json!({ "status": "timeout" })],
                &[reply("203.0.113.2")],
                &[reply("192.0.2.1")],
            ],
        );
        let expected = traceroute_to(
            "192.0.2.1",
            &[
                &[hidden(), json!({ "status": "timeout" })],
                &[reply("203.0.113.2")],
                &[reply("192.0.2.1")],
            ],
        );

        assert_eq!(redacted("198.51.100.7", result), expected);
    }

    #[test]
    fn routers_in_the_probes_network_are_nameless_at_any_hop() {
        let unreachable = |from: Option<&str>| {
            let mut probe = json!({ "status": "unreachable", "rttMs": 2.0, "code": 1 });
            if let Some(from) = from {
                probe["from"] = json!(from);
                probe["hostname"] = json!("edge.example");
            }
            probe
        };
        let result = traceroute_to(
            "192.0.2.1",
            &[
                &[reply("198.51.100.1")],
                // One of the two that share the hop is the probe's neighbour.
                &[reply("198.51.100.254"), reply("198.51.101.1")],
                &[unreachable(Some("198.51.100.9"))],
            ],
        );
        let expected = traceroute_to(
            "192.0.2.1",
            &[
                &[hidden()],
                &[hidden(), reply("198.51.101.1")],
                &[unreachable(None)],
            ],
        );

        assert_eq!(redacted("198.51.100.7", result), expected);
    }

    #[test]
    fn an_ipv6_probe_hides_its_48() {
        let result = traceroute_to(
            "2001:db8:ffff::1",
            &[
                &[reply("2001:db8:1:a::1")],
                &[reply("2001:db8:1:ffff::1")],
                &[reply("2001:db8:2::1")],
                &[reply("2001:db8:ffff::1")],
            ],
        );
        let expected = traceroute_to(
            "2001:db8:ffff::1",
            &[
                &[hidden()],
                &[hidden()],
                &[reply("2001:db8:2::1")],
                &[reply("2001:db8:ffff::1")],
            ],
        );

        assert_eq!(redacted("2001:db8:1:b::7", result), expected);
    }

    #[test]
    fn a_probe_seen_as_an_ipv4_mapped_address_hides_its_ipv4_network() {
        let result = traceroute_to(
            "192.0.2.1",
            &[
                &[reply("203.0.113.1")],
                &[reply("198.51.100.1")],
                &[reply("192.0.2.1")],
            ],
        );
        let expected = traceroute_to(
            "192.0.2.1",
            &[&[hidden()], &[hidden()], &[reply("192.0.2.1")]],
        );

        assert_eq!(redacted("::ffff:198.51.100.7", result), expected);
    }

    #[test]
    fn the_target_keeps_its_address_even_next_to_the_probe() {
        // Reached at the first hop, and in the probe's own network: the
        // result names that address as the target's in any case.
        let result = traceroute_to("198.51.100.20", &[&[reply("198.51.100.20")]]);

        assert_eq!(redacted("198.51.100.7", result.clone()), result);
    }

    #[test]
    fn an_mtr_hop_loses_the_hosts_next_to_the_probe_and_keeps_its_numbers() {
        let stats = json!({ "sent": 3, "received": 3, "lossPercent": 0.0, "rtt": null });
        let hop = |ttl: u8, hosts: Value| json!({ "ttl": ttl, "hosts": hosts, "stats": stats, "rttsMs": [1.0, 1.1, 1.2] });
        let host = |address: &str| json!({ "address": address, "hostname": "router.example" });
        let result = |hops: Value| {
            json!({
                "type": "mtr",
                "target": "example.com",
                "resolvedAddress": "192.0.2.1",
                "reached": true,
                "hops": hops,
            })
        };

        let reported = result(json!([
            hop(1, json!([host("203.0.113.1")])),
            hop(2, json!([host("198.51.100.1"), host("203.0.113.2")])),
            hop(3, json!([host("192.0.2.1")])),
        ]));
        let expected = result(json!([
            hop(1, json!([])),
            hop(2, json!([host("203.0.113.2")])),
            hop(3, json!([host("192.0.2.1")])),
        ]));

        assert_eq!(redacted("198.51.100.7", reported), expected);
    }

    #[test]
    fn a_ping_that_goes_one_hop_does_not_say_who_the_gateway_is() {
        let result = |from: Option<&str>| {
            let mut exceeded = json!({ "seq": 0, "status": "timeExceeded" });
            if let Some(from) = from {
                exceeded["from"] = json!(from);
            }
            json!({
                "type": "ping",
                "target": "example.com",
                "resolvedAddress": "192.0.2.1",
                "packets": [exceeded, { "seq": 1, "status": "timeout" }],
                "stats": { "sent": 2, "received": 0, "lossPercent": 100.0, "rtt": null },
            })
        };
        let after = |ttl: u8, from: &str| {
            let request = json!({ "type": "ping", "target": "example.com", "ttl": ttl });
            let request: MeasurementRequest = serde_json::from_value(request).unwrap();
            let mut result: MeasurementResult = serde_json::from_value(result(Some(from))).unwrap();
            own_gateway(&mut result, &request);
            serde_json::to_value(&result).unwrap()
        };

        // A gateway in another network than the one the probe connects
        // from, which the rule for neighbours would not catch.
        assert_eq!(after(1, "203.0.113.9"), result(None));
        // Further out it is a router like any on the way.
        assert_eq!(after(2, "203.0.113.9"), result(Some("203.0.113.9")));
        assert_eq!(after(64, "203.0.113.9"), result(Some("203.0.113.9")));
        // The target is named by the result anyway.
        assert_eq!(after(1, "192.0.2.1"), result(Some("192.0.2.1")));
    }

    #[test]
    fn a_ping_does_not_say_which_neighbour_turned_a_packet_back() {
        let result = |near: Value, far: Value| {
            json!({
                "type": "ping",
                "target": "example.com",
                "resolvedAddress": "192.0.2.1",
                "packets": [
                    { "seq": 0, "status": "unreachable", "from": near, "code": 1 },
                    { "seq": 1, "status": "timeExceeded", "from": near },
                    { "seq": 2, "status": "timeExceeded", "from": far },
                    { "seq": 3, "status": "timeout" },
                ],
                "stats": { "sent": 4, "received": 0, "lossPercent": 100.0, "rtt": null },
            })
        };
        let mut expected = result(Value::Null, json!("203.0.113.9"));
        for packet in &mut expected["packets"].as_array_mut().unwrap()[..2] {
            packet.as_object_mut().unwrap().remove("from");
        }

        assert_eq!(
            redacted(
                "198.51.100.7",
                result(json!("198.51.100.1"), json!("203.0.113.9"))
            ),
            expected
        );
    }
}
