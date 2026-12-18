//! The MTR measurement: its options, limits and result.
//!
//! MTR is a traceroute repeated: the probe sends one packet per TTL, round
//! after round, and reports for every hop how many of them were answered and
//! how fast. That shows where on a path packets are lost or delayed, which a
//! single trace cannot. The packets are ICMP echo requests unless the
//! request asks for UDP or TCP; see [`TraceProtocol`].

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::ping::PingStats;
use crate::target::{self, IpVersion, MAX_TARGET_LEN};
use crate::traceroute::{MAX_HOPS, TraceProtocol};

pub const DEFAULT_PACKETS: u8 = 3;
pub const MAX_PACKETS: u8 = 16;

// A round takes at most about two seconds with the longest timeout, so
// `MAX_PACKETS` rounds stay well below the API's own timeout for a test.
pub const DEFAULT_TIMEOUT_MS: u64 = 1_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 1_500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MtrOptions {
    /// Hostname or IP address to probe the path to.
    pub target: String,
    /// Packets sent to every hop, one per round.
    pub packets: u8,
    /// Hops beyond this TTL are not probed even if the target has not
    /// answered.
    pub max_hops: u8,
    /// How long to wait for the answers of one round.
    pub timeout_ms: u64,
    /// Restricts a hostname to one address family. Without it IPv4 is preferred.
    pub ip_version: Option<IpVersion>,
    /// The kind of packet to send.
    pub protocol: TraceProtocol,
    /// The port to connect to, for TCP only. Without it,
    /// [`crate::traceroute::DEFAULT_TCP_PORT`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl Default for MtrOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            packets: DEFAULT_PACKETS,
            max_hops: MAX_HOPS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            ip_version: None,
            protocol: TraceProtocol::Icmp,
            port: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OptionsError {
    #[error(
        "target must be a hostname or IP address of at most {} characters",
        MAX_TARGET_LEN
    )]
    Target,
    #[error("packets must be between 1 and {}", MAX_PACKETS)]
    Packets,
    #[error("maxHops must be between 1 and {}", MAX_HOPS)]
    MaxHops,
    #[error("timeout must be between {} and {} ms", MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)]
    Timeout,
    #[error("port must be between 1 and 65535, and only applies to the tcp protocol")]
    Port,
    #[error("port {0} belongs to a service that a path is not traced to")]
    BlockedPort(u16),
}

impl MtrOptions {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            ..Self::default()
        }
    }

    /// Enforces the limits on how much traffic and time one measurement may
    /// take. The API and the probe both call this: the probe must not trust
    /// that the API already did.
    pub fn validate(&self) -> Result<(), OptionsError> {
        if !target::is_valid(&self.target) {
            return Err(OptionsError::Target);
        }
        if !(1..=MAX_PACKETS).contains(&self.packets) {
            return Err(OptionsError::Packets);
        }
        if !(1..=MAX_HOPS).contains(&self.max_hops) {
            return Err(OptionsError::MaxHops);
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(OptionsError::Timeout);
        }
        if !self.protocol.accepts(self.port) {
            return Err(OptionsError::Port);
        }
        // See [`TraceProtocol::refuses`].
        if let Some(port) = self.protocol.refuses(self.port) {
            return Err(OptionsError::BlockedPort(port));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtrResult {
    pub target: String,
    /// The address the path was probed to.
    pub resolved_address: IpAddr,
    /// Whether the target itself answered. When it did, the last hop is the
    /// target.
    pub reached: bool,
    /// One entry per TTL, starting at 1. When the target did not answer, the
    /// list ends a few silent hops after the last one that did.
    pub hops: Vec<MtrHop>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtrHop {
    pub ttl: u8,
    /// Who answered at this TTL, in the order they first did; more than one
    /// when the path changes or is balanced over several routers. Private
    /// addresses are left out: a probe does not reveal the layout of the
    /// network it sits in. So are, by the API, the first hop's and those in
    /// the network the probe connects from, which would say where the probe
    /// is. A hop that answered but names nobody is one of these.
    pub hosts: Vec<MtrHost>,
    /// Loss and round-trip statistics over this hop's packets.
    pub stats: PingStats,
    /// The round-trip time of each round's packet, `null` for one that was
    /// not answered.
    pub rtts_ms: Vec<Option<f64>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtrHost {
    pub address: IpAddr,
    /// The name a reverse lookup gave for the address, if it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn options_fill_in_defaults_when_deserialised() {
        let options: MtrOptions = serde_json::from_value(json!({ "target": "ping.bb" })).unwrap();

        assert_eq!(options, MtrOptions::new("ping.bb"));
        assert_eq!(options.packets, 3);
        assert_eq!(options.max_hops, 30);
        assert_eq!(options.timeout_ms, 1_000);
        assert_eq!(options.validate(), Ok(()));
    }

    #[test]
    fn options_use_camel_case_names() {
        let options: MtrOptions = serde_json::from_value(json!({
            "target": "ping.bb",
            "packets": 10,
            "maxHops": 12,
            "timeoutMs": 500,
            "ipVersion": "v6",
        }))
        .unwrap();

        assert_eq!(options.packets, 10);
        assert_eq!(options.max_hops, 12);
        assert_eq!(options.timeout_ms, 500);
        assert_eq!(options.ip_version, Some(IpVersion::V6));
        assert_eq!(options.validate(), Ok(()));
    }

    #[test]
    fn options_reject_values_outside_the_limits() {
        let invalid = |change: fn(&mut MtrOptions)| {
            let mut options = MtrOptions::new("ping.bb");
            change(&mut options);
            options.validate().unwrap_err()
        };

        assert_eq!(invalid(|o| o.target.clear()), OptionsError::Target);
        assert_eq!(invalid(|o| o.packets = 0), OptionsError::Packets);
        assert_eq!(invalid(|o| o.packets = 17), OptionsError::Packets);
        assert_eq!(invalid(|o| o.max_hops = 0), OptionsError::MaxHops);
        assert_eq!(invalid(|o| o.max_hops = 31), OptionsError::MaxHops);
        assert_eq!(invalid(|o| o.timeout_ms = 50), OptionsError::Timeout);
        assert_eq!(invalid(|o| o.timeout_ms = 5_000), OptionsError::Timeout);
        assert_eq!(invalid(|o| o.port = Some(443)), OptionsError::Port);
    }

    #[test]
    fn the_packets_are_not_sent_to_the_port_of_a_service_that_is_not_the_webs() {
        let to = |port: u16| {
            let mut options = MtrOptions::new("ping.bb");
            options.protocol = TraceProtocol::Tcp;
            options.port = Some(port);
            options.validate()
        };

        assert_eq!(to(25), Err(OptionsError::BlockedPort(25)));
        assert_eq!(to(53), Ok(()));
        assert_eq!(to(8443), Ok(()));
    }

    #[test]
    fn the_packets_can_be_tcp_connection_attempts_to_a_port() {
        let request = json!({ "target": "ping.bb", "protocol": "tcp", "port": 443 });
        let options: MtrOptions = serde_json::from_value(request).unwrap();

        assert_eq!(options.validate(), Ok(()));
        assert_eq!(options.protocol, TraceProtocol::Tcp);
        assert_eq!(options.port, Some(443));
        assert_eq!(MtrOptions::new("ping.bb").protocol, TraceProtocol::Icmp);
    }

    #[test]
    fn a_result_uses_camel_case_names_and_null_for_lost_packets() {
        let result = MtrResult {
            target: "ping.bb".into(),
            resolved_address: "192.0.2.9".parse().unwrap(),
            reached: true,
            hops: vec![
                MtrHop {
                    ttl: 1,
                    hosts: Vec::new(),
                    stats: PingStats::from_rtts(2, &[]),
                    rtts_ms: vec![None, None],
                },
                MtrHop {
                    ttl: 2,
                    hosts: vec![MtrHost {
                        address: "192.0.2.9".parse().unwrap(),
                        hostname: Some("ping.bb".into()),
                    }],
                    stats: PingStats::from_rtts(2, &[4.0]),
                    rtts_ms: vec![Some(4.0), None],
                },
            ],
        };
        let value = json!({
            "target": "ping.bb",
            "resolvedAddress": "192.0.2.9",
            "reached": true,
            "hops": [
                {
                    "ttl": 1,
                    "hosts": [],
                    "stats": { "sent": 2, "received": 0, "lossPercent": 100.0, "rtt": null },
                    "rttsMs": [null, null],
                },
                {
                    "ttl": 2,
                    "hosts": [{ "address": "192.0.2.9", "hostname": "ping.bb" }],
                    "stats": {
                        "sent": 2,
                        "received": 1,
                        "lossPercent": 50.0,
                        "rtt": { "minMs": 4.0, "avgMs": 4.0, "maxMs": 4.0, "mdevMs": 0.0 },
                    },
                    "rttsMs": [4.0, null],
                },
            ],
        });

        assert_eq!(serde_json::to_value(&result).unwrap(), value);
        assert_eq!(serde_json::from_value::<MtrResult>(value).unwrap(), result);
    }
}
