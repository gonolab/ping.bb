//! The traceroute measurement: its options, limits and result.
//!
//! The probe sends packets with a growing TTL. Each router on the path
//! answers the packet whose TTL runs out at it, which reveals the path hop
//! by hop until the target itself answers.
//!
//! What kind of packet is a choice ([`TraceProtocol`]), because networks
//! treat them differently: a firewall that drops ICMP echo requests may let
//! a TCP connection to port 443 through, and routers that spread traffic
//! over several links decide by protocol and port which link a packet takes.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::dns::DNS_PORT;
use crate::http::BLOCKED_PORTS;
use crate::target::{self, IpVersion, MAX_TARGET_LEN};

/// Paths on the Internet are rarely longer than this, which is also the
/// default of the classic tools.
pub const MAX_HOPS: u8 = 30;

pub const DEFAULT_QUERIES: u8 = 3;
pub const MAX_QUERIES: u8 = 5;

/// The first port of the range the classic `traceroute` sends its UDP
/// datagrams to, where nothing is expected to listen. A request cannot name
/// another: which UDP ports of a host answer "closed" is what a port scan
/// looks for, and a probe is not to be one.
pub const UDP_PORT: u16 = 33434;
/// The port a web server listens on, which firewalls let through more often
/// than anything else.
pub const DEFAULT_TCP_PORT: u16 = 80;

/// The kind of packet a traceroute or an MTR sends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceProtocol {
    /// Echo requests, as `ping` sends them. The target answers with an echo
    /// reply.
    #[default]
    Icmp,
    /// Datagrams to [`UDP_PORT`]. The target answers that the port is
    /// closed; if a firewall drops them, it is not seen.
    Udp,
    /// Connection attempts to a port. The target answers by accepting or
    /// refusing the connection, which is closed again at once; the result
    /// does not say which of the two it was.
    Tcp,
}

impl TraceProtocol {
    /// The name as requests spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Icmp => "icmp",
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    /// The port packets go to unless the request names one. ICMP has none.
    pub fn default_port(self) -> Option<u16> {
        match self {
            Self::Icmp => None,
            Self::Udp => Some(UDP_PORT),
            Self::Tcp => Some(DEFAULT_TCP_PORT),
        }
    }

    /// Checks a requested port against the protocol: only TCP takes one,
    /// and there is no port 0 to connect to.
    pub fn accepts(self, port: Option<u16>) -> bool {
        match (self, port) {
            (_, None) => true,
            (Self::Tcp, Some(port)) => port != 0,
            (Self::Icmp | Self::Udp, Some(_)) => false,
        }
    }

    /// The requested port, if it is one a path is not traced to: that of a
    /// well-known service that takes no part in the web, such as SSH or
    /// SMTP. A TCP trace ends in a connection attempt, and its answer says
    /// whether something listens there: asked for one such port after
    /// another, the probes would be scanning for those services. The ports
    /// are the ones an HTTP measurement refuses; a name server's stays,
    /// which a DNS measurement connects to as well.
    pub fn refuses(self, port: Option<u16>) -> Option<u16> {
        port.filter(|port| *port != DNS_PORT && BLOCKED_PORTS.contains(port))
    }
}

// A hop that stays silent costs one timeout, so `MAX_HOPS` times the longest
// timeout bounds how long a measurement can take. The API's own timeout for a
// test must stay above that.
pub const DEFAULT_TIMEOUT_MS: u64 = 1_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 1_500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TracerouteOptions {
    /// Hostname or IP address to trace the path to.
    pub target: String,
    /// The trace stops at this TTL even if the target has not answered.
    pub max_hops: u8,
    /// Packets sent per hop.
    pub queries: u8,
    /// How long to wait for the answers of one hop.
    pub timeout_ms: u64,
    /// Restricts a hostname to one address family. Without it IPv4 is preferred.
    pub ip_version: Option<IpVersion>,
    /// The kind of packet to send.
    pub protocol: TraceProtocol,
    /// The port to connect to, for TCP only. Without it,
    /// [`DEFAULT_TCP_PORT`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl Default for TracerouteOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            max_hops: MAX_HOPS,
            queries: DEFAULT_QUERIES,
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
    #[error("maxHops must be between 1 and {}", MAX_HOPS)]
    MaxHops,
    #[error("queries must be between 1 and {}", MAX_QUERIES)]
    Queries,
    #[error("timeout must be between {} and {} ms", MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)]
    Timeout,
    #[error("port must be between 1 and 65535, and only applies to the tcp protocol")]
    Port,
    #[error("port {0} belongs to a service that a path is not traced to")]
    BlockedPort(u16),
}

impl TracerouteOptions {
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
        if !(1..=MAX_HOPS).contains(&self.max_hops) {
            return Err(OptionsError::MaxHops);
        }
        if !(1..=MAX_QUERIES).contains(&self.queries) {
            return Err(OptionsError::Queries);
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(OptionsError::Timeout);
        }
        if !self.protocol.accepts(self.port) {
            return Err(OptionsError::Port);
        }
        if let Some(port) = self.protocol.refuses(self.port) {
            return Err(OptionsError::BlockedPort(port));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TracerouteResult {
    pub target: String,
    /// The address the path was traced to.
    pub resolved_address: IpAddr,
    /// Whether the target itself answered. When it did, the last hop is the
    /// target.
    pub reached: bool,
    /// One entry per TTL tried, starting at 1.
    pub hops: Vec<Hop>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    pub ttl: u8,
    /// One entry per packet sent with this TTL.
    pub probes: Vec<HopProbe>,
}

/// What came back for one packet.
///
/// `from` is who answered. It is left out when that address is private: a
/// probe does not reveal the layout of the network it sits in. The API
/// leaves it out as well, with the hostname, at the first hop and for a
/// router in the network the probe connects from, which would say where the
/// probe is. `hostname` is the name a reverse lookup gave for that address,
/// if it gave one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum HopProbe {
    /// A router reported that the packet's TTL ran out there, or the target
    /// answered the packet.
    #[serde(rename_all = "camelCase")]
    Reply {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        rtt_ms: f64,
    },
    /// A router or the target answered with "destination unreachable". The
    /// trace ends at this hop.
    #[serde(rename_all = "camelCase")]
    Unreachable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        rtt_ms: f64,
        code: u8,
    },
    Timeout,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn options_fill_in_defaults_when_deserialised() {
        let options: TracerouteOptions =
            serde_json::from_value(json!({ "target": "ping.bb" })).unwrap();

        assert_eq!(options, TracerouteOptions::new("ping.bb"));
        assert_eq!(options.max_hops, 30);
        assert_eq!(options.queries, 3);
        assert_eq!(options.validate(), Ok(()));
    }

    #[test]
    fn options_use_camel_case_names() {
        let options: TracerouteOptions = serde_json::from_value(json!({
            "target": "ping.bb",
            "maxHops": 12,
            "queries": 1,
            "timeoutMs": 500,
            "ipVersion": "v6",
        }))
        .unwrap();

        assert_eq!(options.max_hops, 12);
        assert_eq!(options.queries, 1);
        assert_eq!(options.timeout_ms, 500);
        assert_eq!(options.ip_version, Some(IpVersion::V6));
    }

    #[test]
    fn options_reject_values_outside_the_limits() {
        let invalid = |change: fn(&mut TracerouteOptions)| {
            let mut options = TracerouteOptions::new("ping.bb");
            change(&mut options);
            options.validate().unwrap_err()
        };

        assert_eq!(invalid(|o| o.target.clear()), OptionsError::Target);
        assert_eq!(
            invalid(|o| o.target = "ping.bb/path".into()),
            OptionsError::Target
        );
        assert_eq!(invalid(|o| o.max_hops = 0), OptionsError::MaxHops);
        assert_eq!(
            invalid(|o| o.max_hops = MAX_HOPS + 1),
            OptionsError::MaxHops
        );
        assert_eq!(invalid(|o| o.queries = 0), OptionsError::Queries);
        assert_eq!(
            invalid(|o| o.queries = MAX_QUERIES + 1),
            OptionsError::Queries
        );
        assert_eq!(invalid(|o| o.timeout_ms = 50), OptionsError::Timeout);
        assert_eq!(invalid(|o| o.timeout_ms = 5_000), OptionsError::Timeout);
        // ICMP has no ports, the UDP port is not a choice, and nothing has
        // a port 0.
        assert_eq!(invalid(|o| o.port = Some(80)), OptionsError::Port);
        assert_eq!(
            invalid(|o| {
                o.protocol = TraceProtocol::Udp;
                o.port = Some(53);
            }),
            OptionsError::Port
        );
        assert_eq!(
            invalid(|o| {
                o.protocol = TraceProtocol::Tcp;
                o.port = Some(0);
            }),
            OptionsError::Port
        );
    }

    #[test]
    fn a_path_is_not_traced_to_the_port_of_a_service_that_is_not_the_webs() {
        let to = |port: u16| {
            let mut options = TracerouteOptions::new("ping.bb");
            options.protocol = TraceProtocol::Tcp;
            options.port = Some(port);
            options.validate()
        };

        // SSH, SMTP and IMAP are what a scan would look for.
        for port in [22, 25, 143] {
            assert_eq!(to(port), Err(OptionsError::BlockedPort(port)));
        }
        // A web server on any port, and a name server.
        for port in [80, 443, 8080, 8443, 53, 65535] {
            assert_eq!(to(port), Ok(()), "{port}");
        }
        let message = to(22).unwrap_err().to_string();
        assert_eq!(
            message,
            "port 22 belongs to a service that a path is not traced to"
        );
    }

    #[test]
    fn the_kind_of_packet_is_a_choice_and_icmp_unless_said() {
        let options: TracerouteOptions =
            serde_json::from_value(json!({ "target": "ping.bb" })).unwrap();
        assert_eq!(options.protocol, TraceProtocol::Icmp);
        assert_eq!(options.protocol.default_port(), None);

        let options: TracerouteOptions =
            serde_json::from_value(json!({ "target": "ping.bb", "protocol": "udp" })).unwrap();
        assert_eq!(options.validate(), Ok(()));
        assert_eq!(options.protocol.default_port(), Some(33434));

        let request = json!({ "target": "ping.bb", "protocol": "tcp", "port": 443 });
        let options: TracerouteOptions = serde_json::from_value(request).unwrap();
        assert_eq!(options.validate(), Ok(()));
        assert_eq!(
            (options.protocol, options.port),
            (TraceProtocol::Tcp, Some(443))
        );
        assert_eq!(TraceProtocol::Tcp.default_port(), Some(80));

        // Written back, a port that was not asked for is not made up.
        let written = serde_json::to_value(TracerouteOptions::new("ping.bb")).unwrap();
        assert_eq!(written["protocol"], "icmp");
        assert!(written.get("port").is_none());
        assert!(
            serde_json::from_value::<TracerouteOptions>(
                json!({ "target": "ping.bb", "protocol": "sctp" })
            )
            .is_err()
        );
    }

    #[test]
    fn the_longest_trace_fits_the_time_the_api_waits() {
        // The API fails a test after 60 seconds.
        let worst_case_ms = u64::from(MAX_HOPS) * MAX_TIMEOUT_MS;

        assert!(worst_case_ms <= 45_000, "{worst_case_ms} ms");
    }

    #[test]
    fn a_hop_serialises_its_probes_with_a_status_tag() {
        let hop = Hop {
            ttl: 3,
            probes: vec![
                HopProbe::Reply {
                    from: Some("192.0.2.1".parse().unwrap()),
                    hostname: Some("router.example".into()),
                    rtt_ms: 4.2,
                },
                HopProbe::Reply {
                    from: None,
                    hostname: None,
                    rtt_ms: 1.5,
                },
                HopProbe::Unreachable {
                    from: Some("192.0.2.9".parse().unwrap()),
                    hostname: None,
                    rtt_ms: 7.0,
                    code: 1,
                },
                HopProbe::Timeout,
            ],
        };
        let value = json!({
            "ttl": 3,
            "probes": [
                { "status": "reply", "from": "192.0.2.1", "hostname": "router.example", "rttMs": 4.2 },
                { "status": "reply", "rttMs": 1.5 },
                { "status": "unreachable", "from": "192.0.2.9", "rttMs": 7.0, "code": 1 },
                { "status": "timeout" },
            ],
        });

        assert_eq!(serde_json::to_value(&hop).unwrap(), value);
        assert_eq!(serde_json::from_value::<Hop>(value).unwrap(), hop);
    }
}
