//! The traceroute measurement: its options, limits and result.
//!
//! The probe sends ICMP echo requests with a growing TTL. Each router on the
//! path answers the request whose TTL runs out at it, which reveals the path
//! hop by hop until the target itself answers.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::target::{self, IpVersion, MAX_TARGET_LEN};

/// Paths on the Internet are rarely longer than this, which is also the
/// default of the classic tools.
pub const MAX_HOPS: u8 = 30;

pub const DEFAULT_QUERIES: u8 = 3;
pub const MAX_QUERIES: u8 = 5;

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
}

impl Default for TracerouteOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            max_hops: MAX_HOPS,
            queries: DEFAULT_QUERIES,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            ip_version: None,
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
/// probe does not reveal the layout of the network it sits in. `hostname` is
/// the name a reverse lookup gave for that address, if it gave one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum HopProbe {
    /// A router reported that the packet's TTL ran out there, or the target
    /// answered the echo request.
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
