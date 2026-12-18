//! The ping measurement: its options, limits and result.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::target::{self, MAX_TARGET_LEN};

pub use crate::target::IpVersion;

pub const DEFAULT_PACKETS: u16 = 3;
pub const MAX_PACKETS: u16 = 16;

pub const DEFAULT_INTERVAL_MS: u64 = 500;
pub const MIN_INTERVAL_MS: u64 = 200;
pub const MAX_INTERVAL_MS: u64 = 2_000;

pub const DEFAULT_TIMEOUT_MS: u64 = 2_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 5_000;

/// 56 payload bytes plus the 8-byte ICMP header gives the classic 64 bytes.
pub const DEFAULT_PAYLOAD_SIZE: u16 = 56;
/// Kept below the common 1500-byte MTU so a probe never sends fragments.
pub const MAX_PAYLOAD_SIZE: u16 = 1_400;

pub const DEFAULT_TTL: u8 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PingOptions {
    /// Hostname or IP address to ping.
    pub target: String,
    pub packets: u16,
    pub interval_ms: u64,
    /// How long to wait for each reply.
    pub timeout_ms: u64,
    pub payload_size: u16,
    pub ttl: u8,
    /// Restricts a hostname to one address family. Without it IPv4 is preferred.
    pub ip_version: Option<IpVersion>,
}

impl Default for PingOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            packets: DEFAULT_PACKETS,
            interval_ms: DEFAULT_INTERVAL_MS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            payload_size: DEFAULT_PAYLOAD_SIZE,
            ttl: DEFAULT_TTL,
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
    #[error("packets must be between 1 and {}", MAX_PACKETS)]
    Packets,
    #[error(
        "interval must be between {} and {} ms",
        MIN_INTERVAL_MS,
        MAX_INTERVAL_MS
    )]
    Interval,
    #[error("timeout must be between {} and {} ms", MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)]
    Timeout,
    #[error("payload size must be at most {} bytes", MAX_PAYLOAD_SIZE)]
    PayloadSize,
    #[error("ttl must be at least 1")]
    Ttl,
}

impl PingOptions {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            ..Self::default()
        }
    }

    /// Enforces the limits that keep a probe from being used to flood a
    /// target. The API and the probe both call this: the probe must not trust
    /// that the API already did.
    pub fn validate(&self) -> Result<(), OptionsError> {
        if !target::is_valid(&self.target) {
            return Err(OptionsError::Target);
        }
        if !(1..=MAX_PACKETS).contains(&self.packets) {
            return Err(OptionsError::Packets);
        }
        if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&self.interval_ms) {
            return Err(OptionsError::Interval);
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(OptionsError::Timeout);
        }
        if self.payload_size > MAX_PAYLOAD_SIZE {
            return Err(OptionsError::PayloadSize);
        }
        if self.ttl == 0 {
            return Err(OptionsError::Ttl);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingResult {
    pub target: String,
    /// The address that was actually pinged.
    pub resolved_address: IpAddr,
    /// One entry per packet sent, ordered by sequence number.
    pub packets: Vec<PingPacket>,
    pub stats: PingStats,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingPacket {
    pub seq: u16,
    #[serde(flatten)]
    pub outcome: PacketOutcome,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum PacketOutcome {
    #[serde(rename_all = "camelCase")]
    Reply {
        rtt_ms: f64,
        /// TTL (hop limit for IPv6) of the reply, when the OS reports it.
        ttl: Option<u8>,
        /// Size of the ICMP message, header included.
        bytes: usize,
    },
    Timeout,
    /// A router or the target answered with "destination unreachable".
    ///
    /// Here and in `TimeExceeded`, `from` is who answered. It is left out
    /// when that address is private: a probe does not reveal the layout of
    /// the network it sits in. The API leaves it out as well when it is in
    /// the network the probe connects from, and for a ping that was sent
    /// with a TTL of 1, which only reaches the probe's own gateway.
    Unreachable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<IpAddr>,
        code: u8,
    },
    /// The packet's TTL ran out at a router before it reached the target.
    TimeExceeded {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<IpAddr>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingStats {
    pub sent: u16,
    pub received: u16,
    pub loss_percent: f64,
    /// Absent when no reply arrived.
    pub rtt: Option<RttSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RttSummary {
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    /// Population standard deviation, as reported by iputils `ping`.
    pub mdev_ms: f64,
}

impl PingStats {
    pub fn from_packets(packets: &[PingPacket]) -> Self {
        let rtts: Vec<f64> = packets
            .iter()
            .filter_map(|packet| match packet.outcome {
                PacketOutcome::Reply { rtt_ms, .. } => Some(rtt_ms),
                _ => None,
            })
            .collect();

        Self::from_rtts(packets.len(), &rtts)
    }

    /// Summarises `sent` packets of which those with the round-trip times
    /// `rtts`, in milliseconds, were answered.
    pub fn from_rtts(sent: usize, rtts: &[f64]) -> Self {
        let received = rtts.len();
        let loss_percent = if sent == 0 {
            0.0
        } else {
            round_to(100.0 * (sent - received) as f64 / sent as f64, 2)
        };

        let rtt = (!rtts.is_empty()).then(|| {
            let count = rtts.len() as f64;
            let avg = rtts.iter().sum::<f64>() / count;
            let mean_square = rtts.iter().map(|rtt| rtt * rtt).sum::<f64>() / count;
            RttSummary {
                min_ms: rtts.iter().copied().fold(f64::INFINITY, f64::min),
                avg_ms: round_to(avg, 3),
                max_ms: rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                // Rounding error can push the variance slightly below zero.
                mdev_ms: round_to((mean_square - avg * avg).max(0.0).sqrt(), 3),
            }
        });

        Self {
            sent: sent as u16,
            received: received as u16,
            loss_percent,
            rtt,
        }
    }
}

fn round_to(value: f64, decimals: i32) -> f64 {
    let factor = 10f64.powi(decimals);
    (value * factor).round() / factor
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn reply(seq: u16, rtt_ms: f64) -> PingPacket {
        PingPacket {
            seq,
            outcome: PacketOutcome::Reply {
                rtt_ms,
                ttl: Some(57),
                bytes: 64,
            },
        }
    }

    #[test]
    fn stats_summarise_replies_and_losses() {
        let packets = [
            reply(0, 10.0),
            PingPacket {
                seq: 1,
                outcome: PacketOutcome::Timeout,
            },
            reply(2, 20.0),
            reply(3, 30.0),
        ];

        let stats = PingStats::from_packets(&packets);

        assert_eq!(stats.sent, 4);
        assert_eq!(stats.received, 3);
        assert_eq!(stats.loss_percent, 25.0);
        assert_eq!(
            stats.rtt,
            Some(RttSummary {
                min_ms: 10.0,
                avg_ms: 20.0,
                max_ms: 30.0,
                mdev_ms: 8.165,
            })
        );
    }

    #[test]
    fn stats_without_replies_have_no_rtt() {
        let packets = [PingPacket {
            seq: 0,
            outcome: PacketOutcome::Timeout,
        }];

        let stats = PingStats::from_packets(&packets);

        assert_eq!(stats.loss_percent, 100.0);
        assert_eq!(stats.rtt, None);
    }

    #[test]
    fn packets_serialise_flat_with_a_status_tag() {
        assert_eq!(
            serde_json::to_value(reply(1, 4.2)).unwrap(),
            json!({ "seq": 1, "status": "reply", "rttMs": 4.2, "ttl": 57, "bytes": 64 })
        );

        let exceeded = PingPacket {
            seq: 2,
            outcome: PacketOutcome::TimeExceeded {
                from: Some("192.0.2.1".parse().unwrap()),
            },
        };
        let value = json!({ "seq": 2, "status": "timeExceeded", "from": "192.0.2.1" });
        assert_eq!(serde_json::to_value(&exceeded).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<PingPacket>(value).unwrap(),
            exceeded
        );
    }

    #[test]
    fn a_hidden_router_address_is_left_out() {
        let exceeded = PingPacket {
            seq: 0,
            outcome: PacketOutcome::TimeExceeded { from: None },
        };
        let value = json!({ "seq": 0, "status": "timeExceeded" });

        assert_eq!(serde_json::to_value(&exceeded).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<PingPacket>(value).unwrap(),
            exceeded
        );
    }

    #[test]
    fn options_fill_in_defaults_when_deserialised() {
        let options: PingOptions = serde_json::from_value(json!({ "target": "ping.bb" })).unwrap();

        assert_eq!(options, PingOptions::new("ping.bb"));
        assert_eq!(options.validate(), Ok(()));
    }

    #[test]
    fn options_reject_values_outside_the_limits() {
        let invalid = |change: fn(&mut PingOptions)| {
            let mut options = PingOptions::new("ping.bb");
            change(&mut options);
            options.validate().unwrap_err()
        };

        assert_eq!(invalid(|o| o.target.clear()), OptionsError::Target);
        assert_eq!(
            invalid(|o| o.target = "ping.bb; rm -rf /".into()),
            OptionsError::Target
        );
        assert_eq!(invalid(|o| o.packets = 0), OptionsError::Packets);
        assert_eq!(
            invalid(|o| o.packets = MAX_PACKETS + 1),
            OptionsError::Packets
        );
        assert_eq!(invalid(|o| o.interval_ms = 10), OptionsError::Interval);
        assert_eq!(invalid(|o| o.timeout_ms = 60_000), OptionsError::Timeout);
        assert_eq!(
            invalid(|o| o.payload_size = MAX_PAYLOAD_SIZE + 1),
            OptionsError::PayloadSize
        );
        assert_eq!(invalid(|o| o.ttl = 0), OptionsError::Ttl);
    }
}
