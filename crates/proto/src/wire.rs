//! The protocol between a probe and the API.
//!
//! A probe opens a WebSocket to [`PROBE_WS_PATH`], presenting its token in the
//! `Authorization` header of the handshake if it has one, and sends
//! [`ProbeMessage::Hello`]. From then on both sides exchange JSON text frames:
//! the API says what must not be measured, where its service is described,
//! and asks for measurements; the probe reports on them. Liveness is checked with WebSocket ping frames
//! rather than with messages of our own.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::blocklist::Network;
use crate::measurement::{MeasurementRequest, TestState};

/// Bumped on changes an older peer cannot ignore. The API refuses probes that
/// speak another version.
pub const PROTOCOL_VERSION: u32 = 1;

pub const PROBE_WS_PATH: &str = "/v1/probes/ws";

/// The longest message a probe may send, as the JSON text it is sent as. A
/// report holds one result, a few kilobytes as a rule. The API ends the
/// connection of a probe that sends more, so a probe has to stay within
/// this whatever a target answered it.
pub const MAX_PROBE_MESSAGE_BYTES: usize = 64 * 1024;

/// The longest message the API may send, as the JSON text it is sent as.
/// The longest it has is the blocklist, a dozen to fifty bytes an entry; a
/// probe ends the connection to an API that sends more, so that an API it
/// was pointed at by mistake cannot have it read without end.
pub const MAX_API_MESSAGE_BYTES: usize = 1024 * 1024;

/// How often the API pings a probe.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// Either side gives up on a connection that stayed silent this long.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(75);

/// The WebSocket close codes with which the API tells a probe that coming
/// straight back is no use. Any other code says nothing about that.
pub mod close {
    /// The API has no room for this probe now: it has all the probes it
    /// takes, or all it takes from where this one is. This is the code the
    /// WebSocket standard has for "try again later".
    pub const NO_ROOM: u16 = 1013;
    /// The probe is older than the API accepts, and has to be upgraded.
    pub const OUTDATED: u16 = 4000;
}

/// The most addresses a probe may say are its own in its hello.
pub const MAX_PROBE_ADDRESSES: usize = 8;

/// Sent by a probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ProbeMessage {
    /// Must be the first message on a connection.
    Hello {
        protocol: u32,
        version: String,
        /// Addresses of the probe's machine that the API cannot see: it
        /// knows the one the probe connects from. Whoever runs the probe
        /// names them, at most [`MAX_PROBE_ADDRESSES`], for a machine whose
        /// public address is held by a router in front of it, or that has
        /// one of the other family. The probe is not asked to measure them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        addresses: Vec<IpAddr>,
    },
    /// The final state of a test the API asked for.
    #[serde(rename_all = "camelCase")]
    Report {
        measurement_id: String,
        state: TestState,
    },
}

/// Sent by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ApiMessage {
    #[serde(rename_all = "camelCase")]
    Measure {
        measurement_id: String,
        request: MeasurementRequest,
    },
    /// The addresses the probe must not measure, in place of those it was
    /// told before. Sent before anything else and again whenever the list
    /// changes; see [`crate::blocklist`]. A probe that came without a token
    /// is sent an empty list once: the API keeps the addresses from it and
    /// looks into where a name leads itself.
    Blocklist { networks: Vec<Network> },
    /// A page about the service this probe works for. The probe names it in
    /// the HTTP requests it sends, so that whoever receives one can find out
    /// what it was and how to have it stopped. Sent before any measurement,
    /// and only by an API that was told its own address.
    About { url: String },
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::ping::PingOptions;

    #[test]
    fn hello_names_the_protocol_version() {
        let hello = ProbeMessage::Hello {
            protocol: PROTOCOL_VERSION,
            version: "0.1.0".into(),
            addresses: Vec::new(),
        };

        assert_eq!(
            serde_json::to_value(&hello).unwrap(),
            json!({ "type": "hello", "protocol": 1, "version": "0.1.0" })
        );
    }

    #[test]
    fn hello_names_the_addresses_a_probe_says_are_its_own() {
        let hello = ProbeMessage::Hello {
            protocol: PROTOCOL_VERSION,
            version: "0.2.5".into(),
            addresses: vec!["203.0.113.7".parse().unwrap()],
        };
        let json = json!({
            "type": "hello", "protocol": 1, "version": "0.2.5", "addresses": ["203.0.113.7"]
        });
        assert_eq!(serde_json::to_value(&hello).unwrap(), json);
        assert_eq!(serde_json::from_value::<ProbeMessage>(json).unwrap(), hello);

        // A probe from before there were any says none.
        let old = json!({ "type": "hello", "protocol": 1, "version": "0.2.4" });
        let ProbeMessage::Hello { addresses, .. } = serde_json::from_value(old).unwrap() else {
            panic!("a hello");
        };
        assert!(addresses.is_empty());
    }

    #[test]
    fn measure_round_trips_through_json() {
        let measure = ApiMessage::Measure {
            measurement_id: "m1".into(),
            request: MeasurementRequest::Ping(PingOptions::new("ping.bb")),
        };

        let value = serde_json::to_value(&measure).unwrap();

        assert_eq!(value["type"], "measure");
        assert_eq!(value["measurementId"], "m1");
        assert_eq!(value["request"]["type"], "ping");
        assert_eq!(value["request"]["target"], "ping.bb");
        assert_eq!(
            serde_json::from_value::<ApiMessage>(value).unwrap(),
            measure
        );
    }

    #[test]
    fn a_blocklist_names_its_networks_as_text() {
        let blocklist = ApiMessage::Blocklist {
            networks: vec!["192.0.2.0/24".parse().unwrap()],
        };
        let value = json!({ "type": "blocklist", "networks": ["192.0.2.0/24"] });

        assert_eq!(serde_json::to_value(&blocklist).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<ApiMessage>(value).unwrap(),
            blocklist
        );
    }

    #[test]
    fn about_names_a_page() {
        let about = ApiMessage::About {
            url: "https://example.com/abuse".into(),
        };
        let value = json!({ "type": "about", "url": "https://example.com/abuse" });

        assert_eq!(serde_json::to_value(&about).unwrap(), value);
        assert_eq!(serde_json::from_value::<ApiMessage>(value).unwrap(), about);
    }

    #[test]
    fn report_nests_the_test_state() {
        let report = ProbeMessage::Report {
            measurement_id: "m1".into(),
            state: TestState::Failed {
                error: "boom".into(),
            },
        };

        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            json!({
                "type": "report",
                "measurementId": "m1",
                "state": { "status": "failed", "error": "boom" },
            })
        );
    }
}
