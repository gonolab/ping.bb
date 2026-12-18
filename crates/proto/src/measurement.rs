//! Measurements as the API, its clients and the probes exchange them.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::dns::{self, DnsOptions, DnsResult};
use crate::http::{self, HttpOptions, HttpResult};
use crate::location::{self, LocationFilter, ProbeLocation, SelectionError};
use crate::mtr::{self, MtrHop, MtrOptions, MtrResult};
use crate::ping::{self, PingOptions, PingResult};
use crate::traceroute::{self, TracerouteOptions, TracerouteResult};

pub const DEFAULT_PROBE_LIMIT: u16 = 1;
pub const MAX_PROBE_LIMIT: u16 = 50;

/// What to measure. The `type` field selects the kind of measurement and the
/// remaining fields are that kind's options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum MeasurementRequest {
    Ping(PingOptions),
    Traceroute(TracerouteOptions),
    Dns(DnsOptions),
    Http(HttpOptions),
    Mtr(MtrOptions),
}

/// Why a measurement's options were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OptionsError {
    #[error(transparent)]
    Ping(#[from] ping::OptionsError),
    #[error(transparent)]
    Traceroute(#[from] traceroute::OptionsError),
    #[error(transparent)]
    Dns(#[from] dns::OptionsError),
    #[error(transparent)]
    Http(#[from] http::OptionsError),
    #[error(transparent)]
    Mtr(#[from] mtr::OptionsError),
}

impl MeasurementRequest {
    pub fn validate(&self) -> Result<(), OptionsError> {
        match self {
            Self::Ping(options) => Ok(options.validate()?),
            Self::Traceroute(options) => Ok(options.validate()?),
            Self::Dns(options) => Ok(options.validate()?),
            Self::Http(options) => Ok(options.validate()?),
            Self::Mtr(options) => Ok(options.validate()?),
        }
    }

    /// The measurement type as it is named in requests.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ping(_) => "ping",
            Self::Traceroute(_) => "traceroute",
            Self::Dns(_) => "dns",
            Self::Http(_) => "http",
            Self::Mtr(_) => "mtr",
        }
    }

    /// What one probe running this measurement takes from a caller's
    /// allowance, in tests.
    ///
    /// Most measurements are a handful of packets and count as one test. A
    /// traceroute sends up to 150 and keeps a probe busy for much longer, so
    /// it counts as two. An MTR is a traceroute repeated: two for up to four
    /// rounds, and one more for every four rounds beyond that.
    pub fn cost(&self) -> u32 {
        match self {
            // A trace asks a handful of servers instead of one.
            Self::Dns(options) if options.trace => 2,
            Self::Ping(_) | Self::Dns(_) | Self::Http(_) => 1,
            Self::Traceroute(_) => 2,
            Self::Mtr(options) => 1 + u32::from(options.packets).div_ceil(4).max(1),
        }
    }

    /// Every name and address the request mentions, as it spells them: all
    /// that the blocklist has to be asked about.
    ///
    /// The name a DNS measurement asks for counts as well. The probe sends
    /// nothing there itself, but the resolver it asks does, on its behalf.
    pub fn hosts(&self) -> Vec<&str> {
        let (target, other) = match self {
            Self::Ping(options) => (&options.target, None),
            Self::Traceroute(options) => (&options.target, None),
            Self::Dns(options) => (&options.target, options.resolver.as_ref()),
            Self::Http(options) => (&options.target, options.host.as_ref()),
            Self::Mtr(options) => (&options.target, None),
        };
        std::iter::once(target)
            .chain(other)
            .map(String::as_str)
            .collect()
    }

    /// The host the probe itself sends traffic to, as the request names
    /// it: the target, or for a DNS measurement the resolver. `None` for a
    /// DNS measurement that names no resolver, which asks the probe's own.
    pub fn destination(&self) -> Option<&str> {
        match self {
            Self::Ping(options) => Some(&options.target),
            Self::Traceroute(options) => Some(&options.target),
            Self::Dns(options) => options.resolver.as_deref(),
            Self::Http(options) => Some(&options.target),
            Self::Mtr(options) => Some(&options.target),
        }
    }

    /// Who the measurement sends traffic to, in the one spelling every
    /// request for the same host shares. The API counts measurements per
    /// target by this.
    ///
    /// For a DNS measurement that is the resolver it names; the queried name
    /// if it names none, since the probes' own resolvers are theirs to load.
    pub fn aim(&self) -> String {
        let host = match self {
            Self::Ping(options) => &options.target,
            Self::Traceroute(options) => &options.target,
            Self::Dns(options) => options.resolver.as_ref().unwrap_or(&options.target),
            Self::Http(options) => &options.target,
            Self::Mtr(options) => &options.target,
        };
        match host.parse::<IpAddr>() {
            // Written out again so that every spelling of an address is one.
            Ok(address) => address.to_canonical().to_string(),
            Err(_) => host.trim_end_matches('.').to_ascii_lowercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum MeasurementResult {
    Ping(PingResult),
    Traceroute(TracerouteResult),
    Dns(DnsResult),
    /// Boxed because it is several times the size of the other results.
    Http(Box<HttpResult>),
    Mtr(MtrResult),
}

impl MeasurementResult {
    /// The type of the measurement this is the result of, as requests name
    /// it.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ping(_) => "ping",
            Self::Traceroute(_) => "traceroute",
            Self::Dns(_) => "dns",
            Self::Http(_) => "http",
            Self::Mtr(_) => "mtr",
        }
    }

    /// The address the probe says it sent its traffic to: what
    /// [`MeasurementRequest::destination`] led to. `None` where a DNS
    /// measurement asked the probe's own resolver.
    pub fn measured_address(&self) -> Option<IpAddr> {
        match self {
            Self::Ping(result) => Some(result.resolved_address),
            Self::Traceroute(result) => Some(result.resolved_address),
            Self::Dns(result) => result.resolver,
            Self::Http(result) => Some(result.resolved_address),
            Self::Mtr(result) => Some(result.resolved_address),
        }
    }

    /// What keeps this from being the result of `request`, if anything
    /// does. Whether what it says is true is not something that can be
    /// told from here; only that it has the shape of an answer.
    pub fn mismatch(&self, request: &MeasurementRequest) -> Option<Mismatch> {
        let too_much = match (self, request) {
            (Self::Ping(result), MeasurementRequest::Ping(options)) => {
                result.packets.len() > usize::from(options.packets)
            }
            (Self::Traceroute(result), MeasurementRequest::Traceroute(options)) => {
                let queries = usize::from(options.queries);
                result.hops.len() > usize::from(options.max_hops)
                    || result.hops.iter().any(|hop| hop.probes.len() > queries)
            }
            (Self::Mtr(result), MeasurementRequest::Mtr(options)) => {
                let packets = usize::from(options.packets);
                let too_much =
                    |hop: &MtrHop| hop.rtts_ms.len() > packets || hop.hosts.len() > packets;
                result.hops.len() > usize::from(options.max_hops)
                    || result.hops.iter().any(too_much)
            }
            // What these hold is the target's to decide, within what a
            // probe may send at all.
            (Self::Dns(_), MeasurementRequest::Dns(_))
            | (Self::Http(_), MeasurementRequest::Http(_)) => false,
            _ => return Some(Mismatch::Kind),
        };
        too_much.then_some(Mismatch::Size)
    }
}

/// Why a result cannot be the result of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    #[error("the probe answered with the result of another kind of measurement")]
    Kind,
    /// More packets or hops than were asked for.
    #[error("the probe answered with more than the measurement asked for")]
    Size,
}

/// Where one probe stands with a measurement. A probe runs each measurement
/// once, and that single run is called a test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum TestState {
    InProgress,
    Finished { result: MeasurementResult },
    Failed { error: String },
}

/// Body of `POST /v1/measurements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateMeasurement {
    #[serde(flatten)]
    pub request: MeasurementRequest,
    /// How many probes should run the measurement; one if neither this nor
    /// a limit on the locations is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    /// Where the probes should be. A probe qualifies when it matches any of
    /// the locations; without locations every probe does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<LocationFilter>,
}

impl CreateMeasurement {
    /// Checks how the measurement asks for its probes. The options of the
    /// measurement itself are checked by [`MeasurementRequest::validate`].
    pub fn validate_selection(&self) -> Result<(), SelectionError> {
        location::validate_selection(self.limit, &self.locations)
    }
}

/// Response of `POST /v1/measurements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasurementCreated {
    pub id: String,
    /// How many probes were asked to run it; can be lower than the limit.
    pub probes_count: u16,
}

/// Response of `GET /v1/measurements/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Measurement {
    pub id: String,
    pub status: MeasurementStatus,
    pub request: MeasurementRequest,
    /// One entry per probe that was asked to run the measurement.
    pub results: Vec<ProbeReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MeasurementStatus {
    /// At least one probe has not answered yet.
    InProgress,
    Finished,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub probe: ProbeInfo,
    #[serde(flatten)]
    pub state: TestState,
}

/// The public description of a probe. It deliberately leaves out the probe's
/// IP address: probes are hosted by volunteers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeInfo {
    /// Identifies one connection: a probe gets a new ID when it reconnects.
    pub id: String,
    /// The name the probe's token is listed under at the API. Stable across
    /// reconnects; absent for a probe that connected without a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub version: String,
    /// Whether the probe is run by someone the API's operator does not
    /// know: it connected without a token, and its location is what its
    /// address suggests. What such a probe reports is nobody's word but
    /// its own.
    #[serde(default, skip_serializing_if = "is_false")]
    pub public: bool,
    /// Where the probe is, if the API has been told or could tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<ProbeLocation>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn heavier_measurements_cost_more() {
        let cost = |request: serde_json::Value| {
            serde_json::from_value::<MeasurementRequest>(request)
                .unwrap()
                .cost()
        };

        assert_eq!(
            cost(json!({ "type": "ping", "target": "ping.bb", "packets": 16 })),
            1
        );
        assert_eq!(cost(json!({ "type": "dns", "target": "ping.bb" })), 1);
        assert_eq!(
            cost(json!({ "type": "dns", "target": "ping.bb", "trace": true })),
            2
        );
        assert_eq!(cost(json!({ "type": "http", "target": "ping.bb" })), 1);
        assert_eq!(
            cost(json!({ "type": "traceroute", "target": "ping.bb" })),
            2
        );
        // The default of three rounds, then a step every four.
        assert_eq!(cost(json!({ "type": "mtr", "target": "ping.bb" })), 2);
        for (packets, expected) in [(1, 2), (4, 2), (5, 3), (8, 3), (9, 4), (16, 5)] {
            let request = json!({ "type": "mtr", "target": "ping.bb", "packets": packets });
            assert_eq!(cost(request), expected, "{packets} rounds");
        }
    }

    #[test]
    fn every_spelling_of_a_target_is_counted_as_one() {
        let aim = |body: serde_json::Value| {
            let request: MeasurementRequest = serde_json::from_value(body).unwrap();
            request.aim()
        };

        assert_eq!(
            aim(json!({ "type": "ping", "target": "Ping.BB." })),
            "ping.bb"
        );
        assert_eq!(
            aim(json!({ "type": "http", "target": "ping.bb" })),
            "ping.bb"
        );
        assert_eq!(
            aim(json!({ "type": "mtr", "target": "2001:DB8:0:0::1" })),
            "2001:db8::1"
        );
        assert_eq!(
            aim(json!({ "type": "traceroute", "target": "::ffff:192.0.2.1" })),
            "192.0.2.1"
        );
    }

    #[test]
    fn a_dns_measurement_is_counted_against_the_resolver_it_names() {
        let aim = |body: serde_json::Value| {
            let request: MeasurementRequest = serde_json::from_value(body).unwrap();
            request.aim()
        };

        assert_eq!(
            aim(json!({ "type": "dns", "target": "ping.bb", "resolver": "1.1.1.1" })),
            "1.1.1.1"
        );
        assert_eq!(
            aim(json!({ "type": "dns", "target": "ping.bb" })),
            "ping.bb"
        );
    }

    #[test]
    fn a_request_mentions_its_target_and_whatever_else_it_names() {
        let hosts = |body: serde_json::Value| -> Vec<String> {
            let request: MeasurementRequest = serde_json::from_value(body).unwrap();
            request.hosts().into_iter().map(str::to_owned).collect()
        };

        assert_eq!(
            hosts(json!({ "type": "ping", "target": "ping.bb" })),
            ["ping.bb"]
        );
        assert_eq!(
            hosts(json!({ "type": "mtr", "target": "192.0.2.1" })),
            ["192.0.2.1"]
        );
        assert_eq!(
            hosts(json!({ "type": "dns", "target": "ping.bb" })),
            ["ping.bb"]
        );
        assert_eq!(
            hosts(json!({ "type": "dns", "target": "ping.bb", "resolver": "1.1.1.1" })),
            ["ping.bb", "1.1.1.1"]
        );
        assert_eq!(
            hosts(json!({ "type": "http", "target": "192.0.2.1", "host": "ping.bb" })),
            ["192.0.2.1", "ping.bb"]
        );
    }

    #[test]
    fn a_request_body_carries_its_options_next_to_the_type() {
        let body = json!({ "type": "ping", "target": "ping.bb", "packets": 5, "limit": 3 });

        let create: CreateMeasurement = serde_json::from_value(body).unwrap();

        let MeasurementRequest::Ping(options) = &create.request else {
            panic!("expected a ping request, got {:?}", create.request);
        };
        assert_eq!(options.target, "ping.bb");
        assert_eq!(options.packets, 5);
        assert_eq!(create.limit, Some(3));
        assert_eq!(create.locations, []);
        assert_eq!(create.validate_selection(), Ok(()));
    }

    #[test]
    fn a_request_body_can_say_where_the_probes_should_be() {
        let body = json!({
            "type": "ping",
            "target": "ping.bb",
            "locations": [{ "country": "JP", "limit": 2 }, { "continent": "EU", "limit": 1 }],
        });

        let create: CreateMeasurement = serde_json::from_value(body.clone()).unwrap();

        assert_eq!(create.limit, None);
        assert_eq!(create.locations.len(), 2);
        assert_eq!(create.locations[0].country.as_deref(), Some("JP"));
        assert_eq!(create.locations[0].limit, Some(2));
        assert_eq!(create.validate_selection(), Ok(()));
        // The options of the measurement are not disturbed by the fields
        // next to them.
        assert_eq!(
            create.request,
            MeasurementRequest::Ping(PingOptions::new("ping.bb"))
        );

        let mixed = json!({
            "type": "ping",
            "target": "ping.bb",
            "limit": 3,
            "locations": [{ "country": "JP", "limit": 2 }],
        });
        let create: CreateMeasurement = serde_json::from_value(mixed).unwrap();
        assert_eq!(create.validate_selection(), Err(SelectionError::BothLimits));
    }

    #[test]
    fn the_type_selects_the_kind_of_measurement() {
        let body = json!({ "type": "traceroute", "target": "ping.bb", "maxHops": 12 });

        let create: CreateMeasurement = serde_json::from_value(body).unwrap();

        let MeasurementRequest::Traceroute(options) = &create.request else {
            panic!("expected a traceroute request, got {:?}", create.request);
        };
        assert_eq!(options.max_hops, 12);
        assert_eq!(create.request.validate(), Ok(()));
    }

    #[test]
    fn each_kind_enforces_its_own_limits() {
        let body = json!({ "type": "traceroute", "target": "ping.bb", "maxHops": 99 });

        let create: CreateMeasurement = serde_json::from_value(body).unwrap();

        assert_eq!(
            create.request.validate(),
            Err(OptionsError::Traceroute(traceroute::OptionsError::MaxHops))
        );
    }

    #[test]
    fn the_probe_limit_may_be_left_out() {
        let body = json!({ "type": "ping", "target": "ping.bb" });

        let create: CreateMeasurement = serde_json::from_value(body.clone()).unwrap();

        assert_eq!(create.limit, None);
        assert_eq!(create.validate_selection(), Ok(()));
        assert_eq!(serde_json::to_value(&create).unwrap()["limit"], json!(null));
        assert_eq!(
            serde_json::to_value(&create).unwrap().get("locations"),
            None
        );
    }

    #[test]
    fn an_unknown_measurement_type_is_rejected() {
        let body = json!({ "type": "teleport", "target": "ping.bb" });

        assert!(serde_json::from_value::<CreateMeasurement>(body).is_err());
    }

    #[test]
    fn a_probe_report_is_flat() {
        let report = ProbeReport {
            probe: ProbeInfo {
                id: "p1".into(),
                name: Some("tokyo-1".into()),
                version: "0.1.0".into(),
                public: false,
                location: None,
            },
            state: TestState::Failed {
                error: "probe disconnected".into(),
            },
        };
        let value = json!({
            "probe": { "id": "p1", "name": "tokyo-1", "version": "0.1.0" },
            "status": "failed",
            "error": "probe disconnected",
        });

        assert_eq!(serde_json::to_value(&report).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<ProbeReport>(value).unwrap(),
            report
        );
    }
}
