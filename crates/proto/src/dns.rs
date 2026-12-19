//! The DNS measurement: its options, limits and result.
//!
//! The probe sends one query to a resolver and reports what came back and
//! how long it took. Asked for a trace, it does what a resolver does
//! instead: it starts at a root server and follows the delegations down to
//! a server of the name's own zone, and reports every step on the way.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::http::BLOCKED_PORTS;
use crate::target::{self, IpVersion, MAX_TARGET_LEN};

pub const DEFAULT_TIMEOUT_MS: u64 = 3_000;
pub const MIN_TIMEOUT_MS: u64 = 500;
pub const MAX_TIMEOUT_MS: u64 = 5_000;

/// The most records of one section of a response that a result holds. A
/// server can send some thousands in an answer over TCP, and a result has
/// to fit a message to the API; ordinary answers have a dozen.
pub const MAX_SECTION_RECORDS: usize = 50;

/// The longest text of a record's data that a result holds, in characters.
/// Long enough for the keys and signatures that are the longest of the
/// ordinary records.
pub const MAX_RECORD_VALUE_CHARS: usize = 1024;

/// The port resolvers listen on.
pub const DNS_PORT: u16 = 53;

/// The record types a measurement can ask for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum QueryType {
    #[default]
    A,
    Aaaa,
    Caa,
    Cname,
    /// The keys a zone is signed with.
    Dnskey,
    /// The parent zone's fingerprint of a zone's key.
    Ds,
    Https,
    Mx,
    Ns,
    /// The proof that no name lies between two names of a signed zone.
    Nsec,
    /// How a zone that hides its names behind hashes computes them.
    Nsec3param,
    Ptr,
    /// The signatures over the records of a name.
    Rrsig,
    Soa,
    Srv,
    Svcb,
    Txt,
}

impl QueryType {
    pub const ALL: [Self; 17] = [
        Self::A,
        Self::Aaaa,
        Self::Caa,
        Self::Cname,
        Self::Dnskey,
        Self::Ds,
        Self::Https,
        Self::Mx,
        Self::Ns,
        Self::Nsec,
        Self::Nsec3param,
        Self::Ptr,
        Self::Rrsig,
        Self::Soa,
        Self::Srv,
        Self::Svcb,
        Self::Txt,
    ];

    /// The type's mnemonic, as written in zone files.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Caa => "CAA",
            Self::Cname => "CNAME",
            Self::Dnskey => "DNSKEY",
            Self::Ds => "DS",
            Self::Https => "HTTPS",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Nsec => "NSEC",
            Self::Nsec3param => "NSEC3PARAM",
            Self::Ptr => "PTR",
            Self::Rrsig => "RRSIG",
            Self::Soa => "SOA",
            Self::Srv => "SRV",
            Self::Svcb => "SVCB",
            Self::Txt => "TXT",
        }
    }
}

impl fmt::Display for QueryType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parses a mnemonic in any case, for command lines. The wire format only
/// knows the upper-case form.
impl FromStr for QueryType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|query_type| query_type.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| {
                let known: Vec<&str> = Self::ALL.iter().map(|known| known.as_str()).collect();
                format!(
                    "unknown record type '{s}', expected one of {}",
                    known.join(", ")
                )
            })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    #[default]
    Udp,
    Tcp,
}

impl DnsProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsOptions {
    /// The name to look up. For a `PTR` query this may also be an IP
    /// address, which is turned into its reverse-lookup name.
    pub target: String,
    pub query_type: QueryType,
    /// Hostname or IP address of the resolver to ask. Without it the probe
    /// asks the resolver its own system is configured with.
    pub resolver: Option<String>,
    /// The port the named resolver listens on, if not 53. The probe's own
    /// resolver is always asked on 53.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub protocol: DnsProtocol,
    /// Asks for the DNSSEC records that go with the answer: the signatures
    /// over it, or the proof that there is nothing to answer with.
    pub dnssec: bool,
    /// Follows the delegations from a root server instead of asking a
    /// resolver. Cannot be combined with `resolver`.
    pub trace: bool,
    /// How long to wait for the answer; in a trace, for each one.
    pub timeout_ms: u64,
    /// Restricts a resolver given by hostname to one address family, and a
    /// trace to servers of that family. Without it a trace uses IPv4.
    pub ip_version: Option<IpVersion>,
}

impl Default for DnsOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            query_type: QueryType::default(),
            resolver: None,
            port: None,
            protocol: DnsProtocol::default(),
            dnssec: false,
            trace: false,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            ip_version: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OptionsError {
    #[error(
        "target must be a domain name or IP address of at most {} characters",
        MAX_TARGET_LEN
    )]
    Target,
    #[error(
        "resolver must be a hostname or IP address of at most {} characters",
        MAX_TARGET_LEN
    )]
    Resolver,
    #[error("port must be between 1 and 65535")]
    Port,
    #[error("port only applies to a resolver that the request names")]
    PortWithoutResolver,
    #[error("port {0} belongs to a service that is not DNS and cannot be measured")]
    BlockedPort(u16),
    #[error("a trace starts at the root servers and cannot be given a resolver")]
    TraceWithResolver,
    #[error("timeout must be between {} and {} ms", MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)]
    Timeout,
}

impl DnsOptions {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            ..Self::default()
        }
    }

    /// The API and the probe both call this: the probe must not trust that
    /// the API already did.
    pub fn validate(&self) -> Result<(), OptionsError> {
        if !target::is_valid(&self.target) {
            return Err(OptionsError::Target);
        }
        if let Some(resolver) = &self.resolver
            && !target::is_valid(resolver)
        {
            return Err(OptionsError::Resolver);
        }
        if self.trace && self.resolver.is_some() {
            return Err(OptionsError::TraceWithResolver);
        }
        match self.port {
            None => {}
            Some(0) => return Err(OptionsError::Port),
            Some(_) if self.resolver.is_none() => return Err(OptionsError::PortWithoutResolver),
            // The ports of other well-known services, as for HTTP: a query
            // sent there measures nothing, it only pokes at that service.
            Some(port) if port != DNS_PORT && BLOCKED_PORTS.contains(&port) => {
                return Err(OptionsError::BlockedPort(port));
            }
            Some(_) => {}
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(OptionsError::Timeout);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsResult {
    pub target: String,
    /// The name that was asked for: the target as a fully qualified name, or
    /// the reverse-lookup name of an IP address.
    pub query_name: String,
    pub query_type: QueryType,
    /// The resolver that was asked. Left out when it was the probe's own
    /// system resolver: which one a probe uses says where the probe sits.
    /// In a trace, the server that gave the last answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<IpAddr>,
    /// How the answer came. A query over UDP is asked again over TCP when
    /// the answer did not fit a datagram, so this can say `tcp` where the
    /// request said `udp`.
    pub protocol: DnsProtocol,
    /// From sending the query to having the whole answer. Over TCP this
    /// includes opening the connection. In a trace, the time of the last
    /// step alone.
    pub rtt_ms: f64,
    /// The response code by its conventional name, such as `NOERROR` or
    /// `NXDOMAIN`.
    pub rcode: String,
    pub flags: DnsFlags,
    pub answers: Vec<DnsRecord>,
    /// The authority section: for a name without the requested record this
    /// usually holds the zone's `SOA`.
    pub authority: Vec<DnsRecord>,
    /// In a trace, every server that was asked on the way from the root, in
    /// order. The last step is the answer the fields above repeat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace: Vec<DnsTraceStep>,
    /// Whether the response held more records than `answers` and
    /// `authority` name: each holds the first [`MAX_SECTION_RECORDS`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub records_truncated: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One step of a trace: what one server said.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsTraceStep {
    /// The zone this server was asked as a server of: `.` for a root
    /// server, then whatever zone the step before referred to.
    pub zone: String,
    pub server: IpAddr,
    /// The server's name, as the zone above lists it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// How the server was asked. A step falls back to TCP when the answer
    /// did not fit a datagram.
    pub protocol: DnsProtocol,
    pub rtt_ms: f64,
    pub rcode: String,
    pub flags: DnsFlags,
    pub answers: Vec<DnsRecord>,
    /// For every step but the last, the name servers of the zone the next
    /// step asks.
    pub authority: Vec<DnsRecord>,
    /// As for the result as a whole.
    #[serde(default, skip_serializing_if = "is_false")]
    pub records_truncated: bool,
}

/// Header flags of the response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFlags {
    /// The answer comes from a server that is authoritative for the name.
    pub authoritative: bool,
    /// The answer did not fit and was cut short; asking over TCP avoids that.
    pub truncated: bool,
    pub recursion_available: bool,
    /// The resolver validated the answer with DNSSEC.
    pub authentic_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    /// The record's type by its mnemonic. An answer can hold types other
    /// than the one asked for, such as the `CNAME`s leading to it.
    #[serde(rename = "type")]
    pub record_type: String,
    pub ttl: u32,
    /// The record's data in text form, close to zone-file notation.
    pub value: String,
    /// Whether `value` is only the start of the data: its first
    /// [`MAX_RECORD_VALUE_CHARS`] characters.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn options_fill_in_defaults_when_deserialised() {
        let options: DnsOptions = serde_json::from_value(json!({ "target": "ping.bb" })).unwrap();

        assert_eq!(options, DnsOptions::new("ping.bb"));
        assert_eq!(options.query_type, QueryType::A);
        assert_eq!(options.protocol, DnsProtocol::Udp);
        assert_eq!(options.resolver, None);
        assert_eq!(options.validate(), Ok(()));
    }

    #[test]
    fn options_use_camel_case_names_and_upper_case_types() {
        let options: DnsOptions = serde_json::from_value(json!({
            "target": "ping.bb",
            "queryType": "AAAA",
            "resolver": "1.1.1.1",
            "protocol": "tcp",
            "timeoutMs": 1000,
            "ipVersion": "v4",
        }))
        .unwrap();

        assert_eq!(options.query_type, QueryType::Aaaa);
        assert_eq!(options.resolver.as_deref(), Some("1.1.1.1"));
        assert_eq!(options.protocol, DnsProtocol::Tcp);
        assert_eq!(options.timeout_ms, 1000);
        assert_eq!(options.ip_version, Some(IpVersion::V4));
    }

    #[test]
    fn every_query_type_serialises_as_its_mnemonic() {
        for query_type in QueryType::ALL {
            assert_eq!(
                serde_json::to_value(query_type).unwrap(),
                json!(query_type.as_str())
            );
        }
        assert!(serde_json::from_value::<QueryType>(json!("ANY")).is_err());
        assert!(serde_json::from_value::<QueryType>(json!("a")).is_err());
    }

    #[test]
    fn a_query_type_parses_from_its_mnemonic_in_any_case() {
        assert_eq!("AAAA".parse(), Ok(QueryType::Aaaa));
        assert_eq!("txt".parse(), Ok(QueryType::Txt));
        let error = "ANY".parse::<QueryType>().unwrap_err();
        assert!(error.contains("expected one of A, AAAA, CAA"), "{error}");
    }

    #[test]
    fn options_reject_values_outside_the_limits() {
        let invalid = |change: fn(&mut DnsOptions)| {
            let mut options = DnsOptions::new("ping.bb");
            change(&mut options);
            options.validate().unwrap_err()
        };

        assert_eq!(invalid(|o| o.target.clear()), OptionsError::Target);
        assert_eq!(
            invalid(|o| o.target = "ping.bb/path".into()),
            OptionsError::Target
        );
        assert_eq!(
            invalid(|o| o.resolver = Some(String::new())),
            OptionsError::Resolver
        );
        assert_eq!(
            invalid(|o| o.resolver = Some("1.1.1.1:53".repeat(40))),
            OptionsError::Resolver
        );
        assert_eq!(invalid(|o| o.timeout_ms = 100), OptionsError::Timeout);
        assert_eq!(invalid(|o| o.timeout_ms = 60_000), OptionsError::Timeout);
    }

    #[test]
    fn a_named_resolver_can_listen_on_another_port() {
        let on_port = |port| DnsOptions {
            resolver: Some("192.0.2.53".into()),
            port: Some(port),
            ..DnsOptions::new("ping.bb")
        };

        assert_eq!(on_port(5353).validate(), Ok(()));
        assert_eq!(on_port(53).validate(), Ok(()));
        assert_eq!(on_port(0).validate(), Err(OptionsError::Port));
        // SSH and SMTP are not resolvers.
        assert_eq!(on_port(22).validate(), Err(OptionsError::BlockedPort(22)));
        assert_eq!(on_port(25).validate(), Err(OptionsError::BlockedPort(25)));

        // The probe's own resolver is where its system says it is.
        let own = DnsOptions {
            port: Some(5353),
            ..DnsOptions::new("ping.bb")
        };
        assert_eq!(own.validate(), Err(OptionsError::PortWithoutResolver));
    }

    #[test]
    fn a_trace_starts_at_the_roots_and_takes_no_resolver() {
        let options: DnsOptions = serde_json::from_value(json!({
            "target": "ping.bb",
            "trace": true,
            "dnssec": true,
        }))
        .unwrap();
        assert!(options.trace && options.dnssec);
        assert_eq!(options.validate(), Ok(()));

        let with_resolver = DnsOptions {
            resolver: Some("1.1.1.1".into()),
            ..options
        };
        assert_eq!(
            with_resolver.validate(),
            Err(OptionsError::TraceWithResolver)
        );

        // Neither is asked for unless the request says so.
        let plain = DnsOptions::new("ping.bb");
        assert!(!plain.trace && !plain.dnssec);
    }

    #[test]
    fn a_trace_lists_its_steps_in_the_result() {
        let step = DnsTraceStep {
            zone: ".".into(),
            server: "198.41.0.4".parse().unwrap(),
            server_name: Some("a.root-servers.net.".into()),
            protocol: DnsProtocol::Udp,
            rtt_ms: 8.25,
            rcode: "NOERROR".into(),
            flags: DnsFlags::default(),
            answers: Vec::new(),
            authority: vec![DnsRecord {
                name: "bb.".into(),
                record_type: "NS".into(),
                ttl: 172_800,
                value: "ns1.nic.bb.".into(),
                truncated: false,
            }],
            records_truncated: false,
        };
        let value = json!({
            "zone": ".",
            "server": "198.41.0.4",
            "serverName": "a.root-servers.net.",
            "protocol": "udp",
            "rttMs": 8.25,
            "rcode": "NOERROR",
            "flags": {
                "authoritative": false,
                "truncated": false,
                "recursionAvailable": false,
                "authenticData": false,
            },
            "answers": [],
            "authority": [{ "name": "bb.", "type": "NS", "ttl": 172800, "value": "ns1.nic.bb." }],
        });

        assert_eq!(serde_json::to_value(&step).unwrap(), value);
        assert_eq!(serde_json::from_value::<DnsTraceStep>(value).unwrap(), step);
    }

    #[test]
    fn a_result_leaves_out_a_hidden_resolver() {
        let result = DnsResult {
            target: "ping.bb".into(),
            query_name: "ping.bb.".into(),
            query_type: QueryType::A,
            resolver: None,
            protocol: DnsProtocol::Udp,
            rtt_ms: 12.5,
            rcode: "NOERROR".into(),
            flags: DnsFlags {
                recursion_available: true,
                ..DnsFlags::default()
            },
            answers: vec![DnsRecord {
                name: "ping.bb.".into(),
                record_type: "A".into(),
                ttl: 300,
                value: "192.0.2.1".into(),
                truncated: false,
            }],
            authority: Vec::new(),
            trace: Vec::new(),
            records_truncated: false,
        };
        let value = json!({
            "target": "ping.bb",
            "queryName": "ping.bb.",
            "queryType": "A",
            "protocol": "udp",
            "rttMs": 12.5,
            "rcode": "NOERROR",
            "flags": {
                "authoritative": false,
                "truncated": false,
                "recursionAvailable": true,
                "authenticData": false,
            },
            "answers": [{ "name": "ping.bb.", "type": "A", "ttl": 300, "value": "192.0.2.1" }],
            "authority": [],
        });

        assert_eq!(serde_json::to_value(&result).unwrap(), value);
        assert_eq!(serde_json::from_value::<DnsResult>(value).unwrap(), result);
    }
}
