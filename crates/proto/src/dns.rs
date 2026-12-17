//! The DNS measurement: its options, limits and result.
//!
//! The probe sends one query to a resolver and reports what came back and
//! how long it took.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::target::{self, IpVersion, MAX_TARGET_LEN};

pub const DEFAULT_TIMEOUT_MS: u64 = 3_000;
pub const MIN_TIMEOUT_MS: u64 = 500;
pub const MAX_TIMEOUT_MS: u64 = 5_000;

/// The record types a measurement can ask for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum QueryType {
    #[default]
    A,
    Aaaa,
    Caa,
    Cname,
    Https,
    Mx,
    Ns,
    Ptr,
    Soa,
    Srv,
    Svcb,
    Txt,
}

impl QueryType {
    pub const ALL: [Self; 12] = [
        Self::A,
        Self::Aaaa,
        Self::Caa,
        Self::Cname,
        Self::Https,
        Self::Mx,
        Self::Ns,
        Self::Ptr,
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
            Self::Https => "HTTPS",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Ptr => "PTR",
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
    pub protocol: DnsProtocol,
    /// How long to wait for the answer.
    pub timeout_ms: u64,
    /// Restricts a resolver given by hostname to one address family.
    pub ip_version: Option<IpVersion>,
}

impl Default for DnsOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            query_type: QueryType::default(),
            resolver: None,
            protocol: DnsProtocol::default(),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<IpAddr>,
    pub protocol: DnsProtocol,
    /// From sending the query to having the whole answer. Over TCP this
    /// includes opening the connection.
    pub rtt_ms: f64,
    /// The response code by its conventional name, such as `NOERROR` or
    /// `NXDOMAIN`.
    pub rcode: String,
    pub flags: DnsFlags,
    pub answers: Vec<DnsRecord>,
    /// The authority section: for a name without the requested record this
    /// usually holds the zone's `SOA`.
    pub authority: Vec<DnsRecord>,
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
            }],
            authority: Vec::new(),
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
