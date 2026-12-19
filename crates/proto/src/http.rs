//! The HTTP measurement: its options, limits and result.
//!
//! The probe makes one request, in HTTP/1.1 or HTTP/2, and reports the
//! response and how long each stage of getting it took. It never follows
//! redirects and never sends a request body.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::target::{self, IpVersion, MAX_TARGET_LEN};

pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 15_000;

pub const MAX_PATH_LEN: usize = 1_024;

/// At most this much of a response body is downloaded and reported.
pub const MAX_BODY_BYTES: usize = 8 * 1024;
/// At most this many bytes of header names and values are reported.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpProtocol {
    Http,
    #[default]
    Https,
}

impl HttpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// The request methods a measurement may use: the ones that only read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// Asks for the headers only, so nothing is downloaded.
    #[default]
    Head,
    Get,
    Options,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Head => "HEAD",
            Self::Get => "GET",
            Self::Options => "OPTIONS",
        }
    }
}

/// The version of HTTP a request is made in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpVersion {
    /// Whichever the server prefers, as a browser asks: HTTP/2 if it speaks
    /// it, HTTP/1.1 otherwise. Without TLS there is nothing to settle it
    /// with, and the request is made in HTTP/1.1.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "1.1")]
    Http1,
    /// HTTP/2 or nothing: a server that does not speak it fails the
    /// measurement.
    #[serde(rename = "2")]
    Http2,
}

impl HttpVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Http1 => "1.1",
            Self::Http2 => "2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpOptions {
    /// Hostname or IP address of the server to connect to.
    pub target: String,
    pub protocol: HttpProtocol,
    /// The port to connect to. Without it, the protocol's usual port.
    pub port: Option<u16>,
    pub method: HttpMethod,
    /// Path and query of the request, starting with a slash.
    pub path: String,
    /// The name to ask the server for, in the `Host` header and the TLS
    /// handshake, when it differs from the target: for example to see what
    /// one particular server of a site answers.
    pub host: Option<String>,
    /// The version of HTTP to speak. HTTP/2 needs `https`.
    pub http_version: HttpVersion,
    /// How long the whole request may take.
    pub timeout_ms: u64,
    /// Restricts a hostname to one address family. Without it IPv4 is preferred.
    pub ip_version: Option<IpVersion>,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            protocol: HttpProtocol::default(),
            port: None,
            method: HttpMethod::default(),
            path: "/".to_owned(),
            host: None,
            http_version: HttpVersion::default(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            ip_version: None,
        }
    }
}

/// Ports an HTTP measurement may not be sent to: those of well-known
/// services that are not HTTP, such as SSH, SMTP and IRC. A request to one
/// of them measures nothing; it only pokes at that service, or finds out
/// whether it is there. This is the list of ports browsers refuse to connect
/// to for the same reason (the "bad ports" of the Fetch standard).
pub const BLOCKED_PORTS: &[u16] = &[
    1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
    103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465,
    512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993,
    995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668,
    6669, 6679, 6697, 10080,
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OptionsError {
    #[error(
        "target must be a hostname or IP address of at most {} characters",
        MAX_TARGET_LEN
    )]
    Target,
    #[error(
        "host must be a hostname or IP address of at most {} characters",
        MAX_TARGET_LEN
    )]
    Host,
    #[error("port must be between 1 and 65535")]
    Port,
    #[error("port {0} belongs to a service that is not HTTP and cannot be measured")]
    BlockedPort(u16),
    #[error(
        "path must start with '/' and be at most {} printable ASCII characters, without \
         spaces or '#'",
        MAX_PATH_LEN
    )]
    Path,
    #[error("HTTP/2 is only spoken over https here")]
    Http2WithoutTls,
    #[error("timeout must be between {} and {} ms", MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)]
    Timeout,
}

impl HttpOptions {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            ..Self::default()
        }
    }

    /// The port the request goes to.
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(self.protocol.default_port())
    }

    /// The name the server is asked for: `host` if given, else the target.
    pub fn effective_host(&self) -> &str {
        self.host.as_deref().unwrap_or(&self.target)
    }

    /// The API and the probe both call this: the probe must not trust that
    /// the API already did.
    pub fn validate(&self) -> Result<(), OptionsError> {
        if !target::is_valid(&self.target) {
            return Err(OptionsError::Target);
        }
        if let Some(host) = &self.host
            && !target::is_valid(host)
        {
            return Err(OptionsError::Host);
        }
        if self.port == Some(0) {
            return Err(OptionsError::Port);
        }
        if let Some(port) = self.port
            && BLOCKED_PORTS.contains(&port)
        {
            return Err(OptionsError::BlockedPort(port));
        }
        // The path goes into the request line as it is, so it must not be
        // able to end that line or smuggle in anything else.
        let path_ok = self.path.starts_with('/')
            && self.path.len() <= MAX_PATH_LEN
            && self.path.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
        if !path_ok {
            return Err(OptionsError::Path);
        }
        // Without TLS a client would have to know beforehand that a server
        // speaks HTTP/2, which next to none does.
        if self.http_version == HttpVersion::Http2 && self.protocol == HttpProtocol::Http {
            return Err(OptionsError::Http2WithoutTls);
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(OptionsError::Timeout);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpResult {
    pub target: String,
    /// The address the request was sent to.
    pub resolved_address: IpAddr,
    /// The URL that was requested.
    pub url: String,
    pub status: u16,
    /// The HTTP version of the response: `1.1`, `2` or, from an old server,
    /// `1.0`.
    pub http_version: String,
    /// The response headers in the order received.
    pub headers: Vec<HttpHeader>,
    /// Whether headers were left out, to stay within [`MAX_HEADER_BYTES`]
    /// or because the result was too large to report with them.
    pub headers_truncated: bool,
    /// The start of the response body as text. Bytes that are not UTF-8 are
    /// replaced.
    pub body: String,
    /// Whether the body is longer than what `body` holds. That is nothing
    /// at all if the result was too large to report with it.
    pub body_truncated: bool,
    /// Present for `https`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
    pub timings: HttpTimings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

/// How long each stage took, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpTimings {
    /// Resolving the target; zero for an IP address.
    pub dns_ms: f64,
    /// Opening the TCP connection.
    pub tcp_ms: f64,
    /// The TLS handshake. Present for `https`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<f64>,
    /// From sending the request to receiving the response headers.
    pub first_byte_ms: f64,
    /// Reading the body, up to the part that is reported.
    pub download_ms: f64,
    pub total_ms: f64,
}

/// What the TLS handshake settled on.
///
/// A certificate that fails verification does not end the measurement: the
/// request is still made, so that what the server answers can be seen, and
/// `verified` and `error` tell what was wrong.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsInfo {
    /// The protocol version, such as `TLSv1.3`.
    pub version: String,
    pub cipher_suite: String,
    /// The application protocol the handshake settled on, such as `h2` or
    /// `http/1.1`. Left out when the server named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    /// Whether the certificate chains to a trusted root and is valid for the
    /// requested name.
    pub verified: bool,
    /// Why verification failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The server's own certificate, when it could be parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    /// The subject's distinguished name, such as `CN=ping.bb`.
    pub subject: String,
    pub issuer: String,
    /// The names and addresses the certificate is valid for.
    pub subject_alt_names: Vec<String>,
    /// Whether the certificate lists more names than that: a result holds
    /// the first fifty.
    #[serde(default, skip_serializing_if = "is_false")]
    pub subject_alt_names_truncated: bool,
    /// Start and end of the validity period in UTC, as RFC 3339 timestamps.
    pub not_before: String,
    pub not_after: String,
    /// SHA-256 of the certificate, in lower-case hexadecimal.
    pub fingerprint_sha256: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn options_fill_in_defaults_when_deserialised() {
        let options: HttpOptions = serde_json::from_value(json!({ "target": "ping.bb" })).unwrap();

        assert_eq!(options, HttpOptions::new("ping.bb"));
        assert_eq!(options.protocol, HttpProtocol::Https);
        assert_eq!(options.method, HttpMethod::Head);
        assert_eq!(options.path, "/");
        assert_eq!(options.effective_port(), 443);
        assert_eq!(options.effective_host(), "ping.bb");
        assert_eq!(options.validate(), Ok(()));
    }

    #[test]
    fn options_use_camel_case_names() {
        let options: HttpOptions = serde_json::from_value(json!({
            "target": "192.0.2.1",
            "protocol": "http",
            "port": 8080,
            "method": "GET",
            "path": "/status?verbose=1",
            "host": "ping.bb",
            "timeoutMs": 2000,
            "ipVersion": "v4",
        }))
        .unwrap();

        assert_eq!(options.protocol, HttpProtocol::Http);
        assert_eq!(options.effective_port(), 8080);
        assert_eq!(options.method, HttpMethod::Get);
        assert_eq!(options.path, "/status?verbose=1");
        assert_eq!(options.effective_host(), "ping.bb");
        assert_eq!(options.timeout_ms, 2000);
        assert_eq!(options.validate(), Ok(()));
    }

    #[test]
    fn the_port_defaults_to_the_protocols_own() {
        let mut options = HttpOptions::new("ping.bb");
        options.protocol = HttpProtocol::Http;

        assert_eq!(options.effective_port(), 80);
    }

    #[test]
    fn only_reading_methods_exist() {
        for method in ["POST", "PUT", "DELETE", "PATCH", "CONNECT", "get"] {
            assert!(
                serde_json::from_value::<HttpMethod>(json!(method)).is_err(),
                "{method}"
            );
        }
    }

    #[test]
    fn options_reject_values_outside_the_limits() {
        let invalid = |change: fn(&mut HttpOptions)| {
            let mut options = HttpOptions::new("ping.bb");
            change(&mut options);
            options.validate().unwrap_err()
        };

        assert_eq!(invalid(|o| o.target.clear()), OptionsError::Target);
        assert_eq!(
            invalid(|o| o.target = "https://ping.bb".into()),
            OptionsError::Target
        );
        assert_eq!(
            invalid(|o| o.host = Some("ping.bb\r\nX-Injected: 1".into())),
            OptionsError::Host
        );
        assert_eq!(invalid(|o| o.port = Some(0)), OptionsError::Port);
        assert_eq!(invalid(|o| o.timeout_ms = 100), OptionsError::Timeout);
        assert_eq!(invalid(|o| o.timeout_ms = 60_000), OptionsError::Timeout);
    }

    #[test]
    fn ports_of_services_that_are_not_http_are_refused() {
        let on_port = |port| HttpOptions {
            port: Some(port),
            ..HttpOptions::new("ping.bb")
        };

        for port in [22, 25, 53, 6667] {
            assert_eq!(
                on_port(port).validate(),
                Err(OptionsError::BlockedPort(port)),
                "{port}"
            );
        }
        for port in [80, 443, 3000, 8080, 8443] {
            assert_eq!(on_port(port).validate(), Ok(()), "{port}");
        }
    }

    #[test]
    fn a_path_cannot_break_out_of_the_request_line() {
        for path in [
            "",
            "no-slash",
            "/a b",
            "/a\r\nHost: evil",
            "/a\tb",
            "/a#fragment",
            "/ü",
            &format!("/{}", "a".repeat(MAX_PATH_LEN)),
        ] {
            let mut options = HttpOptions::new("ping.bb");
            options.path = path.to_owned();

            assert_eq!(options.validate(), Err(OptionsError::Path), "{path:?}");
        }
    }

    #[test]
    fn a_result_leaves_out_tls_for_plain_http() {
        let result = HttpResult {
            target: "ping.bb".into(),
            resolved_address: "192.0.2.1".parse().unwrap(),
            url: "http://ping.bb/".into(),
            status: 301,
            http_version: "1.1".into(),
            headers: vec![HttpHeader {
                name: "location".into(),
                value: "https://ping.bb/".into(),
            }],
            headers_truncated: false,
            body: String::new(),
            body_truncated: false,
            tls: None,
            timings: HttpTimings {
                dns_ms: 1.0,
                tcp_ms: 2.0,
                tls_ms: None,
                first_byte_ms: 3.0,
                download_ms: 0.0,
                total_ms: 6.0,
            },
        };
        let value = json!({
            "target": "ping.bb",
            "resolvedAddress": "192.0.2.1",
            "url": "http://ping.bb/",
            "status": 301,
            "httpVersion": "1.1",
            "headers": [{ "name": "location", "value": "https://ping.bb/" }],
            "headersTruncated": false,
            "body": "",
            "bodyTruncated": false,
            "timings": {
                "dnsMs": 1.0,
                "tcpMs": 2.0,
                "firstByteMs": 3.0,
                "downloadMs": 0.0,
                "totalMs": 6.0,
            },
        });

        assert_eq!(serde_json::to_value(&result).unwrap(), value);
        assert_eq!(serde_json::from_value::<HttpResult>(value).unwrap(), result);
    }

    #[test]
    fn the_http_version_is_the_servers_choice_unless_the_request_makes_it() {
        let options: HttpOptions = serde_json::from_value(json!({ "target": "ping.bb" })).unwrap();
        assert_eq!(options.http_version, HttpVersion::Auto);
        assert_eq!(
            serde_json::to_value(&options).unwrap()["httpVersion"],
            "auto"
        );

        for (text, version) in [("1.1", HttpVersion::Http1), ("2", HttpVersion::Http2)] {
            let request = json!({ "target": "ping.bb", "httpVersion": text });
            let options: HttpOptions = serde_json::from_value(request).unwrap();
            assert_eq!(options.http_version, version);
            assert_eq!(options.validate(), Ok(()));
            assert_eq!(version.as_str(), text);
        }
        let unknown = json!({ "target": "ping.bb", "httpVersion": "3" });
        assert!(serde_json::from_value::<HttpOptions>(unknown).is_err());

        // Without TLS there is no HTTP/2 to be had.
        let plain = HttpOptions {
            protocol: HttpProtocol::Http,
            http_version: HttpVersion::Http2,
            ..HttpOptions::new("ping.bb")
        };
        assert_eq!(plain.validate(), Err(OptionsError::Http2WithoutTls));
        let plain = HttpOptions {
            http_version: HttpVersion::Auto,
            ..plain
        };
        assert_eq!(plain.validate(), Ok(()));
    }

    #[test]
    fn tls_details_use_camel_case_names() {
        let tls = TlsInfo {
            version: "TLSv1.3".into(),
            cipher_suite: "TLS13_AES_256_GCM_SHA384".into(),
            alpn: Some("h2".into()),
            verified: false,
            error: Some("certificate expired".into()),
            certificate: Some(CertificateInfo {
                subject: "CN=ping.bb".into(),
                issuer: "CN=Example CA".into(),
                subject_alt_names: vec!["ping.bb".into()],
                subject_alt_names_truncated: false,
                not_before: "2026-01-01T00:00:00Z".into(),
                not_after: "2026-04-01T00:00:00Z".into(),
                fingerprint_sha256: "ab".repeat(32),
            }),
        };

        let value = serde_json::to_value(&tls).unwrap();

        assert_eq!(value["cipherSuite"], "TLS13_AES_256_GCM_SHA384");
        assert_eq!(value["alpn"], "h2");
        assert_eq!(value["certificate"]["subjectAltNames"], json!(["ping.bb"]));
        assert_eq!(value["certificate"]["notAfter"], "2026-04-01T00:00:00Z");
        assert_eq!(serde_json::from_value::<TlsInfo>(value).unwrap(), tls);
    }
}
