//! The HTTP measurement: one request in HTTP/1.1 or HTTP/2, timed stage by
//! stage.
//!
//! The connection is made by hand rather than through a ready-made client,
//! so that each stage can be timed, the request goes to exactly the address
//! that passed the target policy, and nothing is followed or retried.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, CONNECTION, HOST, USER_AGENT};
use hyper::{Request, Version};
use hyper_util::rt::TokioIo;
use pingbb_proto::http::{
    CertificateInfo, HttpHeader, HttpMethod, HttpOptions, HttpProtocol, HttpResult, HttpTimings,
    HttpVersion, MAX_BODY_BYTES, MAX_HEADER_BYTES, TlsInfo,
};
use pingbb_proto::measurement::OptionsError;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, ClientConfig, DigitallySignedStruct, ProtocolVersion, RootCertStore,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_parser::extensions::GeneralName;

use crate::admission::Admission;
use crate::measure::{MeasureError, millis};
use crate::target::{self, TargetPolicy};

const USER_AGENT_VALUE: &str = concat!("pingbb-probe/", env!("CARGO_PKG_VERSION"));
/// A page address longer than this is not worth a header.
const MAX_ABOUT_CHARS: usize = 200;

/// How a probe names itself in the requests it sends: its version and, if
/// the API said where the service is described, that page, in the form
/// crawlers use. A server that wonders about a request can look there.
///
/// `about` comes from the API. An address that could not stand in a header
/// as it is, is left out rather than repaired.
pub fn user_agent(about: Option<&str>) -> String {
    let usable = |url: &&str| {
        (url.starts_with("https://") || url.starts_with("http://"))
            && url.len() <= MAX_ABOUT_CHARS
            && url
                .chars()
                .all(|c| c.is_ascii_graphic() && !matches!(c, '(' | ')' | '<' | '>' | '"' | '\\'))
    };
    match about.filter(usable) {
        Some(url) => format!("{USER_AGENT_VALUE} (+{url})"),
        None => USER_AGENT_VALUE.to_owned(),
    }
}
/// A response whose status line and headers are larger than this is refused.
const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
/// Certificates for large sites can list hundreds of names.
const MAX_REPORTED_ALT_NAMES: usize = 50;
/// Distinguished names are free-form and come from the server.
const MAX_NAME_CHARS: usize = 512;

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("timed out after {timeout_ms} ms while {stage}")]
    Timeout {
        timeout_ms: u64,
        stage: &'static str,
    },
    #[error("cannot connect: {0}")]
    Connect(#[source] io::Error),
    #[error("{0} cannot be used as a TLS server name")]
    ServerName(String),
    #[error("TLS setup: {0}")]
    TlsSetup(String),
    #[error("TLS handshake failed: {0}")]
    Handshake(#[source] io::Error),
    #[error("the server does not speak HTTP/2")]
    NoHttp2,
    #[error("the request could not be built: {0}")]
    Request(#[from] hyper::http::Error),
    #[error("the HTTP exchange failed: {0}")]
    Exchange(#[from] hyper::Error),
}

/// The point in time by which the whole measurement must be done.
#[derive(Debug, Clone, Copy)]
struct Deadline {
    at: Instant,
    timeout_ms: u64,
}

impl Deadline {
    fn after(start: Instant, timeout_ms: u64) -> Self {
        Self {
            at: start + Duration::from_millis(timeout_ms),
            timeout_ms,
        }
    }

    /// Runs one stage of the measurement, giving up when time is out.
    async fn stage<T>(
        self,
        stage: &'static str,
        work: impl Future<Output = T>,
    ) -> Result<T, HttpError> {
        tokio::time::timeout_at(self.at, work)
            .await
            .map_err(|_elapsed| HttpError::Timeout {
                timeout_ms: self.timeout_ms,
                stage,
            })
    }
}

/// Runs a complete HTTP measurement: validate, resolve, request, report.
pub async fn measure(
    options: &HttpOptions,
    policy: TargetPolicy,
    admission: &Admission,
    user_agent: &str,
) -> Result<HttpResult, MeasureError> {
    options.validate().map_err(OptionsError::from)?;
    let started = Instant::now();
    let deadline = Deadline::after(started, options.timeout_ms);

    let resolving = target::resolve(&options.target, options.ip_version, policy);
    let address = deadline
        .stage("resolving the target", resolving)
        .await
        .map_err(MeasureError::from)??;
    let dns = started.elapsed();
    admission.admit(address)?;

    // The request goes to the address that passed the policy, whatever the
    // name would resolve to a moment later.
    let server = SocketAddr::new(address, options.effective_port());
    let fetch = Fetch {
        options,
        server,
        user_agent,
        roots: public_roots(),
        started,
        dns,
        deadline,
    };
    Ok(fetch.run().await?)
}

/// The Mozilla root certificates compiled into the probe.
fn public_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    }))
}

/// Everything one request needs once the target is resolved.
struct Fetch<'a> {
    options: &'a HttpOptions,
    server: SocketAddr,
    user_agent: &'a str,
    /// The roots a server certificate is verified against.
    roots: Arc<RootCertStore>,
    started: Instant,
    dns: Duration,
    deadline: Deadline,
}

/// The names the two versions of HTTP go by in a TLS handshake.
const ALPN_HTTP1: &[u8] = b"http/1.1";
const ALPN_HTTP2: &[u8] = b"h2";

/// The version of HTTP a connection is used with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    Http1,
    Http2,
}

/// What came back over the connection, before it is put into a result.
struct Exchanged {
    status: u16,
    version: Version,
    headers: Vec<HttpHeader>,
    headers_truncated: bool,
    body: Vec<u8>,
    body_truncated: bool,
    first_byte: Duration,
    download: Duration,
}

impl Fetch<'_> {
    async fn run(self) -> Result<HttpResult, HttpError> {
        let options = self.options;
        let deadline = self.deadline;

        let connecting = Instant::now();
        let tcp = deadline
            .stage("connecting", TcpStream::connect(self.server))
            .await?
            .map_err(HttpError::Connect)?;
        // A lone small request should leave at once.
        let _ = tcp.set_nodelay(true);
        let tcp_time = connecting.elapsed();

        let (exchanged, tls, tls_time) = match options.protocol {
            HttpProtocol::Http => {
                // Without TLS there is no asking the server what it speaks.
                let request = build_request(options, self.user_agent, Wire::Http1)?;
                let exchanged =
                    exchange(tcp, request, options.method, deadline, Wire::Http1).await?;
                (exchanged, None, None)
            }
            HttpProtocol::Https => {
                let handshaking = Instant::now();
                let (stream, info, wire) = self.handshake(tcp).await?;
                let tls_time = handshaking.elapsed();
                let request = build_request(options, self.user_agent, wire)?;
                let exchanged = exchange(stream, request, options.method, deadline, wire).await?;
                (exchanged, Some(info), Some(tls_time))
            }
        };

        Ok(HttpResult {
            target: options.target.clone(),
            resolved_address: self.server.ip(),
            url: url(options),
            status: exchanged.status,
            http_version: version_name(exchanged.version),
            headers: exchanged.headers,
            headers_truncated: exchanged.headers_truncated,
            body: String::from_utf8_lossy(&exchanged.body).into_owned(),
            body_truncated: exchanged.body_truncated,
            tls,
            timings: HttpTimings {
                dns_ms: millis(self.dns),
                tcp_ms: millis(tcp_time),
                tls_ms: tls_time.map(millis),
                first_byte_ms: millis(exchanged.first_byte),
                download_ms: millis(exchanged.download),
                total_ms: millis(self.started.elapsed()),
            },
        })
    }

    /// Does the TLS handshake and describes what it settled on, the version
    /// of HTTP included. A certificate that does not verify is noted, not
    /// refused: the request carries nothing secret, and what such a server
    /// answers is worth reporting.
    async fn handshake(
        &self,
        tcp: TcpStream,
    ) -> Result<(TlsStream<TcpStream>, TlsInfo, Wire), HttpError> {
        let host = self.options.effective_host();
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| HttpError::ServerName(host.to_owned()))?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Arc::new(RecordingVerifier::new(
            Arc::clone(&self.roots),
            Arc::clone(&provider),
        )?);
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| HttpError::TlsSetup(error.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
            .with_no_client_auth();
        // In the order of preference: the server picks the first it speaks.
        let version = self.options.http_version;
        config.alpn_protocols = match version {
            HttpVersion::Auto => vec![ALPN_HTTP2.to_vec(), ALPN_HTTP1.to_vec()],
            HttpVersion::Http1 => vec![ALPN_HTTP1.to_vec()],
            HttpVersion::Http2 => vec![ALPN_HTTP2.to_vec()],
        };

        let connecting = TlsConnector::from(Arc::new(config)).connect(name, tcp);
        let stream = self
            .deadline
            .stage("in the TLS handshake", connecting)
            .await?
            .map_err(|error| {
                // Offered nothing but HTTP/2, a server that does not speak
                // it may end the handshake over that.
                if version == HttpVersion::Http2 && refuses_every_protocol(&error) {
                    HttpError::NoHttp2
                } else {
                    HttpError::Handshake(error)
                }
            })?;

        let (_tcp, session) = stream.get_ref();
        let alpn = session.alpn_protocol();
        // A server that names no protocol speaks HTTP/1.1, as all did
        // before there was a choice.
        let wire = if alpn == Some(ALPN_HTTP2) {
            Wire::Http2
        } else if version == HttpVersion::Http2 {
            return Err(HttpError::NoHttp2);
        } else {
            Wire::Http1
        };
        let failure = verifier.failure();
        let info = TlsInfo {
            version: session
                .protocol_version()
                .map(tls_version_name)
                .unwrap_or_default(),
            cipher_suite: session
                .negotiated_cipher_suite()
                .map(|suite| format!("{:?}", suite.suite()))
                .unwrap_or_default(),
            alpn: alpn.map(|protocol| String::from_utf8_lossy(protocol).into_owned()),
            verified: failure.is_none(),
            error: failure,
            certificate: session
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(|certificate| certificate_info(certificate)),
        };
        Ok((stream, info, wire))
    }
}

/// Whether a handshake failed because the server speaks none of the
/// protocols it was offered.
fn refuses_every_protocol(error: &io::Error) -> bool {
    let cause = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<rustls::Error>());
    matches!(
        cause,
        Some(rustls::Error::AlertReceived(
            AlertDescription::NoApplicationProtocol
        ))
    )
}

fn build_request(
    options: &HttpOptions,
    user_agent: &str,
    wire: Wire,
) -> Result<Request<Empty<Bytes>>, hyper::http::Error> {
    let request = Request::builder()
        .method(options.method.as_str())
        .header(USER_AGENT, user_agent)
        .header(ACCEPT, "*/*");
    let request = match wire {
        Wire::Http1 => request
            .uri(options.path.as_str())
            .header(HOST, host_header(options))
            // One request per connection: nothing is kept alive.
            .header(CONNECTION, "close"),
        // HTTP/2 has the name asked for in the request's address instead of
        // a header, and no header about the connection, which the client
        // simply closes.
        Wire::Http2 => request.uri(url(options)),
    };
    request.body(Empty::new())
}

/// The value of the `Host` header: the name the server is asked for, with the
/// port unless it is the protocol's usual one.
fn host_header(options: &HttpOptions) -> String {
    let host = options.effective_host();
    // An IPv6 address needs brackets to be told apart from the port.
    let host = match host.parse::<Ipv6Addr>() {
        Ok(_) => format!("[{host}]"),
        Err(_) => host.to_owned(),
    };
    let port = options.effective_port();
    if port == options.protocol.default_port() {
        host
    } else {
        format!("{host}:{port}")
    }
}

fn url(options: &HttpOptions) -> String {
    format!(
        "{}://{}{}",
        options.protocol.as_str(),
        host_header(options),
        options.path
    )
}

/// Sends the request over an established connection and reads the response,
/// the body only as far as it is reported.
async fn exchange<S>(
    stream: S,
    request: Request<Empty<Bytes>>,
    method: HttpMethod,
    deadline: Deadline,
    wire: Wire,
) -> Result<Exchanged, HttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let requesting = Instant::now();
    let stream = TokioIo::new(stream);
    // hyper drives the connection from tasks of its own. They are stopped
    // when this function returns, however it returns.
    let tasks = Tasks::default();
    let _stop = StopTasks(tasks.clone());
    let (driver, response) = match wire {
        Wire::Http1 => {
            let (mut sender, connection) = deadline
                .stage(
                    "sending the request",
                    hyper::client::conn::http1::Builder::new()
                        .max_buf_size(MAX_RESPONSE_HEAD_BYTES)
                        .handshake(stream),
                )
                .await??;
            let driver = AbortOnDrop(tokio::spawn(connection));
            let response = deadline
                .stage("waiting for the response", sender.send_request(request))
                .await??;
            (driver, response)
        }
        Wire::Http2 => {
            let (mut sender, connection) = deadline
                .stage(
                    "sending the request",
                    hyper::client::conn::http2::Builder::new(tasks.clone())
                        .max_header_list_size(MAX_RESPONSE_HEAD_BYTES as u32)
                        .handshake(stream),
                )
                .await??;
            let driver = AbortOnDrop(tokio::spawn(connection));
            let response = deadline
                .stage("waiting for the response", sender.send_request(request))
                .await??;
            (driver, response)
        }
    };
    let first_byte = requesting.elapsed();

    let (headers, headers_truncated) = reported_headers(response.headers());
    let status = response.status().as_u16();
    let version = response.version();

    let downloading = Instant::now();
    let mut body = Vec::new();
    let mut body_truncated = false;
    // A server may send a body in answer to HEAD against the rules; it is
    // never read.
    if method != HttpMethod::Head {
        let mut incoming = response.into_body();
        while let Some(frame) = deadline
            .stage("reading the response body", incoming.frame())
            .await?
        {
            if let Ok(data) = frame?.into_data() {
                body.extend_from_slice(&data);
            }
            // Reading one byte past the limit is what tells a body of exactly
            // that size from a longer one.
            if body.len() > MAX_BODY_BYTES {
                body.truncate(MAX_BODY_BYTES);
                trim_partial_char(&mut body);
                body_truncated = true;
                break;
            }
        }
    }
    let download = downloading.elapsed();
    drop(driver);

    Ok(Exchanged {
        status,
        version,
        headers,
        headers_truncated,
        body,
        body_truncated,
        first_byte,
        download,
    })
}

/// Starts the tasks hyper wants for an HTTP/2 connection, and remembers
/// them so that they can be stopped: see [`StopTasks`].
///
/// hyper hands the socket of an HTTP/2 connection to a task it starts
/// through the executor it is given, and with tokio's own that task is on
/// its own: when the request is over it says goodbye to the server and
/// closes the socket, but only once the goodbye is written. A server that
/// sends frames that want an answer and reads none of the answers keeps
/// the task from ever writing it, and the probe would hold that socket for
/// as long as the server likes, one more for every such measurement.
#[derive(Clone, Default)]
struct Tasks(Arc<Mutex<Vec<tokio::task::AbortHandle>>>);

impl<F> hyper::rt::Executor<F> for Tasks
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        let task = tokio::spawn(future).abort_handle();
        let mut started = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        started.retain(|task| !task.is_finished());
        started.push(task);
    }
}

/// Stops the tasks that were started through a [`Tasks`] when it is
/// dropped, and with them closes the connection they hold. hyper keeps
/// copies of the executor inside those very tasks, so the executor going
/// out of use is not something to wait for.
struct StopTasks(Tasks);

impl Drop for StopTasks {
    fn drop(&mut self) {
        let mut started = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        for task in started.drain(..) {
            task.abort();
        }
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The headers to report, in order, stopping before [`MAX_HEADER_BYTES`]
/// would be exceeded. Returns whether any were left out.
fn reported_headers(headers: &hyper::HeaderMap) -> (Vec<HttpHeader>, bool) {
    let mut reported = Vec::new();
    let mut bytes = 0;
    for (name, value) in headers {
        bytes += name.as_str().len() + value.len();
        if bytes > MAX_HEADER_BYTES {
            return (reported, true);
        }
        reported.push(HttpHeader {
            name: name.as_str().to_owned(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        });
    }
    (reported, false)
}

/// Removes a UTF-8 character that was cut in half at the end of `bytes`, so
/// that truncating a body does not add a replacement character to it.
fn trim_partial_char(bytes: &mut Vec<u8>) {
    // The last character starts at most three continuation bytes back.
    let Some(start) = bytes
        .iter()
        .rposition(|&byte| byte & 0b1100_0000 != 0b1000_0000)
        .filter(|&start| bytes.len() - start <= 4)
    else {
        return;
    };
    let expected = match bytes[start] {
        lead if lead >= 0b1111_0000 => 4,
        lead if lead >= 0b1110_0000 => 3,
        lead if lead >= 0b1100_0000 => 2,
        _ => 1,
    };
    if bytes.len() - start < expected {
        bytes.truncate(start);
    }
}

fn version_name(version: Version) -> String {
    match version {
        Version::HTTP_10 => "1.0".to_owned(),
        Version::HTTP_11 => "1.1".to_owned(),
        Version::HTTP_2 => "2".to_owned(),
        other => format!("{other:?}"),
    }
}

fn tls_version_name(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
        ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
        other => format!("{other:?}"),
    }
}

/// Verifies a server certificate like any client would, but remembers a
/// failure instead of ending the handshake over it.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    failure: Mutex<Option<String>>,
}

impl RecordingVerifier {
    fn new(roots: Arc<RootCertStore>, provider: Arc<CryptoProvider>) -> Result<Self, HttpError> {
        let inner = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|error| HttpError::TlsSetup(error.to_string()))?;
        Ok(Self {
            inner,
            failure: Mutex::default(),
        })
    }

    /// Why the certificate did not verify, if it did not.
    fn failure(&self) -> Option<String> {
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Err(error) = verdict {
            *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    // The handshake signatures are still checked for real: they prove that
    // the server holds the key of the certificate that is reported.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Describes a certificate, or returns `None` if it cannot be parsed.
fn certificate_info(der: &[u8]) -> Option<CertificateInfo> {
    let (_rest, certificate) = x509_parser::parse_x509_certificate(der).ok()?;

    let mut subject_alt_names: Vec<String> = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(alt_name)
                // One more than is reported, to know whether there are more.
                .take(MAX_REPORTED_ALT_NAMES + 1)
                // A name is as long as the server's certificate makes it.
                .map(shortened)
                .collect()
        })
        .unwrap_or_default();
    let subject_alt_names_truncated = subject_alt_names.len() > MAX_REPORTED_ALT_NAMES;
    subject_alt_names.truncate(MAX_REPORTED_ALT_NAMES);
    let validity = certificate.validity();

    Some(CertificateInfo {
        subject: shortened(certificate.subject().to_string()),
        issuer: shortened(certificate.issuer().to_string()),
        subject_alt_names,
        subject_alt_names_truncated,
        not_before: rfc3339(validity.not_before.timestamp()),
        not_after: rfc3339(validity.not_after.timestamp()),
        fingerprint_sha256: hex(&Sha256::digest(der)),
    })
}

/// The DNS names and IP addresses among a certificate's alternative names.
fn alt_name(name: &GeneralName<'_>) -> Option<String> {
    match name {
        GeneralName::DNSName(name) => Some((*name).to_owned()),
        GeneralName::IPAddress(bytes) => {
            if let Ok(v4) = <[u8; 4]>::try_from(*bytes) {
                Some(IpAddr::from(Ipv4Addr::from(v4)).to_string())
            } else {
                let v6 = <[u8; 16]>::try_from(*bytes).ok()?;
                Some(IpAddr::from(Ipv6Addr::from(v6)).to_string())
            }
        }
        _ => None,
    }
}

fn shortened(name: String) -> String {
    match name.char_indices().nth(MAX_NAME_CHARS) {
        Some((end, _)) => name[..end].to_owned(),
        None => name,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Formats seconds since the Unix epoch as a UTC timestamp.
fn rfc3339(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);

    // Days to a calendar date, after Howard Hinnant's `civil_from_days`. The
    // era-based arithmetic counts years from 1 March, which puts the leap day
    // at the end of the year.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use http_body_util::Full;
    use hyper::Response;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioExecutor;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{mpsc, oneshot};

    use super::*;
    use crate::tls::testing::{self, TestIdentity};

    const TIMEOUT_MS: u64 = 5_000;

    /// Reads one request head from `stream` and answers it with `response`.
    async fn serve_once<S>(mut stream: S, response: Vec<u8>) -> String
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            let len = stream.read(&mut buffer).await.unwrap();
            assert_ne!(len, 0, "the request ended early");
            request.extend_from_slice(&buffer[..len]);
        }
        stream.write_all(&response).await.unwrap();
        let _ = stream.shutdown().await;
        String::from_utf8(request).unwrap()
    }

    /// A plain HTTP server for a single request. The returned channel yields
    /// the request it received.
    async fn http_server(response: impl Into<Vec<u8>>) -> (SocketAddr, oneshot::Receiver<String>) {
        let response = response.into();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, received) = oneshot::channel();
        tokio::spawn(async move {
            let (stream, _client) = listener.accept().await.unwrap();
            let _ = sender.send(serve_once(stream, response).await);
        });
        (address, received)
    }

    /// The same over TLS, with `identity`'s certificate.
    async fn https_server(
        identity: &TestIdentity,
        response: &'static str,
    ) -> (SocketAddr, oneshot::Receiver<String>) {
        let acceptor = identity.acceptor.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, received) = oneshot::channel();
        tokio::spawn(async move {
            let (tcp, _client) = listener.accept().await.unwrap();
            let stream = acceptor.accept(tcp).await.unwrap();
            let _ = sender.send(serve_once(stream, response.into()).await);
        });
        (address, received)
    }

    fn options(protocol: HttpProtocol, method: HttpMethod, server: SocketAddr) -> HttpOptions {
        HttpOptions {
            protocol,
            method,
            port: Some(server.port()),
            ..HttpOptions::new("localhost")
        }
    }

    async fn fetch_with(
        options: &HttpOptions,
        server: SocketAddr,
        roots: RootCertStore,
        timeout_ms: u64,
    ) -> Result<HttpResult, HttpError> {
        let started = Instant::now();
        let fetch = Fetch {
            options,
            server,
            user_agent: USER_AGENT_VALUE,
            roots: Arc::new(roots),
            started,
            dns: Duration::ZERO,
            deadline: Deadline::after(started, timeout_ms),
        };
        fetch.run().await
    }

    /// Fetches while trusting only a certificate that no server presents.
    async fn fetch(options: &HttpOptions, server: SocketAddr) -> Result<HttpResult, HttpError> {
        let unrelated = testing::self_signed(&["unrelated.example"]).roots;
        fetch_with(options, server, unrelated, TIMEOUT_MS).await
    }

    fn header<'a>(result: &'a HttpResult, name: &str) -> Vec<&'a str> {
        result
            .headers
            .iter()
            .filter(|header| header.name == name)
            .map(|header| header.value.as_str())
            .collect()
    }

    #[test]
    fn the_user_agent_names_the_page_the_api_gave() {
        let version = env!("CARGO_PKG_VERSION");

        assert_eq!(user_agent(None), format!("pingbb-probe/{version}"));
        assert_eq!(
            user_agent(Some("https://example.com/abuse")),
            format!("pingbb-probe/{version} (+https://example.com/abuse)")
        );
    }

    #[test]
    fn an_address_that_does_not_fit_a_header_is_left_out() {
        let plain = user_agent(None);
        let long = format!("https://example.com/{}", "a".repeat(200));

        for about in [
            "",
            "example.com/abuse",
            "ftp://example.com/abuse",
            "https://example.com/a b",
            "https://example.com/\r\nx-injected: 1",
            "https://example.com/) evil (",
            "https://exämple.com/",
            long.as_str(),
        ] {
            assert_eq!(user_agent(Some(about)), plain, "{about:?}");
        }
    }

    #[tokio::test]
    async fn a_head_request_reports_status_and_headers() {
        let (server, request) = http_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: one\r\nX-Test: two\r\n\r\n",
        )
        .await;
        let mut options = options(HttpProtocol::Http, HttpMethod::Head, server);
        options.path = "/status?verbose=1".to_owned();

        let result = fetch(&options, server).await.unwrap();

        let request = request.await.unwrap().to_lowercase();
        assert!(
            request.starts_with("head /status?verbose=1 http/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains(&format!("\r\nhost: localhost:{}\r\n", server.port())));
        assert!(request.contains("\r\nuser-agent: pingbb-probe/"));
        assert!(request.contains("\r\nconnection: close\r\n"));

        assert_eq!(result.status, 200);
        assert_eq!(result.http_version, "1.1");
        assert_eq!(result.resolved_address, server.ip());
        assert_eq!(
            result.url,
            format!("http://localhost:{}/status?verbose=1", server.port())
        );
        assert_eq!(header(&result, "content-length"), ["5"]);
        assert_eq!(header(&result, "x-test"), ["one", "two"]);
        assert!(!result.headers_truncated);
        assert_eq!(result.body, "");
        assert!(!result.body_truncated);
        assert_eq!(result.tls, None);
        assert_eq!(result.timings.tls_ms, None);
        assert!(result.timings.total_ms >= result.timings.tcp_ms + result.timings.first_byte_ms);
    }

    #[tokio::test]
    async fn a_get_request_reports_the_body() {
        let (server, _request) = http_server(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n",
        )
        .await;
        let options = options(HttpProtocol::Http, HttpMethod::Get, server);

        let result = fetch(&options, server).await.unwrap();

        assert_eq!(result.body, "hello world");
        assert!(!result.body_truncated);
    }

    #[tokio::test]
    async fn a_long_body_is_cut_at_the_limit() {
        // The limit falls into the middle of a two-byte character.
        let text = format!("{}é{}", "a".repeat(MAX_BODY_BYTES - 1), "b".repeat(20_000));
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        );
        let (server, _request) = http_server(response).await;
        let options = options(HttpProtocol::Http, HttpMethod::Get, server);

        let result = fetch(&options, server).await.unwrap();

        assert!(result.body_truncated);
        assert_eq!(result.body, "a".repeat(MAX_BODY_BYTES - 1));
    }

    #[tokio::test]
    async fn a_body_of_exactly_the_limit_is_not_truncated() {
        let text = "a".repeat(MAX_BODY_BYTES);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        );
        let (server, _request) = http_server(response).await;
        let options = options(HttpProtocol::Http, HttpMethod::Get, server);

        let result = fetch(&options, server).await.unwrap();

        assert!(!result.body_truncated);
        assert_eq!(result.body.len(), MAX_BODY_BYTES);
    }

    #[tokio::test]
    async fn an_error_status_is_a_result_and_a_redirect_is_not_followed() {
        let (server, _request) =
            http_server("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone").await;
        let result = fetch(
            &options(HttpProtocol::Http, HttpMethod::Get, server),
            server,
        )
        .await;
        let result = result.unwrap();
        assert_eq!(result.status, 404);
        assert_eq!(result.body, "gone");

        let (server, _request) = http_server(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/internal\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let result = fetch(
            &options(HttpProtocol::Http, HttpMethod::Get, server),
            server,
        )
        .await;
        let result = result.unwrap();
        assert_eq!(result.status, 302);
        assert_eq!(header(&result, "location"), ["http://127.0.0.1:1/internal"]);
    }

    #[tokio::test]
    async fn headers_beyond_the_limit_are_left_out() {
        let mut response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".to_owned();
        for index in 0..40 {
            response.push_str(&format!("X-Filler-{index}: {}\r\n", "v".repeat(1_000)));
        }
        response.push_str("\r\n");
        let (server, _request) = http_server(response).await;
        let options = options(HttpProtocol::Http, HttpMethod::Head, server);

        let result = fetch(&options, server).await.unwrap();

        assert!(result.headers_truncated);
        let reported: usize = result
            .headers
            .iter()
            .map(|header| header.name.len() + header.value.len())
            .sum();
        assert!(reported <= MAX_HEADER_BYTES, "{reported}");
        assert!(reported > MAX_HEADER_BYTES - 2_000, "{reported}");
    }

    #[tokio::test]
    async fn the_host_option_replaces_the_target_in_the_request() {
        let (server, request) = http_server("HTTP/1.1 204 No Content\r\n\r\n").await;
        let mut options = options(HttpProtocol::Http, HttpMethod::Head, server);
        options.host = Some("ping.bb".to_owned());

        let result = fetch(&options, server).await.unwrap();

        let request = request.await.unwrap().to_lowercase();
        assert!(request.contains(&format!("\r\nhost: ping.bb:{}\r\n", server.port())));
        assert_eq!(result.url, format!("http://ping.bb:{}/", server.port()));
    }

    #[tokio::test]
    async fn something_that_is_not_http_is_an_error() {
        let (server, _request) = http_server("SSH-2.0-OpenSSH_9.9\r\n").await;
        let options = options(HttpProtocol::Http, HttpMethod::Head, server);

        let result = fetch(&options, server).await;

        assert!(matches!(result, Err(HttpError::Exchange(_))), "{result:?}");
    }

    #[tokio::test]
    async fn a_server_that_never_answers_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let options = options(HttpProtocol::Http, HttpMethod::Head, server);

        // The connection is accepted by the kernel but never served.
        let unrelated = testing::self_signed(&["unrelated.example"]).roots;
        let result = fetch_with(&options, server, unrelated, 200).await;

        assert!(
            matches!(
                result,
                Err(HttpError::Timeout {
                    timeout_ms: 200,
                    stage: "waiting for the response"
                })
            ),
            "{result:?}"
        );
        drop(listener);
    }

    #[tokio::test]
    async fn a_closed_port_cannot_be_connected_to() {
        // Bound and dropped, so nothing listens on the port any more.
        let server = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let options = options(HttpProtocol::Http, HttpMethod::Head, server);

        let result = fetch(&options, server).await;

        assert!(matches!(result, Err(HttpError::Connect(_))), "{result:?}");
    }

    #[tokio::test]
    async fn an_https_request_describes_the_tls_session_and_certificate() {
        let identity = testing::self_signed(&["localhost", "alt.example"]);
        let (server, request) =
            https_server(&identity, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let options = options(HttpProtocol::Https, HttpMethod::Get, server);

        let result = fetch_with(&options, server, identity.roots.clone(), TIMEOUT_MS)
            .await
            .unwrap();

        assert!(request.await.unwrap().starts_with("GET / HTTP/1.1\r\n"));
        assert_eq!(result.status, 200);
        assert_eq!(result.body, "ok");
        assert_eq!(result.url, format!("https://localhost:{}/", server.port()));
        assert!(result.timings.tls_ms.is_some());

        let tls = result.tls.unwrap();
        assert_eq!(tls.version, "TLSv1.3");
        assert!(
            tls.cipher_suite.starts_with("TLS13_"),
            "{}",
            tls.cipher_suite
        );
        assert!(tls.verified, "{:?}", tls.error);
        assert_eq!(tls.error, None);

        let certificate = tls.certificate.unwrap();
        assert_eq!(certificate.subject_alt_names, ["localhost", "alt.example"]);
        assert_eq!(certificate.subject, certificate.issuer);
        assert_eq!(
            certificate.fingerprint_sha256,
            hex(&Sha256::digest(&identity.certificate))
        );
        for timestamp in [&certificate.not_before, &certificate.not_after] {
            assert_eq!(timestamp.len(), "2026-01-01T00:00:00Z".len(), "{timestamp}");
            assert!(timestamp.ends_with('Z'), "{timestamp}");
        }
        assert!(certificate.not_before < certificate.not_after);
    }

    #[tokio::test]
    async fn an_untrusted_certificate_is_reported_but_the_request_is_still_made() {
        let identity = testing::self_signed(&["localhost"]);
        let (server, _request) =
            https_server(&identity, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let options = options(HttpProtocol::Https, HttpMethod::Head, server);

        // Nothing vouches for the server's certificate.
        let result = fetch(&options, server).await.unwrap();

        assert_eq!(result.status, 200);
        let tls = result.tls.unwrap();
        assert!(!tls.verified);
        assert!(tls.error.is_some());
        assert!(tls.certificate.is_some());
    }

    #[tokio::test]
    async fn a_certificate_for_another_name_is_reported() {
        let identity = testing::self_signed(&["localhost"]);
        let (server, _request) =
            https_server(&identity, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let mut options = options(HttpProtocol::Https, HttpMethod::Head, server);
        // The name asked for in the handshake is the `host` option.
        options.host = Some("ping.bb".to_owned());

        let result = fetch_with(&options, server, identity.roots.clone(), TIMEOUT_MS)
            .await
            .unwrap();

        let tls = result.tls.unwrap();
        assert!(!tls.verified);
        let error = tls.error.unwrap();
        assert!(error.contains("not valid for name \"ping.bb\""), "{error}");
    }

    #[tokio::test]
    async fn a_plain_http_server_fails_the_tls_handshake() {
        // Answers whatever arrives, as a web server does with a TLS hello on
        // its plain port.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _client) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0u8; 1024]).await;
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        let options = options(HttpProtocol::Https, HttpMethod::Head, server);

        let result = fetch(&options, server).await;

        assert!(matches!(result, Err(HttpError::Handshake(_))), "{result:?}");
    }

    /// An HTTPS server that speaks `protocols` and answers every HTTP/2
    /// request with `body`. The returned channel yields the head of each
    /// request it received.
    async fn http2_server(
        identity: &TestIdentity,
        protocols: &[&[u8]],
        body: Vec<u8>,
    ) -> (
        SocketAddr,
        mpsc::UnboundedReceiver<hyper::http::request::Parts>,
    ) {
        let acceptor = identity.acceptor_speaking(protocols);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, received) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (tcp, _client) = listener.accept().await.unwrap();
            // A client that was refused its protocol never gets this far.
            let Ok(stream) = acceptor.accept(tcp).await else {
                return;
            };
            let answer = service_fn(move |request: Request<Incoming>| {
                let _ = sender.send(request.into_parts().0);
                let response = Response::builder()
                    .header("content-type", "text/plain")
                    .header("x-served-by", "test")
                    .body(Full::new(Bytes::from(body.clone())))
                    .unwrap();
                async move { Ok::<_, Infallible>(response) }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), answer)
                .await;
        });
        (address, received)
    }

    #[tokio::test]
    async fn a_server_that_prefers_http2_is_spoken_to_in_http2() {
        let identity = testing::self_signed(&["localhost"]);
        let (server, mut requests) =
            http2_server(&identity, &[ALPN_HTTP2, ALPN_HTTP1], b"hello".to_vec()).await;
        let mut options = options(HttpProtocol::Https, HttpMethod::Get, server);
        options.path = "/status?full=1".to_owned();

        let result = fetch_with(&options, server, identity.roots.clone(), TIMEOUT_MS)
            .await
            .unwrap();

        assert_eq!(result.status, 200);
        assert_eq!(result.http_version, "2");
        assert_eq!(result.body, "hello");
        assert!(!result.body_truncated);
        assert_eq!(header(&result, "x-served-by"), ["test"]);
        let tls = result.tls.unwrap();
        assert_eq!(tls.alpn.as_deref(), Some("h2"));
        assert!(tls.verified);

        // The name asked for travels in the request's address, and nothing
        // is said about the connection.
        let request = requests.recv().await.unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.uri.scheme_str(), Some("https"));
        let authority = format!("localhost:{}", server.port());
        assert_eq!(request.uri.authority().unwrap().as_str(), authority);
        assert_eq!(
            request.uri.path_and_query().unwrap().as_str(),
            "/status?full=1"
        );
        assert_eq!(request.headers[USER_AGENT], USER_AGENT_VALUE);
        assert!(!request.headers.contains_key(CONNECTION));
        assert!(!request.headers.contains_key(HOST));
    }

    #[tokio::test]
    async fn an_http2_server_that_never_reads_does_not_keep_its_connection() {
        use tokio::io::AsyncWriteExt;

        // A server that speaks just enough HTTP/2 to keep a client busy:
        // its settings, then pings without end, each of which wants an
        // answer. It reads nothing, so the answers pile up at the client
        // until the client cannot write any more, not even a goodbye.
        let identity = testing::self_signed(&["localhost"]);
        let acceptor = identity.acceptor_speaking(&[ALPN_HTTP2]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let flooding = tokio::spawn(async move {
            let (tcp, _client) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
            let ping = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
            stream.write_all(&settings).await.unwrap();
            // Ends when the client hangs up, and not before.
            let pings = ping.repeat(1024);
            while stream.write_all(&pings).await.is_ok() {}
        });

        let options = options(HttpProtocol::Https, HttpMethod::Get, server);
        let failed = fetch_with(&options, server, identity.roots.clone(), 1_000).await;
        assert!(
            matches!(failed, Err(HttpError::Timeout { .. })),
            "{failed:?}"
        );

        // The measurement is over, and so is the connection: a socket
        // that outlived it would be one fewer for the probe each time.
        tokio::time::timeout(Duration::from_secs(5), flooding)
            .await
            .expect("the probe should hang up when the measurement ends")
            .unwrap();
    }

    #[tokio::test]
    async fn a_long_body_is_cut_off_in_http2_as_well() {
        let identity = testing::self_signed(&["localhost"]);
        let body = vec![b'x'; MAX_BODY_BYTES * 4];
        let (server, _requests) = http2_server(&identity, &[ALPN_HTTP2], body).await;
        let mut options = options(HttpProtocol::Https, HttpMethod::Get, server);
        options.http_version = HttpVersion::Http2;

        let result = fetch_with(&options, server, identity.roots.clone(), TIMEOUT_MS)
            .await
            .unwrap();

        assert_eq!(result.http_version, "2");
        assert_eq!(result.body.len(), MAX_BODY_BYTES);
        assert!(result.body_truncated);
    }

    #[tokio::test]
    async fn http1_can_be_asked_for_of_a_server_that_prefers_http2() {
        let identity = testing::self_signed(&["localhost"]);
        // The server speaks both; this side offers only the one.
        let acceptor = identity.acceptor_speaking(&[ALPN_HTTP2, ALPN_HTTP1]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _client) = listener.accept().await.unwrap();
            let stream = acceptor.accept(tcp).await.unwrap();
            serve_once(stream, b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()).await;
        });
        let mut options = options(HttpProtocol::Https, HttpMethod::Head, server);
        options.http_version = HttpVersion::Http1;

        let result = fetch_with(&options, server, identity.roots.clone(), TIMEOUT_MS)
            .await
            .unwrap();

        assert_eq!(result.status, 204);
        assert_eq!(result.http_version, "1.1");
        assert_eq!(result.tls.unwrap().alpn.as_deref(), Some("http/1.1"));
    }

    #[tokio::test]
    async fn a_server_without_http2_fails_a_measurement_that_asks_for_it() {
        let identity = testing::self_signed(&["localhost"]);

        // One that says so in the handshake, and one from before servers
        // named their protocol at all.
        for protocols in [&[ALPN_HTTP1][..], &[][..]] {
            let (server, _requests) = http2_server(&identity, protocols, Vec::new()).await;
            let mut options = options(HttpProtocol::Https, HttpMethod::Head, server);
            options.http_version = HttpVersion::Http2;

            let result = fetch_with(&options, server, identity.roots.clone(), TIMEOUT_MS).await;

            assert!(matches!(result, Err(HttpError::NoHttp2)), "{result:?}");
        }
    }

    #[tokio::test]
    async fn a_server_that_names_no_protocol_is_spoken_to_in_http1() {
        let identity = testing::self_signed(&["localhost"]);
        let (server, _request) =
            https_server(&identity, "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        let options = options(HttpProtocol::Https, HttpMethod::Head, server);
        assert_eq!(options.http_version, HttpVersion::Auto);

        let result = fetch_with(&options, server, identity.roots.clone(), TIMEOUT_MS)
            .await
            .unwrap();

        assert_eq!(result.http_version, "1.1");
        assert_eq!(result.tls.unwrap().alpn, None);
    }

    #[test]
    fn an_http2_request_carries_the_name_in_its_address() {
        let mut options = HttpOptions::new("ping.bb");
        options.path = "/a?b=1".to_owned();
        options.host = Some("other.example".to_owned());

        let request = build_request(&options, "agent", Wire::Http2).unwrap();
        assert_eq!(request.uri().to_string(), "https://other.example/a?b=1");
        assert!(request.headers().get(HOST).is_none());
        assert!(request.headers().get(CONNECTION).is_none());

        let request = build_request(&options, "agent", Wire::Http1).unwrap();
        assert_eq!(request.uri().to_string(), "/a?b=1");
        assert_eq!(request.headers()[HOST], "other.example");
        assert_eq!(request.headers()[CONNECTION], "close");
    }

    #[test]
    fn the_host_header_names_the_port_only_when_it_is_unusual() {
        let mut options = HttpOptions::new("ping.bb");
        assert_eq!(host_header(&options), "ping.bb");
        assert_eq!(url(&options), "https://ping.bb/");

        options.port = Some(8443);
        assert_eq!(host_header(&options), "ping.bb:8443");

        options.protocol = HttpProtocol::Http;
        options.port = Some(80);
        assert_eq!(host_header(&options), "ping.bb");

        options.target = "2606:4700:4700::1111".to_owned();
        assert_eq!(host_header(&options), "[2606:4700:4700::1111]");
        options.port = Some(8080);
        assert_eq!(url(&options), "http://[2606:4700:4700::1111]:8080/");
    }

    #[test]
    fn a_character_cut_in_half_is_dropped() {
        let cut = |text: &str, len: usize| {
            let mut bytes = text.as_bytes()[..len].to_vec();
            trim_partial_char(&mut bytes);
            String::from_utf8(bytes).unwrap()
        };

        assert_eq!(cut("abc", 3), "abc");
        assert_eq!(cut("abé", 3), "ab");
        assert_eq!(cut("abé", 4), "abé");
        assert_eq!(cut("a€", 2), "a");
        assert_eq!(cut("a€", 3), "a");
        assert_eq!(cut("a€", 4), "a€");
        assert_eq!(cut("😀", 3), "");
        assert_eq!(cut("😀", 4), "😀");
        assert_eq!(cut("", 0), "");
    }

    #[test]
    fn bytes_that_are_not_text_are_left_alone() {
        // Only continuation bytes: there is no character to complete.
        let mut bytes = vec![0x80, 0x80, 0x80, 0x80, 0x80];
        trim_partial_char(&mut bytes);
        assert_eq!(bytes.len(), 5);
    }

    #[test]
    fn timestamps_are_formatted_as_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(rfc3339(4_102_444_800), "2100-01-01T00:00:00Z");
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
        assert_eq!(rfc3339(1_709_210_096), "2024-02-29T12:34:56Z");
    }

    #[test]
    fn a_certificate_with_a_great_many_names_is_described_by_the_first_of_them() {
        let names: Vec<String> = (0..60)
            .map(|index| format!("host{index}.example"))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();

        let few = testing::self_signed(&names[..MAX_REPORTED_ALT_NAMES]).certificate;
        let few = certificate_info(&few).unwrap();
        assert_eq!(few.subject_alt_names.len(), MAX_REPORTED_ALT_NAMES);
        assert!(!few.subject_alt_names_truncated);

        let many = testing::self_signed(&names).certificate;
        let many = certificate_info(&many).unwrap();
        assert_eq!(many.subject_alt_names, names[..MAX_REPORTED_ALT_NAMES]);
        assert!(many.subject_alt_names_truncated);
    }

    #[test]
    fn something_that_is_not_a_certificate_has_no_description() {
        assert_eq!(certificate_info(b"not a certificate"), None);
    }

    #[test]
    fn long_names_are_shortened_at_a_character_boundary() {
        let long = "é".repeat(MAX_NAME_CHARS + 10);

        assert_eq!(shortened(long).chars().count(), MAX_NAME_CHARS);
        assert_eq!(shortened("CN=ping.bb".to_owned()), "CN=ping.bb");
    }
}
