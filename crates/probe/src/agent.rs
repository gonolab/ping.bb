//! Agent mode: stay connected to the API and run the measurements it asks for.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Sink, SinkExt, StreamExt};
use pingbb_proto::blocklist::Blocklist;
use pingbb_proto::http::HttpResult;
use pingbb_proto::measurement::{MeasurementRequest, MeasurementResult, TestState};
use pingbb_proto::wire::{
    ApiMessage, HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT, MAX_API_MESSAGE_BYTES,
    MAX_PROBE_MESSAGE_BYTES, PROBE_WS_PATH, PROTOCOL_VERSION, ProbeMessage, close,
};
use rustls::ClientConfig;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_tungstenite::Connector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode, Uri};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};

use crate::admission::Admission;
use crate::target::{self, TargetPolicy};
use crate::throttle::Throttle;
use crate::{dns, http, mtr, ping, traceroute};

/// Tests beyond this many at once are refused rather than queued, so one
/// probe's uplink is never saturated by measurements. They are counted for
/// the probe and not for a connection; see [`AgentConfig::slots`].
const MAX_CONCURRENT_TESTS: usize = 8;

/// Tests per minute against one address, whatever the API asks for. A ping
/// at this rate is a handful of packets per second: enough to measure with,
/// useless to attack with. See [`Throttle`].
const TESTS_PER_ADDRESS_PER_MINUTE: u32 = 30;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// How long a probe waits before it asks again after the API said it has no
/// room for it: that changes when another probe leaves, not within a minute.
const NO_ROOM_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// How long a probe that is too old for the API waits. Only an upgrade
/// changes the answer; asking again is for the API that lowers its demand.
const OUTDATED_BACKOFF: Duration = Duration::from_secs(60 * 60);
/// A session that lasted this long counts as healthy and resets the backoff.
const STABLE_SESSION: Duration = Duration::from_secs(60);
/// How long a probe that is stopping waits for the API to take its goodbye.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Turns `true` once, when the probe is asked to stop.
pub type Stop = watch::Receiver<bool>;

/// Resolves when the probe is asked to stop.
async fn stopped(stop: &mut Stop) {
    // A sender that is gone can no longer ask for anything.
    if stop.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

pub struct AgentConfig {
    /// Full WebSocket URL of the API's probe endpoint.
    url: String,
    /// The `Authorization` header that carries the probe's token.
    authorization: Option<HeaderValue>,
    tls: Arc<ClientConfig>,
    policy: TargetPolicy,
    /// Kept across reconnects, so that dropping the connection does not
    /// reset the counts.
    admission: Arc<Admission>,
    /// One for each test the probe may be running. Kept across reconnects
    /// like the counts above: an API that keeps dropping the connection
    /// and asking anew would otherwise get another eight tests each time,
    /// on top of those still running.
    slots: Arc<Semaphore>,
}

/// What a test needs besides its request. It is the same for every test of
/// a session, and cheap to hand to each.
#[derive(Clone)]
struct TestContext {
    policy: TargetPolicy,
    admission: Arc<Admission>,
    /// How HTTP measurements name the probe; see [`http::user_agent`].
    user_agent: Arc<str>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("the API URL is not valid: {0}")]
    InvalidUrl(String),
    #[error("the API URL must start with ws:// or wss://")]
    UnsupportedScheme,
    #[error("the token must be printable ASCII without spaces")]
    InvalidToken,
    #[error(
        "refusing to send the token to {0} unencrypted: use a wss:// URL, or pass \
         --allow-plaintext if the network in between is trusted"
    )]
    PlaintextToken(String),
}

impl AgentConfig {
    /// `api` is the base URL of the API. A token is only ever sent over TLS
    /// or to this machine, unless `allow_plaintext` says the network is
    /// trusted: on a plain connection anyone on the path could read it.
    pub fn new(
        api: &str,
        token: Option<&str>,
        allow_plaintext: bool,
        tls: Arc<ClientConfig>,
        policy: TargetPolicy,
    ) -> Result<Self, ConfigError> {
        let uri: Uri = api
            .parse()
            .map_err(|error: tungstenite::http::uri::InvalidUri| {
                ConfigError::InvalidUrl(error.to_string())
            })?;
        let encrypted = match uri.scheme_str() {
            Some("ws") => false,
            Some("wss") => true,
            _ => return Err(ConfigError::UnsupportedScheme),
        };
        let host = uri
            .host()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| ConfigError::InvalidUrl("it has no host".to_owned()))?;
        if uri.query().is_some() {
            return Err(ConfigError::InvalidUrl(
                "it must not have a query".to_owned(),
            ));
        }

        let authorization = match token {
            Some(token) => {
                if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(ConfigError::InvalidToken);
                }
                if !encrypted && !allow_plaintext && !is_loopback(host) {
                    return Err(ConfigError::PlaintextToken(host.to_owned()));
                }
                let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|_| ConfigError::InvalidToken)?;
                // Keeps the token out of debug output.
                value.set_sensitive(true);
                Some(value)
            }
            None => None,
        };

        Ok(Self {
            url: format!("{}{PROBE_WS_PATH}", api.trim_end_matches('/')),
            authorization,
            tls,
            policy,
            admission: Arc::new(Admission::new(Throttle::per_minute(
                TESTS_PER_ADDRESS_PER_MINUTE,
            ))),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_TESTS)),
        })
    }
}

fn is_loopback(host: &str) -> bool {
    let address = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host.ends_with(".localhost")
        || address.parse().is_ok_and(|ip: IpAddr| ip.is_loopback())
}

/// Why a session with the API ended.
#[derive(Debug, thiserror::Error)]
enum SessionEnd {
    #[error("connecting to the API timed out")]
    ConnectTimeout,
    #[error("the API did not accept this probe's token (HTTP {0})")]
    TokenRefused(StatusCode),
    #[error(
        "the API did not let this probe in without a token (HTTP {0}): it takes no probes \
         from strangers, or none from this address"
    )]
    NotLetIn(StatusCode),
    #[error("the API is asked to connect too often from this address")]
    TooManyAttempts,
    #[error("the API has no room for this probe{0}")]
    NoRoom(String),
    #[error("this probe is version {version}, too old for the API{0}", version = env!("CARGO_PKG_VERSION"))]
    Outdated(String),
    #[error("{0}")]
    WebSocket(#[from] Box<tungstenite::Error>),
    #[error("the API closed the connection{0}")]
    Closed(String),
    #[error("the API stopped responding")]
    Silent,
    #[error("asked to stop")]
    Stopped,
}

impl From<tungstenite::Error> for SessionEnd {
    fn from(error: tungstenite::Error) -> Self {
        match error {
            tungstenite::Error::Http(response)
                if matches!(
                    response.status(),
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                ) =>
            {
                Self::TokenRefused(response.status())
            }
            tungstenite::Error::Http(response)
                if response.status() == StatusCode::TOO_MANY_REQUESTS =>
            {
                Self::TooManyAttempts
            }
            other => Self::WebSocket(Box::new(other)),
        }
    }
}

impl SessionEnd {
    /// How long to wait at least before connecting again, when the API's
    /// answer says that coming straight back is no use.
    fn patience(&self) -> Option<Duration> {
        match self {
            // A refused token only starts working once the API's operator
            // lists it, and a stranger is only let in once the operator
            // decides to take strangers.
            Self::TokenRefused(_) | Self::NotLetIn(_) | Self::TooManyAttempts => Some(MAX_BACKOFF),
            Self::NoRoom(_) => Some(NO_ROOM_BACKOFF),
            Self::Outdated(_) => Some(OUTDATED_BACKOFF),
            _ => None,
        }
    }
}

/// Keeps a session with the API open, reconnecting with exponential backoff
/// whenever it ends, until `stop` says to stop.
pub async fn run(config: AgentConfig, mut stop: Stop) {
    let mut backoff = MIN_BACKOFF;
    loop {
        let started = Instant::now();
        let Err(end) = session(&config, &mut stop).await;
        if matches!(end, SessionEnd::Stopped) {
            log!("pingbb-probe: stopped");
            return;
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = MIN_BACKOFF;
        }
        // Without a token the refusal was not about one.
        let end = match end {
            SessionEnd::TokenRefused(status) if config.authorization.is_none() => {
                SessionEnd::NotLetIn(status)
            }
            end => end,
        };
        // Some answers say that asking again quickly is no use.
        let wait = end
            .patience()
            .map_or(backoff, |patience| patience.max(backoff));

        // Jitter keeps a fleet of probes from reconnecting in step after an
        // API restart.
        let delay = wait.mul_f64(0.75 + fastrand::f64() / 2.0);
        log!(
            "pingbb-probe: {end}; reconnecting in {:.1}s",
            delay.as_secs_f64()
        );
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = stopped(&mut stop) => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Runs one connection to the API. It only returns once the connection ends
/// or the probe is asked to stop.
async fn session(config: &AgentConfig, stop: &mut Stop) -> Result<Infallible, SessionEnd> {
    let mut request = config.url.as_str().into_client_request()?;
    if let Some(authorization) = &config.authorization {
        request
            .headers_mut()
            .insert(AUTHORIZATION, authorization.clone());
    }
    // Only used for wss:// URLs; a ws:// connection stays plain.
    let connector = Connector::Rustls(Arc::clone(&config.tls));
    // The API is not trusted to keep its messages short: by default a
    // message may be 64 MiB, read and parsed on the one thread the
    // measurements run on.
    let limits = WebSocketConfig::default()
        .max_message_size(Some(MAX_API_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_API_MESSAGE_BYTES));
    let connecting = tokio_tungstenite::connect_async_tls_with_config(
        request,
        Some(limits),
        false,
        Some(connector),
    );
    let (socket, _response) = tokio::select! {
        connected = tokio::time::timeout(CONNECT_TIMEOUT, connecting) => {
            connected.map_err(|_elapsed| SessionEnd::ConnectTimeout)??
        }
        () = stopped(stop) => return Err(SessionEnd::Stopped),
    };
    let (mut sink, mut stream) = socket.split();

    let hello = ProbeMessage::Hello {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        // So that the API does not ask this probe to measure them.
        addresses: target::declared().to_vec(),
    };
    send(&mut sink, &hello).await?;
    log!("pingbb-probe: connected to {}", config.url);

    // Until this API says where its service is described, requests name
    // the probe alone. A page from an earlier session is not carried over:
    // the API may be another one, or no longer have one.
    let mut context = TestContext {
        policy: config.policy,
        admission: Arc::clone(&config.admission),
        user_agent: http::user_agent(None).into(),
    };

    // Finished tests hand their report to this loop, the only writer.
    let (reports, mut finished) = mpsc::channel(MAX_CONCURRENT_TESTS);
    // The tests of this session. They are stopped when it ends, which is
    // what dropping the set does: the API has written them off by then, so
    // all they would still do is send packets nobody waits for.
    let mut tests = JoinSet::new();
    let mut watchdog = tokio::time::interval(HEARTBEAT_INTERVAL);
    let mut last_seen = Instant::now();

    loop {
        tokio::select! {
            incoming = stream.next() => {
                let message = incoming.ok_or_else(|| SessionEnd::Closed(String::new()))??;
                last_seen = Instant::now();
                match message {
                    Message::Text(text) => match serde_json::from_str(text.as_str()) {
                        Ok(ApiMessage::Measure { measurement_id, request }) => {
                            // Makes room in the set; a test's outcome
                            // travels through `reports`.
                            while tests.try_join_next().is_some() {}
                            let slot = Arc::clone(&config.slots).try_acquire_owned().ok();
                            let test = run_and_report(measurement_id, request, context.clone(), slot, reports.clone());
                            tests.spawn(test);
                        }
                        Ok(ApiMessage::About { url }) => {
                            context.user_agent = http::user_agent(Some(&url)).into();
                        }
                        Ok(ApiMessage::Blocklist { networks }) => {
                            let count = networks.len();
                            if config.admission.set_blocklist(Blocklist::from_networks(networks)) {
                                log!(
                                    "pingbb-probe: addresses and networks the API says not to \
                                     measure: {count}"
                                );
                            }
                        }
                        // A newer API may ask for a measurement this probe
                        // does not know. Saying so beats letting it time out.
                        Err(error) => match unknown_measurement(text.as_str()) {
                            Some(report) => send(&mut sink, &report).await?,
                            None => log!("pingbb-probe: ignoring an API message: {error}"),
                        },
                    },
                    Message::Close(frame) => {
                        let code = frame.as_ref().map(|frame| u16::from(frame.code));
                        let reason = frame
                            .filter(|frame| !frame.reason.is_empty())
                            .map(|frame| format!(": {}", frame.reason))
                            .unwrap_or_default();
                        return Err(match code {
                            Some(close::NO_ROOM) => SessionEnd::NoRoom(reason),
                            Some(close::OUTDATED) => SessionEnd::Outdated(reason),
                            _ => SessionEnd::Closed(reason),
                        });
                    }
                    // The API's pings land here; tungstenite answers them on
                    // the next read.
                    _ => {}
                }
            }

            Some(report) = finished.recv() => send(&mut sink, &report).await?,

            _ = watchdog.tick() => {
                if last_seen.elapsed() > HEARTBEAT_TIMEOUT {
                    return Err(SessionEnd::Silent);
                }
            }

            () = stopped(stop) => {
                // Saying goodbye lets the API tell a probe that was stopped
                // from one whose connection broke. The tests still running
                // are lost either way: the API fails them when the probe
                // leaves.
                let frame = CloseFrame {
                    code: CloseCode::Away,
                    reason: "the probe is stopping".into(),
                };
                let goodbye = async {
                    sink.send(Message::Close(Some(frame))).await?;
                    // The close is done once the API has answered it.
                    while let Some(message) = stream.next().await {
                        if message?.is_close() {
                            break;
                        }
                    }
                    Ok::<_, tungstenite::Error>(())
                };
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, goodbye).await;
                return Err(SessionEnd::Stopped);
            }
        }
    }
}

/// Runs a test, if there is a `slot` for it, and queues its report.
async fn run_and_report(
    measurement_id: String,
    request: MeasurementRequest,
    context: TestContext,
    slot: Option<OwnedSemaphorePermit>,
    reports: mpsc::Sender<ProbeMessage>,
) {
    let state = match slot {
        // The slot is held until the test is over, or stopped.
        Some(_slot) => run_test(&request, &context).await,
        None => TestState::Failed {
            error: "the probe is busy".to_owned(),
        },
    };
    // Fails only if the session is ending.
    if let Some(report) = report(measurement_id, state) {
        let _ = reports.send(report).await;
    }
}

/// What is said instead of a result that cannot be sent.
const TOO_LARGE: &str = "the result is too large to report";

/// The report on a test, within what the API takes from a probe.
///
/// What a target answers decides how large a result is, and the bounds on
/// its parts count bytes as they arrived: as JSON, a body of control
/// characters is six times its size. The API ends the connection of a probe
/// that sends too much, and with it every other test the probe is running,
/// so a result that came out too large is cut down here: an HTTP result
/// loses its body, then its headers, and anything still too large is
/// reported as a failure.
///
/// `None` if not even that fits, which takes an ID no API hands out.
fn report(measurement_id: String, state: TestState) -> Option<ProbeMessage> {
    let fits = |report: &ProbeMessage| {
        serde_json::to_string(report).is_ok_and(|json| json.len() <= MAX_PROBE_MESSAGE_BYTES)
    };
    let mut report = ProbeMessage::Report {
        measurement_id,
        state,
    };
    if fits(&report) {
        return Some(report);
    }

    // The largest part first: without it the rest usually fits.
    let cuts: [fn(&mut HttpResult); 2] = [
        |result| {
            result.body_truncated |= !result.body.is_empty();
            result.body.clear();
        },
        |result| {
            result.headers_truncated |= !result.headers.is_empty();
            result.headers.clear();
        },
    ];
    for cut in cuts {
        if let ProbeMessage::Report {
            state:
                TestState::Finished {
                    result: MeasurementResult::Http(result),
                },
            ..
        } = &mut report
        {
            cut(result);
            if fits(&report) {
                return Some(report);
            }
        }
    }

    if let ProbeMessage::Report { state, .. } = &mut report {
        *state = TestState::Failed {
            error: TOO_LARGE.to_owned(),
        };
    }
    fits(&report).then_some(report)
}

/// Builds the report for a `measure` message that could not be understood,
/// or `None` if the message is something else altogether.
fn unknown_measurement(text: &str) -> Option<ProbeMessage> {
    let message: serde_json::Value = serde_json::from_str(text).ok()?;
    if message.get("type")?.as_str()? != "measure" {
        return None;
    }
    Some(ProbeMessage::Report {
        measurement_id: message.get("measurementId")?.as_str()?.to_owned(),
        state: TestState::Failed {
            error: "this probe does not support the requested measurement".to_owned(),
        },
    })
}

async fn run_test(request: &MeasurementRequest, context: &TestContext) -> TestState {
    let (policy, admission) = (context.policy, &*context.admission);
    let outcome = match request {
        MeasurementRequest::Ping(options) => ping::measure(options, policy, admission)
            .await
            .map(MeasurementResult::Ping),
        MeasurementRequest::Traceroute(options) => traceroute::measure(options, policy, admission)
            .await
            .map(MeasurementResult::Traceroute),
        MeasurementRequest::Dns(options) => dns::measure(options, policy, admission)
            .await
            .map(MeasurementResult::Dns),
        MeasurementRequest::Http(options) => {
            http::measure(options, policy, admission, &context.user_agent)
                .await
                .map(|result| MeasurementResult::Http(Box::new(result)))
        }
        MeasurementRequest::Mtr(options) => mtr::measure(options, policy, admission)
            .await
            .map(MeasurementResult::Mtr),
    };
    match outcome {
        Ok(result) => TestState::Finished { result },
        Err(error) => TestState::Failed {
            error: error.to_string(),
        },
    }
}

async fn send<S>(sink: &mut S, message: &ProbeMessage) -> Result<(), tungstenite::Error>
where
    S: Sink<Message, Error = tungstenite::Error> + Unpin,
{
    let json = serde_json::to_string(message).expect("probe messages are valid JSON");
    sink.send(Message::text(json)).await
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use rustls::RootCertStore;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    use super::*;
    use crate::tls;

    const TOKEN: &str = "test-token-0123456789abcdef";

    fn config(api: &str, token: Option<&str>) -> Result<AgentConfig, ConfigError> {
        let tls = tls::client_config(None).unwrap();
        AgentConfig::new(api, token, false, tls, TargetPolicy::PublicOnly)
    }

    /// The size of a report as it is sent.
    fn sent_bytes(report: &ProbeMessage) -> usize {
        serde_json::to_string(report).unwrap().len()
    }

    /// An HTTP result as a server can make it that sends what JSON writes
    /// longest: control characters, six bytes each.
    fn http_result(body_bytes: usize, header_bytes: usize) -> TestState {
        use pingbb_proto::http::{HttpHeader, HttpTimings};

        let result = HttpResult {
            target: "example.com".to_owned(),
            resolved_address: "192.0.2.1".parse().unwrap(),
            url: "http://example.com/".to_owned(),
            status: 200,
            http_version: "1.1".to_owned(),
            headers: vec![HttpHeader {
                name: "x-filler".to_owned(),
                value: "\u{1}".repeat(header_bytes),
            }],
            headers_truncated: false,
            body: "\u{1}".repeat(body_bytes),
            body_truncated: false,
            tls: None,
            timings: HttpTimings {
                dns_ms: 1.0,
                tcp_ms: 1.0,
                tls_ms: None,
                first_byte_ms: 1.0,
                download_ms: 1.0,
                total_ms: 4.0,
            },
        };
        TestState::Finished {
            result: MeasurementResult::Http(Box::new(result)),
        }
    }

    fn http_of(report: &ProbeMessage) -> &HttpResult {
        match report {
            ProbeMessage::Report {
                state:
                    TestState::Finished {
                        result: MeasurementResult::Http(result),
                    },
                ..
            } => result,
            other => panic!("not an HTTP result: {other:?}"),
        }
    }

    #[test]
    fn a_result_that_fits_is_reported_as_it_is() {
        let state = http_result(100, 100);

        let report = report("m1".to_owned(), state.clone()).unwrap();

        let expected = ProbeMessage::Report {
            measurement_id: "m1".to_owned(),
            state,
        };
        assert_eq!(report, expected);
    }

    #[test]
    fn an_http_result_too_large_to_report_loses_its_body_then_its_headers() {
        use pingbb_proto::http::{MAX_BODY_BYTES, MAX_HEADER_BYTES};

        // Within the bounds on both, and yet more than the API takes.
        let whole = ProbeMessage::Report {
            measurement_id: "m1".to_owned(),
            state: http_result(MAX_BODY_BYTES, 1000),
        };
        assert!(sent_bytes(&whole) < MAX_PROBE_MESSAGE_BYTES);
        let whole = ProbeMessage::Report {
            measurement_id: "m1".to_owned(),
            state: http_result(MAX_BODY_BYTES, MAX_HEADER_BYTES / 2),
        };
        assert!(sent_bytes(&whole) > MAX_PROBE_MESSAGE_BYTES);

        // The body goes first, and the result says that there was one.
        let cut = report(
            "m1".to_owned(),
            http_result(MAX_BODY_BYTES, MAX_HEADER_BYTES / 2),
        )
        .unwrap();
        assert!(sent_bytes(&cut) <= MAX_PROBE_MESSAGE_BYTES);
        let result = http_of(&cut);
        assert_eq!(result.body, "");
        assert!(result.body_truncated);
        assert_eq!(result.headers.len(), 1);
        assert!(!result.headers_truncated);
        assert_eq!(result.status, 200);

        // Headers that are too large on their own go as well.
        let cut = report("m1".to_owned(), http_result(10, MAX_HEADER_BYTES)).unwrap();
        assert!(sent_bytes(&cut) <= MAX_PROBE_MESSAGE_BYTES);
        let result = http_of(&cut);
        assert!(result.body_truncated && result.headers_truncated);
        assert!(result.headers.is_empty());
        assert_eq!(result.status, 200);
    }

    #[test]
    fn any_other_result_too_large_to_report_is_a_failure() {
        use pingbb_proto::dns::{DnsFlags, DnsProtocol, DnsRecord, DnsResult, QueryType};

        // What a name server of the target's choosing can answer: many
        // records, each of them long.
        let record = DnsRecord {
            name: "a.example.com.".to_owned(),
            record_type: "TXT".to_owned(),
            ttl: 60,
            value: "\\001".repeat(250),
            truncated: false,
        };
        let result = DnsResult {
            target: "example.com".to_owned(),
            query_name: "example.com.".to_owned(),
            query_type: QueryType::Txt,
            resolver: None,
            protocol: DnsProtocol::Udp,
            rtt_ms: 1.0,
            rcode: "NOERROR".to_owned(),
            flags: DnsFlags::default(),
            answers: vec![record; 68],
            authority: Vec::new(),
            trace: Vec::new(),
            records_truncated: false,
        };
        let state = TestState::Finished {
            result: MeasurementResult::Dns(result),
        };

        let report = report("m1".to_owned(), state).unwrap();

        let expected = ProbeMessage::Report {
            measurement_id: "m1".to_owned(),
            state: TestState::Failed {
                error: "the result is too large to report".to_owned(),
            },
        };
        assert_eq!(report, expected);
    }

    #[test]
    fn a_report_that_cannot_be_made_to_fit_is_not_sent() {
        // Only an ID no API hands out is this long.
        let id = "m".repeat(MAX_PROBE_MESSAGE_BYTES);
        let failed = TestState::Failed {
            error: "the probe is busy".to_owned(),
        };

        assert_eq!(report(id, failed), None);
    }

    #[test]
    fn the_probe_endpoint_is_appended_to_the_api_url() {
        for api in ["wss://api.ping.bb", "wss://api.ping.bb/"] {
            let config = config(api, Some(TOKEN)).unwrap();

            assert_eq!(config.url, "wss://api.ping.bb/v1/probes/ws");
        }
        let config = config("ws://127.0.0.1:8080/base", None).unwrap();
        assert_eq!(config.url, "ws://127.0.0.1:8080/base/v1/probes/ws");
    }

    #[test]
    fn only_websocket_urls_are_accepted() {
        for api in ["https://api.ping.bb", "api.ping.bb", "/v1"] {
            assert_eq!(
                config(api, None).err(),
                Some(ConfigError::UnsupportedScheme),
                "for {api}"
            );
        }
        for api in ["wss://", "wss://api.ping.bb/?token=1", "wss://bad host"] {
            assert!(
                matches!(config(api, None), Err(ConfigError::InvalidUrl(_))),
                "for {api}"
            );
        }
    }

    #[test]
    fn a_token_is_not_sent_unencrypted_to_another_machine() {
        assert_eq!(
            config("ws://api.ping.bb", Some(TOKEN)).err(),
            Some(ConfigError::PlaintextToken("api.ping.bb".to_owned()))
        );
        assert_eq!(
            config("ws://192.0.2.7:8080", Some(TOKEN)).err(),
            Some(ConfigError::PlaintextToken("192.0.2.7".to_owned()))
        );

        // Without a token there is nothing to protect.
        assert!(config("ws://api.ping.bb", None).is_ok());
        // This machine is always fine.
        for api in [
            "ws://localhost:8080",
            "ws://127.0.0.1:8080",
            "ws://[::1]:8080",
        ] {
            assert!(config(api, Some(TOKEN)).is_ok(), "for {api}");
        }
        // And so is a network the operator vouches for.
        let tls = tls::client_config(None).unwrap();
        let trusted = AgentConfig::new(
            "ws://10.0.0.5:8080",
            Some(TOKEN),
            true,
            tls,
            TargetPolicy::PublicOnly,
        );
        assert!(trusted.is_ok());
    }

    #[test]
    fn a_token_that_cannot_be_a_header_is_refused() {
        for token in ["", "two words", "line\nbreak", "naïve"] {
            assert_eq!(
                config("wss://api.ping.bb", Some(token)).err(),
                Some(ConfigError::InvalidToken),
                "for {token:?}"
            );
        }
    }

    #[test]
    fn the_token_does_not_show_in_debug_output() {
        let config = config("wss://api.ping.bb", Some(TOKEN)).unwrap();

        let shown = format!("{:?}", config.authorization);

        assert!(!shown.contains(TOKEN), "{shown}");
    }

    /// A TLS server with a fresh self-signed certificate for `localhost`.
    struct TlsServer {
        listener: TcpListener,
        acceptor: TlsAcceptor,
        address: SocketAddr,
        /// Trusts exactly this server's certificate.
        roots: RootCertStore,
    }

    impl TlsServer {
        async fn start() -> Self {
            let identity = tls::testing::self_signed(&["localhost"]);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            Self {
                listener,
                acceptor: identity.acceptor,
                address,
                roots: identity.roots,
            }
        }

        fn agent_config(&self, roots: RootCertStore) -> AgentConfig {
            AgentConfig::new(
                &format!("wss://localhost:{}", self.address.port()),
                Some(TOKEN),
                false,
                tls::with_roots(roots).unwrap(),
                TargetPolicy::AllowPrivate,
            )
            .unwrap()
        }
    }

    fn context(policy: TargetPolicy, throttle: Throttle) -> TestContext {
        TestContext {
            policy,
            admission: Arc::new(Admission::new(throttle)),
            user_agent: http::user_agent(None).into(),
        }
    }

    #[tokio::test]
    async fn http_requests_name_the_page_the_api_says_describes_the_service() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = TlsServer::start().await;
        let config = server.agent_config(server.roots.clone());
        // The web server the probe is sent to; it keeps what it was asked.
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = web.local_addr().unwrap().port();
        let asked = async {
            let (mut tcp, _peer) = web.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                tcp.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let answer = b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n";
            tcp.write_all(answer).await.unwrap();
            String::from_utf8(request).unwrap()
        };

        let api = async {
            let (tcp, _peer) = server.listener.accept().await.unwrap();
            let tls = server.acceptor.accept(tcp).await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tls).await.unwrap();
            assert_eq!(next_json(&mut socket).await["type"], "hello");

            let about = json!({ "type": "about", "url": "https://example.com/abuse" });
            socket.send(Message::text(about.to_string())).await.unwrap();
            let measure = json!({
                "type": "measure",
                "measurementId": "m1",
                "request": { "type": "http", "target": "127.0.0.1", "protocol": "http", "port": port },
            });
            socket
                .send(Message::text(measure.to_string()))
                .await
                .unwrap();

            let report = next_json(&mut socket).await;
            assert_eq!(report["state"]["status"], "finished", "{report}");
        };

        let (request, _, _session) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(asked, api, endless_session(&config))
        })
        .await
        .expect("the session should end once the server hangs up");

        let version = env!("CARGO_PKG_VERSION");
        let expected =
            format!("\r\nuser-agent: pingbb-probe/{version} (+https://example.com/abuse)\r\n");
        assert!(request.contains(&expected), "{request}");
    }

    /// A session that runs until the API ends it.
    async fn endless_session(config: &AgentConfig) -> Result<Infallible, SessionEnd> {
        let (_stop, mut stopping) = watch::channel(false);
        session(config, &mut stopping).await
    }

    #[tokio::test]
    async fn a_probe_asked_to_stop_says_goodbye_to_the_api() {
        let server = TlsServer::start().await;
        let config = server.agent_config(server.roots.clone());
        let (stop, mut stopping) = watch::channel(false);

        let api = async {
            let (tcp, _peer) = server.listener.accept().await.unwrap();
            let tls = server.acceptor.accept(tcp).await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tls).await.unwrap();
            assert_eq!(next_json(&mut socket).await["type"], "hello");

            stop.send(true).unwrap();
            loop {
                match socket.next().await.unwrap().unwrap() {
                    Message::Close(frame) => break frame.unwrap(),
                    Message::Ping(_) | Message::Pong(_) => {}
                    other => panic!("unexpected message from the probe: {other:?}"),
                }
            }
        };

        let (frame, session) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(api, session(&config, &mut stopping))
        })
        .await
        .expect("a probe that is told to stop should not linger");

        assert_eq!(frame.code, CloseCode::Away);
        assert_eq!(frame.reason.as_str(), "the probe is stopping");
        let Err(end) = session;
        assert!(matches!(end, SessionEnd::Stopped), "{end}");
    }

    #[tokio::test]
    async fn a_probe_asked_to_stop_while_it_waits_to_reconnect_stops_at_once() {
        // Nothing listens here, so every session fails and the probe waits.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let config = config(&format!("ws://127.0.0.1:{port}"), None).unwrap();
        let (stop, stopping) = watch::channel(false);

        let running = tokio::spawn(run(config, stopping));
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.send(true).unwrap();

        tokio::time::timeout(Duration::from_secs(5), running)
            .await
            .expect("the probe should stop without waiting out its backoff")
            .unwrap();
    }

    async fn next_json<S>(socket: &mut S) -> Value
    where
        S: StreamExt<Item = Result<Message, tungstenite::Error>> + Unpin,
    {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Text(text) => return serde_json::from_str(text.as_str()).unwrap(),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected message from the probe: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_session_over_tls_presents_the_token_and_runs_a_measurement() {
        let server = TlsServer::start().await;
        let config = server.agent_config(server.roots.clone());

        // Plays the API: checks the handshake, asks for one measurement and
        // hangs up once the report is in.
        let api = async {
            let (tcp, _peer) = server.listener.accept().await.unwrap();
            let tls = server.acceptor.accept(tcp).await.unwrap();
            let mut authorization = None;
            let mut path = String::new();
            let callback = |request: &Request, response: Response| {
                authorization = request.headers().get(AUTHORIZATION).cloned();
                path = request.uri().path().to_owned();
                Ok::<_, ErrorResponse>(response)
            };
            let mut socket = tokio_tungstenite::accept_hdr_async(tls, callback)
                .await
                .unwrap();

            let expected = format!("Bearer {TOKEN}");
            assert_eq!(authorization.unwrap().as_bytes(), expected.as_bytes());
            assert_eq!(path, PROBE_WS_PATH);

            let hello = next_json(&mut socket).await;
            assert_eq!(hello["type"], "hello");
            assert_eq!(hello["protocol"], PROTOCOL_VERSION);

            let measure = json!({
                "type": "measure",
                "measurementId": "m1",
                "request": { "type": "ping", "target": "127.0.0.1", "packets": 1, "timeoutMs": 500 },
            });
            socket
                .send(Message::text(measure.to_string()))
                .await
                .unwrap();

            // Whether the ping itself works depends on the machine's ICMP
            // permissions; either way the probe must report on it.
            let report = next_json(&mut socket).await;
            assert_eq!(report["type"], "report");
            assert_eq!(report["measurementId"], "m1");
            assert!(
                matches!(
                    report["state"]["status"].as_str(),
                    Some("finished" | "failed")
                ),
                "{report}"
            );
        };

        let (_, session) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(api, endless_session(&config))
        })
        .await
        .expect("the session should end once the server hangs up");
        let Err(end) = session;
        assert!(
            matches!(end, SessionEnd::Closed(_) | SessionEnd::WebSocket(_)),
            "{end}"
        );
    }

    #[tokio::test]
    async fn an_address_measured_too_often_is_refused_whatever_it_is_called() {
        let context = context(TargetPolicy::AllowPrivate, Throttle::per_minute(1));
        let ping = |target: &str| {
            let request =
                json!({ "type": "ping", "target": target, "packets": 1, "timeoutMs": 500 });
            serde_json::from_value::<MeasurementRequest>(request).unwrap()
        };

        // Whether this ping works depends on the machine's ICMP permissions;
        // it counts either way.
        run_test(&ping("127.0.0.1"), &context).await;

        // The same address under another name.
        let again = run_test(&ping("localhost"), &context).await;
        let TestState::Failed { error } = again else {
            panic!("expected a refusal, got {again:?}");
        };
        assert!(
            error.starts_with("this probe measures one address at most 1 times per minute"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn the_api_says_which_addresses_a_session_must_not_measure() {
        let server = TlsServer::start().await;
        let config = server.agent_config(server.roots.clone());

        // Plays an API that blocks this machine's own addresses, then asks
        // for them by name: only the probe can tell where the name leads.
        let api = async {
            let (tcp, _peer) = server.listener.accept().await.unwrap();
            let tls = server.acceptor.accept(tcp).await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tls).await.unwrap();
            assert_eq!(next_json(&mut socket).await["type"], "hello");

            let mut ask = async |message: Value| {
                socket
                    .send(Message::text(message.to_string()))
                    .await
                    .unwrap();
            };
            ask(json!({ "type": "blocklist", "networks": ["127.0.0.0/8", "::1"] })).await;
            ask(json!({
                "type": "measure",
                "measurementId": "m1",
                "request": { "type": "ping", "target": "localhost", "packets": 1, "timeoutMs": 500 },
            }))
            .await;

            let report = next_json(&mut socket).await;
            assert_eq!(report["measurementId"], "m1");
            assert_eq!(report["state"]["status"], "failed", "{report}");
            let error = report["state"]["error"].as_str().unwrap();
            assert!(
                error.ends_with(" is on the list of addresses this service does not measure"),
                "{error}"
            );
        };

        let (_, session) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(api, endless_session(&config))
        })
        .await
        .expect("the session should end once the server hangs up");
        let Err(_end) = session;

        // The list outlives the session, as the counts do.
        let address: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(config.admission.admit(address).is_err());
    }

    #[tokio::test]
    async fn a_refused_target_does_not_use_up_the_allowance_of_its_address() {
        let context = context(TargetPolicy::PublicOnly, Throttle::per_minute(1));
        let request =
            json!({ "type": "ping", "target": "127.0.0.1", "packets": 1, "timeoutMs": 500 });
        let request: MeasurementRequest = serde_json::from_value(request).unwrap();

        for _ in 0..3 {
            let refused = run_test(&request, &context).await;
            let TestState::Failed { error } = refused else {
                panic!("expected a refusal, got {refused:?}");
            };
            assert_eq!(error, "127.0.0.1 is a private or reserved address");
        }
    }

    #[test]
    fn an_unknown_measurement_is_reported_as_unsupported() {
        let measure = json!({
            "type": "measure",
            "measurementId": "m7",
            "request": { "type": "teleport", "target": "ping.bb" },
        });

        assert_eq!(
            unknown_measurement(&measure.to_string()),
            Some(ProbeMessage::Report {
                measurement_id: "m7".to_owned(),
                state: TestState::Failed {
                    error: "this probe does not support the requested measurement".to_owned(),
                },
            })
        );
    }

    #[test]
    fn other_unknown_messages_are_not_answered() {
        for message in [
            json!({ "type": "announce", "measurementId": "m7" }),
            json!({ "type": "measure" }),
            json!("measure"),
        ] {
            assert_eq!(unknown_measurement(&message.to_string()), None, "{message}");
        }
        assert_eq!(unknown_measurement("not json"), None);
    }

    #[tokio::test]
    async fn a_certificate_from_an_unknown_issuer_is_refused() {
        let server = TlsServer::start().await;
        // The public roots do not vouch for the server's self-signed
        // certificate.
        let mut public_roots = RootCertStore::empty();
        public_roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = server.agent_config(public_roots);

        let api = async {
            let (tcp, _peer) = server.listener.accept().await.unwrap();
            // The probe must abort the TLS handshake, so no request and no
            // token ever arrive.
            assert!(server.acceptor.accept(tcp).await.is_err());
        };

        let (_, session) = tokio::join!(api, endless_session(&config));
        let Err(end) = session;
        assert!(end.to_string().contains("certificate"), "{end}");
    }

    #[tokio::test]
    async fn a_refused_token_is_reported_as_such() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("ws://{}", listener.local_addr().unwrap());
        let config = config(&api, Some(TOKEN)).unwrap();

        let server = async {
            let (tcp, _peer) = listener.accept().await.unwrap();
            let refuse = |_request: &Request, _response: Response| {
                let mut response = ErrorResponse::new(None);
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                Err(response)
            };
            assert!(
                tokio_tungstenite::accept_hdr_async(tcp, refuse)
                    .await
                    .is_err()
            );
        };

        let (_, session) = tokio::join!(server, endless_session(&config));
        let Err(end) = session;
        assert!(
            matches!(end, SessionEnd::TokenRefused(StatusCode::UNAUTHORIZED)),
            "{end}"
        );
        assert_eq!(end.patience(), Some(MAX_BACKOFF));
    }

    /// How a session without a token ends at an API that answers the
    /// request for a WebSocket with `status`.
    async fn turned_away_with(status: StatusCode) -> SessionEnd {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("ws://{}", listener.local_addr().unwrap());
        let config = config(&api, None).unwrap();

        let server = async {
            let (tcp, _peer) = listener.accept().await.unwrap();
            let refuse = |_request: &Request, _response: Response| {
                let mut response = ErrorResponse::new(None);
                *response.status_mut() = status;
                Err(response)
            };
            let _ = tokio_tungstenite::accept_hdr_async(tcp, refuse).await;
        };
        let (_, session) = tokio::join!(server, endless_session(&config));
        let Err(end) = session;
        end
    }

    #[tokio::test]
    async fn a_probe_that_connects_too_often_slows_down() {
        let end = turned_away_with(StatusCode::TOO_MANY_REQUESTS).await;

        assert!(matches!(end, SessionEnd::TooManyAttempts), "{end}");
        assert_eq!(end.patience(), Some(MAX_BACKOFF));
        // Anything else is a fault that may pass, and is retried as such.
        let end = turned_away_with(StatusCode::BAD_GATEWAY).await;
        assert_eq!(end.patience(), None, "{end}");
    }

    /// How a session ends at an API that takes the probe's hello and then
    /// closes the connection with `code`.
    async fn closed_with(code: u16, reason: &'static str) -> SessionEnd {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("ws://{}", listener.local_addr().unwrap());
        let config = config(&api, None).unwrap();

        let server = async {
            let (tcp, _peer) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
            assert_eq!(next_json(&mut socket).await["type"], "hello");
            let frame = CloseFrame {
                code: CloseCode::from(code),
                reason: reason.into(),
            };
            socket.close(Some(frame)).await.unwrap();
            // Until the probe has hung up.
            while socket.next().await.is_some_and(|message| message.is_ok()) {}
        };
        let (_, session) = tokio::join!(server, endless_session(&config));
        let Err(end) = session;
        end
    }

    #[tokio::test]
    async fn a_message_longer_than_any_the_api_has_ends_the_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("ws://{}", listener.local_addr().unwrap());
        let config = config(&api, None).unwrap();

        let server = async {
            let (tcp, _peer) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
            assert_eq!(next_json(&mut socket).await["type"], "hello");
            // A list of the length a probe takes, and then one beyond it.
            let list = |entries: usize| {
                let networks = vec!["192.0.2.1"; entries];
                Message::text(json!({ "type": "blocklist", "networks": networks }).to_string())
            };
            socket.send(list(50_000)).await.unwrap();
            // The probe hangs up on it, so the end of it may not get out.
            let _ = socket.send(list(120_000)).await;
            while socket.next().await.is_some_and(|message| message.is_ok()) {}
        };
        let (_, session) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(server, endless_session(&config))
        })
        .await
        .expect("the probe should hang up");
        let Err(end) = session;

        assert!(
            matches!(&end, SessionEnd::WebSocket(error) if matches!(**error, tungstenite::Error::Capacity(_))),
            "{end}"
        );
        // What fitted was taken, the repeats in it as one.
        assert!(
            config
                .admission
                .admit("192.0.2.1".parse().unwrap())
                .is_err()
        );
    }

    /// Plays an API on `listener` for one session: takes the hello, asks
    /// for an HTTP measurement of `target`, and hands over the socket.
    async fn ask_for(
        listener: &TcpListener,
        target: SocketAddr,
    ) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
        let (tcp, _peer) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
        assert_eq!(next_json(&mut socket).await["type"], "hello");
        let measure = json!({
            "type": "measure",
            "measurementId": "m1",
            "request": {
                "type": "http", "target": "127.0.0.1", "port": target.port(), "timeoutMs": 10_000,
            },
        });
        socket
            .send(Message::text(measure.to_string()))
            .await
            .unwrap();
        socket
    }

    #[tokio::test]
    async fn the_tests_a_probe_runs_are_counted_across_its_sessions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("ws://{}", listener.local_addr().unwrap());
        let tls = tls::client_config(None).unwrap();
        let config = AgentConfig::new(&api, None, false, tls, TargetPolicy::AllowPrivate).unwrap();
        // A server that takes a connection and never answers the request.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = silent.local_addr().unwrap();

        // Tests of earlier sessions hold every slot but one.
        let held: Vec<_> = (1..MAX_CONCURRENT_TESTS)
            .map(|_| Arc::clone(&config.slots).try_acquire_owned().unwrap())
            .collect();

        let server = async {
            // The first test asked for takes the last slot.
            let mut socket = ask_for(&listener, target).await;
            let (_waiting, _peer) = silent.accept().await.unwrap();
            assert_eq!(config.slots.available_permits(), 0);
            // The next one finds the probe busy, in this session...
            socket
                .send(Message::text(
                    json!({
                        "type": "measure",
                        "measurementId": "m2",
                        "request": { "type": "http", "target": "127.0.0.1", "port": target.port() },
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
            let report = next_json(&mut socket).await;
            assert_eq!(report["measurementId"], "m2");
            assert_eq!(report["state"]["error"], "the probe is busy");
            // ...which the API then ends, with the first test still running.
            drop(socket);
        };
        let (_, session) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(server, endless_session(&config))
        })
        .await
        .expect("the session should end long before the test's timeout");
        let Err(_end) = session;

        // The test went with its session, and gave its slot back.
        tokio::task::yield_now().await;
        assert_eq!(config.slots.available_permits(), 1);
        drop(held);
        assert_eq!(config.slots.available_permits(), MAX_CONCURRENT_TESTS);
    }

    #[tokio::test]
    async fn a_probe_the_api_has_no_room_for_asks_again_much_later() {
        let end = closed_with(close::NO_ROOM, "another probe is already connected").await;

        assert!(matches!(end, SessionEnd::NoRoom(_)), "{end}");
        assert_eq!(end.patience(), Some(NO_ROOM_BACKOFF));
        assert_eq!(
            end.to_string(),
            "the API has no room for this probe: another probe is already connected"
        );
    }

    #[tokio::test]
    async fn a_probe_that_is_too_old_says_so_and_rarely_asks_again() {
        let end = closed_with(close::OUTDATED, "upgrade this one").await;

        assert!(matches!(end, SessionEnd::Outdated(_)), "{end}");
        assert_eq!(end.patience(), Some(OUTDATED_BACKOFF));
        let said = end.to_string();
        assert!(
            said.contains("too old for the API: upgrade this one"),
            "{said}"
        );
        assert!(said.contains(env!("CARGO_PKG_VERSION")), "{said}");
    }

    #[tokio::test]
    async fn any_other_goodbye_is_followed_by_an_ordinary_reconnect() {
        let end = closed_with(1000, "replaced by a newer connection").await;

        assert!(matches!(end, SessionEnd::Closed(_)), "{end}");
        assert_eq!(end.patience(), None);
    }
}
