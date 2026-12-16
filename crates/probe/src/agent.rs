//! Agent mode: stay connected to the API and run the measurements it asks for.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Sink, SinkExt, StreamExt};
use pingbb_proto::measurement::{MeasurementRequest, MeasurementResult, TestState};
use pingbb_proto::wire::{
    ApiMessage, HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT, PROTOCOL_VERSION, ProbeMessage,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::{self, Message};

use crate::ping;
use crate::target::TargetPolicy;

/// Tests beyond this many at once are refused rather than queued, so one
/// probe's uplink is never saturated by measurements.
const MAX_CONCURRENT_TESTS: usize = 8;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A session that lasted this long counts as healthy and resets the backoff.
const STABLE_SESSION: Duration = Duration::from_secs(60);

pub struct AgentConfig {
    /// Full WebSocket URL of the API's probe endpoint.
    pub url: String,
    pub policy: TargetPolicy,
}

/// Why a session with the API ended.
#[derive(Debug, thiserror::Error)]
enum SessionEnd {
    #[error("connecting to the API timed out")]
    ConnectTimeout,
    #[error("{0}")]
    WebSocket(#[from] Box<tungstenite::Error>),
    #[error("the API closed the connection{0}")]
    Closed(String),
    #[error("the API stopped responding")]
    Silent,
}

impl From<tungstenite::Error> for SessionEnd {
    fn from(error: tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(error))
    }
}

/// Keeps a session with the API open forever, reconnecting with exponential
/// backoff whenever it ends.
pub async fn run(config: AgentConfig) -> Infallible {
    let mut backoff = MIN_BACKOFF;
    loop {
        let started = Instant::now();
        let Err(end) = session(&config).await;
        if started.elapsed() >= STABLE_SESSION {
            backoff = MIN_BACKOFF;
        }

        // Jitter keeps a fleet of probes from reconnecting in step after an
        // API restart.
        let delay = backoff.mul_f64(0.75 + fastrand::f64() / 2.0);
        eprintln!(
            "pingbb-probe: {end}; reconnecting in {:.1}s",
            delay.as_secs_f64()
        );
        tokio::time::sleep(delay).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Runs one connection to the API. It only returns once the connection ends.
async fn session(config: &AgentConfig) -> Result<Infallible, SessionEnd> {
    let connecting = tokio_tungstenite::connect_async(config.url.as_str());
    let (socket, _response) = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_elapsed| SessionEnd::ConnectTimeout)??;
    let (mut sink, mut stream) = socket.split();

    let hello = ProbeMessage::Hello {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    send(&mut sink, &hello).await?;
    eprintln!("pingbb-probe: connected to {}", config.url);

    // Finished tests hand their report to this loop, the only writer.
    let (reports, mut finished) = mpsc::channel(MAX_CONCURRENT_TESTS);
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_TESTS));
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
                            spawn_test(measurement_id, request, config.policy, &slots, &reports);
                        }
                        // A newer API may send messages this probe does not know.
                        Err(error) => eprintln!("pingbb-probe: ignoring an API message: {error}"),
                    },
                    Message::Close(frame) => {
                        let reason = frame
                            .filter(|frame| !frame.reason.is_empty())
                            .map(|frame| format!(": {}", frame.reason))
                            .unwrap_or_default();
                        return Err(SessionEnd::Closed(reason));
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
        }
    }
}

/// Runs a test in the background and queues its report.
fn spawn_test(
    measurement_id: String,
    request: MeasurementRequest,
    policy: TargetPolicy,
    slots: &Arc<Semaphore>,
    reports: &mpsc::Sender<ProbeMessage>,
) {
    let slot = Arc::clone(slots).try_acquire_owned();
    let reports = reports.clone();
    tokio::spawn(async move {
        let state = match slot {
            // The slot is held until the test is over.
            Ok(_slot) => run_test(&request, policy).await,
            Err(_) => TestState::Failed {
                error: "the probe is busy".to_owned(),
            },
        };
        let report = ProbeMessage::Report {
            measurement_id,
            state,
        };
        // Fails only if the session ended meanwhile, and then the API has
        // already written this test off.
        let _ = reports.send(report).await;
    });
}

async fn run_test(request: &MeasurementRequest, policy: TargetPolicy) -> TestState {
    let outcome = match request {
        MeasurementRequest::Ping(options) => ping::measure(options, policy)
            .await
            .map(MeasurementResult::Ping),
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
