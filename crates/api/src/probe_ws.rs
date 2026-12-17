//! The WebSocket endpoint probes connect to.

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::response::Response;
use pingbb_proto::measurement::ProbeInfo;
use pingbb_proto::wire::{
    ApiMessage, HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT, PROTOCOL_VERSION, ProbeMessage,
};
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, MissedTickBehavior};
use tracing::{info, warn};

use crate::auth::ProbeAccess;
use crate::state::AppState;

/// A report holds one measurement result, a few kilobytes at most.
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// The version is shown to API clients, so keep it short and printable.
const MAX_VERSION_LEN: usize = 32;

/// The token is checked before the upgrade, so a probe without a valid one is
/// answered with a plain HTTP error and never gets a WebSocket.
pub async fn connect(
    access: ProbeAccess,
    upgrade: WebSocketUpgrade,
    State(state): State<AppState>,
) -> Response {
    upgrade
        .max_message_size(MAX_MESSAGE_BYTES)
        .on_upgrade(|socket| serve_probe(socket, state, access.name))
}

async fn serve_probe(mut socket: WebSocket, state: AppState, name: Option<String>) {
    let hello = tokio::time::timeout(HELLO_TIMEOUT, read_hello(&mut socket)).await;
    let version = match hello {
        Ok(Ok(version)) => version,
        Ok(Err(reason)) => {
            warn!(reason, "probe refused");
            return close(&mut socket, close_code::POLICY, reason).await;
        }
        Err(_elapsed) => {
            warn!("probe refused: no hello received in time");
            return close(&mut socket, close_code::POLICY, "no hello received in time").await;
        }
    };

    let (probe, mut outbox) = state.register_probe(name, version);
    let name = probe.name.as_deref().unwrap_or("-");
    info!(probe = %probe.id, name, version = %probe.version, "probe connected");

    let reason = run_session(&mut socket, &state, &probe, &mut outbox).await;

    state.unregister_probe(&probe.id);
    info!(probe = %probe.id, name, reason, "probe disconnected");
    // Tells the probe why, so its log explains the reconnect.
    close(&mut socket, close_code::NORMAL, reason).await;
}

/// Waits for the hello that must open every connection and returns the
/// probe's version, or why the probe is refused.
async fn read_hello(socket: &mut WebSocket) -> Result<String, &'static str> {
    loop {
        let text = match socket.recv().await {
            Some(Ok(Message::Text(text))) => text,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return Err("the connection closed before a hello"),
        };
        return match serde_json::from_str(text.as_str()) {
            Ok(ProbeMessage::Hello { protocol, version }) => {
                let printable = version.chars().all(|c| c.is_ascii_graphic());
                if protocol != PROTOCOL_VERSION {
                    Err("unsupported protocol version")
                } else if version.is_empty() || version.len() > MAX_VERSION_LEN || !printable {
                    Err("invalid probe version")
                } else {
                    Ok(version)
                }
            }
            _ => Err("the first message must be a hello"),
        };
    }
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    // The probe may already be gone; there is nobody left to tell.
    let _ = socket.send(Message::Close(Some(frame))).await;
}

/// Relays measurement requests to the probe and its reports into the state
/// until the connection ends. Returns why it ended.
async fn run_session(
    socket: &mut WebSocket,
    state: &AppState,
    probe: &ProbeInfo,
    outbox: &mut mpsc::Receiver<ApiMessage>,
) -> &'static str {
    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_seen = Instant::now();

    loop {
        tokio::select! {
            message = outbox.recv() => {
                // The state drops the sending half when the same probe
                // connects again.
                let Some(message) = message else {
                    return "replaced by a newer connection with the same token";
                };
                let json = serde_json::to_string(&message).expect("API messages are valid JSON");
                if socket.send(Message::text(json)).await.is_err() {
                    return "sending to the probe failed";
                }
            }

            incoming = socket.recv() => {
                let message = match incoming {
                    Some(Ok(message)) => message,
                    Some(Err(_)) => return "the connection broke",
                    None => return "the connection closed",
                };
                last_seen = Instant::now();
                match message {
                    Message::Text(text) => match serde_json::from_str(text.as_str()) {
                        Ok(ProbeMessage::Report { measurement_id, state: test_state }) => {
                            if !state.record_report(&probe.id, &measurement_id, test_state) {
                                // Normal after a timeout: the report is late.
                                info!(probe = %probe.id, measurement = %measurement_id, "report ignored");
                            }
                        }
                        Ok(ProbeMessage::Hello { .. }) => {}
                        Err(_) => return "the probe sent a malformed message",
                    },
                    Message::Close(_) => return "the probe closed the connection",
                    // Pings are answered by axum; a pong only proves liveness.
                    Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {}
                }
            }

            _ = heartbeat.tick() => {
                if last_seen.elapsed() > HEARTBEAT_TIMEOUT {
                    return "the probe stopped responding";
                }
                if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                    return "sending to the probe failed";
                }
            }
        }
    }
}
