//! The WebSocket endpoint probes connect to.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::response::Response;
use pingbb_proto::blocklist::Blocklist;
use pingbb_proto::measurement::ProbeInfo;
use pingbb_proto::wire::{
    ApiMessage, HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT, PROTOCOL_VERSION, ProbeMessage,
};
use tokio::sync::{mpsc, watch};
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
        .on_upgrade(|socket| serve_probe(socket, state, access))
}

async fn serve_probe(mut socket: WebSocket, state: AppState, access: ProbeAccess) {
    let ProbeAccess { name, token } = access;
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

    // The probe is told what not to measure before it is registered, and so
    // before any measurement can be on its way to it.
    let mut blocklist = state.watch_blocklist();
    let current = blocklist.borrow_and_update().clone();
    if send(&mut socket, &blocklist_message(&current))
        .await
        .is_err()
    {
        return;
    }
    // Likewise where its requests should say they come from.
    if let Some(url) = &state.config().public_url {
        let about = ApiMessage::About {
            url: url.abuse_page(),
        };
        if send(&mut socket, &about).await.is_err() {
            return;
        }
    }

    let (probe, mut outbox) = state.register_probe_with_token(name, token, version);
    let name = probe.name.as_deref().unwrap_or("-");
    info!(probe = %probe.id, name, version = %probe.version, "probe connected");

    // The token was checked when the connection was opened, and the tokens
    // may have been replaced since. From here on, replacing them finds this
    // probe among the connected ones.
    let reason = if state.accepts_probe(probe.name.as_deref(), token.as_ref()) {
        let reason = run_session(&mut socket, &state, &probe, &mut outbox, &mut blocklist).await;
        // Whoever closed the outbox did so for one of two reasons.
        if reason == REPLACED && !state.accepts_probe(probe.name.as_deref(), token.as_ref()) {
            TOKEN_REMOVED
        } else {
            reason
        }
    } else {
        TOKEN_REMOVED
    };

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

/// Only the addresses: the API has compared the names in a request with the
/// list before a probe hears of it.
fn blocklist_message(blocklist: &Blocklist) -> ApiMessage {
    ApiMessage::Blocklist {
        networks: blocklist.networks().to_vec(),
    }
}

async fn send(socket: &mut WebSocket, message: &ApiMessage) -> Result<(), axum::Error> {
    let json = serde_json::to_string(message).expect("API messages are valid JSON");
    socket.send(Message::text(json)).await
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    // The probe may already be gone; there is nobody left to tell.
    let _ = socket.send(Message::Close(Some(frame))).await;
}

const REPLACED: &str = "replaced by a newer connection with the same token";
const TOKEN_REMOVED: &str = "the probe's token is no longer accepted";

/// Relays measurement requests to the probe and its reports into the state
/// until the connection ends. Returns why it ended.
async fn run_session(
    socket: &mut WebSocket,
    state: &AppState,
    probe: &ProbeInfo,
    outbox: &mut mpsc::Receiver<ApiMessage>,
    blocklist: &mut watch::Receiver<Arc<Blocklist>>,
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
                    return REPLACED;
                };
                if send(socket, &message).await.is_err() {
                    return "sending to the probe failed";
                }
            }

            changed = blocklist.changed() => {
                // The sending half lives in the state, which this session
                // holds on to, so this cannot fail while it runs.
                if changed.is_err() {
                    return "the API is shutting down";
                }
                let current = blocklist.borrow_and_update().clone();
                if send(socket, &blocklist_message(&current)).await.is_err() {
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
