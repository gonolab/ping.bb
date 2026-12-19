//! The WebSocket endpoint probes connect to.
//!
//! A probe with a token is one the operator knows. If the API takes probes
//! from anyone, one without a token is known by the address it connects
//! from and by nothing else: it is counted and located by that address, it
//! gets no name, and everything it reports is marked as a stranger's.

use std::net::IpAddr;
use std::ops::Not;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::response::{IntoResponse, Response};
use pingbb_proto::blocklist::Blocklist;
use pingbb_proto::measurement::ProbeInfo;
use pingbb_proto::version::Version;
use pingbb_proto::wire::{
    self, ApiMessage, HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT, MAX_PROBE_ADDRESSES,
    MAX_PROBE_MESSAGE_BYTES, PROTOCOL_VERSION, ProbeMessage,
};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, Instant, MissedTickBehavior};
use tracing::{info, warn};

use crate::auth::ProbeAccess;
use crate::error::ApiError;
use crate::metrics::ProbeRefusal;
use crate::state::{AppState, is_measurement_id};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// The version is shown to API clients, so keep it short and printable.
const MAX_VERSION_LEN: usize = 32;

/// The token is checked before the upgrade, so a probe without a valid one is
/// answered with a plain HTTP error and never gets a WebSocket. Neither does
/// a probe without a token whose address is banned or tries too often.
pub async fn connect(
    access: ProbeAccess,
    upgrade: WebSocketUpgrade,
    State(state): State<AppState>,
) -> Response {
    if let Some(address) = access.public {
        if state.bans_probe(address) {
            state.count_probe_refusal(ProbeRefusal::Banned);
            return ApiError::ProbeBanned.into_response();
        }
        if let Err((rate, retry_after)) = state.admit_probe_attempt(address) {
            return ApiError::TooManyRequests { rate, retry_after }.into_response();
        }
    }
    upgrade
        // Both: a frame is held in memory before the message it belongs to
        // is measured, and may otherwise be megabytes.
        .max_message_size(MAX_PROBE_MESSAGE_BYTES)
        .max_frame_size(MAX_PROBE_MESSAGE_BYTES)
        .on_upgrade(|socket| serve_probe(socket, state, access))
}

async fn serve_probe(mut socket: WebSocket, state: AppState, access: ProbeAccess) {
    let ProbeAccess {
        name,
        token,
        public,
        address,
    } = access;
    // Who was turned away, for the log. The address of a probe with a token
    // is not logged: its name says who it is.
    let from = public.map_or_else(|| "-".to_owned(), |address| address.to_string());
    let hello = tokio::time::timeout(HELLO_TIMEOUT, read_hello(&mut socket)).await;
    let (version, own_addresses) = match hello {
        Ok(Ok(hello)) => hello,
        Ok(Err(reason)) => {
            warn!(reason, address = %from, "probe refused");
            return close(&mut socket, close_code::POLICY, reason).await;
        }
        Err(_elapsed) => {
            warn!(address = %from, "probe refused: no hello received in time");
            return close(&mut socket, close_code::POLICY, "no hello received in time").await;
        }
    };

    // An older probe ignores the options it does not know and so measures
    // something other than what was asked: it is not given any work.
    if let Some(oldest) = state.config().min_probe_version
        && version
            .parse::<Version>()
            .is_ok_and(|version| version >= oldest)
            .not()
    {
        state.count_probe_refusal(ProbeRefusal::Outdated);
        let name = name.as_deref().unwrap_or("-");
        warn!(name, address = %from, version, %oldest, "probe refused: too old");
        let reason = format!("this API takes probes from version {oldest} on: upgrade this one");
        return close(&mut socket, wire::close::OUTDATED, &reason).await;
    }

    // The probe is told what not to measure before it is registered, and so
    // before any measurement can be on its way to it. A probe anybody can
    // connect is told of no address: the list names who asked to be left
    // alone, and the API looks into where a name leads before it asks such
    // a probe. It is still sent a list, for the probe waits for one.
    let mut blocklist = state.watch_blocklist();
    let current = match public {
        Some(_) => Arc::default(),
        None => blocklist.borrow_and_update().clone(),
    };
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

    let registered = match public {
        Some(address) => state.register_public_probe(address, version),
        None => Ok(state.register_probe_with_token(name, token, Some(address), version)),
    };
    let (probe, mut outbox) = match registered {
        Ok(registered) => registered,
        Err(reason) => {
            warn!(%reason, address = %from, "probe refused");
            return close(&mut socket, wire::close::NO_ROOM, &reason.to_string()).await;
        }
    };
    state.declare_addresses(&probe.id, &own_addresses);
    let name = probe.name.as_deref().unwrap_or("-");
    // The address of a probe without a token is logged because it is the
    // only handle on it: what a ban of a misbehaving probe has to name.
    info!(
        probe = %probe.id,
        name,
        version = %probe.version,
        address = %from,
        country = probe.location.as_ref().map_or("-", |location| location.country.as_str()),
        "probe connected"
    );

    // The token was checked when the connection was opened, and the tokens
    // may have been replaced since. From here on, replacing them finds this
    // probe among the connected ones.
    let reason = if state.accepts_probe(probe.name.as_deref(), token.as_ref()) {
        let reason = run_session(
            &mut socket,
            &state,
            &probe,
            address,
            &mut outbox,
            &mut blocklist,
        )
        .await;
        // Whoever closed the outbox did so for one of three reasons.
        if reason != REPLACED {
            reason
        } else if public.is_some_and(|address| state.bans_probe(address)) {
            BANNED
        } else if !state.accepts_probe(probe.name.as_deref(), token.as_ref()) {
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
/// probe's version and the addresses it says are its own, or why the probe
/// is refused.
async fn read_hello(socket: &mut WebSocket) -> Result<(String, Vec<IpAddr>), &'static str> {
    loop {
        let text = match socket.recv().await {
            Some(Ok(Message::Text(text))) => text,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return Err("the connection closed before a hello"),
        };
        return match serde_json::from_str(text.as_str()) {
            Ok(ProbeMessage::Hello {
                protocol,
                version,
                addresses,
            }) => {
                let printable = version.chars().all(|c| c.is_ascii_graphic());
                if protocol != PROTOCOL_VERSION {
                    Err("unsupported protocol version")
                } else if version.is_empty() || version.len() > MAX_VERSION_LEN || !printable {
                    Err("invalid probe version")
                } else if addresses.len() > MAX_PROBE_ADDRESSES {
                    Err("too many addresses of the probe's own")
                } else {
                    Ok((version, addresses))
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

/// Closes the connection and says why. A reason has to fit a WebSocket
/// control frame, which holds 123 bytes of it.
async fn close(socket: &mut WebSocket, code: u16, reason: &str) {
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    // The probe may already be gone; there is nobody left to tell.
    let _ = socket.send(Message::Close(Some(frame))).await;
}

const REPLACED: &str = "replaced by a newer connection with the same token";
const TOKEN_REMOVED: &str = "the probe's token is no longer accepted";
const BANNED: &str = "the API takes no probes from this address";
const UNASKED: &str = "the probe reported on a measurement it was not asked for";

/// Relays measurement requests to the probe and its reports into the state
/// until the connection ends. Returns why it ended.
///
/// `address` is where the probe connects from, for what its results must
/// not show.
async fn run_session(
    socket: &mut WebSocket,
    state: &AppState,
    probe: &ProbeInfo,
    address: IpAddr,
    outbox: &mut mpsc::Receiver<ApiMessage>,
    blocklist: &mut watch::Receiver<Arc<Blocklist>>,
) -> &'static str {
    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_seen = Instant::now();
    // The reports the probe may still send: one for every measurement it
    // was asked for over this connection. A probe has no other reason to
    // report, and each report is work for the storage that every caller
    // waits on, so this is what keeps a probe from sending them as fast as
    // the connection takes them.
    let mut owed: usize = 0;

    loop {
        tokio::select! {
            message = outbox.recv() => {
                // The state drops the sending half when the same probe
                // connects again.
                let Some(message) = message else {
                    return REPLACED;
                };
                if matches!(message, ApiMessage::Measure { .. }) {
                    owed += 1;
                }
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
                // Only to the probes that were told the list before.
                if !probe.public && send(socket, &blocklist_message(&current)).await.is_err() {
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
                            // The ID is the probe's to write, and goes into
                            // the log below: nothing but an ID is let that
                            // far.
                            if owed == 0 || !is_measurement_id(&measurement_id) {
                                return UNASKED;
                            }
                            owed -= 1;
                            if !state.take_report(probe, address, &measurement_id, test_state) {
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
