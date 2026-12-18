//! The ping.bb API.
//!
//! Clients create measurements over HTTP. Probes keep a WebSocket open, are
//! handed those measurements and report the results back. Both identify
//! themselves with a bearer token, unless the API is told to take them
//! without one; see [`auth`]. The API also serves a web
//! page that is such a client, and the pages that say what the service may
//! be used for, what it records and whom to ask to have its traffic stopped.

pub mod auth;
mod error;
pub mod follow;
pub mod geoip;
pub mod ip2region;
pub mod limits;
pub mod locations;
mod metrics;
mod probe_ws;
mod redact;
mod routes;
mod selection;
mod state;
pub mod storage;
mod web;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::HeaderValue;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use axum::response::Response;
use axum::routing::{get, post};
use pingbb_proto::wire::PROBE_WS_PATH;

pub use crate::auth::Auth;
pub use crate::state::{AppState, Config, NoRoom, PublicProbes};
pub use crate::web::{Contact, PublicUrl};

/// A measurement request is a few hundred bytes of JSON.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// What a monitoring system reads, to be served on an address of its own:
/// `GET /metrics`, in the text format of Prometheus. It is kept off the
/// API's own routes because how much the service is used is the operator's
/// to know, not every visitor's.
pub fn metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(routes::metrics))
        .with_state(state)
}

/// The API's routes.
///
/// Serve it with `into_make_service_with_connect_info::<SocketAddr>()`:
/// callers without a token are told apart by the address they connect from.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(web::index))
        .route("/terms", get(web::terms))
        .route("/privacy", get(web::privacy))
        .route("/abuse", get(web::abuse))
        .route("/app.css", get(web::style))
        .route("/app.js", get(web::script))
        .route("/favicon.svg", get(web::icon))
        .route("/v1/measurements", post(routes::create_measurement))
        .route("/v1/measurements/{id}", get(routes::get_measurement))
        .route("/v1/probes", get(routes::list_probes))
        .route("/v1/limits", get(routes::limits))
        .route("/v1/credits", get(routes::credits))
        .route("/healthz", get(routes::health))
        .route(PROBE_WS_PATH, get(probe_ws::connect))
        .fallback(routes::not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(axum::middleware::map_response(set_headers))
        .with_state(state)
}

/// Adds to every response what a browser, or a cache on the way to it,
/// should know about it and is not told by the route itself.
///
/// - The type a response states is its type. A result holds text that a
///   measured server chose, and a browser left to guess might take it for
///   a page.
/// - What the API answers in JSON is not to be kept: a result is read by
///   whoever knows its ID, and a cache shared by several people would hand
///   one of them what another was told about their allowance.
async fn set_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    let is_json = headers
        .get(CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"application/json"));
    if !headers.contains_key(X_CONTENT_TYPE_OPTIONS) {
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    }
    if is_json && !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}
