//! The ping.bb API.
//!
//! Clients create measurements over HTTP. Probes keep a WebSocket open, are
//! handed those measurements and report the results back. Both identify
//! themselves with a bearer token; see [`auth`]. The API also serves a web
//! page that is such a client.

pub mod auth;
mod error;
pub mod locations;
mod probe_ws;
mod routes;
mod selection;
mod state;
mod web;

use axum::Router;
use axum::routing::{get, post};
use pingbb_proto::wire::PROBE_WS_PATH;

pub use crate::auth::Auth;
pub use crate::state::{AppState, Config};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(web::index))
        .route("/app.css", get(web::style))
        .route("/app.js", get(web::script))
        .route("/favicon.svg", get(web::icon))
        .route("/v1/measurements", post(routes::create_measurement))
        .route("/v1/measurements/{id}", get(routes::get_measurement))
        .route("/v1/probes", get(routes::list_probes))
        .route(PROBE_WS_PATH, get(probe_ws::connect))
        .fallback(routes::not_found)
        .with_state(state)
}
