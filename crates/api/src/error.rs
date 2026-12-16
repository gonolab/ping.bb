//! Errors as the HTTP API reports them.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug)]
pub enum ApiError {
    /// The request is malformed or breaks a limit.
    InvalidRequest(String),
    NotFound,
    /// No probe is connected that could run the measurement.
    NoProbes,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, kind, message) = match self {
            Self::InvalidRequest(message) => (StatusCode::BAD_REQUEST, "invalid_request", message),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "no such resource".to_owned(),
            ),
            Self::NoProbes => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "no_probes",
                "no probe is available to run the measurement".to_owned(),
            ),
        };
        let body = json!({ "error": { "type": kind, "message": message } });
        (status, Json(body)).into_response()
    }
}
