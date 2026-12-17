//! Errors as the HTTP API reports them.

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug)]
pub enum ApiError {
    /// The request is malformed or breaks a limit.
    InvalidRequest(String),
    /// No valid bearer token came with the request.
    Unauthorized,
    /// The token is valid but belongs to the other role.
    Forbidden,
    NotFound,
    /// No probe is connected that could run the measurement, or none where
    /// the measurement asks for one.
    NoProbes,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, kind, message) = match self {
            Self::InvalidRequest(message) => (StatusCode::BAD_REQUEST, "invalid_request", message),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "a valid bearer token is required".to_owned(),
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "this token is not allowed to do that".to_owned(),
            ),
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
        let mut response = (status, Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            let challenge = header::HeaderValue::from_static("Bearer");
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, challenge);
        }
        response
    }
}
