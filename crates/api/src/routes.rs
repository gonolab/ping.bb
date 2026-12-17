//! The HTTP endpoints clients use.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use pingbb_proto::measurement::{CreateMeasurement, MAX_PROBE_LIMIT, Measurement, ProbeInfo};

use crate::auth::ClientAccess;
use crate::error::ApiError;
use crate::state::AppState;

/// `POST /v1/measurements`: answers at once with the measurement's ID; the
/// result is read from `GET /v1/measurements/{id}` as probes report.
pub async fn create_measurement(
    _access: ClientAccess,
    State(state): State<AppState>,
    body: Result<Json<CreateMeasurement>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(create) = body.map_err(|rejection| ApiError::InvalidRequest(rejection.body_text()))?;
    create
        .request
        .validate()
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
    if !(1..=MAX_PROBE_LIMIT).contains(&create.limit) {
        return Err(ApiError::InvalidRequest(format!(
            "limit must be between 1 and {MAX_PROBE_LIMIT}"
        )));
    }

    let created = state
        .create_measurement(create.request, create.limit)
        .ok_or(ApiError::NoProbes)?;
    let location = format!("/v1/measurements/{}", created.id);
    Ok((
        StatusCode::ACCEPTED,
        [(header::LOCATION, location)],
        Json(created),
    )
        .into_response())
}

/// `GET /v1/measurements/{id}`
pub async fn get_measurement(
    _access: ClientAccess,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Measurement>, ApiError> {
    state.measurement(&id).map(Json).ok_or(ApiError::NotFound)
}

/// `GET /v1/probes`: the probes connected right now.
pub async fn list_probes(
    _access: ClientAccess,
    State(state): State<AppState>,
) -> Json<Vec<ProbeInfo>> {
    Json(state.probes_info())
}

pub async fn not_found() -> ApiError {
    ApiError::NotFound
}
