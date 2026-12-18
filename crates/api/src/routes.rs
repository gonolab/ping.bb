//! The HTTP endpoints clients use.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use pingbb_proto::measurement::{CreateMeasurement, Measurement, ProbeInfo};
use serde::Serialize;
use tracing::info;

use crate::auth::ClientAccess;
use crate::error::{ApiError, quota_headers};
use crate::limits::Refusal;
use crate::state::{AppState, CreateError};

/// `POST /v1/measurements`: answers at once with the measurement's ID; the
/// result is read from `GET /v1/measurements/{id}` as probes report.
pub async fn create_measurement(
    ClientAccess { caller }: ClientAccess,
    State(state): State<AppState>,
    body: Result<Json<CreateMeasurement>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(create) = body.map_err(|rejection| match rejection.status() {
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::TooLarge,
        _ => ApiError::InvalidRequest(rejection.body_text()),
    })?;
    create
        .request
        .validate()
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
    create
        .validate_selection()
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;

    let (kind, target) = (create.request.kind(), create.request.aim());
    let (created, quota) = state
        .create(&caller, create.request, create.limit, &create.locations)
        .await
        .map_err(|error| match error {
            CreateError::NoProbes => ApiError::NoProbes,
            CreateError::Unavailable => ApiError::Unavailable,
            CreateError::Blocked(blocked) => {
                let (host, entry) = (&blocked.host, &blocked.entry);
                info!(%caller, kind, %target, blocked = %host, entry, "measurement refused");
                ApiError::TargetBlocked(blocked.host)
            }
            CreateError::Refused(refusal) => {
                let limit = match &refusal {
                    Refusal::Caller { .. } => "caller",
                    Refusal::Network { .. } => "caller's network",
                    Refusal::Target { .. } => "target",
                    Refusal::Overloaded => "tracked callers and targets",
                };
                info!(%caller, kind, %target, limit, "measurement refused");
                ApiError::RateLimited(refusal)
            }
        })?;
    // The record of who measured what, for when somebody complains about
    // traffic from the probes.
    info!(
        measurement = %created.id,
        %caller,
        kind,
        %target,
        probes = created.probes_count,
        "measurement created"
    );

    let location = format!("/v1/measurements/{}", created.id);
    Ok((
        StatusCode::ACCEPTED,
        [(header::LOCATION, location)],
        quota_headers(&quota),
        Json(created),
    )
        .into_response())
}

/// Response of `GET /v1/limits`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitsView {
    /// Whether the request came with a client token. Without one, the
    /// allowance is that of the caller's address.
    authenticated: bool,
    /// The caller's allowance, in tests.
    limit: u32,
    remaining: u32,
    /// The time over which a used-up allowance comes back.
    window_seconds: u64,
    /// Until all of the allowance is back.
    reset_seconds: u64,
    /// What all callers together may aim at one target.
    target: TargetLimitView,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetLimitView {
    limit: u32,
    window_seconds: u64,
}

/// `GET /v1/limits`: what the caller may still ask for.
pub async fn limits(
    ClientAccess { caller }: ClientAccess,
    State(state): State<AppState>,
) -> Response {
    let quota = state.quota(&caller);
    let target = state.config().limits.target;
    let view = LimitsView {
        authenticated: !caller.is_anonymous(),
        limit: quota.rate.tests,
        remaining: quota.remaining,
        window_seconds: quota.rate.per.as_secs(),
        reset_seconds: quota.reset.as_secs(),
        target: TargetLimitView {
            limit: target.tests,
            window_seconds: target.per.as_secs(),
        },
    };
    (quota_headers(&quota), Json(view)).into_response()
}

/// `GET /v1/measurements/{id}`
pub async fn get_measurement(
    _access: ClientAccess,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Measurement>, ApiError> {
    let measurement = state
        .measurement(&id)
        .map_err(|_unavailable| ApiError::Unavailable)?;
    measurement.map(Json).ok_or(ApiError::NotFound)
}

/// `GET /v1/probes`: the probes connected right now.
pub async fn list_probes(
    _access: ClientAccess,
    State(state): State<AppState>,
) -> Json<Vec<ProbeInfo>> {
    Json(state.probes_info())
}

/// Response of `GET /healthz`.
#[derive(Serialize)]
pub struct HealthView {
    status: &'static str,
    /// Probes connected right now. An API without probes is running and
    /// says so; whether that is a problem is for whoever asks to decide.
    probes: usize,
}

/// `GET /healthz`: whether the API can do its work, for a load balancer or
/// an uptime check. Needs no token and is not counted against any limit.
pub async fn health(State(state): State<AppState>) -> Response {
    let (code, status) = if state.healthy() {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    };
    let view = HealthView {
        status,
        probes: state.probe_count(),
    };
    (code, [(header::CACHE_CONTROL, "no-store")], Json(view)).into_response()
}

/// Response of `GET /v1/credits`.
#[derive(Serialize)]
pub struct CreditsView {
    /// The credit owed for the data that probes without a token are
    /// located with, one line per maker.
    geoip: Vec<&'static str>,
}

/// `GET /v1/credits`: whose data the service shows, where the makers ask to
/// be named for it. Needs no token and is not counted against any limit.
pub async fn credits(State(state): State<AppState>) -> Response {
    let view = CreditsView {
        geoip: state.geoip_attributions(),
    };
    // The databases change a few times a month.
    ([(header::CACHE_CONTROL, "max-age=300")], Json(view)).into_response()
}

/// `GET /metrics`, on the listener for monitoring.
pub async fn metrics(State(state): State<AppState>) -> Response {
    let content_type = "text/plain; version=0.0.4; charset=utf-8";
    ([(header::CONTENT_TYPE, content_type)], state.metrics_text()).into_response()
}

pub async fn not_found() -> ApiError {
    ApiError::NotFound
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use serde_json::{Value, json};

    use super::*;
    use crate::{Auth, Config};

    #[tokio::test]
    async fn an_api_that_cannot_read_its_storage_is_not_healthy() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        assert!(state.healthy());
        // With something stored as with nothing.
        let (_probe, _inbox) = state.register_probe(None, "0.0.0-test".to_owned());
        let caller = crate::limits::Caller::Client("test".to_owned());
        let request = serde_json::from_value(json!({ "type": "ping", "target": "ping.bb" }));
        state
            .create_measurement(&caller, request.unwrap(), None, &[])
            .unwrap();
        assert!(state.healthy());
        state.break_storage();

        let response = health(State(state.clone())).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, json!({ "status": "unavailable", "probes": 1 }));
        // The monitoring system is told the same, and still gets an answer.
        let text = state.metrics_text();
        assert!(text.contains("\npingbb_storage_up 0\n"), "{text}");
    }
}
