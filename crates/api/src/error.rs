//! Errors as the HTTP API reports them.

use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use pingbb_proto::rate::Rate;

use crate::limits::{Quota, Refusal, period, wait};

#[derive(Debug)]
pub enum ApiError {
    /// The request is malformed or breaks a limit.
    InvalidRequest(String),
    /// No valid bearer token came with the request.
    Unauthorized,
    /// The token is valid but belongs to the other role.
    Forbidden,
    /// A probe without a token came from an address the operator takes no
    /// probes from.
    ProbeBanned,
    /// The probes' socket was opened by a web page, not by a probe.
    ProbeFromBrowser,
    NotFound,
    /// The request body is larger than any measurement request.
    TooLarge,
    /// No probe is connected that could run the measurement, or none where
    /// the measurement asks for one.
    NoProbes,
    /// The measurement breaks a rate limit.
    RateLimited(Refusal),
    /// The caller sends requests faster than it may.
    TooManyRequests {
        rate: Rate,
        retry_after: Duration,
    },
    /// The measurement names this target, which is on the blocklist.
    TargetBlocked(String),
    /// The API's storage failed. The log says how.
    Unavailable,
}

/// Headers that tell a caller where it stands with its allowance, named as
/// in the IETF's `RateLimit` header drafts: the allowance, what is left of
/// it, and the seconds until all of it is back.
pub fn quota_headers(quota: &Quota) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let mut set = |name: &'static str, value: u64| {
        headers.insert(HeaderName::from_static(name), HeaderValue::from(value));
    };
    set("ratelimit-limit", u64::from(quota.rate.tests));
    set("ratelimit-remaining", u64::from(quota.remaining));
    set("ratelimit-reset", quota.reset.as_secs());
    headers
}

fn tests(count: u32) -> String {
    match count {
        1 => "1 test".to_owned(),
        count => format!("{count} tests"),
    }
}

/// What to tell a caller whose measurement broke a limit: the kind of error,
/// the message, and how long to wait if waiting helps.
fn describe(refusal: &Refusal) -> (&'static str, String, Option<Duration>) {
    match refusal {
        Refusal::Caller { quota, shortfall } => {
            let (limit, per) = (quota.rate.tests, period(quota.rate.per));
            let cost = tests(shortfall.cost);
            let message = match shortfall.retry_after {
                Some(after) => format!(
                    "rate limit reached: this measurement takes {cost} and {} of your {limit} \
                     per {per} are left; try again in {}",
                    shortfall.remaining,
                    wait(after)
                ),
                None => format!(
                    "this measurement takes {cost}, more than the limit of {limit} per {per} \
                     ever allows; ask for fewer probes"
                ),
            };
            ("rate_limited", message, shortfall.retry_after)
        }
        Refusal::Network {
            prefix,
            rate,
            shortfall,
            ..
        } => {
            let (limit, per) = (rate.tests, period(rate.per));
            let message = match shortfall.retry_after {
                Some(after) => format!(
                    "rate limit reached: the addresses of your network, a /{prefix}, may \
                     together run {limit} tests per {per} without a token; try again in {}",
                    wait(after)
                ),
                None => format!(
                    "this measurement takes {}, more than the {limit} per {per} that the \
                     addresses of a /{prefix} may ever run without a token; ask for fewer probes",
                    tests(shortfall.cost)
                ),
            };
            ("rate_limited", message, shortfall.retry_after)
        }
        Refusal::Target {
            target,
            rate,
            shortfall,
            ..
        } => {
            let (limit, per) = (rate.tests, period(rate.per));
            // A name is counted together with every name under its domain.
            let counted = match target.parse::<IpAddr>() {
                Ok(_) => "one target gets",
                Err(_) => "a domain and all the names under it get",
            };
            let message = match shortfall.retry_after {
                Some(after) => format!(
                    "{target} is being measured too often: {counted} at most {limit} tests \
                     per {per}, from everyone together; try again in {}",
                    wait(after)
                ),
                None => format!(
                    "this measurement takes {}, more than the {limit} per {per} one target \
                     ever gets; ask for fewer probes",
                    tests(shortfall.cost)
                ),
            };
            ("target_rate_limited", message, shortfall.retry_after)
        }
        Refusal::Overloaded => (
            "overloaded",
            "too many measurements are being made right now; try again later".to_owned(),
            Some(Duration::from_secs(60)),
        ),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        let (status, kind, message) = match self {
            Self::RateLimited(refusal) => {
                let (kind, message, retry_after) = describe(&refusal);
                if let Some(after) = retry_after {
                    // At least a second: zero would invite an instant retry.
                    let seconds = HeaderValue::from(after.as_secs().max(1));
                    headers.insert(header::RETRY_AFTER, seconds);
                }
                let status = match &refusal {
                    Refusal::Caller { quota, .. }
                    | Refusal::Network { quota, .. }
                    | Refusal::Target { quota, .. } => {
                        headers.extend(quota_headers(quota));
                        StatusCode::TOO_MANY_REQUESTS
                    }
                    Refusal::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
                };
                (status, kind, message)
            }
            Self::TooManyRequests { rate, retry_after } => {
                headers.insert(
                    header::RETRY_AFTER,
                    HeaderValue::from(retry_after.as_secs().max(1)),
                );
                let message = format!(
                    "too many requests: at most {} per {}; try again in {}",
                    rate.tests,
                    period(rate.per),
                    wait(retry_after)
                );
                (StatusCode::TOO_MANY_REQUESTS, "too_many_requests", message)
            }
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
            Self::ProbeFromBrowser => (
                StatusCode::FORBIDDEN,
                "not_a_probe",
                "probes connect with the probe program, not from a web page".to_owned(),
            ),
            Self::ProbeBanned => (
                StatusCode::FORBIDDEN,
                "probe_banned",
                "this service takes no probes from this address".to_owned(),
            ),
            Self::TargetBlocked(host) => (
                StatusCode::FORBIDDEN,
                "target_blocked",
                format!("{host} is on the list of targets this service does not measure"),
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "the API cannot use its storage right now; try again later".to_owned(),
            ),
            Self::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "the request body is too large".to_owned(),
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
        let mut response = (status, headers, Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            let challenge = header::HeaderValue::from_static("Bearer");
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, challenge);
        }
        response
    }
}
