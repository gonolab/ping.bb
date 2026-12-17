//! The web page: a single page that drives the API from a browser.
//!
//! Its files are compiled into the binary, so the API serves the page itself
//! and the two cannot get out of step. The page is public; what it shows
//! comes from the API's endpoints, which ask for a client token as always.

use axum::http::{HeaderName, HeaderValue, header};
use axum::response::{IntoResponse, Response};

/// The page loads only its own files and talks only to this API. What it
/// renders comes from servers and resolvers all over the Internet, so even
/// though the script never treats that as markup, nothing inline is allowed
/// to run.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";

pub async fn index() -> Response {
    file(
        "text/html; charset=utf-8",
        include_str!("../web/index.html"),
    )
}

pub async fn style() -> Response {
    file("text/css; charset=utf-8", include_str!("../web/app.css"))
}

pub async fn script() -> Response {
    file(
        "text/javascript; charset=utf-8",
        include_str!("../web/app.js"),
    )
}

pub async fn icon() -> Response {
    file("image/svg+xml", include_str!("../web/favicon.svg"))
}

fn file(content_type: &'static str, body: &'static str) -> Response {
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        // The files change with the binary and carry no version in their
        // names, so a browser must not keep using old ones.
        (header::CACHE_CONTROL, "no-cache"),
    ];
    let mut response = body.into_response();
    for (name, value) in headers {
        let name: HeaderName = name;
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}
