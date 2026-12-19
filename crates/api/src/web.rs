//! The web pages: a single page that drives the API from a browser, and the
//! pages that say what the service may be used for, what it records, and how
//! to have its traffic stopped.
//!
//! Their files are compiled into the binary, so the API serves the pages
//! itself and the two cannot get out of step. The pages are public; what the
//! first one shows comes from the API's endpoints, which ask for a client
//! token as always.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, header};
use axum::response::{IntoResponse, Response};

use crate::state::{AppState, Config};

/// The page loads only its own files and talks only to this API. What it
/// renders comes from servers and resolvers all over the Internet, so even
/// though the script never treats that as markup, nothing inline is allowed
/// to run.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";

/// What every page other than the measurement page is set in.
const LAYOUT: &str = include_str!("../web/page.html");

/// How often a probe measures one address at most, whatever the API asks.
/// The probes enforce it; the pages only quote it.
const PROBE_TESTS_PER_MINUTE: u32 = 30;

/// How to reach whoever runs this copy of the service: an email address or
/// the address of a page. The terms, the privacy note and the abuse page all
/// end in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Contact {
    Email(String),
    Url(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("expected an email address or an https:// URL")]
pub struct ContactError;

/// The address people reach this service's pages at, such as
/// `https://ping.example`. Probes are told where the abuse page is, and name
/// it in the HTTP requests they send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicUrl(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("expected an address like https://ping.example, without a query")]
pub struct PublicUrlError;

impl PublicUrl {
    /// The address of the page that says what a probe's traffic is and how
    /// to have it stopped.
    pub fn abuse_page(&self) -> String {
        format!("{}/abuse", self.0)
    }
}

impl FromStr for PublicUrl {
    type Err = PublicUrlError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let rest = text
            .strip_prefix("https://")
            .or_else(|| text.strip_prefix("http://"))
            .ok_or(PublicUrlError)?;
        // The address ends up in a request header of every probe, between
        // brackets: nothing may be in it that a header or the brackets
        // would take for something else.
        let plain = text.len() <= 150
            && text.chars().all(|c| {
                c.is_ascii_graphic()
                    && !matches!(
                        c,
                        '"' | '\'' | '<' | '>' | '(' | ')' | '`' | '\\' | '?' | '#'
                    )
            });
        let host = rest.split('/').next().unwrap_or_default();
        if !plain || host.is_empty() || host.contains('@') {
            return Err(PublicUrlError);
        }
        Ok(Self(text.trim_end_matches('/').to_owned()))
    }
}

impl fmt::Display for PublicUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Contact {
    type Err = ContactError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // The pages show the contact as it is given, as a link. Nothing that
        // could end the link or the attribute it sits in belongs in one.
        let plain = text.len() <= 254
            && text
                .chars()
                .all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '<' | '>' | '`' | '\\'));
        if !plain {
            return Err(ContactError);
        }
        if let Some(rest) = text.strip_prefix("https://") {
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            return if host.is_empty() || host.contains('@') {
                Err(ContactError)
            } else {
                Ok(Self::Url(text.to_owned()))
            };
        }
        // Not a full check of what an email address may be: enough to tell a
        // mailbox from a typing mistake or another kind of URL.
        match text.split_once('@') {
            Some((mailbox, domain))
                if !mailbox.is_empty()
                    && !mailbox.contains([':', '/'])
                    && !domain.contains(['@', ':', '/', '?', '#'])
                    && domain.split('.').count() >= 2
                    && domain.split('.').all(|label| !label.is_empty()) =>
            {
                Ok(Self::Email(text.to_owned()))
            }
            _ => Err(ContactError),
        }
    }
}

impl fmt::Display for Contact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Email(address) | Self::Url(address) => f.write_str(address),
        }
    }
}

/// The pages whose text depends on how this API is run, made once at
/// startup.
#[derive(Debug)]
pub(crate) struct Pages {
    terms: String,
    privacy: String,
    abuse: String,
}

impl Pages {
    pub(crate) fn new(config: &Config) -> Self {
        let values = [
            ("contact", contact_paragraph(config.contact.as_ref())),
            ("retention", span(config.retention)),
            ("log_retention", log_retention(config.log_retention)),
            (
                "backup_retention",
                backup_retention(config.backup_retention),
            ),
            ("target_limit", config.limits.target.tests.to_string()),
            ("probe_limit", PROBE_TESTS_PER_MINUTE.to_string()),
        ];
        let page = |title: &str, content: &str| {
            let content = fill(content, &values);
            fill(LAYOUT, &[("title", title.to_owned()), ("content", content)])
        };
        Self {
            terms: page("Terms of use", include_str!("../web/terms.html")),
            privacy: page("Privacy", include_str!("../web/privacy.html")),
            abuse: page("Report abuse", include_str!("../web/abuse.html")),
        }
    }
}

/// Puts each value where the template names it as `{{name}}`. The values
/// are trusted markup: the one that comes from outside, the contact, is
/// escaped where it is made.
fn fill(template: &str, values: &[(&str, String)]) -> String {
    let mut page = template.to_owned();
    for (name, value) in values {
        page = page.replace(&format!("{{{{{name}}}}}"), value);
    }
    page
}

/// The paragraph the pages end in.
fn contact_paragraph(contact: Option<&Contact>) -> String {
    let link = |target: String, text: &str| {
        format!(
            r#"<p class="contact">The operator can be reached at <a href="{}" rel="noopener noreferrer">{}</a>.</p>"#,
            escape(&target),
            escape(text)
        )
    };
    match contact {
        Some(Contact::Email(address)) => link(format!("mailto:{address}"), address),
        Some(Contact::Url(address)) => link(address.clone(), address),
        None => r#"<p class="contact">The operator of this copy of the service has not published a contact address.</p>"#.to_owned(),
    }
}

/// Text as it may stand in HTML, between tags or in a quoted attribute.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// How long the log is kept, as the privacy page says it. Without a time
/// the page promises no more than what the log is for.
fn log_retention(kept: Option<Duration>) -> String {
    match kept {
        Some(kept) => format!(
            "The operator keeps the log for {} and then deletes it.",
            span(kept)
        ),
        None => "The operator keeps the log for as long as it is needed for that.".to_owned(),
    }
}

/// What the privacy page says of backups, after the sentence on when a
/// measurement is deleted: how much longer a copy of it lasts. Not told of
/// any backup, the page mentions none.
fn backup_retention(kept: Option<Duration>) -> String {
    match kept {
        Some(kept) => format!(
            " A copy of it can stay in the operator's backups for up to {} after that; \
             the backups hold neither the log nor the counts described below.",
            span(kept)
        ),
        None => String::new(),
    }
}

/// A length of time as people say it: whole days where it is some, hours
/// otherwise.
fn span(duration: Duration) -> String {
    const HOUR: u64 = 60 * 60;
    let hours = duration.as_secs().div_ceil(HOUR).max(1);
    match (hours / 24, hours % 24) {
        (1, 0) => "one day".to_owned(),
        (days, 0) => format!("{days} days"),
        _ if hours == 1 => "one hour".to_owned(),
        _ => format!("{hours} hours"),
    }
}

pub async fn index() -> Response {
    file(
        "text/html; charset=utf-8",
        include_str!("../web/index.html"),
    )
}

pub async fn terms(State(state): State<AppState>) -> Response {
    file("text/html; charset=utf-8", state.pages().terms.clone())
}

pub async fn privacy(State(state): State<AppState>) -> Response {
    file("text/html; charset=utf-8", state.pages().privacy.clone())
}

pub async fn abuse(State(state): State<AppState>) -> Response {
    file("text/html; charset=utf-8", state.pages().abuse.clone())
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

fn file(content_type: &'static str, body: impl IntoResponse) -> Response {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_contact_is_an_email_address_or_an_https_url() {
        for (text, expected) in [
            (
                "abuse@example.com",
                Contact::Email("abuse@example.com".to_owned()),
            ),
            (
                "noc+abuse@mail.example.org",
                Contact::Email("noc+abuse@mail.example.org".to_owned()),
            ),
            (
                "https://example.com/contact?about=abuse",
                Contact::Url("https://example.com/contact?about=abuse".to_owned()),
            ),
        ] {
            assert_eq!(text.parse(), Ok(expected), "{text}");
        }
    }

    #[test]
    fn what_could_not_be_shown_as_a_link_is_not_a_contact() {
        for text in [
            "",
            "abuse",
            "abuse@",
            "@example.com",
            "abuse@localhost",
            "abuse@example..com",
            "a@b@example.com",
            "abuse @example.com",
            "http://example.com/contact",
            "https://",
            "https:///contact",
            "https://user@example.com/",
            "javascript:alert(1)@example.com",
            "mailto:abuse@example.com",
            "abuse@example.com\"><script>",
            "https://example.com/<b>",
            "abuse@exämple.com",
        ] {
            assert_eq!(text.parse::<Contact>(), Err(ContactError), "{text:?}");
        }
        let long = format!("{}@example.com", "a".repeat(250));
        assert_eq!(long.parse::<Contact>(), Err(ContactError));
    }

    #[test]
    fn a_public_url_leads_to_the_abuse_page() {
        for (text, page) in [
            ("https://ping.example", "https://ping.example/abuse"),
            ("https://ping.example/", "https://ping.example/abuse"),
            (
                "https://example.com/ping/",
                "https://example.com/ping/abuse",
            ),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080/abuse"),
        ] {
            let url: PublicUrl = text.parse().unwrap();
            assert_eq!(url.abuse_page(), page, "{text}");
        }
    }

    #[test]
    fn what_would_not_fit_a_request_header_is_not_a_public_url() {
        for text in [
            "",
            "ping.example",
            "ftp://ping.example",
            "https://",
            "https:///path",
            "https://user@ping.example",
            "https://ping.example/?a=1",
            "https://ping.example/#top",
            "https://ping.example/a b",
            "https://ping.example/(x)",
            "https://ping.exämple",
        ] {
            assert_eq!(text.parse::<PublicUrl>(), Err(PublicUrlError), "{text:?}");
        }
    }

    #[test]
    fn every_page_is_complete_and_names_the_contact() {
        let config = Config {
            contact: Some("abuse@example.com".parse().unwrap()),
            retention: Duration::from_secs(7 * 24 * 60 * 60),
            ..Config::default()
        };
        let pages = Pages::new(&config);

        for (page, title) in [
            (&pages.terms, "Terms of use"),
            (&pages.privacy, "Privacy"),
            (&pages.abuse, "Report abuse"),
        ] {
            assert!(page.starts_with("<!doctype html>"), "{title}");
            assert!(page.contains(&format!("<title>{title} – ping.bb</title>")));
            assert!(page.contains(&format!("<h1>{title}</h1>")), "{title}");
            assert!(!page.contains("{{"), "{title} has an unfilled placeholder");
            assert!(
                page.contains(r#"<a href="mailto:abuse@example.com" rel="noopener noreferrer">abuse@example.com</a>"#),
                "{title} does not name the contact"
            );
            // Each page leads to the others.
            for link in ["/terms", "/privacy", "/abuse"] {
                assert!(page.contains(&format!(r#"href="{link}""#)), "{title}");
            }
        }
        assert!(pages.privacy.contains("is stored for 7 days"));
        assert!(pages.terms.contains("7 days"));
        let limit = config.limits.target.tests.to_string();
        assert!(pages.abuse.contains(&format!("{limit} tests a minute")));
    }

    #[test]
    fn the_privacy_page_says_how_long_the_log_is_kept() {
        let kept = |log_retention: Option<Duration>| {
            let config = Config {
                log_retention,
                ..Config::default()
            };
            Pages::new(&config).privacy
        };
        const DAY: u64 = 24 * 60 * 60;

        let week = kept(Some(Duration::from_secs(7 * DAY)));
        assert!(week.contains("The operator keeps the log for 7 days and then deletes it."));
        assert!(!week.contains("as long as it is needed"));
        let day = kept(Some(Duration::from_secs(DAY)));
        assert!(day.contains("keeps the log for one day and then deletes it."));

        // Not told how long, the page does not make a time up.
        let unsaid = kept(None);
        assert!(
            unsaid.contains("The operator keeps the log for as long as it is needed for that.")
        );
        assert!(!unsaid.contains("then deletes it"));
        assert!(!unsaid.contains("{{"));
    }

    #[test]
    fn the_privacy_page_says_how_long_a_measurement_stays_in_backups() {
        let kept = |backup_retention: Option<Duration>| {
            let config = Config {
                backup_retention,
                ..Config::default()
            };
            Pages::new(&config).privacy
        };

        let two_weeks = kept(Some(Duration::from_secs(14 * 24 * 60 * 60)));
        assert!(two_weeks.contains(
            "and then deleted. A copy of it can stay in the operator's backups for up to \
             14 days after that;"
        ));

        // Not told of a backup, the page speaks of none.
        let unsaid = kept(None);
        assert!(unsaid.contains("and then deleted. Who asked for it"));
        assert!(!unsaid.contains("backups"));
        assert!(!unsaid.contains("{{"));
    }

    #[test]
    fn a_page_says_so_when_there_is_no_contact() {
        let pages = Pages::new(&Config::default());

        for page in [&pages.terms, &pages.privacy, &pages.abuse] {
            assert!(page.contains("has not published a contact address"));
            assert!(!page.contains("mailto:"));
        }
    }

    #[test]
    fn a_contact_page_is_linked_as_it_is() {
        let config = Config {
            contact: Some("https://example.com/contact?a=1&b=2".parse().unwrap()),
            ..Config::default()
        };

        let pages = Pages::new(&config);

        assert!(pages.abuse.contains(
            r#"<a href="https://example.com/contact?a=1&amp;b=2" rel="noopener noreferrer">https://example.com/contact?a=1&amp;b=2</a>"#
        ));
    }

    #[test]
    fn spans_read_naturally() {
        let hours = |hours: u64| Duration::from_secs(hours * 60 * 60);
        assert_eq!(span(hours(1)), "one hour");
        assert_eq!(span(hours(5)), "5 hours");
        assert_eq!(span(hours(24)), "one day");
        assert_eq!(span(hours(36)), "36 hours");
        assert_eq!(span(hours(168)), "7 days");
        assert_eq!(span(Duration::from_secs(60)), "one hour");
    }
}
