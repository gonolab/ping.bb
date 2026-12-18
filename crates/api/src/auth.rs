//! Who may talk to the API.
//!
//! Every caller presents a bearer token in the `Authorization` header. A
//! probe token lets a probe connect; a client token lets a caller create and
//! read measurements. The API never stores the tokens themselves, only their
//! SHA-256 digests, so a leaked tokens file does not let anyone in.
//!
//! The tokens file has one token per line, `<role> <name> <sha256>`:
//!
//! ```text
//! # Lines starting with '#' are comments.
//! probe  tokyo-1  9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
//! client website  2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
//! ```

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderName;
use axum::http::header::{AUTHORIZATION, ORIGIN};
use axum::http::request::Parts;
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::error::ApiError;
use crate::limits::Caller;
use crate::metrics::ProbeRefusal;
use crate::state::{AppState, Config};

/// Tokens are random, so a plain digest is enough: there is no low-entropy
/// secret to protect with a slow hash.
pub(crate) type TokenDigest = [u8; 32];

/// What `limit=` in the tokens file may say. Zero would be a token that can
/// do nothing, which is said by leaving it out of the file.
const LIMITS: std::ops::RangeInclusive<u32> = 1..=10_000_000;

const TOKEN_BYTES: usize = 32;
const MAX_NAME_LEN: usize = 32;
/// Longer credentials are refused without being hashed.
const MAX_TOKEN_LEN: usize = 256;

/// So that the warning about a proxy that does not send its secret is
/// logged once, not for every request.
static WARNED_ABOUT_PROXY: AtomicBool = AtomicBool::new(false);
/// Whether it was said that the proxy's header names no address.
static WARNED_ABOUT_HEADER: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// May connect as a probe.
    Probe,
    /// May create and read measurements, and list probes.
    Client,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::Client => "client",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "probe" => Ok(Self::Probe),
            "client" => Ok(Self::Client),
            other => Err(format!(
                "unknown role '{other}', expected 'probe' or 'client'"
            )),
        }
    }
}

/// How the API decides who may call it.
#[derive(Debug, Clone)]
pub enum Auth {
    /// Everyone is let in. For local development only.
    Disabled,
    Tokens(TokenSet),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    role: Role,
    name: String,
    /// The tests per hour a client may run, if its line says so.
    limit: Option<u32>,
}

/// The tokens the API accepts, keyed by digest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenSet {
    by_digest: HashMap<TokenDigest, Identity>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {problem}")]
pub struct TokenFileError {
    pub line: usize,
    pub problem: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No bearer token, or one the API does not know.
    Unauthorized,
    /// A known token, but for the other role.
    WrongRole,
}

impl TokenSet {
    /// Parses the contents of a tokens file.
    pub fn parse(text: &str) -> Result<Self, TokenFileError> {
        let mut set = Self::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            set.add_line(line).map_err(|problem| TokenFileError {
                line: index + 1,
                problem,
            })?;
        }
        Ok(set)
    }

    fn add_line(&mut self, line: &str) -> Result<(), String> {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [role, name, digest, options @ ..] = fields.as_slice() else {
            return Err("expected '<role> <name> <sha256>'".to_owned());
        };
        let role: Role = role.parse()?;
        validate_name(name)?;
        let digest = decode_digest(digest)
            .ok_or("the digest must be 64 hexadecimal characters (a SHA-256 digest)")?;

        let mut limit = None;
        for option in options {
            match option.split_once('=') {
                Some(("limit", _)) if role != Role::Client => {
                    return Err("only a client has an allowance to set".to_owned());
                }
                Some(("limit", _)) if limit.is_some() => {
                    return Err("'limit' is given twice".to_owned());
                }
                Some(("limit", tests)) => {
                    let tests = tests.parse().ok().filter(|tests| LIMITS.contains(tests));
                    limit = Some(tests.ok_or_else(|| {
                        format!(
                            "'limit' must be a number of tests per hour, {} to {}",
                            LIMITS.start(),
                            LIMITS.end()
                        )
                    })?);
                }
                _ => {
                    return Err(format!(
                        "'{option}' is not understood: expected 'limit=<tests>'"
                    ));
                }
            }
        }

        // The name identifies a probe, so two tokens cannot share one.
        let taken = self
            .by_digest
            .values()
            .any(|identity| identity.role == role && identity.name == *name);
        if taken {
            return Err(format!("there is already a {role} named '{name}'"));
        }
        let identity = Identity {
            role,
            name: (*name).to_owned(),
            limit,
        };
        if self.by_digest.insert(digest, identity).is_some() {
            return Err("this token is already listed".to_owned());
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.by_digest.is_empty()
    }

    /// Whether a token of this role is listed under `name`.
    pub fn has(&self, role: Role, name: &str) -> bool {
        self.by_digest
            .values()
            .any(|identity| identity.role == role && identity.name == name)
    }

    /// Whether this very token is listed for `role` under `name`.
    pub(crate) fn lists(&self, role: Role, name: &str, token: &TokenDigest) -> bool {
        self.by_digest
            .get(token)
            .is_some_and(|identity| identity.role == role && identity.name == name)
    }

    /// The clients whose line sets an allowance of its own, in tests per
    /// hour, by name.
    pub(crate) fn client_limits(&self) -> HashMap<String, u32> {
        self.by_digest
            .values()
            .filter_map(|identity| Some((identity.name.clone(), identity.limit?)))
            .collect()
    }

    /// How many tokens of a role are listed.
    pub fn count(&self, role: Role) -> usize {
        self.by_digest
            .values()
            .filter(|identity| identity.role == role)
            .count()
    }
}

impl Auth {
    /// Checks the `Authorization` header value of a request that needs
    /// `role`. Returns the name the caller's token is listed under, or `None`
    /// when authentication is disabled.
    pub fn authorize(
        &self,
        role: Role,
        authorization: Option<&[u8]>,
    ) -> Result<Option<String>, AuthError> {
        let Self::Tokens(tokens) = self else {
            return Ok(None);
        };
        let token = authorization
            .and_then(bearer_token)
            .ok_or(AuthError::Unauthorized)?;
        // The lookup is by digest, so its timing says nothing about how close
        // a guess came to a real token.
        let identity = tokens
            .by_digest
            .get(&digest(token))
            .ok_or(AuthError::Unauthorized)?;
        if identity.role != role {
            return Err(AuthError::WrongRole);
        }
        Ok(Some(identity.name.clone()))
    }
}

/// Extracts the token from an `Authorization: Bearer <token>` header value.
fn bearer_token(header: &[u8]) -> Option<&[u8]> {
    let (scheme, token) = header.split_at_checked(7)?;
    let token = token.trim_ascii();
    let plausible = !token.is_empty() && token.len() <= MAX_TOKEN_LEN;
    (scheme.eq_ignore_ascii_case(b"bearer ") && plausible).then_some(token)
}

fn digest(token: &[u8]) -> TokenDigest {
    Sha256::digest(token).into()
}

/// Names end up in logs and API responses, so they are kept short and plain.
pub fn validate_name(name: &str) -> Result<(), String> {
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if name.is_empty() || name.len() > MAX_NAME_LEN || !plain || name.starts_with('-') {
        return Err(format!(
            "invalid name '{name}': use 1 to {MAX_NAME_LEN} lowercase letters, digits and \
             hyphens, not starting with a hyphen"
        ));
    }
    Ok(())
}

/// A freshly generated token.
pub struct NewToken {
    /// What the probe or client presents. It cannot be recovered later.
    pub secret: String,
    /// What goes into the tokens file.
    pub digest: String,
}

impl NewToken {
    /// Draws a token from the operating system's random number generator.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = [0u8; TOKEN_BYTES];
        getrandom::fill(&mut bytes)?;
        let secret = encode_hex(&bytes);
        let digest = encode_hex(&digest(secret.as_bytes()));
        Ok(Self { secret, digest })
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}

fn decode_digest(hex: &str) -> Option<TokenDigest> {
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    let mut digest = TokenDigest::default();
    if pairs.len() != digest.len() || !rest.is_empty() {
        return None;
    }
    for (byte, &[high, low]) in digest.iter_mut().zip(pairs) {
        let high = char::from(high).to_digit(16)?;
        let low = char::from(low).to_digit(16)?;
        *byte = (high * 16 + low) as u8;
    }
    Some(digest)
}

fn check(parts: &Parts, state: &AppState, role: Role) -> Result<Option<String>, ApiError> {
    let header = parts
        .headers
        .get(AUTHORIZATION)
        .map(|value| value.as_bytes());
    state
        .auth()
        .authorize(role, header)
        .map_err(|error| match error {
            AuthError::Unauthorized => ApiError::Unauthorized,
            AuthError::WrongRole => ApiError::Forbidden,
        })
}

/// Extractor that lets a client's request through and says who it is
/// counted against. List it first in a handler so nothing else is looked at
/// before the token.
///
/// A request needs a client token unless the API lets clients in without
/// one. A request that presents a token is always judged by that token: a
/// wrong one is refused, not treated as no token at all, so nobody ends up
/// on the anonymous limit without noticing.
pub struct ClientAccess {
    pub caller: Caller,
}

impl FromRequestParts<AppState> for ClientAccess {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let config = state.config();
        let without_token = config.anonymous && !parts.headers.contains_key(AUTHORIZATION);
        let name = if without_token {
            None
        } else {
            check(parts, state, Role::Client)?
        };
        let caller = match name {
            Some(name) => Caller::Client(name),
            None => Caller::anonymous(client_address(parts, config)),
        };
        // Counted here, so that no endpoint a client can call is left out.
        state
            .admit_request(&caller)
            .map_err(|retry_after| ApiError::TooManyRequests {
                rate: config.limits.requests,
                retry_after,
            })?;
        Ok(Self { caller })
    }
}

/// The header in which the reverse proxy shows that a request came through
/// it; see [`ProxySecret`].
pub const PROXY_SECRET_HEADER: HeaderName = HeaderName::from_static("x-pingbb-proxy-secret");

/// What the reverse proxy sends along with every request to show that the
/// client address it reports can be believed.
///
/// The API listens on loopback, but so can anything else on its machine
/// connect there, and say in `X-Forwarded-For` whatever address it likes:
/// each lie is a caller with a fresh allowance. With a secret that only the
/// proxy and the API know, a request that does not carry it is counted by
/// the address it really came from.
///
/// Only the digest is kept, and digests are what is compared, so that
/// neither a debugger's view of the configuration nor the time a comparison
/// takes gives the secret away.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxySecret(TokenDigest);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "expected a secret of {MIN_PROXY_SECRET_LEN} to {MAX_TOKEN_LEN} letters, digits and \
     punctuation, without spaces"
)]
pub struct ProxySecretError;

/// Shorter than this is too easy to guess, one request at a time.
const MIN_PROXY_SECRET_LEN: usize = 24;

impl ProxySecret {
    /// Reads a secret from the contents of its file. Whitespace around it,
    /// such as the newline an editor adds, is not part of it.
    pub fn parse(text: &str) -> Result<Self, ProxySecretError> {
        let secret = text.trim();
        let plain = secret.bytes().all(|b| b.is_ascii_graphic());
        if !plain || !(MIN_PROXY_SECRET_LEN..=MAX_TOKEN_LEN).contains(&secret.len()) {
            return Err(ProxySecretError);
        }
        Ok(Self(digest(secret.as_bytes())))
    }

    fn is(&self, presented: &[u8]) -> bool {
        presented.len() <= MAX_TOKEN_LEN && digest(presented) == self.0
    }
}

impl fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxySecret(..)")
    }
}

/// The address a request comes from.
///
/// That is the peer of the connection, unless the API is told which header
/// its reverse proxy reports the client in. Of that header only the last
/// address counts: it is the one the proxy itself added, while anything
/// before it was sent by the client and could say whatever suits it.
///
/// If the proxy has a secret to show, the header is only believed on a
/// request that shows it.
pub(crate) fn client_address(parts: &Parts, config: &Config) -> IpAddr {
    let through_proxy = match &config.proxy_secret {
        Some(secret) => {
            // Exactly one: a second copy is not something the proxy sends.
            let mut presented = parts.headers.get_all(PROXY_SECRET_HEADER).iter();
            let shown = presented
                .next()
                .filter(|_| presented.next().is_none())
                .is_some_and(|value| secret.is(value.as_bytes()));
            if !shown
                && config.client_ip_header.is_some()
                && !WARNED_ABOUT_PROXY.swap(true, Ordering::Relaxed)
            {
                warn!(
                    "a request came without the proxy's secret, so the address it claims is \
                     not believed: if every caller now shares one allowance, the reverse proxy \
                     is not sending the secret (logged once)"
                );
            }
            shown
        }
        None => true,
    };
    let header = config.client_ip_header.as_ref().filter(|_| through_proxy);
    let reported = header.and_then(|name| parts.headers.get_all(name).iter().next_back());
    let forwarded = reported.and_then(|value| last_address(value.as_bytes()));
    if reported.is_some()
        && forwarded.is_none()
        && !WARNED_ABOUT_HEADER.swap(true, Ordering::Relaxed)
    {
        warn!(
            "the reverse proxy's header does not end in an address, so the client is taken to \
             be the proxy itself: the proxy has to append the address it sees (logged once)"
        );
    }
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| peer.ip());
    // Without either, every such request shares one allowance. That only
    // happens when the server was not set up to pass the peer on.
    forwarded
        .or(peer)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// The last address of a list of them, which is the one the proxy added.
///
/// What comes before the last comma was sent by the client and can be
/// anything at all, bytes that are no text included. So the list is cut
/// before it is read: a client must not be able to make the whole header
/// unreadable, and with that pass for the proxy.
fn last_address(list: &[u8]) -> Option<IpAddr> {
    let last = list.rsplit(|byte| *byte == b',').next()?;
    parse_address(std::str::from_utf8(last).ok()?.trim())
}

/// Some proxies add the port to the address they report.
fn parse_address(text: &str) -> Option<IpAddr> {
    text.parse()
        .ok()
        .or_else(|| text.parse().ok().map(|address: SocketAddr| address.ip()))
}

/// Extractor that lets a probe's request through: with a probe token, or
/// without any if the API takes probes from anyone.
///
/// As with clients, a request that presents a token is judged by that
/// token: a wrong one is refused, so that a probe whose token was mistyped
/// does not quietly become a stranger's.
pub struct ProbeAccess {
    /// The name the probe's token is listed under; `None` without a token.
    pub name: Option<String>,
    /// The token it presented, to tell when that token is taken off the
    /// list while the probe is connected.
    pub(crate) token: Option<TokenDigest>,
    /// The address of a probe that was let in without a token, which is all
    /// that is known about it. `None` for one with a token, and when
    /// authentication is disabled and nobody is told apart.
    pub(crate) public: Option<IpAddr>,
    /// Where the probe connects from, with a token or without. It is never
    /// shown, and it says which routers are too close to the probe to be
    /// named in its results.
    pub(crate) address: IpAddr,
}

impl FromRequestParts<AppState> for ProbeAccess {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let config = state.config();
        // A browser names the page a WebSocket is opened from, and cannot be
        // kept from doing so; a probe names none. Without this, any page
        // could open the socket from its visitors' browsers, which send no
        // token either, and each visitor would be taken for a probe at their
        // own address, reporting whatever the page likes.
        if parts.headers.contains_key(ORIGIN) {
            state.count_probe_refusal(ProbeRefusal::Browser);
            return Err(ApiError::ProbeFromBrowser);
        }
        let without_token = config.public_probes.is_some()
            && !parts.headers.contains_key(AUTHORIZATION)
            && matches!(*state.auth(), Auth::Tokens(_));
        let address = client_address(parts, config);
        if without_token {
            return Ok(Self {
                name: None,
                token: None,
                public: Some(address),
                address,
            });
        }
        let name = check(parts, state, Role::Probe)?;
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| bearer_token(value.as_bytes()))
            .map(digest)
            // Without authentication a token means nothing.
            .filter(|_| name.is_some());
        Ok(Self {
            name,
            token,
            public: None,
            address,
        })
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    /// A tokens file with one probe and one client, and their secrets.
    fn tokens() -> (Auth, NewToken, NewToken) {
        let probe = NewToken::generate().unwrap();
        let client = NewToken::generate().unwrap();
        let file = format!(
            "# test tokens\n\nprobe tokyo-1 {}\n  client  website\t{}  \n",
            probe.digest, client.digest
        );
        let set = TokenSet::parse(&file).unwrap();
        (Auth::Tokens(set), probe, client)
    }

    fn bearer(secret: &str) -> Vec<u8> {
        format!("Bearer {secret}").into_bytes()
    }

    #[test]
    fn a_listed_token_is_let_in_under_its_name() {
        let (auth, probe, client) = tokens();

        assert_eq!(
            auth.authorize(Role::Probe, Some(&bearer(&probe.secret))),
            Ok(Some("tokyo-1".to_owned()))
        );
        assert_eq!(
            auth.authorize(Role::Client, Some(&bearer(&client.secret))),
            Ok(Some("website".to_owned()))
        );
    }

    #[test]
    fn a_token_only_works_for_its_own_role() {
        let (auth, probe, client) = tokens();

        assert_eq!(
            auth.authorize(Role::Client, Some(&bearer(&probe.secret))),
            Err(AuthError::WrongRole)
        );
        assert_eq!(
            auth.authorize(Role::Probe, Some(&bearer(&client.secret))),
            Err(AuthError::WrongRole)
        );
    }

    #[test]
    fn missing_unknown_and_malformed_credentials_are_refused() {
        let (auth, probe, _client) = tokens();
        let stranger = NewToken::generate().unwrap();
        let basic = format!("Basic {}", probe.secret);
        let too_long = bearer(&"a".repeat(MAX_TOKEN_LEN + 1));

        for header in [
            None,
            Some(bearer(&stranger.secret)),
            // The digest is what the file holds; it must not work as a token.
            Some(bearer(&probe.digest)),
            Some(basic.into_bytes()),
            Some(probe.secret.clone().into_bytes()),
            Some(b"Bearer ".to_vec()),
            Some(b"Bearer".to_vec()),
            Some(too_long),
        ] {
            assert_eq!(
                auth.authorize(Role::Probe, header.as_deref()),
                Err(AuthError::Unauthorized),
                "for {:?}",
                header.as_deref().map(String::from_utf8_lossy)
            );
        }
    }

    #[test]
    fn a_client_line_can_set_its_allowance() {
        let digest = "ab".repeat(32);
        let other = "cd".repeat(32);
        let file = format!(
            "client monitoring {digest} limit=5000\nclient website {other}\nprobe tokyo-1 {}\n",
            "ef".repeat(32)
        );

        let set = TokenSet::parse(&file).unwrap();

        assert_eq!(
            set.client_limits(),
            HashMap::from([("monitoring".to_owned(), 5000)])
        );
        // A different allowance is a different set of tokens.
        let changed = TokenSet::parse(&file.replace("5000", "6000")).unwrap();
        assert_ne!(set, changed);
    }

    #[test]
    fn an_allowance_that_makes_no_sense_is_a_mistake_in_the_file() {
        let digest = "ab".repeat(32);
        for (line, problem) in [
            ("client a {digest} limit=0", "'limit' must be a number"),
            ("client a {digest} limit=-5", "'limit' must be a number"),
            ("client a {digest} limit=many", "'limit' must be a number"),
            (
                "client a {digest} limit=99999999999",
                "'limit' must be a number",
            ),
            (
                "client a {digest} limit=5 limit=6",
                "'limit' is given twice",
            ),
            ("client a {digest} limit", "'limit' is not understood"),
            ("client a {digest} burst=5", "'burst=5' is not understood"),
            ("probe a {digest} limit=5", "only a client has an allowance"),
        ] {
            let error = TokenSet::parse(&line.replace("{digest}", &digest)).unwrap_err();
            assert_eq!(error.line, 1);
            assert!(error.problem.starts_with(problem), "{line}: {error}");
        }
    }

    #[test]
    fn a_proxy_secret_is_told_from_anything_else() {
        let secret = ProxySecret::parse("  correct-horse-battery-staple-9\n").unwrap();

        assert!(secret.is(b"correct-horse-battery-staple-9"));
        assert!(!secret.is(b"correct-horse-battery-staple-8"));
        assert!(!secret.is(b""));
        assert!(!secret.is(&[b'a'; 10_000]));
        // What is kept and printed is not the secret.
        assert_eq!(format!("{secret:?}"), "ProxySecret(..)");
    }

    #[test]
    fn a_secret_that_is_short_or_would_not_fit_a_header_is_refused() {
        let long = "a".repeat(MAX_TOKEN_LEN + 1);
        for text in [
            "",
            "   ",
            "short",
            "has a space in it, which no header value keeps",
            &long,
        ] {
            assert_eq!(ProxySecret::parse(text), Err(ProxySecretError), "{text:?}");
        }
        assert!(ProxySecret::parse(&"a".repeat(MIN_PROXY_SECRET_LEN)).is_ok());
    }

    #[test]
    fn the_scheme_is_case_insensitive() {
        let (auth, probe, _client) = tokens();
        let header = format!("bearer {}", probe.secret);

        assert!(auth.authorize(Role::Probe, Some(header.as_bytes())).is_ok());
    }

    #[test]
    fn disabled_authentication_lets_everyone_in_without_a_name() {
        assert_eq!(Auth::Disabled.authorize(Role::Probe, None), Ok(None));
        assert_eq!(
            Auth::Disabled.authorize(Role::Client, Some(b"garbage")),
            Ok(None)
        );
    }

    #[test]
    fn generated_tokens_are_distinct_and_hex() {
        let first = NewToken::generate().unwrap();
        let second = NewToken::generate().unwrap();

        assert_ne!(first.secret, second.secret);
        assert_eq!(first.secret.len(), TOKEN_BYTES * 2);
        assert_eq!(first.digest.len(), 64);
        assert!(first.secret.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn the_digest_is_plain_sha256() {
        // The well-known SHA-256 test vector for "abc".
        assert_eq!(
            encode_hex(&digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_tokens_file_counts_tokens_per_role() {
        let (auth, _probe, _client) = tokens();
        let Auth::Tokens(set) = auth else {
            unreachable!()
        };

        assert_eq!(set.count(Role::Probe), 1);
        assert_eq!(set.count(Role::Client), 1);
        assert!(TokenSet::parse("# nothing\n\n").unwrap().is_empty());
    }

    #[test]
    fn a_bad_line_is_reported_with_its_number() {
        let digest = "0".repeat(64);
        let other = "1".repeat(64);
        let cases = [
            ("probe tokyo-1\n".to_owned(), 1, "expected"),
            (format!("\nadmin root {digest}\n"), 2, "unknown role"),
            (format!("probe Tokyo {digest}\n"), 1, "invalid name"),
            (format!("probe -a {digest}\n"), 1, "invalid name"),
            ("probe a xyz\n".to_owned(), 1, "64 hexadecimal"),
            (format!("probe a {digest}0\n"), 1, "64 hexadecimal"),
            (
                format!("probe a {digest}\nprobe a {other}\n"),
                2,
                "already a probe named",
            ),
            (
                format!("probe a {digest}\nclient a {digest}\n"),
                2,
                "already listed",
            ),
        ];

        for (file, line, problem) in cases {
            let error = TokenSet::parse(&file).unwrap_err();

            assert_eq!(error.line, line, "for {file:?}");
            assert!(error.problem.contains(problem), "for {file:?}: {error}");
        }
    }

    #[test]
    fn a_probe_and_a_client_may_share_a_name() {
        let file = format!("probe a {}\nclient a {}\n", "0".repeat(64), "1".repeat(64));

        assert_eq!(TokenSet::parse(&file).unwrap().count(Role::Probe), 1);
    }

    /// The parts of a request from `peer` carrying the given
    /// `X-Forwarded-For` headers.
    fn request_from(peer: &str, forwarded: &[&str]) -> Parts {
        let mut request = axum::http::Request::builder().uri("/");
        for value in forwarded {
            // As bytes: a header's value need not be text.
            let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
            request = request.header("x-forwarded-for", value);
        }
        let (mut parts, ()) = request.body(()).unwrap().into_parts();
        let peer: SocketAddr = format!("{peer}:40000").parse().unwrap();
        parts.extensions.insert(ConnectInfo(peer));
        parts
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// An API told that its proxy reports clients in `X-Forwarded-For`.
    fn behind_a_proxy() -> Config {
        Config {
            client_ip_header: Some(HeaderName::from_static("x-forwarded-for")),
            ..Config::default()
        }
    }

    #[test]
    fn a_client_is_the_peer_of_its_connection_by_default() {
        let config = Config::default();

        let parts = request_from("203.0.113.5", &[]);
        assert_eq!(client_address(&parts, &config), address("203.0.113.5"));

        // A header nobody told the API to trust says nothing.
        let parts = request_from("203.0.113.5", &["192.0.2.1"]);
        assert_eq!(client_address(&parts, &config), address("203.0.113.5"));
    }

    #[test]
    fn behind_a_proxy_a_client_is_the_last_address_the_header_names() {
        let config = behind_a_proxy();

        let parts = request_from("127.0.0.1", &["192.0.2.1"]);
        assert_eq!(client_address(&parts, &config), address("192.0.2.1"));

        // Everything before the last address came from the client.
        let parts = request_from("127.0.0.1", &["198.51.100.9, 10.0.0.1 ,192.0.2.1"]);
        assert_eq!(client_address(&parts, &config), address("192.0.2.1"));
        let parts = request_from("127.0.0.1", &["198.51.100.9", "2001:db8::7"]);
        assert_eq!(client_address(&parts, &config), address("2001:db8::7"));

        // Whatever the client sent, text or not: it cannot hide the address
        // the proxy put after it.
        for sent in ["é", "\u{202e}", "unknown", "", ",,", "10.0.0.1:x"] {
            let parts = request_from("127.0.0.1", &[&format!("{sent}, 192.0.2.1")]);
            assert_eq!(
                client_address(&parts, &config),
                address("192.0.2.1"),
                "{sent:?}"
            );
        }
        let mut parts = request_from("127.0.0.1", &[]);
        let bytes = HeaderValue::from_bytes(b"\xff\xfe\x80,192.0.2.1").unwrap();
        parts.headers.insert("x-forwarded-for", bytes);
        assert_eq!(client_address(&parts, &config), address("192.0.2.1"));

        // Some proxies report the port too.
        let parts = request_from("127.0.0.1", &["192.0.2.1:51234"]);
        assert_eq!(client_address(&parts, &config), address("192.0.2.1"));
        let parts = request_from("127.0.0.1", &["[2001:db8::7]:51234"]);
        assert_eq!(client_address(&parts, &config), address("2001:db8::7"));
    }

    #[test]
    fn a_missing_or_unreadable_header_falls_back_to_the_peer() {
        let config = behind_a_proxy();

        let parts = request_from("203.0.113.5", &[]);
        assert_eq!(client_address(&parts, &config), address("203.0.113.5"));
        let parts = request_from("203.0.113.5", &["192.0.2.1, unknown"]);
        assert_eq!(client_address(&parts, &config), address("203.0.113.5"));
        // Only when the proxy's own entry is what cannot be read.
        let parts = request_from("203.0.113.5", &["192.0.2.1, é"]);
        assert_eq!(client_address(&parts, &config), address("203.0.113.5"));

        // Without even a peer, everyone is the same nobody.
        let (parts, ()) = axum::http::Request::new(()).into_parts();
        assert_eq!(client_address(&parts, &config), address("0.0.0.0"));
    }
}
