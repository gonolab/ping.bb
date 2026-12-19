//! Everything the API remembers: the connected probes, recent measurements
//! and what callers have used of their allowances.
//!
//! Measurements and allowances are kept in [`Storage`], which outlasts a
//! restart if it is given a file. The probes are connections, and those are
//! made anew. None of it can be shared between several API instances.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use axum::http::HeaderName;

use pingbb_proto::blocklist::Blocklist;
use pingbb_proto::location::LocationFilter;
use pingbb_proto::measurement::{
    Measurement, MeasurementCreated, MeasurementRequest, MeasurementResult, MeasurementStatus,
    ProbeInfo, TestState,
};
use pingbb_proto::rate::{Buckets, Rate, address_key, ipv6_network};
use pingbb_proto::version::Version;
use pingbb_proto::wire::{ApiMessage, MAX_PROBE_ADDRESSES};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::Instant;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::auth::{Auth, ProxySecret, Role, TokenDigest, TokenSet};
use crate::geoip::GeoIp;
use crate::limits::{Caller, Cost, Limiter, Limits, Quota, Refusal};
use crate::locations::ProbeLocations;
use crate::metrics::{Gauges, Loss, Metrics, ProbeRefusal};
use crate::redact;
use crate::selection::{self, Candidate};
use crate::storage::{NewMeasurement, Storage, StorageError, unix_now};
use crate::web::{Contact, Pages, PublicUrl};

/// Requests that may wait for one probe's connection. A probe that falls this
/// far behind is not given more work.
const PROBE_OUTBOX_CAPACITY: usize = 32;

const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Names the API may be looking up at once, and how long it waits for one;
/// see [`AppState::screen`].
const MAX_LOOKUPS: usize = 16;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// What the test of a probe without a token is failed with when it turns
/// out to have measured an address on the blocklist.
const BLOCKED_ADDRESS: &str = "the target is on the blocklist";

/// What a test is failed with when the probe turns out to have measured
/// the address it connects from.
const OWN_ADDRESS: &str = "the target is the probe's own address";

/// What a test is failed with when its probe did not report in time.
const TIMED_OUT: &str = "timed out waiting for the probe";
/// How long past its time a test is read as timed out although the storage
/// does not say so: the storage is told at that time, and takes a moment.
const OVERDUE_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Config {
    /// How long a probe may take to report before its test is failed. Must
    /// exceed the longest measurement the options allow.
    pub test_timeout: Duration,
    /// How long a measurement stays readable after it was created.
    pub retention: Duration,
    /// How many tests are kept at most, over all measurements together.
    /// Past this the oldest measurements are forgotten before their
    /// retention is over.
    pub max_stored_tests: usize,
    /// How many bytes the stored measurements take at most, as the text
    /// they are stored as; see [`Storage::limit_bytes`]. This, not the
    /// number of tests, is what bounds the room results can take.
    pub max_stored_bytes: u64,
    /// How much callers may ask for.
    pub limits: Limits,
    /// Whether clients may call without a token, at the anonymous limit of
    /// their address.
    pub anonymous: bool,
    /// The header a reverse proxy in front of the API puts the client's
    /// address in, such as `X-Forwarded-For`. Without it the address is that
    /// of the connection, which behind a proxy is the proxy's own.
    pub client_ip_header: Option<HeaderName>,
    /// What the reverse proxy shows to be believed about that address. If
    /// there is none, every request is believed.
    pub proxy_secret: Option<ProxySecret>,
    /// How to reach whoever runs this API, for the pages that people who
    /// use it, or are measured by it, are sent to.
    pub contact: Option<Contact>,
    /// How long whoever runs this API keeps its log, for the privacy page to
    /// say so. The API does not delete the log: this is what the operator
    /// has set up around it.
    pub log_retention: Option<Duration>,
    /// How long the operator keeps a backup of the database, if the API was
    /// told: the privacy page says that a measurement lasts that much
    /// longer there.
    pub backup_retention: Option<Duration>,
    /// Where people reach this service's pages. Probes are told, so that
    /// the requests they send lead back to the abuse page.
    pub public_url: Option<PublicUrl>,
    /// Whether probes may connect without a token, and how many. Without
    /// this only the probes the operator gave a token are let in.
    pub public_probes: Option<PublicProbes>,
    /// The oldest probe the API works with. An older one is turned away
    /// and told to upgrade, whether it has a token or not.
    pub min_probe_version: Option<Version>,
}

/// How many probes without a token the API takes. Such a probe is known by
/// nothing but the address it connects from, so that is what it is counted
/// by: whoever wants many probes in the pool needs as many networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicProbes {
    /// At once, from everywhere together.
    pub max: usize,
    /// At once, from one network: a /24 of IPv4 addresses or a /48 of IPv6
    /// addresses. One address, or one /64 of IPv6 addresses, has one.
    pub max_per_network: usize,
    /// At once, from one /32 of IPv6 addresses, which holds 65,536 of those
    /// networks and is handed out whole, to providers but not only to them.
    pub max_per_32: usize,
    /// How often one address may try to connect.
    pub attempts: Rate,
}

impl Default for PublicProbes {
    fn default() -> Self {
        Self {
            max: 500,
            max_per_network: 4,
            max_per_32: 16,
            // A probe that keeps losing its connection comes back six times
            // in its first minute, and once a minute after that.
            attempts: Rate::per_minute(12),
        }
    }
}

/// Why a probe that came without a token was not taken in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoRoom {
    /// The address was put on the list after the probe had asked to
    /// connect; before that it is not let as far as this.
    #[error("the API takes no probes from this address")]
    Banned,
    #[error("the API has all the probes without a token that it takes")]
    Full,
    #[error("another probe is already connected from this address")]
    AddressTaken,
    #[error("the API has all the probes it takes from this network")]
    NetworkFull,
}

/// Addresses whose attempts to connect a probe are remembered at once. Past
/// this, an address that is not among them is turned away.
const MAX_TRACKED_ATTEMPTS: usize = 10_000;

impl Default for Config {
    fn default() -> Self {
        Self {
            test_timeout: Duration::from_secs(60),
            retention: Duration::from_secs(60 * 60),
            max_stored_tests: 50_000,
            max_stored_bytes: 256 * 1024 * 1024,
            limits: Limits::default(),
            anonymous: false,
            client_ip_header: None,
            proxy_secret: None,
            contact: None,
            log_retention: None,
            backup_retention: None,
            public_url: None,
            public_probes: None,
            min_probe_version: None,
        }
    }
}

/// Why a measurement was not created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateError {
    /// No probe is connected that could run it, or none where it asks for
    /// one.
    NoProbes,
    Refused(Refusal),
    Blocked(BlockedTarget),
    Unavailable,
}

/// Which probes may run a measurement, as far as the blocklist goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screening {
    /// Any of them.
    Clear,
    /// Those the operator vouches for, which are told the listed addresses
    /// and refuse them themselves: where the name leads could not be found
    /// out here.
    OwnProbesOnly,
}

/// The storage failed. What went wrong is in the log; a caller can only
/// try again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// A name or address in a request that the blocklist keeps from being
/// measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTarget {
    /// As the request spells it.
    pub host: String,
    /// The entry of the list that covers it.
    pub entry: String,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

struct Inner {
    config: Config,
    pages: Pages,
    /// Replaced as a whole when the tokens file changes.
    auth: RwLock<Arc<Auth>>,
    clock: Clock,
    // No two of these locks are ever held at the same time.
    probes: Mutex<Probes>,
    storage: Mutex<Storage>,
    /// Whether the storage last failed to take a write. It can be read
    /// from while it cannot be written to, on a full disk for one, and an
    /// API in that state creates no measurement and keeps no result.
    storage_failing: AtomicBool,
    limiter: Mutex<Limiter>,
    /// A channel so that the probes' connections hear of a new list.
    blocklist: watch::Sender<Arc<Blocklist>>,
    /// Bounds the names being looked up at once.
    lookups: Arc<Semaphore>,
    metrics: Metrics,
}

/// The probes that are connected, and where probes are: by the operator's
/// word for those with a token, by their address for the others. Under one
/// lock, so that a probe that connects while that changes cannot end up
/// with the place it had before.
struct Probes {
    connected: HashMap<String, ConnectedProbe>,
    locations: ProbeLocations,
    geoip: GeoIp,
    /// The attempts to connect of probes without a token, by address.
    attempts: Buckets<IpAddr>,
    /// The addresses no probe without a token is taken from.
    banned: Blocklist,
}

struct ConnectedProbe {
    info: ProbeInfo,
    /// The token the probe presented, if the API asks for tokens.
    token: Option<TokenDigest>,
    /// The address of a probe that came without a token: what it is
    /// counted and located by. It is never shown to anyone.
    address: Option<IpAddr>,
    /// Where the probe connects from, with a token or without, if that is
    /// known: the one target it is not asked to measure. A request can get
    /// to things there that only answer the machine itself.
    seen_from: Option<IpAddr>,
    /// The addresses the probe said are its own besides: targets it is not
    /// asked to measure either. See [`AppState::declare_addresses`].
    declared: Vec<IpAddr>,
    outbox: mpsc::Sender<ApiMessage>,
}

/// A probe that is about to be registered.
struct NewProbe {
    name: Option<String>,
    token: Option<TokenDigest>,
    address: Option<IpAddr>,
    seen_from: Option<IpAddr>,
    version: String,
}

/// The network a probe without a token is counted in, and the one whose
/// routers are kept out of a probe's results: a /24 of IPv4 addresses, a /48
/// of IPv6 addresses.
pub(crate) fn network_of(address: IpAddr) -> IpAddr {
    pingbb_proto::rate::network_of(address)
}

/// The address a probe connects from, in the one spelling it is compared
/// in, if it says where the probe is. A loopback address does not: it is
/// what a probe on the API's own machine has, and every probe behind a
/// reverse proxy that passes no address on. Nothing public answers there,
/// and a probe that takes private targets is run by whoever develops on
/// that machine.
fn place_of(address: IpAddr) -> Option<IpAddr> {
    let address = address.to_canonical();
    (!address.is_loopback()).then_some(address)
}

/// The time of day, for what is written to storage. It moves with tokio's
/// clock from the moment the API started, so it never jumps while the API
/// runs, and tests that stop that clock stop this one with it.
struct Clock {
    started: Instant,
    /// Seconds since the Unix epoch at `started`.
    started_at: u64,
}

impl Clock {
    fn start() -> Self {
        Self {
            started: Instant::now(),
            started_at: unix_now(),
        }
    }

    fn now(&self) -> u64 {
        self.started_at + self.started.elapsed().as_secs()
    }
}

impl AppState {
    /// An API that knows the location of no probe and forgets everything
    /// when it stops.
    pub fn new(config: Config, auth: Auth) -> Self {
        Self::with_locations(config, auth, ProbeLocations::default())
    }

    /// An API that forgets everything when it stops.
    pub fn with_locations(config: Config, auth: Auth, locations: ProbeLocations) -> Self {
        Self::with_storage(config, auth, locations, Storage::in_memory())
    }

    /// An API that keeps its measurements and allowances in `storage`, and
    /// picks up the allowances saved there.
    pub fn with_storage(
        config: Config,
        auth: Auth,
        locations: ProbeLocations,
        mut storage: Storage,
    ) -> Self {
        storage.limit_bytes(config.max_stored_bytes);
        let clock = Clock::start();
        let mut limiter = Limiter::new(config.limits);
        if let Auth::Tokens(tokens) = &auth {
            limiter.set_client_limits(tokens.client_limits());
        }
        let now = Instant::now().into_std();
        let saved = stored(storage.allowances(), "reading the saved allowances");
        if !saved.is_empty() {
            info!(callers = saved.len(), "used allowances restored");
        }
        for saved in saved {
            // A clock set back in between makes the save look recent, which
            // only makes the allowance come back a little later.
            let age = Duration::from_secs(clock.now().saturating_sub(saved.saved_at));
            if !limiter.restore(&saved.kind, &saved.key, saved.in_use, age, now) {
                warn!(kind = %saved.kind, key = %saved.key, "a saved allowance was not understood");
            }
        }
        let attempts = config.public_probes.unwrap_or_default().attempts;
        Self(Arc::new(Inner {
            pages: Pages::new(&config),
            config,
            auth: RwLock::new(Arc::new(auth)),
            clock,
            probes: Mutex::new(Probes {
                connected: HashMap::new(),
                locations,
                geoip: GeoIp::default(),
                attempts: Buckets::new(attempts),
                banned: Blocklist::default(),
            }),
            storage: Mutex::new(storage),
            storage_failing: AtomicBool::new(false),
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
            limiter: Mutex::new(limiter),
            blocklist: watch::Sender::default(),
            metrics: Metrics::default(),
        }))
    }

    /// Replaces the targets that must not be measured, here and at every
    /// connected probe. Returns whether the list differs from the one before.
    ///
    /// Measurements already handed out are not called back.
    pub fn set_blocklist(&self, blocklist: Blocklist) -> bool {
        self.0.blocklist.send_if_modified(|current| {
            let changed = **current != blocklist;
            if changed {
                *current = Arc::new(blocklist);
            }
            changed
        })
    }

    /// The blocklist as it is now and, through the receiver, as it changes.
    pub(crate) fn watch_blocklist(&self) -> watch::Receiver<Arc<Blocklist>> {
        self.0.blocklist.subscribe()
    }

    /// The first name or address in `request` that must not be measured.
    fn blocked(&self, request: &MeasurementRequest) -> Option<BlockedTarget> {
        let blocklist = self.0.blocklist.borrow();
        request.hosts().into_iter().find_map(|host| {
            let entry = blocklist.blocking(host)?;
            Some(BlockedTarget {
                host: host.to_owned(),
                entry,
            })
        })
    }

    /// Looks into where the name in `request` leads, for the probes that
    /// cannot be left to: a probe anybody can connect is not told the
    /// addresses on the blocklist, which name who asked to be left alone.
    ///
    /// A name that is not listed can lead to an address that is. The
    /// operator's probes are told those addresses and refuse them; for the
    /// others the API resolves the name itself before it asks any of them,
    /// and refuses the measurement if that leads to a listed address. If
    /// it cannot find out in time, the measurement is for the operator's
    /// probes alone.
    ///
    /// This is done only while it matters: while addresses are listed and
    /// such a probe is connected. A name may lead elsewhere where a probe
    /// is than where the API is; for that, see [`AppState::take_report`].
    pub async fn screen(&self, request: &MeasurementRequest) -> Result<Screening, BlockedTarget> {
        if let Some(blocked) = self.blocked(request) {
            return Err(blocked);
        }
        let Some(host) = request.destination() else {
            return Ok(Screening::Clear);
        };
        let blocklist = self.0.blocklist.borrow().clone();
        let nothing_to_find = host.parse::<IpAddr>().is_ok() || blocklist.networks().is_empty();
        if nothing_to_find || self.public_probe_count() == 0 {
            return Ok(Screening::Clear);
        }

        // On a thread of its own, since the system's resolver blocks, and
        // only so many at once: it may take longer than is waited for it.
        let Ok(permit) = Arc::clone(&self.0.lookups).try_acquire_owned() else {
            return Ok(Screening::OwnProbesOnly);
        };
        let name = host.to_owned();
        let lookup = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let found = std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), 0))?;
            Ok::<Vec<IpAddr>, std::io::Error>(found.map(|address| address.ip()).collect())
        });
        let Ok(Ok(Ok(addresses))) = tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await else {
            return Ok(Screening::OwnProbesOnly);
        };
        let listed = addresses
            .iter()
            .find_map(|address| blocklist.blocking(&address.to_string()));
        match listed {
            Some(entry) => Err(BlockedTarget {
                host: host.to_owned(),
                entry,
            }),
            None => Ok(Screening::Clear),
        }
    }

    pub(crate) fn auth(&self) -> Arc<Auth> {
        let auth = self.0.auth.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&auth)
    }

    /// Replaces the tokens the API accepts, and drops the probes whose
    /// token is no longer among them: taking a token off the list is how a
    /// probe is turned away, and that should not wait for it to reconnect.
    /// Returns how many were dropped, or `None` if the tokens are the same
    /// as before or the API runs without authentication, which a file
    /// cannot turn on.
    pub fn set_tokens(&self, tokens: TokenSet) -> Option<usize> {
        {
            let mut auth = self.0.auth.write().unwrap_or_else(PoisonError::into_inner);
            match &**auth {
                Auth::Tokens(current) if *current != tokens => {}
                Auth::Tokens(_) | Auth::Disabled => return None,
            }
            *auth = Arc::new(Auth::Tokens(tokens.clone()));
        }
        self.limiter().set_client_limits(tokens.client_limits());

        // After the swap: a probe that registers from here on is checked
        // against the new tokens by its own connection.
        let dropped: Vec<String> = {
            let mut probes = self.probes();
            let unlisted = |probe: &ConnectedProbe| match (&probe.info.name, &probe.token) {
                (Some(name), Some(token)) => !tokens.lists(Role::Probe, name, token),
                _ => false,
            };
            let ids: Vec<String> = probes
                .connected
                .values()
                .filter(|probe| unlisted(probe))
                .map(|probe| probe.info.id.clone())
                .collect();
            for id in &ids {
                // Dropping the probe's outbox ends its connection.
                probes.connected.remove(id);
            }
            ids
        };
        for id in &dropped {
            self.fail_tests_of(id);
        }
        Some(dropped.len())
    }

    /// Whether the token a connected probe presented is still accepted.
    /// Always true for a probe that needed none.
    pub(crate) fn accepts_probe(&self, name: Option<&str>, token: Option<&TokenDigest>) -> bool {
        match (&*self.auth(), name, token) {
            (Auth::Tokens(tokens), Some(name), Some(token)) => {
                tokens.lists(Role::Probe, name, token)
            }
            _ => true,
        }
    }

    /// Replaces where the probes are said to be, for those connected now
    /// and those to come. Returns whether anything is different.
    ///
    /// A measurement keeps the locations its probes had when it was made.
    pub fn set_locations(&self, locations: ProbeLocations) -> bool {
        let mut probes = self.probes();
        if probes.locations == locations {
            return false;
        }
        // A probe without a token is where its address says, not where a
        // file does.
        for probe in probes
            .connected
            .values_mut()
            .filter(|probe| !probe.info.public)
        {
            probe.info.location = probe
                .info
                .name
                .as_deref()
                .and_then(|name| locations.get(name))
                .cloned();
        }
        probes.locations = locations;
        true
    }

    /// Replaces the databases that say where an address is, for the probes
    /// without a token that are connected now and those to come. Returns
    /// how many of the connected ones are somewhere else for it.
    pub fn set_geoip(&self, geoip: GeoIp) -> usize {
        let mut probes = self.probes();
        let mut moved = 0;
        for probe in probes.connected.values_mut() {
            let Some(address) = probe.address else {
                continue;
            };
            let location = geoip.locate(address);
            if probe.info.location != location {
                probe.info.location = location;
                moved += 1;
            }
        }
        probes.geoip = geoip;
        moved
    }

    /// Replaces the addresses no probe without a token is taken from, and
    /// drops the connected ones that come from them: this is how a probe
    /// that misbehaves is turned away, since it has no token to take off a
    /// list. Returns how many were dropped, or `None` if the list is the
    /// same as before.
    pub fn set_banned_probes(&self, banned: Blocklist) -> Option<usize> {
        let dropped: Vec<String> = {
            let mut probes = self.probes();
            if probes.banned == banned {
                return None;
            }
            let ids: Vec<String> = probes
                .connected
                .values()
                .filter(|probe| {
                    probe
                        .address
                        .is_some_and(|address| banned.blocks_address(address))
                })
                .map(|probe| probe.info.id.clone())
                .collect();
            for id in &ids {
                // Dropping the probe's outbox ends its connection.
                probes.connected.remove(id);
            }
            probes.banned = banned;
            ids
        };
        for id in &dropped {
            self.fail_tests_of(id);
        }
        Some(dropped.len())
    }

    /// Whether no probe without a token is taken from `address`.
    pub(crate) fn bans_probe(&self, address: IpAddr) -> bool {
        self.probes().banned.blocks_address(address)
    }

    /// The credit owed for the data probes without a token are located
    /// with, one line per maker; empty if nobody asks for any.
    pub fn geoip_attributions(&self) -> Vec<&'static str> {
        self.probes().geoip.attributions()
    }

    /// Counts one attempt of `address` to connect a probe without a token,
    /// or says how long it has to wait. This is asked before the connection
    /// becomes a WebSocket, so that turning one away costs next to nothing.
    pub(crate) fn admit_probe_attempt(&self, address: IpAddr) -> Result<(), (Rate, Duration)> {
        let now = Instant::now().into_std();
        let key = address_key(address);
        let admitted = {
            let mut probes = self.probes();
            let attempts = &mut probes.attempts;
            if !attempts.contains(&key) && attempts.len() >= MAX_TRACKED_ATTEMPTS {
                attempts.sweep(now);
            }
            let rate = attempts.rate();
            if !attempts.contains(&key) && attempts.len() >= MAX_TRACKED_ATTEMPTS {
                // Unlike a caller's request, a probe can wait: under this
                // many addresses at once the API takes no new ones.
                Err((rate, Duration::from_secs(60)))
            } else {
                attempts.take(key, 1, now).map_err(|shortfall| {
                    let wait = shortfall.retry_after.unwrap_or(Duration::from_secs(60));
                    (rate, wait)
                })
            }
        };
        if admitted.is_err() {
            self.0.metrics.probe_refused(ProbeRefusal::Attempts);
        }
        admitted
    }

    /// Counts a probe that was turned away after it had connected.
    pub(crate) fn count_probe_refusal(&self, refusal: ProbeRefusal) {
        self.0.metrics.probe_refused(refusal);
    }

    pub(crate) fn pages(&self) -> &Pages {
        &self.0.pages
    }

    pub(crate) fn config(&self) -> &Config {
        &self.0.config
    }

    /// Starts the background task that forgets measurements past their
    /// retention, and callers and targets that are within their limits
    /// again, and that saves what the others have used.
    pub fn spawn_sweeper(&self) {
        let state = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                ticker.tick().await;
                state.sweep();
            }
        });
    }

    /// What the sweeper does every minute.
    fn sweep(&self) {
        let expired = self.storage().expire(self.0.clock.now());
        self.wrote(expired, "forgetting old measurements");
        self.limiter().sweep(Instant::now().into_std());
        self.probes().attempts.sweep(Instant::now().into_std());
        self.save_allowances();
        // Nothing above need have written anything, so whether the storage
        // takes a write again is asked outright.
        if self.0.storage_failing.load(Ordering::Relaxed) {
            let written = self.storage().check_write();
            if self.wrote(written.map(|()| true), "checking that it takes a write") {
                self.0.storage_failing.store(false, Ordering::Relaxed);
                info!("the storage takes writes again");
            }
        }
    }

    /// The value a write to storage returned, or nothing of its kind if it
    /// failed. Like [`stored`], and what [`AppState::healthy`] goes by.
    fn wrote<T: Default>(&self, result: Result<T, StorageError>, doing: &str) -> T {
        if result.is_err() {
            self.0.storage_failing.store(true, Ordering::Relaxed);
        }
        stored(result, doing)
    }

    /// Writes what callers have used of their allowances to storage, so
    /// that a restart does not hand everybody a full one. Done every minute
    /// by the sweeper, and to be done once more when the API stops.
    pub fn save_allowances(&self) {
        let snapshot = self.limiter().snapshot(Instant::now().into_std());
        let saved = self
            .storage()
            .save_allowances(&snapshot, self.0.clock.now());
        self.wrote(saved, "saving the allowances");
    }

    /// How many bytes the stored measurements take, as the text they are
    /// stored as.
    pub fn stored_bytes(&self) -> u64 {
        self.storage().bytes()
    }

    /// How many measurements and tests are stored, and how many of those
    /// tests were failed because the API had stopped under them.
    pub fn stored(&self) -> (usize, usize, usize) {
        let storage = self.storage();
        let measurements = stored(storage.measurements(), "counting the measurements");
        (measurements, storage.tests(), storage.interrupted())
    }

    /// Counts one request of `caller`, or says how long it has to wait.
    pub(crate) fn admit_request(&self, caller: &Caller) -> Result<(), Duration> {
        let admitted = self
            .limiter()
            .admit_request(caller, Instant::now().into_std());
        if admitted.is_err() {
            self.0.metrics.request_refused();
        }
        admitted
    }

    /// Whether the API can do its work: whether it can read its storage,
    /// and the storage took what was last written to it. Having no probe is
    /// not a fault of the API, and is reported next to this, not as this.
    pub fn healthy(&self) -> bool {
        !self.0.storage_failing.load(Ordering::Relaxed) && self.storage().check().is_ok()
    }

    /// How many probes are connected.
    pub fn probe_count(&self) -> usize {
        self.probes().connected.len()
    }

    /// How many of the connected probes came without a token.
    pub fn public_probe_count(&self) -> usize {
        let probes = self.probes();
        probes
            .connected
            .values()
            .filter(|probe| probe.info.public)
            .count()
    }

    /// What the API counts about itself, as text for Prometheus.
    pub fn metrics_text(&self) -> String {
        let (stored_measurements, stored_tests, stored_bytes, storage_up) = {
            let storage = self.storage();
            let measurements = storage.measurements();
            let up = measurements.is_ok() && !self.0.storage_failing.load(Ordering::Relaxed);
            let (tests, bytes) = (storage.tests(), storage.bytes());
            (measurements.unwrap_or_default(), tests, bytes, up)
        };
        self.0.metrics.render(&Gauges {
            started_at: self.0.clock.started_at,
            probes_connected: self.probe_count(),
            public_probes_connected: self.public_probe_count(),
            stored_measurements,
            stored_tests,
            stored_bytes,
            storage_up,
        })
    }

    /// What `caller` may still ask for.
    pub fn quota(&self, caller: &Caller) -> Quota {
        self.limiter().quota(caller, Instant::now().into_std())
    }

    /// Adds a probe and returns its identity together with the stream of
    /// messages to forward to it.
    ///
    /// `name` is the name of the probe's token, which is also what its
    /// location is declared under. A named probe has one
    /// connection at a time: a new one replaces the old, which is usually a
    /// connection the probe already gave up on. The old connection's stream
    /// of messages ends, and that closes it.
    pub fn register_probe(
        &self,
        name: Option<String>,
        version: String,
    ) -> (ProbeInfo, mpsc::Receiver<ApiMessage>) {
        self.register_probe_with_token(name, None, None, version)
    }

    /// [`AppState::register_probe`], for a probe that presented `token`
    /// and connects from `seen_from`.
    pub(crate) fn register_probe_with_token(
        &self,
        name: Option<String>,
        token: Option<TokenDigest>,
        seen_from: Option<IpAddr>,
        version: String,
    ) -> (ProbeInfo, mpsc::Receiver<ApiMessage>) {
        let new = NewProbe {
            name,
            token,
            address: None,
            seen_from: seen_from.and_then(place_of),
            version,
        };
        match self.register(new) {
            Ok(registered) => registered,
            Err(_) => unreachable!("only probes without a token are counted"),
        }
    }

    /// Notes the addresses a probe says are its own, besides the one it
    /// connects from, which is the only one the API sees. A machine can be
    /// reached at an address that a router in front of it holds, it can
    /// have one of the other family, and a probe on the API's own machine
    /// connects from 127.0.0.1.
    ///
    /// The probe is believed, with or without a token: all it gains is not
    /// to be asked to measure these addresses, which it could refuse
    /// anyway, and fewer routers named in its own results.
    pub(crate) fn declare_addresses(&self, probe_id: &str, addresses: &[IpAddr]) {
        if let Some(probe) = self.probes().connected.get_mut(probe_id) {
            probe.declared = addresses
                .iter()
                .take(MAX_PROBE_ADDRESSES)
                .map(IpAddr::to_canonical)
                .collect();
        }
    }

    /// Adds a probe that came without a token from `address`, if there is
    /// room for it: see [`PublicProbes`]. It is located by that address and
    /// has no name.
    ///
    /// A second probe from an address is turned away rather than let in
    /// place of the first, as a named one would be: two probes behind one
    /// address would otherwise push each other out forever. A probe whose
    /// connection died unnoticed gets back in once the API has noticed too,
    /// which takes it a little over a minute at most.
    pub fn register_public_probe(
        &self,
        address: IpAddr,
        version: String,
    ) -> Result<(ProbeInfo, mpsc::Receiver<ApiMessage>), NoRoom> {
        let new = NewProbe {
            name: None,
            token: None,
            address: Some(address.to_canonical()),
            seen_from: place_of(address),
            version,
        };
        let registered = self.register(new);
        if let Err(reason) = &registered {
            self.0.metrics.probe_refused(match reason {
                NoRoom::Banned => ProbeRefusal::Banned,
                NoRoom::Full => ProbeRefusal::Full,
                NoRoom::AddressTaken => ProbeRefusal::Address,
                NoRoom::NetworkFull => ProbeRefusal::Network,
            });
        }
        registered
    }

    fn register(&self, new: NewProbe) -> Result<(ProbeInfo, mpsc::Receiver<ApiMessage>), NoRoom> {
        let NewProbe {
            name,
            token,
            address,
            seen_from,
            version,
        } = new;
        let (outbox, inbox) = mpsc::channel(PROBE_OUTBOX_CAPACITY);

        let (info, replaced) = {
            let mut probes = self.probes();
            if let Some(address) = address {
                if probes.banned.blocks_address(address) {
                    return Err(NoRoom::Banned);
                }
                let limits = self.0.config.public_probes.unwrap_or_default();
                let others = || probes.connected.values().filter_map(|probe| probe.address);
                // The most particular reason first: it is what the probe's
                // operator can do something about.
                if others().any(|other| address_key(other) == address_key(address)) {
                    return Err(NoRoom::AddressTaken);
                }
                let network = network_of(address);
                let neighbours = others().filter(|&other| network_of(other) == network);
                if neighbours.count() >= limits.max_per_network {
                    return Err(NoRoom::NetworkFull);
                }
                if let Some(wide) = ipv6_network(address, 32) {
                    let within = others().filter(|&other| ipv6_network(other, 32) == Some(wide));
                    if within.count() >= limits.max_per_32 {
                        return Err(NoRoom::NetworkFull);
                    }
                }
                if others().count() >= limits.max {
                    return Err(NoRoom::Full);
                }
            }
            let location = match address {
                Some(address) => probes.geoip.locate(address),
                None => name
                    .as_deref()
                    .and_then(|name| probes.locations.get(name))
                    .cloned(),
            };
            let info = ProbeInfo {
                id: new_id(),
                name,
                version,
                public: address.is_some(),
                location,
            };
            let replaced = probes
                .connected
                .values()
                .find(|other| info.name.is_some() && other.info.name == info.name)
                .map(|other| other.info.id.clone());
            if let Some(old_id) = &replaced {
                probes.connected.remove(old_id);
            }
            let probe = ConnectedProbe {
                info: info.clone(),
                token,
                address,
                seen_from,
                declared: Vec::new(),
                outbox,
            };
            probes.connected.insert(info.id.clone(), probe);
            (info, replaced)
        };
        self.0.metrics.probe_connected();
        if let Some(old_id) = replaced {
            self.fail_tests_of(&old_id);
        }
        Ok((info, inbox))
    }

    /// Removes a probe and fails the tests it will now never report on.
    pub fn unregister_probe(&self, probe_id: &str) {
        self.probes().connected.remove(probe_id);
        self.fail_tests_of(probe_id);
    }

    fn fail_tests_of(&self, probe_id: &str) {
        let failed = self
            .storage()
            .fail_probe(probe_id, "the probe disconnected");
        let failed = self.wrote(failed, "failing the tests of a probe that left");
        self.0.metrics.lost(Loss::ProbeDisconnected, failed);
    }

    pub fn probes_info(&self) -> Vec<ProbeInfo> {
        self.probes()
            .connected
            .values()
            .map(|probe| probe.info.clone())
            .collect()
    }

    /// Hands the request to probes chosen at random among those at the
    /// `locations`, or among all of them if no location is given; how many is
    /// explained at [`selection::select`].
    ///
    /// The measurement costs `caller` its [`MeasurementRequest::cost`] for
    /// every chosen probe and is refused as a whole if that breaks a limit;
    /// see [`crate::limits`]. On success, returns what the caller has left
    /// as well.
    ///
    /// A measurement that names a target on the blocklist is refused before
    /// anything else, and costs nothing. One that cannot be stored has been
    /// charged for all the same: that is a failing disk, which is rare
    /// enough not to build a refund for.
    pub fn create_measurement(
        &self,
        caller: &Caller,
        request: MeasurementRequest,
        limit: Option<u16>,
        locations: &[LocationFilter],
    ) -> Result<(MeasurementCreated, Quota), CreateError> {
        self.create_screened(caller, request, limit, locations, Screening::Clear)
    }

    /// [`AppState::create_measurement`], after [`AppState::screen`] has
    /// looked into where the request's name leads.
    pub async fn create(
        &self,
        caller: &Caller,
        request: MeasurementRequest,
        limit: Option<u16>,
        locations: &[LocationFilter],
    ) -> Result<(MeasurementCreated, Quota), CreateError> {
        match self.screen(&request).await {
            Ok(screening) => self.create_screened(caller, request, limit, locations, screening),
            Err(blocked) => {
                let error = CreateError::Blocked(blocked);
                self.0.metrics.refused(&error);
                Err(error)
            }
        }
    }

    fn create_screened(
        &self,
        caller: &Caller,
        request: MeasurementRequest,
        limit: Option<u16>,
        locations: &[LocationFilter],
        screening: Screening,
    ) -> Result<(MeasurementCreated, Quota), CreateError> {
        let kind = request.kind();
        let created = self.try_create(caller, request, limit, locations, screening);
        match &created {
            Ok((created, _quota)) => {
                let tests = u64::from(created.probes_count);
                self.0.metrics.created(kind, tests);
            }
            Err(error) => self.0.metrics.refused(error),
        }
        created
    }

    fn try_create(
        &self,
        caller: &Caller,
        request: MeasurementRequest,
        limit: Option<u16>,
        locations: &[LocationFilter],
        screening: Screening,
    ) -> Result<(MeasurementCreated, Quota), CreateError> {
        if let Some(blocked) = self.blocked(&request) {
            return Err(CreateError::Blocked(blocked));
        }

        let chosen: Vec<(ProbeInfo, mpsc::Sender<ApiMessage>)> = {
            let probes = self.probes();
            // A probe is not asked to measure itself; see
            // [`ConnectedProbe::seen_from`]. Where a name leads there, the
            // probe refuses or its result is not kept; see
            // [`AppState::take_report`].
            let destination = request
                .destination()
                .and_then(|host| host.parse::<IpAddr>().ok())
                .map(|address| address.to_canonical());
            let may_run = |probe: &&ConnectedProbe| {
                (screening == Screening::Clear || !probe.info.public)
                    && destination.is_none_or(|destination| {
                        probe.seen_from != Some(destination)
                            && !probe.declared.contains(&destination)
                    })
            };
            let connected: Vec<&ConnectedProbe> =
                probes.connected.values().filter(may_run).collect();
            let places: Vec<_> = connected
                .iter()
                .map(|probe| Candidate {
                    location: probe.info.location.as_ref(),
                    own: !probe.info.public,
                })
                .collect();
            selection::select(&places, limit, locations)
                .into_iter()
                .map(|index| connected[index])
                .map(|probe| (probe.info.clone(), probe.outbox.clone()))
                .collect()
        };
        if chosen.is_empty() {
            return Err(CreateError::NoProbes);
        }

        // Charged for the probes that were found, not for those asked for.
        let tests = chosen.len() as u32;
        let cost = Cost {
            caller: tests * request.cost(),
            target: tests,
        };
        let quota = self
            .limiter()
            .admit(caller, &request.aim(), cost, Instant::now().into_std())
            .map_err(CreateError::Refused)?;

        let id = new_id();
        let probes: Vec<ProbeInfo> = chosen.iter().map(|(info, _)| info.clone()).collect();
        let now = self.0.clock.now();
        let new = NewMeasurement {
            id: &id,
            request: &request,
            probes: &probes,
            created_at: now,
            expires_at: now + self.0.config.retention.as_secs(),
        };
        // Stored before it is dispatched, so even an immediate report finds it.
        let inserted = self.storage().insert(&new, self.0.config.max_stored_tests);
        if let Err(error) = inserted {
            error!(%error, "a measurement could not be stored");
            self.0.storage_failing.store(true, Ordering::Relaxed);
            return Err(CreateError::Unavailable);
        }
        self.0.storage_failing.store(false, Ordering::Relaxed);

        for (info, outbox) in &chosen {
            let message = ApiMessage::Measure {
                measurement_id: id.clone(),
                request: request.clone(),
            };
            if outbox.try_send(message).is_err() {
                self.record_report(&info.id, &id, failed("the probe is overloaded"));
            }
        }

        let state = self.clone();
        let measurement_id = id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(state.0.config.test_timeout).await;
            state.fail_unfinished(&measurement_id);
        });

        let created = MeasurementCreated {
            id,
            probes_count: chosen.len() as u16,
        };
        Ok((created, quota))
    }

    /// Takes in what `probe`, which connects from `address`, reports on a
    /// test: [`AppState::record_report`], after the result is made fit to
    /// be read by anyone.
    ///
    /// What would say where the probe is, is left out; see
    /// [`redact::own_network`]. And a probe without a token that measured
    /// an address on the blocklist has its test failed: it is not told
    /// those addresses, and [`AppState::screen`] can miss a name that leads
    /// somewhere else where the probe is. The traffic has been sent by
    /// then. What can still be done is to not hand out the result, and to
    /// say so in the log.
    ///
    /// The same goes for any probe that measured the address it connects
    /// from, or one it said is its own, which a name can lead to as well:
    /// what answers there may be meant for that machine alone.
    pub(crate) fn take_report(
        &self,
        probe: &ProbeInfo,
        address: IpAddr,
        measurement_id: &str,
        mut state: TestState,
    ) -> bool {
        if let TestState::Finished { result } = &mut state {
            let measured = result.measured_address();
            let place = place_of(address);
            let declared = match self.probes().connected.get(&probe.id) {
                Some(connected) => connected.declared.clone(),
                None => Vec::new(),
            };
            let own = measured
                .map(|measured| measured.to_canonical())
                .is_some_and(|measured| place == Some(measured) || declared.contains(&measured));
            let measured = measured.filter(|_| probe.public);
            if own {
                warn!(
                    probe = %probe.id,
                    measurement = measurement_id,
                    "a probe measured an address of its own: its result is not kept"
                );
                state = failed(OWN_ADDRESS);
            } else if measured
                .is_some_and(|measured| self.0.blocklist.borrow().blocks_address(measured))
            {
                warn!(
                    probe = %probe.id,
                    measurement = measurement_id,
                    "a probe without a token measured an address on the blocklist: the name \
                     leads there for the probe, and did not for the API"
                );
                state = failed(BLOCKED_ADDRESS);
            } else {
                redact::own_network(result, address);
                for address in declared {
                    redact::own_network(result, address);
                }
                // Only a ping can be asked for a TTL, and what was asked
                // for is not the probe's to say.
                if matches!(result, MeasurementResult::Ping(_)) {
                    let asked = self.storage().request_of(measurement_id);
                    let asked = stored(asked, "reading what a measurement asked for");
                    if let Some(asked) = asked {
                        redact::own_gateway(result, &asked);
                    }
                }
            }
        }
        self.record_report(&probe.id, measurement_id, state)
    }

    /// Stores a probe's final word on a test. Returns `false`, changing
    /// nothing, unless that probe was asked to run the measurement and has not
    /// reported on it yet.
    ///
    /// A result of another kind of measurement than the one that was asked
    /// for is not stored: the test is failed instead. A probe is not
    /// trusted to answer what it was asked, least of all one that anybody
    /// can run.
    pub fn record_report(&self, probe_id: &str, measurement_id: &str, state: TestState) -> bool {
        let state = match state {
            TestState::Finished { result } => {
                let asked = self.storage().request_of(measurement_id);
                let asked = stored(asked, "reading what a measurement asked for");
                match asked.and_then(|asked| Some((result.mismatch(&asked)?, asked))) {
                    Some((mismatch, asked)) => {
                        warn!(
                            probe = probe_id,
                            measurement = measurement_id,
                            asked = asked.kind(),
                            answered = result.kind(),
                            "a probe did not answer what it was asked: {mismatch}"
                        );
                        self.0.metrics.probe_refused(ProbeRefusal::WrongResult);
                        failed(&mismatch.to_string())
                    }
                    None => TestState::Finished { result },
                }
            }
            other => other,
        };
        let recorded = self.storage().record(measurement_id, probe_id, &state);
        let recorded = self.wrote(recorded, "storing a report");
        if recorded {
            self.0.metrics.reported(&state);
        }
        recorded
    }

    /// The measurement and what its probes have reported so far, or `None`
    /// if there is none with that ID, or no longer.
    ///
    /// What time has settled is read as settled, whether or not the
    /// storage could be told: a measurement past its retention is gone, and
    /// a test past its time has timed out. Otherwise a disk that fills up
    /// would leave measurements in progress for ever.
    pub fn measurement(&self, id: &str) -> Result<Option<Measurement>, Unavailable> {
        if !is_measurement_id(id) {
            return Ok(None);
        }
        let now = self.0.clock.now();
        let read = {
            let storage = self.storage();
            storage.measurement(id, now).and_then(|found| {
                let Some(mut measurement) = found else {
                    return Ok(None);
                };
                if measurement.status == MeasurementStatus::InProgress {
                    let created_at = storage.created_at(id)?.unwrap_or(now);
                    let waited = Duration::from_secs(now.saturating_sub(created_at));
                    if waited > self.0.config.test_timeout + OVERDUE_GRACE {
                        give_up(&mut measurement);
                    }
                }
                Ok(Some(measurement))
            })
        };
        read.map_err(|error| {
            error!(%error, measurement = id, "a measurement could not be read");
            Unavailable
        })
    }

    fn fail_unfinished(&self, measurement_id: &str) {
        let failed = self.storage().fail_measurement(measurement_id, TIMED_OUT);
        let failed = self.wrote(failed, "failing the tests of a measurement that timed out");
        self.0.metrics.lost(Loss::TimedOut, failed);
    }

    fn probes(&self) -> MutexGuard<'_, Probes> {
        lock(&self.0.probes)
    }

    #[cfg(test)]
    pub(crate) fn break_storage(&self) {
        self.storage().break_for_test();
    }

    /// Makes the storage refuse writes, as a full disk does, or take them
    /// again.
    #[cfg(test)]
    pub(crate) fn fill_disk(&self, full: bool) {
        self.storage().refuse_writes_for_test(full);
    }

    fn storage(&self) -> MutexGuard<'_, Storage> {
        lock(&self.0.storage)
    }

    fn limiter(&self) -> MutexGuard<'_, Limiter> {
        lock(&self.0.limiter)
    }
}

/// Locks without propagating poison: every critical section here leaves the
/// map consistent even if it panics part-way.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The value storage returned, or nothing of its kind if storage failed.
/// For the work that goes on behind a caller's back, where there is nobody
/// to tell: the failure is logged and the API carries on.
fn stored<T: Default>(result: Result<T, StorageError>, doing: &str) -> T {
    result.unwrap_or_else(|error| {
        error!(%error, "storage failed while {doing}");
        T::default()
    })
}

/// Measurement IDs double as the capability to read a result, so they must
/// not be guessable.
fn new_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Whether `id` is written like the IDs the API hands out. Nothing else is
/// looked up or logged as one: an ID arrives from a caller or a probe, who
/// may write anything in its place.
pub(crate) fn is_measurement_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Ends the tests of `measurement` that are still in progress, as timed
/// out.
fn give_up(measurement: &mut Measurement) {
    for report in &mut measurement.results {
        if report.state == TestState::InProgress {
            report.state = failed(TIMED_OUT);
        }
    }
    measurement.status = MeasurementStatus::Finished;
}

fn failed(error: &str) -> TestState {
    TestState::Failed {
        error: error.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use pingbb_proto::ping::{PingOptions, PingResult, PingStats};

    use super::*;
    use crate::storage::testing::TempFile;

    fn request() -> MeasurementRequest {
        MeasurementRequest::Ping(PingOptions::new("ping.bb"))
    }

    fn caller() -> Caller {
        Caller::Client("tests".to_owned())
    }

    /// Creates the measurement of [`request`] as [`caller`].
    fn create(
        state: &AppState,
        limit: Option<u16>,
        locations: &[LocationFilter],
    ) -> Option<MeasurementCreated> {
        state
            .create_measurement(&caller(), request(), limit, locations)
            .ok()
            .map(|(created, _quota)| created)
    }

    fn read(state: &AppState, id: &str) -> Option<Measurement> {
        state.measurement(id).unwrap()
    }

    fn finished() -> TestState {
        TestState::Finished {
            result: MeasurementResult::Ping(PingResult {
                target: "ping.bb".into(),
                resolved_address: "192.0.2.1".parse().unwrap(),
                packets: Vec::new(),
                stats: PingStats::from_packets(&[]),
            }),
        }
    }

    #[tokio::test]
    async fn without_probes_no_measurement_is_created() {
        let state = AppState::new(Config::default(), Auth::Disabled);

        assert_eq!(create(&state, Some(1), &[]), None);
    }

    #[tokio::test]
    async fn a_measurement_reaches_the_probe_and_finishes_with_its_report() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, mut inbox) = state.register_probe(None, "0.1.0".into());

        let created = create(&state, Some(1), &[]).unwrap();

        assert_eq!(created.probes_count, 1);
        assert_eq!(
            inbox.recv().await,
            Some(ApiMessage::Measure {
                measurement_id: created.id.clone(),
                request: request(),
            })
        );
        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::InProgress);

        assert!(state.record_report(&probe.id, &created.id, finished()));

        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::Finished);
        assert_eq!(measurement.results[0].probe, probe);
        assert_eq!(measurement.results[0].state, finished());
    }

    #[tokio::test]
    async fn the_limit_caps_how_many_probes_are_asked() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let _probes: Vec<_> = (0..5)
            .map(|_| state.register_probe(None, "0.1.0".into()))
            .collect();

        let created = create(&state, Some(3), &[]).unwrap();
        assert_eq!(created.probes_count, 3);

        let created = create(&state, Some(50), &[]).unwrap();
        assert_eq!(created.probes_count, 5);
    }

    #[tokio::test]
    async fn only_the_asked_probe_can_report_and_only_once() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let created = create(&state, Some(1), &[]).unwrap();
        // Connects afterwards, so it was not asked.
        let (stranger, _stranger_inbox) = state.register_probe(None, "0.1.0".into());

        assert!(!state.record_report(&stranger.id, &created.id, finished()));
        assert!(!state.record_report(&probe.id, "no-such-measurement", finished()));
        assert!(!state.record_report(&probe.id, &created.id, TestState::InProgress));
        assert!(state.record_report(&probe.id, &created.id, finished()));
        assert!(!state.record_report(&probe.id, &created.id, failed("again")));

        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.results[0].state, finished());
    }

    #[tokio::test]
    async fn a_disconnect_fails_the_probes_unfinished_tests() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let created = create(&state, Some(1), &[]).unwrap();

        state.unregister_probe(&probe.id);

        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::Finished);
        assert_eq!(
            measurement.results[0].state,
            failed("the probe disconnected")
        );
        assert!(state.probes_info().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_probe_times_out() {
        let config = Config::default();
        let timeout = config.test_timeout;
        let state = AppState::new(config, Auth::Disabled);
        let (_probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let created = create(&state, Some(1), &[]).unwrap();

        tokio::time::sleep(timeout + Duration::from_secs(1)).await;

        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(
            measurement.results[0].state,
            failed("timed out waiting for the probe")
        );
    }

    #[tokio::test]
    async fn a_probe_that_stopped_reading_is_reported_as_overloaded() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (_probe, _inbox) = state.register_probe(None, "0.1.0".into());

        let ids: Vec<String> = (0..=PROBE_OUTBOX_CAPACITY)
            .map(|_| create(&state, Some(1), &[]).unwrap().id)
            .collect();

        let last = read(&state, ids.last().unwrap()).unwrap();
        assert_eq!(last.results[0].state, failed("the probe is overloaded"));
        let first = read(&state, &ids[0]).unwrap();
        assert_eq!(first.results[0].state, TestState::InProgress);
    }

    fn locations() -> ProbeLocations {
        ProbeLocations::parse(
            r#"{
                "tokyo-1": { "country": "JP", "city": "Tokyo" },
                "tokyo-2": { "country": "JP", "city": "Tokyo" },
                "frankfurt-1": { "country": "DE", "city": "Frankfurt" }
            }"#,
        )
        .unwrap()
    }

    fn in_country(country: &str) -> LocationFilter {
        LocationFilter {
            country: Some(country.to_owned()),
            ..LocationFilter::default()
        }
    }

    #[tokio::test]
    async fn a_probe_gets_the_location_declared_for_its_name() {
        let state = AppState::with_locations(Config::default(), Auth::Disabled, locations());

        let (tokyo, _inbox) = state.register_probe(Some("tokyo-1".into()), "0.1.0".into());
        let (unlisted, _inbox) = state.register_probe(Some("osaka-1".into()), "0.1.0".into());
        let (unnamed, _inbox) = state.register_probe(None, "0.1.0".into());

        let location = tokyo.location.unwrap();
        assert_eq!(location.country, "JP");
        assert_eq!(location.city.as_deref(), Some("Tokyo"));
        assert_eq!(unlisted.location, None);
        assert_eq!(unnamed.location, None);
    }

    #[tokio::test]
    async fn a_measurement_goes_to_probes_at_the_requested_location() {
        let state = AppState::with_locations(Config::default(), Auth::Disabled, locations());
        let _inboxes: Vec<_> = ["tokyo-1", "tokyo-2", "frankfurt-1"]
            .into_iter()
            .map(|name| state.register_probe(Some(name.into()), "0.1.0".into()))
            .collect();
        let (_unlisted, _inbox) = state.register_probe(None, "0.1.0".into());

        let created = create(&state, Some(10), &[in_country("JP")]).unwrap();

        assert_eq!(created.probes_count, 2);
        let measurement = read(&state, &created.id).unwrap();
        for report in &measurement.results {
            let name = report.probe.name.as_deref().unwrap();
            assert!(name.starts_with("tokyo-"), "{name}");
            assert_eq!(report.probe.location.as_ref().unwrap().country, "JP");
        }

        // Nobody is where the measurement asks for probes.
        assert_eq!(create(&state, None, &[in_country("BR")]), None);
    }

    #[tokio::test]
    async fn the_oldest_measurements_make_room_when_too_many_tests_are_stored() {
        let config = Config {
            max_stored_tests: 4,
            ..Config::default()
        };
        let state = AppState::new(config, Auth::Disabled);
        let _probes: Vec<_> = (0..2)
            .map(|_| state.register_probe(None, "0.1.0".into()))
            .collect();

        // Two tests each, so only the last two measurements fit.
        let ids: Vec<String> = (0..3)
            .map(|_| create(&state, Some(2), &[]).unwrap().id)
            .collect();

        assert_eq!(read(&state, &ids[0]), None);
        assert!(read(&state, &ids[1]).is_some());
        assert!(read(&state, &ids[2]).is_some());

        // A report for the forgotten one is ignored like any stray report.
        let probe = state.probes_info().remove(0);
        assert!(!state.record_report(&probe.id, &ids[0], finished()));
    }

    #[tokio::test]
    async fn the_oldest_measurements_make_room_when_results_take_too_much() {
        let config = Config {
            max_stored_bytes: 3000,
            ..Config::default()
        };
        let state = AppState::new(config, Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let report = |bytes: usize| TestState::Failed {
            error: "x".repeat(bytes),
        };

        // Three measurements fit while nothing is reported.
        let ids: Vec<String> = (0..3)
            .map(|_| create(&state, None, &[]).unwrap().id)
            .collect();
        let empty = state.stored_bytes();
        assert!((300..1500).contains(&empty), "{empty}");
        assert!(ids.iter().all(|id| read(&state, id).is_some()));

        // The second and the last get results that fit together.
        assert!(state.record_report(&probe.id, &ids[1], report(1000)));
        assert!(state.record_report(&probe.id, &ids[2], report(1000)));
        // A failure is seven bytes longer than its message is, next to the
        // test in progress it takes the place of.
        assert_eq!(state.stored_bytes(), empty + 2 * (1000 + 7));
        assert!(ids.iter().all(|id| read(&state, id).is_some()));

        // The first gets one that does not: the oldest go until it does,
        // and the oldest is the one it was for.
        assert!(state.record_report(&probe.id, &ids[0], report(1000)));
        assert_eq!(read(&state, &ids[0]), None);
        assert!(read(&state, &ids[1]).is_some() && read(&state, &ids[2]).is_some());
        assert!(state.stored_bytes() <= 3000);

        // A new measurement stays, whatever it pushes out.
        let newest = create(&state, None, &[]).unwrap().id;
        assert!(state.record_report(&probe.id, &newest, report(2900)));
        assert_eq!((read(&state, &ids[1]), read(&state, &ids[2])), (None, None));
        assert!(read(&state, &newest).is_some());
        // Even when it alone is more than there is room for.
        assert!(state.stored_bytes() > 2900);
        let text = state.metrics_text();
        assert!(text.contains("\npingbb_stored_measurements 1\n"), "{text}");
        assert!(text.contains("\npingbb_stored_tests 1\n"), "{text}");
    }

    #[tokio::test]
    async fn a_result_with_more_in_it_than_was_asked_for_is_not_stored() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let ask = |request: serde_json::Value| {
            let request = serde_json::from_value(request).unwrap();
            let created = state.create_measurement(&caller(), request, None, &[]);
            created.unwrap().0.id
        };
        let answer = |id: &str, result: serde_json::Value| {
            let result = serde_json::from_value(result).unwrap();
            assert!(state.record_report(&probe.id, id, TestState::Finished { result }));
            read(&state, id).unwrap().results.remove(0).state
        };
        let too_much = TestState::Failed {
            error: "the probe answered with more than the measurement asked for".to_owned(),
        };
        let reply = serde_json::json!({ "status": "reply", "rttMs": 1.0 });
        let stats = serde_json::json!({
            "sent": 1, "received": 1, "lossPercent": 0.0,
            "rtt": { "minMs": 1.0, "avgMs": 1.0, "maxMs": 1.0, "mdevMs": 0.0 },
        });

        // A ping of two packets, answered with two and with three.
        let ping = |packets: usize| {
            let packet = |seq: usize| serde_json::json!({ "seq": seq, "status": "reply", "rttMs": 1.0, "ttl": 64, "bytes": 64 });
            serde_json::json!({
                "type": "ping", "target": "ping.bb", "resolvedAddress": "192.0.2.1",
                "packets": (0..packets).map(packet).collect::<Vec<_>>(), "stats": stats,
            })
        };
        let asked = serde_json::json!({ "type": "ping", "target": "ping.bb", "packets": 2 });
        let stored = answer(&ask(asked.clone()), ping(2));
        assert!(matches!(stored, TestState::Finished { .. }), "{stored:?}");
        assert_eq!(answer(&ask(asked), ping(3)), too_much);

        // A traceroute of at most three hops and two packets to each.
        let trace = |hops: usize, queries: usize| {
            let hop = |ttl: usize| serde_json::json!({ "ttl": ttl + 1, "probes": vec![reply.clone(); queries] });
            serde_json::json!({
                "type": "traceroute", "target": "ping.bb", "resolvedAddress": "192.0.2.1",
                "reached": false, "hops": (0..hops).map(hop).collect::<Vec<_>>(),
            })
        };
        let asked = serde_json::json!({
            "type": "traceroute", "target": "ping.bb", "maxHops": 3, "queries": 2,
        });
        let stored = answer(&ask(asked.clone()), trace(3, 2));
        assert!(matches!(stored, TestState::Finished { .. }), "{stored:?}");
        assert_eq!(answer(&ask(asked.clone()), trace(4, 2)), too_much);
        assert_eq!(answer(&ask(asked), trace(3, 3)), too_much);

        // An MTR of at most two hops and two rounds.
        let mtr = |hops: usize, rounds: usize| {
            let hop = |ttl: usize| {
                serde_json::json!({
                    "ttl": ttl + 1, "hosts": [], "stats": stats, "rttsMs": vec![1.0; rounds],
                })
            };
            serde_json::json!({
                "type": "mtr", "target": "ping.bb", "resolvedAddress": "192.0.2.1",
                "reached": false, "hops": (0..hops).map(hop).collect::<Vec<_>>(),
            })
        };
        let asked =
            serde_json::json!({ "type": "mtr", "target": "ping.bb", "maxHops": 2, "packets": 2 });
        let stored = answer(&ask(asked.clone()), mtr(2, 2));
        assert!(matches!(stored, TestState::Finished { .. }), "{stored:?}");
        assert_eq!(answer(&ask(asked.clone()), mtr(3, 2)), too_much);
        assert_eq!(answer(&ask(asked), mtr(2, 3)), too_much);

        let text = state.metrics_text();
        assert!(
            text.contains("pingbb_probes_refused_total{reason=\"wrong_result\"} 5"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_measurement_larger_than_the_store_is_still_kept() {
        let config = Config {
            max_stored_tests: 1,
            ..Config::default()
        };
        let state = AppState::new(config, Auth::Disabled);
        let _probes: Vec<_> = (0..3)
            .map(|_| state.register_probe(None, "0.1.0".into()))
            .collect();

        let created = create(&state, Some(3), &[]).unwrap();

        assert!(read(&state, &created.id).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn measurements_are_forgotten_after_their_retention() {
        let config = Config::default();
        let retention = config.retention;
        let state = AppState::new(config, Auth::Disabled);
        state.spawn_sweeper();
        let (_probe, _inbox) = state.register_probe(None, "0.1.0".into());

        let old = create(&state, Some(1), &[]).unwrap();
        tokio::time::sleep(retention / 2).await;
        let young = create(&state, Some(1), &[]).unwrap();
        tokio::time::sleep(retention / 2 + SWEEP_INTERVAL).await;

        assert_eq!(read(&state, &old.id), None);
        assert!(read(&state, &young.id).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_storage_that_takes_no_writes_is_not_healthy_and_time_still_passes() {
        let config = Config::default();
        let (timeout, retention) = (config.test_timeout, config.retention);
        let state = AppState::new(config, Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let created = create(&state, Some(1), &[]).unwrap();
        assert!(state.healthy());

        // The disk fills up. Nothing has been written since, so nothing
        // has failed yet.
        state.fill_disk(true);
        assert!(state.healthy());
        assert_eq!(create(&state, Some(1), &[]), None);
        assert!(!state.healthy());
        let text = state.metrics_text();
        assert!(text.contains("\npingbb_storage_up 0\n"), "{text}");

        // The probe's report is lost, and that the test timed out cannot be
        // written down either. It is read as timed out all the same.
        assert!(!state.record_report(&probe.id, &created.id, finished()));
        tokio::time::sleep(timeout + Duration::from_secs(1)).await;
        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::InProgress);
        tokio::time::sleep(OVERDUE_GRACE).await;
        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::Finished);
        assert_eq!(measurement.results[0].state, failed(TIMED_OUT));

        // Sweeping forgets nothing and finds the storage as it was.
        state.sweep();
        assert!(!state.healthy());
        tokio::time::sleep(retention).await;
        state.sweep();
        assert_eq!(read(&state, &created.id), None);
        assert_eq!(state.stored(), (1, 1, 0));

        // There is room again: the next sweep finds out, and catches up.
        state.fill_disk(false);
        assert!(!state.healthy());
        state.sweep();
        assert!(state.healthy());
        state.sweep();
        assert_eq!(state.stored(), (0, 0, 0));
        assert!(create(&state, Some(1), &[]).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_is_refused_past_its_limit_and_let_in_again_later() {
        let config = Config {
            limits: Limits {
                client: pingbb_proto::rate::Rate::per_hour(2),
                ..Limits::default()
            },
            ..Config::default()
        };
        let state = AppState::new(config, Auth::Disabled);
        let (_probe, mut inbox) = state.register_probe(None, "0.1.0".into());

        assert!(create(&state, Some(1), &[]).is_some());
        assert!(create(&state, Some(1), &[]).is_some());
        let refused = state.create_measurement(&caller(), request(), Some(1), &[]);
        assert!(matches!(
            refused,
            Err(CreateError::Refused(Refusal::Caller { .. }))
        ));
        assert_eq!(state.quota(&caller()).remaining, 0);

        // The refused measurement never reached the probe.
        assert!(inbox.recv().await.is_some());
        assert!(inbox.recv().await.is_some());
        assert!(inbox.try_recv().is_err());

        tokio::time::sleep(Duration::from_secs(30 * 60)).await;
        assert_eq!(state.quota(&caller()).remaining, 1);
        assert!(create(&state, Some(1), &[]).is_some());
    }

    /// Opens the database in `file` the way the API does when it starts.
    fn open(file: &TempFile, config: Config) -> AppState {
        let storage = Storage::open(&file.0, unix_now()).unwrap();
        AppState::with_storage(config, Auth::Disabled, ProbeLocations::default(), storage)
    }

    #[tokio::test]
    async fn measurements_in_a_database_file_outlast_a_restart() {
        let file = TempFile::new("state-measurements");
        let (reported, unreported) = {
            let state = open(&file, Config::default());
            let (probe, _inbox) = state.register_probe(Some("tokyo-1".into()), "0.1.0".into());
            let reported = create(&state, Some(1), &[]).unwrap();
            assert!(state.record_report(&probe.id, &reported.id, finished()));
            let unreported = create(&state, Some(1), &[]).unwrap();
            assert_eq!(state.stored(), (2, 2, 0));
            (reported, unreported)
        };

        let state = open(&file, Config::default());

        assert_eq!(state.stored(), (2, 2, 1));
        let measurement = read(&state, &reported.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::Finished);
        assert_eq!(measurement.request, request());
        assert_eq!(measurement.results[0].state, finished());
        assert_eq!(
            measurement.results[0].probe.name.as_deref(),
            Some("tokyo-1")
        );
        // The probe of this one never got to report, and now cannot.
        let measurement = read(&state, &unreported.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::Finished);
        assert_eq!(
            measurement.results[0].state,
            failed("the API restarted before the probe reported")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn used_allowances_in_a_database_file_outlast_a_restart() {
        let file = TempFile::new("state-allowances");
        let config = || Config {
            limits: Limits {
                client: pingbb_proto::rate::Rate::per_hour(10),
                ..Limits::default()
            },
            ..Config::default()
        };
        {
            let state = open(&file, config());
            let (_probe, _inbox) = state.register_probe(None, "0.1.0".into());
            for _ in 0..4 {
                create(&state, Some(1), &[]).unwrap();
            }
            // Saved as it stands twelve minutes on: two tests are back.
            tokio::time::sleep(Duration::from_secs(12 * 60)).await;
            state.save_allowances();
            assert_eq!(state.quota(&caller()).remaining, 8);
        }

        let state = open(&file, config());

        assert_eq!(state.quota(&caller()).remaining, 8);
        assert_eq!(state.quota(&Caller::Client("other".into())).remaining, 10);
    }

    /// An API that takes probes from anyone, within `limits`.
    fn open_to_probes(limits: PublicProbes) -> AppState {
        let config = Config {
            public_probes: Some(limits),
            ..Config::default()
        };
        let state = AppState::new(config, Auth::Tokens(TokenSet::default()));
        state.set_geoip(crate::geoip::testing::two_cities());
        state
    }

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    /// Connects a probe without a token from `address`.
    fn stranger(
        state: &AppState,
        address: &str,
    ) -> Result<(ProbeInfo, mpsc::Receiver<ApiMessage>), NoRoom> {
        state.register_public_probe(ip(address), "0.1.0".into())
    }

    #[tokio::test]
    async fn a_probe_without_a_token_is_where_its_address_is_and_says_nothing_else() {
        let state = open_to_probes(PublicProbes::default());

        let (tokyo, _inbox) = stranger(&state, "198.51.100.7").unwrap();
        let (frankfurt, _inbox2) = stranger(&state, "2001:db8:1::5").unwrap();
        let (nowhere, _inbox3) = stranger(&state, "203.0.113.9").unwrap();

        assert!(tokyo.public);
        assert_eq!(tokyo.name, None);
        let location = tokyo.location.unwrap();
        assert_eq!(
            (location.country.as_str(), location.asn),
            ("JP", Some(64500))
        );
        assert_eq!(location.city.as_deref(), Some("Tokyo"));
        assert_eq!(frankfurt.location.unwrap().country, "DE");
        // An address the databases do not know is a probe all the same.
        assert!(nowhere.public);
        assert_eq!(nowhere.location, None);
        assert_eq!((state.probe_count(), state.public_probe_count()), (3, 3));

        // The address is in none of what the API tells about a probe.
        let told = serde_json::to_string(&state.probes_info()).unwrap();
        assert!(
            !told.contains("198.51.100.7") && !told.contains("2001:db8:1::5"),
            "{told}"
        );

        // It can be asked for by place like any other probe.
        let japan = LocationFilter {
            country: Some("JP".into()),
            ..LocationFilter::default()
        };
        let created = create(&state, None, &[japan]).unwrap();
        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.results[0].probe.id, tokyo.id);
        assert!(measurement.results[0].probe.public);
    }

    #[tokio::test]
    async fn a_probe_with_a_token_is_not_a_public_one() {
        let state = open_to_probes(PublicProbes::default());
        state.set_locations(locations());

        let (probe, _inbox) = state.register_probe(Some("tokyo-1".into()), "0.1.0".into());

        assert!(!probe.public);
        assert_eq!(state.public_probe_count(), 0);
        let told = serde_json::to_value(&probe).unwrap();
        assert_eq!(told.get("public"), None);
    }

    #[tokio::test]
    async fn one_address_has_one_probe_without_a_token() {
        let state = open_to_probes(PublicProbes::default());
        let (first, _inbox) = stranger(&state, "198.51.100.7").unwrap();

        // The one that is connected stays: two probes behind one address
        // would otherwise push each other out forever.
        assert_eq!(
            stranger(&state, "198.51.100.7").err(),
            Some(NoRoom::AddressTaken)
        );
        assert_eq!(
            stranger(&state, "::ffff:198.51.100.7").err(),
            Some(NoRoom::AddressTaken)
        );
        assert_eq!(state.probes_info()[0].id, first.id);

        // An IPv6 address stands for its /64.
        let (_v6, _inbox2) = stranger(&state, "2001:db8:1:2::5").unwrap();
        assert_eq!(
            stranger(&state, "2001:db8:1:2:ffff::9").err(),
            Some(NoRoom::AddressTaken)
        );

        // Once the first is gone, its address is free again.
        state.unregister_probe(&first.id);
        assert!(stranger(&state, "198.51.100.7").is_ok());
    }

    #[tokio::test]
    async fn an_ipv6_provider_only_has_so_many_probes_without_a_token() {
        let limits = PublicProbes {
            max_per_32: 3,
            ..PublicProbes::default()
        };
        let state = open_to_probes(limits);
        let mut inboxes = Vec::new();
        let mut connect = |address: &str| {
            stranger(&state, address)
                .map(|(_probe, inbox)| inboxes.push(inbox))
                .err()
        };

        // A /32 holds 65,536 of the networks that have four each.
        for site in 1..=3 {
            assert_eq!(connect(&format!("2001:db8:{site}::1")), None);
        }
        assert_eq!(connect("2001:db8:4::1"), Some(NoRoom::NetworkFull));
        assert_eq!(connect("2001:db9:4::1"), None);
        // IPv4 addresses are not handed out like that.
        for network in 1..=4 {
            assert_eq!(connect(&format!("198.{network}.100.1")), None);
        }
    }

    #[tokio::test]
    async fn a_network_and_the_api_only_take_so_many_probes_without_a_token() {
        let limits = PublicProbes {
            max: 4,
            max_per_network: 2,
            ..PublicProbes::default()
        };
        let state = open_to_probes(limits);
        let mut inboxes = Vec::new();
        let mut connect = |address: &str| {
            stranger(&state, address)
                .map(|(_probe, inbox)| inboxes.push(inbox))
                .err()
        };

        assert_eq!(connect("198.51.100.1"), None);
        assert_eq!(connect("198.51.100.2"), None);
        // The third from one /24, and from one /48.
        assert_eq!(connect("198.51.100.3"), Some(NoRoom::NetworkFull));
        assert_eq!(connect("2001:db8:1:1::1"), None);
        assert_eq!(connect("2001:db8:1:2::1"), None);
        assert_eq!(connect("2001:db8:1:3::1"), Some(NoRoom::NetworkFull));
        // And the fifth from anywhere.
        assert_eq!(connect("203.0.113.1"), Some(NoRoom::Full));

        // Probes with a token are not counted, and always have room.
        let (named, _inbox) = state.register_probe(Some("tokyo-1".into()), "0.1.0".into());
        assert!(!named.public);
        assert_eq!((state.probe_count(), state.public_probe_count()), (5, 4));
        let text = state.metrics_text();
        assert!(text.contains("pingbb_public_probes_connected 4"), "{text}");
        assert!(
            text.contains("pingbb_probes_refused_total{reason=\"network\"} 2"),
            "{text}"
        );
        assert!(
            text.contains("pingbb_probes_refused_total{reason=\"full\"} 1"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn new_databases_move_the_probes_that_are_located_by_address() {
        let state = open_to_probes(PublicProbes::default());
        state.set_locations(locations());
        let (public, _inbox) = stranger(&state, "198.51.100.7").unwrap();
        let (named, _inbox2) = state.register_probe(Some("tokyo-1".into()), "0.1.0".into());
        let place_of = |id: &str| {
            let probes = state.probes_info();
            let probe = probes.iter().find(|probe| probe.id == id).unwrap();
            probe
                .location
                .as_ref()
                .map(|location| location.country.clone())
        };
        assert_eq!(place_of(&public.id).as_deref(), Some("JP"));
        assert_eq!(place_of(&named.id).as_deref(), Some("JP"));

        // Without databases the public probe is nowhere; the one the
        // operator vouches for stays where the operator says.
        assert_eq!(state.set_geoip(GeoIp::default()), 1);
        assert_eq!(place_of(&public.id), None);
        assert_eq!(place_of(&named.id).as_deref(), Some("JP"));

        // And the operator's file says nothing about a probe it does not name.
        assert_eq!(state.set_geoip(crate::geoip::testing::two_cities()), 1);
        assert!(state.set_locations(ProbeLocations::default()));
        assert_eq!(place_of(&public.id).as_deref(), Some("JP"));
        assert_eq!(place_of(&named.id), None);
        assert_eq!(state.set_geoip(crate::geoip::testing::two_cities()), 0);
    }

    #[tokio::test]
    async fn a_banned_address_has_no_probe() {
        let state = open_to_probes(PublicProbes::default());
        let (bad, mut bad_inbox) = stranger(&state, "198.51.100.7").unwrap();
        let (good, _inbox) = stranger(&state, "203.0.113.9").unwrap();
        let created = create(&state, Some(3), &[]).unwrap();
        // After the measurement, which would otherwise go to this one alone.
        let (named, _inbox2) = state.register_probe(Some("tokyo-1".into()), "0.1.0".into());

        let banned = Blocklist::parse("198.51.100.0/24\n").unwrap();
        assert_eq!(state.set_banned_probes(banned.clone()), Some(1));

        // The probe is gone, its connection is told to end, and the test it
        // owed is failed.
        assert!(state.bans_probe(ip("198.51.100.7")));
        assert!(!state.bans_probe(ip("203.0.113.9")));
        let left: Vec<String> = state
            .probes_info()
            .into_iter()
            .map(|probe| probe.id)
            .collect();
        assert!(left.contains(&good.id) && left.contains(&named.id) && !left.contains(&bad.id));
        assert!(matches!(
            bad_inbox.recv().await,
            Some(ApiMessage::Measure { .. })
        ));
        assert_eq!(bad_inbox.recv().await, None);
        let measurement = read(&state, &created.id).unwrap();
        let failed = measurement
            .results
            .iter()
            .filter(|report| matches!(report.state, TestState::Failed { .. }))
            .count();
        assert_eq!(failed, 1);

        // It does not get back in, and the same list changes nothing.
        assert_eq!(stranger(&state, "198.51.100.8").err(), Some(NoRoom::Banned));
        assert_eq!(state.set_banned_probes(banned), None);
        // Lifting the ban lets it back.
        assert_eq!(state.set_banned_probes(Blocklist::default()), Some(0));
        assert!(stranger(&state, "198.51.100.8").is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_may_only_try_to_connect_a_probe_so_often() {
        let limits = PublicProbes {
            attempts: Rate::per_minute(3),
            ..PublicProbes::default()
        };
        let state = open_to_probes(limits);

        for _ in 0..3 {
            assert_eq!(state.admit_probe_attempt(ip("198.51.100.7")), Ok(()));
        }
        let (rate, wait) = state.admit_probe_attempt(ip("198.51.100.7")).err().unwrap();
        assert_eq!((rate.tests, wait), (3, Duration::from_secs(20)));
        // Another address is counted by itself; an IPv6 address by its /64.
        assert_eq!(state.admit_probe_attempt(ip("198.51.100.8")), Ok(()));
        for host in ["2001:db8::1", "2001:db8::2", "2001:db8::3"] {
            assert_eq!(state.admit_probe_attempt(ip(host)), Ok(()));
        }
        assert!(state.admit_probe_attempt(ip("2001:db8::4")).is_err());

        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(state.admit_probe_attempt(ip("198.51.100.7")), Ok(()));
        let text = state.metrics_text();
        assert!(
            text.contains("pingbb_probes_refused_total{reason=\"attempts\"} 2"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_result_of_another_kind_than_was_asked_for_is_not_stored() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let dns = MeasurementRequest::Dns(pingbb_proto::dns::DnsOptions::new("ping.bb"));
        let (created, _quota) = state.create_measurement(&caller(), dns, None, &[]).unwrap();

        // A ping result for a DNS measurement: the test is over, and failed.
        assert!(state.record_report(&probe.id, &created.id, finished()));

        let measurement = read(&state, &created.id).unwrap();
        let TestState::Failed { error } = &measurement.results[0].state else {
            panic!("the result was stored: {:?}", measurement.results[0].state);
        };
        assert_eq!(
            error,
            "the probe answered with the result of another kind of measurement"
        );
        let text = state.metrics_text();
        assert!(
            text.contains("pingbb_probes_refused_total{reason=\"wrong_result\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("pingbb_tests_reported_total{status=\"failed\"} 1"),
            "{text}"
        );

        // The right kind is stored as before.
        let created = create(&state, None, &[]).unwrap();
        assert!(state.record_report(&probe.id, &created.id, finished()));
        let measurement = read(&state, &created.id).unwrap();
        assert_eq!(measurement.results[0].state, finished());
    }

    #[tokio::test]
    async fn without_a_database_file_nothing_outlasts_the_api() {
        let id = {
            let state = AppState::new(Config::default(), Auth::Disabled);
            let (_probe, _inbox) = state.register_probe(None, "0.1.0".into());
            create(&state, Some(1), &[]).unwrap().id
        };

        let state = AppState::new(Config::default(), Auth::Disabled);

        assert_eq!(read(&state, &id), None);
        assert_eq!(state.stored(), (0, 0, 0));
    }
}
