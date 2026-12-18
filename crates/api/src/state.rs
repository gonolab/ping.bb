//! Everything the API remembers: the connected probes, recent measurements
//! and what callers have used of their allowances.
//!
//! Measurements and allowances are kept in [`Storage`], which outlasts a
//! restart if it is given a file. The probes are connections, and those are
//! made anew. None of it can be shared between several API instances.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use axum::http::HeaderName;

use pingbb_proto::blocklist::Blocklist;
use pingbb_proto::location::LocationFilter;
use pingbb_proto::measurement::{
    Measurement, MeasurementCreated, MeasurementRequest, ProbeInfo, TestState,
};
use pingbb_proto::wire::ApiMessage;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::auth::{Auth, ProxySecret, Role, TokenDigest, TokenSet};
use crate::limits::{Caller, Cost, Limiter, Limits, Quota, Refusal};
use crate::locations::ProbeLocations;
use crate::metrics::{Gauges, Loss, Metrics};
use crate::selection;
use crate::storage::{NewMeasurement, Storage, StorageError, unix_now};
use crate::web::{Contact, Pages, PublicUrl};

/// Requests that may wait for one probe's connection. A probe that falls this
/// far behind is not given more work.
const PROBE_OUTBOX_CAPACITY: usize = 32;

const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Config {
    /// How long a probe may take to report before its test is failed. Must
    /// exceed the longest measurement the options allow.
    pub test_timeout: Duration,
    /// How long a measurement stays readable after it was created.
    pub retention: Duration,
    /// How many tests are kept at most, over all measurements together.
    /// Past this the oldest measurements are forgotten before their
    /// retention is over, which bounds the room results can take.
    pub max_stored_tests: usize,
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
    /// Where people reach this service's pages. Probes are told, so that
    /// the requests they send lead back to the abuse page.
    pub public_url: Option<PublicUrl>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            test_timeout: Duration::from_secs(60),
            retention: Duration::from_secs(60 * 60),
            max_stored_tests: 50_000,
            limits: Limits::default(),
            anonymous: false,
            client_ip_header: None,
            proxy_secret: None,
            contact: None,
            public_url: None,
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
    limiter: Mutex<Limiter>,
    /// A channel so that the probes' connections hear of a new list.
    blocklist: watch::Sender<Arc<Blocklist>>,
    metrics: Metrics,
}

/// The probes that are connected, and where the operator says probes are.
/// Under one lock, so that a probe that connects while the locations change
/// cannot end up with the place it had before.
#[derive(Default)]
struct Probes {
    connected: HashMap<String, ConnectedProbe>,
    locations: ProbeLocations,
}

struct ConnectedProbe {
    info: ProbeInfo,
    /// The token the probe presented, if the API asks for tokens.
    token: Option<TokenDigest>,
    outbox: mpsc::Sender<ApiMessage>,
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
        storage: Storage,
    ) -> Self {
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
        Self(Arc::new(Inner {
            pages: Pages::new(&config),
            config,
            auth: RwLock::new(Arc::new(auth)),
            clock,
            probes: Mutex::new(Probes {
                connected: HashMap::new(),
                locations,
            }),
            storage: Mutex::new(storage),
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
        for probe in probes.connected.values_mut() {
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
                let expired = state.storage().expire(state.0.clock.now());
                stored(expired, "forgetting old measurements");
                state.limiter().sweep(Instant::now().into_std());
                state.save_allowances();
            }
        });
    }

    /// Writes what callers have used of their allowances to storage, so
    /// that a restart does not hand everybody a full one. Done every minute
    /// by the sweeper, and to be done once more when the API stops.
    pub fn save_allowances(&self) {
        let snapshot = self.limiter().snapshot(Instant::now().into_std());
        let saved = self
            .storage()
            .save_allowances(&snapshot, self.0.clock.now());
        stored(saved, "saving the allowances");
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

    /// Whether the API can do its work: whether it can read its storage.
    /// Having no probe is not a fault of the API, and is reported next to
    /// this, not as this.
    pub fn healthy(&self) -> bool {
        self.storage().measurements().is_ok()
    }

    /// How many probes are connected.
    pub fn probe_count(&self) -> usize {
        self.probes().connected.len()
    }

    /// What the API counts about itself, as text for Prometheus.
    pub fn metrics_text(&self) -> String {
        let (stored_measurements, stored_tests, storage_up) = {
            let storage = self.storage();
            let measurements = storage.measurements();
            let up = measurements.is_ok();
            (measurements.unwrap_or_default(), storage.tests(), up)
        };
        self.0.metrics.render(&Gauges {
            started_at: self.0.clock.started_at,
            probes_connected: self.probe_count(),
            stored_measurements,
            stored_tests,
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
        self.register_probe_with_token(name, None, version)
    }

    /// [`AppState::register_probe`], for a probe that presented `token`.
    pub(crate) fn register_probe_with_token(
        &self,
        name: Option<String>,
        token: Option<TokenDigest>,
        version: String,
    ) -> (ProbeInfo, mpsc::Receiver<ApiMessage>) {
        let (outbox, inbox) = mpsc::channel(PROBE_OUTBOX_CAPACITY);

        let (info, replaced) = {
            let mut probes = self.probes();
            let location = name
                .as_deref()
                .and_then(|name| probes.locations.get(name))
                .cloned();
            let info = ProbeInfo {
                id: new_id(),
                name,
                version,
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
                outbox,
            };
            probes.connected.insert(info.id.clone(), probe);
            (info, replaced)
        };
        self.0.metrics.probe_connected();
        if let Some(old_id) = replaced {
            self.fail_tests_of(&old_id);
        }
        (info, inbox)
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
        let failed = stored(failed, "failing the tests of a probe that left");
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
        let kind = request.kind();
        let created = self.try_create(caller, request, limit, locations);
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
    ) -> Result<(MeasurementCreated, Quota), CreateError> {
        if let Some(blocked) = self.blocked(&request) {
            return Err(CreateError::Blocked(blocked));
        }

        let chosen: Vec<(ProbeInfo, mpsc::Sender<ApiMessage>)> = {
            let probes = self.probes();
            let connected: Vec<&ConnectedProbe> = probes.connected.values().collect();
            let places: Vec<_> = connected
                .iter()
                .map(|probe| probe.info.location.as_ref())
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
            return Err(CreateError::Unavailable);
        }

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

    /// Stores a probe's final word on a test. Returns `false`, changing
    /// nothing, unless that probe was asked to run the measurement and has not
    /// reported on it yet.
    pub fn record_report(&self, probe_id: &str, measurement_id: &str, state: TestState) -> bool {
        let recorded = self.storage().record(measurement_id, probe_id, &state);
        let recorded = stored(recorded, "storing a report");
        if recorded {
            self.0.metrics.reported(&state);
        }
        recorded
    }

    /// The measurement and what its probes have reported so far, or `None`
    /// if there is none with that ID, or no longer.
    pub fn measurement(&self, id: &str) -> Result<Option<Measurement>, Unavailable> {
        self.storage().measurement(id).map_err(|error| {
            error!(%error, measurement = id, "a measurement could not be read");
            Unavailable
        })
    }

    fn fail_unfinished(&self, measurement_id: &str) {
        let failed = self
            .storage()
            .fail_measurement(measurement_id, "timed out waiting for the probe");
        let failed = stored(failed, "failing the tests of a measurement that timed out");
        self.0.metrics.lost(Loss::TimedOut, failed);
    }

    fn probes(&self) -> MutexGuard<'_, Probes> {
        lock(&self.0.probes)
    }

    #[cfg(test)]
    pub(crate) fn break_storage(&self) {
        self.storage().break_for_test();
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

fn failed(error: &str) -> TestState {
    TestState::Failed {
        error: error.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use pingbb_proto::measurement::{MeasurementResult, MeasurementStatus};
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
