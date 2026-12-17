//! Everything the API remembers: the connected probes and recent measurements.
//!
//! All of it lives in memory, so it is lost on restart and cannot be shared
//! between several API instances.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use pingbb_proto::location::LocationFilter;
use pingbb_proto::measurement::{
    Measurement, MeasurementCreated, MeasurementRequest, MeasurementStatus, ProbeInfo, ProbeReport,
    TestState,
};
use pingbb_proto::wire::ApiMessage;
use tokio::sync::mpsc;
use tokio::time::Instant;
use uuid::Uuid;

use crate::auth::Auth;
use crate::locations::ProbeLocations;
use crate::selection;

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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            test_timeout: Duration::from_secs(60),
            retention: Duration::from_secs(60 * 60),
        }
    }
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

struct Inner {
    config: Config,
    auth: Auth,
    locations: ProbeLocations,
    // The two locks are never held at the same time.
    probes: Mutex<HashMap<String, ConnectedProbe>>,
    measurements: Mutex<HashMap<String, StoredMeasurement>>,
}

struct ConnectedProbe {
    info: ProbeInfo,
    outbox: mpsc::Sender<ApiMessage>,
}

struct StoredMeasurement {
    request: MeasurementRequest,
    reports: Vec<ProbeReport>,
    expires_at: Instant,
}

impl AppState {
    /// An API that knows the location of no probe.
    pub fn new(config: Config, auth: Auth) -> Self {
        Self::with_locations(config, auth, ProbeLocations::default())
    }

    pub fn with_locations(config: Config, auth: Auth, locations: ProbeLocations) -> Self {
        Self(Arc::new(Inner {
            config,
            auth,
            locations,
            probes: Mutex::default(),
            measurements: Mutex::default(),
        }))
    }

    pub(crate) fn auth(&self) -> &Auth {
        &self.0.auth
    }

    /// Starts the background task that forgets measurements past their
    /// retention.
    pub fn spawn_sweeper(&self) {
        let state = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                ticker.tick().await;
                let now = Instant::now();
                state
                    .measurements()
                    .retain(|_, stored| stored.expires_at > now);
            }
        });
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
        let (outbox, inbox) = mpsc::channel(PROBE_OUTBOX_CAPACITY);
        let location = name
            .as_deref()
            .and_then(|name| self.0.locations.get(name))
            .cloned();
        let info = ProbeInfo {
            id: new_id(),
            name,
            version,
            location,
        };
        let probe = ConnectedProbe {
            info: info.clone(),
            outbox,
        };

        let replaced = {
            let mut probes = self.probes();
            let replaced = probes
                .values()
                .find(|other| info.name.is_some() && other.info.name == info.name)
                .map(|other| other.info.id.clone());
            if let Some(old_id) = &replaced {
                probes.remove(old_id);
            }
            probes.insert(info.id.clone(), probe);
            replaced
        };
        if let Some(old_id) = replaced {
            self.fail_tests_of(&old_id);
        }
        (info, inbox)
    }

    /// Removes a probe and fails the tests it will now never report on.
    pub fn unregister_probe(&self, probe_id: &str) {
        self.probes().remove(probe_id);
        self.fail_tests_of(probe_id);
    }

    fn fail_tests_of(&self, probe_id: &str) {
        let mut measurements = self.measurements();
        let unfinished = measurements
            .values_mut()
            .flat_map(|stored| &mut stored.reports)
            .filter(|report| report.probe.id == probe_id && report.state == TestState::InProgress);
        for report in unfinished {
            report.state = failed("the probe disconnected");
        }
    }

    pub fn probes_info(&self) -> Vec<ProbeInfo> {
        self.probes()
            .values()
            .map(|probe| probe.info.clone())
            .collect()
    }

    /// Hands the request to probes chosen at random among those at the
    /// `locations`, or among all of them if no location is given; how many is
    /// explained at [`selection::select`]. Returns `None` when there is no
    /// such probe.
    pub fn create_measurement(
        &self,
        request: MeasurementRequest,
        limit: Option<u16>,
        locations: &[LocationFilter],
    ) -> Option<MeasurementCreated> {
        let chosen: Vec<(ProbeInfo, mpsc::Sender<ApiMessage>)> = {
            let probes = self.probes();
            let connected: Vec<&ConnectedProbe> = probes.values().collect();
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
            return None;
        }

        let id = new_id();
        let stored = StoredMeasurement {
            request: request.clone(),
            reports: chosen
                .iter()
                .map(|(info, _)| ProbeReport {
                    probe: info.clone(),
                    state: TestState::InProgress,
                })
                .collect(),
            expires_at: Instant::now() + self.0.config.retention,
        };
        // Stored before it is dispatched, so even an immediate report finds it.
        self.measurements().insert(id.clone(), stored);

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

        Some(MeasurementCreated {
            id,
            probes_count: chosen.len() as u16,
        })
    }

    /// Stores a probe's final word on a test. Returns `false`, changing
    /// nothing, unless that probe was asked to run the measurement and has not
    /// reported on it yet.
    pub fn record_report(&self, probe_id: &str, measurement_id: &str, state: TestState) -> bool {
        if state == TestState::InProgress {
            return false;
        }
        let mut measurements = self.measurements();
        let report = measurements.get_mut(measurement_id).and_then(|stored| {
            stored
                .reports
                .iter_mut()
                .find(|report| report.probe.id == probe_id && report.state == TestState::InProgress)
        });
        match report {
            Some(report) => {
                report.state = state;
                true
            }
            None => false,
        }
    }

    pub fn measurement(&self, id: &str) -> Option<Measurement> {
        let measurements = self.measurements();
        let stored = measurements.get(id)?;
        let in_progress = stored
            .reports
            .iter()
            .any(|report| report.state == TestState::InProgress);

        Some(Measurement {
            id: id.to_owned(),
            status: if in_progress {
                MeasurementStatus::InProgress
            } else {
                MeasurementStatus::Finished
            },
            request: stored.request.clone(),
            results: stored.reports.clone(),
        })
    }

    fn fail_unfinished(&self, measurement_id: &str) {
        if let Some(stored) = self.measurements().get_mut(measurement_id) {
            for report in &mut stored.reports {
                if report.state == TestState::InProgress {
                    report.state = failed("timed out waiting for the probe");
                }
            }
        }
    }

    fn probes(&self) -> MutexGuard<'_, HashMap<String, ConnectedProbe>> {
        lock(&self.0.probes)
    }

    fn measurements(&self) -> MutexGuard<'_, HashMap<String, StoredMeasurement>> {
        lock(&self.0.measurements)
    }
}

/// Locks without propagating poison: every critical section here leaves the
/// map consistent even if it panics part-way.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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
    use pingbb_proto::measurement::MeasurementResult;
    use pingbb_proto::ping::{PingOptions, PingResult, PingStats};

    use super::*;

    fn request() -> MeasurementRequest {
        MeasurementRequest::Ping(PingOptions::new("ping.bb"))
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

        assert_eq!(state.create_measurement(request(), Some(1), &[]), None);
    }

    #[tokio::test]
    async fn a_measurement_reaches_the_probe_and_finishes_with_its_report() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, mut inbox) = state.register_probe(None, "0.1.0".into());

        let created = state.create_measurement(request(), Some(1), &[]).unwrap();

        assert_eq!(created.probes_count, 1);
        assert_eq!(
            inbox.recv().await,
            Some(ApiMessage::Measure {
                measurement_id: created.id.clone(),
                request: request(),
            })
        );
        let measurement = state.measurement(&created.id).unwrap();
        assert_eq!(measurement.status, MeasurementStatus::InProgress);

        assert!(state.record_report(&probe.id, &created.id, finished()));

        let measurement = state.measurement(&created.id).unwrap();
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

        let created = state.create_measurement(request(), Some(3), &[]).unwrap();
        assert_eq!(created.probes_count, 3);

        let created = state.create_measurement(request(), Some(50), &[]).unwrap();
        assert_eq!(created.probes_count, 5);
    }

    #[tokio::test]
    async fn only_the_asked_probe_can_report_and_only_once() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let created = state.create_measurement(request(), Some(1), &[]).unwrap();
        // Connects afterwards, so it was not asked.
        let (stranger, _stranger_inbox) = state.register_probe(None, "0.1.0".into());

        assert!(!state.record_report(&stranger.id, &created.id, finished()));
        assert!(!state.record_report(&probe.id, "no-such-measurement", finished()));
        assert!(!state.record_report(&probe.id, &created.id, TestState::InProgress));
        assert!(state.record_report(&probe.id, &created.id, finished()));
        assert!(!state.record_report(&probe.id, &created.id, failed("again")));

        let measurement = state.measurement(&created.id).unwrap();
        assert_eq!(measurement.results[0].state, finished());
    }

    #[tokio::test]
    async fn a_disconnect_fails_the_probes_unfinished_tests() {
        let state = AppState::new(Config::default(), Auth::Disabled);
        let (probe, _inbox) = state.register_probe(None, "0.1.0".into());
        let created = state.create_measurement(request(), Some(1), &[]).unwrap();

        state.unregister_probe(&probe.id);

        let measurement = state.measurement(&created.id).unwrap();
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
        let created = state.create_measurement(request(), Some(1), &[]).unwrap();

        tokio::time::sleep(timeout + Duration::from_secs(1)).await;

        let measurement = state.measurement(&created.id).unwrap();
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
            .map(|_| {
                state
                    .create_measurement(request(), Some(1), &[])
                    .unwrap()
                    .id
            })
            .collect();

        let last = state.measurement(ids.last().unwrap()).unwrap();
        assert_eq!(last.results[0].state, failed("the probe is overloaded"));
        let first = state.measurement(&ids[0]).unwrap();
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

        let created = state
            .create_measurement(request(), Some(10), &[in_country("JP")])
            .unwrap();

        assert_eq!(created.probes_count, 2);
        let measurement = state.measurement(&created.id).unwrap();
        for report in &measurement.results {
            let name = report.probe.name.as_deref().unwrap();
            assert!(name.starts_with("tokyo-"), "{name}");
            assert_eq!(report.probe.location.as_ref().unwrap().country, "JP");
        }

        // Nobody is where the measurement asks for probes.
        assert_eq!(
            state.create_measurement(request(), None, &[in_country("BR")]),
            None
        );
    }
}
