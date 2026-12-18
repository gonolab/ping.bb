//! What the API counts about itself, for whoever watches over it.
//!
//! The counts are served as text in the format Prometheus reads, on a
//! listener of their own (see `--metrics-listen`): they say how much the
//! service is used and by which kinds of measurement, which is nobody's
//! business but the operator's. Nothing in them names a caller or a target.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use pingbb_proto::measurement::TestState;

use crate::limits::Refusal;
use crate::state::CreateError;

/// The kinds of measurement, as requests name them.
const KINDS: [&str; 5] = ["ping", "traceroute", "dns", "http", "mtr"];
/// Why a measurement was not created.
const REFUSALS: [&str; 6] = [
    "caller_limit",
    "target_limit",
    "overloaded",
    "blocked",
    "no_probes",
    "storage",
];
/// Why a probe was turned away, in the order of [`ProbeRefusal`].
const PROBE_REFUSALS: [&str; 8] = [
    "banned",
    "attempts",
    "full",
    "address",
    "network",
    "outdated",
    "wrong_result",
    "browser",
];
/// How a probe's test can end without the probe saying so.
const LOSSES: [&str; 2] = ["probe_disconnected", "timed_out"];

/// Counters that only ever go up, from the moment the API started.
#[derive(Default)]
pub(crate) struct Metrics {
    measurements: [AtomicU64; KINDS.len()],
    tests: [AtomicU64; KINDS.len()],
    refused: [AtomicU64; REFUSALS.len()],
    reported_finished: AtomicU64,
    reported_failed: AtomicU64,
    lost: [AtomicU64; LOSSES.len()],
    requests_refused: AtomicU64,
    probe_connections: AtomicU64,
    probes_refused: [AtomicU64; PROBE_REFUSALS.len()],
}

/// Why a probe was turned away, or what it reported was.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProbeRefusal {
    /// Its address is one the operator takes no probes from.
    Banned,
    /// Its address tried to connect too often.
    Attempts,
    /// The API has all the probes without a token that it takes.
    Full,
    /// Another probe is connected from its address.
    Address,
    /// Its network has all the probes it may have.
    Network,
    /// It is older than the API accepts.
    Outdated,
    /// It answered a measurement with the result of another kind.
    WrongResult,
    /// It was no probe but a web page, opening the socket from a browser.
    Browser,
}

/// Why the API gave up on a test itself.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Loss {
    ProbeDisconnected,
    TimedOut,
}

/// What is read at the moment of asking rather than counted along the way.
pub(crate) struct Gauges {
    pub started_at: u64,
    pub probes_connected: usize,
    /// Those of them that connected without a token.
    pub public_probes_connected: usize,
    pub stored_measurements: usize,
    pub stored_tests: usize,
    pub stored_bytes: u64,
    pub storage_up: bool,
}

fn add(counter: &AtomicU64, count: u64) {
    counter.fetch_add(count, Ordering::Relaxed);
}

impl Metrics {
    /// A measurement of `kind` was handed to `tests` probes.
    pub fn created(&self, kind: &str, tests: u64) {
        // A kind this list does not know yet is counted nowhere, which a
        // test of this module keeps from happening.
        if let Some(index) = KINDS.iter().position(|known| *known == kind) {
            add(&self.measurements[index], 1);
            add(&self.tests[index], tests);
        }
    }

    pub fn refused(&self, error: &CreateError) {
        let reason = match error {
            CreateError::Refused(Refusal::Caller { .. } | Refusal::Network { .. }) => 0,
            CreateError::Refused(Refusal::Target { .. }) => 1,
            CreateError::Refused(Refusal::Overloaded) => 2,
            CreateError::Blocked(_) => 3,
            CreateError::NoProbes => 4,
            CreateError::Unavailable => 5,
        };
        add(&self.refused[reason], 1);
    }

    /// A probe reported how a test ended.
    pub fn reported(&self, state: &TestState) {
        match state {
            TestState::Finished { .. } => add(&self.reported_finished, 1),
            TestState::Failed { .. } => add(&self.reported_failed, 1),
            // Not something a probe reports.
            TestState::InProgress => {}
        }
    }

    /// The API failed `tests` tests that no probe was going to report on.
    pub fn lost(&self, loss: Loss, tests: usize) {
        add(&self.lost[loss as usize], tests as u64);
    }

    pub fn request_refused(&self) {
        add(&self.requests_refused, 1);
    }

    pub fn probe_connected(&self) {
        add(&self.probe_connections, 1);
    }

    pub fn probe_refused(&self, refusal: ProbeRefusal) {
        add(&self.probes_refused[refusal as usize], 1);
    }

    /// Everything, in the Prometheus text exposition format.
    pub fn render(&self, gauges: &Gauges) -> String {
        let mut text = String::with_capacity(4096);
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);

        family(
            &mut text,
            "pingbb_build_info",
            "gauge",
            "The version of the API that is running.",
        );
        let version = env!("CARGO_PKG_VERSION");
        let _ = writeln!(text, "pingbb_build_info{{version=\"{version}\"}} 1");

        let mut gauge = |name: &str, help: &str, value: u64| {
            family(&mut text, name, "gauge", help);
            let _ = writeln!(text, "{name} {value}");
        };
        gauge(
            "pingbb_start_time_seconds",
            "When the API started, in seconds since the Unix epoch.",
            gauges.started_at,
        );
        gauge(
            "pingbb_probes_connected",
            "Probes that are connected right now.",
            gauges.probes_connected as u64,
        );
        gauge(
            "pingbb_public_probes_connected",
            "Probes connected right now that came without a token.",
            gauges.public_probes_connected as u64,
        );
        gauge(
            "pingbb_stored_measurements",
            "Measurements that are kept right now.",
            gauges.stored_measurements as u64,
        );
        gauge(
            "pingbb_stored_tests",
            "Tests that are kept right now, in progress or not.",
            gauges.stored_tests as u64,
        );
        gauge(
            "pingbb_stored_bytes",
            "Bytes the kept measurements take, as the text they are stored as.",
            gauges.stored_bytes,
        );
        gauge(
            "pingbb_storage_up",
            "Whether the API can read its storage and write to it: 1 or 0.",
            u64::from(gauges.storage_up),
        );

        let mut counters = |name: &str, help: &str, label: &str, values: &[(&str, u64)]| {
            family(&mut text, name, "counter", help);
            for (value, count) in values {
                let _ = writeln!(text, "{name}{{{label}=\"{value}\"}} {count}");
            }
        };
        let by = |names: &[&'static str], counts: &[AtomicU64]| -> Vec<(&'static str, u64)> {
            names
                .iter()
                .zip(counts)
                .map(|(name, count)| (*name, read(count)))
                .collect()
        };
        counters(
            "pingbb_measurements_created_total",
            "Measurements that were accepted.",
            "type",
            &by(&KINDS, &self.measurements),
        );
        counters(
            "pingbb_tests_created_total",
            "Tests that were handed to a probe: one for each probe of a measurement.",
            "type",
            &by(&KINDS, &self.tests),
        );
        counters(
            "pingbb_measurements_refused_total",
            "Valid requests for a measurement that were turned down.",
            "reason",
            &by(&REFUSALS, &self.refused),
        );
        counters(
            "pingbb_tests_reported_total",
            "Tests a probe reported on.",
            "status",
            &[
                ("finished", read(&self.reported_finished)),
                ("failed", read(&self.reported_failed)),
            ],
        );
        counters(
            "pingbb_tests_lost_total",
            "Tests the API failed because no report was going to come.",
            "reason",
            &by(&LOSSES, &self.lost),
        );
        counters(
            "pingbb_probes_refused_total",
            "Probes that were turned away, and results that were not believed.",
            "reason",
            &by(&PROBE_REFUSALS, &self.probes_refused),
        );

        let mut counter = |name: &str, help: &str, value: u64| {
            family(&mut text, name, "counter", help);
            let _ = writeln!(text, "{name} {value}");
        };
        counter(
            "pingbb_requests_refused_total",
            "Requests turned away because their caller sent too many.",
            read(&self.requests_refused),
        );
        counter(
            "pingbb_probe_connections_total",
            "Times a probe connected.",
            read(&self.probe_connections),
        );
        text
    }
}

fn family(text: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(text, "# HELP {name} {help}");
    let _ = writeln!(text, "# TYPE {name} {kind}");
}

#[cfg(test)]
mod tests {
    use pingbb_proto::measurement::MeasurementRequest;
    use serde_json::json;

    use super::*;

    fn gauges() -> Gauges {
        Gauges {
            started_at: 1_700_000_000,
            probes_connected: 3,
            public_probes_connected: 2,
            stored_measurements: 5,
            stored_tests: 12,
            stored_bytes: 3456,
            storage_up: true,
        }
    }

    #[test]
    fn every_kind_of_measurement_has_a_counter() {
        for kind in KINDS {
            let request = json!({ "type": kind, "target": "example.com" });
            let request: MeasurementRequest = serde_json::from_value(request).unwrap();
            assert_eq!(request.kind(), kind);
        }
        // And there is no kind beyond these: adding one to the protocol
        // without adding it here fails this.
        let unknown = json!({ "type": "ping", "target": "example.com" });
        let request: MeasurementRequest = serde_json::from_value(unknown).unwrap();
        let count = match request {
            MeasurementRequest::Ping(_)
            | MeasurementRequest::Traceroute(_)
            | MeasurementRequest::Dns(_)
            | MeasurementRequest::Http(_)
            | MeasurementRequest::Mtr(_) => 5,
        };
        assert_eq!(count, KINDS.len());
    }

    #[test]
    fn what_was_counted_is_what_is_rendered() {
        let metrics = Metrics::default();
        metrics.created("ping", 3);
        metrics.created("ping", 1);
        metrics.created("mtr", 2);
        metrics.refused(&CreateError::NoProbes);
        metrics.reported(&TestState::Failed {
            error: "boom".into(),
        });
        metrics.lost(Loss::TimedOut, 2);
        metrics.request_refused();
        metrics.probe_connected();

        let text = metrics.render(&gauges());

        for line in [
            "pingbb_probes_connected 3",
            "pingbb_public_probes_connected 2",
            "pingbb_stored_measurements 5",
            "pingbb_stored_tests 12",
            "pingbb_stored_bytes 3456",
            "pingbb_storage_up 1",
            "pingbb_start_time_seconds 1700000000",
            "pingbb_measurements_created_total{type=\"ping\"} 2",
            "pingbb_measurements_created_total{type=\"mtr\"} 1",
            "pingbb_measurements_created_total{type=\"dns\"} 0",
            "pingbb_tests_created_total{type=\"ping\"} 4",
            "pingbb_tests_created_total{type=\"mtr\"} 2",
            "pingbb_measurements_refused_total{reason=\"no_probes\"} 1",
            "pingbb_measurements_refused_total{reason=\"caller_limit\"} 0",
            "pingbb_tests_reported_total{status=\"failed\"} 1",
            "pingbb_tests_reported_total{status=\"finished\"} 0",
            "pingbb_tests_lost_total{reason=\"timed_out\"} 2",
            "pingbb_tests_lost_total{reason=\"probe_disconnected\"} 0",
            "pingbb_requests_refused_total 1",
            "pingbb_probe_connections_total 1",
        ] {
            assert!(text.lines().any(|found| found == line), "{line}\n{text}");
        }
    }

    #[test]
    fn the_text_is_what_prometheus_reads() {
        let text = Metrics::default().render(&gauges());

        let mut declared = Vec::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                assert!(matches!(kind, "counter" | "gauge"), "{line}");
                // Counters are named for what they count the total of.
                assert_eq!(kind == "counter", name.ends_with("_total"), "{line}");
                declared.push(name);
            } else if !line.starts_with('#') {
                // A sample: the name of the family declared last, an
                // optional set of labels, and a number.
                let (sample, value) = line.rsplit_once(' ').unwrap();
                let name = sample.split('{').next().unwrap();
                assert_eq!(Some(&name), declared.last(), "{line}");
                assert!(value.parse::<u64>().is_ok(), "{line}");
                assert!(
                    name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                    "{line}"
                );
            }
        }
        assert!(declared.len() >= 10);
        assert!(text.ends_with('\n'));
    }
}
