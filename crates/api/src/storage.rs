//! Where measurements and used allowances are kept: a SQLite database.
//!
//! Given a file, both survive a restart of the API. Without one the database
//! lives in memory: the same code runs, and nothing outlasts the process.
//!
//! Every test is a row of its own, so a probe's report changes one row and a
//! crash can only lose the last moments. Tests still in progress when the
//! API stops can never be reported on, since the connections they were
//! handed out over are gone; opening the database fails them.
//!
//! The calls here block, and they are made from async code all the same:
//! each is a statement or two against a local file whose writes are not
//! synced one by one (see [`Storage::prepare`]), which takes about as long
//! as the locks around the rest of the state.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pingbb_proto::measurement::{
    Measurement, MeasurementRequest, MeasurementStatus, ProbeInfo, ProbeReport, TestState,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

/// Marks the file as ours ("pbb1"), so that some other SQLite database
/// passed by mistake is not written to.
const APPLICATION_ID: i64 = 0x7062_6231;
/// Bumped whenever the tables change.
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
    CREATE TABLE measurements (
        -- Counts up, so the lowest is the oldest.
        seq        INTEGER PRIMARY KEY AUTOINCREMENT,
        id         TEXT NOT NULL UNIQUE,
        -- Both in seconds since the Unix epoch.
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        tests      INTEGER NOT NULL,
        request    TEXT NOT NULL
    );
    CREATE INDEX measurements_by_expiry ON measurements (expires_at);

    CREATE TABLE tests (
        measurement INTEGER NOT NULL REFERENCES measurements (seq) ON DELETE CASCADE,
        position    INTEGER NOT NULL,
        probe_id    TEXT NOT NULL,
        probe       TEXT NOT NULL,
        state       TEXT NOT NULL,
        in_progress INTEGER NOT NULL,
        PRIMARY KEY (measurement, position)
    ) WITHOUT ROWID;
    -- Finds the tests a probe still owes when it disconnects.
    CREATE INDEX tests_in_progress ON tests (probe_id) WHERE in_progress = 1;

    CREATE TABLE allowances (
        kind     TEXT NOT NULL,
        key      TEXT NOT NULL,
        in_use   REAL NOT NULL,
        saved_at INTEGER NOT NULL,
        PRIMARY KEY (kind, key)
    ) WITHOUT ROWID;
";

/// What a test takes of the room there is, in bytes of the text it is
/// stored as.
const TEST_BYTES: &str = "LENGTH(CAST(state AS BLOB)) + LENGTH(CAST(probe AS BLOB))";

/// What a test that the API stopped under is failed with.
const INTERRUPTED: &str = "the API restarted before the probe reported";

/// Seconds since the Unix epoch, by the system's clock.
pub fn unix_now() -> u64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |duration| duration.as_secs())
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("{0}")]
    Database(#[from] rusqlite::Error),
    #[error("it is a SQLite database, but not one this API created")]
    Foreign,
    #[error(
        "it was written by a newer version of the API (schema {found}, this version knows \
         {SCHEMA_VERSION})"
    )]
    Newer { found: i64 },
    #[error("a stored measurement cannot be read: {0}")]
    Unreadable(#[from] serde_json::Error),
}

impl StorageError {
    /// Whether trying again later may work without anybody changing
    /// anything about the file: a full disk, a file another process holds,
    /// a read that failed. A file that is not a database, or not ours, or
    /// not ours to open, stays what it is.
    pub fn may_pass(&self) -> bool {
        use rusqlite::ErrorCode::{
            DatabaseBusy, DatabaseLocked, DiskFull, OutOfMemory, SystemIoFailure,
        };
        match self {
            Self::Database(rusqlite::Error::SqliteFailure(failure, _)) => matches!(
                failure.code,
                DiskFull | DatabaseBusy | DatabaseLocked | SystemIoFailure | OutOfMemory
            ),
            _ => false,
        }
    }
}

/// The database. Every method leaves it consistent, also when it fails.
pub struct Storage {
    db: Connection,
    /// Tests of all stored measurements together; kept here because
    /// counting rows is not something to do on every insert.
    tests: i64,
    /// What all stored measurements take together: the bytes of their
    /// requests, of who ran them and of what the probes reported, as the
    /// text they are stored as. The file is larger by what SQLite keeps
    /// around them, about a third.
    bytes: i64,
    /// What `bytes` may come to; see [`Storage::limit_bytes`].
    max_bytes: i64,
    /// Tests that were failed when the database was opened.
    interrupted: usize,
}

/// A measurement as it is first stored: every test still in progress.
pub struct NewMeasurement<'a> {
    pub id: &'a str,
    pub request: &'a MeasurementRequest,
    /// The probes that were asked, in the order of the results.
    pub probes: &'a [ProbeInfo],
    /// Seconds since the Unix epoch.
    pub created_at: u64,
    pub expires_at: u64,
}

/// What a caller had used of its allowance when that was last saved.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredAllowance {
    /// What kind of caller the key names; see [`crate::limits`].
    pub kind: String,
    pub key: String,
    /// Tests in use at `saved_at`; they have been coming back since.
    pub in_use: f64,
    /// Seconds since the Unix epoch.
    pub saved_at: u64,
}

impl Storage {
    /// Opens the database in `path`, creating it if there is none, and
    /// brings it up to `now`: tests the API stopped under are failed and
    /// measurements past their retention are forgotten.
    pub fn open(path: &Path, now: u64) -> Result<Self, StorageError> {
        // The file names the addresses of callers without a token, so a new
        // one is readable by the API's user alone. SQLite gives the files
        // it keeps next to it the same permissions. If this fails, opening
        // the database fails the same way and says why.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut private = std::fs::OpenOptions::new();
            let _ = private.write(true).create_new(true).mode(0o600).open(path);
        }
        Self::prepare(Connection::open(path)?, now)
    }

    /// A database that is gone when the API stops.
    pub fn in_memory() -> Self {
        let db = Connection::open_in_memory().expect("SQLite can open a database in memory");
        Self::prepare(db, 0).expect("an empty database in memory can be set up")
    }

    fn prepare(db: Connection, now: u64) -> Result<Self, StorageError> {
        // Should another process hold the file, wait a moment for it.
        db.busy_timeout(Duration::from_secs(5))?;

        // Whose file it is comes first: nothing is changed in one that is
        // not ours.
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let application: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let tables: i64 =
            db.query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get(0))?;
        let new = match version {
            0 if tables == 0 => true,
            _ if application != APPLICATION_ID => return Err(StorageError::Foreign),
            SCHEMA_VERSION => false,
            found => return Err(StorageError::Newer { found }),
        };

        // With a write-ahead log and this setting, a commit is not synced
        // to disk on its own: a power cut can lose the last moments, never
        // the consistency of the file. That is the right trade for results
        // that expire anyway, and it is what keeps a commit short.
        db.pragma_update_and_check(None, "journal_mode", "WAL", |_row| Ok(()))?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        // Deleting a measurement takes its tests along.
        db.pragma_update(None, "foreign_keys", "ON")?;
        if new {
            db.execute_batch(&format!(
                "BEGIN;
                 {SCHEMA}
                 PRAGMA application_id = {APPLICATION_ID};
                 PRAGMA user_version = {SCHEMA_VERSION};
                 COMMIT;"
            ))?;
        }

        let mut storage = Self {
            db,
            tests: 0,
            bytes: 0,
            max_bytes: i64::MAX,
            interrupted: 0,
        };
        storage.interrupted = storage.fail_where("1", params![], INTERRUPTED)?;
        // Read once; from here on it is kept up with every change.
        let requests: i64 = storage.db.query_row(
            "SELECT COALESCE(SUM(LENGTH(CAST(request AS BLOB))), 0) FROM measurements",
            [],
            |row| row.get(0),
        )?;
        let tests: i64 = storage.db.query_row(
            &format!("SELECT COALESCE(SUM({TEST_BYTES}), 0) FROM tests"),
            [],
            |row| row.get(0),
        )?;
        storage.bytes = requests + tests;
        storage.tests = storage.db.query_row(
            "SELECT COALESCE(SUM(tests), 0) FROM measurements",
            [],
            |row| row.get(0),
        )?;
        storage.expire(now)?;
        Ok(storage)
    }

    /// Tests of all stored measurements together.
    pub fn tests(&self) -> usize {
        self.tests as usize
    }

    /// What all stored measurements take together, in bytes of text.
    pub fn bytes(&self) -> u64 {
        self.bytes.max(0) as u64
    }

    /// Bounds what the stored measurements may take together. Past `max`
    /// bytes the oldest are forgotten, as they are past the number of
    /// tests: a result is as large as a probe makes it, up to what a probe
    /// may send at all, and a count of tests does not bound that.
    ///
    /// The file does not shrink when measurements are forgotten. The room
    /// they took is used again, so it does not grow past this either.
    pub fn limit_bytes(&mut self, max: u64) {
        self.max_bytes = i64::try_from(max).unwrap_or(i64::MAX);
    }

    pub fn measurements(&self) -> Result<usize, StorageError> {
        let count: i64 = self
            .db
            .query_row("SELECT COUNT(*) FROM measurements", [], |row| row.get(0))?;
        Ok(count as usize)
    }

    /// Whether the database answers at all. Looks at one row at most, so it
    /// costs the same however much is stored: this is asked by whoever
    /// likes, as often as they like.
    pub fn check(&self) -> Result<(), StorageError> {
        self.db
            .prepare_cached("SELECT seq FROM measurements LIMIT 1")?
            .query_row([], |_row| Ok(()))
            .optional()?;
        Ok(())
    }

    /// How many tests were failed on opening because the API had stopped
    /// before their probe reported.
    pub fn interrupted(&self) -> usize {
        self.interrupted
    }

    /// Stores a new measurement, then forgets the oldest ones until no more
    /// than `max_tests` tests are stored, in no more room than there is.
    /// The new one always stays.
    pub fn insert(
        &mut self,
        new: &NewMeasurement<'_>,
        max_tests: usize,
    ) -> Result<(), StorageError> {
        let request = serde_json::to_string(new.request)?;
        let in_progress = serde_json::to_string(&TestState::InProgress)?;
        let mut stored = self.tests + new.probes.len() as i64;
        let mut bytes = self.bytes + request.len() as i64;

        let tx = self.db.transaction()?;
        tx.prepare_cached(
            "INSERT INTO measurements (id, created_at, expires_at, tests, request)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(params![
            new.id,
            new.created_at as i64,
            new.expires_at as i64,
            new.probes.len() as i64,
            request
        ])?;
        let seq = tx.last_insert_rowid();
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO tests (measurement, position, probe_id, probe, state, in_progress)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1)",
            )?;
            for (position, probe) in new.probes.iter().enumerate() {
                let described = serde_json::to_string(probe)?;
                bytes += (described.len() + in_progress.len()) as i64;
                insert.execute(params![
                    seq,
                    position as i64,
                    probe.id,
                    described,
                    in_progress
                ])?;
            }
        }
        let max_tests = i64::try_from(max_tests).unwrap_or(i64::MAX);
        make_room(
            &tx,
            seq,
            (&mut stored, max_tests),
            (&mut bytes, self.max_bytes),
        )?;
        tx.commit()?;
        (self.tests, self.bytes) = (stored, bytes);
        Ok(())
    }

    /// Stores a probe's final word on a test. Returns `false`, changing
    /// nothing, unless that probe was asked to run the measurement and has
    /// not reported on it yet.
    pub fn record(
        &mut self,
        measurement_id: &str,
        probe_id: &str,
        state: &TestState,
    ) -> Result<bool, StorageError> {
        if *state == TestState::InProgress {
            return Ok(false);
        }
        let state = serde_json::to_string(state)?;
        let changed = self
            .db
            .prepare_cached(
                "UPDATE tests SET state = ?1, in_progress = 0
                 WHERE in_progress = 1 AND probe_id = ?2
                   AND measurement = (SELECT seq FROM measurements WHERE id = ?3)",
            )?
            .execute(params![state, probe_id, measurement_id])?;
        if changed != 1 {
            return Ok(false);
        }
        self.bytes += state.len() as i64 - in_progress_bytes()?;
        if self.bytes > self.max_bytes {
            // A result is where the room goes. The newest measurement
            // stays, as it does when one is stored: if this report is for
            // an older one, it may be what goes.
            let (mut tests, mut bytes) = (self.tests, self.bytes);
            let tx = self.db.transaction()?;
            let newest: i64 = tx
                .prepare_cached("SELECT COALESCE(MAX(seq), 0) FROM measurements")?
                .query_row([], |row| row.get(0))?;
            make_room(
                &tx,
                newest,
                (&mut tests, i64::MAX),
                (&mut bytes, self.max_bytes),
            )?;
            tx.commit()?;
            (self.tests, self.bytes) = (tests, bytes);
        }
        Ok(true)
    }

    /// What a measurement asked for, or `None` if there is no such
    /// measurement, or no longer.
    pub fn request_of(
        &self,
        measurement_id: &str,
    ) -> Result<Option<MeasurementRequest>, StorageError> {
        let request: Option<String> = self
            .db
            .prepare_cached("SELECT request FROM measurements WHERE id = ?1")?
            .query_row(params![measurement_id], |row| row.get(0))
            .optional()?;
        Ok(request.as_deref().map(serde_json::from_str).transpose()?)
    }

    /// Fails the tests `probe_id` has not reported on, in every measurement.
    /// Returns how many there were.
    pub fn fail_probe(&mut self, probe_id: &str, error: &str) -> Result<usize, StorageError> {
        self.fail_where("probe_id = ?2", params![probe_id], error)
    }

    /// Fails the tests of one measurement that no probe has reported on.
    pub fn fail_measurement(
        &mut self,
        measurement_id: &str,
        error: &str,
    ) -> Result<usize, StorageError> {
        self.fail_where(
            "measurement = (SELECT seq FROM measurements WHERE id = ?2)",
            params![measurement_id],
            error,
        )
    }

    /// Fails the tests in progress that `condition` holds for. Its
    /// parameters are numbered from `?2`.
    fn fail_where(
        &mut self,
        condition: &str,
        parameters: &[&dyn rusqlite::ToSql],
        error: &str,
    ) -> Result<usize, StorageError> {
        let failed = serde_json::to_string(&TestState::Failed {
            error: error.to_owned(),
        })?;
        let mut all: Vec<&dyn rusqlite::ToSql> = vec![&failed];
        all.extend_from_slice(parameters);
        let sql = format!(
            "UPDATE tests SET state = ?1, in_progress = 0 WHERE in_progress = 1 AND {condition}"
        );
        let changed = self.db.prepare_cached(&sql)?.execute(all.as_slice())?;
        self.bytes += changed as i64 * (failed.len() as i64 - in_progress_bytes()?);
        Ok(changed)
    }

    /// The measurement with that ID, unless its retention is over at `now`:
    /// such a one is as good as forgotten, also while forgetting it, which
    /// is a write, does not work.
    pub fn measurement(&self, id: &str, now: u64) -> Result<Option<Measurement>, StorageError> {
        let found: Option<(i64, String)> = self
            .db
            .prepare_cached(
                "SELECT seq, request FROM measurements WHERE id = ?1 AND expires_at > ?2",
            )?
            .query_row(params![id, now as i64], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let Some((seq, request)) = found else {
            return Ok(None);
        };

        let mut select = self.db.prepare_cached(
            "SELECT probe, state FROM tests WHERE measurement = ?1 ORDER BY position",
        )?;
        let rows = select.query_map(params![seq], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut results = Vec::new();
        for row in rows {
            let (probe, state) = row?;
            results.push(ProbeReport {
                probe: serde_json::from_str(&probe)?,
                state: serde_json::from_str(&state)?,
            });
        }

        let in_progress = results
            .iter()
            .any(|report| report.state == TestState::InProgress);
        Ok(Some(Measurement {
            id: id.to_owned(),
            status: if in_progress {
                MeasurementStatus::InProgress
            } else {
                MeasurementStatus::Finished
            },
            request: serde_json::from_str(&request)?,
            results,
        }))
    }

    /// When a measurement was created, in seconds since the Unix epoch.
    pub fn created_at(&self, id: &str) -> Result<Option<u64>, StorageError> {
        let created: Option<i64> = self
            .db
            .prepare_cached("SELECT created_at FROM measurements WHERE id = ?1")?
            .query_row(params![id], |row| row.get(0))
            .optional()?;
        Ok(created.map(|seconds| seconds.max(0) as u64))
    }

    /// Whether the database takes a write: one is made and undone. Reading
    /// works on a full disk, and writing does not.
    pub fn check_write(&mut self) -> Result<(), StorageError> {
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO allowances (kind, key, in_use, saved_at)
             VALUES ('check', '', 0, 0)",
            [],
        )?;
        tx.execute("DELETE FROM allowances WHERE kind = 'check'", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Forgets the measurements past their retention. Returns how many.
    pub fn expire(&mut self, now: u64) -> Result<usize, StorageError> {
        let tx = self.db.transaction()?;
        let (tests, requests): (i64, i64) = tx
            .prepare_cached(
                "SELECT COALESCE(SUM(tests), 0), COALESCE(SUM(LENGTH(CAST(request AS BLOB))), 0)
                 FROM measurements WHERE expires_at <= ?1",
            )?
            .query_row(params![now as i64], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let results: i64 = tx
            .prepare_cached(&format!(
                "SELECT COALESCE(SUM({TEST_BYTES}), 0) FROM tests
                 WHERE measurement IN (SELECT seq FROM measurements WHERE expires_at <= ?1)"
            ))?
            .query_row(params![now as i64], |row| row.get(0))?;
        let forgotten = tx
            .prepare_cached("DELETE FROM measurements WHERE expires_at <= ?1")?
            .execute(params![now as i64])?;
        tx.commit()?;
        self.tests -= tests;
        self.bytes -= requests + results;
        Ok(forgotten)
    }

    /// Replaces the saved allowances with `allowances`, as they stand at
    /// `now`. Callers that are not among them have used nothing, and are
    /// no longer on record.
    pub fn save_allowances(
        &mut self,
        allowances: &[(String, String, f64)],
        now: u64,
    ) -> Result<(), StorageError> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM allowances", [])?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO allowances (kind, key, in_use, saved_at) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (kind, key, in_use) in allowances {
                insert.execute(params![kind, key, in_use, now as i64])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn allowances(&self) -> Result<Vec<StoredAllowance>, StorageError> {
        let mut select = self
            .db
            .prepare_cached("SELECT kind, key, in_use, saved_at FROM allowances")?;
        let rows = select.query_map([], |row| {
            Ok(StoredAllowance {
                kind: row.get(0)?,
                key: row.get(1)?,
                in_use: row.get(2)?,
                saved_at: row.get::<_, i64>(3)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// What a test that no probe has reported on takes, in bytes: what a
/// report is stored in place of.
fn in_progress_bytes() -> Result<i64, StorageError> {
    Ok(serde_json::to_string(&TestState::InProgress)?.len() as i64)
}

/// Forgets the oldest measurements until what is left is within both
/// bounds, each given as what is stored now and what may be. The measurement
/// `newest` and any after it stay, whatever they take.
fn make_room(
    tx: &Transaction<'_>,
    newest: i64,
    (tests, max_tests): (&mut i64, i64),
    (bytes, max_bytes): (&mut i64, i64),
) -> Result<(), StorageError> {
    while *tests > max_tests || *bytes > max_bytes {
        let oldest: Option<(i64, i64, i64)> = tx
            .prepare_cached(&format!(
                "SELECT seq, tests, LENGTH(CAST(request AS BLOB)) + COALESCE(
                     (SELECT SUM({TEST_BYTES}) FROM tests WHERE measurement = seq), 0)
                 FROM measurements WHERE seq < ?1 ORDER BY seq LIMIT 1"
            ))?
            .query_row(params![newest], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?;
        let Some((oldest, its_tests, its_bytes)) = oldest else {
            break;
        };
        tx.prepare_cached("DELETE FROM measurements WHERE seq = ?1")?
            .execute(params![oldest])?;
        *tests -= its_tests;
        *bytes -= its_bytes;
    }
    Ok(())
}

#[cfg(test)]
impl Storage {
    /// Makes every later use of the storage fail, the way a database file
    /// that went bad would.
    pub(crate) fn break_for_test(&mut self) {
        self.db
            .execute_batch("DROP TABLE tests; DROP TABLE measurements;")
            .unwrap();
    }

    /// Makes every write fail while reads go on working, the way a full
    /// disk does, or lets writes through again.
    pub(crate) fn refuse_writes_for_test(&mut self, refuse: bool) {
        self.db.pragma_update(None, "query_only", refuse).unwrap();
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::PathBuf;

    /// A database file that is removed again, with the files SQLite keeps
    /// next to it.
    pub struct TempFile(pub PathBuf);

    impl TempFile {
        pub fn new(name: &str) -> Self {
            let unique = format!("pingbb-{name}-{}.db", uuid::Uuid::new_v4().simple());
            Self(std::env::temp_dir().join(unique))
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let mut path = self.0.clone().into_os_string();
                path.push(suffix);
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use pingbb_proto::ping::PingOptions;

    use super::testing::TempFile;
    use super::*;

    fn request() -> MeasurementRequest {
        MeasurementRequest::Ping(PingOptions::new("ping.bb"))
    }

    fn probe(id: &str) -> ProbeInfo {
        ProbeInfo {
            id: id.to_owned(),
            name: Some(format!("{id}-name")),
            version: "0.1.0".to_owned(),
            public: false,
            location: None,
        }
    }

    fn failed(error: &str) -> TestState {
        TestState::Failed {
            error: error.to_owned(),
        }
    }

    /// Stores a measurement on the given probes that expires at 1000.
    fn insert(storage: &mut Storage, id: &str, probes: &[&str], max_tests: usize) {
        let probes: Vec<ProbeInfo> = probes.iter().map(|id| probe(id)).collect();
        let new = NewMeasurement {
            id,
            request: &request(),
            probes: &probes,
            created_at: 100,
            expires_at: 1000,
        };
        storage.insert(&new, max_tests).unwrap();
    }

    fn states(storage: &Storage, id: &str) -> Vec<TestState> {
        let measurement = storage.measurement(id, 0).unwrap().unwrap();
        measurement.results.into_iter().map(|r| r.state).collect()
    }

    #[test]
    fn a_measurement_is_read_back_as_it_was_stored() {
        let mut storage = Storage::in_memory();

        insert(&mut storage, "m1", &["p1", "p2"], 100);

        let measurement = storage.measurement("m1", 0).unwrap().unwrap();
        assert_eq!(measurement.id, "m1");
        assert_eq!(measurement.status, MeasurementStatus::InProgress);
        assert_eq!(measurement.request, request());
        assert_eq!(measurement.results.len(), 2);
        assert_eq!(measurement.results[0].probe, probe("p1"));
        assert_eq!(measurement.results[1].probe, probe("p2"));
        assert_eq!(storage.tests(), 2);
        assert_eq!(storage.measurement("m2", 0).unwrap(), None);
    }

    #[test]
    fn a_report_is_taken_once_and_only_from_a_probe_that_was_asked() {
        let mut storage = Storage::in_memory();
        insert(&mut storage, "m1", &["p1", "p2"], 100);
        let done = failed("no route");

        assert!(!storage.record("m1", "p3", &done).unwrap());
        assert!(!storage.record("m2", "p1", &done).unwrap());
        assert!(!storage.record("m1", "p1", &TestState::InProgress).unwrap());
        assert!(storage.record("m1", "p1", &done).unwrap());
        assert!(!storage.record("m1", "p1", &failed("again")).unwrap());

        assert_eq!(
            states(&storage, "m1"),
            [done.clone(), TestState::InProgress]
        );
        assert!(storage.record("m1", "p2", &done).unwrap());
        let measurement = storage.measurement("m1", 0).unwrap().unwrap();
        assert_eq!(measurement.status, MeasurementStatus::Finished);
    }

    #[test]
    fn unfinished_tests_are_failed_by_probe_or_by_measurement() {
        let mut storage = Storage::in_memory();
        insert(&mut storage, "m1", &["p1", "p2"], 100);
        insert(&mut storage, "m2", &["p1", "p2"], 100);
        storage.record("m2", "p1", &failed("done")).unwrap();

        assert_eq!(storage.fail_probe("p1", "gone").unwrap(), 1);
        assert_eq!(
            states(&storage, "m1"),
            [failed("gone"), TestState::InProgress]
        );
        // What the probe had reported stays as it reported it.
        assert_eq!(
            states(&storage, "m2"),
            [failed("done"), TestState::InProgress]
        );

        assert_eq!(storage.fail_measurement("m2", "too late").unwrap(), 1);
        assert_eq!(states(&storage, "m2"), [failed("done"), failed("too late")]);
        assert_eq!(storage.fail_measurement("m2", "too late").unwrap(), 0);
    }

    #[test]
    fn the_oldest_measurements_make_room_and_take_their_tests_along() {
        let mut storage = Storage::in_memory();

        insert(&mut storage, "m1", &["p1", "p2"], 4);
        insert(&mut storage, "m2", &["p1", "p2"], 4);
        insert(&mut storage, "m3", &["p1", "p2"], 4);

        assert_eq!(storage.measurement("m1", 0).unwrap(), None);
        assert!(storage.measurement("m2", 0).unwrap().is_some());
        assert!(storage.measurement("m3", 0).unwrap().is_some());
        assert_eq!(storage.tests(), 4);
        assert_eq!(storage.measurements().unwrap(), 2);
        let rows: i64 = storage
            .db
            .query_row("SELECT COUNT(*) FROM tests", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 4);

        // One that is larger than the store on its own is kept all the same.
        insert(&mut storage, "m4", &["p1", "p2", "p3", "p4", "p5"], 4);
        assert_eq!(storage.measurements().unwrap(), 1);
        assert_eq!(storage.tests(), 5);
    }

    #[test]
    fn measurements_past_their_retention_are_forgotten() {
        let mut storage = Storage::in_memory();
        insert(&mut storage, "m1", &["p1"], 100);
        insert(&mut storage, "m2", &["p1", "p2"], 100);

        assert_eq!(storage.expire(999).unwrap(), 0);
        assert_eq!(storage.tests(), 3);
        assert_eq!(storage.expire(1000).unwrap(), 2);

        assert_eq!(storage.measurement("m1", 0).unwrap(), None);
        assert_eq!(storage.tests(), 0);
    }

    #[test]
    fn a_database_file_keeps_measurements_across_a_restart() {
        let file = TempFile::new("restart");
        {
            let mut storage = Storage::open(&file.0, 100).unwrap();
            insert(&mut storage, "m1", &["p1", "p2"], 100);
            storage.record("m1", "p1", &failed("no route")).unwrap();
            assert_eq!(storage.interrupted(), 0);
        }

        let storage = Storage::open(&file.0, 200).unwrap();

        // The test nobody can report on any more is failed; the other is as
        // its probe reported it.
        assert_eq!(storage.interrupted(), 1);
        assert_eq!(
            states(&storage, "m1"),
            [failed("no route"), failed(INTERRUPTED)]
        );
        assert_eq!(storage.tests(), 2);
        assert_eq!(storage.measurements().unwrap(), 1);
    }

    #[test]
    fn a_measurement_past_its_retention_is_not_read_even_while_it_is_still_there() {
        let mut storage = Storage::in_memory();
        insert(&mut storage, "m1", &["p1"], 100);

        // It expires at 1000, and nothing has forgotten it.
        assert!(storage.measurement("m1", 999).unwrap().is_some());
        assert_eq!(storage.measurement("m1", 1000).unwrap(), None);
        assert_eq!(storage.measurements().unwrap(), 1);
        assert_eq!(storage.created_at("m1").unwrap(), Some(100));
        assert_eq!(storage.created_at("m2").unwrap(), None);
    }

    #[test]
    fn only_what_may_pass_is_worth_another_try() {
        let failure = |code: i32| {
            StorageError::Database(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                None,
            ))
        };
        // SQLITE_FULL, SQLITE_BUSY, SQLITE_IOERR.
        for code in [13, 5, 10] {
            assert!(failure(code).may_pass(), "{code}");
        }
        // SQLITE_NOTADB, SQLITE_CANTOPEN, SQLITE_PERM, SQLITE_READONLY.
        for code in [26, 14, 3, 8] {
            assert!(!failure(code).may_pass(), "{code}");
        }
        assert!(!StorageError::Foreign.may_pass());
        assert!(!StorageError::Newer { found: 9 }.may_pass());

        // A file that is no database is found out on opening it.
        let file = TempFile::new("not-a-database");
        std::fs::write(&file.0, "tokens, most likely").unwrap();
        let problem = Storage::open(&file.0, 0).err().unwrap();
        assert!(!problem.may_pass(), "{problem}");
    }

    #[test]
    fn a_database_that_cannot_be_written_to_says_so() {
        let mut storage = Storage::in_memory();
        insert(&mut storage, "m1", &["p1"], 100);
        storage.check_write().unwrap();

        storage.refuse_writes_for_test(true);
        assert!(storage.check_write().is_err());
        // Reading is another matter.
        storage.check().unwrap();
        assert!(storage.measurement("m1", 0).unwrap().is_some());

        storage.refuse_writes_for_test(false);
        storage.check_write().unwrap();
        assert_eq!(storage.allowances().unwrap(), []);
    }

    #[test]
    fn the_room_that_is_taken_is_counted_the_same_as_it_is_read_from_a_file() {
        let file = TempFile::new("bytes");
        let counted = {
            let mut storage = Storage::open(&file.0, 100).unwrap();
            assert_eq!(storage.bytes(), 0);
            // Everything that changes what is stored, once.
            insert(&mut storage, "m1", &["p1", "p2"], 100);
            insert(&mut storage, "m2", &["p1", "p2", "p3"], 100);
            insert(&mut storage, "m3", &["p3"], 100);
            storage.record("m1", "p1", &failed("no route")).unwrap();
            storage
                .record("m2", "p2", &failed("\u{fc}ber \u{1f600}"))
                .unwrap();
            storage.fail_probe("p3", "the probe disconnected").unwrap();
            storage.fail_measurement("m1", "timed out").unwrap();
            let soon = NewMeasurement {
                id: "m4",
                request: &request(),
                probes: &[probe("p1")],
                created_at: 100,
                expires_at: 150,
            };
            storage.insert(&soon, 6).unwrap();
            // That pushed out the oldest, and this forgets the newest.
            assert_eq!(storage.measurement("m1", 0).unwrap(), None);
            assert_eq!(storage.expire(200).unwrap(), 1);
            assert_eq!(storage.tests(), 4);
            storage.bytes()
        };
        assert!(counted > 0);

        // Read from the file it is the same, but for the one test that was
        // still in progress, which opening the file fails.
        let storage = Storage::open(&file.0, 200).unwrap();
        assert_eq!(storage.interrupted(), 1);
        let reopened = storage.bytes();
        let interrupted = INTERRUPTED.len() as u64 + 7;
        assert_eq!(reopened, counted + interrupted);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_database_file_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let file = TempFile::new("private");

        let mut storage = Storage::open(&file.0, 100).unwrap();
        insert(&mut storage, "m1", &["p1"], 100);

        for suffix in ["", "-wal", "-shm"] {
            let mut path = file.0.clone().into_os_string();
            path.push(suffix);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{path:?}");
        }
    }

    #[test]
    fn opening_a_database_forgets_what_expired_while_the_api_was_down() {
        let file = TempFile::new("expired");
        {
            let mut storage = Storage::open(&file.0, 100).unwrap();
            insert(&mut storage, "m1", &["p1"], 100);
        }

        let storage = Storage::open(&file.0, 5000).unwrap();

        assert_eq!(storage.measurement("m1", 0).unwrap(), None);
        assert_eq!(storage.tests(), 0);
    }

    #[test]
    fn saved_allowances_replace_those_saved_before() {
        let file = TempFile::new("allowances");
        let saved = |kind: &str, key: &str, in_use: f64| (kind.to_owned(), key.to_owned(), in_use);
        {
            let mut storage = Storage::open(&file.0, 100).unwrap();
            let first = [
                saved("client", "website", 12.5),
                saved("anonymous", "192.0.2.1", 3.0),
            ];
            storage.save_allowances(&first, 100).unwrap();
            let second = [saved("client", "website", 20.0)];
            storage.save_allowances(&second, 160).unwrap();
        }

        let storage = Storage::open(&file.0, 200).unwrap();

        assert_eq!(
            storage.allowances().unwrap(),
            [StoredAllowance {
                kind: "client".to_owned(),
                key: "website".to_owned(),
                in_use: 20.0,
                saved_at: 160,
            }]
        );
    }

    #[test]
    fn a_database_of_something_else_is_not_touched() {
        let file = TempFile::new("foreign");
        {
            let db = Connection::open(&file.0).unwrap();
            db.execute_batch("CREATE TABLE notes (text TEXT); INSERT INTO notes VALUES ('mine');")
                .unwrap();
        }

        let refused = Storage::open(&file.0, 100).err().unwrap();

        assert!(matches!(refused, StorageError::Foreign), "{refused}");
        let db = Connection::open(&file.0).unwrap();
        let tables: i64 = db
            .query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get(0))
            .unwrap();
        assert_eq!(tables, 1);
        let journal: String = db
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(journal, "delete");
    }

    #[test]
    fn a_file_that_is_no_database_is_refused() {
        let file = TempFile::new("text");
        std::fs::write(&file.0, "client website 0123456789abcdef\n".repeat(40)).unwrap();

        let refused = Storage::open(&file.0, 100).err().unwrap();

        assert!(matches!(refused, StorageError::Database(_)), "{refused}");
    }

    #[test]
    fn a_database_from_a_newer_version_is_refused() {
        let file = TempFile::new("newer");
        drop(Storage::open(&file.0, 100).unwrap());
        {
            let db = Connection::open(&file.0).unwrap();
            db.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }

        let refused = Storage::open(&file.0, 100).err().unwrap();

        assert_eq!(
            refused.to_string(),
            "it was written by a newer version of the API (schema 2, this version knows 1)"
        );
    }
}
