//! Following the blocklist file.
//!
//! What the file holds is described at [`pingbb_proto::blocklist`]. The API
//! reads it when it starts and looks at it again every few seconds, so that
//! somebody who asks to be left alone is left alone without a restart, which
//! would drop every probe and forget every result.

use std::path::{Path, PathBuf};
use std::time::Duration;

use pingbb_proto::blocklist::Blocklist;
use tracing::{error, info};

use crate::state::AppState;

/// How often the file is looked at.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(5);

/// The blocklist file and what it last held.
pub struct BlocklistFile {
    path: PathBuf,
    /// The contents when the file was last looked at, or why it could not
    /// be read. Kept to tell when either changes.
    seen: Result<String, String>,
}

/// What looking at the file again found.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Unchanged,
    /// The file holds a new list.
    Replaced(Blocklist),
    /// The file changed into something that cannot be used, so the list
    /// stays as it was. Reported once, not on every look.
    Rejected(String),
}

impl BlocklistFile {
    /// Reads the file for the first time. A file that cannot be used is an
    /// error here: an API that starts without the list it was told to
    /// enforce would measure what it must not.
    pub fn open(path: &Path) -> Result<(Self, Blocklist), String> {
        let text = read(path)?;
        let list = Blocklist::parse(&text).map_err(|error| error.to_string())?;
        let file = Self {
            path: path.to_owned(),
            seen: Ok(text),
        };
        Ok((file, list))
    }

    /// Reads the file again.
    pub async fn check(&mut self) -> Change {
        let path = self.path.clone();
        // Off the async threads: the file may sit on a slow disk.
        let now = tokio::task::spawn_blocking(move || read(&path))
            .await
            .unwrap_or_else(|error| Err(error.to_string()));
        self.digest(now)
    }

    /// Compares what the file holds `now` with what it held before. The
    /// contents are compared, not the modification time, which does not
    /// always move when a file is replaced.
    fn digest(&mut self, now: Result<String, String>) -> Change {
        if now == self.seen {
            return Change::Unchanged;
        }
        self.seen = now;
        match &self.seen {
            Ok(text) => match Blocklist::parse(text) {
                Ok(list) => Change::Replaced(list),
                Err(error) => Change::Rejected(error.to_string()),
            },
            Err(problem) => Change::Rejected(problem.clone()),
        }
    }

    /// Starts the background task that keeps the API's blocklist in step
    /// with the file.
    pub fn follow(mut self, state: AppState) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(RELOAD_INTERVAL);
            // The first tick is immediate, and the file was only just read.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match self.check().await {
                    Change::Unchanged => {}
                    Change::Replaced(list) => {
                        let (names, networks) = (list.domain_count(), list.networks().len());
                        // Not if only a comment changed.
                        if state.set_blocklist(list) {
                            info!(names, networks, "blocklist reloaded");
                        }
                    }
                    Change::Rejected(problem) => error!(
                        file = %self.path.display(),
                        problem,
                        "the blocklist file cannot be used; keeping the list as it was"
                    ),
                }
            }
        });
    }
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str) -> BlocklistFile {
        BlocklistFile {
            path: PathBuf::from("blocklist"),
            seen: Ok(text.to_owned()),
        }
    }

    fn ok(text: &str) -> Result<String, String> {
        Ok(text.to_owned())
    }

    #[test]
    fn a_file_that_stays_the_same_changes_nothing() {
        let mut file = file("example.com\n");

        assert_eq!(file.digest(ok("example.com\n")), Change::Unchanged);
    }

    #[test]
    fn new_contents_replace_the_list() {
        let mut file = file("example.com\n");

        let change = file.digest(ok("example.com\n192.0.2.0/24\n"));

        let expected = Blocklist::parse("example.com\n192.0.2.0/24\n").unwrap();
        assert_eq!(change, Change::Replaced(expected));
        assert_eq!(
            file.digest(ok("example.com\n192.0.2.0/24\n")),
            Change::Unchanged
        );
    }

    #[test]
    fn a_mistake_is_reported_once_and_mending_it_replaces_the_list() {
        let mut file = file("example.com\n");

        let change = file.digest(ok("example.com\n192.0.2.1/24\n"));
        assert!(matches!(&change, Change::Rejected(problem) if problem.starts_with("line 2: ")));
        assert_eq!(
            file.digest(ok("example.com\n192.0.2.1/24\n")),
            Change::Unchanged
        );

        let mended = file.digest(ok("example.com\n192.0.2.0/24\n"));
        assert!(matches!(mended, Change::Replaced(_)));
    }

    #[test]
    fn a_file_that_goes_missing_is_reported_once_and_read_again_when_it_is_back() {
        let mut file = file("example.com\n");
        let missing = || Err("No such file or directory".to_owned());

        assert_eq!(
            file.digest(missing()),
            Change::Rejected("No such file or directory".to_owned())
        );
        assert_eq!(file.digest(missing()), Change::Unchanged);

        // Even with the contents it had before: the list may have been
        // replaced by hand in between, and the file is what counts.
        let back = file.digest(ok("example.com\n"));
        assert!(matches!(back, Change::Replaced(_)));
    }
}
