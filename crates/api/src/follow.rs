//! Following the files the API is configured with.
//!
//! The tokens, the probe locations and the blocklist are files an operator
//! edits while the API runs. The API reads each when it starts and looks at
//! it again every few seconds, so that a new token works, and somebody who
//! asks to be left alone is left alone, without a restart, which would drop
//! every probe and fail every test in progress.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tracing::error;

/// How often a file is looked at.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(5);

/// Turns the text of a file into what it stands for, or says what is wrong
/// with it.
pub type Parse<T> = fn(&str) -> Result<T, String>;

/// A file and what it last held.
pub struct FollowedFile<T> {
    path: PathBuf,
    parse: Parse<T>,
    /// The contents when the file was last looked at, or why it could not
    /// be read. Kept to tell when either changes.
    seen: Result<String, String>,
}

/// What looking at a file again found.
#[derive(Debug, PartialEq, Eq)]
pub enum Change<T> {
    Unchanged,
    /// The file holds something new.
    Replaced(T),
    /// The file changed into something that cannot be used, so what it held
    /// before stays in force. Reported once, not on every look.
    Rejected(String),
}

impl<T: Send + 'static> FollowedFile<T> {
    /// Reads the file for the first time. A file that cannot be used is an
    /// error here: an API that starts without what it was told to enforce
    /// would let in, or measure, what it must not.
    pub fn open(path: &Path, parse: Parse<T>) -> Result<(Self, T), String> {
        let text = read(path)?;
        let parsed = parse(&text)?;
        let file = Self {
            path: path.to_owned(),
            parse,
            seen: Ok(text),
        };
        Ok((file, parsed))
    }

    /// Reads the file again.
    pub async fn check(&mut self) -> Change<T> {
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
    fn digest(&mut self, now: Result<String, String>) -> Change<T> {
        if now == self.seen {
            return Change::Unchanged;
        }
        self.seen = now;
        match &self.seen {
            Ok(text) => match (self.parse)(text) {
                Ok(parsed) => Change::Replaced(parsed),
                Err(problem) => Change::Rejected(problem),
            },
            Err(problem) => Change::Rejected(problem.clone()),
        }
    }

    /// Starts the background task that hands what the file holds to `apply`
    /// whenever it changes. `what` names the file in the log.
    pub fn follow(mut self, what: &'static str, mut apply: impl FnMut(T) + Send + 'static) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(RELOAD_INTERVAL);
            // The first tick is immediate, and the file was only just read.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match self.check().await {
                    Change::Unchanged => {}
                    Change::Replaced(parsed) => apply(parsed),
                    Change::Rejected(problem) => error!(
                        file = %self.path.display(),
                        problem,
                        "the {what} file cannot be used; keeping what it held before"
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
    use pingbb_proto::blocklist::Blocklist;

    use super::*;

    fn parse(text: &str) -> Result<Blocklist, String> {
        Blocklist::parse(text).map_err(|error| error.to_string())
    }

    fn file(text: &str) -> FollowedFile<Blocklist> {
        FollowedFile {
            path: PathBuf::from("blocklist"),
            parse,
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
