//! What the probe prints: results to standard output, its log to standard
//! error.
//!
//! `println!` and `eprintln!` panic when the write fails, and the probe is
//! built to abort on a panic. Standard error fails when what reads it is
//! gone, which under systemd happens to every service whenever the journal
//! is restarted: the next line a probe logged would end it, and the line
//! after its restart would end it again. A line that cannot be written is
//! dropped instead. Nothing the probe does depends on its log.

use std::fmt;
use std::io::{self, Write};

/// Prints a line of a result to standard output.
macro_rules! say {
    () => { $crate::output::line(&mut std::io::stdout().lock(), format_args!("")) };
    ($($arg:tt)*) => { $crate::output::line(&mut std::io::stdout().lock(), format_args!($($arg)*)) };
}

/// Writes a line to the log, which is standard error.
macro_rules! log {
    ($($arg:tt)*) => { $crate::output::line(&mut std::io::stderr().lock(), format_args!($($arg)*)) };
}

/// Writes one line, or nothing at all if it cannot be written.
pub fn line(to: &mut impl Write, text: fmt::Arguments<'_>) {
    let _: io::Result<()> = writeln!(to, "{text}");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where nobody reads any more.
    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn a_line_that_cannot_be_written_is_dropped() {
        line(&mut Closed, format_args!("connected to {}", "the API"));

        let mut written = Vec::new();
        line(&mut written, format_args!("connected to {}", "the API"));
        assert_eq!(written, b"connected to the API\n");
    }
}
