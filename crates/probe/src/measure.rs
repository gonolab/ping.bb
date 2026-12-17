//! Pieces the measurements share.

use std::io;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use pingbb_proto::measurement::OptionsError;

use crate::dns::DnsError;
use crate::http::HttpError;
use crate::target::TargetError;
use crate::throttle::Throttled;

/// Large enough for the biggest reply we can provoke plus its IP header.
pub const RECEIVE_BUFFER_LEN: usize = 2048;

#[derive(Debug, thiserror::Error)]
pub enum MeasureError {
    #[error("invalid options: {0}")]
    Options(#[from] OptionsError),
    #[error(transparent)]
    Target(#[from] TargetError),
    #[error(transparent)]
    Throttled(#[from] Throttled),
    #[error("ICMP socket: {0}")]
    Socket(#[from] io::Error),
    #[error(transparent)]
    Dns(#[from] DnsError),
    #[error(transparent)]
    Http(#[from] HttpError),
}

/// Identifiers differ between concurrent measurements in this process and are
/// offset by the process ID so separate probe processes rarely collide.
pub fn next_identifier() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    (std::process::id() as u16).wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Milliseconds with microsecond precision.
pub fn millis(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 1_000_000.0).round() / 1_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn millis_keeps_microsecond_precision() {
        assert_eq!(millis(Duration::from_micros(4_123)), 4.123);
        assert_eq!(millis(Duration::from_nanos(1_499)), 0.001);
        assert_eq!(millis(Duration::from_secs(2)), 2000.0);
    }

    #[test]
    fn identifiers_are_handed_out_in_sequence() {
        let first = next_identifier();
        assert_eq!(next_identifier(), first.wrapping_add(1));
    }
}
