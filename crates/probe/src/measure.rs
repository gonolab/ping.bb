//! Pieces the measurements share.

use std::io;
use std::time::Duration;

use pingbb_proto::measurement::OptionsError;

use crate::admission::Refused;
use crate::dns::DnsError;
use crate::http::HttpError;
use crate::target::TargetError;

/// Large enough for the biggest reply we can provoke plus its IP header.
pub const RECEIVE_BUFFER_LEN: usize = 2048;

#[derive(Debug, thiserror::Error)]
pub enum MeasureError {
    #[error("invalid options: {0}")]
    Options(#[from] OptionsError),
    #[error(transparent)]
    Target(#[from] TargetError),
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error("socket: {0}")]
    Socket(#[from] io::Error),
    #[error(transparent)]
    Dns(#[from] DnsError),
    #[error(transparent)]
    Http(#[from] HttpError),
}

/// The identifier of one measurement's echo requests, which tells their
/// answers from everybody else's. It is picked at random: one that follows
/// from the last can be worked out by whoever was measured a moment ago,
/// who could then answer for the target of the next measurement. Two
/// measurements that run at once can draw the same one; they are still told
/// apart by their targets, see [`crate::icmp::Message::answers`].
pub fn random_identifier() -> u16 {
    fastrand::u16(..)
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
    fn identifiers_do_not_follow_from_one_another() {
        let drawn: Vec<u16> = (0..64).map(|_| random_identifier()).collect();
        let steps: std::collections::HashSet<u16> = drawn
            .windows(2)
            .map(|pair| pair[1].wrapping_sub(pair[0]))
            .collect();

        // A counter takes the same step every time.
        assert!(steps.len() > 32, "{drawn:?}");
    }
}
