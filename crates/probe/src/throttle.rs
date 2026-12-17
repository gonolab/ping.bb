//! The probe's own cap on how often it measures one address.
//!
//! The API limits how many tests are aimed at one target, but it counts by
//! the name it was given. Only the probe sees the address behind a name, so
//! only here can many names for one address be recognised as one target. The
//! cap also holds if the API misbehaves, which matters to whoever hosts the
//! probe: the traffic leaves from their network.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use pingbb_proto::rate::{Buckets, Rate, address_key};

/// With more addresses than this on record, those whose allowance is back
/// are forgotten before another is added.
const SWEEP_ABOVE: usize = 256;

/// Counts the tests a probe runs against each address.
pub struct Throttle {
    /// `None` puts no cap on anything.
    buckets: Option<Mutex<Buckets<IpAddr>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "this probe measures one address at most {limit} times per minute and has reached that for \
     {address}; try again in {} s",
    .retry_after.as_secs().max(1)
)]
pub struct Throttled {
    pub address: IpAddr,
    pub limit: u32,
    pub retry_after: Duration,
}

impl Throttle {
    /// For measurements someone runs by hand on the probe's own machine.
    pub fn unlimited() -> Self {
        Self { buckets: None }
    }

    pub fn per_minute(tests: u32) -> Self {
        let buckets = Buckets::new(Rate::per_minute(tests));
        Self {
            buckets: Some(Mutex::new(buckets)),
        }
    }

    /// Counts one test against `address`, or refuses it. An IPv6 address
    /// stands for its /64, as everywhere limits are counted.
    pub fn admit(&self, address: IpAddr) -> Result<(), Throttled> {
        self.admit_at(address, Instant::now())
    }

    fn admit_at(&self, address: IpAddr, now: Instant) -> Result<(), Throttled> {
        let Some(buckets) = &self.buckets else {
            return Ok(());
        };
        // A panic cannot leave the counts half-updated.
        let mut buckets = buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if buckets.len() > SWEEP_ABOVE {
            buckets.sweep(now);
        }
        let limit = buckets.rate().tests;
        buckets
            .take(address_key(address), 1, now)
            .map_err(|shortfall| Throttled {
                address,
                limit,
                retry_after: shortfall.retry_after.unwrap_or_default(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_address_is_measured_only_so_often() {
        let now = Instant::now();
        let throttle = Throttle::per_minute(3);

        for _ in 0..3 {
            assert_eq!(throttle.admit_at(address("192.0.2.1"), now), Ok(()));
        }
        let refused = throttle.admit_at(address("192.0.2.1"), now).unwrap_err();

        assert_eq!(refused.retry_after, Duration::from_secs(20));
        assert_eq!(
            refused.to_string(),
            "this probe measures one address at most 3 times per minute and has reached that \
             for 192.0.2.1; try again in 20 s"
        );
        // Other addresses are measured as before.
        assert_eq!(throttle.admit_at(address("192.0.2.2"), now), Ok(()));
    }

    #[test]
    fn an_address_can_be_measured_again_after_a_while() {
        let start = Instant::now();
        let throttle = Throttle::per_minute(3);
        for _ in 0..3 {
            throttle.admit_at(address("192.0.2.1"), start).unwrap();
        }

        let later = start + Duration::from_secs(20);
        assert_eq!(throttle.admit_at(address("192.0.2.1"), later), Ok(()));
        assert!(throttle.admit_at(address("192.0.2.1"), later).is_err());
    }

    #[test]
    fn addresses_of_one_ipv6_network_are_one_target() {
        let now = Instant::now();
        let throttle = Throttle::per_minute(1);

        throttle.admit_at(address("2001:db8::1"), now).unwrap();

        assert!(throttle.admit_at(address("2001:db8::2"), now).is_err());
        assert_eq!(throttle.admit_at(address("2001:db8:0:1::1"), now), Ok(()));
    }

    #[test]
    fn without_a_cap_everything_is_let_through() {
        let throttle = Throttle::unlimited();

        for _ in 0..1000 {
            assert_eq!(throttle.admit(address("192.0.2.1")), Ok(()));
        }
    }

    #[test]
    fn addresses_that_are_within_their_allowance_again_are_forgotten() {
        let start = Instant::now();
        let throttle = Throttle::per_minute(3);
        for host in 0..=SWEEP_ABOVE as u32 {
            let address = IpAddr::V4((0xc633_6400 + host).into());
            throttle.admit_at(address, start).unwrap();
        }
        let tracked = || throttle.buckets.as_ref().unwrap().lock().unwrap().len();
        assert_eq!(tracked(), SWEEP_ABOVE + 1);

        let later = start + Duration::from_secs(60);
        throttle.admit_at(address("192.0.2.1"), later).unwrap();

        assert_eq!(tracked(), 1);
    }
}
