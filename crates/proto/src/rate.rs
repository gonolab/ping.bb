//! Rate limits, as the API and the probe both enforce them.
//!
//! A limit is a token bucket: `tests` credits that refill evenly over `per`.
//! Someone who has used nothing can spend the whole amount at once, and gets
//! it back at a steady rate afterwards. There is no window to wait out and
//! no boundary at which the full amount comes back in one step.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// How many tests are allowed over how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub tests: u32,
    pub per: Duration,
}

impl Rate {
    pub const fn per_minute(tests: u32) -> Self {
        Self {
            tests,
            per: Duration::from_secs(60),
        }
    }

    pub const fn per_hour(tests: u32) -> Self {
        Self {
            tests,
            per: Duration::from_secs(60 * 60),
        }
    }

    /// Credits that come back per second.
    fn refill(self) -> f64 {
        f64::from(self.tests) / self.per.as_secs_f64()
    }
}

/// Why a request for credits was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortfall {
    /// What was asked for.
    pub cost: u32,
    /// What was there to take.
    pub remaining: u32,
    /// When the same request would pass. `None` if it never will, because it
    /// asks for more than the limit allows altogether.
    pub retry_after: Option<Duration>,
}

/// One bucket per key, all with the same [`Rate`] except the keys that
/// were given one of their own.
///
/// Only keys that have used something are stored; a key whose credits have
/// all come back is the same as one never seen and [`Buckets::sweep`] drops
/// it.
#[derive(Debug)]
pub struct Buckets<K> {
    rate: Rate,
    /// The keys that do not go by `rate`.
    own: HashMap<K, Rate>,
    used: HashMap<K, Used>,
}

#[derive(Debug, Clone, Copy)]
struct Used {
    /// Credits in use at `at`. They come back at the rate's pace.
    amount: f64,
    at: Instant,
}

impl<K: Hash + Eq> Buckets<K> {
    pub fn new(rate: Rate) -> Self {
        Self {
            rate,
            own: HashMap::new(),
            used: HashMap::new(),
        }
    }

    /// The rate of every key that has none of its own.
    pub fn rate(&self) -> Rate {
        self.rate
    }

    /// The rate `key` goes by.
    pub fn rate_of(&self, key: &K) -> Rate {
        self.own.get(key).copied().unwrap_or(self.rate)
    }

    /// Says which keys have a rate of their own, in place of those that had
    /// one before. What a key has in use stays in use: a key whose rate is
    /// lowered below that has nothing left until enough has come back.
    pub fn set_own_rates(&mut self, rates: HashMap<K, Rate>) {
        self.own = rates;
    }

    /// How many keys are being kept track of.
    pub fn len(&self) -> usize {
        self.used.len()
    }

    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }

    pub fn contains(&self, key: &K) -> bool {
        self.used.contains_key(key)
    }

    fn in_use(&self, key: &K, now: Instant) -> f64 {
        self.used.get(key).map_or(0.0, |used| {
            let returned =
                now.saturating_duration_since(used.at).as_secs_f64() * self.rate_of(key).refill();
            (used.amount - returned).max(0.0)
        })
    }

    /// Whole credits `key` can spend right now.
    pub fn remaining(&self, key: &K, now: Instant) -> u32 {
        let free = f64::from(self.rate_of(key).tests) - self.in_use(key, now);
        // A credit that is back but for a rounding error counts as back.
        (free + 1e-6).floor().max(0.0) as u32
    }

    /// How long until `key` has all of its credits again.
    pub fn full_in(&self, key: &K, now: Instant) -> Duration {
        seconds(self.in_use(key, now) / self.rate_of(key).refill())
    }

    /// Whether `key` could spend `cost` credits now, without spending them.
    pub fn check(&self, key: &K, cost: u32, now: Instant) -> Result<(), Shortfall> {
        let remaining = self.remaining(key, now);
        if cost <= remaining {
            return Ok(());
        }
        let rate = self.rate_of(key);
        let retry_after = (cost <= rate.tests).then(|| {
            let missing = f64::from(cost) - (f64::from(rate.tests) - self.in_use(key, now));
            seconds(missing / rate.refill())
        });
        Err(Shortfall {
            cost,
            remaining,
            retry_after,
        })
    }

    /// Spends `cost` credits of `key`, whether or not it has them. Call
    /// [`Buckets::check`] first; the two are separate so that several limits
    /// can be checked before any of them is charged.
    pub fn charge(&mut self, key: K, cost: u32, now: Instant) {
        let amount = self.in_use(&key, now) + f64::from(cost);
        self.used.insert(key, Used { amount, at: now });
    }

    /// [`Buckets::check`] and, if that passes, [`Buckets::charge`].
    pub fn take(&mut self, key: K, cost: u32, now: Instant) -> Result<(), Shortfall> {
        self.check(&key, cost, now)?;
        self.charge(key, cost, now);
        Ok(())
    }

    /// What each key has in use at `now`, for the keys that have anything
    /// in use: all there is to save for the limits to outlast a restart.
    pub fn in_use_all(&self, now: Instant) -> impl Iterator<Item = (&K, f64)> {
        self.used
            .keys()
            .map(move |key| (key, self.in_use(key, now)))
            .filter(|(_key, in_use)| *in_use > 0.0)
    }

    /// Puts back what [`Buckets::in_use_all`] reported for `key`, `age`
    /// ago: the credits have been coming back in the meantime. No more
    /// than the whole amount is ever in use, should the limit have been
    /// lowered since.
    pub fn restore(&mut self, key: K, in_use: f64, age: Duration, now: Instant) {
        let rate = self.rate_of(&key);
        let returned = age.as_secs_f64() * rate.refill();
        let amount = (in_use - returned).min(f64::from(rate.tests));
        // What was saved is read from a file, so it may not be a number.
        if in_use.is_finite() && amount > 0.0 {
            self.used.insert(key, Used { amount, at: now });
        }
    }

    /// Forgets the keys whose credits have all come back.
    pub fn sweep(&mut self, now: Instant) {
        let (rate, own) = (self.rate, &self.own);
        self.used.retain(|key, used| {
            let refill = own.get(key).copied().unwrap_or(rate).refill();
            let returned = now.saturating_duration_since(used.at).as_secs_f64() * refill;
            used.amount - returned > 0.0
        });
    }
}

/// Rounded up to whole seconds, which is what `Retry-After` can carry: a
/// caller that waits this long is never a moment too early.
fn seconds(seconds: f64) -> Duration {
    Duration::from_secs(seconds.max(0.0).ceil() as u64)
}

/// The address a limit is counted against.
///
/// An IPv6 address stands for its whole /64, because that is what a single
/// subscriber or host is usually given: counting each address on its own
/// would hand such a network 2^64 separate allowances. An IPv4 address that
/// arrives mapped into IPv6 counts as the IPv4 address it is.
pub fn address_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(address) => IpAddr::V4(address),
        IpAddr::V6(address) => {
            let network = u128::from(address) & !u128::from(u64::MAX);
            IpAddr::V6(network.into())
        }
    }
}

/// The IPv6 network of `bits` bits that `address` is in, or `None` for an
/// IPv4 address, mapped into IPv6 or not.
///
/// For what is counted over more than one [`address_key`]: a /64 is one
/// subscriber, but a /48 is what a single site or tunnel is handed, and
/// holds 65,536 of them.
pub fn ipv6_network(address: IpAddr, bits: u32) -> Option<IpAddr> {
    match address.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(address) => {
            let mask = u128::MAX.checked_shl(128 - bits.min(128)).unwrap_or(0);
            Some(IpAddr::V6((u128::from(address) & mask).into()))
        }
    }
}

/// The network around an address whose routers would give most of the
/// address away: the /24 of an IPv4 address, the /48 of an IPv6 address.
/// Both the API and the probe keep such routers out of a probe's results,
/// each for the addresses of the probe that it knows.
pub fn network_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(address) => IpAddr::V4((u32::from(address) & !0xff).into()),
        IpAddr::V6(address) => IpAddr::V6((u128::from(address) & !((1 << 80) - 1)).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "someone";

    #[test]
    fn the_network_around_an_address_is_its_24_or_its_48() {
        let network = |address: &str| network_of(address.parse().unwrap()).to_string();

        assert_eq!(network("198.51.100.77"), "198.51.100.0");
        assert_eq!(network("::ffff:198.51.100.77"), "198.51.100.0");
        assert_eq!(network("2001:db8:12:3456::1"), "2001:db8:12::");
    }

    #[test]
    fn an_ipv6_address_is_in_networks_of_any_size() {
        let address: IpAddr = "2001:db8:1234:5678:9abc::1".parse().unwrap();
        let network = |bits| ipv6_network(address, bits).map(|network| network.to_string());

        assert_eq!(network(32).as_deref(), Some("2001:db8::"));
        assert_eq!(network(48).as_deref(), Some("2001:db8:1234::"));
        assert_eq!(network(64), Some(address_key(address).to_string()));
        assert_eq!(network(128), Some(address.to_string()));
        assert_eq!(network(0).as_deref(), Some("::"));
        // An IPv4 address is in none, however it is written.
        assert_eq!(ipv6_network("192.0.2.1".parse().unwrap(), 48), None);
        assert_eq!(ipv6_network("::ffff:192.0.2.1".parse().unwrap(), 48), None);
    }

    fn after(start: Instant, seconds: u64) -> Instant {
        start + Duration::from_secs(seconds)
    }

    #[test]
    fn a_key_with_a_rate_of_its_own_goes_by_that_rate() {
        let now = Instant::now();
        let mut buckets = Buckets::new(Rate::per_hour(10));
        buckets.set_own_rates(HashMap::from([("big", Rate::per_hour(100))]));

        assert_eq!(buckets.rate_of(&"big"), Rate::per_hour(100));
        assert_eq!(buckets.rate_of(&"small"), Rate::per_hour(10));
        assert!(buckets.take("big", 60, now).is_ok());
        assert_eq!(buckets.remaining(&"big", now), 40);
        assert!(buckets.take("small", 60, now).is_err());
        // Sixty of a hundred per hour are back after thirty-six minutes.
        assert_eq!(buckets.full_in(&"big", now), Duration::from_secs(36 * 60));
        let later = now + Duration::from_secs(18 * 60);
        assert_eq!(buckets.remaining(&"big", later), 70);

        buckets.sweep(later);
        assert!(buckets.contains(&"big"));
        buckets.sweep(now + Duration::from_secs(36 * 60));
        assert!(!buckets.contains(&"big"));
    }

    #[test]
    fn a_rate_lowered_under_what_is_in_use_leaves_nothing_until_it_is_back() {
        let now = Instant::now();
        let mut buckets = Buckets::new(Rate::per_hour(100));
        buckets.charge("key", 60, now);

        buckets.set_own_rates(HashMap::from([("key", Rate::per_hour(20))]));

        assert_eq!(buckets.remaining(&"key", now), 0);
        // Forty too many, at twenty an hour.
        let shortfall = buckets.check(&"key", 1, now).unwrap_err();
        assert_eq!(
            shortfall.retry_after,
            Some(Duration::from_secs(41 * 3 * 60))
        );
        // Without a rate of its own it is back on the common one.
        buckets.set_own_rates(HashMap::new());
        assert_eq!(buckets.remaining(&"key", now), 40);
    }

    #[test]
    fn the_whole_amount_can_be_spent_at_once_but_no_more() {
        let now = Instant::now();
        let mut buckets = Buckets::new(Rate::per_minute(10));

        assert_eq!(buckets.remaining(&KEY, now), 10);
        assert_eq!(buckets.take(KEY, 10, now), Ok(()));
        assert_eq!(buckets.remaining(&KEY, now), 0);
        assert_eq!(
            buckets.take(KEY, 1, now),
            Err(Shortfall {
                cost: 1,
                remaining: 0,
                retry_after: Some(Duration::from_secs(6)),
            })
        );
        // A refusal costs nothing.
        assert_eq!(buckets.full_in(&KEY, now), Duration::from_secs(60));
    }

    #[test]
    fn credits_come_back_evenly() {
        let start = Instant::now();
        let mut buckets = Buckets::new(Rate::per_minute(10));
        buckets.charge(KEY, 10, start);

        assert_eq!(buckets.remaining(&KEY, after(start, 5)), 0);
        assert_eq!(buckets.remaining(&KEY, after(start, 6)), 1);
        assert_eq!(buckets.remaining(&KEY, after(start, 30)), 5);
        assert_eq!(buckets.remaining(&KEY, after(start, 60)), 10);
        // And never more than the limit, however long the wait.
        assert_eq!(buckets.remaining(&KEY, after(start, 6000)), 10);
        assert_eq!(
            buckets.full_in(&KEY, after(start, 45)),
            Duration::from_secs(15)
        );
    }

    #[test]
    fn the_wait_is_for_what_is_missing() {
        let start = Instant::now();
        let mut buckets = Buckets::new(Rate::per_minute(10));
        buckets.charge(KEY, 8, start);

        let shortfall = buckets.check(&KEY, 5, start).unwrap_err();
        assert_eq!(shortfall.remaining, 2);
        // Three more credits at one per six seconds.
        assert_eq!(shortfall.retry_after, Some(Duration::from_secs(18)));
        assert!(buckets.check(&KEY, 5, after(start, 17)).is_err());
        assert_eq!(buckets.check(&KEY, 5, after(start, 18)), Ok(()));
    }

    #[test]
    fn asking_for_more_than_the_limit_never_passes() {
        let buckets: Buckets<&str> = Buckets::new(Rate::per_minute(10));

        let shortfall = buckets.check(&KEY, 11, Instant::now()).unwrap_err();
        assert_eq!(shortfall.retry_after, None);
        assert_eq!(shortfall.remaining, 10);
    }

    #[test]
    fn keys_do_not_share_credits() {
        let now = Instant::now();
        let mut buckets = Buckets::new(Rate::per_minute(10));
        buckets.charge("one", 10, now);

        assert_eq!(buckets.remaining(&"one", now), 0);
        assert_eq!(buckets.remaining(&"other", now), 10);
    }

    #[test]
    fn a_sweep_forgets_only_keys_that_are_full_again() {
        let start = Instant::now();
        let mut buckets = Buckets::new(Rate::per_minute(10));
        buckets.charge("light", 1, start);
        buckets.charge("heavy", 10, start);

        buckets.sweep(after(start, 10));
        assert!(!buckets.contains(&"light"));
        assert!(buckets.contains(&"heavy"));
        assert_eq!(buckets.remaining(&"heavy", after(start, 10)), 1);

        buckets.sweep(after(start, 60));
        assert!(buckets.is_empty());
    }

    #[test]
    fn an_ipv6_address_counts_as_its_slash_64() {
        let key = |text: &str| address_key(text.parse().unwrap());

        assert_eq!(key("2001:db8:1:2:3:4:5:6"), key("2001:db8:1:2::1"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("2001:db8:1:2:3:4:5:6").to_string(), "2001:db8:1:2::");
    }

    #[test]
    fn an_ipv4_address_counts_as_itself_even_when_mapped() {
        let key = |text: &str| address_key(text.parse().unwrap());

        assert_eq!(key("192.0.2.7").to_string(), "192.0.2.7");
        assert_ne!(key("192.0.2.7"), key("192.0.2.8"));
        assert_eq!(key("::ffff:192.0.2.7"), key("192.0.2.7"));
    }

    #[test]
    fn what_is_in_use_can_be_saved_and_put_back_later() {
        let start = Instant::now();
        let mut buckets = Buckets::new(Rate::per_minute(60));
        buckets.charge("busy", 30, start);
        buckets.charge("done", 5, start);

        // Ten seconds on, ten credits are back; "done" has all of its own.
        let later = after(start, 10);
        let mut saved: Vec<(&str, f64)> = buckets
            .in_use_all(later)
            .map(|(key, in_use)| (*key, in_use))
            .collect();
        saved.sort_by_key(|(key, _)| *key);
        assert_eq!(saved, [("busy", 20.0)]);

        // Restored five seconds after it was saved, on another clock.
        let restart = Instant::now();
        let mut restored = Buckets::new(Rate::per_minute(60));
        restored.restore("busy", 20.0, Duration::from_secs(5), restart);

        assert_eq!(restored.remaining(&"busy", restart), 45);
        assert_eq!(restored.remaining(&"busy", after(restart, 15)), 60);
    }

    #[test]
    fn nothing_is_restored_that_has_come_back_or_never_made_sense() {
        let now = Instant::now();
        let mut buckets = Buckets::new(Rate::per_minute(60));

        buckets.restore("old", 20.0, Duration::from_secs(20), now);
        buckets.restore("negative", -3.0, Duration::ZERO, now);
        buckets.restore("nonsense", f64::NAN, Duration::ZERO, now);
        assert!(buckets.is_empty());

        // More than a lowered limit allows is cut down to that limit.
        buckets.restore("heavy", 500.0, Duration::ZERO, now);
        assert_eq!(buckets.remaining(&"heavy", now), 0);
        assert_eq!(buckets.full_in(&"heavy", now), Duration::from_secs(60));
    }
}
