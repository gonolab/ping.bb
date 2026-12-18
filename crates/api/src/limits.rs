//! How much anyone may ask of the probes.
//!
//! Two limits apply to every measurement, both counted in tests: one test
//! is one probe running one measurement, so a measurement on five probes
//! costs five. The heavier kinds of measurement count as more than one test
//! each against the caller's allowance; see
//! [`pingbb_proto::measurement::MeasurementRequest::cost`]. Against the
//! target every test counts as one, since what reaches the target is about
//! the same whatever the kind: the extra packets of a traceroute go to the
//! routers on the way.
//!
//! - **Per caller.** A client token has an allowance, and so has every
//!   address that calls without a token. This bounds what one caller can
//!   ask of the probes altogether.
//!   The addresses of one IPv6 network share a wider allowance on top of
//!   that, see [`Limits::anonymous_per_48`]: addresses are what such a
//!   network has no shortage of.
//! - **Per target.** All callers together can only aim so many tests at one
//!   target. This is what keeps the probes from being turned into a flood
//!   against somebody: without it, many callers, or one caller with many
//!   addresses, could each stay within their own allowance and still do it.
//!   A name counts as the domain it was registered under, see
//!   [`target_key`]: the names under a domain are its owner's to make up,
//!   and anyone can make up as many as they like in a request.
//!
//! A measurement that breaks either limit is refused as a whole and costs
//! nothing.
//!
//! A third limit is counted in requests, of any kind: reading a result or
//! the list of probes puts no load on a probe, but it does on the API, and
//! nothing above keeps a caller from asking a thousand times a second.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use pingbb_proto::rate::{Buckets, Rate, Shortfall, address_key, ipv6_network};

/// Addresses and targets that are kept track of at the same time. Past
/// this, measurements from new addresses or against new targets are refused
/// until older entries have refilled, so that memory stays bounded however
/// many addresses a flood comes from.
const MAX_TRACKED: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// For each client token.
    pub client: Rate,
    /// For each address that calls without a token.
    pub anonymous: Rate,
    /// For all the addresses of one IPv6 /48 that call without a token,
    /// together. An address is a /64 here, and a /48 holds 65,536 of them
    /// and is what one site, or one free tunnel, is handed: without this,
    /// whoever has one has that many allowances.
    pub anonymous_per_48: Rate,
    /// The same for one IPv6 /32, which is what a provider is handed, and
    /// what its customers share.
    pub anonymous_per_32: Rate,
    /// For each target, over all callers together.
    pub target: Rate,
    /// For each caller, in requests to the API, whatever they ask.
    pub requests: Rate,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            client: Rate::per_hour(1000),
            anonymous: Rate::per_hour(100),
            anonymous_per_48: Rate::per_hour(400),
            anonymous_per_32: Rate::per_hour(6400),
            target: Rate::per_minute(100),
            // A page that follows a measurement asks twice a second.
            requests: Rate::per_minute(600),
        }
    }
}

/// Who a request is counted against.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Caller {
    /// A client token, by the name it is listed under.
    Client(String),
    /// No token. Counted by address; see [`address_key`] for what an address
    /// is here.
    Anonymous(IpAddr),
}

impl Caller {
    pub fn anonymous(address: IpAddr) -> Self {
        Self::Anonymous(address_key(address))
    }

    pub fn is_anonymous(&self) -> bool {
        matches!(self, Self::Anonymous(_))
    }
}

/// How the caller appears in the log.
impl fmt::Display for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(name) => write!(f, "client:{name}"),
            Self::Anonymous(address) => write!(f, "anonymous:{address}"),
        }
    }
}

/// Where a caller stands with its allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    pub rate: Rate,
    pub remaining: u32,
    /// Until the whole allowance is back.
    pub reset: Duration,
}

/// Why a measurement was not let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The caller's own allowance does not cover it.
    Caller { quota: Quota, shortfall: Shortfall },
    /// The addresses of the caller's IPv6 network, which is this many bits
    /// wide, have together used what they may without a token.
    Network {
        prefix: u32,
        rate: Rate,
        shortfall: Shortfall,
        quota: Quota,
    },
    /// The target has been measured too much, by anyone.
    Target {
        /// What the limit was counted against; see [`target_key`].
        target: String,
        rate: Rate,
        shortfall: Shortfall,
        quota: Quota,
    },
    /// Too many callers or targets are being kept track of.
    Overloaded,
}

/// What the limit of a target is counted against, given where a
/// measurement sends its traffic
/// ([`pingbb_proto::measurement::MeasurementRequest::aim`]).
///
/// An address stands for itself. A name stands for its registered domain,
/// the part somebody pays for: `a.example.com` and `b.example.com` are both
/// `example.com`, and `www.example.co.uk` is `example.co.uk`. Every name
/// under a domain usually leads to the same servers, the domain's name
/// servers at the very least, so counting each on its own would let a
/// caller get around the limit by inventing names.
///
/// Where a registered domain starts is read off the Public Suffix List,
/// which also knows the services that hand out names to their users:
/// `alice.github.io` and `bob.github.io` are two targets. A name the list
/// has nothing to say about, such as `localhost`, stands for itself.
pub fn target_key(aim: &str) -> &str {
    if aim.parse::<IpAddr>().is_ok() {
        return aim;
    }
    psl::domain_str(aim).unwrap_or(aim)
}

/// What a measurement takes from the two limits, in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub caller: u32,
    pub target: u32,
}

/// A measurement of which every test counts as one.
impl From<u32> for Cost {
    fn from(tests: u32) -> Self {
        Self {
            caller: tests,
            target: tests,
        }
    }
}

/// The kinds of caller, as a saved allowance names them.
const CLIENT: &str = "client";
const ANONYMOUS: &str = "anonymous";
/// The IPv6 networks that callers without a token are counted in together,
/// by their width in bits, with what a saved allowance calls each.
const NETWORKS: [(u32, &str); 2] = [(48, "anonymous/48"), (32, "anonymous/32")];

pub(crate) struct Limiter {
    clients: Buckets<String>,
    anonymous: Buckets<IpAddr>,
    /// What the addresses of each of the [`NETWORKS`] have used together.
    /// An entry here is charged along with one in `anonymous` and is gone
    /// as soon, so there are never more of these than of those.
    networks: [Buckets<IpAddr>; 2],
    targets: Buckets<String>,
    client_requests: Buckets<String>,
    anonymous_requests: Buckets<IpAddr>,
}

impl Limiter {
    pub fn new(limits: Limits) -> Self {
        Self {
            clients: Buckets::new(limits.client),
            anonymous: Buckets::new(limits.anonymous),
            networks: [
                Buckets::new(limits.anonymous_per_48),
                Buckets::new(limits.anonymous_per_32),
            ],
            targets: Buckets::new(limits.target),
            client_requests: Buckets::new(limits.requests),
            anonymous_requests: Buckets::new(limits.requests),
        }
    }

    /// Counts one request of `caller`, or says how long it has to wait. A
    /// request that is turned away is not counted, so a caller that keeps
    /// asking gets through at the pace the limit allows.
    pub fn admit_request(&mut self, caller: &Caller, now: Instant) -> Result<(), Duration> {
        let taken = match caller {
            Caller::Client(name) => self.client_requests.take(name.clone(), 1, now),
            Caller::Anonymous(address) => {
                let requests = &mut self.anonymous_requests;
                if !requests.contains(address) && requests.len() >= MAX_TRACKED {
                    requests.sweep(now);
                    // A request is cheap, and an entry lasts a fraction of
                    // a second: with this many addresses at once, counting
                    // them is no longer what protects the API.
                    if requests.len() >= MAX_TRACKED {
                        return Ok(());
                    }
                }
                requests.take(*address, 1, now)
            }
        };
        taken.map_err(|shortfall| shortfall.retry_after.unwrap_or(Duration::from_secs(1)))
    }

    /// Says which clients have an allowance of their own, by name, in
    /// place of those that had one before. It refills over the same time as
    /// everybody's.
    pub fn set_client_limits(&mut self, limits: HashMap<String, u32>) {
        let per = self.clients.rate().per;
        let rates = limits
            .into_iter()
            .map(|(name, tests)| (name, Rate { tests, per }))
            .collect();
        self.clients.set_own_rates(rates);
    }

    /// What `caller` may still ask for. For an address in an IPv6 network
    /// that is what its network has left, if that is less than its own.
    pub fn quota(&self, caller: &Caller, now: Instant) -> Quota {
        match caller {
            Caller::Client(name) => quota(&self.clients, name, now),
            Caller::Anonymous(address) => {
                let mut own = quota(&self.anonymous, address, now);
                for (network, shared) in self.networks_of(*address) {
                    let left = shared.remaining(&network, now);
                    if left < own.remaining {
                        own.remaining = left;
                        // No sooner than this; when exactly depends on what
                        // the neighbours do.
                        own.reset = own.reset.max(shared.full_in(&network, now));
                    }
                }
                own
            }
        }
    }

    /// The networks `address` is counted in besides itself, each with what
    /// it is counted against, the narrowest first.
    fn networks_of(&self, address: IpAddr) -> impl Iterator<Item = (IpAddr, &Buckets<IpAddr>)> {
        let networks = NETWORKS.iter().zip(&self.networks);
        networks
            .filter_map(move |((bits, _), shared)| Some((ipv6_network(address, *bits)?, shared)))
    }

    /// Charges a measurement against `target` to the caller and to the
    /// target, or to neither. Returns what the caller has left.
    pub fn admit(
        &mut self,
        caller: &Caller,
        target: &str,
        cost: impl Into<Cost>,
        now: Instant,
    ) -> Result<Quota, Refusal> {
        let cost = cost.into();
        let checked = match caller {
            Caller::Client(name) => self.clients.check(name, cost.caller, now),
            Caller::Anonymous(address) => self.anonymous.check(address, cost.caller, now),
        };
        if let Err(shortfall) = checked {
            let quota = self.quota(caller, now);
            return Err(Refusal::Caller { quota, shortfall });
        }
        if let Caller::Anonymous(address) = caller {
            let networks = NETWORKS.iter().zip(&self.networks);
            for ((bits, _), shared) in networks {
                let Some(network) = ipv6_network(*address, *bits) else {
                    continue;
                };
                if let Err(shortfall) = shared.check(&network, cost.caller, now) {
                    return Err(Refusal::Network {
                        prefix: *bits,
                        rate: shared.rate(),
                        shortfall,
                        quota: self.quota(caller, now),
                    });
                }
            }
        }

        let target = target_key(target).to_owned();
        if let Err(shortfall) = self.targets.check(&target, cost.target, now) {
            return Err(Refusal::Target {
                target,
                rate: self.targets.rate(),
                shortfall,
                quota: self.quota(caller, now),
            });
        }

        let new_address = match caller {
            Caller::Anonymous(address) => !self.anonymous.contains(address),
            Caller::Client(_) => false,
        };
        let new_target = !self.targets.contains(&target);
        if (new_address && self.anonymous.len() >= MAX_TRACKED)
            || (new_target && self.targets.len() >= MAX_TRACKED)
        {
            // Most entries are short-lived, so this usually makes room.
            self.sweep(now);
            if (new_address && self.anonymous.len() >= MAX_TRACKED)
                || (new_target && self.targets.len() >= MAX_TRACKED)
            {
                return Err(Refusal::Overloaded);
            }
        }

        match caller {
            Caller::Client(name) => self.clients.charge(name.clone(), cost.caller, now),
            Caller::Anonymous(address) => {
                self.anonymous.charge(*address, cost.caller, now);
                for ((bits, _), shared) in NETWORKS.iter().zip(&mut self.networks) {
                    if let Some(network) = ipv6_network(*address, *bits) {
                        shared.charge(network, cost.caller, now);
                    }
                }
            }
        }
        self.targets.charge(target, cost.target, now);
        Ok(self.quota(caller, now))
    }

    /// What each caller has in use at `now`, as `(kind, key, tests)`: what
    /// has to be saved for the allowances to outlast a restart.
    ///
    /// Targets are left out. Their limit is counted over a minute, which a
    /// restart takes a good part of.
    pub fn snapshot(&self, now: Instant) -> Vec<(String, String, f64)> {
        let clients = self
            .clients
            .in_use_all(now)
            .map(|(name, in_use)| (CLIENT.to_owned(), name.clone(), in_use));
        let anonymous = self
            .anonymous
            .in_use_all(now)
            .map(|(address, in_use)| (ANONYMOUS.to_owned(), address.to_string(), in_use));
        let networks = NETWORKS.iter().zip(&self.networks);
        let networks = networks.flat_map(|((_, kind), shared)| {
            let in_use = shared.in_use_all(now);
            in_use.map(|(network, in_use)| ((*kind).to_owned(), network.to_string(), in_use))
        });
        clients.chain(anonymous).chain(networks).collect()
    }

    /// Puts back one entry of a [`Limiter::snapshot`] taken `age` ago.
    /// Returns `false` for an entry that is not understood.
    pub fn restore(
        &mut self,
        kind: &str,
        key: &str,
        in_use: f64,
        age: Duration,
        now: Instant,
    ) -> bool {
        match kind {
            CLIENT => self.clients.restore(key.to_owned(), in_use, age, now),
            ANONYMOUS => match key.parse() {
                Ok(address) => self.anonymous.restore(address, in_use, age, now),
                Err(_) => return false,
            },
            kind => {
                let saved = NETWORKS.iter().zip(&mut self.networks);
                let shared = saved.into_iter().find(|((_, name), _)| *name == kind);
                match (shared, key.parse()) {
                    (Some((_, shared)), Ok(network)) => shared.restore(network, in_use, age, now),
                    _ => return false,
                }
            }
        }
        true
    }

    /// Forgets callers and targets that have their whole allowance back.
    pub fn sweep(&mut self, now: Instant) {
        self.clients.sweep(now);
        self.anonymous.sweep(now);
        for shared in &mut self.networks {
            shared.sweep(now);
        }
        self.targets.sweep(now);
        self.client_requests.sweep(now);
        self.anonymous_requests.sweep(now);
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.clients.len()
            + self.anonymous.len()
            + self.networks.iter().map(Buckets::len).sum::<usize>()
            + self.targets.len()
            + self.client_requests.len()
            + self.anonymous_requests.len()
    }
}

fn quota<K: std::hash::Hash + Eq>(buckets: &Buckets<K>, key: &K, now: Instant) -> Quota {
    Quota {
        rate: buckets.rate_of(key),
        remaining: buckets.remaining(key, now),
        reset: buckets.full_in(key, now),
    }
}

/// "hour", "minute" or a number of seconds, for "100 tests per hour".
pub(crate) fn period(duration: Duration) -> String {
    match duration.as_secs() {
        3600 => "hour".to_owned(),
        60 => "minute".to_owned(),
        seconds => format!("{seconds} seconds"),
    }
}

/// A wait as people say it: seconds up to two minutes, minutes beyond.
pub(crate) fn wait(duration: Duration) -> String {
    match duration.as_secs() {
        0 | 1 => "1 second".to_owned(),
        seconds @ 2..120 => format!("{seconds} seconds"),
        seconds => format!("{} minutes", seconds.div_ceil(60)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            client: Rate::per_hour(20),
            anonymous: Rate::per_hour(10),
            anonymous_per_48: Rate::per_hour(20),
            anonymous_per_32: Rate::per_hour(30),
            target: Rate::per_minute(12),
            requests: Rate::per_minute(6),
        }
    }

    #[test]
    fn a_caller_can_only_ask_so_often() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());
        let (website, visitor) = (client("website"), address("192.0.2.1"));

        for _ in 0..6 {
            assert_eq!(limiter.admit_request(&website, now), Ok(()));
            assert_eq!(limiter.admit_request(&visitor, now), Ok(()));
        }
        // Six a minute: the next one is ten seconds away.
        assert_eq!(
            limiter.admit_request(&website, now),
            Err(Duration::from_secs(10))
        );
        assert_eq!(
            limiter.admit_request(&visitor, now),
            Err(Duration::from_secs(10))
        );
        // Each caller is counted by itself, and asking in vain costs nothing.
        assert_eq!(limiter.admit_request(&client("other"), now), Ok(()));
        assert_eq!(limiter.admit_request(&address("192.0.2.2"), now), Ok(()));
        let later = now + Duration::from_secs(10);
        assert_eq!(limiter.admit_request(&website, later), Ok(()));
        assert!(limiter.admit_request(&website, later).is_err());

        // Requests take nothing from the allowance of tests.
        assert_eq!(limiter.quota(&website, later).remaining, 20);
        // And are forgotten once they are a minute old.
        limiter.sweep(later + Duration::from_secs(60));
        assert_eq!(limiter.tracked(), 0);
    }

    fn client(name: &str) -> Caller {
        Caller::Client(name.to_owned())
    }

    fn address(text: &str) -> Caller {
        Caller::anonymous(text.parse().unwrap())
    }

    #[test]
    fn a_caller_is_charged_what_the_measurement_costs() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());

        let quota = limiter
            .admit(&client("website"), "ping.bb", 5, now)
            .unwrap();

        assert_eq!(quota.remaining, 15);
        assert_eq!(quota.rate, Rate::per_hour(20));
        // Five of twenty per hour take a quarter of an hour to come back.
        assert_eq!(quota.reset, Duration::from_secs(15 * 60));
        assert_eq!(limiter.quota(&client("website"), now), quota);
        assert_eq!(limiter.quota(&client("other"), now).remaining, 20);
    }

    #[test]
    fn a_heavier_measurement_takes_more_from_the_caller_than_from_the_target() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());
        // Four probes running something that counts as three tests each.
        let cost = Cost {
            caller: 12,
            target: 4,
        };

        let quota = limiter
            .admit(&client("website"), "ping.bb", cost, now)
            .unwrap();
        assert_eq!(quota.remaining, 8);

        // The target has room for two more of these, the caller for none.
        let refusal = limiter
            .admit(&client("website"), "ping.bb", cost, now)
            .unwrap_err();
        assert!(matches!(refusal, Refusal::Caller { .. }), "{refusal:?}");
        assert!(
            limiter
                .admit(&client("other"), "ping.bb", cost, now)
                .is_ok()
        );
        assert!(
            limiter
                .admit(&client("third"), "ping.bb", cost, now)
                .is_ok()
        );
        let refusal = limiter
            .admit(&client("fourth"), "ping.bb", cost, now)
            .unwrap_err();
        assert!(matches!(refusal, Refusal::Target { .. }), "{refusal:?}");
    }

    #[test]
    fn a_client_with_an_allowance_of_its_own_is_held_to_that() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());
        limiter.set_client_limits(HashMap::from([("monitoring".to_owned(), 500)]));

        // Target after target: this is about the caller's limit.
        let mut left = 0;
        for index in 0..50 {
            let target = format!("{index}.example");
            left = limiter
                .admit(&client("monitoring"), &target, 10, now)
                .unwrap()
                .remaining;
        }
        assert_eq!(left, 0);
        let quota = limiter.quota(&client("monitoring"), now);
        assert_eq!(quota.rate, Rate::per_hour(500));
        assert_eq!(quota.reset, Duration::from_secs(60 * 60));
        // Everybody else has what everybody has.
        assert_eq!(
            limiter.quota(&client("website"), now).rate,
            Rate::per_hour(20)
        );

        // Taken away again, what it used is still used.
        limiter.set_client_limits(HashMap::new());
        let quota = limiter.quota(&client("monitoring"), now);
        assert_eq!((quota.rate, quota.remaining), (Rate::per_hour(20), 0));
    }

    #[test]
    fn a_name_is_counted_as_the_domain_it_was_registered_under() {
        for (aim, key) in [
            ("example.com", "example.com"),
            ("www.example.com", "example.com"),
            ("a.b.c.example.com", "example.com"),
            ("www.example.co.uk", "example.co.uk"),
            // Services that hand out names to their users.
            ("alice.github.io", "alice.github.io"),
            ("www.alice.github.io", "alice.github.io"),
            // Nothing is registered under these.
            ("localhost", "localhost"),
            ("co.uk", "co.uk"),
            ("com", "com"),
            // A suffix the list does not know is taken to be one label.
            ("db.corp.internal", "corp.internal"),
            ("192.0.2.1", "192.0.2.1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            assert_eq!(target_key(aim), key, "{aim}");
        }
    }

    #[test]
    fn made_up_names_under_one_domain_share_its_limit() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());

        // Twelve callers, twelve names nobody has seen before.
        for index in 0..12 {
            let caller = address(&format!("192.0.2.{index}"));
            let target = format!("x{index}.victim.example.com");
            limiter.admit(&caller, &target, 1, now).unwrap();
        }

        let refusal = limiter
            .admit(&address("192.0.2.200"), "another.example.com", 1, now)
            .unwrap_err();
        let Refusal::Target { target, .. } = refusal else {
            panic!("expected the target's limit, got {refusal:?}");
        };
        assert_eq!(target, "example.com");
        // Its neighbor under the same suffix is somebody else.
        assert!(
            limiter
                .admit(&address("192.0.2.200"), "www.example.org", 1, now)
                .is_ok()
        );
        // One entry for all of the names, and one for the neighbor.
        assert_eq!(limiter.targets.len(), 2);
    }

    #[test]
    fn a_caller_without_a_token_gets_the_smaller_allowance_of_its_address() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());

        limiter
            .admit(&address("192.0.2.1"), "a.example", 10, now)
            .unwrap();

        let refusal = limiter
            .admit(&address("192.0.2.1"), "b.example", 1, now)
            .unwrap_err();
        let Refusal::Caller { quota, shortfall } = refusal else {
            panic!("expected the caller's limit, got {refusal:?}");
        };
        assert_eq!(quota.remaining, 0);
        assert_eq!(shortfall.retry_after, Some(Duration::from_secs(6 * 60)));
        // Another address is another caller.
        assert!(
            limiter
                .admit(&address("192.0.2.2"), "b.example", 1, now)
                .is_ok()
        );
    }

    #[test]
    fn addresses_of_one_ipv6_network_share_an_allowance() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());

        limiter
            .admit(&address("2001:db8::1"), "a.example", 10, now)
            .unwrap();

        assert!(
            limiter
                .admit(&address("2001:db8::2"), "b.example", 1, now)
                .is_err()
        );
        assert!(
            limiter
                .admit(&address("2001:db8:0:1::2"), "b.example", 1, now)
                .is_ok()
        );
    }

    #[test]
    fn the_addresses_of_a_wider_ipv6_network_share_a_wider_allowance() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());
        let mut admit = |caller: &str, tests: u32| {
            // Each at a target of its own, whose limit is not what is tested.
            let target = format!("{}.example", caller.replace(':', "-"));
            limiter.admit(&address(caller), &target, tests, now)
        };

        // Two subscribers of one /48 use what the /48 has.
        admit("2001:db8:1:1::1", 10).unwrap();
        assert_eq!(admit("2001:db8:1:2::1", 10).unwrap().remaining, 0);
        // A third has used nothing, and is told that nothing is left.
        let refusal = admit("2001:db8:1:3::1", 1).unwrap_err();
        let Refusal::Network {
            prefix,
            rate,
            shortfall,
            quota,
        } = refusal
        else {
            panic!("expected the network's limit, got {refusal:?}");
        };
        assert_eq!((prefix, rate.tests, quota.remaining), (48, 20, 0));
        assert_eq!(shortfall.retry_after, Some(Duration::from_secs(3 * 60)));

        // Another /48 of the same /32 has its own, until the /32 has none.
        assert_eq!(admit("2001:db8:2:1::1", 6).unwrap().remaining, 4);
        let refusal = admit("2001:db8:3:1::1", 5).unwrap_err();
        assert!(
            matches!(refusal, Refusal::Network { prefix: 32, .. }),
            "{refusal:?}"
        );
        assert_eq!(admit("2001:db8:3:1::1", 4).unwrap().remaining, 0);

        // Another /32 is somebody else, and so is every IPv4 address: there
        // are not enough of those for anyone to have many.
        assert_eq!(admit("2001:db9:1:1::1", 10).unwrap().remaining, 0);
        for last in 1..=5 {
            admit(&format!("192.0.2.{last}"), 10).unwrap();
        }
        assert!(admit("::ffff:192.0.2.6", 10).is_ok());
    }

    #[test]
    fn a_target_is_limited_over_all_callers_together() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());

        limiter
            .admit(&client("one"), "victim.example", 6, now)
            .unwrap();
        limiter
            .admit(&address("192.0.2.1"), "victim.example", 6, now)
            .unwrap();

        let refusal = limiter
            .admit(&client("two"), "victim.example", 1, now)
            .unwrap_err();
        let Refusal::Target {
            target,
            rate,
            shortfall,
            quota,
        } = refusal
        else {
            panic!("expected the target's limit, got {refusal:?}");
        };
        assert_eq!(target, "victim.example");
        assert_eq!(rate, Rate::per_minute(12));
        assert_eq!(shortfall.retry_after, Some(Duration::from_secs(5)));
        // The refusal cost the caller nothing.
        assert_eq!(quota.remaining, 20);
        assert_eq!(limiter.quota(&client("two"), now).remaining, 20);
        // Other targets are not affected.
        assert!(
            limiter
                .admit(&client("two"), "other.example", 1, now)
                .is_ok()
        );
    }

    #[test]
    fn a_refusal_by_the_callers_limit_does_not_count_against_the_target() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());
        limiter
            .admit(&address("192.0.2.1"), "a.example", 10, now)
            .unwrap();

        for _ in 0..50 {
            assert!(
                limiter
                    .admit(&address("192.0.2.1"), "victim.example", 1, now)
                    .is_err()
            );
        }

        assert!(
            limiter
                .admit(&client("one"), "victim.example", 12, now)
                .is_ok()
        );
    }

    #[test]
    fn the_allowance_comes_back_with_time() {
        let start = Instant::now();
        let mut limiter = Limiter::new(limits());
        limiter
            .admit(&address("192.0.2.1"), "a.example", 10, start)
            .unwrap();

        let later = start + Duration::from_secs(30 * 60);
        assert_eq!(limiter.quota(&address("192.0.2.1"), later).remaining, 5);
        assert!(
            limiter
                .admit(&address("192.0.2.1"), "a.example", 5, later)
                .is_ok()
        );
    }

    #[test]
    fn a_sweep_forgets_whoever_has_everything_back() {
        let start = Instant::now();
        let mut limiter = Limiter::new(limits());
        limiter
            .admit(&address("192.0.2.1"), "a.example", 1, start)
            .unwrap();
        limiter
            .admit(&client("one"), "b.example", 20, start)
            .unwrap_err();
        limiter
            .admit(&client("one"), "b.example", 10, start)
            .unwrap();
        assert_eq!(limiter.tracked(), 4);

        // The targets and the address are full again; the client is not.
        limiter.sweep(start + Duration::from_secs(10 * 60));
        assert_eq!(limiter.tracked(), 1);

        limiter.sweep(start + Duration::from_secs(60 * 60));
        assert_eq!(limiter.tracked(), 0);
    }

    #[test]
    fn periods_and_waits_read_naturally() {
        assert_eq!(period(Duration::from_secs(3600)), "hour");
        assert_eq!(period(Duration::from_secs(60)), "minute");
        assert_eq!(period(Duration::from_secs(10)), "10 seconds");
        assert_eq!(wait(Duration::from_secs(0)), "1 second");
        assert_eq!(wait(Duration::from_secs(45)), "45 seconds");
        assert_eq!(wait(Duration::from_secs(121)), "3 minutes");
    }

    #[test]
    fn what_callers_have_used_outlasts_a_restart_and_targets_do_not() {
        let start = Instant::now();
        let mut limiter = Limiter::new(limits());
        limiter
            .admit(&client("website"), "ping.bb", 5, start)
            .unwrap();
        limiter
            .admit(&address("192.0.2.1"), "ping.bb", 4, start)
            .unwrap();
        limiter
            .admit(&address("2001:db8::1"), "example.com", 2, start)
            .unwrap();

        let mut snapshot = limiter.snapshot(start);
        snapshot.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let entry = |kind: &str, key: &str, in_use: f64| (kind.to_owned(), key.to_owned(), in_use);
        assert_eq!(
            snapshot,
            [
                entry("anonymous", "192.0.2.1", 4.0),
                entry("anonymous", "2001:db8::", 2.0),
                entry("anonymous/32", "2001:db8::", 2.0),
                entry("anonymous/48", "2001:db8::", 2.0),
                entry("client", "website", 5.0),
            ]
        );

        // The API comes back six minutes later: one of the address's ten
        // tests per hour has returned, and two of the client's twenty.
        let restart = Instant::now();
        let mut restored = Limiter::new(limits());
        for (kind, key, in_use) in &snapshot {
            let age = Duration::from_secs(6 * 60);
            assert!(restored.restore(kind, key, *in_use, age, restart));
        }

        assert_eq!(restored.quota(&client("website"), restart).remaining, 17);
        assert_eq!(restored.quota(&address("192.0.2.1"), restart).remaining, 7);
        assert_eq!(
            restored.quota(&address("2001:db8::9"), restart).remaining,
            9
        );
        assert_eq!(restored.quota(&address("192.0.2.2"), restart).remaining, 10);
        // Nothing is held against the target.
        assert!(restored.targets.is_empty());
    }

    #[test]
    fn a_saved_allowance_that_makes_no_sense_is_left_out() {
        let now = Instant::now();
        let mut limiter = Limiter::new(limits());

        assert!(!limiter.restore("anonymous", "not an address", 3.0, Duration::ZERO, now));
        assert!(!limiter.restore("target", "ping.bb", 3.0, Duration::ZERO, now));
        assert!(!limiter.restore("anonymous/48", "ping.bb", 3.0, Duration::ZERO, now));
        assert!(!limiter.restore("anonymous/56", "2001:db8::", 3.0, Duration::ZERO, now));

        assert_eq!(limiter.tracked(), 0);
    }
}
