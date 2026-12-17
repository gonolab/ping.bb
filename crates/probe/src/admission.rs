//! Whether the probe measures an address it has resolved a target to.
//!
//! Two things can stand in the way. The API's blocklist can name the
//! address: the API has already refused the targets it lists, but only the
//! probe sees which address an unlisted name leads to. And the probe may
//! have measured the address too often lately; see [`Throttle`].

use std::net::IpAddr;
use std::sync::{PoisonError, RwLock};

use pingbb_proto::blocklist::Blocklist;

use crate::throttle::{Throttle, Throttled};

pub struct Admission {
    /// The addresses the API said not to measure. Kept across reconnects;
    /// the API sends the list anew on every connection.
    blocklist: RwLock<Blocklist>,
    throttle: Throttle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("{0} is on the list of addresses this service does not measure")]
    Blocked(IpAddr),
    #[error(transparent)]
    Throttled(#[from] Throttled),
}

impl Admission {
    /// For measurements someone runs by hand on the probe's own machine:
    /// nothing is blocked and nothing is counted.
    pub fn unrestricted() -> Self {
        Self::new(Throttle::unlimited())
    }

    pub fn new(throttle: Throttle) -> Self {
        Self {
            blocklist: RwLock::default(),
            throttle,
        }
    }

    /// Replaces the addresses that must not be measured. Returns whether the
    /// list differs from the one before.
    pub fn set_blocklist(&self, blocklist: Blocklist) -> bool {
        // A panic cannot leave the list half-replaced.
        let mut current = self
            .blocklist
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let changed = *current != blocklist;
        *current = blocklist;
        changed
    }

    /// Counts one test against `address`, or refuses it. A blocked address
    /// is refused without being counted.
    pub fn admit(&self, address: IpAddr) -> Result<(), Refused> {
        let blocked = self
            .blocklist
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .blocks_address(address);
        if blocked {
            return Err(Refused::Blocked(address));
        }
        Ok(self.throttle.admit(address)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn networks(text: &str) -> Blocklist {
        let list = Blocklist::parse(text).unwrap();
        Blocklist::from_networks(list.networks().iter().copied())
    }

    #[test]
    fn a_listed_address_is_refused_and_others_are_not() {
        let admission = Admission::unrestricted();
        admission.set_blocklist(networks("192.0.2.0/24\n"));

        let refused = admission.admit(address("192.0.2.7")).unwrap_err();

        assert_eq!(refused, Refused::Blocked(address("192.0.2.7")));
        assert_eq!(
            refused.to_string(),
            "192.0.2.7 is on the list of addresses this service does not measure"
        );
        // The same address in its IPv6 spelling.
        assert!(matches!(
            admission.admit(address("::ffff:192.0.2.7")),
            Err(Refused::Blocked(_))
        ));
        assert_eq!(admission.admit(address("192.0.3.7")), Ok(()));
    }

    #[test]
    fn a_new_list_takes_the_place_of_the_old_one() {
        let admission = Admission::unrestricted();

        assert!(admission.set_blocklist(networks("192.0.2.0/24\n")));
        assert!(!admission.set_blocklist(networks("192.0.2.0/24\n")));
        assert!(admission.set_blocklist(networks("198.51.100.0/24\n")));

        assert_eq!(admission.admit(address("192.0.2.7")), Ok(()));
        assert!(admission.admit(address("198.51.100.7")).is_err());

        assert!(admission.set_blocklist(Blocklist::default()));
        assert_eq!(admission.admit(address("198.51.100.7")), Ok(()));
    }

    #[test]
    fn a_blocked_address_is_not_counted() {
        let admission = Admission::new(Throttle::per_minute(1));
        admission.set_blocklist(networks("192.0.2.7\n"));
        for _ in 0..3 {
            assert!(matches!(
                admission.admit(address("192.0.2.7")),
                Err(Refused::Blocked(_))
            ));
        }

        // Once it is off the list, its allowance is untouched.
        admission.set_blocklist(Blocklist::default());
        assert_eq!(admission.admit(address("192.0.2.7")), Ok(()));
        assert!(matches!(
            admission.admit(address("192.0.2.7")),
            Err(Refused::Throttled(_))
        ));
    }
}
