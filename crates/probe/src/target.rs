//! Resolving a measurement target and refusing non-public addresses.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::Duration;

use pingbb_proto::ping::IpVersion;
use pingbb_proto::rate::network_of;
use tokio::net::lookup_host;

use crate::socket;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPolicy {
    /// Refuse private, loopback and otherwise reserved addresses, so a probe
    /// cannot be used to scan the network it sits in.
    PublicOnly,
    /// For local development only.
    AllowPrivate,
}

/// How long the system's resolver is given to find a target's address. It
/// has timeouts of its own, which are the host's to set and can add up to
/// most of a minute; a test must not hold its slot that long for nothing.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum TargetError {
    #[error("cannot resolve {0}: {1}")]
    Lookup(String, #[source] io::Error),
    #[error("cannot resolve {0}: the probe's resolver did not answer in time")]
    LookupTimeout(String),
    #[error("{0} has no {1} address")]
    NoAddress(String, &'static str),
    #[error("{0} is a private or reserved address")]
    NotPublic(IpAddr),
    /// The address is not named: the probe's resolver may know names of
    /// the network the probe sits in, and where they lead describes it.
    #[error("{0} leads to a private or reserved address")]
    NotPublicBehind(String),
    #[error("the target is an address of the probe itself")]
    Own,
}

/// Resolves `target` to the address to measure. The policy is applied to that
/// resolved address, never to the name, so a hostname pointing at a private
/// address is refused as well.
pub async fn resolve(
    target: &str,
    version: Option<IpVersion>,
    policy: TargetPolicy,
) -> Result<IpAddr, TargetError> {
    let candidates: Vec<IpAddr> = match target.parse() {
        Ok(address) => vec![address],
        Err(_) => tokio::time::timeout(LOOKUP_TIMEOUT, lookup_host((target, 0)))
            .await
            .map_err(|_elapsed| TargetError::LookupTimeout(target.to_owned()))?
            .map_err(|error| TargetError::Lookup(target.to_owned(), error))?
            .map(|address| address.ip())
            .collect(),
    };

    let address = match version {
        Some(IpVersion::V4) => candidates.iter().find(|address| address.is_ipv4()),
        Some(IpVersion::V6) => candidates.iter().find(|address| address.is_ipv6()),
        None => candidates
            .iter()
            .find(|address| address.is_ipv4())
            .or(candidates.first()),
    };
    let address = *address.ok_or_else(|| {
        let family = match version {
            Some(IpVersion::V4) => "IPv4",
            Some(IpVersion::V6) => "IPv6",
            None => "IP",
        };
        TargetError::NoAddress(target.to_owned(), family)
    })?;

    if policy == TargetPolicy::PublicOnly {
        if !is_public(address) {
            return Err(match target.parse::<IpAddr>() {
                Ok(_) => TargetError::NotPublic(address),
                Err(_) => TargetError::NotPublicBehind(target.to_owned()),
            });
        }
        // If the interfaces cannot be listed, the API still keeps the
        // address the probe connects from away from it.
        if is_one_of(address, &own_addresses()) {
            return Err(TargetError::Own);
        }
    }
    Ok(address)
}

/// The addresses of this machine that its interfaces do not show, as
/// whoever runs the probe named them with `--own-address`.
///
/// A machine in a cloud often has a private address on its interface and
/// is reached at a public one that a router in front of it holds. The API
/// knows that one of a probe that connects from it. It knows nothing of a
/// probe on its own machine, which connects from 127.0.0.1, and nothing of
/// the address of the family a probe does not connect with.
static DECLARED: OnceLock<Vec<IpAddr>> = OnceLock::new();

/// Tells the probe which addresses are its own besides those of its
/// interfaces. Once, at startup.
pub fn declare_own(addresses: &[IpAddr]) {
    let addresses = addresses.iter().map(IpAddr::to_canonical).collect();
    let _already_set = DECLARED.set(addresses);
}

/// What [`declare_own`] was told.
pub fn declared() -> &'static [IpAddr] {
    DECLARED.get().map_or(&[], Vec::as_slice)
}

/// Every address the probe knows to be its own: those of the machine's
/// interfaces and those it was told.
fn own_addresses() -> Vec<IpAddr> {
    let mut own = socket::interface_addresses().unwrap_or_default();
    own.extend_from_slice(declared());
    own
}

/// Whether `address` is among `own`, the addresses of this machine. A probe
/// does not measure itself: a public address of its own machine is one that
/// services may answer which answer nobody outside, and what they say would
/// end up in a result anyone can read. An address the machine is only
/// reached at through a router is among them if the probe was told of it;
/// the API knows the one a probe connects from.
fn is_one_of(address: IpAddr, own: &[IpAddr]) -> bool {
    let address = address.to_canonical();
    own.iter().any(|own| own.to_canonical() == address)
}

/// Whether a result may name `address`. Under the public-only policy a
/// private address is withheld: it would describe the network the probe sits
/// in, for example the routers a traceroute passes first.
pub fn is_visible(address: IpAddr, policy: TargetPolicy) -> bool {
    policy == TargetPolicy::AllowPrivate || is_public(address)
}

/// The networks this machine has public addresses in, as [`network_of`]
/// cuts them.
///
/// A router in one of them shares the front of its address with the probe,
/// so naming it says roughly where the probe is. The API takes such
/// routers out of a result for the address a probe connects from, which is
/// of one family: of a probe that connects over IPv4 and traces a path
/// over IPv6, it knows no IPv6 address. The probe knows the addresses of
/// its interfaces in both families, so it leaves those routers out itself.
/// What it does not know is an address it only has behind a router,
/// unless it was told with `--own-address`.
pub fn own_networks() -> Vec<IpAddr> {
    networks_of(&own_addresses())
}

fn networks_of(own: &[IpAddr]) -> Vec<IpAddr> {
    let mut networks: Vec<IpAddr> = own
        .iter()
        .filter(|&&address| is_public(address))
        .map(|&address| network_of(address))
        .collect();
    networks.sort_unstable();
    networks.dedup();
    networks
}

/// Whether a result may say that `router` answered on the way to `target`:
/// [`is_visible`], and not within `own`, which is [`own_networks`]. The
/// target itself is named by the result anyway.
pub fn names_router(router: IpAddr, target: IpAddr, policy: TargetPolicy, own: &[IpAddr]) -> bool {
    if policy == TargetPolicy::AllowPrivate || router.to_canonical() == target.to_canonical() {
        return true;
    }
    is_public(router) && !own.contains(&network_of(router))
}

pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_documentation()
        || a == 0 // 0.0.0.0/8, "this network"
        || (a == 100 && b & 0xc0 == 64) // 100.64.0.0/10, carrier-grade NAT
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24, protocol assignments
        || (a == 198 && b & 0xfe == 18) // 198.18.0.0/15, benchmarking
        || a >= 240) // 240.0.0.0/4, reserved and broadcast
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    let embedded_v4 = || {
        let [.., high, low] = segments;
        Ipv4Addr::from((u32::from(high) << 16) | u32::from(low))
    };

    match segments {
        // ::/96: unspecified, loopback and the deprecated IPv4-compatible range.
        [0, 0, 0, 0, 0, 0, _, _] => return false,
        // IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96) addresses reach
        // the IPv4 address they embed, so they are as public as it is.
        [0, 0, 0, 0, 0, 0xffff, _, _] | [0x64, 0xff9b, 0, 0, 0, 0, _, _] => {
            return is_public_v4(embedded_v4());
        }
        _ => {}
    }

    // Only 2000::/3 is handed out for use on the internet. What is left out
    // with the rest: unique local (fc00::/7), link-local (fe80::/10) and
    // the old site-local addresses (fec0::/10), multicast (ff00::/8), the
    // discard prefix (100::/64), the NAT64 prefix for local use
    // (64:ff9b:1::/48), which leads to wherever the network of the probe
    // says, and whatever has no meaning yet.
    if segments[0] & 0xe000 != 0x2000 {
        return false;
    }
    !((segments[0] == 0x2001 && segments[1] & 0xfe00 == 0) // 2001::/23, protocol assignments
        || (segments[0] == 0x2001 && segments[1] == 0x0db8) // 2001:db8::/32, documentation
        || segments[0] == 0x2002 // 2002::/16, 6to4
        || (segments[0] == 0x3fff && segments[1] & 0xf000 == 0)) // 3fff::/20, documentation
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(address: &str) -> bool {
        is_public(address.parse().unwrap())
    }

    #[test]
    fn public_addresses_are_allowed() {
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            // The neighbours of the ranges that are refused.
            "2001:200::1",
            "2001:db7:ffff::1",
            "2001:db9::1",
            "2003::1",
            "2a00:1450:4001::64",
            "3ffe::1",
            "3fff:1000::1",
        ] {
            assert!(public(address), "{address} should be public");
        }
    }

    #[test]
    fn private_and_reserved_addresses_are_refused() {
        for address in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            // IPv4 addresses in other clothes than the two that are looked
            // into: the packets end up wherever a tunnel or a translator of
            // the probe's network sends them, a private address included.
            "2002:a00:1::1",
            "2002:808:808::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b:1::a00:1",
            "::ffff:0:10.0.0.1",
            // Benchmarking, ORCHID and the rest of the protocol assignments.
            "2001:2::1",
            "2001:10::1",
            "2001:1ff:ffff::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "100::1",
            "fec0::1",
            "5f00::1",
            // Not handed out to anyone.
            "4000::1",
            "e000::1",
        ] {
            assert!(!public(address), "{address} should be refused");
        }
    }

    #[test]
    fn the_machines_own_addresses_are_known() {
        let own = socket::interface_addresses().unwrap();

        // Every machine has a loopback interface.
        assert!(own.iter().any(IpAddr::is_loopback), "{own:?}");
        assert!(own.iter().all(|address| !address.is_unspecified()));
    }

    #[test]
    fn an_address_of_the_machine_is_told_from_any_other() {
        let own: Vec<IpAddr> = ["198.51.100.7", "2001:db8::7"]
            .iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let is_own = |address: &str| is_one_of(address.parse().unwrap(), &own);

        assert!(is_own("198.51.100.7"));
        assert!(is_own("::ffff:198.51.100.7"));
        assert!(is_own("2001:db8::7"));
        assert!(!is_own("198.51.100.8"));
        assert!(!is_own("2001:db8::8"));
        assert_eq!(
            TargetError::Own.to_string(),
            "the target is an address of the probe itself"
        );
    }

    #[test]
    fn a_router_in_a_network_of_the_probes_own_is_not_named() {
        // A machine with a private IPv4 address, behind a router, and a
        // public IPv6 address of its own. (The documentation ranges are
        // not public, so the addresses here are real ones.)
        let own: Vec<IpAddr> = ["192.168.1.20", "fe80::1", "2606:4700:12:3456::20", "::1"]
            .iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let own = networks_of(&own);
        assert_eq!(own, ["2606:4700:12::".parse::<IpAddr>().unwrap()]);

        let target: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let named =
            |router: &str, policy| names_router(router.parse().unwrap(), target, policy, &own);

        // The provider's router in the probe's own /48, and one beyond it.
        assert!(!named("2606:4700:12:ffff::1", TargetPolicy::PublicOnly));
        assert!(named("2606:4700:13::1", TargetPolicy::PublicOnly));
        assert!(named("1.1.1.1", TargetPolicy::PublicOnly));
        // Private routers stay out as before.
        assert!(!named("10.0.0.1", TargetPolicy::PublicOnly));
        assert!(!named("fe80::1", TargetPolicy::PublicOnly));
        // Local development sees everything.
        assert!(named("2606:4700:12:ffff::1", TargetPolicy::AllowPrivate));
        assert!(named("10.0.0.1", TargetPolicy::AllowPrivate));

        // A target next to the probe is still named: it is in the result.
        let neighbour: IpAddr = "2606:4700:12:1::9".parse().unwrap();
        assert!(names_router(
            neighbour,
            neighbour,
            TargetPolicy::PublicOnly,
            &own
        ));
    }

    #[tokio::test]
    async fn literal_addresses_resolve_without_dns() {
        let resolved = resolve("1.1.1.1", None, TargetPolicy::PublicOnly).await;
        assert_eq!(resolved.unwrap(), "1.1.1.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn the_policy_decides_whether_private_addresses_resolve() {
        let refused = resolve("127.0.0.1", None, TargetPolicy::PublicOnly).await;
        assert!(matches!(refused, Err(TargetError::NotPublic(_))));

        let allowed = resolve("127.0.0.1", None, TargetPolicy::AllowPrivate).await;
        assert!(allowed.is_ok());
    }

    #[tokio::test]
    async fn a_name_that_leads_to_a_private_address_is_refused_without_naming_it() {
        let refused = resolve("localhost", None, TargetPolicy::PublicOnly)
            .await
            .unwrap_err();

        assert!(
            matches!(refused, TargetError::NotPublicBehind(_)),
            "{refused}"
        );
        assert_eq!(
            refused.to_string(),
            "localhost leads to a private or reserved address"
        );
    }

    #[tokio::test]
    async fn a_literal_of_the_wrong_family_has_no_address() {
        let result = resolve("1.1.1.1", Some(IpVersion::V6), TargetPolicy::PublicOnly).await;
        assert!(matches!(result, Err(TargetError::NoAddress(_, "IPv6"))));
    }
}
