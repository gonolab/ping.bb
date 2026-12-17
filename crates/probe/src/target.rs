//! Resolving a measurement target and refusing non-public addresses.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use pingbb_proto::ping::IpVersion;
use tokio::net::lookup_host;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPolicy {
    /// Refuse private, loopback and otherwise reserved addresses, so a probe
    /// cannot be used to scan the network it sits in.
    PublicOnly,
    /// For local development only.
    AllowPrivate,
}

#[derive(Debug, thiserror::Error)]
pub enum TargetError {
    #[error("cannot resolve {0}: {1}")]
    Lookup(String, #[source] io::Error),
    #[error("{0} has no {1} address")]
    NoAddress(String, &'static str),
    #[error("{0} is a private or reserved address")]
    NotPublic(IpAddr),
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
        Err(_) => lookup_host((target, 0))
            .await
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

    if policy == TargetPolicy::PublicOnly && !is_public(address) {
        return Err(TargetError::NotPublic(address));
    }
    Ok(address)
}

/// Whether a result may name `address`. Under the public-only policy a
/// private address is withheld: it would describe the network the probe sits
/// in, for example the routers a traceroute passes first.
pub fn is_visible(address: IpAddr, policy: TargetPolicy) -> bool {
    policy == TargetPolicy::AllowPrivate || is_public(address)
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

    !(address.is_multicast()
        || segments[0] & 0xfe00 == 0xfc00 // fc00::/7, unique local
        || segments[0] & 0xffc0 == 0xfe80 // fe80::/10, link-local
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)) // 2001:db8::/32, documentation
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
        ] {
            assert!(!public(address), "{address} should be refused");
        }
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
    async fn a_literal_of_the_wrong_family_has_no_address() {
        let result = resolve("1.1.1.1", Some(IpVersion::V6), TargetPolicy::PublicOnly).await;
        assert!(matches!(result, Err(TargetError::NoAddress(_, "IPv6"))));
    }
}
