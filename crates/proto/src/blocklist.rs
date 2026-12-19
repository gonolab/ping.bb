//! Targets that must not be measured.
//!
//! The operator of the API keeps the list, mostly for those who ask to be
//! left alone. It is a text file with one entry per line:
//!
//! ```text
//! # Asked on 2026-12-01 not to be measured.
//! example.com        # the name and every name under it
//! 192.0.2.0/24
//! 2001:db8:1::/48
//! 198.51.100.7
//! ```
//!
//! The API refuses a measurement that names a listed target. A name that is
//! not listed can still lead to a listed address, and only a probe sees the
//! address behind a name, so the API passes the networks on to the probes
//! and they refuse those addresses once they have resolved the target.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::target;

/// An address range in CIDR notation; a single address is a range of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Network {
    /// The first address of the range.
    address: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkError {
    #[error("'{0}' is not an IP address")]
    Address(String),
    #[error("'/{0}' is not a prefix length; an {1} one is 0 to {2}")]
    Prefix(String, &'static str, u8),
    #[error("{0} is not the start of a /{1} network; that would be {2}")]
    HostBits(IpAddr, u8, Network),
}

impl Network {
    /// The network of one address.
    pub fn host(address: IpAddr) -> Self {
        let address = address.to_canonical();
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        Self { address, prefix }
    }

    /// Whether `address` lies in the network. An IPv4 network never holds an
    /// IPv6 address or the other way round; see [`Blocklist::blocks_address`]
    /// for the IPv6 addresses that stand for an IPv4 one.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => mask_v4(address, self.prefix) == network,
            (IpAddr::V6(network), IpAddr::V6(address)) => mask_v6(address, self.prefix) == network,
            _ => false,
        }
    }
}

fn mask_v4(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    // A shift by the whole width is not defined, hence the detour.
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    Ipv4Addr::from(u32::from(address) & mask)
}

fn mask_v6(address: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    Ipv6Addr::from(u128::from(address) & mask)
}

impl FromStr for Network {
    type Err = NetworkError;

    fn from_str(text: &str) -> Result<Self, NetworkError> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| NetworkError::Address(address.to_owned()))?;
        let Some(prefix) = prefix else {
            return Ok(Self::host(address));
        };

        let (family, widest) = match address {
            IpAddr::V4(_) => ("IPv4", 32),
            IpAddr::V6(_) => ("IPv6", 128),
        };
        let bad_prefix = || NetworkError::Prefix(prefix.to_owned(), family, widest);
        // `parse` alone would let "+24" through.
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(bad_prefix());
        }
        let prefix: u8 = prefix.parse().map_err(|_| bad_prefix())?;
        if prefix > widest {
            return Err(bad_prefix());
        }

        // An IPv4 range spelled as IPv4-mapped IPv6 is kept as the IPv4 range
        // it is: addresses are compared in their canonical form.
        let (address, prefix) = match address {
            IpAddr::V6(v6) if prefix >= 96 && v6.to_ipv4_mapped().is_some() => {
                (address.to_canonical(), prefix - 96)
            }
            _ => (address, prefix),
        };
        let start = match address {
            IpAddr::V4(v4) => IpAddr::V4(mask_v4(v4, prefix)),
            IpAddr::V6(v6) => IpAddr::V6(mask_v6(v6, prefix)),
        };
        let network = Self {
            address: start,
            prefix,
        };
        if start != address {
            // More likely a typo than a way to write the network.
            return Err(NetworkError::HostBits(address, prefix, network));
        }
        Ok(network)
    }
}

impl TryFrom<String> for Network {
    type Error = NetworkError;

    fn try_from(text: String) -> Result<Self, NetworkError> {
        text.parse()
    }
}

impl From<Network> for String {
    fn from(network: Network) -> Self {
        network.to_string()
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let single = match self.address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if self.prefix == single {
            write!(f, "{}", self.address)
        } else {
            write!(f, "{}/{}", self.address, self.prefix)
        }
    }
}

/// The targets that must not be measured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blocklist {
    /// Lowercase and without a trailing dot. A name stands for itself and
    /// for every name under it.
    domains: HashSet<String>,
    /// Searched one by one, which is quick enough for the few thousand
    /// entries such a list can be expected to have.
    networks: Vec<Network>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {problem}")]
pub struct BlocklistError {
    pub line: usize,
    pub problem: String,
}

impl Blocklist {
    /// Parses the contents of a blocklist file: one name, address or network
    /// per line. Blank lines and whatever follows a `#` are ignored.
    pub fn parse(text: &str) -> Result<Self, BlocklistError> {
        let mut list = Self::default();
        for (index, line) in text.lines().enumerate() {
            let entry = line.split('#').next().unwrap_or_default().trim();
            if entry.is_empty() {
                continue;
            }
            list.add(entry).map_err(|problem| BlocklistError {
                line: index + 1,
                problem,
            })?;
        }
        list.drop_repeats();
        Ok(list)
    }

    /// A list of addresses only, as a probe is given it.
    pub fn from_networks(networks: impl IntoIterator<Item = Network>) -> Self {
        let mut list = Self {
            networks: networks.into_iter().collect(),
            ..Self::default()
        };
        list.drop_repeats();
        list
    }

    /// Leaves one of every network that is listed more than once, in the
    /// order they came in. Done once for the whole list: looking through
    /// what is there for every entry that comes in takes time with the
    /// square of the list's length, and a probe is sent the list by an API
    /// it cannot hold to a sensible one.
    fn drop_repeats(&mut self) {
        let mut seen = HashSet::with_capacity(self.networks.len());
        self.networks.retain(|network| seen.insert(*network));
    }

    fn add(&mut self, entry: &str) -> Result<(), String> {
        if entry.contains("://") {
            return Err(format!("'{entry}' is a URL; list its hostname instead"));
        }
        // No hostname holds a slash or a colon, or is all digits and dots, so
        // a mistyped address is reported as such and not taken for a name.
        let numeric = entry.contains(['/', ':'])
            || entry
                .split('.')
                .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()));
        if numeric {
            let network = entry
                .parse()
                .map_err(|error: NetworkError| error.to_string())?;
            self.networks.push(network);
            return Ok(());
        }

        if entry.starts_with("*.") || entry.starts_with('.') {
            return Err(format!(
                "write '{}' alone: a name already covers every name under it",
                entry.trim_start_matches(['*', '.'])
            ));
        }
        let name = entry.trim_end_matches('.').to_ascii_lowercase();
        let labels_ok = name
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63);
        if !target::is_valid(&name) || !labels_ok {
            return Err(format!(
                "'{entry}' is neither a hostname nor an IP address or network"
            ));
        }
        self.domains.insert(name);
        Ok(())
    }

    /// The entry that keeps `host` from being measured, if there is one.
    /// `host` is a target as a request spells it: a hostname or an address.
    ///
    /// A hostname is only compared with the listed names. Where it leads is
    /// for the probe to find out; see [`Blocklist::blocks_address`].
    pub fn blocking(&self, host: &str) -> Option<String> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return self.blocking_address(address).map(|n| n.to_string());
        }
        let name = host.trim_end_matches('.').to_ascii_lowercase();
        // The name itself, then each name above it: a.b.c, b.c, c.
        let mut rest = name.as_str();
        loop {
            if let Some(listed) = self.domains.get(rest) {
                return Some(listed.clone());
            }
            match rest.split_once('.') {
                Some((_label, parent)) => rest = parent,
                None => return None,
            }
        }
    }

    /// Whether a listed network holds `address`.
    pub fn blocks_address(&self, address: IpAddr) -> bool {
        self.blocking_address(address).is_some()
    }

    fn blocking_address(&self, address: IpAddr) -> Option<&Network> {
        let address = address.to_canonical();
        // Traffic to a NAT64 address ends up at the IPv4 address in it, so
        // that one must not be listed either.
        let embedded = match address {
            IpAddr::V6(v6) => match v6.segments() {
                [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                    let bits = (u32::from(high) << 16) | u32::from(low);
                    Some(IpAddr::V4(Ipv4Addr::from(bits)))
                }
                _ => None,
            },
            IpAddr::V4(_) => None,
        };
        self.networks.iter().find(|network| {
            network.contains(address) || embedded.is_some_and(|v4| network.contains(v4))
        })
    }

    /// The listed addresses, which are what a probe has to know.
    pub fn networks(&self) -> &[Network] {
        &self.networks
    }

    pub fn domain_count(&self) -> usize {
        self.domains.len()
    }

    pub fn len(&self) -> usize {
        self.domains.len() + self.networks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn list(text: &str) -> Blocklist {
        Blocklist::parse(text).unwrap()
    }

    fn problem(text: &str) -> String {
        Blocklist::parse(text).unwrap_err().to_string()
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_file_lists_names_addresses_and_networks() {
        let list = list(
            "# Asked not to be measured.\n\
             \n\
             Example.COM.   # and everything under it\n\
             192.0.2.0/24\n\
             \t2001:db8:1::/48\n\
             198.51.100.7\n\
             198.51.100.7 # twice is once\n",
        );

        assert_eq!(list.len(), 4);
        assert_eq!(list.domain_count(), 1);
        let networks: Vec<String> = list.networks().iter().map(Network::to_string).collect();
        assert_eq!(
            networks,
            ["192.0.2.0/24", "2001:db8:1::/48", "198.51.100.7"]
        );
    }

    #[test]
    fn an_empty_file_blocks_nothing() {
        let list = list("# nothing yet\n\n");

        assert!(list.is_empty());
        assert_eq!(list.blocking("ping.bb"), None);
        assert_eq!(list.blocking("1.1.1.1"), None);
    }

    #[test]
    fn a_name_covers_itself_and_every_name_under_it() {
        let list = list("example.com\n");

        for host in [
            "example.com",
            "EXAMPLE.com.",
            "www.example.com",
            "a.b.example.com",
        ] {
            assert_eq!(
                list.blocking(host).as_deref(),
                Some("example.com"),
                "{host}"
            );
        }
        for host in [
            "example.org",
            "notexample.com",
            "example.com.evil.test",
            "com",
        ] {
            assert_eq!(list.blocking(host), None, "{host}");
        }
    }

    #[test]
    fn an_address_is_blocked_by_the_network_that_holds_it() {
        let list = list("192.0.2.0/24\n198.51.100.7\n2001:db8:1::/48\n");

        assert_eq!(
            list.blocking("192.0.2.200").as_deref(),
            Some("192.0.2.0/24")
        );
        assert_eq!(
            list.blocking("198.51.100.7").as_deref(),
            Some("198.51.100.7")
        );
        assert_eq!(
            list.blocking("2001:DB8:1:ffff::1").as_deref(),
            Some("2001:db8:1::/48")
        );
        for host in ["192.0.3.1", "198.51.100.8", "2001:db8:2::1"] {
            assert_eq!(list.blocking(host), None, "{host}");
        }
    }

    #[test]
    fn ipv6_spellings_of_an_ipv4_address_are_blocked_with_it() {
        let list = list("192.0.2.0/24\n");

        // IPv4-mapped and NAT64.
        assert!(list.blocks_address(address("::ffff:192.0.2.9")));
        assert!(list.blocks_address(address("64:ff9b::c000:209")));
        assert!(!list.blocks_address(address("64:ff9b::c000:309")));
        assert!(!list.blocks_address(address("2001:db8::c000:209")));
    }

    #[test]
    fn an_ipv4_network_can_be_written_as_mapped_ipv6() {
        let list = list("::ffff:192.0.2.0/120\n::ffff:198.51.100.7\n");

        let networks: Vec<String> = list.networks().iter().map(Network::to_string).collect();
        assert_eq!(networks, ["192.0.2.0/24", "198.51.100.7"]);
        assert!(list.blocks_address(address("192.0.2.9")));
    }

    #[test]
    fn the_whole_address_space_can_be_one_network() {
        let list = list("0.0.0.0/0\n::/0\n");

        assert!(list.blocks_address(address("1.1.1.1")));
        assert!(list.blocks_address(address("2606:4700:4700::1111")));
    }

    #[test]
    fn a_mistake_is_reported_with_its_line() {
        assert_eq!(
            problem("example.com\n192.0.2.1/24\n"),
            "line 2: 192.0.2.1 is not the start of a /24 network; that would be 192.0.2.0/24"
        );
        assert_eq!(
            problem("192.0.2.0/33\n"),
            "line 1: '/33' is not a prefix length; an IPv4 one is 0 to 32"
        );
        assert_eq!(
            problem("2001:db8::/+32\n"),
            "line 1: '/+32' is not a prefix length; an IPv6 one is 0 to 128"
        );
        assert_eq!(
            problem("192.0.2\n"),
            "line 1: '192.0.2' is not an IP address"
        );
        assert_eq!(
            problem("\n\n300.1.1.1\n"),
            "line 3: '300.1.1.1' is not an IP address"
        );
        assert_eq!(
            problem("*.example.com\n"),
            "line 1: write 'example.com' alone: a name already covers every name under it"
        );
        assert_eq!(
            problem("https://example.com\n"),
            "line 1: 'https://example.com' is a URL; list its hostname instead"
        );
        assert_eq!(
            problem("exa mple.com\n"),
            "line 1: 'exa mple.com' is neither a hostname nor an IP address or network"
        );
        assert_eq!(
            problem("a..b\n"),
            "line 1: 'a..b' is neither a hostname nor an IP address or network"
        );
    }

    #[test]
    fn networks_travel_as_text() {
        let networks = list("192.0.2.0/24\n2001:db8::1\n").networks().to_vec();

        let value = serde_json::to_value(&networks).unwrap();

        assert_eq!(value, json!(["192.0.2.0/24", "2001:db8::1"]));
        assert_eq!(
            serde_json::from_value::<Vec<Network>>(value).unwrap(),
            networks
        );
        assert!(serde_json::from_value::<Network>(json!("192.0.2.1/24")).is_err());
    }

    #[test]
    fn a_probe_blocks_the_addresses_it_is_given() {
        let given = list("example.com\n192.0.2.0/24\n");

        let list = Blocklist::from_networks(given.networks().iter().copied());

        assert_eq!(list.len(), 1);
        assert!(list.blocks_address(address("192.0.2.1")));
        assert!(!list.blocks_address(address("192.0.3.1")));
    }

    #[test]
    fn a_network_listed_twice_counts_once_however_long_the_list() {
        let twice = list("192.0.2.0/24\n198.51.100.7\n192.0.2.0/24\n198.51.100.7/32\n");
        let expected: Vec<Network> = vec![
            "192.0.2.0/24".parse().unwrap(),
            "198.51.100.7".parse().unwrap(),
        ];
        assert_eq!(twice.networks(), expected);

        // A list as long as a probe can be sent, every entry twice: with a
        // search through the list for each entry this takes minutes.
        let many = (0..80_000u32)
            .map(|index| Ipv4Addr::from(0x0100_0000 + index).to_string())
            .map(|address| address.parse::<Network>().unwrap());
        let started = std::time::Instant::now();
        let long = Blocklist::from_networks(many.clone().chain(many));
        assert_eq!(long.len(), 80_000);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
