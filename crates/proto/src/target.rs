//! What a measurement is aimed at.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Longest hostname DNS allows.
pub const MAX_TARGET_LEN: usize = 253;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpVersion {
    V4,
    V6,
}

/// Whether `target` looks like a hostname or an IP address. This only limits
/// the characters, the length and how an address is written; whether the
/// address may be measured is decided by the probe once the name is
/// resolved.
pub fn is_valid(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= MAX_TARGET_LEN
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
        && !is_address_in_disguise(target)
}

/// Whether `target` is not an address as this program reads one, but may be
/// one to the resolver of a probe.
///
/// The C library reads `127.1`, `0x7f.0.0.1`, `0177.0.0.1` and `2130706433`
/// as addresses, all of them the same one. Here they would pass for names:
/// each would be counted as a target of its own, and none would be found on
/// a list of addresses. No name ends in a number, so whatever does and is
/// not an address in the one usual spelling is refused. So is anything with
/// a colon that is not an IPv6 address, which no resolver takes for a name
/// either.
fn is_address_in_disguise(target: &str) -> bool {
    if target.parse::<IpAddr>().is_ok() {
        return false;
    }
    let last = target.trim_end_matches('.').rsplit('.').next();
    let last = last.unwrap_or_default();
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    let is_number = |digits: &str, radix| digits.chars().all(|c| c.is_digit(radix));
    target.contains(':')
        || (!last.is_empty() && is_number(last, 10))
        || hex.is_some_and(|digits| is_number(digits, 16))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_and_addresses_are_valid() {
        for target in [
            "ping.bb",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "_dmarc.a-b.example",
            "::ffff:192.0.2.1",
            "ping.bb.",
            "1.0.0.127.in-addr.arpa",
            // A number, but not at the end, and a label that starts as one.
            "123.example",
            "0x10.example",
            "example.0xyz",
            "1.2.3.4a",
        ] {
            assert!(is_valid(target), "{target}");
        }
    }

    #[test]
    fn an_address_has_one_spelling() {
        // All of these are 127.0.0.1 to the C library, the first few to
        // every one of them.
        for target in [
            "127.1",
            "127.0.1",
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "0X7F.1",
            "0177.0.0.1",
            "127.0.0.01",
            "127.0.0.1.",
            "1.2.3.4.5",
            "example.123",
            "example.0x1f.",
            "0x",
            "ping.bb:443",
            "1.2.3.4:80",
            "::ffff:127.1",
            "fe80::1:",
        ] {
            assert!(!is_valid(target), "{target}");
        }
    }

    #[test]
    fn anything_else_is_not() {
        let too_long = "a".repeat(MAX_TARGET_LEN + 1);
        for target in [
            "",
            "ping.bb; rm -rf /",
            "ping.bb/path",
            "a b",
            "ünï.example",
            &too_long,
        ] {
            assert!(!is_valid(target), "{target}");
        }
    }
}
