//! What a measurement is aimed at.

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
/// the characters and the length; whether the address may be measured is
/// decided by the probe once the name is resolved.
pub fn is_valid(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= MAX_TARGET_LEN
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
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
        ] {
            assert!(is_valid(target), "{target}");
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
