//! The version a probe says it is, for an API that only takes probes from a
//! certain version on.
//!
//! An option that is added to a measurement is ignored by a probe that does
//! not know it, which then measures something other than what was asked.
//! Turning such probes away is what keeps results from meaning two things.

use std::fmt;
use std::str::FromStr;

/// A version of three numbers, such as `0.4.1`. Whatever follows them after
/// a `-` or `+`, such as `-rc.1`, is not compared: such a build counts as
/// the version it leads up to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a version is three numbers, such as 0.4.1")]
pub struct VersionError;

impl FromStr for Version {
    type Err = VersionError;

    fn from_str(text: &str) -> Result<Self, VersionError> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let numbers = text.split(['-', '+']).next().unwrap_or_default();
        let mut parts = numbers.split('.').map(|part| {
            // No sign, no space: digits only.
            let digits = !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
            part.parse::<u32>().ok().filter(|_| digits)
        });
        let mut next = || parts.next().flatten().ok_or(VersionError);
        let version = Self {
            major: next()?,
            minor: next()?,
            patch: next()?,
        };
        match parts.next() {
            None => Ok(version),
            Some(_) => Err(VersionError),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> Version {
        text.parse().unwrap()
    }

    #[test]
    fn versions_are_ordered_by_their_numbers() {
        assert!(version("0.10.0") > version("0.9.9"));
        assert!(version("1.0.0") > version("0.99.99"));
        assert!(version("0.2.1") > version("0.2.0"));
        assert_eq!(version("0.2.0"), version("v0.2.0"));
        assert_eq!(version("0.2.0").to_string(), "0.2.0");
    }

    #[test]
    fn what_follows_the_numbers_is_not_compared() {
        assert_eq!(version("0.2.0-rc.1"), version("0.2.0"));
        assert_eq!(version("0.2.0+linux.arm64"), version("0.2.0"));
    }

    #[test]
    fn anything_else_is_no_version() {
        for text in [
            "", "1", "1.2", "1.2.3.4", "1.2.x", "1..3", "+1.2.3", "1.2. 3", "-1.2.3",
        ] {
            assert_eq!(text.parse::<Version>(), Err(VersionError), "for {text:?}");
        }
    }
}
