//! Where the probes are, as the operator of the API declares it.
//!
//! The locations file is a JSON object with one entry per probe, keyed by the
//! name of the probe's token:
//!
//! ```json
//! {
//!   "tokyo-1": { "country": "JP", "city": "Tokyo", "asn": 64500, "network": "Example Networks" }
//! }
//! ```
//!
//! Only `country` is required. A probe cannot say where it is itself: what it
//! reports is not to be trusted once strangers run probes.

use std::collections::{BTreeMap, HashMap};

use pingbb_proto::location::{self, ProbeLocation, continent_of};
use serde::Deserialize;

use crate::auth::validate_name;

/// The declared locations, by probe name.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProbeLocations {
    by_name: HashMap<String, ProbeLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LocationFileError(String);

/// One entry of the file. The continent is not asked for: it follows from
/// the country.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    country: String,
    region: Option<String>,
    city: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    asn: Option<u32>,
    network: Option<String>,
}

impl ProbeLocations {
    /// Parses the contents of a locations file.
    pub fn parse(text: &str) -> Result<Self, LocationFileError> {
        let declared: BTreeMap<String, Declared> =
            serde_json::from_str(text).map_err(|error| LocationFileError(error.to_string()))?;

        let mut by_name = HashMap::new();
        for (name, declared) in declared {
            let location = declared
                .check(&name)
                .map_err(|problem| LocationFileError(format!("probe '{name}': {problem}")))?;
            by_name.insert(name, location);
        }
        Ok(Self { by_name })
    }

    /// The location of the probe whose token is listed under `name`.
    pub fn get(&self, name: &str) -> Option<&ProbeLocation> {
        self.by_name.get(name)
    }

    /// The names of the probes a location is declared for.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.by_name.keys().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

impl Declared {
    fn check(self, name: &str) -> Result<ProbeLocation, String> {
        validate_name(name)?;

        let country = self.country.to_ascii_uppercase();
        let continent = continent_of(&country).ok_or_else(|| {
            format!(
                "'{}' is not an ISO 3166-1 alpha-2 country code",
                self.country
            )
        })?;
        let names = [
            ("region", &self.region),
            ("city", &self.city),
            ("network", &self.network),
        ];
        for (field, value) in names {
            if value
                .as_deref()
                .is_some_and(|v| !location::is_valid_name(v))
            {
                return Err(format!(
                    "{field} must be 1 to {} characters without control characters",
                    location::MAX_NAME_CHARS
                ));
            }
        }
        match (self.latitude, self.longitude) {
            (None, None) => {}
            (Some(latitude), Some(longitude)) => {
                if !(-90.0..=90.0).contains(&latitude) {
                    return Err("latitude must be between -90 and 90".to_owned());
                }
                if !(-180.0..=180.0).contains(&longitude) {
                    return Err("longitude must be between -180 and 180".to_owned());
                }
            }
            _ => return Err("latitude and longitude must be given together".to_owned()),
        }
        if self.asn == Some(0) {
            return Err("asn must not be 0".to_owned());
        }

        Ok(ProbeLocation {
            continent,
            country,
            region: self.region,
            city: self.city,
            latitude: self.latitude,
            longitude: self.longitude,
            asn: self.asn,
            network: self.network,
        })
    }
}

#[cfg(test)]
mod tests {
    use pingbb_proto::location::Continent;

    use super::*;

    fn problem(text: &str) -> String {
        ProbeLocations::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn a_file_lists_locations_by_probe_name() {
        let locations = ProbeLocations::parse(
            r#"{
                "tokyo-1": {
                    "country": "jp", "city": "Tokyo", "latitude": 35.68, "longitude": 139.69,
                    "asn": 64500, "network": "Example Networks"
                },
                "frankfurt-1": { "country": "DE" }
            }"#,
        )
        .unwrap();

        assert_eq!(locations.len(), 2);
        let mut names: Vec<&str> = locations.names().collect();
        names.sort_unstable();
        assert_eq!(names, ["frankfurt-1", "tokyo-1"]);

        let tokyo = locations.get("tokyo-1").unwrap();
        // The continent follows from the country, which is upper-cased.
        assert_eq!(tokyo.continent, Continent::Asia);
        assert_eq!(tokyo.country, "JP");
        assert_eq!(tokyo.city.as_deref(), Some("Tokyo"));
        assert_eq!(tokyo.latitude, Some(35.68));
        assert_eq!(tokyo.asn, Some(64500));
        assert_eq!(tokyo.network.as_deref(), Some("Example Networks"));

        let frankfurt = locations.get("frankfurt-1").unwrap();
        assert_eq!(frankfurt.continent, Continent::Europe);
        assert_eq!(frankfurt.city, None);
        assert_eq!(locations.get("osaka-1"), None);
    }

    #[test]
    fn an_empty_object_declares_nothing() {
        let locations = ProbeLocations::parse("{}").unwrap();

        assert!(locations.is_empty());
    }

    #[test]
    fn problems_name_the_probe() {
        assert_eq!(
            problem(r#"{ "tokyo-1": { "country": "Japan" } }"#),
            "probe 'tokyo-1': 'Japan' is not an ISO 3166-1 alpha-2 country code"
        );
        assert_eq!(
            problem(r#"{ "tokyo-1": { "country": "JP", "latitude": 35.68 } }"#),
            "probe 'tokyo-1': latitude and longitude must be given together"
        );
        assert_eq!(
            problem(r#"{ "tokyo-1": { "country": "JP", "latitude": 135.0, "longitude": 35.0 } }"#),
            "probe 'tokyo-1': latitude must be between -90 and 90"
        );
        assert_eq!(
            problem(r#"{ "tokyo-1": { "country": "JP", "latitude": 35.0, "longitude": 190.0 } }"#),
            "probe 'tokyo-1': longitude must be between -180 and 180"
        );
        assert_eq!(
            problem(r#"{ "tokyo-1": { "country": "JP", "asn": 0 } }"#),
            "probe 'tokyo-1': asn must not be 0"
        );
        assert!(problem(r#"{ "tokyo-1": { "country": "JP", "city": "" } }"#).contains("city must"));
        assert!(problem(r#"{ "tokyo 1": { "country": "JP" } }"#).starts_with("probe 'tokyo 1': "));
    }

    #[test]
    fn a_malformed_file_is_refused() {
        for text in [
            "",
            "not json",
            "[]",
            r#"{ "tokyo-1": {} }"#,
            r#"{ "tokyo-1": { "country": "JP", "town": "Tokyo" } }"#,
            r#"{ "tokyo-1": { "country": "JP", "asn": "AS64500" } }"#,
        ] {
            assert!(ProbeLocations::parse(text).is_err(), "{text:?}");
        }
    }
}
