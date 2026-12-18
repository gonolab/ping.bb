//! Where a probe is, and how a measurement asks for probes by location.

use serde::{Deserialize, Serialize};

use crate::measurement::MAX_PROBE_LIMIT;

/// A measurement may name at most this many locations.
pub const MAX_LOCATIONS: usize = 16;
/// Names of regions, cities and networks are at most this many characters.
pub const MAX_NAME_CHARS: usize = 64;

/// A continent, written as its two-letter code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Continent {
    #[serde(rename = "AF")]
    Africa,
    #[serde(rename = "AN")]
    Antarctica,
    #[serde(rename = "AS")]
    Asia,
    #[serde(rename = "EU")]
    Europe,
    #[serde(rename = "NA")]
    NorthAmerica,
    #[serde(rename = "OC")]
    Oceania,
    #[serde(rename = "SA")]
    SouthAmerica,
}

impl Continent {
    pub fn code(self) -> &'static str {
        match self {
            Self::Africa => "AF",
            Self::Antarctica => "AN",
            Self::Asia => "AS",
            Self::Europe => "EU",
            Self::NorthAmerica => "NA",
            Self::Oceania => "OC",
            Self::SouthAmerica => "SA",
        }
    }
}

/// The ISO 3166-1 alpha-2 country codes by continent, plus `XK` for Kosovo.
/// Countries that span two continents are filed where GeoNames files them.
const COUNTRIES: [(Continent, &[&str]); 7] = [
    (
        Continent::Africa,
        &[
            "AO", "BF", "BI", "BJ", "BW", "CD", "CF", "CG", "CI", "CM", "CV", "DJ", "DZ", "EG",
            "EH", "ER", "ET", "GA", "GH", "GM", "GN", "GQ", "GW", "KE", "KM", "LR", "LS", "LY",
            "MA", "MG", "ML", "MR", "MU", "MW", "MZ", "NA", "NE", "NG", "RE", "RW", "SC", "SD",
            "SH", "SL", "SN", "SO", "SS", "ST", "SZ", "TD", "TG", "TN", "TZ", "UG", "YT", "ZA",
            "ZM", "ZW",
        ],
    ),
    (Continent::Antarctica, &["AQ", "BV", "GS", "HM", "TF"]),
    (
        Continent::Asia,
        &[
            "AE", "AF", "AM", "AZ", "BD", "BH", "BN", "BT", "CC", "CN", "GE", "HK", "ID", "IL",
            "IN", "IO", "IQ", "IR", "JO", "JP", "KG", "KH", "KP", "KR", "KW", "KZ", "LA", "LB",
            "LK", "MM", "MN", "MO", "MV", "MY", "NP", "OM", "PH", "PK", "PS", "QA", "SA", "SG",
            "SY", "TH", "TJ", "TL", "TM", "TR", "TW", "UZ", "VN", "YE",
        ],
    ),
    (
        Continent::Europe,
        &[
            "AD", "AL", "AT", "AX", "BA", "BE", "BG", "BY", "CH", "CY", "CZ", "DE", "DK", "EE",
            "ES", "FI", "FO", "FR", "GB", "GG", "GI", "GR", "HR", "HU", "IE", "IM", "IS", "IT",
            "JE", "LI", "LT", "LU", "LV", "MC", "MD", "ME", "MK", "MT", "NL", "NO", "PL", "PT",
            "RO", "RS", "RU", "SE", "SI", "SJ", "SK", "SM", "UA", "VA", "XK",
        ],
    ),
    (
        Continent::NorthAmerica,
        &[
            "AG", "AI", "AW", "BB", "BL", "BM", "BQ", "BS", "BZ", "CA", "CR", "CU", "CW", "DM",
            "DO", "GD", "GL", "GP", "GT", "HN", "HT", "JM", "KN", "KY", "LC", "MF", "MQ", "MS",
            "MX", "NI", "PA", "PM", "PR", "SV", "SX", "TC", "TT", "US", "VC", "VG", "VI",
        ],
    ),
    (
        Continent::Oceania,
        &[
            "AS", "AU", "CK", "CX", "FJ", "FM", "GU", "KI", "MH", "MP", "NC", "NF", "NR", "NU",
            "NZ", "PF", "PG", "PN", "PW", "SB", "TK", "TO", "TV", "UM", "VU", "WF", "WS",
        ],
    ),
    (
        Continent::SouthAmerica,
        &[
            "AR", "BO", "BR", "CL", "CO", "EC", "FK", "GF", "GY", "PE", "PY", "SR", "UY", "VE",
        ],
    ),
];

/// The continent of a country given by its upper-case two-letter code, or
/// `None` if there is no such country.
pub fn continent_of(country: &str) -> Option<Continent> {
    COUNTRIES
        .iter()
        .find(|(_, countries)| countries.contains(&country))
        .map(|&(continent, _)| continent)
}

/// Where a probe is and whose network it is on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeLocation {
    pub continent: Continent,
    /// ISO 3166-1 alpha-2 code, in upper case.
    pub country: String,
    /// The province or state, as whoever located the probe names it:
    /// "California", "广东省".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Roughly where the probe is, in degrees; both or neither are present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latitude: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub longitude: Option<f64>,
    /// The number of the autonomous system the probe's address belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// The name of the network operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// One of the places a measurement asks for probes from. A probe matches when
/// it meets every criterion that is given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct LocationFilter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continent: Option<Continent>,
    /// ISO 3166-1 alpha-2 code; letter case does not matter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// The name of the province or state; letter case does not matter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The city's name; letter case does not matter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// Part of the network operator's name; letter case does not matter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// How many probes to take from this location. Either every location of
    /// a measurement has one, or none has and the measurement's own limit is
    /// spread over them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectionError {
    #[error("limit must be between 1 and {}", MAX_PROBE_LIMIT)]
    Limit,
    #[error("at most {} locations can be given", MAX_LOCATIONS)]
    TooManyLocations,
    #[error(
        "location {0} names no criterion: give a continent, country, region, city, asn or network"
    )]
    EmptyLocation(usize),
    #[error("location {0}: '{1}' is not an ISO 3166-1 alpha-2 country code")]
    Country(usize, String),
    #[error(
        "location {0}: {1} must be 1 to {max} characters without control characters",
        max = MAX_NAME_CHARS
    )]
    Name(usize, &'static str),
    #[error("location {0}: limit must be between 1 and {max}", max = MAX_PROBE_LIMIT)]
    LocationLimit(usize),
    #[error("either every location has a limit or none has")]
    MixedLimits,
    #[error("limit cannot be combined with limits on the locations")]
    BothLimits,
    #[error(
        "the limits of the locations add up to more than {} probes",
        MAX_PROBE_LIMIT
    )]
    TotalLimit,
}

/// Whether `name` can be the name of a region, a city or a network.
pub fn is_valid_name(name: &str) -> bool {
    let chars = name.chars().count();
    (1..=MAX_NAME_CHARS).contains(&chars)
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

impl LocationFilter {
    /// Whether a probe at `location` is one this filter asks for.
    pub fn matches(&self, location: &ProbeLocation) -> bool {
        let same = |wanted: &str, actual: &str| wanted.to_lowercase() == actual.to_lowercase();

        self.continent
            .is_none_or(|continent| continent == location.continent)
            && self
                .country
                .as_deref()
                .is_none_or(|country| country.eq_ignore_ascii_case(&location.country))
            && self.region.as_deref().is_none_or(|region| {
                location
                    .region
                    .as_deref()
                    .is_some_and(|actual| same(region, actual))
            })
            && self.city.as_deref().is_none_or(|city| {
                location
                    .city
                    .as_deref()
                    .is_some_and(|actual| same(city, actual))
            })
            && self.asn.is_none_or(|asn| location.asn == Some(asn))
            && self.network.as_deref().is_none_or(|network| {
                location
                    .network
                    .as_deref()
                    .is_some_and(|actual| actual.to_lowercase().contains(&network.to_lowercase()))
            })
    }

    /// `position` is the filter's place in the request, counted from 1, for
    /// the error message.
    fn validate(&self, position: usize) -> Result<(), SelectionError> {
        let criteria = self.continent.is_some()
            || self.country.is_some()
            || self.region.is_some()
            || self.city.is_some()
            || self.asn.is_some()
            || self.network.is_some();
        if !criteria {
            return Err(SelectionError::EmptyLocation(position));
        }
        if let Some(country) = &self.country
            && continent_of(&country.to_ascii_uppercase()).is_none()
        {
            return Err(SelectionError::Country(position, country.clone()));
        }
        if self
            .region
            .as_deref()
            .is_some_and(|region| !is_valid_name(region))
        {
            return Err(SelectionError::Name(position, "region"));
        }
        if self
            .city
            .as_deref()
            .is_some_and(|city| !is_valid_name(city))
        {
            return Err(SelectionError::Name(position, "city"));
        }
        if self
            .network
            .as_deref()
            .is_some_and(|network| !is_valid_name(network))
        {
            return Err(SelectionError::Name(position, "network"));
        }
        if self
            .limit
            .is_some_and(|limit| !(1..=MAX_PROBE_LIMIT).contains(&limit))
        {
            return Err(SelectionError::LocationLimit(position));
        }
        Ok(())
    }
}

/// Checks how a measurement asks for its probes: its own `limit` and its
/// `locations`.
pub fn validate_selection(
    limit: Option<u16>,
    locations: &[LocationFilter],
) -> Result<(), SelectionError> {
    if limit.is_some_and(|limit| !(1..=MAX_PROBE_LIMIT).contains(&limit)) {
        return Err(SelectionError::Limit);
    }
    if locations.len() > MAX_LOCATIONS {
        return Err(SelectionError::TooManyLocations);
    }
    for (index, location) in locations.iter().enumerate() {
        location.validate(index + 1)?;
    }

    let with_limit = locations.iter().filter(|l| l.limit.is_some()).count();
    if with_limit == 0 {
        return Ok(());
    }
    if with_limit != locations.len() {
        return Err(SelectionError::MixedLimits);
    }
    if limit.is_some() {
        return Err(SelectionError::BothLimits);
    }
    let total: u32 = locations
        .iter()
        .filter_map(|l| l.limit)
        .map(u32::from)
        .sum();
    if total > u32::from(MAX_PROBE_LIMIT) {
        return Err(SelectionError::TotalLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::*;

    fn tokyo() -> ProbeLocation {
        ProbeLocation {
            continent: Continent::Asia,
            country: "JP".into(),
            region: None,
            city: Some("Tokyo".into()),
            latitude: Some(35.68),
            longitude: Some(139.69),
            asn: Some(64500),
            network: Some("Example Networks K.K.".into()),
        }
    }

    fn filter(value: serde_json::Value) -> LocationFilter {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn every_country_is_listed_once() {
        let all: Vec<&str> = COUNTRIES
            .iter()
            .flat_map(|(_, countries)| countries.iter().copied())
            .collect();
        let distinct: HashSet<&str> = all.iter().copied().collect();

        // The 249 codes of ISO 3166-1, and Kosovo.
        assert_eq!(all.len(), 250);
        assert_eq!(distinct.len(), all.len());
        for code in all {
            assert_eq!(code.len(), 2, "{code}");
            assert!(code.bytes().all(|b| b.is_ascii_uppercase()), "{code}");
        }
    }

    #[test]
    fn countries_are_filed_under_their_continent() {
        for (country, continent) in [
            ("JP", Continent::Asia),
            ("DE", Continent::Europe),
            ("US", Continent::NorthAmerica),
            ("BR", Continent::SouthAmerica),
            ("AU", Continent::Oceania),
            ("ZA", Continent::Africa),
            ("AQ", Continent::Antarctica),
            // The same letters as a continent's code, but countries.
            ("AS", Continent::Oceania),
            ("NA", Continent::Africa),
            ("SA", Continent::Asia),
            ("AF", Continent::Asia),
            // Countries on two continents.
            ("RU", Continent::Europe),
            ("TR", Continent::Asia),
            ("EG", Continent::Africa),
        ] {
            assert_eq!(continent_of(country), Some(continent), "{country}");
        }
        assert_eq!(continent_of("ZZ"), None);
        assert_eq!(continent_of("jp"), None);
        assert_eq!(continent_of("JPN"), None);
    }

    #[test]
    fn a_location_uses_camel_case_names_and_leaves_out_what_is_unknown() {
        let value = json!({
            "continent": "AS",
            "country": "JP",
            "city": "Tokyo",
            "latitude": 35.68,
            "longitude": 139.69,
            "asn": 64500,
            "network": "Example Networks K.K.",
        });
        assert_eq!(serde_json::to_value(tokyo()).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<ProbeLocation>(value).unwrap(),
            tokyo()
        );

        let bare = ProbeLocation {
            continent: Continent::Europe,
            country: "DE".into(),
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            asn: None,
            network: None,
        };
        assert_eq!(
            serde_json::to_value(&bare).unwrap(),
            json!({ "continent": "EU", "country": "DE" })
        );
    }

    #[test]
    fn a_filter_matches_on_every_criterion_it_gives() {
        let location = tokyo();

        for matching in [
            json!({ "continent": "AS" }),
            json!({ "country": "JP" }),
            json!({ "country": "jp" }),
            json!({ "city": "tokyo" }),
            json!({ "asn": 64500 }),
            json!({ "network": "example networks" }),
            json!({ "country": "JP", "city": "Tokyo", "asn": 64500 }),
        ] {
            assert!(filter(matching.clone()).matches(&location), "{matching}");
        }
        for other in [
            json!({ "continent": "EU" }),
            json!({ "country": "KR" }),
            json!({ "city": "Tok" }),
            json!({ "city": "Osaka" }),
            json!({ "asn": 64501 }),
            json!({ "network": "other" }),
            json!({ "country": "JP", "city": "Osaka" }),
            json!({ "continent": "AS", "asn": 1 }),
        ] {
            assert!(!filter(other.clone()).matches(&location), "{other}");
        }
    }

    #[test]
    fn a_probe_without_a_city_or_network_matches_no_filter_on_them() {
        let location = ProbeLocation {
            city: None,
            asn: None,
            network: None,
            ..tokyo()
        };

        assert!(filter(json!({ "country": "JP" })).matches(&location));
        assert!(!filter(json!({ "city": "Tokyo" })).matches(&location));
        assert!(!filter(json!({ "asn": 64500 })).matches(&location));
        assert!(!filter(json!({ "network": "example" })).matches(&location));
    }

    #[test]
    fn city_names_are_compared_without_regard_to_case_beyond_ascii() {
        let location = ProbeLocation {
            city: Some("Zürich".into()),
            ..tokyo()
        };

        assert!(filter(json!({ "city": "ZÜRICH" })).matches(&location));
    }

    #[test]
    fn a_filter_with_a_misspelt_field_is_rejected() {
        for body in [
            json!({ "County": "JP" }),
            json!({ "continent": "Asia" }),
            json!({ "continent": "as" }),
            json!({ "asn": "AS64500" }),
            json!({ "limit": -1 }),
        ] {
            assert!(
                serde_json::from_value::<LocationFilter>(body.clone()).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn a_selection_without_locations_only_checks_the_limit() {
        assert_eq!(validate_selection(None, &[]), Ok(()));
        assert_eq!(validate_selection(Some(1), &[]), Ok(()));
        assert_eq!(validate_selection(Some(MAX_PROBE_LIMIT), &[]), Ok(()));
        assert_eq!(validate_selection(Some(0), &[]), Err(SelectionError::Limit));
        assert_eq!(
            validate_selection(Some(MAX_PROBE_LIMIT + 1), &[]),
            Err(SelectionError::Limit)
        );
    }

    #[test]
    fn locations_are_checked_one_by_one() {
        let check = |value: serde_json::Value| validate_selection(None, &[filter(value)]);

        assert_eq!(check(json!({ "country": "jp", "city": "Tokyo" })), Ok(()));
        assert_eq!(check(json!({})), Err(SelectionError::EmptyLocation(1)));
        assert_eq!(
            check(json!({ "limit": 2 })),
            Err(SelectionError::EmptyLocation(1))
        );
        assert_eq!(
            check(json!({ "country": "Japan" })),
            Err(SelectionError::Country(1, "Japan".into()))
        );
        assert_eq!(
            check(json!({ "city": "" })),
            Err(SelectionError::Name(1, "city"))
        );
        assert_eq!(
            check(json!({ "city": " Tokyo" })),
            Err(SelectionError::Name(1, "city"))
        );
        assert_eq!(
            check(json!({ "network": "a".repeat(MAX_NAME_CHARS + 1) })),
            Err(SelectionError::Name(1, "network"))
        );
        assert_eq!(
            check(json!({ "country": "JP", "limit": 0 })),
            Err(SelectionError::LocationLimit(1))
        );

        // The message names the location that is wrong.
        let locations = [filter(json!({ "country": "JP" })), filter(json!({}))];
        assert_eq!(
            validate_selection(None, &locations),
            Err(SelectionError::EmptyLocation(2))
        );
    }

    #[test]
    fn limits_are_given_in_one_place_only() {
        let japan = |limit: Option<u16>| LocationFilter {
            country: Some("JP".into()),
            limit,
            ..LocationFilter::default()
        };

        assert_eq!(
            validate_selection(Some(5), &[japan(None), japan(None)]),
            Ok(())
        );
        assert_eq!(
            validate_selection(None, &[japan(Some(2)), japan(Some(3))]),
            Ok(())
        );
        assert_eq!(
            validate_selection(None, &[japan(Some(2)), japan(None)]),
            Err(SelectionError::MixedLimits)
        );
        assert_eq!(
            validate_selection(Some(5), &[japan(Some(2))]),
            Err(SelectionError::BothLimits)
        );
        assert_eq!(
            validate_selection(None, &[japan(Some(MAX_PROBE_LIMIT)), japan(Some(1))]),
            Err(SelectionError::TotalLimit)
        );
        let many = vec![japan(None); MAX_LOCATIONS + 1];
        assert_eq!(
            validate_selection(None, &many),
            Err(SelectionError::TooManyLocations)
        );
    }

    #[test]
    fn a_probe_can_be_asked_for_by_its_region() {
        let shenzhen = ProbeLocation {
            country: "CN".into(),
            region: Some("广东省".into()),
            city: Some("深圳市".into()),
            network: Some("电信".into()),
            ..tokyo()
        };
        let california = ProbeLocation {
            country: "US".into(),
            region: Some("California".into()),
            ..tokyo()
        };

        assert!(filter(json!({ "region": "广东省" })).matches(&shenzhen));
        assert!(filter(json!({ "region": "广东省", "network": "电信" })).matches(&shenzhen));
        assert!(filter(json!({ "country": "cn", "city": "深圳市" })).matches(&shenzhen));
        assert!(!filter(json!({ "region": "广东" })).matches(&shenzhen));
        assert!(!filter(json!({ "region": "广东省", "network": "联通" })).matches(&shenzhen));
        assert!(filter(json!({ "region": "california" })).matches(&california));
        // A probe that is in no region matches no filter on one.
        assert!(!filter(json!({ "region": "Tokyo" })).matches(&tokyo()));

        // It is part of what a probe is said to be, and a criterion like the others.
        let told = serde_json::to_value(&shenzhen).unwrap();
        assert_eq!(told["region"], "广东省");
        assert_eq!(
            validate_selection(None, &[filter(json!({ "region": "广东省" }))]),
            Ok(())
        );
        assert_eq!(
            validate_selection(None, &[filter(json!({ "region": " " }))]),
            Err(SelectionError::Name(1, "region"))
        );
    }
}
