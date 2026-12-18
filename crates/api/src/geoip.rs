//! Where an address is, looked up in databases in MaxMind's format.
//!
//! A probe that connects with a token is where the operator's locations
//! file says. One that connects without is a stranger's, and the only thing
//! known about it is the address it connects from, so that is what its
//! location is derived from. What a probe says about itself is never used.
//!
//! Two databases can be given, as the free ones come split that way: one
//! that knows the country and city of an address (GeoLite2 City, DB-IP City
//! Lite) and one that knows whose network it is in (GeoLite2 ASN, DB-IP ASN
//! Lite). Either is enough to start with, but a probe has a location only
//! if its country is known.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use maxminddb::{PathElement, Reader, path};
use pingbb_proto::location::{self, ProbeLocation, continent_of};

/// The databases an address is looked up in.
#[derive(Default)]
pub struct GeoIp {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct GeoIpError(String);

impl GeoIp {
    /// Reads the databases from the contents of their files.
    pub fn from_files(city: Option<Vec<u8>>, asn: Option<Vec<u8>>) -> Result<Self, GeoIpError> {
        let open = |what: &str, bytes: Option<Vec<u8>>| {
            bytes
                .map(|bytes| {
                    Reader::from_source(bytes)
                        .map_err(|error| GeoIpError(format!("the {what} database: {error}")))
                })
                .transpose()
        };
        Ok(Self {
            city: open("city", city)?,
            asn: open("network", asn)?,
        })
    }

    /// Whether there is nothing to look an address up in.
    pub fn is_empty(&self) -> bool {
        self.city.is_none() && self.asn.is_none()
    }

    /// Where `address` is, if the city database knows its country. An
    /// address the databases do not list, or list with values that make no
    /// sense, has no location rather than a wrong one.
    pub fn locate(&self, address: IpAddr) -> Option<ProbeLocation> {
        // Each value is read by itself, so that one a database writes in
        // an unexpected way costs that value and not the whole location.
        let place = self.city.as_ref()?.lookup(address).ok()?;
        let text = |path: &[PathElement<'_>]| place.decode_path::<String>(path).ok().flatten();
        // Where an address is registered stands in when the database does
        // not know where it is used.
        let country = text(&path!["country", "iso_code"])
            .or_else(|| text(&path!["registered_country", "iso_code"]))?
            .to_ascii_uppercase();
        let continent = continent_of(&country)?;

        let city = text(&path!["city", "names", "en"]).filter(|name| location::is_valid_name(name));
        // Most databases write coordinates as doubles; some as floats.
        let coordinate = |key: &str| {
            let path = path!["location", key];
            let double = place.decode_path::<f64>(&path).ok().flatten();
            double.or_else(|| {
                place
                    .decode_path::<f32>(&path)
                    .ok()
                    .flatten()
                    .map(f64::from)
            })
        };
        let (latitude, longitude) = match (coordinate("latitude"), coordinate("longitude")) {
            (Some(latitude), Some(longitude))
                if (-90.0..=90.0).contains(&latitude) && (-180.0..=180.0).contains(&longitude) =>
            {
                (Some(latitude), Some(longitude))
            }
            _ => (None, None),
        };

        let (asn, network) = match self.asn.as_ref().and_then(|asn| asn.lookup(address).ok()) {
            Some(found) => (
                found
                    .decode_path::<u32>(&path!["autonomous_system_number"])
                    .ok()
                    .flatten()
                    .filter(|&number| number != 0),
                found
                    .decode_path::<String>(&path!["autonomous_system_organization"])
                    .ok()
                    .flatten()
                    .map(shortened)
                    .filter(|name| location::is_valid_name(name)),
            ),
            None => (None, None),
        };

        Some(ProbeLocation {
            continent,
            country,
            city,
            latitude,
            longitude,
            asn,
            network,
        })
    }

    /// The credit the makers of the free databases ask for wherever their
    /// data is shown, one line per maker.
    pub fn attributions(&self) -> Vec<&'static str> {
        let mut lines: Vec<&'static str> = [&self.city, &self.asn]
            .into_iter()
            .flatten()
            .filter_map(|reader| attribution(&reader.metadata().database_type))
            .collect();
        lines.dedup();
        lines
    }

    /// The databases in a few words, for the log: what they are and when
    /// they were built.
    pub fn describe(&self) -> String {
        let name = |reader: &Reader<Vec<u8>>| {
            let metadata = reader.metadata();
            format!(
                "{} (built at {})",
                metadata.database_type, metadata.build_epoch
            )
        };
        match (&self.city, &self.asn) {
            (None, None) => "no database".to_owned(),
            (Some(city), None) => name(city),
            (None, Some(asn)) => name(asn),
            (Some(city), Some(asn)) => format!("{} and {}", name(city), name(asn)),
        }
    }
}

/// How often the database files are looked at. They are replaced a few
/// times a month at most, and they are large.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(60);

/// When a file was last written and how large it is: enough to tell that it
/// was replaced without reading tens of megabytes to compare.
type Stamp = (SystemTime, u64);

/// The files the databases are read from, and what they looked like when
/// they last were.
///
/// A file need not exist: the databases are downloaded by whoever runs the
/// API, on their own account with the maker, and are picked up when they
/// appear. Until then no address is anywhere.
pub struct GeoIpFiles {
    city: Option<PathBuf>,
    asn: Option<PathBuf>,
    seen: Option<[Option<Stamp>; 2]>,
}

impl GeoIpFiles {
    pub fn new(city: Option<PathBuf>, asn: Option<PathBuf>) -> Self {
        Self {
            city,
            asn,
            seen: None,
        }
    }

    /// Reads the files if either looks different from the last time, or if
    /// this is the first time. Returns `Ok(None)` if nothing changed, and
    /// an error if a file changed into something that cannot be used: what
    /// was read before then stays in force. That is reported once, not on
    /// every look, and a file that is still being copied is read again when
    /// the copy is done.
    pub fn check(&mut self) -> Result<Option<GeoIp>, GeoIpError> {
        let now = [stamp(self.city.as_deref()), stamp(self.asn.as_deref())];
        if self.seen == Some(now) {
            return Ok(None);
        }
        self.seen = Some(now);
        let read = |path: &Option<PathBuf>, stamp: Option<Stamp>| match (path, stamp) {
            (Some(path), Some(_)) => std::fs::read(path)
                .map(Some)
                .map_err(|error| GeoIpError(format!("{}: {error}", path.display()))),
            _ => Ok(None),
        };
        let city = read(&self.city, now[0])?;
        let asn = read(&self.asn, now[1])?;
        GeoIp::from_files(city, asn).map(Some)
    }

    /// The files that were asked for and are not there.
    pub fn missing(&self) -> Vec<&Path> {
        [&self.city, &self.asn]
            .into_iter()
            .flatten()
            .map(PathBuf::as_path)
            .filter(|path| stamp(Some(path)).is_none())
            .collect()
    }
}

fn stamp(path: Option<&Path>) -> Option<Stamp> {
    let metadata = std::fs::metadata(path?).ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

/// Operators' names can be longer than a name may be here.
fn shortened(name: String) -> String {
    match name.char_indices().nth(location::MAX_NAME_CHARS) {
        Some((end, _)) => name[..end].trim_end().to_owned(),
        None => name,
    }
}

fn attribution(database_type: &str) -> Option<&'static str> {
    if database_type.starts_with("GeoLite2") {
        Some(
            "This product includes GeoLite2 data created by MaxMind, available from \
             https://www.maxmind.com.",
        )
    } else if database_type.starts_with("DBIP") && database_type.contains("Lite") {
        Some("IP geolocation by DB-IP, https://db-ip.com.")
    } else {
        None
    }
}

/// Databases for tests, written from a few networks.
#[cfg(test)]
pub(crate) mod testing {
    use std::net::IpAddr;

    use super::GeoIp;

    /// A value in the data section of a database.
    #[derive(Debug, Clone)]
    pub(crate) enum Value {
        Text(&'static str),
        Number(u32),
        Float(f64),
        /// A number of half the precision, as some databases write it.
        Single(f32),
        Map(Vec<(&'static str, Value)>),
    }

    /// What the tree says for one bit of an address.
    #[derive(Clone, Copy)]
    enum Branch {
        Empty,
        Node(usize),
        Data(usize),
    }

    /// The contents of a database file of `database_type` that lists
    /// `networks`, each an address and the length of its prefix. It is laid
    /// out as the real ones are: a tree over IPv6 addresses with the IPv4
    /// addresses under `::/96`.
    pub(crate) fn database(database_type: &str, networks: &[(&str, u8, Value)]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut nodes = vec![[Branch::Empty; 2]];
        for (address, prefix, value) in networks {
            let offset = data.len();
            encode(value, &mut data);

            let (bits, prefix) = match address.parse::<IpAddr>().unwrap() {
                IpAddr::V4(v4) => (u128::from(u32::from(v4)), usize::from(*prefix) + 96),
                IpAddr::V6(v6) => (u128::from(v6), usize::from(*prefix)),
            };
            let mut node = 0;
            for depth in 0..prefix {
                let bit = (bits >> (127 - depth)) as usize & 1;
                if depth + 1 == prefix {
                    nodes[node][bit] = Branch::Data(offset);
                } else {
                    node = match nodes[node][bit] {
                        Branch::Node(next) => next,
                        _ => {
                            nodes.push([Branch::Empty; 2]);
                            let next = nodes.len() - 1;
                            nodes[node][bit] = Branch::Node(next);
                            next
                        }
                    };
                }
            }
        }

        // Records of 24 bits: a node, "nothing here", or a place in the data.
        let mut file = Vec::new();
        for node in &nodes {
            for branch in node {
                let record = match *branch {
                    Branch::Node(next) => next,
                    Branch::Empty => nodes.len(),
                    Branch::Data(offset) => nodes.len() + 16 + offset,
                };
                file.extend_from_slice(&(record as u32).to_be_bytes()[1..]);
            }
        }
        file.extend_from_slice(&[0; 16]);
        file.extend_from_slice(&data);

        file.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        let mut metadata = Vec::new();
        control(7, 9, &mut metadata);
        let numbers: [(&str, u32); 4] = [
            ("binary_format_major_version", 2),
            ("binary_format_minor_version", 0),
            ("ip_version", 6),
            ("record_size", 24),
        ];
        for (key, number) in numbers {
            text(key, &mut metadata);
            unsigned(5, u64::from(number), &mut metadata);
        }
        text("node_count", &mut metadata);
        unsigned(6, nodes.len() as u64, &mut metadata);
        text("build_epoch", &mut metadata);
        unsigned(9, 1_700_000_000, &mut metadata);
        text("database_type", &mut metadata);
        text(database_type, &mut metadata);
        text("description", &mut metadata);
        control(7, 0, &mut metadata);
        text("languages", &mut metadata);
        control(11, 1, &mut metadata);
        text("en", &mut metadata);
        file.extend_from_slice(&metadata);
        file
    }

    /// Writes the byte that says what follows and how long it is. Types
    /// above 7 take a second byte, and so do sizes from 29 on.
    fn control(kind: u8, size: usize, out: &mut Vec<u8>) {
        assert!(size < 285, "the test writer has no use for longer values");
        let (short, extra) = if size < 29 {
            (size as u8, None)
        } else {
            (29, Some((size - 29) as u8))
        };
        if kind <= 7 {
            out.push(kind << 5 | short);
        } else {
            out.push(short);
            out.push(kind - 7);
        }
        out.extend(extra);
    }

    fn text(value: &str, out: &mut Vec<u8>) {
        control(2, value.len(), out);
        out.extend_from_slice(value.as_bytes());
    }

    /// An unsigned number of `kind` in as few bytes as it takes.
    fn unsigned(kind: u8, value: u64, out: &mut Vec<u8>) {
        let bytes = value.to_be_bytes();
        let skip = bytes.iter().take_while(|&&byte| byte == 0).count();
        control(kind, bytes.len() - skip, out);
        out.extend_from_slice(&bytes[skip..]);
    }

    fn encode(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Text(value) => text(value, out),
            Value::Number(value) => unsigned(6, u64::from(*value), out),
            Value::Float(value) => {
                control(3, 8, out);
                out.extend_from_slice(&value.to_be_bytes());
            }
            Value::Single(value) => {
                control(15, 4, out);
                out.extend_from_slice(&value.to_be_bytes());
            }
            Value::Map(entries) => {
                control(7, entries.len(), out);
                for (key, value) in entries {
                    text(key, out);
                    encode(value, out);
                }
            }
        }
    }

    /// A city record as the free databases write it.
    pub(crate) fn place(country: &'static str, city: &'static str, at: (f64, f64)) -> Value {
        Value::Map(vec![
            (
                "country",
                Value::Map(vec![("iso_code", Value::Text(country))]),
            ),
            (
                "city",
                Value::Map(vec![("names", Value::Map(vec![("en", Value::Text(city))]))]),
            ),
            (
                "location",
                Value::Map(vec![
                    ("latitude", Value::Float(at.0)),
                    ("longitude", Value::Float(at.1)),
                ]),
            ),
        ])
    }

    pub(crate) fn network(number: u32, operator: &'static str) -> Value {
        Value::Map(vec![
            ("autonomous_system_number", Value::Number(number)),
            ("autonomous_system_organization", Value::Text(operator)),
        ])
    }

    /// Databases that know two networks: `198.51.100.0/24` is in Tokyo and
    /// `2001:db8::/32` in Frankfurt.
    pub(crate) fn two_cities() -> GeoIp {
        let city = database(
            "GeoLite2-City",
            &[
                ("198.51.100.0", 24, place("JP", "Tokyo", (35.69, 139.69))),
                (
                    "2001:db8::",
                    32,
                    place("DE", "Frankfurt am Main", (50.11, 8.68)),
                ),
            ],
        );
        let asn = database(
            "GeoLite2-ASN",
            &[
                ("198.51.100.0", 24, network(64500, "Example Networks")),
                ("2001:db8::", 32, network(64501, "Example Carrier GmbH")),
            ],
        );
        GeoIp::from_files(Some(city), Some(asn)).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use pingbb_proto::location::Continent;

    use super::testing::{Value, database, network, place, two_cities};
    use super::*;

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    #[test]
    fn an_address_is_where_the_databases_say() {
        let geoip = two_cities();

        let tokyo = geoip.locate(ip("198.51.100.7")).unwrap();
        assert_eq!(tokyo.continent, Continent::Asia);
        assert_eq!(tokyo.country, "JP");
        assert_eq!(tokyo.city.as_deref(), Some("Tokyo"));
        assert_eq!(
            (tokyo.latitude, tokyo.longitude),
            (Some(35.69), Some(139.69))
        );
        assert_eq!(tokyo.asn, Some(64500));
        assert_eq!(tokyo.network.as_deref(), Some("Example Networks"));

        let frankfurt = geoip.locate(ip("2001:db8:1::5")).unwrap();
        assert_eq!(frankfurt.continent, Continent::Europe);
        assert_eq!(frankfurt.country, "DE");
        assert_eq!(frankfurt.city.as_deref(), Some("Frankfurt am Main"));
        assert_eq!(frankfurt.asn, Some(64501));
    }

    #[test]
    fn an_address_the_database_does_not_list_has_no_location() {
        let geoip = two_cities();

        assert_eq!(geoip.locate(ip("198.51.101.7")), None);
        assert_eq!(geoip.locate(ip("2001:db9::1")), None);
        assert_eq!(GeoIp::default().locate(ip("198.51.100.7")), None);
        assert!(GeoIp::default().is_empty());
        assert!(!geoip.is_empty());
    }

    #[test]
    fn a_location_needs_a_country_and_nothing_else() {
        let registered = Value::Map(vec![(
            "registered_country",
            Value::Map(vec![("iso_code", Value::Text("br"))]),
        )]);
        let nowhere = Value::Map(vec![(
            "country",
            Value::Map(vec![("iso_code", Value::Text("ZZ"))]),
        )]);
        let city = database(
            "GeoLite2-City",
            &[
                ("198.51.100.0", 24, registered),
                ("203.0.113.0", 24, nowhere),
                ("192.0.2.0", 24, Value::Map(Vec::new())),
            ],
        );
        let geoip = GeoIp::from_files(Some(city), None).unwrap();

        // Where an address is registered stands in for where it is.
        let located = geoip.locate(ip("198.51.100.1")).unwrap();
        assert_eq!(located.country, "BR");
        assert_eq!(located.continent, Continent::SouthAmerica);
        assert_eq!(located.city, None);
        assert_eq!((located.latitude, located.asn), (None, None));

        // A country that does not exist, or none at all, is no location.
        assert_eq!(geoip.locate(ip("203.0.113.1")), None);
        assert_eq!(geoip.locate(ip("192.0.2.1")), None);

        // Whose network an address is in does not say where it is.
        let asn = database(
            "GeoLite2-ASN",
            &[("198.51.100.0", 24, network(64500, "Example"))],
        );
        let only_networks = GeoIp::from_files(None, Some(asn)).unwrap();
        assert_eq!(only_networks.locate(ip("198.51.100.1")), None);
    }

    #[test]
    fn values_that_make_no_sense_are_left_out() {
        let city = database(
            "GeoLite2-City",
            &[(
                "198.51.100.0",
                24,
                place("JP", "bad\u{7}name", (135.0, 500.0)),
            )],
        );
        let asn = database(
            "GeoLite2-ASN",
            &[(
                "198.51.100.0",
                24,
                network(
                    0,
                    "An Operator Whose Registered Name Goes On For Rather Longer Than Anyone Would \
                     Like To Read In A List",
                ),
            )],
        );
        let geoip = GeoIp::from_files(Some(city), Some(asn)).unwrap();

        let located = geoip.locate(ip("198.51.100.1")).unwrap();

        assert_eq!(located.country, "JP");
        assert_eq!(located.city, None);
        assert_eq!((located.latitude, located.longitude), (None, None));
        assert_eq!(located.asn, None);
        let network = located.network.unwrap();
        assert!(network.starts_with("An Operator Whose"), "{network}");
        assert!(network.chars().count() <= location::MAX_NAME_CHARS);
    }

    #[test]
    fn a_value_written_in_an_unexpected_way_costs_only_itself() {
        let odd = Value::Map(vec![
            ("country", Value::Map(vec![("iso_code", Value::Text("JP"))])),
            // A number where the names should be.
            ("city", Value::Map(vec![("names", Value::Number(7))])),
            (
                "location",
                Value::Map(vec![
                    ("latitude", Value::Single(35.5)),
                    ("longitude", Value::Single(139.5)),
                ]),
            ),
        ]);
        let numbers = Value::Map(vec![
            ("autonomous_system_number", Value::Text("AS64500")),
            (
                "autonomous_system_organization",
                Value::Text("Example Networks"),
            ),
        ]);
        let city = database("Some-City", &[("198.51.100.0", 24, odd)]);
        let asn = database("Some-ASN", &[("198.51.100.0", 24, numbers)]);
        let geoip = GeoIp::from_files(Some(city), Some(asn)).unwrap();

        let located = geoip.locate(ip("198.51.100.1")).unwrap();

        assert_eq!(located.country, "JP");
        assert_eq!(located.city, None);
        assert_eq!(
            (located.latitude, located.longitude),
            (Some(35.5), Some(139.5))
        );
        assert_eq!(located.asn, None);
        assert_eq!(located.network.as_deref(), Some("Example Networks"));
    }

    #[test]
    fn a_file_that_is_no_database_is_refused() {
        let error = GeoIp::from_files(Some(b"not a database".to_vec()), None)
            .err()
            .unwrap();

        assert!(
            error.to_string().starts_with("the city database:"),
            "{error}"
        );
    }

    #[test]
    fn database_files_are_picked_up_when_they_appear_and_when_they_change() {
        let directory = std::env::temp_dir().join(format!("pingbb-geoip-{}", fastrand::u64(..)));
        std::fs::create_dir(&directory).unwrap();
        let (city, asn) = (directory.join("city.mmdb"), directory.join("asn.mmdb"));
        let mut files = GeoIpFiles::new(Some(city.clone()), Some(asn.clone()));

        // Nothing there yet: no database, and that is not an error.
        let empty = files.check().unwrap().unwrap();
        assert!(empty.is_empty());
        assert_eq!(files.missing(), [city.as_path(), asn.as_path()]);
        assert!(files.check().unwrap().is_none());

        let tokyo = database(
            "GeoLite2-City",
            &[("198.51.100.0", 24, place("JP", "Tokyo", (35.0, 139.0)))],
        );
        std::fs::write(&city, &tokyo).unwrap();
        let loaded = files.check().unwrap().unwrap();
        assert_eq!(loaded.locate(ip("198.51.100.1")).unwrap().country, "JP");
        assert_eq!(files.missing(), [asn.as_path()]);
        assert!(files.check().unwrap().is_none());

        // A file that is no database is reported once, and then left alone.
        std::fs::write(&asn, b"half a download").unwrap();
        let problem = files.check().err().unwrap().to_string();
        assert!(problem.starts_with("the network database:"), "{problem}");
        assert!(files.check().unwrap().is_none());

        // A larger file is a different file, whatever its time says.
        let numbers = database(
            "GeoLite2-ASN",
            &[("198.51.100.0", 24, network(64500, "Example"))],
        );
        std::fs::write(&asn, &numbers).unwrap();
        let loaded = files.check().unwrap().unwrap();
        assert_eq!(loaded.locate(ip("198.51.100.1")).unwrap().asn, Some(64500));

        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn the_makers_of_the_free_databases_are_credited() {
        let geoip = two_cities();
        // Both are MaxMind's, which is credited once.
        let lines = geoip.attributions();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("GeoLite2 data created by MaxMind"));
        assert!(geoip.describe().contains("GeoLite2-City"));
        assert!(geoip.describe().contains("GeoLite2-ASN"));

        let city = database(
            "DBIP-City-Lite",
            &[("198.51.100.0", 24, place("JP", "Tokyo", (1.0, 2.0)))],
        );
        let lite = GeoIp::from_files(Some(city), None).unwrap();
        assert!(lite.attributions()[0].contains("DB-IP"));
        assert_eq!(lite.locate(ip("198.51.100.9")).unwrap().country, "JP");

        // A database someone paid for, or made, asks for nothing.
        let own = database("Our-Own-Cities", &[]);
        let own = GeoIp::from_files(Some(own), None).unwrap();
        assert!(own.attributions().is_empty());
        assert!(GeoIp::default().attributions().is_empty());
        assert_eq!(GeoIp::default().describe(), "no database");
    }
}
