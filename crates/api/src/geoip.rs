//! Where an address is, looked up in databases of addresses.
//!
//! A probe that connects with a token is where the operator's locations
//! file says. One that connects without is a stranger's, and the only thing
//! known about it is the address it connects from, so that is what its
//! location is derived from. What a probe says about itself is never used.
//!
//! Two databases in MaxMind's format can be given, as the free ones come
//! split that way: one that knows the country and city of an address
//! (GeoLite2 City, DB-IP City Lite) and one that knows whose network it is
//! in (GeoLite2 ASN, DB-IP ASN Lite). IPinfo Lite, which knows the country
//! and the network but no city, can be either. A probe has a location only
//! if its country is known.
//!
//! These databases are right about the country and often wrong about
//! where in mainland China an address is. So there is one decision on top
//! of them: an address they place in mainland China is looked up again in
//! ip2region, if the API was given one, which then says the province, the
//! city and the operator. Every other address is what the first databases
//! say.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use maxminddb::{LookupResult, PathElement, Reader, path};
use pingbb_proto::location::{self, ProbeLocation, continent_of};

use crate::ip2region::{ChinaRegion, Family, Xdb};

/// The country code of mainland China. Hong Kong, Macao and Taiwan have
/// codes of their own, and are not looked up in ip2region.
const MAINLAND_CHINA: &str = "CN";

/// The databases an address is looked up in.
#[derive(Default)]
pub struct GeoIp {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    /// ip2region, for the addresses the others place in mainland China:
    /// one database of IPv4 addresses and one of IPv6 addresses.
    china_v4: Option<Xdb>,
    china_v6: Option<Xdb>,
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
            china_v4: None,
            china_v6: None,
        })
    }

    /// Adds ip2region databases, from the contents of their files. Each
    /// says in its header whether it is of IPv4 or of IPv6 addresses, and
    /// there is room for one of each.
    pub fn with_china(mut self, files: Vec<Vec<u8>>) -> Result<Self, GeoIpError> {
        for bytes in files {
            let xdb = Xdb::from_bytes(bytes)
                .map_err(|error| GeoIpError(format!("the ip2region database: {error}")))?;
            let (slot, kind) = match xdb.family() {
                Family::V4 => (&mut self.china_v4, "IPv4"),
                Family::V6 => (&mut self.china_v6, "IPv6"),
            };
            if slot.is_some() {
                return Err(GeoIpError(format!(
                    "two ip2region databases of {kind} addresses were given"
                )));
            }
            *slot = Some(xdb);
        }
        Ok(self)
    }

    /// Whether there is nothing to look an address up in.
    pub fn is_empty(&self) -> bool {
        self.city.is_none() && self.asn.is_none()
    }

    /// What ip2region says about `address`, if it too places it in China.
    fn china(&self, address: IpAddr) -> Option<ChinaRegion> {
        let xdb = match address.to_canonical() {
            IpAddr::V4(_) => self.china_v4.as_ref(),
            IpAddr::V6(_) => self.china_v6.as_ref(),
        };
        xdb?.china(address)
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
        // not know where it is used. IPinfo writes the code at the top.
        let country = text(&path!["country", "iso_code"])
            .or_else(|| text(&path!["registered_country", "iso_code"]))
            .or_else(|| text(&path!["country_code"]))?
            .to_ascii_uppercase();
        let continent = continent_of(&country)?;

        let named = |name: Option<String>| name.filter(|name| location::is_valid_name(name));
        // The largest subdivision: the state, not the county.
        let region = named(text(&[
            PathElement::Key("subdivisions"),
            PathElement::Index(0),
            PathElement::Key("names"),
            PathElement::Key("en"),
        ]));
        let city = named(text(&path!["city", "names", "en"]));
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

        // Whose network it is in: by the database for that, and failing
        // that by the first, which for IPinfo Lite knows it as well.
        let of_networks = self.asn.as_ref().and_then(|asn| asn.lookup(address).ok());
        let (asn, network) = match of_networks.as_ref().map(network_in) {
            Some((None, None)) | None => network_in(&place),
            Some(found) => found,
        };

        let located = ProbeLocation {
            continent,
            country,
            region,
            city,
            latitude,
            longitude,
            asn,
            network,
        };
        // The one decision on top of the databases: mainland China is
        // ip2region's to describe, if it agrees that the address is there.
        if located.country == MAINLAND_CHINA
            && let Some(china) = self.china(address)
        {
            return Some(in_china(located, china));
        }
        Some(located)
    }

    /// The credit the makers of the free databases ask for wherever their
    /// data is shown, one line per maker.
    ///
    /// ip2region asks for none: its licence is that of software, and says
    /// nothing about showing what the data holds.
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
        let china =
            |xdb: &Xdb, kind: &str| format!("ip2region for {kind} (built at {})", xdb.created_at());
        let names: Vec<String> = [
            self.city.as_ref().map(name),
            self.asn.as_ref().map(name),
            self.china_v4.as_ref().map(|xdb| china(xdb, "IPv4")),
            self.china_v6.as_ref().map(|xdb| china(xdb, "IPv6")),
        ]
        .into_iter()
        .flatten()
        .collect();
        match names.split_last() {
            None => "no database".to_owned(),
            Some((only, [])) => only.clone(),
            Some((last, others)) => format!("{} and {last}", others.join(", ")),
        }
    }
}

/// The number and the operator of the network a record is of, in either of
/// the ways the databases write them: MaxMind's and DB-IP's, and IPinfo's,
/// whose number is text that begins with "AS".
fn network_in(record: &LookupResult<'_, Vec<u8>>) -> (Option<u32>, Option<String>) {
    let text = |key: &str| record.decode_path::<String>(&path![key]).ok().flatten();
    let number = record
        .decode_path::<u32>(&path!["autonomous_system_number"])
        .ok()
        .flatten()
        .or_else(|| {
            let written = text("asn")?;
            let digits = written.strip_prefix("AS").unwrap_or(&written);
            digits.parse().ok()
        })
        .filter(|&number| number != 0);
    let operator = text("autonomous_system_organization")
        .or_else(|| text("as_name"))
        .map(shortened)
        .filter(|name| location::is_valid_name(name));
    (number, operator)
}

/// `located`, as ip2region describes an address in mainland China.
///
/// The province and the city are ip2region's alone, in Chinese as it
/// writes them: a city the first database guessed is not kept next to a
/// province it may not be in, and neither are that guess's coordinates. The
/// operator is ip2region's if it names one. The number of the network
/// stays, as ip2region has none.
fn in_china(located: ProbeLocation, china: ChinaRegion) -> ProbeLocation {
    let named = |name: Option<String>| {
        name.map(shortened)
            .filter(|name| location::is_valid_name(name))
    };
    ProbeLocation {
        region: named(china.province),
        city: named(china.city),
        latitude: None,
        longitude: None,
        network: named(china.operator).or(located.network),
        ..located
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
    /// The ip2region databases.
    china: Vec<PathBuf>,
    seen: Option<Vec<Option<Stamp>>>,
}

impl GeoIpFiles {
    pub fn new(city: Option<PathBuf>, asn: Option<PathBuf>, china: Vec<PathBuf>) -> Self {
        Self {
            city,
            asn,
            china,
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
        let now: Vec<Option<Stamp>> = self.paths().map(|path| stamp(Some(path))).collect();
        if self.seen.as_ref() == Some(&now) {
            return Ok(None);
        }
        self.seen = Some(now);
        // A file that is not there is no database, not an error.
        let read = |path: &Path| match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(GeoIpError(format!("{}: {error}", path.display()))),
        };
        let city = self.city.as_deref().map(read).transpose()?.flatten();
        let asn = self.asn.as_deref().map(read).transpose()?.flatten();
        let mut china = Vec::new();
        for path in &self.china {
            china.extend(read(path)?);
        }
        GeoIp::from_files(city, asn)?.with_china(china).map(Some)
    }

    /// Every file that was asked for.
    fn paths(&self) -> impl Iterator<Item = &Path> {
        self.city
            .iter()
            .chain(&self.asn)
            .chain(&self.china)
            .map(PathBuf::as_path)
    }

    /// The files that were asked for and are not there.
    pub fn missing(&self) -> Vec<&Path> {
        self.paths()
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
    } else if database_type.to_ascii_lowercase().contains("ipinfo") {
        Some("IP address data powered by IPinfo, https://ipinfo.io.")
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
        List(Vec<Value>),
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
            Value::List(values) => {
                control(11, values.len(), out);
                for value in values {
                    encode(value, out);
                }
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
    use crate::ip2region::testing::{china_v4, china_v6};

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
        let mut files = GeoIpFiles::new(Some(city.clone()), Some(asn.clone()), Vec::new());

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

    /// Databases that place a few networks in mainland China, with a city
    /// and coordinates that are a guess, next to ip2region's of those
    /// networks: see [`china_v4`] and [`china_v6`].
    fn with_ip2region() -> GeoIp {
        let guess = || place("CN", "Guangzhou", (23.13, 113.26));
        let city = database(
            "DBIP-City-Lite",
            &[
                ("198.51.100.0", 24, guess()),
                ("203.0.113.0", 24, guess()),
                ("192.0.2.0", 24, guess()),
                ("198.18.0.0", 24, guess()),
                ("2001:db8:1::", 48, guess()),
                ("2001:db8:2::", 48, guess()),
            ],
        );
        let asn = database(
            "DBIP-ASN-Lite",
            &[
                ("198.51.100.0", 24, network(4134, "Chinanet")),
                ("203.0.113.0", 24, network(4837, "China Unicom Backbone")),
            ],
        );
        GeoIp::from_files(Some(city), Some(asn))
            .unwrap()
            .with_china(vec![china_v4(), china_v6()])
            .unwrap()
    }

    #[test]
    fn an_address_in_mainland_china_is_where_ip2region_says() {
        let geoip = with_ip2region();

        let shenzhen = geoip.locate(ip("198.51.100.7")).unwrap();
        assert_eq!(shenzhen.country, "CN");
        assert_eq!(shenzhen.continent, Continent::Asia);
        assert_eq!(shenzhen.region.as_deref(), Some("广东省"));
        assert_eq!(shenzhen.city.as_deref(), Some("深圳市"));
        assert_eq!(shenzhen.network.as_deref(), Some("电信"));
        // The number of the network is the other database's: ip2region has
        // none. The coordinates were those of another city, and are gone.
        assert_eq!(shenzhen.asn, Some(4134));
        assert_eq!((shenzhen.latitude, shenzhen.longitude), (None, None));

        // Over IPv6 the same, from the database of IPv6 addresses.
        let beijing = geoip.locate(ip("2001:db8:1::5")).unwrap();
        assert_eq!(beijing.region.as_deref(), Some("北京"));
        assert_eq!(beijing.city.as_deref(), Some("北京市"));
        assert_eq!(beijing.network.as_deref(), Some("移动"));
        assert_eq!(beijing.asn, None);
    }

    #[test]
    fn what_ip2region_does_not_know_is_not_filled_in_from_a_guess() {
        let geoip = with_ip2region();

        // A province without a city: the first database's city may not be
        // in that province, and is not kept next to it.
        let jiangsu = geoip.locate(ip("198.51.100.200")).unwrap();
        assert_eq!(jiangsu.region.as_deref(), Some("江苏省"));
        assert_eq!(jiangsu.city, None);
        assert_eq!(jiangsu.network.as_deref(), Some("联通"));
        assert_eq!(jiangsu.latitude, None);

        // China and nothing more: the operator is the one thing the other
        // database can still say.
        let somewhere = geoip.locate(ip("203.0.113.9")).unwrap();
        assert_eq!(somewhere.country, "CN");
        assert_eq!((somewhere.region, somewhere.city), (None, None));
        assert_eq!(somewhere.asn, Some(4837));
        assert_eq!(somewhere.network.as_deref(), Some("China Unicom Backbone"));
    }

    #[test]
    fn an_address_ip2region_does_not_place_in_china_is_left_as_it_was() {
        let geoip = with_ip2region();
        let untouched = |address: &str| {
            let located = geoip.locate(ip(address)).unwrap();
            assert_eq!(located.country, "CN", "for {address}");
            assert_eq!(located.region, None, "for {address}");
            assert_eq!(located.city.as_deref(), Some("Guangzhou"), "for {address}");
            assert_eq!(located.latitude, Some(23.13), "for {address}");
        };

        // ip2region says it is in the United States: the two disagree, and
        // nothing of ip2region's is used.
        untouched("192.0.2.1");
        // ip2region does not list it, over IPv4 and over IPv6.
        untouched("198.18.0.1");
        untouched("2001:db8:2::1");
    }

    #[test]
    fn only_mainland_china_is_looked_up_in_ip2region() {
        // The same networks ip2region describes, placed elsewhere by the
        // database that decides: Hong Kong, Taiwan and Japan are not CN.
        for country in ["HK", "TW", "MO", "JP"] {
            let city = database(
                "DBIP-City-Lite",
                &[("198.51.100.0", 24, place(country, "Somewhere", (1.0, 2.0)))],
            );
            let geoip = GeoIp::from_files(Some(city), None)
                .unwrap()
                .with_china(vec![china_v4()])
                .unwrap();

            let located = geoip.locate(ip("198.51.100.7")).unwrap();

            assert_eq!(located.country, country);
            assert_eq!(located.region, None, "for {country}");
            assert_eq!(located.city.as_deref(), Some("Somewhere"), "for {country}");
            assert_eq!(located.network, None, "for {country}");
            assert_eq!(located.latitude, Some(1.0), "for {country}");
        }
    }

    #[test]
    fn without_ip2region_china_is_what_the_other_databases_say() {
        let city = database(
            "DBIP-City-Lite",
            &[
                (
                    "198.51.100.0",
                    24,
                    place("CN", "Guangzhou", (23.13, 113.26)),
                ),
                (
                    "2001:db8:1::",
                    48,
                    place("CN", "Guangzhou", (23.13, 113.26)),
                ),
            ],
        );
        let plain = GeoIp::from_files(Some(city.clone()), None).unwrap();
        assert_eq!(
            plain.locate(ip("198.51.100.7")).unwrap().city.as_deref(),
            Some("Guangzhou")
        );

        // With the database of IPv4 addresses only, IPv6 addresses stay as
        // they were.
        let v4_only = GeoIp::from_files(Some(city), None)
            .unwrap()
            .with_china(vec![china_v4()])
            .unwrap();
        assert_eq!(
            v4_only.locate(ip("198.51.100.7")).unwrap().city.as_deref(),
            Some("深圳市")
        );
        assert_eq!(
            v4_only.locate(ip("2001:db8:1::5")).unwrap().city.as_deref(),
            Some("Guangzhou")
        );
    }

    #[test]
    fn ip2region_files_are_told_apart_by_what_they_say_they_hold() {
        let base = || GeoIp::from_files(None, None).unwrap();

        // In either order.
        let both = base().with_china(vec![china_v6(), china_v4()]).unwrap();
        let described = both.describe();
        assert!(
            described.contains("ip2region for IPv4 (built at 1700000000)"),
            "{described}"
        );
        assert!(described.contains("ip2region for IPv6"), "{described}");
        // It asks for no credit.
        assert!(both.attributions().is_empty());

        let twice = base().with_china(vec![china_v4(), china_v4()]);
        let problem = twice.err().unwrap().to_string();
        assert_eq!(
            problem,
            "two ip2region databases of IPv4 addresses were given"
        );
        let broken = base().with_china(vec![b"half a download".to_vec()]);
        let problem = broken.err().unwrap().to_string();
        assert!(problem.starts_with("the ip2region database:"), "{problem}");
    }

    #[test]
    fn a_state_or_province_is_the_region() {
        let california = Value::Map(vec![
            ("country", Value::Map(vec![("iso_code", Value::Text("US"))])),
            (
                "city",
                Value::Map(vec![(
                    "names",
                    Value::Map(vec![("en", Value::Text("Mountain View"))]),
                )]),
            ),
            (
                "subdivisions",
                Value::List(vec![
                    Value::Map(vec![(
                        "names",
                        Value::Map(vec![("en", Value::Text("California"))]),
                    )]),
                    Value::Map(vec![(
                        "names",
                        Value::Map(vec![("en", Value::Text("Santa Clara"))]),
                    )]),
                ]),
            ),
        ]);
        let city = database("DBIP-City-Lite", &[("198.51.100.0", 24, california)]);
        let geoip = GeoIp::from_files(Some(city), None).unwrap();

        let located = geoip.locate(ip("198.51.100.1")).unwrap();

        // The largest subdivision, not the county.
        assert_eq!(located.region.as_deref(), Some("California"));
        assert_eq!(located.city.as_deref(), Some("Mountain View"));
        // And none where the database names none.
        assert_eq!(
            two_cities().locate(ip("198.51.100.7")).unwrap().region,
            None
        );
    }

    #[test]
    fn ipinfo_lite_is_read_as_it_writes_its_records() {
        let record = |code: &'static str, number: &'static str, name: &'static str| {
            Value::Map(vec![
                ("country", Value::Text("A Country")),
                ("country_code", Value::Text(code)),
                ("continent_code", Value::Text("NA")),
                ("asn", Value::Text(number)),
                ("as_name", Value::Text(name)),
                ("as_domain", Value::Text("example.net")),
            ])
        };
        let file = database(
            "ipinfo ipinfo_lite.mmdb",
            &[
                (
                    "198.51.100.0",
                    24,
                    record("CA", "AS174", "Cogent Communications"),
                ),
                ("203.0.113.0", 24, record("CN", "AS4134", "Chinanet")),
                ("192.0.2.0", 24, record("US", "not a number", "")),
            ],
        );

        // One file knows the country and the network.
        let alone = GeoIp::from_files(Some(file.clone()), None).unwrap();
        let located = alone.locate(ip("198.51.100.1")).unwrap();
        assert_eq!(located.country, "CA");
        assert_eq!(located.continent, Continent::NorthAmerica);
        assert_eq!((located.region, located.city), (None, None));
        assert_eq!(located.asn, Some(174));
        assert_eq!(located.network.as_deref(), Some("Cogent Communications"));
        let odd = alone.locate(ip("192.0.2.1")).unwrap();
        assert_eq!(
            (odd.country.as_str(), odd.asn, odd.network),
            ("US", None, None)
        );
        assert!(alone.attributions()[0].contains("IPinfo"));

        // It can also be the database of networks next to one of cities,
        // and its China is ip2region's like any other.
        let city = database(
            "DBIP-City-Lite",
            &[("198.51.100.0", 24, place("CA", "Toronto", (43.7, -79.4)))],
        );
        let beside = GeoIp::from_files(Some(city), Some(file.clone())).unwrap();
        let located = beside.locate(ip("198.51.100.1")).unwrap();
        assert_eq!(located.city.as_deref(), Some("Toronto"));
        assert_eq!(located.asn, Some(174));
        assert_eq!(beside.attributions().len(), 2);

        let routed = GeoIp::from_files(Some(file), None)
            .unwrap()
            .with_china(vec![china_v4()])
            .unwrap();
        let located = routed.locate(ip("203.0.113.9")).unwrap();
        assert_eq!(located.country, "CN");
        assert_eq!(located.asn, Some(4134));
        // ip2region knows the country of this network and nothing else.
        assert_eq!(located.network.as_deref(), Some("Chinanet"));
    }

    #[test]
    fn ip2region_files_are_followed_like_the_others() {
        let directory = std::env::temp_dir().join(format!("pingbb-xdb-{}", fastrand::u64(..)));
        std::fs::create_dir(&directory).unwrap();
        let (city, v4) = (directory.join("city.mmdb"), directory.join("v4.xdb"));
        let guess = database(
            "DBIP-City-Lite",
            &[("198.51.100.0", 24, place("CN", "Guangzhou", (1.0, 2.0)))],
        );
        std::fs::write(&city, guess).unwrap();
        let mut files = GeoIpFiles::new(Some(city), None, vec![v4.clone()]);

        // Not there yet: China is the first database's.
        let before = files.check().unwrap().unwrap();
        assert_eq!(
            before.locate(ip("198.51.100.7")).unwrap().city.as_deref(),
            Some("Guangzhou")
        );
        assert_eq!(files.missing(), [v4.as_path()]);

        std::fs::write(&v4, china_v4()).unwrap();
        let after = files.check().unwrap().unwrap();
        assert_eq!(
            after.locate(ip("198.51.100.7")).unwrap().city.as_deref(),
            Some("深圳市")
        );
        assert!(files.missing().is_empty());
        assert!(files.check().unwrap().is_none());

        // A broken file is reported, and what was read stays in force.
        std::fs::write(&v4, b"half a download").unwrap();
        let problem = files.check().err().unwrap().to_string();
        assert!(problem.starts_with("the ip2region database:"), "{problem}");
        assert!(files.check().unwrap().is_none());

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
