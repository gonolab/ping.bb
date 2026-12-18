//! Reading an [ip2region](https://github.com/lionsoul2014/ip2region)
//! database, an `.xdb` file.
//!
//! The databases in MaxMind's format know which country an address is in,
//! and say little that is right about where in mainland China it is.
//! ip2region knows the province, the city and the operator of a Chinese
//! address, in Chinese. So an address that is in China by the first is
//! looked up in the second; see [`crate::geoip`].
//!
//! The file is read here and not by a library: its layout is a header, a
//! table of 256 by 256 entries that the first two bytes of an address lead
//! into, and for each of those a sorted block of address ranges to search.
//! One file holds IPv4 addresses or IPv6 addresses, and its header says
//! which.

use std::net::IpAddr;

/// The header says what the file is; the rest of it is padding.
const HEADER_LEN: usize = 256;
/// Each entry of the table: where the block of ranges starts and where it
/// ends.
const TABLE_ENTRY_LEN: usize = 8;
const TABLE_LEN: usize = 256 * 256 * TABLE_ENTRY_LEN;
/// The first layout, which is of IPv4 addresses and does not say so.
const STRUCTURE_2: u16 = 2;
/// The layout that says which addresses it is of.
const STRUCTURE_3: u16 = 3;
/// What a field is when the database does not know it.
const UNKNOWN: &str = "0";

/// The addresses a database is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// An ip2region database, held in memory as a whole.
pub struct Xdb {
    bytes: Vec<u8>,
    family: Family,
    created_at: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XdbError {
    #[error("the file is too short to be an ip2region database")]
    TooShort,
    #[error("the file has structure version {0}, which is not one this reads (2 or 3)")]
    Structure(u16),
    #[error("the file says it is of IP version {0}")]
    IpVersion(u16),
    #[error("the file's index lies outside the file")]
    Index,
}

/// What an entry says about an address in mainland China, each part as the
/// database writes it: "广东省", "深圳市", "电信".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChinaRegion {
    pub province: Option<String>,
    pub city: Option<String>,
    pub operator: Option<String>,
}

impl Xdb {
    /// Reads a database from the contents of its file.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, XdbError> {
        if bytes.len() < HEADER_LEN + TABLE_LEN {
            return Err(XdbError::TooShort);
        }
        let family = match (le16(&bytes, 0), le16(&bytes, 16)) {
            (Some(STRUCTURE_2), _) | (Some(STRUCTURE_3), Some(4)) => Family::V4,
            (Some(STRUCTURE_3), Some(6)) => Family::V6,
            (Some(STRUCTURE_3), version) => {
                return Err(XdbError::IpVersion(version.unwrap_or_default()));
            }
            (structure, _) => return Err(XdbError::Structure(structure.unwrap_or_default())),
        };
        let created_at = le32(&bytes, 4).unwrap_or_default();
        // Where the ranges start and where the last of them is. A file that
        // was cut short, as a download that stopped, shows here and not as
        // addresses that are nowhere.
        let (first, last) = (le32(&bytes, 8), le32(&bytes, 12));
        let inside = |pointer: Option<u32>| {
            pointer.is_some_and(|pointer| {
                (HEADER_LEN + TABLE_LEN..=bytes.len()).contains(&(pointer as usize))
            })
        };
        if !inside(first) || !inside(last) || first > last {
            return Err(XdbError::Index);
        }
        Ok(Self {
            bytes,
            family,
            created_at,
        })
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// When the database was made, in seconds since the Unix epoch.
    pub fn created_at(&self) -> u32 {
        self.created_at
    }

    /// The entry of `address`, such as `中国|广东省|深圳市|电信|CN`, or
    /// `None` if the database has none for it or is of the other kind of
    /// address. A file that is damaged has no entry where it is; it never
    /// has a wrong one from beyond its end.
    pub fn search(&self, address: IpAddr) -> Option<&str> {
        // An address and the ranges are compared as numbers. The file
        // writes IPv4 ranges low byte first and IPv6 ranges high byte
        // first.
        let (key, row, column) = match (address.to_canonical(), self.family) {
            (IpAddr::V4(v4), Family::V4) => {
                let [row, column, ..] = v4.octets();
                (u128::from(u32::from(v4)), row, column)
            }
            (IpAddr::V6(v6), Family::V6) => {
                let [row, column, ..] = v6.octets();
                (u128::from(v6), row, column)
            }
            _ => return None,
        };
        let width = address_len(self.family);
        let bound = |entry: &[u8], at: usize| -> Option<u128> {
            let bytes = entry.get(at..at + width)?;
            Some(match self.family {
                Family::V4 => u128::from(u32::from_le_bytes(bytes.try_into().ok()?)),
                Family::V6 => u128::from_be_bytes(bytes.try_into().ok()?),
            })
        };

        let slot = HEADER_LEN + (usize::from(row) * 256 + usize::from(column)) * TABLE_ENTRY_LEN;
        let first = le32(&self.bytes, slot)? as usize;
        let end = le32(&self.bytes, slot + 4)? as usize;
        if first == 0 || end < first {
            return None;
        }
        // The search may look at the range that follows the block: that is
        // the first of the next block, which lies above the address, or it
        // is beyond the file. Either way it ends the search, and so the
        // table's second pointer is read the same whether it is of the end
        // of the block, as the files have it, or of its last range.
        let entry_len = entry_len(self.family);
        let (mut low, mut high) = (0, (end - first) / entry_len);
        loop {
            let middle = low + (high - low) / 2;
            let at = first + middle * entry_len;
            let entry = self.bytes.get(at..at + entry_len)?;
            if key < bound(entry, 0)? {
                high = middle.checked_sub(1)?;
            } else if key > bound(entry, width)? {
                low = middle + 1;
            } else {
                let len = usize::from(le16(entry, 2 * width)?);
                let data = le32(entry, 2 * width + 2)? as usize;
                let text = self.bytes.get(data..data + len)?;
                return std::str::from_utf8(text)
                    .ok()
                    .filter(|text| !text.is_empty());
            }
            if low > high {
                return None;
            }
        }
    }

    /// What the database says about `address`, if it places it in mainland
    /// China.
    pub fn china(&self, address: IpAddr) -> Option<ChinaRegion> {
        ChinaRegion::parse(self.search(address)?)
    }
}

impl ChinaRegion {
    /// Reads an entry, if it is of an address in China. The database has
    /// written its entries in two ways:
    ///
    /// - `Country|Province|City|ISP|iso-alpha2-code`, as it does now:
    ///   `中国|广东省|深圳市|电信|CN`;
    /// - `国家|区域|省份|城市|ISP`, as it did before, where the second field
    ///   was an area that hardly any entry filled in: `中国|0|广东省|深圳市|电信`.
    ///
    /// Both have five fields, and a country code at the end tells them
    /// apart. A field the database does not know is `0`.
    pub fn parse(entry: &str) -> Option<Self> {
        let fields: Vec<&str> = entry.split('|').map(str::trim).collect();
        let is_code =
            |field: &str| field.len() == 2 && field.bytes().all(|b| b.is_ascii_uppercase());
        let (province, city, operator) = match fields[..] {
            [_, province, city, operator, code] if is_code(code) => {
                if code != "CN" {
                    return None;
                }
                (province, city, operator)
            }
            // The area of the older way was never filled in.
            ["中国", UNKNOWN, province, city, operator] | ["中国", province, city, operator] => {
                (province, city, operator)
            }
            // The way it is written now, for once without a country code.
            ["中国", province, city, operator, _] => (province, city, operator),
            _ => return None,
        };
        let known = |field: &str| (!field.is_empty() && field != UNKNOWN).then(|| field.to_owned());
        Some(Self {
            province: known(province),
            city: known(city),
            operator: known(operator),
        })
    }
}

fn address_len(family: Family) -> usize {
    match family {
        Family::V4 => 4,
        Family::V6 => 16,
    }
}

/// A range in the index: its first address, its last, how long its entry is
/// (two bytes) and where the entry is (four).
fn entry_len(family: Family) -> usize {
    2 * address_len(family) + 2 + 4
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Databases for tests, written from a few ranges.
#[cfg(test)]
pub(crate) mod testing {
    use std::net::IpAddr;

    use super::*;

    /// The contents of a database file of `structure` that lists `ranges`,
    /// each a first address, a last address and the entry of the addresses
    /// between them. A range has to lie within one entry of the table, that
    /// is, share its first two bytes, as the ranges of the real files do.
    pub(crate) fn database(structure: u16, ranges: &[(&str, &str, &str)]) -> Vec<u8> {
        let mut ranges: Vec<(IpAddr, IpAddr, &str)> = ranges
            .iter()
            .map(|(first, last, entry)| (first.parse().unwrap(), last.parse().unwrap(), *entry))
            .collect();
        ranges.sort();
        let family = match ranges[0].0 {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        };
        let bound = |address: IpAddr| match address {
            IpAddr::V4(v4) => u32::from(v4).to_le_bytes().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        let leading = |address: IpAddr| match address {
            IpAddr::V4(v4) => (v4.octets()[0], v4.octets()[1]),
            IpAddr::V6(v6) => (v6.octets()[0], v6.octets()[1]),
        };

        let mut file = vec![0; HEADER_LEN + TABLE_LEN];
        // The entries first, then the ranges that point at them.
        let mut entries = Vec::new();
        for (_first, _last, entry) in &ranges {
            entries.push((file.len() as u32, entry.len() as u16));
            file.extend_from_slice(entry.as_bytes());
        }
        let index = file.len();
        for (position, (first, last, _entry)) in ranges.iter().enumerate() {
            assert_eq!(
                leading(*first),
                leading(*last),
                "a range spans two table entries"
            );
            let at = file.len() as u32;
            let (row, column) = leading(*first);
            let slot = HEADER_LEN + (usize::from(row) * 256 + usize::from(column)) * 8;
            if file[slot..slot + 4] == [0; 4] {
                file[slot..slot + 4].copy_from_slice(&at.to_le_bytes());
            }
            // Where the block of this table entry ends: behind its last
            // range, as the maker of the real files writes it.
            let end = at + entry_len(family) as u32;
            file[slot + 4..slot + 8].copy_from_slice(&end.to_le_bytes());

            let (data, len) = entries[position];
            file.extend(bound(*first));
            file.extend(bound(*last));
            file.extend(len.to_le_bytes());
            file.extend(data.to_le_bytes());
        }
        let last = file.len() - entry_len(family);

        file[0..2].copy_from_slice(&structure.to_le_bytes());
        file[2..4].copy_from_slice(&1u16.to_le_bytes());
        file[4..8].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        file[8..12].copy_from_slice(&(index as u32).to_le_bytes());
        file[12..16].copy_from_slice(&(last as u32).to_le_bytes());
        if structure >= STRUCTURE_3 {
            let version: u16 = if family == Family::V4 { 4 } else { 6 };
            file[16..18].copy_from_slice(&version.to_le_bytes());
            file[18..20].copy_from_slice(&4u16.to_le_bytes());
        }
        file
    }

    /// A database of IPv4 addresses that knows three networks in China and
    /// one elsewhere, as the contents of its file.
    pub(crate) fn china_v4() -> Vec<u8> {
        database(
            3,
            &[
                (
                    "198.51.100.0",
                    "198.51.100.127",
                    "中国|广东省|深圳市|电信|CN",
                ),
                ("198.51.100.128", "198.51.100.255", "中国|江苏省|0|联通|CN"),
                ("203.0.113.0", "203.0.113.255", "中国|0|0|0|CN"),
                (
                    "192.0.2.0",
                    "192.0.2.255",
                    "United States|Texas|0|Oracle Svenska AB|US",
                ),
            ],
        )
    }

    /// A database of IPv6 addresses that knows one network in China, as
    /// the contents of its file.
    pub(crate) fn china_v6() -> Vec<u8> {
        database(
            3,
            &[(
                "2001:db8:1::",
                "2001:db8:1:ffff:ffff:ffff:ffff:ffff",
                "中国|北京|北京市|移动|CN",
            )],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{china_v4, china_v6, database};
    use super::*;

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    #[test]
    fn an_address_has_the_entry_of_the_range_it_is_in() {
        let xdb = Xdb::from_bytes(china_v4()).unwrap();

        assert_eq!(xdb.family(), Family::V4);
        assert_eq!(xdb.created_at(), 1_700_000_000);
        assert_eq!(
            xdb.search(ip("198.51.100.0")),
            Some("中国|广东省|深圳市|电信|CN")
        );
        assert_eq!(
            xdb.search(ip("198.51.100.127")),
            Some("中国|广东省|深圳市|电信|CN")
        );
        assert_eq!(
            xdb.search(ip("198.51.100.128")),
            Some("中国|江苏省|0|联通|CN")
        );
        assert_eq!(
            xdb.search(ip("198.51.100.255")),
            Some("中国|江苏省|0|联通|CN")
        );
        // An IPv4 address that arrives inside an IPv6 one is that address.
        assert_eq!(
            xdb.search(ip("::ffff:198.51.100.9")),
            Some("中国|广东省|深圳市|电信|CN")
        );
        // Not listed: in the same part of the table, in another, and of the
        // other kind.
        assert_eq!(xdb.search(ip("198.51.101.1")), None);
        assert_eq!(xdb.search(ip("10.1.2.3")), None);
        assert_eq!(xdb.search(ip("2001:db8:1::1")), None);
    }

    #[test]
    fn ipv6_addresses_have_a_database_of_their_own() {
        let xdb = Xdb::from_bytes(china_v6()).unwrap();

        assert_eq!(xdb.family(), Family::V6);
        assert_eq!(
            xdb.search(ip("2001:db8:1::1")),
            Some("中国|北京|北京市|移动|CN")
        );
        assert_eq!(
            xdb.search(ip("2001:db8:1:ffff:ffff:ffff:ffff:ffff")),
            Some("中国|北京|北京市|移动|CN")
        );
        assert_eq!(xdb.search(ip("2001:db8:2::1")), None);
        assert_eq!(xdb.search(ip("198.51.100.1")), None);
    }

    #[test]
    fn many_ranges_under_one_table_entry_are_all_found() {
        let names: Vec<String> = (0..=255)
            .map(|n| format!("中国|省{n}|市{n}|电信|CN"))
            .collect();
        let bounds: Vec<(String, String)> = (0..=255)
            .map(|n| (format!("198.51.{n}.10"), format!("198.51.{n}.20")))
            .collect();
        let ranges: Vec<(&str, &str, &str)> = bounds
            .iter()
            .zip(&names)
            .map(|((first, last), name)| (first.as_str(), last.as_str(), name.as_str()))
            .collect();
        let xdb = Xdb::from_bytes(database(3, &ranges)).unwrap();

        for (n, name) in names.iter().enumerate() {
            assert_eq!(
                xdb.search(ip(&format!("198.51.{n}.15"))),
                Some(name.as_str())
            );
            // Between two ranges there is nothing.
            assert_eq!(xdb.search(ip(&format!("198.51.{n}.9"))), None);
            assert_eq!(xdb.search(ip(&format!("198.51.{n}.21"))), None);
        }
    }

    #[test]
    fn the_end_of_a_block_can_be_written_as_its_last_range() {
        let mut file = china_v4();
        // The block of 198.51: two ranges. Point at the second of them
        // rather than behind it.
        let slot = HEADER_LEN + (198 * 256 + 51) * TABLE_ENTRY_LEN;
        let end = le32(&file, slot + 4).unwrap() - entry_len(Family::V4) as u32;
        file[slot + 4..slot + 8].copy_from_slice(&end.to_le_bytes());
        let xdb = Xdb::from_bytes(file).unwrap();

        assert_eq!(
            xdb.search(ip("198.51.100.1")),
            Some("中国|广东省|深圳市|电信|CN")
        );
        assert_eq!(
            xdb.search(ip("198.51.100.255")),
            Some("中国|江苏省|0|联通|CN")
        );
        assert_eq!(xdb.search(ip("198.51.101.1")), None);
    }

    #[test]
    fn the_older_layout_is_of_ipv4_addresses() {
        let file = database(
            2,
            &[(
                "198.51.100.0",
                "198.51.100.255",
                "中国|0|广东省|深圳市|电信",
            )],
        );
        let xdb = Xdb::from_bytes(file).unwrap();

        assert_eq!(xdb.family(), Family::V4);
        let region = xdb.china(ip("198.51.100.7")).unwrap();
        assert_eq!(region.province.as_deref(), Some("广东省"));
        assert_eq!(region.city.as_deref(), Some("深圳市"));
        assert_eq!(region.operator.as_deref(), Some("电信"));
    }

    #[test]
    fn an_entry_is_read_in_either_of_the_ways_it_has_been_written() {
        let parts = |entry: &str| {
            ChinaRegion::parse(entry).map(|region| (region.province, region.city, region.operator))
        };
        let some = |text: &str| Some(text.to_owned());

        assert_eq!(
            parts("中国|广东省|深圳市|电信|CN"),
            Some((some("广东省"), some("深圳市"), some("电信")))
        );
        assert_eq!(
            parts("中国|0|广东省|深圳市|电信"),
            Some((some("广东省"), some("深圳市"), some("电信")))
        );
        assert_eq!(
            parts("中国|广东省|深圳市|电信"),
            Some((some("广东省"), some("深圳市"), some("电信")))
        );
        // What the database does not know is left out, not passed on as 0.
        assert_eq!(
            parts("中国|江苏省|0|联通|CN"),
            Some((some("江苏省"), None, some("联通")))
        );
        assert_eq!(parts("中国|0|0|0|CN"), Some((None, None, None)));
        assert_eq!(parts("中国|0|0|0|0"), Some((None, None, None)));
        assert_eq!(
            parts("中国|江苏省|苏州市|电信|0"),
            Some((some("江苏省"), some("苏州市"), some("电信")))
        );

        // An address the database places elsewhere, or nowhere, is not one
        // to take a Chinese province from.
        for entry in [
            "United States|Texas|0|Oracle Svenska AB|US",
            "Australia|Queensland|Brisbane|0|AU",
            "0|0|Reserved|Reserved|Reserved",
            "美国|0|加利福尼亚|洛杉矶|0",
            "0|0|0|内网IP|内网IP",
            "中国",
            "",
        ] {
            assert_eq!(parts(entry), None, "for {entry:?}");
        }
    }

    #[test]
    fn a_file_that_is_no_database_is_refused() {
        let refused = |bytes: Vec<u8>| Xdb::from_bytes(bytes).err();
        let good = database(3, &[("198.51.100.0", "198.51.100.255", "中国|0|0|0|CN")]);

        assert_eq!(
            refused(b"not a database".to_vec()),
            Some(XdbError::TooShort)
        );
        assert_eq!(
            refused(vec![0; HEADER_LEN + TABLE_LEN + 64]),
            Some(XdbError::Structure(0))
        );
        let mut other = good.clone();
        other[0] = 9;
        assert_eq!(refused(other), Some(XdbError::Structure(9)));
        let mut odd = good.clone();
        odd[16] = 5;
        assert_eq!(refused(odd), Some(XdbError::IpVersion(5)));
        // Cut off in the middle of its index, as a download that stopped.
        let mut short = good.clone();
        short.truncate(good.len() - 20);
        assert_eq!(refused(short), Some(XdbError::Index));
        assert!(refused(good).is_none());
    }

    #[test]
    fn a_damaged_file_has_no_entry_rather_than_a_wrong_one() {
        let good = database(
            3,
            &[(
                "198.51.100.0",
                "198.51.100.255",
                "中国|广东省|深圳市|电信|CN",
            )],
        );
        let slot = HEADER_LEN + (198 * 256 + 51) * 8;

        // The table points beyond the file.
        let mut beyond = good.clone();
        beyond[slot..slot + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        beyond[slot + 4..slot + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            Xdb::from_bytes(beyond).unwrap().search(ip("198.51.100.1")),
            None
        );

        // The range points at an entry beyond the file.
        let mut lost = good.clone();
        let range = good.len() - entry_len(Family::V4);
        lost[range + 10..range + 14].copy_from_slice(&(good.len() as u32).to_le_bytes());
        assert_eq!(
            Xdb::from_bytes(lost).unwrap().search(ip("198.51.100.1")),
            None
        );

        // The entry is not text.
        let mut garbled = good.clone();
        let entry = HEADER_LEN + TABLE_LEN;
        garbled[entry] = 0xff;
        assert_eq!(
            Xdb::from_bytes(garbled).unwrap().search(ip("198.51.100.1")),
            None
        );
    }
}
