//! Choosing the probes that run a measurement.

use std::collections::VecDeque;

use pingbb_proto::location::{LocationFilter, ProbeLocation};
use pingbb_proto::measurement::{DEFAULT_PROBE_LIMIT, MAX_PROBE_LIMIT};

/// Picks probes for a measurement and returns their positions in `probes`,
/// which holds the location of every connected probe, if it has one.
///
/// Without `filters`, `limit` probes are picked at random. With filters, only
/// probes that match one of them are picked, and the filters take turns so
/// that each place gets its share: up to its own limit if the filters have
/// one, and otherwise until `limit` probes are found in total. No probe is
/// picked twice, even if it matches several filters. Fewer probes than asked
/// for are returned when there are not enough.
///
/// The limits must have passed `validate_selection`.
pub(crate) fn select(
    probes: &[Option<&ProbeLocation>],
    limit: Option<u16>,
    filters: &[LocationFilter],
) -> Vec<usize> {
    // A random order first, so that which probes are picked among equals is
    // left to chance.
    let mut order: Vec<usize> = (0..probes.len()).collect();
    fastrand::shuffle(&mut order);

    let limit = usize::from(limit.unwrap_or(DEFAULT_PROBE_LIMIT));
    if filters.is_empty() {
        order.truncate(limit);
        return order;
    }

    let own_limits = filters.iter().any(|filter| filter.limit.is_some());
    let total = if own_limits {
        usize::from(MAX_PROBE_LIMIT)
    } else {
        limit
    };
    // For each filter, the probes it could still take and how many it may.
    let mut candidates: Vec<(VecDeque<usize>, usize)> = filters
        .iter()
        .map(|filter| {
            let matching = order
                .iter()
                .copied()
                .filter(|&probe| probes[probe].is_some_and(|location| filter.matches(location)))
                .collect();
            (matching, filter.limit.map_or(usize::MAX, usize::from))
        })
        .collect();

    let mut taken = vec![false; probes.len()];
    let mut chosen = Vec::new();
    loop {
        let mut progressed = false;
        for (matching, quota) in &mut candidates {
            if chosen.len() == total {
                return chosen;
            }
            if *quota == 0 {
                continue;
            }
            // Skips probes another filter took in the meantime.
            while let Some(probe) = matching.pop_front() {
                if !taken[probe] {
                    taken[probe] = true;
                    chosen.push(probe);
                    *quota -= 1;
                    progressed = true;
                    break;
                }
            }
        }
        if !progressed {
            return chosen;
        }
    }
}

#[cfg(test)]
mod tests {
    use pingbb_proto::location::{Continent, continent_of};

    use super::*;

    fn location(country: &str, city: &str) -> ProbeLocation {
        ProbeLocation {
            continent: continent_of(country).unwrap(),
            country: country.to_owned(),
            region: None,
            city: Some(city.to_owned()),
            latitude: None,
            longitude: None,
            asn: None,
            network: None,
        }
    }

    fn country(code: &str, limit: Option<u16>) -> LocationFilter {
        LocationFilter {
            country: Some(code.to_owned()),
            limit,
            ..LocationFilter::default()
        }
    }

    fn continent(continent: Continent, limit: Option<u16>) -> LocationFilter {
        LocationFilter {
            continent: Some(continent),
            limit,
            ..LocationFilter::default()
        }
    }

    /// Four probes in Japan, three in Germany, one in the US and two whose
    /// location is not known.
    fn fleet() -> Vec<Option<ProbeLocation>> {
        let mut fleet = Vec::new();
        fleet.extend((0..4).map(|_| Some(location("JP", "Tokyo"))));
        fleet.extend((0..3).map(|_| Some(location("DE", "Frankfurt"))));
        fleet.push(Some(location("US", "Ashburn")));
        fleet.extend([None, None]);
        fleet
    }

    /// Runs a selection over the fleet and returns the country of every
    /// chosen probe, `"??"` for one without a location.
    fn pick(limit: Option<u16>, filters: &[LocationFilter]) -> Vec<String> {
        let fleet = fleet();
        let probes: Vec<Option<&ProbeLocation>> = fleet.iter().map(Option::as_ref).collect();

        let chosen = select(&probes, limit, filters);

        let mut distinct = chosen.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), chosen.len(), "a probe was chosen twice");
        chosen
            .into_iter()
            .map(|probe| {
                fleet[probe]
                    .as_ref()
                    .map_or("??", |l| &l.country)
                    .to_owned()
            })
            .collect()
    }

    fn count(countries: &[String], country: &str) -> usize {
        countries.iter().filter(|c| *c == country).count()
    }

    #[test]
    fn without_filters_any_probe_can_be_chosen() {
        assert_eq!(pick(None, &[]).len(), 1);
        assert_eq!(pick(Some(4), &[]).len(), 4);
        // Not more than there are, including those without a location.
        assert_eq!(pick(Some(50), &[]).len(), 10);
    }

    #[test]
    fn without_filters_the_choice_is_random() {
        let seen: std::collections::HashSet<String> =
            (0..200).flat_map(|_| pick(None, &[])).collect();

        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    #[test]
    fn a_filter_only_lets_matching_probes_through() {
        for _ in 0..20 {
            let chosen = pick(Some(3), &[country("JP", None)]);
            assert_eq!(chosen, ["JP", "JP", "JP"]);
        }
        assert_eq!(pick(None, &[country("US", None)]), ["US"]);
        // Fewer than asked for when the place has no more.
        assert_eq!(pick(Some(5), &[country("US", None)]), ["US"]);
        assert_eq!(pick(Some(5), &[country("BR", None)]), [] as [&str; 0]);
    }

    #[test]
    fn probes_without_a_location_match_no_filter() {
        let everywhere = [
            continent(Continent::Asia, None),
            continent(Continent::Europe, None),
            continent(Continent::NorthAmerica, None),
        ];

        let chosen = pick(Some(50), &everywhere);

        assert_eq!(chosen.len(), 8);
        assert_eq!(count(&chosen, "??"), 0);
    }

    #[test]
    fn a_shared_limit_is_spread_over_the_filters() {
        for _ in 0..20 {
            let chosen = pick(Some(4), &[country("JP", None), country("DE", None)]);
            assert_eq!(count(&chosen, "JP"), 2);
            assert_eq!(count(&chosen, "DE"), 2);

            // The US has one probe; the others make up for it.
            let filters = [
                country("JP", None),
                country("US", None),
                country("DE", None),
            ];
            let chosen = pick(Some(6), &filters);
            assert_eq!(count(&chosen, "US"), 1);
            assert_eq!(chosen.len(), 6);
            assert!(
                count(&chosen, "JP") >= 2 && count(&chosen, "DE") >= 2,
                "{chosen:?}"
            );
        }
    }

    #[test]
    fn filters_with_their_own_limits_each_get_that_many() {
        for _ in 0..20 {
            let filters = [
                country("JP", Some(3)),
                country("DE", Some(1)),
                country("US", Some(5)),
            ];
            let chosen = pick(None, &filters);

            assert_eq!(count(&chosen, "JP"), 3);
            assert_eq!(count(&chosen, "DE"), 1);
            assert_eq!(count(&chosen, "US"), 1);
            assert_eq!(chosen.len(), 5);
        }
    }

    #[test]
    fn overlapping_filters_do_not_choose_a_probe_twice() {
        for _ in 0..20 {
            // Every Japanese probe also matches the second filter.
            let filters = [country("JP", Some(4)), continent(Continent::Asia, Some(4))];
            let chosen = pick(None, &filters);
            assert_eq!(chosen.len(), 4);

            let filters = [continent(Continent::Asia, None), country("JP", None)];
            assert_eq!(pick(Some(10), &filters).len(), 4);
        }
    }

    #[test]
    fn nothing_is_chosen_when_no_probe_is_connected() {
        assert_eq!(select(&[], Some(3), &[]), [] as [usize; 0]);
        assert_eq!(select(&[], None, &[country("JP", None)]), [] as [usize; 0]);
    }
}
