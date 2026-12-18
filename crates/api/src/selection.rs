//! Choosing the probes that run a measurement.

use std::collections::VecDeque;

use pingbb_proto::location::{LocationFilter, ProbeLocation};
use pingbb_proto::measurement::{DEFAULT_PROBE_LIMIT, MAX_PROBE_LIMIT};

/// A connected probe, as far as choosing among them goes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Candidate<'a> {
    /// Where it is, if that is known.
    pub location: Option<&'a ProbeLocation>,
    /// Whether the operator vouches for it: whether it did not come as one
    /// of the probes anybody can connect.
    pub own: bool,
}

/// Picks probes for a measurement and returns their positions in `probes`,
/// which holds every connected probe.
///
/// Without `filters`, `limit` probes are picked at random. With filters, only
/// probes that match one of them are picked, and the filters take turns so
/// that each place gets its share: up to its own limit if the filters have
/// one, and otherwise until `limit` probes are found in total. No probe is
/// picked twice, even if it matches several filters. Fewer probes than asked
/// for are returned when there are not enough.
///
/// A probe anybody can connect is only picked where the operator has none:
/// without filters if there is no probe of the operator's at all, and for a
/// filter if none of the operator's matches it. Such probes cost nothing to
/// add, so if they were picked like the others, whoever connected the most
/// would run most of the measurements. As it is they add places to the
/// service, and nothing to the places it already has.
///
/// The limits must have passed `validate_selection`.
pub(crate) fn select(
    probes: &[Candidate<'_>],
    limit: Option<u16>,
    filters: &[LocationFilter],
) -> Vec<usize> {
    // A random order first, so that which probes are picked among equals is
    // left to chance.
    let mut order: Vec<usize> = (0..probes.len()).collect();
    fastrand::shuffle(&mut order);
    let own_first = |mut among: Vec<usize>| {
        if among.iter().any(|&probe| probes[probe].own) {
            among.retain(|&probe| probes[probe].own);
        }
        among
    };

    let limit = usize::from(limit.unwrap_or(DEFAULT_PROBE_LIMIT));
    if filters.is_empty() {
        let mut order = own_first(order);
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
            let matches = |probe: &usize| {
                let location = probes[*probe].location;
                location.is_some_and(|location| filter.matches(location))
            };
            let matching = own_first(order.iter().copied().filter(matches).collect());
            (
                matching.into(),
                filter.limit.map_or(usize::MAX, usize::from),
            )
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

    fn own(location: Option<&ProbeLocation>) -> Candidate<'_> {
        Candidate {
            location,
            own: true,
        }
    }

    /// A probe anybody could have connected.
    fn public(location: Option<&ProbeLocation>) -> Candidate<'_> {
        Candidate {
            location,
            own: false,
        }
    }

    /// Runs a selection over the fleet and returns the country of every
    /// chosen probe, `"??"` for one without a location.
    fn pick(limit: Option<u16>, filters: &[LocationFilter]) -> Vec<String> {
        let fleet = fleet();
        let probes: Vec<Candidate<'_>> = fleet.iter().map(|place| own(place.as_ref())).collect();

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
    fn a_probe_anybody_can_connect_is_chosen_only_where_the_operator_has_none() {
        let (japan, germany, brazil) = (
            location("JP", "Tokyo"),
            location("DE", "Frankfurt"),
            location("BR", "Sao Paulo"),
        );
        // The operator's two, among many more that are anybody's.
        let mut probes = vec![own(Some(&japan)), own(Some(&germany))];
        probes.extend((0..20).map(|_| public(Some(&japan))));
        probes.extend((0..5).map(|_| public(Some(&brazil))));
        probes.push(public(None));
        let is_own = |chosen: &[usize]| chosen.iter().all(|&probe| probe < 2);

        for _ in 0..20 {
            // Asked for more than the operator has, and given no more.
            let chosen = select(&probes, Some(10), &[]);
            assert_eq!(chosen.len(), 2);
            assert!(is_own(&chosen), "{chosen:?}");
            assert_eq!(select(&probes, Some(10), &[country("JP", None)]), [0]);

            // Where the operator has no probe, the others are what there is.
            let chosen = select(&probes, Some(3), &[country("BR", None)]);
            assert_eq!(chosen.len(), 3);
            assert!(chosen.iter().all(|&probe| (22..27).contains(&probe)));

            // Each filter on its own.
            let filters = [country("JP", Some(4)), country("BR", Some(2))];
            let chosen = select(&probes, None, &filters);
            assert_eq!(chosen.len(), 3);
            assert!(chosen.contains(&0));

            // A filter that both kinds match takes the operator's alone.
            let asia = continent(Continent::Asia, None);
            assert_eq!(select(&probes, Some(10), &[asia]), [0]);
        }

        // Without any probe of the operator's, all are anybody's.
        let chosen = select(&probes[2..], Some(50), &[]);
        assert_eq!(chosen.len(), 26);
    }

    #[test]
    fn nothing_is_chosen_when_no_probe_is_connected() {
        assert_eq!(select(&[], Some(3), &[]), [] as [usize; 0]);
        assert_eq!(select(&[], None, &[country("JP", None)]), [] as [usize; 0]);
    }
}
