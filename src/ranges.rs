use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};

/// Set of IPv4 prefixes, stored as sorted, merged inclusive intervals for binary search.
#[derive(Debug, Default)]
pub struct Ranges {
    intervals: Vec<(u32, u32)>,
}

impl Ranges {
    pub fn parse<S: AsRef<str>>(cidrs: &[S]) -> Result<Self> {
        let intervals = cidrs
            .iter()
            .map(|c| {
                parse_cidr(c.as_ref()).with_context(|| format!("invalid range {:?}", c.as_ref()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::from_intervals(intervals))
    }

    /// One address or CIDR range per line; blank lines and `#` comments are ignored. Returns
    /// the set and the number of lines that could not be parsed.
    pub fn from_lines(text: &str) -> (Self, usize) {
        let mut invalid = 0;
        let intervals = text
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default().trim())
            .filter(|line| !line.is_empty())
            .filter_map(|line| parse_cidr(line).inspect_err(|_| invalid += 1).ok())
            .collect();
        (Self::from_intervals(intervals), invalid)
    }

    fn from_intervals(mut intervals: Vec<(u32, u32)>) -> Self {
        intervals.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
        for (start, end) in intervals {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self { intervals: merged }
    }

    pub fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    /// Number of disjoint ranges, after merging adjacent and overlapping ones.
    pub fn len(&self) -> usize {
        self.intervals.len()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        let idx = self.intervals.partition_point(|&(start, _)| start <= ip);
        idx > 0 && self.intervals[idx - 1].1 >= ip
    }
}

/// Prefixes mapped to a value; for an IP in several of them, the most specific one wins.
#[derive(Debug, Default)]
pub struct PrefixMap<T> {
    /// Sorted from the narrowest prefix to the widest.
    entries: Vec<(u32, u32, T)>,
}

impl<T> PrefixMap<T> {
    pub fn parse<S: AsRef<str>>(entries: impl IntoIterator<Item = (S, T)>) -> Result<Self> {
        let mut entries = entries
            .into_iter()
            .map(|(cidr, value)| {
                let cidr = cidr.as_ref();
                let (start, end) =
                    parse_cidr(cidr).with_context(|| format!("invalid range {cidr:?}"))?;
                Ok((start, end, value))
            })
            .collect::<Result<Vec<_>>>()?;
        entries.sort_by_key(|&(start, end, _)| end - start);
        Ok(Self { entries })
    }

    pub fn get(&self, ip: Ipv4Addr) -> Option<&T> {
        let ip = u32::from(ip);
        self.entries
            .iter()
            .find(|&&(start, end, _)| (start..=end).contains(&ip))
            .map(|(_, _, value)| value)
    }
}

fn parse_cidr(cidr: &str) -> Result<(u32, u32)> {
    let (addr, prefix) = cidr.split_once('/').unwrap_or((cidr, "32"));
    let addr: Ipv4Addr = addr.trim().parse()?;
    let prefix: u32 = prefix.trim().parse()?;
    if prefix > 32 {
        bail!("prefix longer than 32");
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    let start = u32::from(addr) & mask;
    Ok((start, start | !mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn contains_checks_boundaries() {
        let r = Ranges::parse(&["104.16.0.0/13", "10.0.0.1"]).unwrap();
        assert!(r.contains(ip("104.16.0.0")));
        assert!(r.contains(ip("104.23.255.255")));
        assert!(!r.contains(ip("104.24.0.0")));
        assert!(!r.contains(ip("104.15.255.255")));
        assert!(r.contains(ip("10.0.0.1")));
        assert!(!r.contains(ip("10.0.0.2")));
    }

    #[test]
    fn overlapping_and_adjacent_ranges_are_merged() {
        let r =
            Ranges::parse(&["10.0.0.0/24", "10.0.1.0/24", "10.0.0.128/25", "0.0.0.0/0"]).unwrap();
        assert_eq!(r.intervals, [(0, u32::MAX)]);
        let r = Ranges::parse(&["10.0.0.0/24", "10.0.1.0/24"]).unwrap();
        assert_eq!(r.intervals.len(), 1);
    }

    #[test]
    fn host_bits_are_ignored() {
        let r = Ranges::parse(&["192.0.2.77/24"]).unwrap();
        assert!(r.contains(ip("192.0.2.0")));
        assert!(r.contains(ip("192.0.2.255")));
    }

    #[test]
    fn invalid_ranges_are_rejected() {
        assert!(Ranges::parse(&["10.0.0.0/33"]).is_err());
        assert!(Ranges::parse(&["10.0.0/8"]).is_err());
        assert!(Ranges::parse(&["::1/128"]).is_err());
    }

    #[test]
    fn from_lines_skips_comments_and_bad_lines() {
        let (r, invalid) =
            Ranges::from_lines("# feed\n104.16.0.1\n\n  10.0.0.0/8  # lan\nnot-an-ip\n");
        assert_eq!(invalid, 1);
        assert!(r.contains(ip("104.16.0.1")));
        assert!(r.contains(ip("10.1.2.3")));
        assert!(!r.contains(ip("104.16.0.2")));
        assert!(Ranges::from_lines("\n# nothing\n").0.is_empty());
    }

    #[test]
    fn prefix_map_prefers_the_most_specific_prefix() {
        let map = PrefixMap::parse([
            ("10.0.0.0/8", 'a'),
            ("10.1.0.0/16", 'b'),
            ("0.0.0.0/0", 'c'),
        ])
        .unwrap();
        assert_eq!(map.get(ip("10.1.2.3")), Some(&'b'));
        assert_eq!(map.get(ip("10.2.0.0")), Some(&'a'));
        assert_eq!(map.get(ip("192.0.2.1")), Some(&'c'));
        assert!(PrefixMap::parse([("10.0.0.0/33", ())]).is_err());
        assert!(PrefixMap::<()>::default().get(ip("10.0.0.1")).is_none());
    }

    #[test]
    fn empty_set_contains_nothing() {
        assert!(!Ranges::parse::<&str>(&[]).unwrap().contains(ip("1.2.3.4")));
    }
}
