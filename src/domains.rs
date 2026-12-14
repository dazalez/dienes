use std::collections::{HashMap, HashSet};

use anyhow::{Result, bail};

/// Set of domain names, each covering its subdomains. A name may hold `*` labels, each standing
/// for exactly one label: `abc.*.cc` covers `abc.x.cc` and `www.abc.x.cc`, not `abc.x.y.cc`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Domains {
    names: HashSet<Box<str>>,
    patterns: Pattern,
    pattern_count: usize,
}

/// Wildcard names as a tree of labels, from the top-level domain down, so a lookup costs a few
/// steps per label of the queried name whatever the number of patterns.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pattern {
    end: bool,
    labels: HashMap<Box<str>, Pattern>,
    any: Option<Box<Pattern>>,
}

impl Pattern {
    fn insert(&mut self, name: &str) -> bool {
        let mut node = self;
        for label in name.rsplit('.') {
            node = if label == WILDCARD {
                node.any.get_or_insert_default()
            } else {
                node.labels.entry(label.into()).or_default()
            };
        }
        !std::mem::replace(&mut node.end, true)
    }

    fn matches(&self, name: &str) -> bool {
        if self.end {
            return true;
        }
        if name.is_empty() {
            return false;
        }
        let (rest, label) = name.rsplit_once('.').unwrap_or(("", name));
        self.labels.get(label).is_some_and(|n| n.matches(rest))
            || self.any.as_ref().is_some_and(|n| n.matches(rest))
    }
}

const WILDCARD: &str = "*";

impl Domains {
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Result<Self> {
        let mut domains = Self::default();
        for name in names {
            domains.insert(normalize(name.as_ref())?);
        }
        Ok(domains)
    }

    /// One name per line; blank lines and `#` comments are ignored. Returns the set and the
    /// number of lines that are not valid names.
    pub fn from_lines(text: &str) -> (Self, usize) {
        let mut domains = Self::default();
        let mut invalid = 0;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            match normalize(line) {
                Ok(name) => domains.insert(name),
                Err(_) => invalid += 1,
            }
        }
        (domains, invalid)
    }

    fn insert(&mut self, name: Box<str>) {
        if name.split('.').any(|label| label == WILDCARD) {
            if self.patterns.insert(&name) {
                self.pattern_count += 1;
            }
        } else {
            self.names.insert(name);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.names.len() + self.pattern_count
    }

    /// `name` must be lowercase, without the trailing dot.
    pub fn matches(&self, name: &str) -> bool {
        (!self.names.is_empty() && self.matches_name(name))
            || (self.pattern_count > 0 && self.patterns.matches(name))
    }

    fn matches_name(&self, name: &str) -> bool {
        let mut rest = name;
        loop {
            if self.names.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }
}

/// Lowercase, without a leading `*.` or `.` and without the trailing dot. Single labels are
/// rejected: a stray `com` would cover a whole top-level domain. For the same reason a `*` label
/// must sit between literal ones.
fn normalize(name: &str) -> Result<Box<str>> {
    let name = name.trim();
    let name = name
        .strip_prefix("*.")
        .or_else(|| name.strip_prefix('.'))
        .unwrap_or(name);
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let valid_label = |label: &str| {
        label == WILDCARD
            || (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() > 253 || !name.split('.').all(valid_label) {
        bail!("invalid domain name {name:?}");
    }
    if !name.contains('.') {
        bail!("{name:?} is a single label; give at least a second-level domain");
    }
    let first = name.split('.').next().unwrap_or_default();
    let last = name.rsplit('.').next().unwrap_or_default();
    if first == WILDCARD || last == WILDCARD {
        bail!("{name:?}: a `*` label must sit between literal labels");
    }
    Ok(name.into())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cover_their_subdomains() {
        let d = Domains::parse(&["example.com"]).unwrap();
        assert!(d.matches("example.com"));
        assert!(d.matches("a.b.example.com"));
        assert!(!d.matches("notexample.com"));
        assert!(!d.matches("example.org"));
        assert!(!d.matches("com"));
    }

    #[test]
    fn entries_are_normalized() {
        let d = Domains::parse(&["*.Example.COM.", ".example.org"]).unwrap();
        assert!(d.matches("www.example.com"));
        assert!(d.matches("example.org"));
    }

    #[test]
    fn invalid_entries_are_rejected() {
        for bad in [
            "com",
            "",
            "exa mple.com",
            "a..b",
            "-ok.example/x",
            "192.0.2.1/24",
        ] {
            assert!(Domains::parse(&[bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn from_lines_skips_comments_and_bad_lines() {
        let (d, invalid) = Domains::from_lines("# list\nexample.com\n\n  example.org  # x\ncom\n");
        assert_eq!(invalid, 1);
        assert!(d.matches("www.example.com"));
        assert!(d.matches("example.org"));
        assert!(Domains::from_lines("\n# nothing\n").0.is_empty());
    }

    #[test]
    fn wildcards_stand_for_one_label() {
        let d = Domains::parse(&["abc.*.cc", "abc.*.*.net", "abc.*.d.*.org"]).unwrap();
        assert_eq!(d.len(), 3);
        assert!(d.matches("abc.s03s.cc"));
        assert!(d.matches("www.abc.tt56.cc"));
        assert!(!d.matches("abc.cc"));
        assert!(!d.matches("s03s.cc"));
        assert!(!d.matches("abc.x.y.cc"));
        assert!(!d.matches("xabc.s03s.cc"));
        assert!(d.matches("abc.x.y.net"));
        assert!(!d.matches("abc.x.net"));
        assert!(!d.matches("abc.x.y.z.net"));
        assert!(d.matches("abc.x.d.y.org"));
        assert!(!d.matches("abc.x.e.y.org"));
    }

    #[test]
    fn wildcards_mix_with_names() {
        let (d, invalid) = Domains::from_lines("example.com\n*.abc.*.cc\nabc.*.cc\nab*.cc\n");
        assert_eq!((d.len(), invalid), (2, 1));
        assert!(d.matches("www.example.com"));
        assert!(d.matches("abc.x.cc"));
        assert!(!d.matches("example.org"));
    }

    #[test]
    fn wildcards_need_literal_labels_around() {
        for bad in ["abc.*", "*.*.cc", "*.*", "abc.*.*", "ab*.cc", "abc.**.cc"] {
            assert!(Domains::parse(&[bad]).is_err(), "{bad:?}");
        }
    }

    /// `cargo test --release -- --ignored --nocapture wildcard_lookup_time`
    #[test]
    #[ignore = "timing measurement"]
    fn wildcard_lookup_time() {
        use std::hint::black_box;
        use std::time::Instant;

        const PATTERNS: usize = 100_000;
        let names: Vec<String> = (0..PATTERNS)
            .map(|i| match i % 3 {
                0 => format!("site{i}.*.cc"),
                1 => format!("site{i}.*.*.net"),
                _ => format!("site{i}.*.d.*.org"),
            })
            .collect();
        let t = Instant::now();
        let d = Domains::parse(&names).unwrap();
        let build = t.elapsed();
        assert_eq!(d.len(), PATTERNS);

        let queries = [
            ("hit", "www.site99999.s03s.cc"),
            ("hit", "site4.x.y.net"),
            ("hit", "site5.x.d.y.org"),
            ("miss", "www.example.cc"),
            ("miss", "a.b.c.d.example.org"),
        ];
        const ROUNDS: u32 = 1_000_000;
        println!("{PATTERNS} patterns built in {build:?}");
        for (kind, name) in queries {
            assert_eq!(d.matches(name), kind == "hit", "{name}");
            let t = Instant::now();
            for _ in 0..ROUNDS {
                black_box(d.matches(black_box(name)));
            }
            println!("{kind:4} {name:24} {:?}/lookup", t.elapsed() / ROUNDS);
        }
    }
}
