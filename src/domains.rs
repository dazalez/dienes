use std::collections::HashSet;

use anyhow::{Result, bail};

/// Set of domain names, each covering its subdomains.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Domains {
    names: HashSet<Box<str>>,
}

impl Domains {
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Result<Self> {
        let names = names
            .iter()
            .map(|n| normalize(n.as_ref()))
            .collect::<Result<_>>()?;
        Ok(Self { names })
    }

    /// One name per line; blank lines and `#` comments are ignored. Returns the set and the
    /// number of lines that are not valid names.
    pub fn from_lines(text: &str) -> (Self, usize) {
        let mut invalid = 0;
        let names = text
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default().trim())
            .filter(|line| !line.is_empty())
            .filter_map(|line| normalize(line).inspect_err(|_| invalid += 1).ok())
            .collect();
        (Self { names }, invalid)
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// `name` must be lowercase, without the trailing dot.
    pub fn matches(&self, name: &str) -> bool {
        if self.names.is_empty() {
            return false;
        }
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
/// rejected: a stray `com` would cover a whole top-level domain.
fn normalize(name: &str) -> Result<Box<str>> {
    let name = name.trim();
    let name = name
        .strip_prefix("*.")
        .or_else(|| name.strip_prefix('.'))
        .unwrap_or(name);
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let valid_label = |label: &str| {
        (1..=63).contains(&label.len())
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
}
