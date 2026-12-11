use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use moka::sync::Cache;

/// Rerouted domains and their real addresses: the forwarder's allow list and connection target.
pub struct RouteTable {
    routes: Cache<Box<str>, (Arc<[Ipv4Addr]>, Instant)>,
    ttl: Duration,
}

impl RouteTable {
    pub fn new(ttl: Duration) -> Self {
        Self {
            routes: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(ttl)
                .build(),
            ttl,
        }
    }

    pub fn insert(&self, name: &str, ips: &[Ipv4Addr]) {
        self.routes.insert(
            name.to_ascii_lowercase().into(),
            (ips.into(), Instant::now()),
        );
    }

    pub fn get(&self, name: &str) -> Option<Arc<[Ipv4Addr]>> {
        self.routes
            .get(name.to_ascii_lowercase().as_str())
            .map(|(ips, _)| ips)
    }

    /// Every route: domain, real addresses and remaining lifetime.
    pub fn entries(&self) -> Vec<(Arc<str>, Arc<[Ipv4Addr]>, Duration)> {
        self.routes
            .iter()
            .map(|(name, (ips, at))| {
                let left = self.ttl.saturating_sub(at.elapsed());
                (Arc::from(&**name), ips, left)
            })
            .filter(|(.., left)| !left.is_zero())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_ignore_case() {
        let t = RouteTable::new(Duration::from_secs(60));
        t.insert("WWW.Example.com", &[Ipv4Addr::new(1, 2, 3, 4)]);
        assert_eq!(
            t.get("www.example.COM").unwrap()[..],
            [Ipv4Addr::new(1, 2, 3, 4)]
        );
        assert!(t.get("example.com").is_none());
        let entries = t.entries();
        assert_eq!(&*entries[0].0, "www.example.com");
        assert!(entries[0].2 <= Duration::from_secs(60));
    }
}
