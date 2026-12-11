use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache;

/// Rerouted domains and their real addresses: the forwarder's allow list and connection target.
pub struct RouteTable {
    routes: Cache<Box<str>, Arc<[Ipv4Addr]>>,
}

impl RouteTable {
    pub fn new(ttl: Duration) -> Self {
        Self {
            routes: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(ttl)
                .build(),
        }
    }

    pub fn insert(&self, name: &str, ips: &[Ipv4Addr]) {
        self.routes
            .insert(name.to_ascii_lowercase().into(), ips.into());
    }

    pub fn get(&self, name: &str) -> Option<Arc<[Ipv4Addr]>> {
        self.routes.get(name.to_ascii_lowercase().as_str())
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
    }
}
