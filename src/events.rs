//! Per-query events for the admin UI. Recording never waits and never allocates: an event is a
//! fixed-size value pushed with `try_send` into a bounded queue, and dropped when it is full.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use tokio::sync::mpsc;

use crate::cache::{Entry, Origin};
use crate::metrics::{DnsPath, METRICS, Transport};
use crate::policy::Applied;
use crate::wire::MAX_KEY_LEN;

/// Answer addresses kept per event; enough to tell what was served.
pub const MAX_ADDRESSES: usize = 4;

#[derive(Debug, Clone)]
pub struct QueryEvent {
    pub at: SystemTime,
    pub client: IpAddr,
    pub transport: Transport,
    pub path: DnsPath,
    pub elapsed: Duration,
    pub rcode: u8,
    pub applied: Applied,
    pub origin: Origin,
    key: [u8; MAX_KEY_LEN],
    key_len: u16,
    addresses: [Ipv4Addr; MAX_ADDRESSES],
    address_count: u8,
}

impl QueryEvent {
    /// `key`: the question as the cache keys it; empty when the query could not be parsed.
    pub fn new(
        client: IpAddr,
        transport: Transport,
        path: DnsPath,
        key: &[u8],
        rcode: u8,
        entry: Option<&Entry>,
        elapsed: Duration,
    ) -> Self {
        let mut ev = Self {
            at: SystemTime::now(),
            client,
            transport,
            path,
            elapsed,
            rcode,
            applied: Applied::default(),
            origin: Origin::default(),
            key: [0; MAX_KEY_LEN],
            key_len: 0,
            addresses: [Ipv4Addr::UNSPECIFIED; MAX_ADDRESSES],
            address_count: 0,
        };
        let len = key.len().min(MAX_KEY_LEN);
        ev.key[..len].copy_from_slice(&key[..len]);
        ev.key_len = len as u16;
        if let Some(entry) = entry {
            ev.applied = entry.applied();
            ev.origin = entry.origin();
            let addresses = entry.addresses();
            let n = addresses.len().min(MAX_ADDRESSES);
            ev.addresses[..n].copy_from_slice(&addresses[..n]);
            ev.address_count = n as u8;
        }
        ev
    }

    /// Empty when the query could not be parsed.
    pub fn key(&self) -> &[u8] {
        &self.key[..self.key_len as usize]
    }

    pub fn addresses(&self) -> &[Ipv4Addr] {
        &self.addresses[..self.address_count as usize]
    }
}

/// The sending side, held by the resolver.
#[derive(Clone)]
pub struct Recorder {
    tx: mpsc::Sender<QueryEvent>,
}

impl Recorder {
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<QueryEvent>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (Self { tx }, rx)
    }

    pub fn record(&self, event: QueryEvent) {
        if self.tx.try_send(event).is_err() {
            METRICS.event_dropped();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_full_queue_drops_instead_of_waiting() {
        let (recorder, mut rx) = Recorder::channel(1);
        let key = [3, b'a', b'b', b'c', 0, 0, 1, 0, 1];
        let event = || {
            QueryEvent::new(
                Ipv4Addr::LOCALHOST.into(),
                Transport::Udp,
                DnsPath::Cache,
                &key,
                0,
                None,
                Duration::from_micros(40),
            )
        };
        let dropped = METRICS.snapshot().events_dropped;
        recorder.record(event());
        recorder.record(event());
        assert!(METRICS.snapshot().events_dropped > dropped);
        assert_eq!(rx.recv().await.unwrap().key(), key);
        assert!(rx.try_recv().is_err());
    }
}
