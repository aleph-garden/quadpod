//! The throttle on failed sign-ins.
//!
//! Every failure from one client IP makes the next attempt from that IP
//! wait: 1 second after the first, doubling with each consecutive failure,
//! at most [`CAP`]. A success resets the IP's count. The account never
//! locks: another IP signs in whatever one IP has done. The state is kept in
//! memory, so a restart clears it.
//!
//! The pod reads the client IP from the socket. Behind a reverse proxy every
//! peer is loopback, so loopback peers share one bucket, which caps the
//! attempt rate for everyone behind the proxy. Its ceiling: an attacker
//! behind the same proxy slows the owner's sign-ins by up to [`CAP`]; a
//! setting that names trusted proxies and reads `X-Forwarded-For` from them
//! removes the shared bucket.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// The longest wait one IP's failures impose.
const CAP: Duration = Duration::from_secs(15 * 60);

/// How many buckets the map holds before admitting prunes the idle ones.
/// Its ceiling: an attacker with more addresses than this, from IPv6 for
/// one, makes each admit scan the map; keying IPv6 by its /64 is the
/// upgrade.
const PRUNE_AT: usize = 10_000;

/// Failed sign-ins per client IP. `None` keys the bucket every loopback
/// peer and every request without a known peer share.
#[derive(Default)]
pub(super) struct Throttle {
    buckets: Mutex<HashMap<Option<IpAddr>, Bucket>>,
}

struct Bucket {
    failures: u32,
    retry_at: SystemTime,
}

impl Throttle {
    /// Admit a sign-in attempt from `peer` at `now`, or refuse it with the
    /// time left to wait.
    ///
    /// An admitted attempt counts as a failure from the moment it is
    /// admitted, and [`Throttle::succeeded`] takes it back. Concurrent
    /// attempts from one IP therefore wait for each other's window, and a
    /// burst gets one credential check.
    pub(super) fn admit(&self, peer: Option<IpAddr>, now: SystemTime) -> Result<(), Duration> {
        let mut buckets = self
            .buckets
            .lock()
            .expect("nothing panics holding this lock");
        if buckets.len() >= PRUNE_AT {
            buckets.retain(|_, b| b.retry_at + CAP > now);
        }
        let bucket = buckets.entry(key(peer)).or_insert(Bucket {
            failures: 0,
            retry_at: now,
        });
        if let Ok(wait) = bucket.retry_at.duration_since(now) {
            if !wait.is_zero() {
                return Err(wait);
            }
        }
        bucket.failures = bucket.failures.saturating_add(1);
        bucket.retry_at = now + delay(bucket.failures);
        Ok(())
    }

    /// Record that the attempt [`Throttle::admit`] let through from `peer`
    /// succeeded, which resets the IP's count.
    pub(super) fn succeeded(&self, peer: Option<IpAddr>) {
        self.buckets
            .lock()
            .expect("nothing panics holding this lock")
            .remove(&key(peer));
    }
}

/// The bucket `peer` counts against.
fn key(peer: Option<IpAddr>) -> Option<IpAddr> {
    peer.map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_loopback())
}

/// The wait after `failures` consecutive failures.
fn delay(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(20);
    Duration::from_secs(1u64 << doublings).min(CAP)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    const SECOND: Duration = Duration::from_secs(1);

    /// Fail `n` attempts from `peer`, each as soon as the last window ends,
    /// and return the time of the last one.
    fn fail(t: &Throttle, peer: Option<IpAddr>, n: u32, mut now: SystemTime) -> SystemTime {
        for _ in 0..n {
            while let Err(wait) = t.admit(peer, now) {
                now += wait;
            }
        }
        now
    }

    #[test]
    fn the_delay_starts_at_a_second_and_doubles_up_to_fifteen_minutes() {
        let delays: Vec<u64> = (1..=12).map(|n| delay(n).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 900, 900]);
        assert_eq!(delay(u32::MAX), CAP);
    }

    #[test]
    fn five_failures_refuse_for_sixteen_seconds() {
        let t = Throttle::default();
        let peer = ip("203.0.113.7");
        let last = fail(&t, peer, 5, t0());
        assert_eq!(t.admit(peer, last), Err(16 * SECOND));
        assert_eq!(t.admit(peer, last + 15 * SECOND), Err(SECOND));
        assert_eq!(t.admit(peer, last + 16 * SECOND), Ok(()));
    }

    #[test]
    fn a_success_resets_the_delay() {
        let t = Throttle::default();
        let peer = ip("203.0.113.7");
        let last = fail(&t, peer, 4, t0());
        let now = last + 8 * SECOND;
        t.admit(peer, now).unwrap();
        t.succeeded(peer);
        t.admit(peer, now).unwrap();
        assert_eq!(t.admit(peer, now), Err(SECOND));
    }

    #[test]
    fn another_ip_has_its_own_bucket() {
        let t = Throttle::default();
        let last = fail(&t, ip("203.0.113.7"), 12, t0());
        assert_eq!(t.admit(ip("203.0.113.7"), last), Err(CAP));
        assert_eq!(t.admit(ip("198.51.100.1"), last), Ok(()));
    }

    /// Behind a reverse proxy every peer is loopback, so every loopback
    /// address shares one bucket, and so does a request with no peer.
    #[test]
    fn every_loopback_peer_shares_one_bucket() {
        let t = Throttle::default();
        let last = fail(&t, ip("127.0.0.1"), 1, t0());
        for peer in [ip("127.0.0.2"), ip("::1"), ip("::ffff:127.0.0.1"), None] {
            assert_eq!(t.admit(peer, last), Err(SECOND), "{peer:?}");
        }
    }
}
