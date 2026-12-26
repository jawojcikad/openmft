use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MAX_TRACKED_IPS: usize = 10_000;

#[derive(Debug, Clone, Copy)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after_secs: u64,
    pub remaining: u32,
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Normalize client IP for rate-limiting:
/// - IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) are keyed by exact IPv4 address.
/// - Native IPv6 addresses are grouped by `/64` prefix so a single subscriber cannot rotate interface IDs.
fn normalize_rate_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(mapped_v4)
            } else {
                let segs = v6.segments();
                IpAddr::V6(Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0))
            }
        }
    }
}

/// Memory-bounded, thread-safe per-IP token-bucket rate limiter.
/// Under churn above `MAX_TRACKED_IPS`, evicts idle or oldest entries (never clears active penalties).
#[derive(Clone)]
pub struct IpRateLimiter {
    refill_per_sec: f64,
    burst: f64,
    buckets: Arc<Mutex<HashMap<IpAddr, Bucket>>>,
}

impl IpRateLimiter {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        let rate = (per_minute.max(1) as f64) / 60.0;
        let cap = burst.max(1) as f64;
        Self {
            refill_per_sec: rate,
            burst: cap,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn refill_bucket(&self, bucket: &mut Bucket, now: Instant) {
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.burst);
        bucket.last_refill = now;
    }

    fn evict_if_full(&self, map: &mut HashMap<IpAddr, Bucket>, now: Instant, incoming: IpAddr) {
        if map.len() < MAX_TRACKED_IPS || map.contains_key(&incoming) {
            return;
        }
        let idle_secs = (self.burst / self.refill_per_sec).max(60.0);
        map.retain(|_, b| now.duration_since(b.last_refill).as_secs_f64() < idle_secs);
        if map.len() >= MAX_TRACKED_IPS {
            // Evict oldest 25% of entries by `last_refill` rather than wiping active abusers
            let mut ages: Vec<(IpAddr, Instant)> =
                map.iter().map(|(k, v)| (*k, v.last_refill)).collect();
            ages.sort_by_key(|(_, ts)| *ts);
            let to_drop = (MAX_TRACKED_IPS / 4).max(1);
            for (k, _) in ages.into_iter().take(to_drop) {
                map.remove(&k);
            }
        }
    }

    /// Check whether `ip` currently has tokens available WITHOUT consuming a token.
    pub fn is_blocked(&self, ip: IpAddr) -> Option<u64> {
        let key = normalize_rate_key(ip);
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let bucket = map.get_mut(&key)?;
        self.refill_bucket(bucket, now);
        if bucket.tokens < 1.0 {
            let needed = 1.0 - bucket.tokens;
            Some((needed / self.refill_per_sec).ceil().max(1.0) as u64)
        } else {
            None
        }
    }

    /// Consume one token for `ip` and return allow/deny decision.
    pub fn check(&self, ip: IpAddr) -> RateLimitDecision {
        let key = normalize_rate_key(ip);
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        self.evict_if_full(&mut map, now, key);

        let bucket = map.entry(key).or_insert_with(|| Bucket {
            tokens: self.burst,
            last_refill: now,
        });

        self.refill_bucket(bucket, now);

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateLimitDecision {
                allowed: true,
                retry_after_secs: 0,
                remaining: bucket.tokens.floor() as u32,
            }
        } else {
            let needed = 1.0 - bucket.tokens;
            let retry_after = (needed / self.refill_per_sec).ceil().max(1.0) as u64;
            RateLimitDecision {
                allowed: false,
                retry_after_secs: retry_after,
                remaining: 0,
            }
        }
    }
}

/// RAII guard that releases a per-IP concurrent connection slot when dropped.
pub struct IpConnectionGuard {
    key: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        let mut map = match self.counts.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(cnt) = map.get_mut(&self.key) {
            if *cnt <= 1 {
                map.remove(&self.key);
            } else {
                *cnt -= 1;
            }
        }
    }
}

/// Thread-safe per-IP concurrent connection limiter (prevents single-IP connection-slot DoS).
/// Keys IPv4 / IPv4-mapped IPv6 by exact IPv4 address and native IPv6 by `/64` prefix.
#[derive(Clone)]
pub struct IpConnectionTracker {
    max_per_ip: usize,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl IpConnectionTracker {
    pub fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip: max_per_ip.max(1),
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Option<IpConnectionGuard> {
        let key = normalize_rate_key(ip);
        let mut map = match self.counts.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = map.entry(key).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(IpConnectionGuard {
            key,
            counts: self.counts.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn per_ip_connection_tracker_caps_and_releases_on_drop() {
        let tracker = IpConnectionTracker::new(2);
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

        let g1 = tracker.try_acquire(ip_a).expect("slot 1");
        let g2 = tracker.try_acquire(ip_a).expect("slot 2");
        assert!(tracker.try_acquire(ip_a).is_none(), "3rd slot from same IP must fail");
        let _gb = tracker.try_acquire(ip_b).expect("other IP unaffected");

        drop(g1);
        let _g3 = tracker.try_acquire(ip_a).expect("slot reclaimed after drop");
        drop(g2);
    }

    #[test]
    fn token_bucket_enforces_burst_per_ip_and_ipv6_64() {
        let limiter = IpRateLimiter::new(60, 2);
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        assert!(limiter.check(ip_a).allowed);
        assert!(limiter.check(ip_a).allowed);
        assert!(!limiter.check(ip_a).allowed);
        assert!(limiter.is_blocked(ip_a).is_some());
        assert!(limiter.check(ip_b).allowed);

        // Two IPv6 addresses in the same /64 share one bucket
        let v6_1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
        let v6_2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 99));
        assert!(limiter.check(v6_1).allowed);
        assert!(limiter.check(v6_2).allowed);
        assert!(!limiter.check(v6_2).allowed);

        // Two IPv4-mapped IPv6 addresses on dual-stack `[::]` must NOT collapse into `::`
        let mapped_1 = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 1).to_ipv6_mapped());
        let mapped_2 = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 2).to_ipv6_mapped());
        assert!(limiter.check(mapped_1).allowed);
        assert!(limiter.check(mapped_1).allowed);
        assert!(!limiter.check(mapped_1).allowed);
        assert!(limiter.check(mapped_2).allowed);
    }
}
