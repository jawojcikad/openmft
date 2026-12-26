use std::collections::HashMap;
use std::net::IpAddr;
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

/// Memory-bounded, thread-safe per-IP token-bucket rate limiter.
/// Safe against IP-spoofing memory exhaustion via automatic idle eviction.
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

    pub fn check(&self, ip: IpAddr) -> RateLimitDecision {
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&ip) {
            // Evict buckets that have fully refilled (idle IPs) to bound memory strictly
            let idle_secs = (self.burst / self.refill_per_sec).max(60.0);
            map.retain(|_, b| now.duration_since(b.last_refill).as_secs_f64() < idle_secs);
            if map.len() >= MAX_TRACKED_IPS {
                map.clear();
            }
        }

        let bucket = map.entry(ip).or_insert_with(|| Bucket {
            tokens: self.burst,
            last_refill: now,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.burst);
        bucket.last_refill = now;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn token_bucket_enforces_burst_per_ip() {
        let limiter = IpRateLimiter::new(60, 3);
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        assert!(limiter.check(ip_a).allowed);
        assert!(limiter.check(ip_a).allowed);
        assert!(limiter.check(ip_a).allowed);
        let denied = limiter.check(ip_a);
        assert!(!denied.allowed);
        assert!(denied.retry_after_secs >= 1);

        // Separate IP still has full burst
        assert!(limiter.check(ip_b).allowed);
    }
}
