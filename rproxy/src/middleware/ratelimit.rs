//! Per-client-IP rate limiting with a token bucket: allows short bursts, caps the sustained rate.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::{Decision, Middleware, Rejection, ReqCtx};
use crate::http::RequestHead;

// Sharded so concurrent clients usually take different locks.
const SHARDS: usize = 16;

// Caps memory when an attacker cycles source IPs.
const SHARD_CAP: usize = 4096;

// A full bucket idle this long carries no information and can be evicted.
const IDLE_EVICT_SECS: f64 = 60.0;

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

pub struct Limiter {
    rate: f64,
    burst: f64,
    // std Mutex: the critical section is a few float ops with no `.await`.
    shards: Vec<Mutex<HashMap<IpAddr, Bucket>>>,
}

impl Limiter {
    pub fn new(rate: f64, burst: f64) -> Self {
        let shards = (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect();
        Limiter {
            rate,
            burst,
            shards,
        }
    }

    fn shard_for(&self, ip: IpAddr) -> &Mutex<HashMap<IpAddr, Bucket>> {
        let mut h = DefaultHasher::new();
        ip.hash(&mut h);
        &self.shards[(h.finish() as usize) % SHARDS]
    }

    /// Spend one token for `ip`. `Err(retry_after_secs)` when the bucket is empty.
    pub fn allow(&self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let mut map = self.shard_for(ip).lock().unwrap();

        if !map.contains_key(&ip) && map.len() >= SHARD_CAP {
            map.retain(|_, b| {
                let idle = now.saturating_duration_since(b.last_refill).as_secs_f64();
                let full = b.tokens >= self.burst;
                !(full && idle >= IDLE_EVICT_SECS)
            });
            if map.len() >= SHARD_CAP {
                // Fail open: a full table must not become a client-visible outage.
                return Ok(());
            }
        }

        let bucket = map.entry(ip).or_insert(Bucket {
            tokens: self.burst,
            last_refill: now,
        });

        // Lazy refill from elapsed time: no background timer needed.
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return Ok(());
        }
        let secs_until_token = ((1.0 - bucket.tokens) / self.rate).ceil() as u64;
        Err(secs_until_token.max(1)) // never `Retry-After: 0`
    }
}

/// Middleware wrapper: keys the limiter on the socket peer IP.
pub struct RateLimit {
    limiter: Arc<Limiter>,
}

impl RateLimit {
    pub fn new(limiter: Arc<Limiter>) -> Self {
        RateLimit { limiter }
    }
}

impl Middleware for RateLimit {
    fn name(&self) -> &'static str {
        "ratelimit"
    }

    fn on_request(&self, _req: &mut RequestHead, ctx: &mut ReqCtx) -> Decision {
        // Never X-Forwarded-For: it is client-controlled and would bypass or poison buckets.
        match self.limiter.allow(ctx.peer.ip(), Instant::now()) {
            Ok(()) => Decision::Continue,
            Err(retry) => Decision::Reject(Rejection {
                status: 429,
                reason: "Too Many Requests",
                headers: vec![("Retry-After".to_string(), retry.to_string())],
                body: "429 Too Many Requests\n".to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn burst_allows_exactly_n_then_rejects() {
        let lim = Limiter::new(1.0, 3.0);
        let now = Instant::now();
        assert!(lim.allow(ip("10.0.0.1"), now).is_ok());
        assert!(lim.allow(ip("10.0.0.1"), now).is_ok());
        assert!(lim.allow(ip("10.0.0.1"), now).is_ok());
        assert!(lim.allow(ip("10.0.0.1"), now).is_err());
    }

    #[test]
    fn refill_after_time_advance() {
        let lim = Limiter::new(2.0, 2.0);
        let t0 = Instant::now();
        assert!(lim.allow(ip("10.0.0.2"), t0).is_ok());
        assert!(lim.allow(ip("10.0.0.2"), t0).is_ok());
        assert!(lim.allow(ip("10.0.0.2"), t0).is_err());
        let t1 = t0 + Duration::from_secs(1);
        assert!(lim.allow(ip("10.0.0.2"), t1).is_ok());
        assert!(lim.allow(ip("10.0.0.2"), t1).is_ok());
        assert!(lim.allow(ip("10.0.0.2"), t1).is_err());
    }

    #[test]
    fn retry_after_is_at_least_one() {
        let lim = Limiter::new(1.0, 1.0);
        let now = Instant::now();
        assert!(lim.allow(ip("10.0.0.3"), now).is_ok());
        match lim.allow(ip("10.0.0.3"), now) {
            Err(secs) => assert!(secs >= 1),
            Ok(()) => panic!("should be rejected"),
        }
    }

    #[test]
    fn distinct_ips_have_independent_buckets() {
        let lim = Limiter::new(1.0, 1.0);
        let now = Instant::now();
        assert!(lim.allow(ip("10.0.0.4"), now).is_ok());
        assert!(lim.allow(ip("10.0.0.4"), now).is_err());
        assert!(lim.allow(ip("10.0.0.5"), now).is_ok());
    }

    #[test]
    fn ipv4_and_ipv6_coexist() {
        let lim = Limiter::new(1.0, 1.0);
        let now = Instant::now();
        assert!(lim.allow(ip("10.0.0.6"), now).is_ok());
        assert!(lim.allow(ip("::1"), now).is_ok());
    }

    #[test]
    fn shard_cap_does_not_panic_and_active_ip_works() {
        let lim = Limiter::new(1000.0, 1000.0);
        let base = Instant::now();
        for i in 0..(SHARD_CAP * 2) {
            let a = ip(&format!(
                "10.{}.{}.{}",
                (i >> 16) & 255,
                (i >> 8) & 255,
                i & 255
            ));
            let _ = lim.allow(a, base);
        }
        let later = base + Duration::from_secs(3600);
        assert!(lim.allow(ip("172.16.0.1"), later).is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_allow_no_panic() {
        let lim = Arc::new(Limiter::new(100.0, 100.0));
        let mut handles = vec![];
        for _ in 0..8 {
            let l = lim.clone();
            handles.push(tokio::spawn(async move {
                let now = Instant::now();
                for _ in 0..1000 {
                    let _ = l.allow(ip("192.168.1.1"), now);
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    }
}
