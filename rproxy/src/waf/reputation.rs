//! Per-IP strikes and temporary bans with doubling terms. Memory only: a restart forgives all.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const DEFAULT_BAN_AFTER: u32 = 3;
pub const DEFAULT_BAN_BASE: Duration = Duration::from_secs(60);
const BAN_CAP: Duration = Duration::from_secs(3600);
const SHARDS: usize = 16;

struct Offender {
    strikes: u32,
    last_strike: Instant,
    banned_until: Option<Instant>,
    /// Bans served so far; each new ban doubles the term.
    bans: u32,
}

#[derive(Default)]
pub struct WafStats {
    pub convicted: AtomicU64,
    pub detected: AtomicU64,
    pub banned: AtomicU64,
    pub ban_refused: AtomicU64,
}

/// Sharded like the rate limiter. Expired bans and stale strikes reset lazily on access.
pub struct Reputation {
    shards: Vec<Mutex<HashMap<IpAddr, Offender>>>,
    ban_after: u32,
    ban_base: Duration,
    /// Strikes older than this stop counting toward a ban.
    decay: Duration,
    pub stats: WafStats,
}

impl Reputation {
    pub fn new(ban_after: u32, ban_base: Duration) -> Reputation {
        Reputation {
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            ban_after,
            ban_base,
            // Long enough for a slow scanner to add up, short enough to forget a typo.
            decay: ban_base.saturating_mul(10),
            stats: WafStats::default(),
        }
    }

    fn shard(&self, ip: IpAddr) -> &Mutex<HashMap<IpAddr, Offender>> {
        let mut h = DefaultHasher::new();
        ip.hash(&mut h);
        &self.shards[(h.finish() as usize) % SHARDS]
    }

    /// Fails open on a poisoned lock: a skipped check beats a crashed proxy.
    pub fn is_banned(&self, ip: IpAddr, now: Instant) -> bool {
        let Ok(mut map) = self.shard(ip).lock() else {
            return false;
        };
        let Some(o) = map.get_mut(&ip) else {
            return false;
        };
        if let Some(until) = o.banned_until {
            if now < until {
                return true;
            }
            // Served: strikes reset, but `bans` stays so a repeat offence gets a longer term.
            o.banned_until = None;
            o.strikes = 0;
        }
        if now.duration_since(o.last_strike) > self.decay {
            o.strikes = 0;
        }
        false
    }

    /// Record a conviction. Returns the ban term when this strike causes one (`enforce` only).
    pub fn strike(&self, ip: IpAddr, now: Instant, enforce: bool) -> Option<Duration> {
        let Ok(mut map) = self.shard(ip).lock() else {
            return None;
        };
        let o = map.entry(ip).or_insert(Offender {
            strikes: 0,
            last_strike: now,
            banned_until: None,
            bans: 0,
        });
        if now.duration_since(o.last_strike) > self.decay {
            o.strikes = 0;
        }
        o.strikes += 1;
        o.last_strike = now;
        if !enforce || o.strikes < self.ban_after {
            return None;
        }
        let term = self
            .ban_base
            .saturating_mul(1u32 << o.bans.min(6))
            .min(BAN_CAP);
        o.banned_until = Some(now + term);
        o.bans += 1;
        o.strikes = 0;
        self.stats.banned.fetch_add(1, Ordering::Relaxed);
        Some(term)
    }

    /// WAF counters in Prometheus text format, zero series omitted.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(
            "# HELP ferrum_waf_events_total WAF activity by outcome.\n# TYPE ferrum_waf_events_total counter\n",
        );
        for (label, c) in [
            ("convicted", &self.stats.convicted),
            ("detected", &self.stats.detected),
            ("banned", &self.stats.banned),
            ("ban_refused", &self.stats.ban_refused),
        ] {
            let v = c.load(Ordering::Relaxed);
            if v > 0 {
                out.push_str(&format!(
                    "ferrum_waf_events_total{{result=\"{label}\"}} {v}\n"
                ));
            }
        }
        out
    }
}

// One store for the process: an attacker probing two routes is one offender,
// and a config reload is not an amnesty.
static REPUTATION: OnceLock<Arc<Reputation>> = OnceLock::new();

/// Set the store's limits. Only the first call has an effect.
pub fn configure_reputation(ban_after: u32, ban_base: Duration) {
    let _ = REPUTATION.set(Arc::new(Reputation::new(ban_after, ban_base)));
}

pub fn shared_reputation() -> Arc<Reputation> {
    Arc::clone(
        REPUTATION.get_or_init(|| Arc::new(Reputation::new(DEFAULT_BAN_AFTER, DEFAULT_BAN_BASE))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn strikes_ban_at_threshold_and_ban_lifts() {
        let r = Reputation::new(3, Duration::from_millis(50));
        let now = Instant::now();
        let a = ip("10.0.0.1");
        assert!(r.strike(a, now, true).is_none());
        assert!(r.strike(a, now, true).is_none());
        let term = r.strike(a, now, true);
        assert_eq!(term, Some(Duration::from_millis(50)));
        assert!(r.is_banned(a, now));
        assert!(
            !r.is_banned(a, now + Duration::from_millis(60)),
            "ban expired"
        );
    }

    #[test]
    fn ban_backoff_doubles() {
        let r = Reputation::new(1, Duration::from_secs(60));
        let now = Instant::now();
        let a = ip("10.0.0.2");
        assert_eq!(r.strike(a, now, true), Some(Duration::from_secs(60)));
        assert!(!r.is_banned(a, now + Duration::from_secs(61)));
        assert_eq!(
            r.strike(a, now + Duration::from_secs(61), true),
            Some(Duration::from_secs(120))
        );
    }

    #[test]
    fn detect_mode_records_but_never_bans() {
        let r = Reputation::new(1, Duration::from_secs(60));
        let now = Instant::now();
        let a = ip("10.0.0.3");
        assert!(r.strike(a, now, false).is_none());
        assert!(r.strike(a, now, false).is_none());
        assert!(!r.is_banned(a, now));
    }

    #[test]
    fn stale_strikes_decay() {
        let r = Reputation::new(2, Duration::from_millis(10)); // decay = 100ms
        let now = Instant::now();
        let a = ip("10.0.0.4");
        assert!(r.strike(a, now, true).is_none());
        assert!(
            r.strike(a, now + Duration::from_millis(200), true)
                .is_none()
        );
    }

    #[test]
    fn strangers_are_not_banned() {
        let r = Reputation::new(1, Duration::from_secs(60));
        assert!(!r.is_banned(ip("192.168.1.1"), Instant::now()));
    }
}
