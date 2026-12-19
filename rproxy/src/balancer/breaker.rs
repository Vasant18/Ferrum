//! Per-server circuit breaker: decides whether a backend gets traffic.
//!
//! Real request outcomes (passive) and the prober (active) feed the same methods.
//! Every method takes `now`, so the state machine is testable without sleeping.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::PROCESS_START;

/// Thresholds shared by the breaker and the prober, one per upstream.
#[derive(Clone, Debug)]
pub struct HealthConfig {
    /// Consecutive failures that trip Closed -> Open.
    pub fail_threshold: usize,
    /// Consecutive HalfOpen successes that restore Closed.
    pub success_threshold: usize,
    /// First Open cooldown; doubles on each failed trial.
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// Active probe period.
    pub interval: Duration,
    /// Per-probe connect and read deadline.
    pub timeout: Duration,
    pub path: String,
}

impl Default for HealthConfig {
    fn default() -> HealthConfig {
        HealthConfig {
            fail_threshold: 3,
            success_threshold: 2,
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            interval: Duration::from_secs(2),
            timeout: Duration::from_secs(1),
            path: "/health".to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    /// Serving traffic.
    Closed,
    /// Tripped: no traffic until the cooldown ends.
    Open,
    /// Cooldown over, probing. Clients stay blocked until enough probes succeed.
    HalfOpen,
}

/// What the prober should do with a server this tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeAction {
    Normal,
    HalfOpenTrial,
}

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

/// Relaxed atomics, lock-free. Two racing failures can lose a count; the next failure trips instead.
pub struct Breaker {
    cfg: Arc<HealthConfig>,
    state: AtomicU8,
    /// End of the Open cooldown, in nanos since `PROCESS_START` (an `Instant` is not atomic).
    open_until_nanos: AtomicU64,
    /// Current cooldown; doubles per failed trial, capped, reset on recovery.
    backoff_nanos: AtomicU64,
    consec_fail: AtomicUsize,
    consec_success: AtomicUsize,
}

impl Breaker {
    pub fn new(cfg: Arc<HealthConfig>) -> Breaker {
        // Fix the baseline now, so it precedes every `now` passed in later.
        let _ = *PROCESS_START;
        let base = cfg.backoff_base.as_nanos() as u64;
        Breaker {
            cfg,
            state: AtomicU8::new(STATE_CLOSED),
            open_until_nanos: AtomicU64::new(0),
            backoff_nanos: AtomicU64::new(base),
            consec_fail: AtomicUsize::new(0),
            consec_success: AtomicUsize::new(0),
        }
    }

    fn stamp(t: Instant) -> u64 {
        t.saturating_duration_since(*PROCESS_START).as_nanos() as u64
    }

    pub fn state(&self) -> BreakerState {
        match self.state.load(Ordering::Relaxed) {
            STATE_OPEN => BreakerState::Open,
            STATE_HALF_OPEN => BreakerState::HalfOpen,
            _ => BreakerState::Closed,
        }
    }

    /// Only Closed serves: recovery must be confirmed by probes first.
    pub fn allows_traffic(&self) -> bool {
        self.state.load(Ordering::Relaxed) == STATE_CLOSED
    }

    pub fn cooldown(&self) -> Duration {
        Duration::from_nanos(self.backoff_nanos.load(Ordering::Relaxed))
    }

    /// Move to Open. `double` is for a failed recovery trial; a fresh trip keeps the backoff.
    fn trip_open(&self, now: Instant, double: bool) {
        let mut backoff = self.backoff_nanos.load(Ordering::Relaxed);
        if double {
            let max = self.cfg.backoff_max.as_nanos() as u64;
            backoff = backoff.saturating_mul(2).min(max);
            self.backoff_nanos.store(backoff, Ordering::Relaxed);
        }
        self.open_until_nanos
            .store(Self::stamp(now).saturating_add(backoff), Ordering::Relaxed);
        self.state.store(STATE_OPEN, Ordering::Relaxed);
        self.consec_fail.store(0, Ordering::Relaxed);
        self.consec_success.store(0, Ordering::Relaxed);
    }

    /// Report a failed exchange. Returns `(from, to)` when the state changed.
    pub fn record_failure(&self, now: Instant) -> Option<(BreakerState, BreakerState)> {
        match self.state() {
            BreakerState::Closed => {
                let n = self.consec_fail.fetch_add(1, Ordering::Relaxed) + 1;
                if n < self.cfg.fail_threshold {
                    return None;
                }
                self.trip_open(now, false);
                Some((BreakerState::Closed, BreakerState::Open))
            }
            BreakerState::HalfOpen => {
                self.trip_open(now, true);
                Some((BreakerState::HalfOpen, BreakerState::Open))
            }
            BreakerState::Open => None,
        }
    }

    /// Report a successful exchange. Returns `(from, to)` when the state changed.
    pub fn record_success(&self, _now: Instant) -> Option<(BreakerState, BreakerState)> {
        match self.state() {
            BreakerState::Closed => {
                // Only consecutive failures trip the breaker.
                self.consec_fail.store(0, Ordering::Relaxed);
                None
            }
            BreakerState::HalfOpen => {
                let n = self.consec_success.fetch_add(1, Ordering::Relaxed) + 1;
                if n < self.cfg.success_threshold {
                    return None;
                }
                self.state.store(STATE_CLOSED, Ordering::Relaxed);
                self.backoff_nanos
                    .store(self.cfg.backoff_base.as_nanos() as u64, Ordering::Relaxed);
                self.consec_fail.store(0, Ordering::Relaxed);
                self.consec_success.store(0, Ordering::Relaxed);
                Some((BreakerState::HalfOpen, BreakerState::Closed))
            }
            // No traffic flows while Open; a stray success must not un-trip it.
            BreakerState::Open => None,
        }
    }

    /// Whether the prober may probe now. `None` only while an Open cooldown is running.
    pub fn probe_due(&self, now: Instant) -> Option<ProbeAction> {
        match self.state() {
            BreakerState::Closed => Some(ProbeAction::Normal),
            BreakerState::Open => {
                if Self::stamp(now) < self.open_until_nanos.load(Ordering::Relaxed) {
                    return None;
                }
                self.state.store(STATE_HALF_OPEN, Ordering::Relaxed);
                self.consec_success.store(0, Ordering::Relaxed);
                Some(ProbeAction::HalfOpenTrial)
            }
            // Keep probing: clients are blocked, so only probes can reach `success_threshold`.
            BreakerState::HalfOpen => Some(ProbeAction::HalfOpenTrial),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hc() -> Arc<HealthConfig> {
        Arc::new(HealthConfig::default())
    }

    fn tripped(b: &Breaker, t: Instant) {
        for _ in 0..b.cfg.fail_threshold {
            b.record_failure(t);
        }
    }

    #[test]
    fn breaker_tolerates_failures_below_threshold() {
        let b = Breaker::new(hc());
        let t0 = Instant::now();
        b.record_failure(t0);
        b.record_failure(t0);
        assert!(b.allows_traffic());
        assert_eq!(b.state(), BreakerState::Closed);
    }

    #[test]
    fn breaker_trips_open_at_threshold() {
        let b = Breaker::new(hc());
        tripped(&b, Instant::now());
        assert_eq!(b.state(), BreakerState::Open);
        assert!(!b.allows_traffic());
    }

    #[test]
    fn breaker_success_resets_failure_run() {
        let b = Breaker::new(hc());
        let t0 = Instant::now();
        b.record_failure(t0);
        b.record_failure(t0);
        b.record_success(t0);
        b.record_failure(t0);
        b.record_failure(t0);
        assert_eq!(
            b.state(),
            BreakerState::Closed,
            "2 failures after reset must not trip"
        );
    }

    #[test]
    fn breaker_open_admits_half_open_trials_after_cooldown() {
        let b = Breaker::new(hc());
        let t0 = Instant::now();
        tripped(&b, t0);
        assert!(b.probe_due(t0).is_none());
        assert!(b.probe_due(t0 + Duration::from_millis(999)).is_none());
        let after = t0 + Duration::from_secs(1);
        assert!(matches!(
            b.probe_due(after),
            Some(ProbeAction::HalfOpenTrial)
        ));
        assert_eq!(b.state(), BreakerState::HalfOpen);
        assert!(matches!(
            b.probe_due(after),
            Some(ProbeAction::HalfOpenTrial)
        ));
        assert!(!b.allows_traffic());
    }

    #[test]
    fn breaker_recovers_after_success_threshold() {
        let b = Breaker::new(hc());
        let t0 = Instant::now();
        tripped(&b, t0);
        let t1 = t0 + Duration::from_secs(1);
        b.probe_due(t1);
        b.record_success(t1);
        assert_eq!(
            b.state(),
            BreakerState::HalfOpen,
            "one success is not enough"
        );
        b.record_success(t1);
        assert_eq!(b.state(), BreakerState::Closed);
        assert!(b.allows_traffic());
        assert_eq!(
            b.cooldown(),
            Duration::from_secs(1),
            "backoff reset on recovery"
        );
    }

    /// Drive recovery the way the prober does: one `probe_due` and one success per tick.
    #[test]
    fn breaker_recovers_via_prober_loop_with_default_threshold() {
        let b = Breaker::new(hc());
        assert_eq!(
            b.cfg.success_threshold, 2,
            "guard: this test is about the >1 case"
        );
        let mut t = Instant::now();
        tripped(&b, t);
        assert_eq!(b.state(), BreakerState::Open);

        let mut closed = false;
        for _ in 0..10 {
            t += Duration::from_secs(1);
            if b.probe_due(t).is_some() {
                b.record_success(t);
            }
            if b.state() == BreakerState::Closed {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "prober-driven recovery must reach Closed with success_threshold=2"
        );
        assert!(b.allows_traffic());
    }

    #[test]
    fn breaker_failed_trial_doubles_backoff() {
        let b = Breaker::new(hc());
        let t0 = Instant::now();
        tripped(&b, t0);
        assert_eq!(b.cooldown(), Duration::from_secs(1));
        let t1 = t0 + Duration::from_secs(1);
        b.probe_due(t1);
        b.record_failure(t1);
        assert_eq!(b.state(), BreakerState::Open);
        assert_eq!(b.cooldown(), Duration::from_secs(2), "backoff must double");
    }

    #[test]
    fn breaker_backoff_caps_at_max() {
        let b = Breaker::new(hc());
        let mut t = Instant::now();
        tripped(&b, t);
        // 1, 2, 4, 8, 16, then capped at 30.
        for _ in 0..8 {
            t += b.cooldown();
            b.probe_due(t);
            b.record_failure(t);
        }
        assert_eq!(
            b.cooldown(),
            Duration::from_secs(30),
            "must cap, not grow unbounded"
        );
    }

    #[test]
    fn breaker_backoff_resets_after_recovery() {
        let b = Breaker::new(hc());
        let mut t = Instant::now();
        tripped(&b, t);
        t += Duration::from_secs(1);
        b.probe_due(t);
        b.record_failure(t); // backoff -> 2s
        t += Duration::from_secs(2);
        b.probe_due(t);
        b.record_success(t);
        b.record_success(t);
        assert_eq!(b.cooldown(), Duration::from_secs(1));
        tripped(&b, t);
        assert_eq!(b.cooldown(), Duration::from_secs(1));
    }
}
