//! Metrics registry (counters, gauges, histograms) rendered in the Prometheus text format.
//!
//! Recording is on the hot path, so it is lock-free and allocation-free: every series is
//! a pre-built atomic slot. Labels come only from config, never from the request, so
//! the number of series stays bounded.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

/// Bucket upper bounds in seconds. Part of the schema: changing them breaks comparisons across scrapes.
pub const BUCKET_BOUNDS: [f64; 8] = [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0];

pub struct Histogram {
    /// Non-cumulative: each observation bumps one bucket. Scrapes compute the cumulative `le` counts.
    buckets: [AtomicU64; 8],
    inf: AtomicU64,
    // Integer microseconds: there is no atomic f64 add.
    sum_micros: AtomicU64,
}

struct HistogramSnapshot {
    /// Cumulative counts per bound; the last entry is `+Inf`.
    cumulative: [u64; 9],
    sum_secs: f64,
}

impl HistogramSnapshot {
    /// Taken from the bucket walk so `le="+Inf"` always equals `_count`, even mid-observe.
    fn count(&self) -> u64 {
        self.cumulative[8]
    }
}

impl Histogram {
    fn new() -> Self {
        Histogram {
            buckets: Default::default(),
            inf: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, d: Duration) {
        let secs = d.as_secs_f64();
        match BUCKET_BOUNDS.iter().position(|&b| secs <= b) {
            Some(i) => self.buckets[i].fetch_add(1, Ordering::Relaxed),
            None => self.inf.fetch_add(1, Ordering::Relaxed),
        };
        self.sum_micros
            .fetch_add(d.as_micros() as u64, Ordering::Relaxed);
    }

    fn snapshot(&self) -> HistogramSnapshot {
        let mut cumulative = [0u64; 9];
        let mut running = 0u64;
        for (i, b) in self.buckets.iter().enumerate() {
            running += b.load(Ordering::Relaxed);
            cumulative[i] = running;
        }
        cumulative[8] = running + self.inf.load(Ordering::Relaxed);
        HistogramSnapshot {
            cumulative,
            sum_secs: self.sum_micros.load(Ordering::Relaxed) as f64 / 1e6,
        }
    }
}

/// Every series labeled `upstream="NAME"`.
struct UpstreamSlot {
    name: String,
    /// By status class: index 0 = 1xx … 4 = 5xx.
    by_class: [AtomicU64; 5],
    connect_errors: AtomicU64,
    duration: Histogram,
}

impl UpstreamSlot {
    fn new(name: &str) -> Self {
        UpstreamSlot {
            name: name.to_string(),
            by_class: Default::default(),
            connect_errors: AtomicU64::new(0),
            duration: Histogram::new(),
        }
    }
}

/// Middleware names that can reject. `other` makes a missing entry visible instead of dropped.
const REJECTORS: [&str; 6] = ["ratelimit", "auth", "authz", "request-id", "waf", "other"];
const OTHER_REJECTOR: usize = REJECTORS.len() - 1;

/// One per process, shared as `Arc<Metrics>`. The structure is fixed; only the atomics move.
pub struct Metrics {
    upstreams: Vec<UpstreamSlot>,
    /// The `upstream="-"` series for requests that never routed.
    unrouted: UpstreamSlot,
    rejected: [AtomicU64; 6],
    active_connections: AtomicI64,
    duration_all: Histogram,
}

/// An upstream resolved once per request to a slot index, so recording does no string compares.
#[derive(Clone, Copy)]
pub struct UpstreamId(Option<usize>);

impl Metrics {
    pub fn new(upstream_names: &[String]) -> Self {
        Metrics {
            upstreams: upstream_names
                .iter()
                .map(|n| UpstreamSlot::new(n))
                .collect(),
            unrouted: UpstreamSlot::new("-"),
            rejected: Default::default(),
            active_connections: AtomicI64::new(0),
            duration_all: Histogram::new(),
        }
    }

    pub fn upstream_id(&self, name: &str) -> UpstreamId {
        UpstreamId(self.upstreams.iter().position(|s| s.name == name))
    }

    pub fn unrouted_id(&self) -> UpstreamId {
        UpstreamId(None)
    }

    fn slot(&self, id: UpstreamId) -> &UpstreamSlot {
        match id.0 {
            Some(i) => &self.upstreams[i],
            None => &self.unrouted,
        }
    }

    fn all_slots(&self) -> impl Iterator<Item = &UpstreamSlot> {
        self.upstreams.iter().chain(std::iter::once(&self.unrouted))
    }

    /// Out-of-range statuses are clamped: metrics must never panic.
    pub fn record_request(&self, id: UpstreamId, status: u16, dur: Duration) {
        let class = (status / 100).clamp(1, 5) as usize - 1;
        let slot = self.slot(id);
        slot.by_class[class].fetch_add(1, Ordering::Relaxed);
        slot.duration.observe(dur);
        self.duration_all.observe(dur);
    }

    pub fn record_connect_error(&self, id: UpstreamId) {
        self.slot(id).connect_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rejection(&self, by: &str) {
        let i = REJECTORS
            .iter()
            .position(|&r| r == by)
            .unwrap_or(OTHER_REJECTOR);
        self.rejected[i].fetch_add(1, Ordering::Relaxed);
    }

    /// Prefer `ConnGauge`, which pairs these through `Drop`.
    pub fn conn_opened(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }
    pub fn conn_closed(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn active_connections(&self) -> i64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// The registry in Prometheus text format. Zero counters are omitted.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4096);

        push_family(
            &mut out,
            "ferrum_requests_total",
            "counter",
            "Completed exchanges by upstream and status class.",
        );
        for s in self.all_slots() {
            for (i, c) in s.by_class.iter().enumerate() {
                let v = c.load(Ordering::Relaxed);
                if v > 0 {
                    out.push_str(&format!(
                        "ferrum_requests_total{{upstream=\"{}\",code=\"{}xx\"}} {}\n",
                        escape_label(&s.name),
                        i + 1,
                        v
                    ));
                }
            }
        }

        push_family(
            &mut out,
            "ferrum_connect_errors_total",
            "counter",
            "Backend connect failures (post-retry, per attempt).",
        );
        for s in self.all_slots() {
            let v = s.connect_errors.load(Ordering::Relaxed);
            if v > 0 {
                out.push_str(&format!(
                    "ferrum_connect_errors_total{{upstream=\"{}\"}} {}\n",
                    escape_label(&s.name),
                    v
                ));
            }
        }

        push_family(
            &mut out,
            "ferrum_rejected_total",
            "counter",
            "Requests rejected by middleware, by rejector.",
        );
        for (name, r) in REJECTORS.iter().zip(&self.rejected) {
            let v = r.load(Ordering::Relaxed);
            if v > 0 {
                out.push_str(&format!("ferrum_rejected_total{{by=\"{name}\"}} {v}\n"));
            }
        }

        push_family(
            &mut out,
            "ferrum_active_connections",
            "gauge",
            "Client connections currently open.",
        );
        out.push_str(&format!(
            "ferrum_active_connections {}\n",
            self.active_connections()
        ));

        push_family(
            &mut out,
            "ferrum_request_duration_seconds",
            "histogram",
            "Full exchange duration, client-side.",
        );
        render_histogram(&mut out, "all", &self.duration_all);
        for s in &self.upstreams {
            render_histogram(&mut out, &s.name, &s.duration);
        }

        out
    }
}

/// Counts an open client connection for as long as it lives, whichever way the task exits.
pub struct ConnGauge<'a> {
    metrics: &'a Metrics,
}

impl<'a> ConnGauge<'a> {
    pub fn open(metrics: &'a Metrics) -> ConnGauge<'a> {
        metrics.conn_opened();
        ConnGauge { metrics }
    }
}

impl Drop for ConnGauge<'_> {
    fn drop(&mut self) {
        self.metrics.conn_closed();
    }
}

fn push_family(out: &mut String, name: &str, kind: &str, help: &str) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
}

fn render_histogram(out: &mut String, upstream: &str, h: &Histogram) {
    let snap = h.snapshot();
    let up = escape_label(upstream);
    for (bound, n) in BUCKET_BOUNDS.iter().zip(&snap.cumulative) {
        out.push_str(&format!(
            "ferrum_request_duration_seconds_bucket{{upstream=\"{up}\",le=\"{bound}\"}} {n}\n"
        ));
    }
    out.push_str(&format!(
        "ferrum_request_duration_seconds_bucket{{upstream=\"{up}\",le=\"+Inf\"}} {}\n",
        snap.count()
    ));
    out.push_str(&format!(
        "ferrum_request_duration_seconds_sum{{upstream=\"{up}\"}} {}\n",
        snap.sum_secs
    ));
    out.push_str(&format!(
        "ferrum_request_duration_seconds_count{{upstream=\"{up}\"}} {}\n",
        snap.count()
    ));
}

/// Prometheus label-value escaping: backslash, double quote, newline.
fn escape_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> Metrics {
        Metrics::new(&["api".to_string(), "static".to_string()])
    }

    #[test]
    fn upstream_id_resolves_declared_names() {
        let m = m();
        assert!(m.upstream_id("api").0.is_some());
        assert!(m.upstream_id("static").0.is_some());
        assert!(m.upstream_id("nope").0.is_none()); // falls to unrouted
    }

    #[test]
    fn counter_lands_in_status_class() {
        let m = m();
        let id = m.upstream_id("api");
        m.record_request(id, 200, Duration::from_millis(3));
        m.record_request(id, 204, Duration::from_millis(3));
        m.record_request(id, 502, Duration::from_millis(3));
        let text = m.render();
        assert!(text.contains(r#"ferrum_requests_total{upstream="api",code="2xx"} 2"#));
        assert!(text.contains(r#"ferrum_requests_total{upstream="api",code="5xx"} 1"#));
        assert!(!text.contains(r#"upstream="api",code="3xx""#));
        assert!(!text.contains(r#"upstream="static",code="2xx""#));
    }

    #[test]
    fn out_of_range_status_is_clamped_not_panicking() {
        let m = m();
        m.record_request(m.unrouted_id(), 0, Duration::ZERO);
        m.record_request(m.unrouted_id(), 999, Duration::ZERO);
        let text = m.render();
        assert!(text.contains(r#"ferrum_requests_total{upstream="-",code="1xx"} 1"#));
        assert!(text.contains(r#"ferrum_requests_total{upstream="-",code="5xx"} 1"#));
    }

    #[test]
    fn histogram_buckets_observations_at_boundaries() {
        let h = Histogram::new();
        h.observe(Duration::from_millis(1)); // == 0.001 → first bucket (le is <=)
        h.observe(Duration::from_micros(1001)); // just over → second bucket
        h.observe(Duration::from_secs(10)); // beyond all bounds → +Inf
        let snap = h.snapshot();
        assert_eq!(snap.cumulative[0], 1); // <= 0.001
        assert_eq!(snap.cumulative[1], 2); // <= 0.005 cumulative
        assert_eq!(snap.cumulative[7], 2); // <= 5.0 still 2
        assert_eq!(snap.cumulative[8], 3); // +Inf catches the 10 s
        assert_eq!(snap.count(), 3);
        assert!((snap.sum_secs - 10.002002).abs() < 1e-6);
    }

    #[test]
    fn histogram_render_is_cumulative_and_inf_equals_count() {
        let m = m();
        let id = m.upstream_id("api");
        m.record_request(id, 200, Duration::from_millis(2)); // ≤0.005
        m.record_request(id, 200, Duration::from_millis(80)); // ≤0.1
        let text = m.render();
        assert!(text.contains(r#"_bucket{upstream="api",le="0.001"} 0"#));
        assert!(text.contains(r#"_bucket{upstream="api",le="0.005"} 1"#));
        assert!(text.contains(r#"_bucket{upstream="api",le="0.1"} 2"#));
        assert!(text.contains(r#"_bucket{upstream="api",le="+Inf"} 2"#));
        assert!(text.contains(r#"_count{upstream="api"} 2"#));
    }

    #[test]
    fn gauge_moves_both_ways() {
        let m = m();
        m.conn_opened();
        m.conn_opened();
        m.conn_closed();
        assert_eq!(m.active_connections(), 1);
        assert!(m.render().contains("ferrum_active_connections 1\n"));
    }

    #[test]
    fn rejections_label_by_middleware_with_other_fallback() {
        let m = m();
        m.record_rejection("auth");
        m.record_rejection("auth");
        m.record_rejection("waf");
        m.record_rejection("some-future-middleware");
        let text = m.render();
        assert!(text.contains(r#"ferrum_rejected_total{by="auth"} 2"#));
        assert!(text.contains(r#"ferrum_rejected_total{by="waf"} 1"#));
        assert!(text.contains(r#"ferrum_rejected_total{by="other"} 1"#));
    }

    #[test]
    fn label_escaping() {
        assert_eq!(escape_label(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(escape_label("x\ny"), r#"x\ny"#);
    }

    #[test]
    fn concurrent_increments_lose_nothing() {
        let m = std::sync::Arc::new(m());
        let id = m.upstream_id("api");
        let mut handles = Vec::new();
        for _ in 0..8 {
            let m = m.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..10_000 {
                    m.record_request(id, 200, Duration::from_millis(1));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(
            m.render()
                .contains(r#"ferrum_requests_total{upstream="api",code="2xx"} 80000"#)
        );
    }
}
