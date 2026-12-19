//! Shared response cache: a bounded, sharded, approximately-LRU map with lazy TTL.
//!
//! `rules` holds the RFC 9111 decisions; this module only stores. Bodies are
//! `Arc<[u8]>`, so a hit is a refcount bump and no lock is held while bytes stream.
//! Recency is approximate (evict the oldest in one shard) to avoid a linked-list LRU.

mod rules;

pub use rules::{
    Freshness, etag_matches, freshness_from_headers, not_modified_head, request_cache_control,
    request_is_cacheable, ttl_from_304, validators,
};

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::http::{self, RequestHead};
use crate::router::RouteId;

const SHARDS: usize = 16;

pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_ENTRIES: usize = 4096;
pub const DEFAULT_MAX_BODY: u64 = 1024 * 1024;

/// The full cache key. The hash only picks a shard; lookups compare every field,
/// so a hash collision is a miss, never someone else's body.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Key {
    /// Two routes can rewrite one client target differently; their entries must not mix.
    pub route: RouteId,
    pub method: String,
    /// What the client asked for (before rewriting), host lowercased without port.
    pub host: String,
    pub target: String,
    /// `(name, value)` for each header the response's `Vary` names, sorted by name.
    /// An absent header is an empty value, which is its own variant.
    pub vary: Vec<(String, String)>,
}

/// Key ingredients copied from the request before it is rewritten in place.
pub struct KeyInput {
    pub route: RouteId,
    pub method: String,
    pub host: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl KeyInput {
    pub fn from_request(route: RouteId, req: &RequestHead, host: &str) -> KeyInput {
        KeyInput {
            route,
            method: req.method.clone(),
            host: host.to_ascii_lowercase(),
            target: req.target.clone(),
            headers: req.headers.clone(),
        }
    }
}

impl Key {
    /// Names are lowercased (lookup is case-insensitive); values stay verbatim.
    pub fn build(input: &KeyInput, vary_names: &[String]) -> Key {
        let mut vary: Vec<(String, String)> = vary_names
            .iter()
            .map(|n| {
                (
                    n.to_ascii_lowercase(),
                    http::header(&input.headers, n).unwrap_or("").to_string(),
                )
            })
            .collect();
        vary.sort();
        Key {
            route: input.route,
            method: input.method.clone(),
            host: input.host.clone(),
            target: input.target.clone(),
            vary,
        }
    }
}

/// One cached response, with end-to-end headers only.
pub struct Entry {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Arc<[u8]>,
    /// Stored or last revalidated: the zero point for freshness and `Age`.
    pub stored_at: Instant,
    /// Zero means always stale (`no-cache`).
    pub ttl: Duration,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// The response's own `Vary` names, which tell a lookup how to build the variant key.
    pub vary_names: Vec<String>,
    pub(crate) last_used: Instant,
}

impl Entry {
    pub fn is_fresh(&self, now: Instant) -> bool {
        now.duration_since(self.stored_at) < self.ttl
    }

    pub fn age_secs(&self, now: Instant) -> u64 {
        now.duration_since(self.stored_at).as_secs()
    }

    pub fn has_validator(&self) -> bool {
        self.etag.is_some() || self.last_modified.is_some()
    }

    /// Rough memory cost; it bounds growth, it is not exact accounting.
    fn cost(&self) -> u64 {
        let headers: usize = self
            .headers
            .iter()
            .map(|(n, v)| n.len() + v.len() + 4)
            .sum();
        (self.body.len() + headers + 256) as u64
    }

    fn snapshot(&self, now: Instant) -> CachedResponse {
        CachedResponse {
            status: self.status,
            reason: self.reason.clone(),
            headers: self.headers.clone(),
            body: Arc::clone(&self.body),
            age_secs: self.age_secs(now),
            etag: self.etag.clone(),
        }
    }

    /// The bodiless entry that records which headers a varying resource varies on.
    fn vary_index(&self) -> Entry {
        Entry {
            status: 0,
            reason: String::new(),
            headers: Vec::new(),
            body: Vec::new().into(),
            stored_at: self.stored_at,
            ttl: self.ttl.max(Duration::from_secs(60)),
            etag: None,
            last_modified: None,
            vary_names: self.vary_names.clone(),
            last_used: self.stored_at,
        }
    }
}

/// A copy of an entry for serving; nothing borrowed outlives the shard lock.
pub struct CachedResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Arc<[u8]>,
    pub age_secs: u64,
    /// For answering a client `If-None-Match` at the proxy.
    pub etag: Option<String>,
}

pub enum Lookup {
    Miss,
    Hit(CachedResponse),
    /// Expired but has a validator: ask the origin, then `restamp(key)` on 304.
    Stale {
        key: Key,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

#[derive(Default)]
pub struct CacheStats {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub revalidated: AtomicU64,
    pub stored: AtomicU64,
    pub evicted: AtomicU64,
    pub invalidated: AtomicU64,
}

#[derive(Default)]
struct Shard {
    map: HashMap<Key, Entry>,
    bytes: u64,
}

impl Shard {
    fn remove(&mut self, key: &Key) -> Option<Entry> {
        let entry = self.map.remove(key)?;
        self.bytes -= entry.cost();
        Some(entry)
    }
}

enum Probe {
    None,
    Fresh(CachedResponse),
    Stale {
        etag: Option<String>,
        last_modified: Option<String>,
    },
    /// The key found only the vary index; probe again with these names.
    VaryIndex(Vec<String>),
}

/// Byte and entry limits are per shard, because a shard is the unit of locking.
pub struct Cache {
    shards: Vec<Mutex<Shard>>,
    max_bytes_per_shard: u64,
    max_entries_per_shard: usize,
    /// Largest body worth storing.
    pub max_body: u64,
    pub stats: CacheStats,
}

fn shard_index(key: &Key) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    (h.finish() as usize) % SHARDS
}

impl Cache {
    pub fn new(max_bytes: u64, max_entries: usize, max_body: u64) -> Cache {
        Cache {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            max_bytes_per_shard: (max_bytes / SHARDS as u64).max(1),
            max_entries_per_shard: (max_entries / SHARDS).max(1),
            max_body,
            stats: CacheStats::default(),
        }
    }

    /// Two probes because of `Vary`: the plain key finds either the entry or a vary index
    /// naming the headers, and then the variant key for this request is tried.
    pub fn lookup(&self, input: &KeyInput) -> Lookup {
        let now = Instant::now();
        let base = Key::build(input, &[]);
        let (key, probe) = match self.probe(&base, now) {
            Probe::VaryIndex(names) => {
                let varied = Key::build(input, &names);
                let probe = self.probe(&varied, now);
                (varied, probe)
            }
            probe => (base, probe),
        };
        match probe {
            Probe::Fresh(resp) => {
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
                Lookup::Hit(resp)
            }
            Probe::Stale {
                etag,
                last_modified,
            } => Lookup::Stale {
                key,
                etag,
                last_modified,
            },
            Probe::None | Probe::VaryIndex(_) => {
                self.stats.misses.fetch_add(1, Ordering::Relaxed);
                Lookup::Miss
            }
        }
    }

    fn probe(&self, key: &Key, now: Instant) -> Probe {
        // Poisoned lock: fail open. A cache must never take the proxy down.
        let Ok(mut shard) = self.shards[shard_index(key)].lock() else {
            return Probe::None;
        };
        let Some(e) = shard.map.get_mut(key) else {
            return Probe::None;
        };
        if key.vary.is_empty() && !e.vary_names.is_empty() {
            return Probe::VaryIndex(e.vary_names.clone());
        }
        e.last_used = now;
        if e.is_fresh(now) {
            return Probe::Fresh(e.snapshot(now));
        }
        if e.has_validator() {
            return Probe::Stale {
                etag: e.etag.clone(),
                last_modified: e.last_modified.clone(),
            };
        }
        // Expired with nothing to revalidate: free its budget now.
        shard.remove(key);
        Probe::None
    }

    /// Insert or replace. A varying response also (re)writes its vary index.
    pub fn store(&self, key: Key, entry: Entry) {
        if entry.body.len() as u64 > self.max_body {
            return;
        }
        if !entry.vary_names.is_empty() && !key.vary.is_empty() {
            let index_key = Key {
                vary: Vec::new(),
                ..key.clone()
            };
            self.insert(index_key, entry.vary_index(), false);
        }
        self.insert(key, entry, true);
        self.stats.stored.fetch_add(1, Ordering::Relaxed);
    }

    fn insert(&self, key: Key, entry: Entry, count_evictions: bool) {
        let Ok(mut shard) = self.shards[shard_index(&key)].lock() else {
            return;
        };
        let new_cost = entry.cost();
        shard.remove(&key);
        // Evict the least recently used until the newcomer fits both limits.
        while !shard.map.is_empty()
            && (shard.bytes + new_cost > self.max_bytes_per_shard
                || shard.map.len() + 1 > self.max_entries_per_shard)
        {
            let Some(oldest) = shard
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if shard.remove(&oldest).is_some() && count_evictions {
                self.stats.evicted.fetch_add(1, Ordering::Relaxed);
            }
        }
        if new_cost > self.max_bytes_per_shard {
            return; // larger than a whole shard
        }
        shard.bytes += new_cost;
        shard.map.insert(key, entry);
    }

    /// Make a stale entry fresh after a 304. `None` if it was evicted since the lookup.
    pub fn restamp(&self, key: &Key, new_ttl: Duration) -> Option<CachedResponse> {
        let mut shard = self.shards[shard_index(key)].lock().ok()?;
        let e = shard.map.get_mut(key)?;
        let now = Instant::now();
        e.stored_at = now;
        e.ttl = new_ttl;
        e.last_used = now;
        self.stats.revalidated.fetch_add(1, Ordering::Relaxed);
        Some(e.snapshot(now))
    }

    /// Remove every GET entry (all variants and the index) for this route, host and target.
    pub fn invalidate(&self, route: RouteId, host: &str, target: &str) {
        let mut removed = 0u64;
        for shard in &self.shards {
            let Ok(mut shard) = shard.lock() else {
                continue;
            };
            let keys: Vec<Key> = shard
                .map
                .keys()
                .filter(|k| {
                    k.route == route && k.host == host && k.target == target && k.method == "GET"
                })
                .cloned()
                .collect();
            for k in keys {
                if shard.remove(&k).is_some() {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.stats.invalidated.fetch_add(removed, Ordering::Relaxed);
        }
    }

    /// Cache counters in Prometheus text format, zero series omitted.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(
            "# HELP ferrum_cache_events_total Cache activity by outcome.\n# TYPE ferrum_cache_events_total counter\n",
        );
        let series: [(&str, &AtomicU64); 6] = [
            ("hit", &self.stats.hits),
            ("miss", &self.stats.misses),
            ("revalidated", &self.stats.revalidated),
            ("stored", &self.stats.stored),
            ("evicted", &self.stats.evicted),
            ("invalidated", &self.stats.invalidated),
        ];
        for (label, counter) in series {
            let v = counter.load(Ordering::Relaxed);
            if v > 0 {
                out.push_str(&format!(
                    "ferrum_cache_events_total{{result=\"{label}\"}} {v}\n"
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Version;

    fn get(target: &str, headers: Vec<(&str, &str)>) -> RequestHead {
        RequestHead {
            method: "GET".into(),
            target: target.into(),
            version: Version::Http11,
            headers: headers
                .into_iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn entry(body: &[u8], ttl_secs: u64) -> Entry {
        Entry {
            status: 200,
            reason: "OK".into(),
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: body.to_vec().into(),
            stored_at: Instant::now(),
            ttl: Duration::from_secs(ttl_secs),
            etag: None,
            last_modified: None,
            vary_names: Vec::new(),
            last_used: Instant::now(),
        }
    }

    fn cache() -> Cache {
        Cache::new(DEFAULT_MAX_BYTES, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_BODY)
    }

    fn route(index: usize) -> RouteId {
        RouteId { table: 0, index }
    }

    fn ki(index: usize, req: &RequestHead, host: &str) -> KeyInput {
        KeyInput::from_request(route(index), req, host)
    }

    #[test]
    fn miss_then_hit_roundtrip() {
        let c = cache();
        let req = get("/a", vec![]);
        assert!(matches!(c.lookup(&ki(0, &req, "h")), Lookup::Miss));
        let key = Key::build(&ki(0, &req, "h"), &[]);
        c.store(key, entry(b"hello", 60));
        match c.lookup(&ki(0, &req, "h")) {
            Lookup::Hit(r) => {
                assert_eq!(&*r.body, b"hello");
                assert_eq!(r.status, 200);
            }
            _ => panic!("expected hit"),
        }
        assert_eq!(c.stats.hits.load(Ordering::Relaxed), 1);
        assert_eq!(c.stats.misses.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn routes_do_not_share_entries() {
        let c = cache();
        let req = get("/a", vec![]);
        c.store(Key::build(&ki(0, &req, "h"), &[]), entry(b"route0", 60));
        assert!(matches!(c.lookup(&ki(1, &req, "h")), Lookup::Miss));
    }

    #[test]
    fn hosts_do_not_share_entries_and_host_is_case_insensitive() {
        let c = cache();
        let req = get("/a", vec![]);
        c.store(
            Key::build(&ki(0, &req, "example.com"), &[]),
            entry(b"x", 60),
        );
        assert!(matches!(c.lookup(&ki(0, &req, "other.com")), Lookup::Miss));
        assert!(matches!(
            c.lookup(&ki(0, &req, "EXAMPLE.com")),
            Lookup::Hit(_)
        ));
    }

    #[test]
    fn expired_without_validator_is_miss() {
        let c = cache();
        let req = get("/a", vec![]);
        let mut e = entry(b"old", 0); // ttl 0 = instantly stale
        e.stored_at = Instant::now() - Duration::from_secs(10);
        c.store(Key::build(&ki(0, &req, "h"), &[]), e);
        assert!(matches!(c.lookup(&ki(0, &req, "h")), Lookup::Miss));
    }

    #[test]
    fn expired_with_validator_is_stale_and_restamp_revives() {
        let c = cache();
        let req = get("/a", vec![]);
        let mut e = entry(b"old", 1);
        e.etag = Some("\"v1\"".into());
        e.stored_at = Instant::now() - Duration::from_secs(10);
        c.store(Key::build(&ki(0, &req, "h"), &[]), e);
        let stale_key = match c.lookup(&ki(0, &req, "h")) {
            Lookup::Stale { key, etag, .. } => {
                assert_eq!(etag.as_deref(), Some("\"v1\""));
                key
            }
            _ => panic!("expected stale"),
        };
        let revived = c.restamp(&stale_key, Duration::from_secs(60)).unwrap();
        assert_eq!(&*revived.body, b"old");
        assert!(matches!(c.lookup(&ki(0, &req, "h")), Lookup::Hit(_)));
        assert_eq!(c.stats.revalidated.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn vary_stores_separate_variants() {
        let c = cache();
        let req_gzip = get("/a", vec![("Accept-Encoding", "gzip")]);
        let req_plain = get("/a", vec![]);
        let names = vec!["accept-encoding".to_string()];
        let mut e1 = entry(b"gzip-body", 60);
        e1.vary_names = names.clone();
        c.store(Key::build(&ki(0, &req_gzip, "h"), &names), e1);

        assert!(matches!(c.lookup(&ki(0, &req_plain, "h")), Lookup::Miss));

        let mut e2 = entry(b"plain-body", 60);
        e2.vary_names = names.clone();
        c.store(Key::build(&ki(0, &req_plain, "h"), &names), e2);

        match c.lookup(&ki(0, &req_gzip, "h")) {
            Lookup::Hit(r) => assert_eq!(&*r.body, b"gzip-body"),
            _ => panic!(),
        }
        match c.lookup(&ki(0, &req_plain, "h")) {
            Lookup::Hit(r) => assert_eq!(&*r.body, b"plain-body"),
            _ => panic!(),
        }
    }

    #[test]
    fn lru_evicts_oldest_within_bounds() {
        // 400 B and 2 entries per shard, so 41 stores must evict somewhere.
        let c = Cache::new(16 * 400, 16 * 2, DEFAULT_MAX_BODY);
        let req = get("/same", vec![]);
        for i in 0..41 {
            let key = Key::build(&ki(0, &req, &format!("h{i}")), &[]);
            c.store(key, entry(b"b", 60));
        }
        assert!(c.stats.evicted.load(Ordering::Relaxed) > 0);
        let total: usize = (0..SHARDS)
            .map(|i| c.shards[i].lock().unwrap().map.len())
            .sum();
        assert!(total <= 16 * 2);
    }

    #[test]
    fn oversized_body_is_not_stored() {
        let c = Cache::new(DEFAULT_MAX_BYTES, DEFAULT_MAX_ENTRIES, 4);
        let req = get("/big", vec![]);
        c.store(
            Key::build(&ki(0, &req, "h"), &[]),
            entry(b"way too big", 60),
        );
        assert!(matches!(c.lookup(&ki(0, &req, "h")), Lookup::Miss));
        // `stored` counts entries kept, not entries offered.
        assert_eq!(c.stats.stored.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn invalidate_removes_all_variants() {
        let c = cache();
        let names = vec!["accept-encoding".to_string()];
        let req_gzip = get("/a", vec![("Accept-Encoding", "gzip")]);
        let req_plain = get("/a", vec![]);
        let mut e1 = entry(b"g", 60);
        e1.vary_names = names.clone();
        let mut e2 = entry(b"p", 60);
        e2.vary_names = names.clone();
        c.store(Key::build(&ki(0, &req_gzip, "h"), &names), e1);
        c.store(Key::build(&ki(0, &req_plain, "h"), &names), e2);
        c.invalidate(route(0), "h", "/a");
        assert!(matches!(c.lookup(&ki(0, &req_gzip, "h")), Lookup::Miss));
        assert!(matches!(c.lookup(&ki(0, &req_plain, "h")), Lookup::Miss));
        assert!(c.stats.invalidated.load(Ordering::Relaxed) >= 2);
    }

    #[test]
    fn concurrent_hammer_loses_nothing_and_stays_bounded() {
        let c = Arc::new(Cache::new(16 * 4096, 16 * 8, DEFAULT_MAX_BODY));
        let mut handles = Vec::new();
        for t in 0..8 {
            let c = Arc::clone(&c);
            handles.push(std::thread::spawn(move || {
                for i in 0..2000 {
                    let req = get(&format!("/{}", i % 32), vec![]);
                    let host = format!("t{t}");
                    if let Lookup::Miss = c.lookup(&ki(0, &req, &host)) {
                        c.store(Key::build(&ki(0, &req, &host), &[]), entry(b"x", 60));
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let total: usize = (0..SHARDS)
            .map(|i| c.shards[i].lock().unwrap().map.len())
            .sum();
        assert!(total <= 16 * 8);
    }
}
