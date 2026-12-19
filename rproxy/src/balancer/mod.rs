//! Load balancing: pick a server from an upstream pool.
//!
//! `Upstream::pick` returns a `Lease`. Its `Drop` releases the in-flight count and
//! reports the outcome to the breaker on every exit path, so load-aware algorithms
//! never see a leaked count.

mod breaker;

pub use breaker::{Breaker, BreakerState, HealthConfig};

use std::cell::Cell;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use crate::conn::Conn;

/// Idle backend connections kept per server.
pub const POOL_MAX_IDLE: usize = 4;

/// How long an idle connection is trusted. Checked lazily on take; there is no sweeper.
pub const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Virtual nodes per server on the consistent-hash ring (the common Ketama value).
const VNODES_PER_SERVER: usize = 160;

/// EWMA weight of a new sample: alpha = 1/5.
const EWMA_ALPHA_NUM: u64 = 1;
const EWMA_ALPHA_DEN: u64 = 5;

/// Process-wide pool bounds from the CLI.
#[derive(Clone, Copy)]
pub struct PoolConfig {
    pub max_idle: usize,
    pub idle_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> PoolConfig {
        PoolConfig {
            max_idle: POOL_MAX_IDLE,
            idle_timeout: POOL_IDLE_TIMEOUT,
        }
    }
}

/// An idle connection. Keeping the whole `Conn` reuses its read buffer too.
struct PooledConn {
    conn: Conn<TcpStream>,
    idle_since: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    RoundRobin,
    /// Round robin over a list expanded by weight (5:1 gives five of A per B).
    WeightedRoundRobin,
    Random,
    /// Fewest in-flight requests.
    LeastConnections,
    /// Lowest response-time average.
    LeastResponseTime,
    /// `hash(client_ip) % n`: affinity that breaks when `n` changes.
    IpHash,
    /// Hash ring: affinity that survives adding or removing servers.
    ConsistentHash,
}

impl Algorithm {
    /// The CLI tag, also used in log lines.
    pub fn tag(self) -> &'static str {
        match self {
            Algorithm::RoundRobin => "rr",
            Algorithm::WeightedRoundRobin => "wrr",
            Algorithm::Random => "rand",
            Algorithm::LeastConnections => "lc",
            Algorithm::LeastResponseTime => "lrt",
            Algorithm::IpHash => "iphash",
            Algorithm::ConsistentHash => "chash",
        }
    }

    fn from_tag(tag: &str) -> Option<Algorithm> {
        Some(match tag {
            "rr" => Algorithm::RoundRobin,
            "wrr" => Algorithm::WeightedRoundRobin,
            "rand" => Algorithm::Random,
            "lc" => Algorithm::LeastConnections,
            "lrt" => Algorithm::LeastResponseTime,
            "iphash" => Algorithm::IpHash,
            "chash" => Algorithm::ConsistentHash,
            _ => return None,
        })
    }

    fn uses_weight(self) -> bool {
        matches!(self, Algorithm::WeightedRoundRobin)
    }
}

/// One backend. The counters are Relaxed: they steer a heuristic, they guard no data.
pub struct Server {
    addr: String,
    inflight: AtomicUsize,
    /// Response-time EWMA in microseconds; 0 means untried, which sorts first.
    ewma_us: AtomicU64,
    breaker: Breaker,
    // std Mutex: only push/pop inside, never an `.await`.
    idle: Mutex<Vec<PooledConn>>,
    pool: PoolConfig,
}

impl Server {
    fn new(addr: String, health: Arc<HealthConfig>, pool: PoolConfig) -> Server {
        Server {
            addr,
            inflight: AtomicUsize::new(0),
            ewma_us: AtomicU64::new(0),
            breaker: Breaker::new(health),
            idle: Mutex::new(Vec::new()),
            pool,
        }
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    pub fn available(&self) -> bool {
        self.breaker.allows_traffic()
    }

    pub fn breaker(&self) -> &Breaker {
        &self.breaker
    }

    pub fn record_success(&self, now: Instant) -> Option<(BreakerState, BreakerState)> {
        self.breaker.record_success(now)
    }

    pub fn record_failure(&self, now: Instant) -> Option<(BreakerState, BreakerState)> {
        self.breaker.record_failure(now)
    }

    fn inflight(&self) -> usize {
        self.inflight.load(Ordering::Relaxed)
    }

    /// Fold one round-trip time into the EWMA. Floored at 1µs so it never reads as untried.
    fn record_rtt(&self, rtt: Duration) {
        let sample = (rtt.as_micros() as u64).max(1);
        let _ = self
            .ewma_us
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                Some(if old == 0 {
                    sample
                } else {
                    (old * (EWMA_ALPHA_DEN - EWMA_ALPHA_NUM) + sample * EWMA_ALPHA_NUM)
                        / EWMA_ALPHA_DEN
                })
            });
    }

    /// The most recently idled live connection; stale ones are dropped on the way.
    fn take_conn(&self) -> Option<Conn<TcpStream>> {
        let mut idle = self.idle.lock().unwrap();
        let now = Instant::now();
        while let Some(pc) = idle.pop() {
            if now.saturating_duration_since(pc.idle_since) < self.pool.idle_timeout {
                return Some(pc.conn);
            }
        }
        None
    }

    /// Keep a connection for reuse. When the pool is full the new one is closed instead.
    fn return_conn(&self, conn: Conn<TcpStream>) {
        let mut idle = self.idle.lock().unwrap();
        if idle.len() < self.pool.max_idle {
            idle.push(PooledConn {
                conn,
                idle_since: Instant::now(),
            });
        }
    }
}

/// A named pool plus its algorithm. Shared read-only; only atomics change, so `pick` needs no lock.
pub struct Upstream {
    name: String,
    algorithm: Algorithm,
    servers: Vec<Server>,
    /// Round-robin counter; wraps at `usize::MAX`.
    cursor: AtomicUsize,
    /// Weighted RR only: server indices repeated by weight, e.g. 5:1 -> `[0,0,0,0,0,1]`.
    wrr_index: Vec<usize>,
    /// Consistent hash only: `(hash, server_index)` sorted by hash.
    ring: Vec<(u64, usize)>,
    health: Arc<HealthConfig>,
}

impl Upstream {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Banner summary, e.g. `[lc] 127.0.0.1:9001, 127.0.0.1:9002`.
    pub fn describe(&self) -> String {
        let addrs: Vec<&str> = self.servers.iter().map(Server::addr).collect();
        format!("[{}] {}", self.algorithm.tag(), addrs.join(", "))
    }

    pub fn health(&self) -> &Arc<HealthConfig> {
        &self.health
    }

    pub fn servers_slice(&self) -> &[Server] {
        &self.servers
    }

    /// Build a pool from `(addr, weight)` pairs, precomputing the WRR list and the hash ring.
    fn build(
        name: String,
        algorithm: Algorithm,
        servers: Vec<(String, u32)>,
        health: Arc<HealthConfig>,
        pool: PoolConfig,
    ) -> Upstream {
        let wrr_index = if algorithm.uses_weight() {
            servers
                .iter()
                .enumerate()
                .flat_map(|(i, (_, weight))| std::iter::repeat_n(i, *weight as usize))
                .collect()
        } else {
            Vec::new()
        };

        let ring = if algorithm == Algorithm::ConsistentHash {
            let mut ring = Vec::with_capacity(servers.len() * VNODES_PER_SERVER);
            for (i, (addr, _)) in servers.iter().enumerate() {
                // "addr#vnode" scatters each server around the ring instead of one arc.
                for v in 0..VNODES_PER_SERVER {
                    ring.push((fnv1a(format!("{addr}#{v}").as_bytes()), i));
                }
            }
            ring.sort_unstable_by_key(|&(h, _)| h);
            ring
        } else {
            Vec::new()
        };

        let servers = servers
            .into_iter()
            .map(|(addr, _)| Server::new(addr, Arc::clone(&health), pool))
            .collect();
        Upstream {
            name,
            algorithm,
            servers,
            cursor: AtomicUsize::new(0),
            wrr_index,
            ring,
            health,
        }
    }

    #[cfg(test)]
    pub fn for_test(
        name: &str,
        algorithm: Algorithm,
        addrs: &[&str],
        health: Arc<HealthConfig>,
    ) -> Upstream {
        let servers = addrs.iter().map(|a| (a.to_string(), 1)).collect();
        Upstream::build(
            name.to_string(),
            algorithm,
            servers,
            health,
            PoolConfig::default(),
        )
    }

    /// The chosen server index, or `None` if no server is available.
    fn select(&self, client_ip: IpAddr) -> Option<usize> {
        let n = self.servers.len();
        if n == 0 {
            return None;
        }
        match self.algorithm {
            Algorithm::RoundRobin => {
                let start = self.cursor.fetch_add(1, Ordering::Relaxed) % n;
                self.first_available_from(start)
            }
            Algorithm::WeightedRoundRobin => {
                // Bursty (AAAAAB for 5:1), unlike nginx's smooth WRR; simple and correct on average.
                let slot = self.cursor.fetch_add(1, Ordering::Relaxed) % self.wrr_index.len();
                self.first_available_from(self.wrr_index[slot])
            }
            Algorithm::Random => {
                let start = (next_random() % n as u64) as usize;
                self.first_available_from(start)
            }
            // Two concurrent picks may choose the same server; that costs one request, a lock would cost all.
            Algorithm::LeastConnections => self.min_available_by(|s| s.inflight() as u64),
            Algorithm::LeastResponseTime => {
                self.min_available_by(|s| s.ewma_us.load(Ordering::Relaxed))
            }
            Algorithm::IpHash => {
                let start = (hash_ip(client_ip) % n as u64) as usize;
                self.first_available_from(start)
            }
            Algorithm::ConsistentHash => self.ring_lookup(hash_ip(client_ip)),
        }
    }

    /// First available server at or after `start`, wrapping.
    fn first_available_from(&self, start: usize) -> Option<usize> {
        let n = self.servers.len();
        (0..n)
            .map(|k| (start + k) % n)
            .find(|&i| self.servers[i].available())
    }

    /// Available server with the lowest key; ties go to the lower index.
    fn min_available_by(&self, key: impl Fn(&Server) -> u64) -> Option<usize> {
        self.servers
            .iter()
            .enumerate()
            .filter(|(_, s)| s.available())
            .min_by_key(|(_, s)| key(s))
            .map(|(i, _)| i)
    }

    /// Walk the ring clockwise from `h` to the first available server.
    fn ring_lookup(&self, h: u64) -> Option<usize> {
        let start = self.ring.partition_point(|&(vnode, _)| vnode < h);
        (0..self.ring.len())
            .map(|k| self.ring[(start + k) % self.ring.len()].1)
            .find(|&s| self.servers[s].available())
    }

    /// Lease a server for this request, or `None` if none is available.
    pub fn pick(&self, client_ip: IpAddr) -> Option<Lease<'_>> {
        let idx = self.select(client_ip)?;
        Some(Lease::new(&self.servers[idx]))
    }
}

/// Holding a lease counts as one in-flight request on its server.
pub struct Lease<'a> {
    server: &'a Server,
    started: Instant,
    /// Set once the exchange really happened. A failed connect must not record a tiny RTT,
    /// or least-response-time would prefer dead servers.
    served: bool,
    /// For the breaker. `None` (e.g. a cancelled task) reports nothing.
    outcome: Option<bool>,
}

impl<'a> Lease<'a> {
    fn new(server: &'a Server) -> Lease<'a> {
        server.inflight.fetch_add(1, Ordering::Relaxed);
        Lease {
            server,
            started: Instant::now(),
            served: false,
            outcome: None,
        }
    }

    pub fn addr(&self) -> &str {
        self.server.addr()
    }

    pub fn inflight(&self) -> usize {
        self.server.inflight()
    }

    pub fn mark_served(&mut self) {
        self.served = true;
    }

    /// A 4xx is a success: the backend is fine, the request was not.
    pub fn mark_success(&mut self) {
        self.outcome = Some(true);
    }

    pub fn mark_failure(&mut self) {
        self.outcome = Some(false);
    }

    pub fn take_conn(&self) -> Option<Conn<TcpStream>> {
        self.server.take_conn()
    }

    /// The caller has already decided the connection is poolable.
    pub fn return_conn(&self, conn: Conn<TcpStream>) {
        self.server.return_conn(conn)
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.server.inflight.fetch_sub(1, Ordering::Relaxed);
        if self.served {
            self.server.record_rtt(self.started.elapsed());
        }
        match self.outcome {
            Some(true) => {
                self.server.record_success(Instant::now());
            }
            Some(false) => {
                if let Some((from, to)) = self.server.record_failure(Instant::now()) {
                    crate::info!(
                        "health: {} {from:?}->{to:?} (passive, cooldown {:?})",
                        self.server.addr(),
                        self.server.breaker().cooldown()
                    );
                }
            }
            None => {}
        }
    }
}

/// FNV-1a 64-bit. Not `DefaultHasher`: its output may change between Rust versions,
/// which would silently remap every client.
fn fnv1a(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// Hash the raw octets, so `::1` and `0:0:…:1` land on the same server.
fn hash_ip(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(a) => fnv1a(&a.octets()),
        IpAddr::V6(a) => fnv1a(&a.octets()),
    }
}

/// Clock baseline for breaker timestamps and PRNG seeds.
static PROCESS_START: LazyLock<Instant> = LazyLock::new(Instant::now);
static SEED_COUNTER: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// xorshift64 state per worker thread. Must never be 0, or it stays 0.
    static RNG: Cell<u64> = Cell::new({
        let n = SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
        let t = PROCESS_START.elapsed().as_nanos() as u64;
        let seed = t ^ n.wrapping_mul(0x9E3779B97F4A7C15); // golden-ratio mix
        if seed == 0 { 0xDEAD_BEEF_CAFE_F00D } else { seed }
    });
}

/// One xorshift64 step. Fast, not cryptographic.
fn next_random() -> u64 {
    RNG.with(|cell| {
        let mut x = cell.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        cell.set(x);
        x
    })
}

/// Parse `addr[*weight]`. The address shape is checked here; it is resolved at connect time.
fn parse_server(
    token: &str,
    algorithm: Algorithm,
    err: &impl Fn(&str) -> io::Error,
) -> io::Result<(String, u32)> {
    let (addr, weight) = match token.rsplit_once('*') {
        Some((addr, w)) => {
            let weight: u32 = w.parse().map_err(|_| err(&format!("bad weight {w:?}")))?;
            if weight == 0 {
                return Err(err("weight must be >= 1"));
            }
            if !algorithm.uses_weight() {
                // Harmless, so a warning rather than a startup failure.
                crate::warn!(
                    "weight on {addr:?} ignored (algorithm {} is not weighted)",
                    algorithm.tag()
                );
            }
            (addr, weight)
        }
        None => (token, 1),
    };

    if !is_host_port(addr) {
        return Err(err(&format!(
            "server address must be host:port, got {addr:?}"
        )));
    }
    Ok((addr.to_string(), weight))
}

/// `host:port` with a non-empty host and port 1..=65535. Split from the right for IPv6.
pub fn is_host_port(addr: &str) -> bool {
    match addr.rsplit_once(':') {
        Some((host, port)) => !host.is_empty() && matches!(port.parse::<u16>(), Ok(p) if p >= 1),
        None => false,
    }
}

impl Upstream {
    #[cfg(test)]
    pub fn from_spec(name: &str, spec: &str) -> io::Result<Upstream> {
        Upstream::from_spec_with_health(name, spec, &HealthConfig::default(), PoolConfig::default())
    }

    /// Parse `[algo:]server[*w][,server...][;health=PATH]`. Every health setting except
    /// the path comes from `base`. A leading all-letters token is an algorithm only when
    /// the rest still has a `:`, so `localhost:9001` is a server, not a tag.
    pub fn from_spec_with_health(
        name: &str,
        spec: &str,
        base: &HealthConfig,
        pool: PoolConfig,
    ) -> io::Result<Upstream> {
        let err = |m: &str| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("upstream {name:?}: {m}"),
            )
        };

        let (servers_part, mut health) = match spec.split_once(';') {
            Some((left, rest)) => {
                let path = rest
                    .strip_prefix("health=")
                    .ok_or_else(|| err(&format!("unknown spec option {rest:?}")))?;
                if path.is_empty() {
                    return Err(err("health path cannot be empty"));
                }
                (
                    left,
                    HealthConfig {
                        path: path.to_string(),
                        ..base.clone()
                    },
                )
            }
            None => (spec, base.clone()),
        };
        if !health.path.starts_with('/') {
            health.path = format!("/{}", health.path);
        }

        let (algorithm, server_list) = match servers_part.split_once(':') {
            Some((lead, rest))
                if !lead.is_empty()
                    && lead.chars().all(|c| c.is_ascii_alphabetic())
                    && rest.contains(':') =>
            {
                let algorithm = Algorithm::from_tag(lead)
                    .ok_or_else(|| err(&format!("unknown algorithm {lead:?}")))?;
                (algorithm, rest)
            }
            _ => (Algorithm::RoundRobin, servers_part),
        };

        let servers = server_list
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| parse_server(t, algorithm, &err))
            .collect::<io::Result<Vec<_>>>()?;
        if servers.is_empty() {
            return Err(err("empty pool (no servers)"));
        }
        Ok(Upstream::build(
            name.to_string(),
            algorithm,
            servers,
            Arc::new(health),
            pool,
        ))
    }

    /// A one-server round-robin pool for a bare `host:port` target.
    pub fn single(addr: &str) -> Upstream {
        Upstream::build(
            addr.to_string(),
            Algorithm::RoundRobin,
            vec![(addr.to_string(), 1)],
            Arc::new(HealthConfig::default()),
            PoolConfig::default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn pool(algo: Algorithm, servers: &[(&str, u32)]) -> Upstream {
        let servers = servers.iter().map(|(a, w)| (a.to_string(), *w)).collect();
        Upstream::build(
            "test".to_string(),
            algo,
            servers,
            hc(),
            PoolConfig::default(),
        )
    }

    fn hc() -> Arc<HealthConfig> {
        Arc::new(HealthConfig::default())
    }

    fn server() -> Server {
        Server::new("127.0.0.1:9000".to_string(), hc(), PoolConfig::default())
    }

    const ANY: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    #[test]
    fn round_robin_cycles() {
        let up = pool(Algorithm::RoundRobin, &[("a:1", 1), ("b:1", 1), ("c:1", 1)]);
        let seq: Vec<_> = (0..4).map(|_| up.select(ANY).unwrap()).collect();
        assert_eq!(seq, vec![0, 1, 2, 0]);
    }

    #[test]
    fn weighted_round_robin_ratio() {
        let up = pool(Algorithm::WeightedRoundRobin, &[("a:1", 5), ("b:1", 1)]);
        let mut counts = [0usize; 2];
        for _ in 0..100 {
            counts[up.select(ANY).unwrap()] += 1;
        }
        assert!(counts[0] > counts[1] * 4, "counts={counts:?}");
        assert!(counts[0] < counts[1] * 6, "counts={counts:?}");
    }

    #[test]
    fn random_touches_all() {
        let up = pool(Algorithm::Random, &[("a:1", 1), ("b:1", 1), ("c:1", 1)]);
        let mut seen = [false; 3];
        for _ in 0..300 {
            seen[up.select(ANY).unwrap()] = true;
        }
        assert!(
            seen.iter().all(|&s| s),
            "some server never picked: {seen:?}"
        );
    }

    #[test]
    fn least_conn_picks_idle() {
        let up = pool(
            Algorithm::LeastConnections,
            &[("a:1", 1), ("b:1", 1), ("c:1", 1)],
        );
        let _l0a = Lease::new(&up.servers[0]);
        let _l0b = Lease::new(&up.servers[0]);
        let _l1 = Lease::new(&up.servers[1]);
        assert_eq!(up.select(ANY), Some(2));
    }

    #[test]
    fn least_conn_rebalances_after_drop() {
        let up = pool(Algorithm::LeastConnections, &[("a:1", 1), ("b:1", 1)]);
        {
            let _held = Lease::new(&up.servers[0]);
            assert_eq!(up.select(ANY), Some(1)); // 0 is busy
        }
        assert_eq!(up.select(ANY), Some(0));
    }

    #[test]
    fn lease_releases_on_every_path() {
        let up = pool(Algorithm::LeastConnections, &[("a:1", 1)]);

        {
            let l = up.pick(ANY).unwrap();
            assert_eq!(l.inflight(), 1);
        }
        assert_eq!(up.servers[0].inflight(), 0);

        fn bails(up: &Upstream) -> Result<(), ()> {
            let _lease = up.pick(ANY).ok_or(())?;
            Err(()) // early return with the lease still in scope
        }
        let _ = bails(&up);
        assert_eq!(up.servers[0].inflight(), 0, "lease leaked on early return");
    }

    #[test]
    fn least_response_time_prefers_faster_and_untried() {
        let up = pool(
            Algorithm::LeastResponseTime,
            &[("a:1", 1), ("b:1", 1), ("c:1", 1)],
        );
        up.servers[0].record_rtt(Duration::from_millis(50));
        up.servers[1].record_rtt(Duration::from_millis(5));
        assert_eq!(up.select(ANY), Some(2));

        up.servers[2].record_rtt(Duration::from_millis(20));
        assert_eq!(up.select(ANY), Some(1));
    }

    #[test]
    fn ip_hash_stable() {
        let up = pool(Algorithm::IpHash, &[("a:1", 1), ("b:1", 1), ("c:1", 1)]);
        let client = ip(203, 0, 113, 7);
        let first = up.select(client).unwrap();
        for _ in 0..50 {
            assert_eq!(up.select(client), Some(first));
        }
    }

    #[test]
    fn ip_hash_spreads() {
        let up = pool(Algorithm::IpHash, &[("a:1", 1), ("b:1", 1), ("c:1", 1)]);
        let mut seen = [false; 3];
        for i in 0..255u8 {
            seen[up.select(ip(10, 0, 0, i)).unwrap()] = true;
        }
        assert!(
            seen.iter().all(|&s| s),
            "IP hash left a server unused: {seen:?}"
        );
    }

    #[test]
    fn consistent_hash_stable() {
        let up = pool(
            Algorithm::ConsistentHash,
            &[("a:1", 1), ("b:1", 1), ("c:1", 1)],
        );
        let client = ip(198, 51, 100, 23);
        let first = up.select(client).unwrap();
        for _ in 0..50 {
            assert_eq!(up.select(client), Some(first));
        }
    }

    #[test]
    fn consistent_hash_beats_modulo_under_removal() {
        const KEYS: u32 = 10_000;
        let four = [("s0:1", 1), ("s1:1", 1), ("s2:1", 1), ("s3:1", 1)];
        let three = [("s0:1", 1), ("s1:1", 1), ("s2:1", 1)]; // dropped s3

        let retained = |algo: Algorithm| -> f64 {
            let before = pool(algo, &four);
            let after = pool(algo, &three);
            let mut kept = 0u32;
            for i in 0..KEYS {
                let client = IpAddr::V4(Ipv4Addr::from(i.wrapping_mul(2_654_435_761)));
                let b = before.servers[before.select(client).unwrap()].addr();
                let a = after.servers[after.select(client).unwrap()].addr();
                if a == b {
                    kept += 1;
                }
            }
            kept as f64 / KEYS as f64
        };

        let chash = retained(Algorithm::ConsistentHash);
        let iphash = retained(Algorithm::IpHash);
        assert!(chash >= 0.70, "consistent hash retained only {chash:.3}");
        assert!(
            iphash < 0.40,
            "ip hash retained {iphash:.3} — too stable to be modulo"
        );
    }

    #[test]
    fn spec_parser_shapes() {
        assert_eq!(
            Upstream::from_spec("x", "127.0.0.1:9001")
                .unwrap()
                .algorithm,
            Algorithm::RoundRobin // no tag -> default
        );
        assert_eq!(
            Upstream::from_spec("x", "localhost:9001")
                .unwrap()
                .algorithm,
            Algorithm::RoundRobin // alpha host, but remainder has no ':' -> not a tag
        );
        for (tag, algo) in [
            ("rr", Algorithm::RoundRobin),
            ("wrr", Algorithm::WeightedRoundRobin),
            ("rand", Algorithm::Random),
            ("lc", Algorithm::LeastConnections),
            ("lrt", Algorithm::LeastResponseTime),
            ("iphash", Algorithm::IpHash),
            ("chash", Algorithm::ConsistentHash),
        ] {
            let spec = format!("{tag}:127.0.0.1:9001,127.0.0.1:9002");
            let up = Upstream::from_spec("x", &spec).unwrap();
            assert_eq!(up.algorithm, algo, "tag {tag}");
            assert_eq!(up.servers.len(), 2);
        }
        let up = Upstream::from_spec("x", "wrr: 10.0.0.1:80*3 , 10.0.0.2:80*1 ").unwrap();
        assert_eq!(up.wrr_index.len(), 4); // 3 + 1
        let up = Upstream::from_spec("x", "chash:node1:6379,node2:6379").unwrap();
        assert_eq!(up.servers.len(), 2);
        assert_eq!(up.ring.len(), 2 * VNODES_PER_SERVER);
    }

    #[test]
    fn spec_parser_errors() {
        assert!(Upstream::from_spec("x", "").is_err()); // empty pool
        assert!(Upstream::from_spec("x", "rr:").is_err()); // tag but no servers
        assert!(Upstream::from_spec("x", "127.0.0.1").is_err()); // no port
        assert!(Upstream::from_spec("x", "host:0").is_err()); // port 0
        assert!(Upstream::from_spec("x", "bogus:127.0.0.1:9001").is_err()); // unknown algo
        assert!(Upstream::from_spec("x", "wrr:127.0.0.1:9001*0").is_err()); // zero weight
    }

    #[test]
    fn weight_on_non_weighted_is_accepted() {
        let up = Upstream::from_spec("x", "rr:127.0.0.1:9001*5,127.0.0.1:9002").unwrap();
        assert_eq!(up.servers.len(), 2);
        assert!(up.wrr_index.is_empty()); // weight ignored, no expansion
    }

    #[test]
    fn single_server_pool() {
        let up = Upstream::single("127.0.0.1:9000");
        assert_eq!(up.select(ANY), Some(0));
        assert_eq!(up.servers[0].addr(), "127.0.0.1:9000");
    }

    #[test]
    fn server_available_follows_breaker() {
        let up = pool(Algorithm::RoundRobin, &[("a:1", 1)]);
        let s = &up.servers_slice()[0];
        assert!(s.available(), "a fresh server must serve traffic");
        let t0 = Instant::now();
        for _ in 0..3 {
            s.record_failure(t0);
        }
        assert!(
            !s.available(),
            "a tripped server must be excluded from selection"
        );
    }

    #[test]
    fn lease_failure_feeds_breaker() {
        let up = pool(Algorithm::RoundRobin, &[("a:1", 1)]);
        let s = &up.servers_slice()[0];
        for _ in 0..3 {
            let mut l = up.pick(ANY).unwrap();
            l.mark_failure();
        } // each drop reports one failure
        assert!(!s.available(), "3 failed requests must trip the breaker");
    }

    #[test]
    fn served_then_failed_lease_trips_breaker() {
        let up = pool(Algorithm::RoundRobin, &[("a:1", 1)]);
        let s = &up.servers_slice()[0];
        for _ in 0..3 {
            let mut l = up.pick(ANY).unwrap();
            l.mark_served(); // exchange underway (arms RTT)
            l.mark_failure(); // pessimistic default; no later mark_success()
        } // each drop reports one failure to the breaker
        assert!(
            !s.available(),
            "a served-then-failed exchange must indict the backend and trip after threshold"
        );
        assert_eq!(s.breaker().state(), BreakerState::Open);
    }

    #[test]
    fn lease_success_feeds_breaker() {
        let up = pool(Algorithm::RoundRobin, &[("a:1", 1)]);
        let s = &up.servers_slice()[0];
        {
            let mut l = up.pick(ANY).unwrap();
            l.mark_failure();
        }
        {
            let mut l = up.pick(ANY).unwrap();
            l.mark_failure();
        }
        {
            let mut l = up.pick(ANY).unwrap();
            l.mark_success(); // resets the run
        }
        {
            let mut l = up.pick(ANY).unwrap();
            l.mark_failure();
        }
        assert!(s.available(), "run was reset, so this must not trip");
    }

    #[test]
    fn unmarked_lease_does_not_touch_breaker() {
        let up = pool(Algorithm::RoundRobin, &[("a:1", 1)]);
        let s = &up.servers_slice()[0];
        for _ in 0..10 {
            let _l = up.pick(ANY).unwrap(); // no mark_* call
        }
        assert!(s.available(), "unjudged requests must not trip the breaker");
        assert_eq!(s.inflight(), 0, "inflight must still be released");
    }

    #[test]
    fn spec_parses_health_path() {
        let up =
            Upstream::from_spec("x", "lc:127.0.0.1:9001,127.0.0.1:9002;health=/healthz").unwrap();
        assert_eq!(up.health().path, "/healthz");
        assert_eq!(up.algorithm, Algorithm::LeastConnections);
        assert_eq!(up.servers_slice().len(), 2, "servers must still parse");
    }

    #[test]
    fn spec_health_path_defaults() {
        let up = Upstream::from_spec("x", "127.0.0.1:9001").unwrap();
        assert_eq!(up.health().path, "/health");
    }

    #[test]
    fn spec_inherits_global_health_config() {
        let base = HealthConfig {
            fail_threshold: 7,
            ..HealthConfig::default()
        };
        let up = Upstream::from_spec_with_health(
            "x",
            "127.0.0.1:9001;health=/hz",
            &base,
            PoolConfig::default(),
        )
        .unwrap();
        assert_eq!(up.health().fail_threshold, 7, "global tunables inherited");
        assert_eq!(up.health().path, "/hz", "per-upstream path still overrides");
    }

    #[test]
    fn spec_rejects_bad_health_suffix() {
        assert!(Upstream::from_spec("x", "127.0.0.1:9001;bogus=/x").is_err());
        assert!(Upstream::from_spec("x", "127.0.0.1:9001;health=").is_err());
    }

    async fn tcp_conn_pair() -> (Conn<TcpStream>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = TcpStream::connect(addr);
        let (accepted, connected) =
            tokio::join!(async { listener.accept().await.unwrap().0 }, async {
                connect.await.unwrap()
            });
        (Conn::new(connected), accepted)
    }

    #[tokio::test]
    async fn take_conn_on_empty_pool_returns_none() {
        let srv = server();
        assert!(srv.take_conn().is_none());
    }

    #[tokio::test]
    async fn return_then_take_round_trips() {
        let srv = server();
        let (conn, _peer) = tcp_conn_pair().await;
        srv.return_conn(conn);
        assert!(srv.take_conn().is_some());
        assert!(
            srv.take_conn().is_none(),
            "pool is empty after the one entry was taken"
        );
    }

    #[tokio::test]
    async fn idle_timeout_discards_stale_then_returns_live() {
        let srv = server();
        let (fresh_conn, _p1) = tcp_conn_pair().await;
        let (stale_conn, _p2) = tcp_conn_pair().await;
        srv.return_conn(fresh_conn);
        srv.return_conn(stale_conn);
        // Backdate the top entry, so one take must skip it and return the live one below.
        srv.idle.lock().unwrap()[1].idle_since = Instant::now() - Duration::from_secs(120);
        assert!(srv.take_conn().is_some());
        assert!(srv.idle.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn return_past_cap_drops_new_keeps_existing_count() {
        let srv = server();
        let mut peers = Vec::new();
        for _ in 0..POOL_MAX_IDLE {
            let (conn, peer) = tcp_conn_pair().await;
            srv.return_conn(conn);
            peers.push(peer);
        }
        assert_eq!(srv.idle.lock().unwrap().len(), POOL_MAX_IDLE);
        let (extra_conn, _peer) = tcp_conn_pair().await;
        srv.return_conn(extra_conn);
        assert_eq!(
            srv.idle.lock().unwrap().len(),
            POOL_MAX_IDLE,
            "returning past the cap must not grow the pool"
        );
    }

    #[tokio::test]
    async fn take_conn_lifo_order() {
        let srv = server();
        let (conn_a, _pa) = tcp_conn_pair().await;
        let (conn_b, _pb) = tcp_conn_pair().await;
        srv.return_conn(conn_a);
        srv.return_conn(conn_b);
        assert!(srv.take_conn().is_some());
        assert!(srv.take_conn().is_some());
        assert!(
            srv.take_conn().is_none(),
            "only two entries were ever in the pool"
        );
    }

    #[tokio::test]
    async fn lease_take_and_return_conn_delegates_to_server() {
        let up = pool(Algorithm::RoundRobin, &[("127.0.0.1:9000", 1)]);
        let lease = up.pick(ip(127, 0, 0, 1)).unwrap();
        assert!(
            lease.take_conn().is_none(),
            "fresh server has an empty pool"
        );
        let (conn, _peer) = tcp_conn_pair().await;
        lease.return_conn(conn);
        assert!(lease.take_conn().is_some());
    }

    #[tokio::test]
    async fn server_respects_configured_pool_bounds() {
        let cfg = PoolConfig {
            max_idle: 1,
            idle_timeout: Duration::from_secs(60),
        };
        let srv = Server::new("127.0.0.1:9000".to_string(), hc(), cfg);
        let (c1, _p1) = tcp_conn_pair().await;
        let (c2, _p2) = tcp_conn_pair().await;
        srv.return_conn(c1);
        srv.return_conn(c2); // max_idle = 1, so this one is dropped
        assert_eq!(srv.idle.lock().unwrap().len(), 1);
    }
}
