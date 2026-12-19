//! Front-door defenses: connection limits, CIDR allow/deny lists and request size limits.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Global connection ceiling. On by default: an unbounded listener is a memory-exhaustion primitive.
pub const DEFAULT_MAX_CONNS: usize = 10_000;

/// Per-source-IP cap, the limit that stops slowloris. Browsers open about 6 per host.
pub const DEFAULT_MAX_CONNS_PER_IP: usize = 64;

/// Request body cap (global, `--max-body`).
pub const DEFAULT_MAX_BODY: u64 = 10 * 1024 * 1024;

/// Header count cap. The head byte cap still fits thousands of tiny headers.
pub const DEFAULT_MAX_HEADERS: usize = 100;

/// Global and per-IP connection counts, checked in the accept loop before any spawn.
/// Over-limit connections are dropped without a response: answering would spend work on them.
pub struct ConnLimiter {
    max_total: usize,
    max_per_ip: usize,
    total: AtomicUsize,
    // One unsharded std Mutex: locked only on accept and close, never across an `.await`.
    per_ip: Mutex<HashMap<IpAddr, usize>>,
}

/// Which ceiling refused a connection. They call for different operator responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    GlobalLimit,
    PerIpLimit,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::GlobalLimit => write!(f, "global connection limit"),
            Refusal::PerIpLimit => write!(f, "per-IP connection limit"),
        }
    }
}

impl ConnLimiter {
    pub fn new(max_total: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(ConnLimiter {
            max_total,
            max_per_ip,
            total: AtomicUsize::new(0),
            per_ip: Mutex::new(HashMap::new()),
        })
    }

    /// Admit one connection from `ip`. The guard releases both counts when dropped.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Result<ConnGuard, Refusal> {
        // One atomic claim-if-under-limit; a load then add would let two accepts overshoot.
        let claimed = self
            .total
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max_total).then_some(n + 1)
            });
        if claimed.is_err() {
            return Err(Refusal::GlobalLimit);
        }

        let mut map = self.per_ip.lock().expect("conn limiter mutex poisoned");
        let slot = map.entry(ip).or_insert(0);
        if *slot >= self.max_per_ip {
            drop(map);
            // Give back the global claim, or refusals would leak the ceiling away.
            self.total.fetch_sub(1, Ordering::AcqRel);
            return Err(Refusal::PerIpLimit);
        }
        *slot += 1;
        drop(map);

        Ok(ConnGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }

    pub fn in_flight(&self) -> usize {
        self.total.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn in_flight_for(&self, ip: IpAddr) -> usize {
        self.per_ip.lock().unwrap().get(&ip).copied().unwrap_or(0)
    }

    /// Only `ConnGuard::drop` calls this, so a count can only fall after it rose.
    fn release(&self, ip: IpAddr) {
        self.total.fetch_sub(1, Ordering::AcqRel);
        let mut map = self.per_ip.lock().expect("conn limiter mutex poisoned");
        match map.get_mut(&ip) {
            Some(n) if *n > 1 => *n -= 1,
            // Remove at zero, or every address ever seen would stay in the map.
            Some(_) => {
                map.remove(&ip);
            }
            None => debug_assert!(false, "released an untracked ip {ip}"),
        }
    }
}

/// One admitted connection. Moved into the connection task, so every exit path releases it.
pub struct ConnGuard {
    limiter: Arc<ConnLimiter>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.limiter.release(self.ip);
    }
}

// Hand-written so formatting a guard never dumps the limiter's map.
impl std::fmt::Debug for ConnGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ConnGuard({})", self.ip)
    }
}

/// One CIDR block, e.g. `10.0.0.0/8`, `192.168.1.5`, `2001:db8::/32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    /// Already masked, so two spellings of one block compare equal.
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    /// Parse `ADDR[/BITS]`. A bare address is a single host (/32 or /128).
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr_str, bits_str) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: IpAddr = addr_str
            .trim()
            .parse()
            .map_err(|_| format!("bad IP address {addr_str:?} in CIDR {s:?}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits_str {
            None => max,
            Some(b) => {
                let n: u8 = b
                    .trim()
                    .parse()
                    .map_err(|_| format!("bad prefix length {b:?} in CIDR {s:?}"))?;
                if n > max {
                    return Err(format!(
                        "prefix /{n} too long for {} address in CIDR {s:?} (max /{max})",
                        if addr.is_ipv4() { "IPv4" } else { "IPv6" }
                    ));
                }
                n
            }
        };
        Ok(Cidr {
            net: mask(addr, bits),
            bits,
        })
    }

    /// Never matches across families; IPv4-mapped peers are handled by `normalize_peer`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                mask(ip, self.bits) == self.net
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.bits)
    }
}

/// Zero every bit after the prefix.
fn mask(ip: IpAddr, bits: u8) -> IpAddr {
    // /0 has its own arm: shifting by the full width panics in debug builds.
    match ip {
        IpAddr::V4(v4) => {
            let m = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
        }
        IpAddr::V6(v6) => {
            let m = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & m))
        }
    }
}

/// `::ffff:a.b.c.d` (what a dual-stack listener reports) becomes `a.b.c.d`,
/// so IPv4 rules still apply.
pub fn normalize_peer(addr: SocketAddr) -> IpAddr {
    match addr.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Deny wins over allow, and a non-empty allow list denies everything else.
#[derive(Clone, Debug, Default)]
pub struct CidrList {
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
}

impl CidrList {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    pub fn push_allow(&mut self, c: Cidr) {
        self.allow.push(c);
    }

    pub fn push_deny(&mut self, c: Cidr) {
        self.deny.push(c);
    }

    /// `ip` must be the socket peer, never a client-supplied header.
    pub fn permits(&self, ip: IpAddr) -> bool {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|c| c.contains(ip))
    }

    /// Banner summary of the effective policy.
    pub fn describe(&self) -> String {
        let join = |v: &[Cidr]| v.iter().map(Cidr::to_string).collect::<Vec<_>>().join(",");
        match (self.allow.is_empty(), self.deny.is_empty()) {
            (true, true) => "none".to_string(),
            (true, false) => format!("deny {}", join(&self.deny)),
            (false, true) => format!("allow {} (default-deny)", join(&self.allow)),
            (false, false) => format!(
                "deny {} then allow {} (default-deny)",
                join(&self.deny),
                join(&self.allow)
            ),
        }
    }
}

/// Per-request size limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_body: u64,
    pub max_headers: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_body: DEFAULT_MAX_BODY,
            max_headers: DEFAULT_MAX_HEADERS,
        }
    }
}

/// `1048576`, `512k`, `10m`, `1g`. Case-insensitive; a trailing `b` is allowed (`10mb`).
pub fn parse_size(s: &str) -> Result<u64, String> {
    let lower = s.trim().to_ascii_lowercase();
    let t = lower.strip_suffix('b').unwrap_or(&lower);
    let (digits, mult) = [('k', 1u64 << 10), ('m', 1 << 20), ('g', 1 << 30)]
        .into_iter()
        .find_map(|(suffix, mult)| t.strip_suffix(suffix).map(|d| (d, mult)))
        .unwrap_or((t, 1));
    let n: u64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("bad size {s:?} (expected e.g. 10m, 512k, or a byte count)"))?;
    n.checked_mul(mult)
        .ok_or_else(|| format!("size {s:?} overflows"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn admits_up_to_the_global_cap_then_refuses() {
        let lim = ConnLimiter::new(2, 100);
        let a = ip("10.0.0.1");
        let _g1 = lim.try_acquire(a).unwrap();
        let _g2 = lim.try_acquire(a).unwrap();
        assert_eq!(lim.try_acquire(a).unwrap_err(), Refusal::GlobalLimit);
        assert_eq!(lim.in_flight(), 2);
    }

    #[test]
    fn admits_up_to_the_per_ip_cap_then_refuses() {
        let lim = ConnLimiter::new(100, 2);
        let a = ip("10.0.0.1");
        let _g1 = lim.try_acquire(a).unwrap();
        let _g2 = lim.try_acquire(a).unwrap();
        assert_eq!(lim.try_acquire(a).unwrap_err(), Refusal::PerIpLimit);
    }

    #[test]
    fn one_ip_at_its_cap_does_not_block_another_ip() {
        let lim = ConnLimiter::new(100, 1);
        let a = ip("10.0.0.1");
        let b = ip("10.0.0.2");
        let _ga = lim.try_acquire(a).unwrap();
        assert_eq!(lim.try_acquire(a).unwrap_err(), Refusal::PerIpLimit);
        let _gb = lim.try_acquire(b).unwrap();
        assert_eq!(lim.in_flight(), 2);
    }

    #[test]
    fn dropping_a_guard_releases_both_counters() {
        let lim = ConnLimiter::new(1, 1);
        let a = ip("10.0.0.1");
        {
            let _g = lim.try_acquire(a).unwrap();
            assert_eq!(lim.in_flight(), 1);
            assert_eq!(lim.in_flight_for(a), 1);
            assert!(lim.try_acquire(a).is_err());
        }
        assert_eq!(lim.in_flight(), 0);
        assert_eq!(lim.in_flight_for(a), 0);
        let _g = lim.try_acquire(a).unwrap();
    }

    #[test]
    fn per_ip_refusal_rolls_back_the_global_claim() {
        let lim = ConnLimiter::new(10, 1);
        let a = ip("10.0.0.1");
        let _g = lim.try_acquire(a).unwrap();
        for _ in 0..5 {
            assert_eq!(lim.try_acquire(a).unwrap_err(), Refusal::PerIpLimit);
        }
        assert_eq!(
            lim.in_flight(),
            1,
            "global counter leaked on the refusal path"
        );
    }

    #[test]
    fn releasing_the_last_connection_removes_the_map_entry() {
        let lim = ConnLimiter::new(100, 4);
        for i in 0..50u8 {
            let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
            let _g = lim.try_acquire(a).unwrap();
        }
        assert_eq!(lim.in_flight(), 0);
        assert_eq!(
            lim.per_ip.lock().unwrap().len(),
            0,
            "map retained dead entries"
        );
    }

    #[test]
    fn nested_guards_for_one_ip_decrement_one_at_a_time() {
        let lim = ConnLimiter::new(100, 3);
        let a = ip("10.0.0.1");
        let g1 = lim.try_acquire(a).unwrap();
        let g2 = lim.try_acquire(a).unwrap();
        assert_eq!(lim.in_flight_for(a), 2);
        drop(g2);
        assert_eq!(lim.in_flight_for(a), 1);
        drop(g1);
        assert_eq!(lim.in_flight_for(a), 0);
    }

    #[test]
    fn parses_v4_blocks_and_masks_the_network() {
        let c = Cidr::parse("10.1.2.3/8").unwrap();
        assert_eq!(c.to_string(), "10.0.0.0/8");
        assert!(c.contains(ip("10.255.255.255")));
        assert!(!c.contains(ip("11.0.0.1")));
    }

    #[test]
    fn bare_address_is_a_host_route() {
        let c = Cidr::parse("192.168.1.5").unwrap();
        assert_eq!(c.to_string(), "192.168.1.5/32");
        assert!(c.contains(ip("192.168.1.5")));
        assert!(!c.contains(ip("192.168.1.6")));

        let c6 = Cidr::parse("2001:db8::1").unwrap();
        assert_eq!(c6.to_string(), "2001:db8::1/128");
    }

    #[test]
    fn slash_zero_matches_everything_in_family() {
        let c = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(c.contains(ip("1.2.3.4")));
        assert!(c.contains(ip("255.255.255.255")));
        assert!(!c.contains(ip("::1")));

        let c6 = Cidr::parse("::/0").unwrap();
        assert!(c6.contains(ip("2001:db8::5")));
        assert!(!c6.contains(ip("1.2.3.4")));
    }

    #[test]
    fn boundary_prefixes_are_exact() {
        let c = Cidr::parse("10.0.0.0/32").unwrap();
        assert!(c.contains(ip("10.0.0.0")));
        assert!(!c.contains(ip("10.0.0.1")));

        let c6 = Cidr::parse("::1/128").unwrap();
        assert!(c6.contains(ip("::1")));
        assert!(!c6.contains(ip("::2")));
    }

    #[test]
    fn adjacent_ranges_do_not_match() {
        let c = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(c.contains(ip("192.168.1.0")));
        assert!(c.contains(ip("192.168.1.255")));
        assert!(!c.contains(ip("192.168.0.255")));
        assert!(!c.contains(ip("192.168.2.0")));
    }

    #[test]
    fn non_byte_aligned_prefix_works() {
        let c = Cidr::parse("172.16.0.0/12").unwrap();
        assert!(c.contains(ip("172.16.0.1")));
        assert!(c.contains(ip("172.31.255.254")));
        assert!(!c.contains(ip("172.15.255.255")));
        assert!(!c.contains(ip("172.32.0.0")));
    }

    #[test]
    fn v6_prefix_matching() {
        let c = Cidr::parse("2001:db8::/32").unwrap();
        assert!(c.contains(ip("2001:db8:dead:beef::1")));
        assert!(!c.contains(ip("2001:db9::1")));
    }

    #[test]
    fn rejects_malformed_cidrs() {
        assert!(Cidr::parse("").is_err());
        assert!(Cidr::parse("notanip").is_err());
        assert!(Cidr::parse("10.0.0.0/x").is_err());
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("::1/129").is_err());
    }

    #[test]
    fn v6_accepts_prefixes_above_32() {
        assert!(Cidr::parse("2001:db8::/64").is_ok());
        assert!(Cidr::parse("2001:db8::/128").is_ok());
    }

    #[test]
    fn empty_list_permits_everything() {
        let list = CidrList::default();
        assert!(list.is_empty());
        assert!(list.permits(ip("1.2.3.4")));
    }

    #[test]
    fn deny_list_blocks_only_listed_ranges() {
        let mut list = CidrList::default();
        list.push_deny(Cidr::parse("10.0.0.0/8").unwrap());
        assert!(!list.permits(ip("10.1.1.1")));
        assert!(list.permits(ip("11.1.1.1")));
    }

    #[test]
    fn non_empty_allow_list_is_default_deny() {
        let mut list = CidrList::default();
        list.push_allow(Cidr::parse("192.168.0.0/16").unwrap());
        assert!(list.permits(ip("192.168.5.5")));
        assert!(
            !list.permits(ip("8.8.8.8")),
            "allow list must be default-deny"
        );
    }

    #[test]
    fn deny_beats_allow_on_overlap() {
        let mut list = CidrList::default();
        list.push_allow(Cidr::parse("10.0.0.0/8").unwrap());
        list.push_deny(Cidr::parse("10.1.2.3").unwrap());
        assert!(list.permits(ip("10.9.9.9")));
        assert!(!list.permits(ip("10.1.2.3")), "deny must take precedence");
    }

    #[test]
    fn describe_reports_the_effective_policy() {
        let mut list = CidrList::default();
        assert_eq!(list.describe(), "none");
        list.push_deny(Cidr::parse("10.0.0.0/8").unwrap());
        assert_eq!(list.describe(), "deny 10.0.0.0/8");
        list.push_allow(Cidr::parse("192.168.0.0/16").unwrap());
        assert!(list.describe().contains("default-deny"));
    }

    #[test]
    fn ipv4_mapped_peer_normalizes_to_v4() {
        let addr: SocketAddr = "[::ffff:203.0.113.7]:12345".parse().unwrap();
        assert_eq!(normalize_peer(addr), ip("203.0.113.7"));

        let mut list = CidrList::default();
        list.push_deny(Cidr::parse("203.0.113.0/24").unwrap());
        assert!(
            !list.permits(normalize_peer(addr)),
            "v4-mapped peer escaped a v4 deny rule"
        );
    }

    #[test]
    fn genuine_v6_peer_is_left_alone() {
        let addr: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(normalize_peer(addr), ip("2001:db8::1"));
    }

    #[test]
    fn parses_sizes_with_suffixes() {
        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("512k").unwrap(), 512 * 1024);
        assert_eq!(parse_size("10m").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_size("1g").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_size("10MB").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_size("2Kb").unwrap(), 2048);
    }

    #[test]
    fn rejects_bad_sizes() {
        assert!(parse_size("").is_err());
        assert!(parse_size("huge").is_err());
        assert!(parse_size("-1").is_err());
        assert!(parse_size("10x").is_err());
        assert!(parse_size("99999999999999999999g").is_err());
    }

    #[test]
    fn default_limits_are_on_not_unlimited() {
        let l = Limits::default();
        assert!(l.max_body > 0 && l.max_body < u64::MAX);
        assert!(l.max_headers > 0 && l.max_headers < 10_000);
    }
}
