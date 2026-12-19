//! Active health checks: one background prober per upstream, independent of client traffic.

use std::sync::{Arc, Weak};
use std::time::Instant;

use tokio::net::TcpStream;

use crate::balancer::{HealthConfig, Server, Upstream};
use crate::conn::Conn;
use crate::http;

/// Spawn one prober per upstream. Called at startup and after every hot reload.
pub fn spawn_probers(upstreams: Vec<Arc<Upstream>>) {
    for up in upstreams {
        // Weak: when a reload retires the pool, the next upgrade fails and the prober exits.
        let weak = Arc::downgrade(&up);
        tokio::spawn(async move { probe_loop(weak).await });
    }
}

/// Probe every due server in this pool until the pool itself is dropped.
async fn probe_loop(weak: Weak<Upstream>) {
    let cfg = match weak.upgrade() {
        Some(up) => Arc::clone(up.health()),
        None => return,
    };
    loop {
        tokio::time::sleep(cfg.interval).await;
        // Hold the strong ref only for this tick, so the prober never keeps a retired pool alive.
        let Some(up) = weak.upgrade() else { return };
        let now = Instant::now();

        let due: Vec<usize> = up
            .servers_slice()
            .iter()
            .enumerate()
            .filter(|(_, s)| s.breaker().probe_due(now).is_some())
            .map(|(i, _)| i)
            .collect();

        // Concurrent, so one slow server does not delay the others.
        let probes: Vec<_> = due
            .into_iter()
            .map(|i| {
                let up = Arc::clone(&up);
                let cfg = Arc::clone(&cfg);
                tokio::spawn(async move {
                    let server = &up.servers_slice()[i];
                    let ok = probe_once(server.addr(), &cfg).await;
                    apply_probe_result(server, ok, Instant::now());
                })
            })
            .collect();
        for probe in probes {
            let _ = probe.await;
        }
    }
}

/// Send one probe. `true` only for a 2xx response inside the timeout.
pub async fn probe_once(addr: &str, cfg: &HealthConfig) -> bool {
    let result = tokio::time::timeout(cfg.timeout, async {
        let stream = TcpStream::connect(addr).await.ok()?;
        let _ = stream.set_nodelay(true);
        let mut conn = Conn::new(stream);

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            cfg.path, addr
        );
        conn.write_all(req.as_bytes()).await.ok()?;
        conn.flush().await.ok()?;

        let head = conn.read_head().await.ok()??;
        let resp = http::parse_response_head(&head).ok()?;
        Some(resp.status)
    })
    .await;

    matches!(result, Ok(Some(status)) if (200..300).contains(&status))
}

/// Feed a probe result into the server's breaker and log any state change.
pub fn apply_probe_result(server: &Server, ok: bool, now: Instant) {
    let transition = if ok {
        server.record_success(now)
    } else {
        server.record_failure(now)
    };
    if let Some((from, to)) = transition {
        crate::info!(
            "health: {} {from:?}->{to:?} (active probe, cooldown {:?})",
            server.addr(),
            server.breaker().cooldown()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::balancer::{Algorithm, BreakerState, HealthConfig, Upstream};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn cfg() -> Arc<HealthConfig> {
        Arc::new(HealthConfig {
            fail_threshold: 2,
            ..HealthConfig::default()
        })
    }

    #[test]
    fn weak_upgrade_ends_with_the_last_strong_ref() {
        let up = Arc::new(Upstream::for_test(
            "w",
            Algorithm::RoundRobin,
            &["127.0.0.1:1"],
            cfg(),
        ));
        let weak = Arc::downgrade(&up);
        assert!(weak.upgrade().is_some(), "pool alive: prober keeps ticking");
        let tick_ref = weak.upgrade().unwrap();
        drop(up); // the "route table" retires the pool
        assert!(
            weak.upgrade().is_some(),
            "mid-tick the prober's own ref keeps it alive"
        );
        drop(tick_ref); // tick ends
        assert!(
            weak.upgrade().is_none(),
            "after the tick the prober's next upgrade fails -> loop exits"
        );
    }

    #[test]
    fn probe_results_drive_the_breaker() {
        let up = Upstream::for_test("p", Algorithm::RoundRobin, &["127.0.0.1:1"], cfg());
        let s = &up.servers_slice()[0];
        let t0 = Instant::now();

        apply_probe_result(s, false, t0);
        assert!(s.available(), "one failure is below the threshold");
        apply_probe_result(s, false, t0);
        assert_eq!(s.breaker().state(), BreakerState::Open, "threshold reached");

        let t1 = t0 + Duration::from_secs(1);
        assert!(s.breaker().probe_due(t1).is_some());
        apply_probe_result(s, true, t1);
        apply_probe_result(s, true, t1);
        assert!(s.available(), "successful trials must restore traffic");
    }

    #[tokio::test]
    async fn probe_of_dead_port_fails() {
        let c = HealthConfig {
            timeout: Duration::from_millis(200),
            ..HealthConfig::default()
        };
        assert!(!probe_once("127.0.0.1:1", &c).await); // nothing listens on port 1
    }
}
