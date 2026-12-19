//! Admin plane: `/metrics` and `/health` on their own listener, apart from public traffic.
//!
//! One request per connection, `Connection: close`. No routing, middleware or pooling.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use crate::balancer::Upstream;
use crate::cache::Cache;
use crate::conn::Conn;
use crate::http;
use crate::metrics::Metrics;
use crate::router::RouteTable;

/// Deadline for the whole exchange, so a stalled client cannot hold a task.
const ADMIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serve the admin listener forever. `main` binds it, so a bad address fails startup.
pub async fn serve(
    listener: TcpListener,
    metrics: Arc<Metrics>,
    cache: Arc<Cache>,
    routes: Arc<RwLock<Arc<RouteTable>>>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                crate::error!("admin accept error: {e}");
                continue;
            }
        };
        let metrics = Arc::clone(&metrics);
        let cache = Arc::clone(&cache);
        // Read the current table per request, so a hot reload shows up and old pools can drop.
        let upstreams = match routes.read() {
            Ok(guard) => guard.upstreams(),
            Err(poisoned) => poisoned.into_inner().upstreams(),
        };
        tokio::spawn(async move {
            let exchange = serve_one(stream, &metrics, &cache, &upstreams);
            match tokio::time::timeout(ADMIN_TIMEOUT, exchange).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => crate::debug!("[admin {peer}] {e}"),
                Err(_) => crate::debug!("[admin {peer}] admin exchange timed out"),
            }
        });
    }
}

async fn serve_one(
    stream: TcpStream,
    metrics: &Metrics,
    cache: &Cache,
    upstreams: &[Arc<Upstream>],
) -> std::io::Result<()> {
    let mut conn = Conn::new(stream);
    let Some(head) = conn.read_head().await? else {
        return Ok(()); // connected and left without a request
    };
    let req = http::parse_request_head(&head)?;

    let (status, reason, content_type, body) = if req.method != "GET" {
        (405, "Method Not Allowed", "text/plain", "405\n".to_string())
    } else {
        match http::target_path(&req.target) {
            "/metrics" => (
                200,
                "OK",
                "text/plain; version=0.0.4",
                metrics_body(metrics, cache),
            ),
            // 200 even when degraded: this reports the proxy is alive; backends are diagnostics.
            "/health" => (
                200,
                "OK",
                "application/json",
                health_json(metrics, upstreams).0,
            ),
            // Fixed body: no path echo, no reflection surface.
            _ => (404, "Not Found", "text/plain", "404\n".to_string()),
        }
    };

    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let s = conn.stream_mut();
    s.write_all(head.as_bytes()).await?;
    s.write_all(body.as_bytes()).await?;
    s.flush().await
}

/// One Prometheus document: proxy, cache and WAF counters.
fn metrics_body(metrics: &Metrics, cache: &Cache) -> String {
    let mut body = metrics.render();
    body.push_str(&cache.render_prometheus());
    body.push_str(&crate::waf::shared_reputation().render_prometheus());
    body
}

/// Readiness JSON and whether it is degraded (some upstream has no available server).
fn health_json(metrics: &Metrics, upstreams: &[Arc<Upstream>]) -> (String, bool) {
    let mut degraded = false;
    let mut entries = Vec::with_capacity(upstreams.len());
    for u in upstreams {
        let total = u.servers_slice().len();
        let healthy = u.servers_slice().iter().filter(|s| s.available()).count();
        degraded |= healthy == 0;
        entries.push(format!(
            "\"{}\":{{\"healthy\":{healthy},\"total\":{total}}}",
            crate::middleware::observe::json_escape(u.name())
        ));
    }
    let body = format!(
        "{{\"status\":\"{}\",\"upstreams\":{{{}}},\"active_connections\":{}}}\n",
        if degraded { "degraded" } else { "ok" },
        entries.join(","),
        metrics.active_connections()
    );
    (body, degraded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::balancer::{HealthConfig, PoolConfig};

    fn upstream(name: &str, spec: &str) -> Arc<Upstream> {
        Arc::new(
            Upstream::from_spec_with_health(
                name,
                spec,
                &HealthConfig::default(),
                PoolConfig::default(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn health_json_ok_shape() {
        let m = Metrics::new(&["api".to_string()]);
        m.conn_opened();
        let ups = vec![upstream("api", "127.0.0.1:9001,127.0.0.1:9002")];
        let (body, degraded) = health_json(&m, &ups);
        assert!(!degraded);
        assert_eq!(
            body,
            "{\"status\":\"ok\",\"upstreams\":{\"api\":{\"healthy\":2,\"total\":2}},\
             \"active_connections\":1}\n"
        );
    }

    #[test]
    fn health_json_degrades_when_an_upstream_is_empty() {
        let m = Metrics::new(&["api".to_string()]);
        let ups = vec![upstream("api", "127.0.0.1:9001")];
        let now = std::time::Instant::now();
        for _ in 0..HealthConfig::default().fail_threshold {
            ups[0].servers_slice()[0].record_failure(now);
        }
        let (body, degraded) = health_json(&m, &ups);
        assert!(degraded);
        assert!(body.contains("\"status\":\"degraded\""));
        assert!(body.contains("\"healthy\":0,\"total\":1"));
    }
}
