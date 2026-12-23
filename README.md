# Ferrum

A reverse proxy written from scratch in Rust, on Tokio, from raw TCP up.

Ferrum sits between clients and backend servers. It terminates the client's
connection, parses HTTP/1.1 itself, picks a route, runs the route's policy (WAF,
rate limit, auth), answers from its cache or forwards to a healthy backend over
a pooled connection, and sends the response back through the same policy. The
protocol handling, balancing, caching, WAF, metrics and config parsing are all
written by hand; TLS is the one exception, through rustls.

![Architecture](docs/diagrams/ferrum-architecture.svg)

## What it does

| Area | What is built |
|---|---|
| **Core networking** | Accept loop, task per connection, HTTP/1.1 head parsing, Content-Length and chunked bodies streamed in fixed windows, keep-alive, request-smuggling defences |
| **Routing** | Host, path and method matching: exact, one segment, any suffix, regex; precedence by specificity, not by order |
| **Load balancing** | Round robin, weighted round robin, random, least connections, least response time, IP hash, a consistent-hash ring; an RAII lease that always reports back |
| **Health checks** | A circuit breaker per server (closed, open, half open), fed by real requests and by active probes; exponential backoff; retries for idempotent requests |
| **Proxy headers** | `X-Forwarded-For`/`-Host`/`-Proto`, `X-Real-IP`, Host and path rewriting, hop-by-hop headers removed, protected headers |
| **Middleware** | A per-route chain: access log, request ID, WAF, rate limit (sharded token buckets), authentication, authorization; responses go back through it in reverse |
| **Performance** | A bounded LIFO pool of backend connections, buffer reuse, deadlines on every phase |
| **Security** | TLS termination and mutual TLS, connection limits per IP and in total, slowloris deadlines, size limits, allow and deny lists |
| **Observability** | Metrics in Prometheus text format, a JSON access log, a levelled error log, per-stage timings, an admin listener |
| **Caching** | A sharded LRU cache under RFC 9111 rules, ETag and Last-Modified revalidation, invalidation on writes |
| **Operations** | A config file (a TOML subset), `--validate`, reload on SIGHUP, graceful drain on SIGTERM |
| **WAF** | Normalise, then match, then score: SQL injection, XSS and path traversal rules, IP reputation with bans, a detect mode beside block mode |

Two parts are theory, with no code of their own:
[OS internals](docs/os-internals.md) (epoll and kqueue, and how an `.await`
in Ferrum reaches the kernel) and [scalability](docs/scalability.md) (who
balances the load balancers, and what a fleet of Ferrums would share).

### More diagrams

| | |
|---|---|
| [The modules, and who calls whom](docs/diagrams/components.svg) | ![](docs/diagrams/components.svg) |
| [One request, from connect to response](docs/diagrams/request-flow.svg) | ![](docs/diagrams/request-flow.svg) |
| [A server's circuit breaker](docs/diagrams/breaker-states.svg) | ![](docs/diagrams/breaker-states.svg) |
| [Start, reload and drain](docs/diagrams/lifecycle.svg) | ![](docs/diagrams/lifecycle.svg) |

The PlantUML sources and the Excalidraw file are beside the renders in
[docs/diagrams](docs/diagrams).

## Building and testing

Rust 1.89 or later. Two dependencies beyond Tokio: `regex`, and rustls for TLS.

```sh
cd rproxy
cargo build --release
cargo test            # 286 unit tests
```

## Trying it

```sh
# one backend, everything routed to it
rproxy 127.0.0.1:8080 127.0.0.1:9000

# two pools, a consistent-hash ring with health checks, a cached and rate-limited API
rproxy 127.0.0.1:8080 \
  --upstream 'api=chash:127.0.0.1:9001,127.0.0.1:9002;health=/health' \
  --admin 127.0.0.1:9100 \
  '/api/**=api;cache=60;rate=100/s' \
  /=127.0.0.1:9000

# the same from a file; --validate checks it and binds nothing
rproxy --config ferrum.toml --validate
rproxy --config ferrum.toml           # kill -HUP reloads it, kill -TERM drains

curl http://127.0.0.1:9100/metrics    # the admin listener
```

A route is `[METHOD ][host]path=TARGET[;options]`, where the target is an
`--upstream` name or a `host:port`. The
[production features page](docs/kb/production-features.html) has the config
file's format, and every page in the knowledge base lists the flags its part
added.

## Documentation

- [Reverse-Proxy-Knowledge-Base.html](Reverse-Proxy-Knowledge-Base.html): the
  theory behind every subsystem, with comparisons to nginx, Envoy, HAProxy,
  Traefik, Caddy and Pingora.
- [docs/kb](docs/kb/index.html): a page for each part as built (what it does,
  the design choices and the bugs found), and a page of interview questions
  the build answers.
- [docs/design](docs/design): the design written before each part was built.
- [PROGRESS.md](PROGRESS.md): what each part built, how it was verified, and
  what was left out on purpose.

## Project layout

```
rproxy/src/
  main.rs        accept loop, signals, reload, drain
  proxy.rs       one exchange, end to end
  http.rs        HTTP/1.1 parsing and framing
  conn.rs        a buffered connection with deadlines
  router.rs      the route table
  balancer/      upstreams, algorithms, the pool, the breaker
  health.rs      active probes
  rewrite.rs     forwarded headers, Host and path rewrites
  middleware/    the chain: log, request ID, rate limit, auth
  waf/           normalisation, rules and scoring, reputation
  cache/         the store and RFC 9111 rules
  tls.rs         rustls termination and mTLS
  security.rs    allow and deny lists, connection limits
  config.rs      the config file
  metrics.rs     counters, gauges, histograms
  logging.rs     the error log
  admin.rs       /metrics and /health
```

## License

MIT, in [LICENSE](LICENSE).
