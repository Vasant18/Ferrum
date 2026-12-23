# Ferrum

A reverse proxy in Rust, built from raw TCP up: HTTP/1.1 parsing, routing, seven
balancing algorithms, circuit breakers, a cache, a WAF, TLS termination, metrics
and hot reload. Everything but TLS (rustls) and regex is written by hand.

![Every request through one pipeline](docs/diagrams/ferrum-architecture.svg)

## Run it

```sh
cd rproxy && cargo build --release

# one backend
rproxy 127.0.0.1:8080 127.0.0.1:9000

# a consistent-hash pool with health checks, a cached and rate-limited API, an admin port
rproxy 127.0.0.1:8080 \
  --upstream 'api=chash:127.0.0.1:9001,127.0.0.1:9002;health=/health' \
  --admin 127.0.0.1:9100 \
  '/api/**=api;cache=60;rate=100/s' \
  /=127.0.0.1:9000

curl http://127.0.0.1:9100/metrics
```

A route is `[METHOD ][host]path=TARGET[;options]`. The same setup can live in a
config file: `rproxy --config ferrum.toml --validate` checks it and binds
nothing, `kill -HUP` reloads it, `kill -TERM` drains in-flight requests first.

## What each stage does

| Stage | |
|---|---|
| accept | allow and deny lists, connection limits per IP and in total, before any task or handshake |
| TLS | rustls, mutual TLS, a handshake deadline in the connection's own task |
| parse | HTTP/1.1 by hand: size limits, request-smuggling checks, slowloris deadlines |
| route | host, path and method; exact, wildcard and regex, ranked by specificity |
| middleware | access log, request ID, WAF (normalise, match, score; IP reputation), token-bucket rate limit, auth |
| cache | sharded LRU under RFC 9111, ETag and Last-Modified revalidation |
| balance | round robin to a consistent-hash ring; a breaker per server, fed by requests and probes |
| forward | forwarded headers and rewrites, a LIFO pool of backend connections, retries only when idempotent |

![A server's circuit breaker](docs/diagrams/breaker-states.svg)

## Tests

`cargo test` runs 286 unit tests. Every part's live verification (curl, nc,
killed backends, stalled handshakes) is recorded in [PROGRESS.md](PROGRESS.md).

## Learning from it

Ferrum doubles as a course on how a proxy works:
[a knowledge base](Reverse-Proxy-Knowledge-Base.html) on the theory with
comparisons to nginx, Envoy, HAProxy and Pingora; [a page per part](docs/kb/index.html)
on what was built and the bugs found; [the designs](docs/design), written before
each part; and two theory parts, [OS internals](docs/os-internals.md) and
[scalability](docs/scalability.md).

[Diagrams](docs/diagrams) · MIT
