---
description: "Corvus benchmark on 2 vCPU: requests per second, latency and memory for plain proxying, security rules, HTTPS, the access queue and challenges, next to plain nginx, Nginx Proxy Manager, Traefik, nginx with ModSecurity and the OWASP CRS, and the CrowdSec bouncer. Method, results and caveats."
---

# Performance

Corvus is measured with a [benchmark workflow](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md)
that runs a plain nginx reverse proxy, Corvus with increasing feature sets, Nginx Proxy Manager,
Traefik, nginx with ModSecurity and the OWASP Core Rule Set, and OpenResty with the CrowdSec bouncer
one after another on the same machine, with the same load. This page describes the method, shows
the latest published numbers and lists what the numbers do not tell you.

## Results { #results }

**Measured on 22 December 2026** on a GitHub-hosted `ubuntu-24.04` runner (4 vCPU Intel Xeon
6975P-C) with Corvus at commit `522c6ab`: each gateway pinned to **2 vCPU**, the load generator and
the backend on the other two, 64 keep-alive connections, 20 seconds per scenario, `GET /` with a
3-byte response. All rows come from one run.

| Scenario | req/s | p50 | p99 | Memory |
|---|---:|---:|---:|---:|
| nginx 1.28 reverse proxy (baseline) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus, default host | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus, default host, browser request headers and cookies | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus, exploit blocking on (no rules) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus, 30 rules + 1,000-CIDR list + exploit blocking + headers + rate limit | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus, HTTPS, new TLS handshake per request | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus, access queue (admitted visitors) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus, challenge rule (visitors with a pass) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17, default host | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits on | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8, default router | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8, rate limit + headers middlewares (no WAF) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8, HTTPS (ECDSA P-256), keep-alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8, HTTPS, new TLS handshake per request | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), detection only | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), blocking | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + CrowdSec bouncer 1.2.5 + local API, empty decision list | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

WAF rows compare by role, not detection coverage: the OWASP CRS at paranoia level 1 covers far more
attack classes than Corvus' built-in exploit patterns and also inspects responses; the CrowdSec
bouncer checks only the client address. The CrowdSec row counts the OpenResty and local API
containers. Traefik with the [Coraza](https://coraza.io/) WAF plugin is not in the table: under
64 connections its memory grew past 13 GB within seconds and the kernel stopped it, so a number
from that setup would not describe a WAF
([details](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md#how-the-waf-scenarios-are-set-up)).

What the run shows:

- **Corvus against plain nginx.** A default host reaches about 55 % of nginx's throughput. With the
  13 request headers and 4 cookies a browser typically sends it reaches about 36 %. Corvus checks
  its exploit patterns against every header value and cookie, and the other rows send only a
  `Host` header; nginx was not run with these headers, so the gap to nginx for such requests is not
  measured. Exploit blocking on its own costs a few percent against the default host, the full
  protection set (30 rules with a 1,000-CIDR list, exploit blocking, security headers and a rate
  limit) about 22 %, which puts it at about 43 % of nginx.
- **Nginx Proxy Manager** reaches about 10 % of nginx with or without "Block Common Exploits": it
  opens a new connection to the backend for every request instead of reusing a keep-alive pool,
  and its p99 latency is around 50 ms. With default settings Corvus serves about 5.5 times as many
  requests, and about 4.3 times as many with the full protection set.
- **Traefik** reaches about 20 % of nginx with its default router, so Corvus' default host serves
  about 2.8 times as many requests, and about two and a half times as many over HTTPS with
  keep-alive. Traefik uses less memory (50 MB against 94 MB). Traefik completes about 10 % more new
  TLS handshakes per second, but neither gateway's CPUs were saturated in those rows (see the
  caveats).
- **nginx with ModSecurity and the CRS** reaches about 2,700 req/s (about 1.8 % of nginx) in both
  detection and blocking mode; its latency of about 25 ms follows from that rate at 64 connections.
  Corvus with exploit blocking serves about 30 times as many requests, with far narrower detection.
- **The CrowdSec bouncer** with its local API serves about 8 % more requests than Corvus' default
  host (about 60 % of nginx), since it only looks up the client address. Its p99 is higher because
  the cached decision for the single client address expires every second.

Memory includes Corvus' control plane and the built-in access-queue store. A second run on the
same CPU model gave req/s within about 2 % of these (latency percentiles and memory varied more).

## Method { #method }

Everything runs on one machine, on the host network:

- **Backend**: nginx 1.28 answering `200 ok` from memory, without an access log.
- **Load generator**: [wrk](https://github.com/wg/wrk), `GET /`, 64 connections, a 5-second
  warm-up and then a 20-second measured run per scenario.
- **Gateway**: one product at a time, in a container pinned to the same CPUs. On a 4-CPU runner
  wrk has CPU 0, the backend CPU 1 and the gateway CPUs 2 and 3.
- **Memory and CPU**: sampled with `docker stats` for the gateway container during the measured
  run. The table shows the highest memory sample. For the CrowdSec bouncer the OpenResty and the
  local API containers are added up.
- **Access log**: on for every gateway. Traefik's access log is off by default and is switched on
  (buffered file) for the comparison. This is the only Traefik setting on the request path that
  differs from its defaults; the script also switches off Traefik's periodic check for a new
  version, an outbound request that has nothing to do with proxying.
- **WAF activity check**: before a WAF scenario is measured, one request with obvious attack
  strings must be blocked (blocking mode) or logged as a match (detection mode); for the CrowdSec
  bouncer a ban for the client must be enforced and lifted again. Otherwise the scenario is
  skipped, so a WAF that is not active cannot be measured as a plain proxy.
- **Protocol**: HTTP/1.1 only. wrk does not speak HTTP/2 or HTTP/3, so they are not measured.
- **Versions**: nginx 1.28, Nginx Proxy Manager 2.17.0, Traefik 3.8.3, nginx 1.30.9 with
  ModSecurity 3.0.18 and OWASP CRS 4.31.0 (the `owasp/modsecurity-crs` image), OpenResty 1.31.9.1
  with the CrowdSec Lua bouncer 1.2.5 and CrowdSec 1.8.3, each pinned by image digest in the script.

The script is [`deploy/bench/bench.sh`](https://github.com/corvus-gateway/corvus/blob/main/deploy/bench/bench.sh);
you can run it on your own machine. The workflow's full table, with CPU use and the details of
every scenario, is in [docs/benchmark.md](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md#latest-results).

## What each row means { #scenarios }

| Row | Setup |
|---|---|
| nginx baseline | Plain reverse proxy: keep-alive upstream pool, buffered access log |
| Corvus, default host | A proxy host with default settings over HTTP. The exploit patterns run in detect-only mode and log matches |
| Corvus, browser request headers | The default host with 13 request headers and 4 cookies (one percent-encoded JSON) as a browser sends them. nginx is not repeated with these headers |
| Corvus, exploit blocking on | A host with exploit blocking on and nothing else (no rules, lists, headers or rate limit) |
| Corvus, 30 rules + … | 30 block rules that do not match the traffic, one IP list with 1,000 CIDRs, exploit blocking, security headers `basic`, a rate limit of 100,000 r/s that is never reached |
| Corvus, HTTPS keep-alive | The default host over HTTPS with a self-signed ECDSA P-256 certificate |
| Corvus, new TLS handshake | The same with `Connection: close`, so every request does a full handshake |
| Corvus, access queue | Requests carry a valid admission cookie |
| Corvus, challenge rule | Requests carry a valid pass cookie |
| Nginx Proxy Manager | One proxy host with defaults, then with "Block Common Exploits" on; workers set to the gateway CPUs |
| Traefik, default router | One router and one service from the file provider over HTTP. Comparable with the nginx baseline and the Corvus default host |
| Traefik, middlewares | A `rateLimit` middleware (100,000 r/s, never reached) and a `headers` middleware with the same four response headers as Corvus' `basic` set. Traefik has no built-in WAF, so this row is **not equivalent** to the Corvus row with the full protection set |
| Traefik, HTTPS keep-alive | The default router over HTTPS with the same certificate file as Corvus |
| Traefik, new TLS handshake | The same with `Connection: close` |
| nginx + ModSecurity + CRS, detection only | The CRS image's defaults (paranoia level 1, anomaly threshold 5, request and response body inspection) with `SecRuleEngine DetectionOnly`, on the baseline's nginx configuration. Compare with the Corvus default host, whose exploit patterns are detect-only |
| nginx + ModSecurity + CRS, blocking | The same with `SecRuleEngine On`. Compare with Corvus with exploit blocking on |
| OpenResty + CrowdSec bouncer | The CrowdSec Lua bouncer with its shipped settings asks a local CrowdSec API (no agent, no Central API) about every client address, cached for 1 second; the decision list is empty during the run. Compare with the Corvus default host, which also checks every request against its ban list |

The measured traffic is the same plain `GET /` in every row, so no row measures what happens when
a request is blocked.

## Caveats { #caveats }

- **One runner type.** All numbers come from one GitHub-hosted runner type (Intel Xeon 6975P-C).
  Hosted runners are shared virtual machines with varying CPU models, and the ratios between rows
  differ on other CPUs; compare rows within one run only.
- **Load generator on the same machine.** wrk and the backend share the machine (on other CPUs)
  with the gateway.
- **Tiny responses.** A 3-byte response over keep-alive connections measures the per-request
  overhead, which is the least favourable case for any gateway that does more than nginx. With
  real pages and real backends this overhead is a smaller share of the total time.
- **Default configurations.** No product is tuned. Other settings give other results.
- **WAF rows compare by role, not detection coverage.** ModSecurity with the CRS inspects far more
  than Corvus' exploit patterns, and the CrowdSec bouncer inspects nothing but the address. The
  rows show what each setup costs on the request path, not how well it protects.
- **Throughput at saturation.** In the keep-alive rows the gateway CPUs were fully used (about 200 %
  of 2 vCPU), so those numbers are an upper limit on 2 vCPU, not what a typical installation needs,
  and not a capacity guarantee. The new-handshake rows are different: the gateway used 124 % of 200
  % for Corvus and 146 % for Traefik, so neither figure is a gateway limit, and they are not a
  comparison of the two gateways' limits. Most likely wrk, which opens a connection per request on
  its single CPU, limits both (its CPU use is not recorded). The workflow's full table has a CPU %
  column for every row; read each row together with it.
- **TLS handshakes.** The handshake rows are only comparable when both products negotiate the
  same key exchange. Which one is chosen depends on the OpenSSL version of the load generator;
  the workflow prints the negotiated protocol, cipher and key exchange group for every HTTPS row
  (X25519 for both in this run). Traefik (Go) and Corvus (OpenSSL) choose different TLS 1.3
  ciphers (AES-128-GCM and AES-256-GCM), which cannot be aligned.
- **Memory.** The figure comes from `docker stats`, which includes page cache charged to the
  container. For a large single executable such as Traefik it can vary between runs; the
  workflow also records the anonymous memory of the processes.
- **Features are not compared.** The benchmark measures the request path only. For what each
  product does, see [Corvus vs Traefik](../compare/traefik.md) and the other
  [comparisons](../compare/index.md).
