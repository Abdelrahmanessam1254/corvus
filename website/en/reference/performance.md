---
description: "Corvus benchmark on 2 vCPU: requests per second, latency and memory for plain proxying, security rules, HTTPS, the access queue and challenges, next to plain nginx, Nginx Proxy Manager and Traefik. Method, results and caveats."
---

# Performance

Corvus is measured with a [benchmark workflow](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md)
that runs a plain nginx reverse proxy, Corvus with increasing feature sets, Nginx Proxy Manager and
Traefik one after another on the same machine, with the same load. This page describes the method,
shows the latest published numbers and lists what the numbers do not tell you.

## Results { #results }

**Measured in November 2026** on a GitHub-hosted `ubuntu-24.04` runner (4 vCPU AMD EPYC 9V45) with
Corvus 1.5.0 code: the gateway pinned to **2 vCPU**, the load generator and the backend on the other
two, 64 keep-alive connections, `GET /` with a 3-byte response.

| Scenario | req/s | p50 | p99 | Memory |
|---|---:|---:|---:|---:|
| nginx 1.28 reverse proxy (baseline) | 107,688 | 0.58 ms | 1.04 ms | 18 MB |
| Corvus, default host | 79,370 | 0.76 ms | 1.98 ms | 77 MB |
| Corvus, 30 rules + 1,000-CIDR list + exploit blocking + headers + rate limit | 55,304 | 1.09 ms | 2.93 ms | 81 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 63,506 | 0.95 ms | 2.19 ms | 85 MB |
| Corvus, HTTPS, new TLS handshake per request | 4,847 handshakes/s | 5.32 ms | 10.35 ms | 93 MB |
| Corvus, access queue (admitted visitors) | 56,695 | 1.09 ms | 2.17 ms | 90 MB |
| Corvus, challenge rule (visitors with a pass) | 59,174 | 1.03 ms | 2.39 ms | 89 MB |
| Nginx Proxy Manager 2.17, default host | 14,364 | 2.53 ms | 93.82 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits on | 14,384 | 2.41 ms | 83.40 ms | 134 MB |
| Traefik 3.8, default router | not measured yet | | | |
| Traefik 3.8, rate limit + headers middlewares (no WAF) | not measured yet | | | |
| Traefik 3.8, HTTPS (ECDSA P-256), keep-alive | not measured yet | | | |
| Traefik 3.8, HTTPS, new TLS handshake per request | not measured yet | | | |

The Traefik scenarios were added to the benchmark after this run. Their rows are filled in by the
next run of the workflow, together with new numbers for every other row, so that all rows come
from one run on one machine. Until then this page makes no statement about Traefik's performance.

In this run Corvus reached about three quarters of plain nginx's throughput, and the full protection
set cost about 30 % on top of that. Nginx Proxy Manager 2.17 opens a new connection to the backend
for every request instead of reusing a keep-alive pool, which is why its throughput is lower.
Memory includes Corvus' control plane and the built-in access-queue store.

## Method { #method }

Everything runs on one machine, on the host network:

- **Backend**: nginx 1.28 answering `200 ok` from memory, without an access log.
- **Load generator**: [wrk](https://github.com/wg/wrk), `GET /`, 64 connections, a 5-second
  warm-up and then a 20-second measured run per scenario.
- **Gateway**: one product at a time, in a container pinned to the same CPUs. On a 4-CPU runner
  wrk has CPU 0, the backend CPU 1 and the gateway CPUs 2 and 3.
- **Memory and CPU**: sampled with `docker stats` for the gateway container during the measured
  run. The table shows the highest memory sample.
- **Access log**: on for every gateway. Traefik's access log is off by default and is switched on
  (buffered file) for the comparison. This is the only Traefik setting on the request path that
  differs from its defaults; the script also switches off Traefik's periodic check for a new
  version, an outbound request that has nothing to do with proxying.
- **Protocol**: HTTP/1.1 only. wrk does not speak HTTP/2 or HTTP/3, so they are not measured.
- **Versions**: nginx 1.28, Nginx Proxy Manager 2.17.0 and Traefik 3.8.3, each pinned by image
  digest in the script.

The script is [`deploy/bench/bench.sh`](https://github.com/corvus-gateway/corvus/blob/main/deploy/bench/bench.sh);
you can run it on your own machine.

## What each row means { #scenarios }

| Row | Setup |
|---|---|
| nginx baseline | Plain reverse proxy: keep-alive upstream pool, buffered access log |
| Corvus, default host | A proxy host with default settings over HTTP |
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

## Caveats { #caveats }

- **Shared runner.** GitHub-hosted runners are shared virtual machines with varying CPU models.
  Absolute numbers change from run to run; compare rows within one run only.
- **Load generator on the same machine.** wrk and the backend share the machine (on other CPUs)
  with the gateway.
- **Tiny responses.** A 3-byte response over keep-alive connections measures the per-request
  overhead, which is the least favourable case for any gateway that does more than nginx. With
  real pages and real backends this overhead is a smaller share of the total time.
- **Default configurations.** No product is tuned. Other settings give other results.
- **Throughput at saturation.** In the keep-alive rows of the published run the gateway CPUs were
  fully used (about 200 % of 2 vCPU), so those numbers are an upper limit on 2 vCPU, not what a
  typical installation needs, and not a capacity guarantee. The new-handshake row is different:
  the gateway used 169 % of 200 % there, so the single load-generator CPU, which opens a
  connection per request, limits part of that figure. The workflow's full table has a CPU %
  column for every row; read each row together with it. Nothing is known yet about the CPU use
  of the Traefik rows.
- **TLS handshakes.** The handshake rows are only comparable when both products negotiate the
  same key exchange. Which one is chosen depends on the OpenSSL version of the load generator;
  the workflow prints the negotiated protocol, cipher and key exchange group for every HTTPS row.
  Traefik (Go) and Corvus (OpenSSL) choose different TLS 1.3 ciphers (AES-128-GCM and
  AES-256-GCM), which cannot be aligned.
- **Memory.** The figure comes from `docker stats`, which includes page cache charged to the
  container. For a large single executable such as Traefik it can vary between runs; the
  workflow also records the anonymous memory of the processes.
- **Features are not compared.** The benchmark measures the request path only. For what each
  product does, see [Corvus vs Traefik](../compare/traefik.md) and the other
  [comparisons](../compare/index.md).
