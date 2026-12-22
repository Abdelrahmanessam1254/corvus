# Benchmark

How much throughput and latency each Corvus feature costs, compared with a plain nginx reverse
proxy, Nginx Proxy Manager, Traefik and the common self-hosted WAF setups (nginx with
ModSecurity v3 and the OWASP Core Rule Set, nginx with the CrowdSec bouncer) on the same machine
in the same run. The benchmark is a
manually triggered workflow
([`.github/workflows/bench.yml`](../.github/workflows/bench.yml)) around a script that also runs
by hand ([`deploy/bench/bench.sh`](../deploy/bench/bench.sh)).

## Method

All parts run on one machine with `--network host` (no docker-proxy in the path):

- **Backend**: `nginx:1.28-alpine` (pinned by digest) answering `200 ok\n` from memory, no access
  log, so it is never the bottleneck.
- **Load generator**: [wrk](https://github.com/wg/wrk) (`--latency`), `GET /`, 64 connections by
  default, a 5 s warm-up and then a 20 s measured run per scenario.
- **Gateway**: the nginx baseline, the Corvus image under test, Nginx Proxy Manager, Traefik,
  nginx with ModSecurity and the CRS, or OpenResty with the CrowdSec bouncer, one at a time on
  the same CPUs (the previous gateway's container is removed first). CPU% and
  memory of the gateway container are sampled with `docker stats --no-stream` during the measured
  run (mean CPU%, peak memory). For Corvus this includes the control plane (which ingests the
  access log) and the embedded Valkey.
- **Protocol**: HTTP/1.1 in every scenario, because wrk speaks nothing else. HTTP/2 and HTTP/3 are
  not measured.
- **Access log**: on for every gateway. nginx writes a buffered log file, Corvus sends its records
  to the console, Nginx Proxy Manager writes its per-host log file, and Traefik, whose access log
  is off by default, is configured to write a buffered log file (`bufferingSize: 100`). nginx
  with ModSecurity and OpenResty with the CrowdSec bouncer write the same buffered log file as
  the baseline.
- **Validity**: a run in which more than 1 % of the responses are not 2xx/3xx is reported as
  skipped, not as a result.

CPU layout (pinned with `taskset` / `--cpuset-cpus` so results stay comparable over time):

| CPUs | wrk | backend | gateway |
|---|---|---|---|
| 4–7 | CPU 0 (1 thread) | CPU 1 | CPUs 2..n-1 |
| ≥ 8 | CPUs 0-1 (2 threads) | CPUs 2-3 | CPUs 4..n-1 |
| < 4 | not pinned | not pinned | not pinned |

Override with `WRK_CPUS`, `BACKEND_CPUS` and `GW_CPUS`. "req/s per gateway vCPU" divides by the
number of gateway CPUs.

### Scenarios

| Scenario | What is measured |
|---|---|
| `nginx-baseline` | nginx 1.28 as a plain reverse proxy: keep-alive upstream pool, buffered access log, `worker_processes auto` |
| `corvus-default` | A Corvus proxy host with default settings over HTTP (exploit patterns detect-only, access log to the console). Before the run, the attack request of the WAF activity check (below) must be answered 200 and logged as a detection |
| `corvus-browser-headers` | The `corvus-default` host with the request headers a browser sends: 13 headers (User-Agent, Accept, `sec-ch-ua`, `Sec-Fetch-*`, Referer and others) and 4 cookies, one of them percent-encoded JSON. The other scenarios send only `Host` (wrk's default), while Corvus matches its exploit patterns against every header value and cookie. `nginx-baseline` is not repeated with these headers |
| `corvus-block-exploits` | Another host with block exploits on and nothing else (no rules, lists, security headers or rate limit): the Corvus counterpart of `nginx-modsec-crs-block`. Before the run, the attack request of the WAF activity check (below) must be answered 403 |
| `corvus-protected` | Another host with 30 block rules scoped to it that do not match the test traffic (path, query, header, User-Agent, referer, method, host, scheme, IP and country conditions; one IP list with 1,000 CIDRs), block exploits on, security headers `basic`, and a rate limit of 100,000 r/s (evaluated, never triggered) |
| `corvus-https-keepalive` | The `corvus-default` host over HTTPS with an uploaded self-signed ECDSA P-256 certificate, keep-alive |
| `corvus-https-newconn` | The same with `Connection: close`: one full TLS handshake per request (wrk does not resume sessions), so req/s = handshakes/s |
| `corvus-queue` | A host behind an access queue (capacity 1,000,000) with requests carrying a valid admission cookie obtained once through the normal flow; `refresh` is set to 1 h, so the run measures the signed-token fast path, not the Redis heartbeat |
| `corvus-challenge-pass` | A host with a cookie-mode challenge rule on every path; requests carry a valid pass cookie obtained once through `/__corvus/challenge/verify` |
| `npm-default` | [Nginx Proxy Manager](https://nginxproxymanager.com/) 2.17 (pinned by digest), set up through its API with one proxy host and default settings (per-host access log); its `worker_processes` is set to the number of gateway CPUs |
| `npm-block-exploits` | The same with "Block Common Exploits" on |
| `traefik-default` | [Traefik Proxy](https://traefik.io/traefik/) 3.8 (pinned by digest) with one router and one service from the file provider, over HTTP. Defaults (keep-alive connections to the backend, `X-Forwarded-*` headers) plus the buffered access log file. Compare with `nginx-baseline` and `corvus-default` |
| `traefik-middlewares` | Another router with a `rateLimit` middleware (100,000 r/s, evaluated, never triggered) and a `headers` middleware that sets the four response headers of Corvus' `basic` set. Traefik has no built-in WAF, so this is its closest "with protection" setup and **not equivalent** to `corvus-protected`, which also evaluates 30 rules, a 1,000-CIDR list and the exploit patterns |
| `traefik-https-keepalive` | The `traefik-default` router over HTTPS with the same self-signed ECDSA P-256 certificate file as Corvus, keep-alive. Compare with `corvus-https-keepalive` |
| `traefik-https-newconn` | The same with `Connection: close`: one full TLS handshake per request. Compare with `corvus-https-newconn` |
| `nginx-modsec-crs-detect` | nginx with [ModSecurity v3](https://github.com/owasp-modsecurity/ModSecurity) and the [OWASP CRS](https://coreruleset.org/) 4, paranoia level 1, `SecRuleEngine DetectionOnly` (inspects and logs, never blocks). Compare with `corvus-default`, whose exploit patterns are detect-only |
| `nginx-modsec-crs-block` | The same with `SecRuleEngine On` (blocking, CRS anomaly scoring defaults: inbound threshold 5). Compare with `corvus-block-exploits` |
| `nginx-crowdsec-bouncer` | OpenResty with the [CrowdSec](https://www.crowdsec.net/) Lua bouncer, which asks a local CrowdSec API about every client address (cached 1 s); the decision list is empty during the run. Compare with `corvus-default`, which also checks every request against its ban list |

A scenario that cannot be prepared is reported as skipped with the reason.

### How the WAF scenarios are set up

The comparisons are by role, not by detection coverage: the CRS is a large generic rule set
(about 640 rule ids across all paranoia levels in CRS 4.31.0, of which a paranoia level 1 run
evaluates the PL1 subset, with request and response inspection; the script counts the rule ids
in the running container and records the number), Corvus' exploit
patterns are a smaller set aimed at common attack strings, and CrowdSec's bouncer only checks
the client address against the decisions of its local API. Which scenario is compared with
which:

| WAF scenario | Corvus scenario | What both do on every request |
|---|---|---|
| `nginx-modsec-crs-detect` | `corvus-default` | Inspect the request for attacks and log matches, never block |
| `nginx-modsec-crs-block` | `corvus-block-exploits` | Inspect the request for attacks and block a match with 403 |
| `nginx-crowdsec-bouncer` | `corvus-default` | Check the client address against a ban list (empty in the run) |

`corvus-protected` adds 30 rules, a 1,000-CIDR list, security headers and a rate limit on top of
exploit blocking and has no single WAF counterpart.

**Activity check.** A WAF that is not active would measure as a plain proxy, so no number is
recorded for a WAF scenario unless the WAF has first been shown to act. Before the warm-up, one
request with obvious attacks in the query string is sent
(`/?id=1' OR '1'='1&q=<script>alert(1)</script>`, percent-encoded): in the blocking scenarios
(`nginx-modsec-crs-block`, `corvus-block-exploits`) it must be answered 403; in
`nginx-modsec-crs-detect` it must be answered 200 and its record in the ModSecurity audit log must
contain the CRS anomaly rule 949110 ("Inbound Anomaly Score Exceeded"), which in blocking mode is
also required. Its Corvus counterpart `corvus-default` must answer the same request 200 and
its access log record (as the console's log view returns it) must carry an attack-pattern
category. For the CrowdSec bouncer, which does not inspect payloads, a ban decision for the
client address is added with `cscli`, must be enforced (403) and, after it is deleted, lifted
again (200); the decision list must then be empty. If a check fails the scenario is skipped
with the reason. The measured wrk traffic is the same plain `GET /` as in every other scenario.

**nginx + ModSecurity + CRS.** The CRS project's image
[`owasp/modsecurity-crs`](https://hub.docker.com/r/owasp/modsecurity-crs) (the Debian-based
`nginx` variant, pinned by digest: nginx 1.30, ModSecurity 3.0.18 with ModSecurity-nginx 1.0.5,
CRS 4.31.0; the versions are read from the running container and printed in the scenario
details). The ModSecurity and CRS configuration is the one the image's entrypoint generates from
its defaults: paranoia level 1, anomaly scoring with an inbound threshold of 5, request and
response body inspection on, audit log of relevant transactions (and of every transaction that
matched a rule) as JSON on stdout. Only `SecRuleEngine` is set per scenario. The image's own
nginx server template is not used, because it proxies with `Connection: close` (no keep-alive
pool to the backend) and adds CORS headers; nginx runs with the baseline's configuration
(keep-alive upstream, buffered access log), `worker_processes` set to the number of gateway
CPUs, plus `modsecurity on` with the rules file generated by the entrypoint. Requests are sent
with a host name (`bench-modsec.test`) because CRS rule 920350 flags a numeric IP address in the
`Host` header; before the run, ten plain requests sent like wrk's (`Host` only, no `User-Agent`
or `Accept`) must not add any audit log record, and after the run the audit log must still have
the same number of records as before the warm-up, so the measured traffic matches no rule (a
record per request would measure audit logging rather than inspection). The paranoia level is
checked in the generated `crs-setup.conf`: blocking level 1, detection level unset or 1. Note that the baseline is nginx 1.28 and this image ships
nginx 1.30.

**OpenResty + CrowdSec bouncer.** CrowdSec's
[`crowdsecurity/openresty`](https://hub.docker.com/r/crowdsecurity/openresty) image (OpenResty
1.31.9.1 with the Lua bouncer 1.2.5) and a
[`crowdsecurity/crowdsec`](https://hub.docker.com/r/crowdsecurity/crowdsec) 1.8.3 container that
runs the local API only (`DISABLE_AGENT`, `DISABLE_ONLINE_API`: no log processing, no Central API,
no account, no blocklists downloaded), both pinned by digest. The bouncer keeps the
configuration shipped in the image, `MODE=live` (a request from an address that is not in the
bouncer's cache asks the local API) with `CACHE_EXPIRATION=1` (seconds); only the API URL and key
are set. OpenResty runs with the baseline's configuration plus the image's
`crowdsec_openresty.conf`. The local API listens on 127.0.0.1:18090 and runs on the gateway CPUs
as well and is part of the setup, so the CPU and memory columns are the sums of the OpenResty
and local API containers (sampled together in each `docker stats` call); the scenario details
list the split per container. Because the cache entry
for the single client address expires every second, one request per worker and second waits for
the local API, which shows in p99.

**Not included: Traefik with Coraza.** The maintained way to run the
[Coraza](https://coraza.io/) WAF with the CRS in Traefik Proxy (not Traefik Hub) is the http-wasm
plugin [`jcchavezs/coraza-http-wasm-traefik`](https://github.com/jcchavezs/coraza-http-wasm-traefik).
Its latest release, v0.3.0 (October 2024; the project calls itself "still in early stages"),
bundles Coraza 3.2.1 and CRS 4.0.0. It was tried as a local plugin (release archive with a
verified checksum, no download from plugins.traefik.io) on Traefik 3.8.3 with the CRS at
paranoia level 1: single requests worked (403 for the attack request in blocking mode, CRS
matches logged in detection mode), but under the benchmark's 64 connections Traefik's memory
grew past 13 GB within seconds (every concurrent request gets its own WebAssembly instance
with its own copy of the rule set), it completed 3 requests in 10 s and was then killed by the
kernel's OOM killer. A number from that setup would describe the plugin's instance pool, not a
WAF, so the two Traefik + Coraza scenarios are left out until a release handles concurrency.

### How Traefik is set up

Traefik gets the same treatment as the other gateways: the same CPU set (`--cpuset-cpus`; the Go
runtime sizes itself from the CPUs the container may use), `--network host`, the same backend,
the same wrk settings and the same `docker stats` sampling. It listens on ports 18082 (HTTP) and
18443 (HTTPS); the port does not affect the measurement. Its configuration is the static file
plus one dynamic file that the script writes (see `s_traefik_setup` in the script): nothing is
tuned. Two settings differ from Traefik's defaults: the access log is switched on for the sake
of comparison, which is the only change on the request path, and `checkNewVersion` is switched
off so that the periodic version check (an outbound request, not part of proxying) cannot
fall into a measured run. Each Traefik scenario starts with an empty access log
file and fails if the file is still empty after the run. Differences that remain and are not
corrected:

- TLS 1.3 cipher: Traefik (Go) negotiates `TLS_AES_128_GCM_SHA256` with wrk, Corvus and nginx
  `TLS_AES_256_GCM_SHA384`. Go does not make the TLS 1.3 cipher order configurable. With 3-byte
  responses the symmetric cipher is a small part of the cost; the handshake uses the same
  certificate and key type. The negotiated protocol and cipher are printed in the scenario
  details of every run.
- TLS key exchange group: the server picks it from what the client offers, and wrk uses the
  OpenSSL of the machine it runs on. With OpenSSL 3.0 (the `ubuntu-24.04` runner) the client
  offers no post-quantum group and both products are expected to use X25519. With OpenSSL 3.5 or
  later the client also offers the hybrid group X25519MLKEM768; Traefik's Go TLS stack accepts
  it, and Corvus only does if its own OpenSSL supports it. The two `*-https-newconn` rows are
  comparable only when the scenario details show the same key exchange group for both, which
  is printed next to the cipher for all four HTTPS scenarios (the group is read with
  `openssl s_client` on the same machine, so it reflects that machine's OpenSSL).
- The access log formats differ (Traefik's default common log format, nginx's `main` format with
  the request time, Corvus' own record).
- Traefik is one statically linked executable of about 190 MB. `docker stats` counts page cache
  that is charged to the container, so "Peak MB" for Traefik depends on whether the executable's
  pages were already cached when the container started, and can differ by about the size of the
  executable between otherwise identical runs. The scenario details therefore also list, for
  every gateway, the anonymous RSS of the container's processes at the end of the run, which
  does not have this effect.

### Reading the numbers

- Like the baseline, Corvus proxies through a keep-alive pool per proxy host (`upstream` block
  with `keepalive`; forward host names are resolved at run time with `resolve`, so a stopped
  upstream never blocks deployment).
- Corvus records every request for the console: proxy hosts buffer the records per worker in
  Lua and send them to the control plane in batches (one datagram per ~100 requests), which
  parses them on the same CPUs; the baseline writes a buffered log file. Corvus also runs two
  Lua phases per request (bans and security rules; access log and bad-behaviour counting).
- The scenarios use one keep-alive client connection per wrk connection and a 3-byte response:
  they measure the per-request overhead, the worst case for a gateway relative to plain nginx.
- The load generator, backend and gateway share one machine. GitHub-hosted runners are shared
  VMs with varying CPU types (Intel and AMD), so absolute numbers change between runs; compare
  scenarios within one run (the "vs nginx" column and ratios between Corvus scenarios), not
  across runs. The CPU model is recorded with every result.
- The "CPU % (mean)" column shows whether a row is a limit of the gateway. In the keep-alive
  scenarios the gateway CPUs are saturated. In the new-handshake scenarios they may not be
  (169 % of 200 % in the published run): wrk opens a connection per request on its own single
  CPU, so the load generator limits part of that figure. A handshake comparison between two
  products is a comparison of gateway limits only if both rows show saturated gateway CPUs.
- Every gateway runs with its default configuration except where the scenario table says
  otherwise. Tuning any of them (worker counts, buffers, log settings, Go garbage collector
  settings) changes the result; the benchmark does not try to find each product's best case.
- The versions are fixed in the script by image digest (nginx 1.28, Nginx Proxy Manager 2.17.0,
  Traefik 3.8.3, `owasp/modsecurity-crs` 4.31.0, CrowdSec 1.8.3 and its OpenResty bouncer image
  1.2.5) and recorded in `bench-results.json`. Results apply to these versions.
- The comparison covers throughput, latency and memory of the request path only. It says nothing
  about features: Traefik's service discovery and Corvus' rules, bans and console are not part
  of what is measured.

## Running it

From GitHub: *Actions → bench → Run workflow* (inputs `duration`, `connections`, optional `ref`
and `scenarios`; scenario names are separated by spaces or commas, and an unknown name fails the
run at once), or with the CLI:

```bash
gh workflow run bench.yml --ref main -f duration=20s -f connections=64
gh run watch                      # then: gh run view <run id> --web
```

The results appear in two places:

- The **job summary** of the run (the *Summary* page of the workflow run): the full table, the
  scenario details, and under "Table for the README and the website" the Markdown source of the
  short table.
- The **`bench-results` artifact** (kept 30 days): `summary.md` (the job summary),
  `docs-table.md` (the short table), `bench-results.json` and the raw wrk and `docker stats`
  outputs. `gh run download <run id> -n bench-results` fetches it.

### Publishing the results

Nothing is published automatically. Publish only a complete run: every scenario measured, no
"skipped" row in the full table and no "not measured" row in `docs-table.md`. A run with a
skipped scenario still succeeds, but the workflow shows a warning annotation and `docs-table.md`
carries the line "Incomplete run, do not publish this table"; fix the cause and run again
instead of keeping an old number for that row.

Known cause of an incomplete run: `corvus-queue` is skipped with "the access queue is not
enforced" when the embedded Valkey of the image under test cannot run Lua scripts (the 1.11.0
and 1.12.0 images answer `EVAL` with "Could not find scripting engine 'lua'"). The image has to
be fixed before a run can be published.

After a complete run on `main`:

1. Replace the table under "Latest results" below with the full table from the job summary, and
   update the line above it (runner CPU, commit, date) and the observations.
2. Replace the tables in `README.md` ("Performance") and in
   `website/en/reference/performance.md` and `website/ko/reference/performance.md` with
   `docs-table.md` (translate the scenario labels for the Korean page), with the date of the run.
   When the table has WAF rows, `docs-table.md` carries a line under it saying that they compare
   by role, not detection coverage; keep that line with the table.
   Use the numbers of one run for all rows; do not mix rows from different runs.
3. Write statements that compare products only from rows of that run.

By hand on a Linux machine with Docker (needs `curl`, `openssl`, `python3`, `wrk`, and root or
passwordless sudo to add the `bench-*.test` names to `/etc/hosts`):

```bash
docker build -f deploy/Dockerfile -t corvus:bench .
CORVUS_IMAGE=corvus:bench DURATION=20s CONNECTIONS=64 deploy/bench/bench.sh
```

Ports 80, 81, 443, 9443, 9180, 9181, 6390, 6092, 18080, 18081, 18082, 18083, 18084, 18090 and 18443
must be free.
`SCENARIOS="corvus-default corvus-protected"` runs a subset, for example
`SCENARIOS="nginx-baseline corvus-default corvus-block-exploits nginx-modsec-crs-detect nginx-modsec-crs-block nginx-crowdsec-bouncer"`
for the WAF comparison. On a machine where these ports are
taken, run the script inside a privileged `docker:dind` container, which has its own network
namespace.

## Latest results

Measured in November 2026, before the Traefik, WAF (ModSecurity + CRS, CrowdSec) and
`corvus-block-exploits` scenarios existed: those rows are added by the next run of the workflow
(see "Publishing the results"), and none of their numbers is published until then.

GitHub-hosted `ubuntu-24.04` runner (4 vCPU AMD EPYC 9V45, kernel 7.0 Azure), commit `e3442cb`
(Corvus 1.5.0 code), 64 connections, 20 s per scenario after a 5 s warm-up, `GET /` with a 3-byte
response. wrk on CPU 0, backend on CPU 1, gateway on CPUs 2-3 (2 vCPU, 2 workers each).

| Scenario | req/s | req/s per gateway vCPU | p50 | p90 | p99 | CPU % (mean) | Peak MB | vs nginx | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx-baseline | 107,688 | 53,844 | 0.58 ms | 0.66 ms | 1.04 ms | 200 | 18 | 100 % | 0 |
| corvus-default | 79,370 | 39,685 | 0.76 ms | 0.99 ms | 1.98 ms | 204 | 77 | 74 % | 0 |
| corvus-protected | 55,304 | 27,652 | 1.09 ms | 1.42 ms | 2.93 ms | 203 | 81 | 51 % | 0 |
| corvus-https-keepalive | 63,506 | 31,753 | 0.95 ms | 1.25 ms | 2.19 ms | 204 | 85 | 59 % | 0 |
| corvus-https-newconn | 4,847 (handshakes/s) | 2,424 | 5.32 ms | 8.68 ms | 10.35 ms | 169 | 93 | 4 % | 0 |
| corvus-queue | 56,695 | 28,347 | 1.09 ms | 1.35 ms | 2.17 ms | 206 | 90 | 53 % | 0 |
| corvus-challenge-pass | 59,174 | 29,587 | 1.03 ms | 1.36 ms | 2.39 ms | 207 | 89 | 55 % | 0 |
| npm-default | 14,364 | 7,182 | 2.53 ms | 45.64 ms | 93.82 ms | 197 | 132 | 13 % | 0 |
| npm-block-exploits | 14,384 | 7,192 | 2.41 ms | 43.88 ms | 83.40 ms | 199 | 134 | 13 % | 0 |

CPU by process (Corvus scenarios): OpenResty ≈ 190 %, corvus-control ≈ 7–9 % (access-log
ingestion; 1 % in the handshake scenario). The gateway CPUs are saturated in every keep-alive
scenario, so req/s is the throughput limit of 2 vCPU there. In `corvus-https-newconn` the gateway
used 169 % of 200 %, so that figure is partly limited by wrk on its single CPU.

Observations:

- The base request path reaches 74 % of the nginx baseline (17–18 % before
  [#47](https://github.com/corvus-gateway/corvus/issues/47)). The remaining gap is mostly the two
  Lua phases per request: in ablation runs with both handlers emptied, Corvus matches the baseline.
- The full protection set (30 rules with a 1,000-CIDR list, exploit blocking, security headers,
  rate limit) costs about 30 % against `corvus-default`, most of it the rule evaluation; the
  access queue fast path and a challenge pass cost 25–29 %, TLS on keep-alive connections 20 %.
- Nginx Proxy Manager 2.17 reaches 13 % of the baseline with or without "Block Common Exploits":
  it proxies with `proxy_pass` to a variable, so every request opens a new connection to the
  backend (no keep-alive pool) and the throughput stalls in bursts (p90 ≈ 45 ms). This matches
  what Corvus itself measured before its keep-alive pool (18 %, see below). Its workers are set to
  the 2 gateway CPUs like the other gateways; with its default `worker_processes auto` it starts
  one worker per CPU of the machine, not of the container.
- The percentages depend on the runner: on slower runners (e.g. AMD EPYC 7763) the same build
  reaches 56–64 % of the baseline for `corvus-default` and 40–44 % for `corvus-protected`.
- Full TLS handshakes (ECDSA P-256, TLS 1.3) run at about 2,400 per vCPU per second; wrk does not
  resume sessions, so this is the worst case (the gateway supports resumption through its shared
  session cache).

What changed for #47, measured as share of the nginx baseline within one run each (diagnostic
runs that switch one part off in the live configuration):

| Change | corvus-default before → after |
|---|---|
| Keep-alive upstream pool per proxy host (was: new TCP connection per request) | 18 % → 42 % |
| Access log batched per worker in Lua instead of one syslog datagram per request | 35 % → 59 % |
| One composed log variable, idle hosts skip rule evaluation, numeric IPv4 matching | 66 % → 70 % (same runner type: 74 % → 78 %) |
| Access-log parsing in corvus-control without reflection | 3.5 µs → 0.6 µs per record (Go benchmark) |
