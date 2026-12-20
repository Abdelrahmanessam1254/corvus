# Architecture

Corvus runs as **one container**. It has two halves: a data plane that handles Internet traffic
and a control plane that stores the configuration and drives the data plane.

```
                 Internet
                    │ 80 / 443 (HTTP, TLS, HTTP/2, HTTP/3 on UDP 443, TCP/UDP streams)
┌───────────────────▼──────────────────────────────────────────────┐
│ Data plane: OpenResty (nginx + LuaJIT)                           │
│   gateway/lua/corvus/*   bans · security rules · exploit/body    │
│                          checks · challenge · rate limits ·      │
│                          login page · access queue · access log  │
│        │ proxy_pass                    │ queue state             │
│        ▼                               ▼                         │
│   your services              Redis (built in, 127.0.0.1)         │
└───────────────────▲──────────────────────────────────────────────┘
      writes config │ SIGHUP / reload          ▲ access log (Unix socket)
┌───────────────────┴──────────────────────────┴───────────────────┐
│ Control plane: corvus-control (Go; PID 1 is its supervisor)      │
│   api       HTTPS admin console + JSON API (9443)                │
│   compiler  configuration → nginx.conf + policy.json             │
│   deploy    test → switch → reload → verify → commit / rollback  │
│   acme      Let's Encrypt (HTTP-01, DNS-01)                      │
│   traffic   in-memory traffic statistics and events              │
│   autoban · alerts · feeds · sigs (signed rule bundles)          │
│   signin    credential checks for the login page (Unix socket)   │
│   store     SQLite (default) or PostgreSQL                       │
└──────────────────────────────────────────────────────────────────┘
                    │ /data volume: database, certificates, config versions, secrets
```

## Components

| Path | Language | Role |
|---|---|---|
| `control/cmd/corvus-control` | Go | Entry point. Starts Redis and OpenResty as child processes, supervises them and serves the console. As PID 1 it first becomes a small supervisor that runs corvus-control as its child and keeps OpenResty running when corvus-control dies (see below) |
| `control/internal/api` | Go | Admin console and HTTP API ([docs/API.md](API.md)): sessions, role checks, input validation |
| `control/internal/auth`, `sso`, `recovery` | Go | Console sign-in: passwords, two-step verification, API tokens, OpenID Connect single sign-on, and access recovery from inside the container |
| `control/internal/validate` | Go | Allowlist validation of every stored field before it can reach the nginx configuration |
| `control/internal/store` | Go | Configuration database (SQLite or PostgreSQL) with migrations |
| `control/internal/compiler` | Go | Renders the stored configuration into a self-contained nginx configuration directory and a `policy.json` for the Lua code |
| `control/internal/deploy` | Go | Applies a configuration version: `openresty -t`, atomic switch, reload, health check; rolls back on failure |
| `control/internal/gateway`, `conncheck` | Go | Runs OpenResty as a child process; tests a forward target the way the gateway reaches it |
| `control/internal/acme`, `certs` | Go | Certificate issuance, renewal and storage |
| `control/internal/traffic`, `history`, `alerts`, `autoban` | Go | Collects the access log, keeps statistics, raises alerts and bans repeat attackers |
| `control/internal/scenario` | Go | Behaviour scenarios (ADR-007): settings, the configuration pushed to the gateway with the ban list, and the gateway's counters and samples |
| `control/internal/underattack`, `live` | Go | Automatic under-attack mode per host; live access-queue numbers read from Redis |
| `control/internal/sigs`, `feeds`, `geoip`, `ipset`, `netcfg` | Go | Signed managed-rule bundles, IP list feeds and their compact binary files, country data, trusted proxies and Cloudflare ranges |
| `control/internal/signin` | Go | Checks the credentials entered on the login page in front of proxy hosts; the gateway forwards the form over a Unix socket and never sees password hashes or TOTP secrets |
| `control/internal/backup`, `npmimport`, `update` | Go | Backup and restore of the data directory, import from Nginx Proxy Manager, check for a newer release |
| `control/internal/seal` | Go | Encrypts secrets stored in the database |
| `gateway/lua/corvus` | Lua (OpenResty) | Per-request checks: bans, rules, body inspection, challenge, login page, access queue, access logging |
| `gateway/redis`, `gateway/html` | Lua (Redis script), HTML | The atomic access-queue script; the pages the gateway serves itself (block, challenge, queue, login) |
| `web/` | TypeScript, React | Admin console, built and embedded into the Go binary |
| `deploy/` | Dockerfile, shell | Image build (OpenResty compiled from verified sources), compose files, integration tests |
| `tools/` | Go | Maintainer tools that are not part of the image: `corvus-bundle` signs managed-rule bundles, `corvus-loadtest` generates load |

## How a configuration change is applied

1. The console sends the change to the API, which validates every field.
2. In one database transaction the change is saved, the configuration is rendered into a new
   version directory, and `openresty -t` checks it.
3. If the check passes, the `current` link is switched atomically, OpenResty reloads, and the
   control plane confirms the new version is serving before committing the transaction.
4. If anything fails, the transaction is rolled back and the running configuration is unchanged.
   The console shows nginx's output.

Earlier versions can be restored from the *Deployments* page.

## How a request is handled

The order of the checks is documented for users in
[How protection works](https://corvusgateway.org/docs/security/). In short: IP bans → security rules →
exploit-path and body checks → under-attack challenge → login page → rate limit, password
protection and access queue → proxy to the service. Each request is logged once to the control plane over a Unix
datagram socket; if the control plane is slow, log lines are dropped instead of delaying traffic.

## When the control plane dies

The data plane must not depend on the control plane staying up. PID 1 of the container is a small
supervisor in the corvus-control binary (`supervisor_linux.go`, `CORVUS_SUPERVISOR`). It starts
corvus-control as its child, and corvus-control starts OpenResty and the built-in Valkey as before.
If corvus-control exits unexpectedly (a panic, the OOM killer) while OpenResty runs, OpenResty is
re-parented to the supervisor and keeps serving with its shared memory (bans, bad-behaviour
counters, login sessions, access log drop counts). The supervisor ends the other left-over processes
(Valkey), starts corvus-control again after a short pause (1 s, doubling up to 30 s), and the new
corvus-control adopts the running OpenResty master (`gateway.Adopt`: found through the nginx pid file,
checked to be the supervisor's child running the OpenResty binary; reloads and stops are signals,
its exit is noticed through procfs). The status-port and console-proxy keys are made by the
supervisor so they survive the restart, and OpenResty's stderr is a pipe the supervisor holds and
copies to the container log and to the current corvus-control. With nothing to keep (OpenResty not
running) or after five quick failures in a row, the supervisor stops everything and exits with
corvus-control's status, so the container's restart policy applies as before. A full container
restart still starts the gateway with empty shared memory; the ban list is then loaded from the
seed file corvus-control writes (`/data/run/bans-seed.json`, where present).

The gateway counts access log records it could not deliver (`corvus_stats` shared dict,
`/log-drops` on the status port); the control plane shows them, exports them and alerts on them.

## Behaviour scenarios

Behaviour scenarios (ADR-007) count what one client does
over several requests in the log phase of proxy hosts (`gateway/lua/corvus/scenario.lua`, called
from `rules.lua` after the access log record). corvus-control pushes their settings with the ban
list (`PUT /bans`, field `scn`); a scenario in simulation only counts and keeps samples, which
corvus-control reads every 15 seconds from `/scenarios` on the status port, and a scenario that is
on bans through the same pending-ban queue as bad behaviour. Every evaluation, and the compiling
of new settings, runs inside a `pcall`: an error switches that scenario (or, for settings, every
scenario) off in the worker and lets the request through. Requests a browser made for a page
(`Sec-Fetch-Site` other than `none`, or a `Referer` without it) and the hosts and paths left out of
bad behaviour are not counted. Shared dicts:

| Dict | Size | Contents |
|---|---|---|
| `corvus_scn` | 16 MB (`CORVUS_SCENARIO_DICT_MB`, 8–256) | Window buckets, distinct-path markers, hit markers, evidence paths. Full memory evicts the least recently used entries; no hit is made while entries were pushed out within the last two windows (a dropped hit), so evictions only miss detections |
| `corvus_scn_sim` | 2 MB | Simulation and dropped-hit totals, samples until corvus-control reads them |
| `corvus_bb`, `corvus_bb_q`, `corvus_bans` | unchanged | Bad-behaviour counters (still separate in M1), pending bans, local bans |

## Data

Everything persistent is under `/data`: the database, certificates and keys, configuration
versions, `secrets/` (the data key that encrypts stored secrets, the key that signs challenge and
access-queue cookies, and the Redis password) and `history/` (traffic statistics, security events
and request logs with bounded retention).

## Design records

Notable decisions are explained in the pull requests that introduced them; see also
[GOVERNANCE.md](../GOVERNANCE.md).
