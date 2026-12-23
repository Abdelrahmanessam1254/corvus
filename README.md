<div align="center">

**English** · [한국어](docs/readme/README_ko.md) · [简体中文](docs/readme/README_zh.md) · [日本語](docs/readme/README_ja.md) · [Русский](docs/readme/README_ru.md) · [Français](docs/readme/README_fr.md) · [Deutsch](docs/readme/README_de.md) · [Español](docs/readme/README_es.md) · [Nederlands](docs/readme/README_nl.md)

<br>

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/corvus-logo-dark.svg">
  <img src="assets/brand/corvus-logo.svg" alt="Corvus AWPG" width="420">
</picture>
</h1>

**Active Web Protection Gateway**

Self-hosted reverse proxy with a built-in WAF: as easy as Nginx Proxy Manager, plus attack blocking, auto-bans, rate limits, a bot challenge and a waiting room. One container, Apache-2.0, every feature free.

<a href="https://trendshift.io/repositories/388181"><img src="https://trendshift.io/api/badge/trendshift/repositories/388181/daily?language=Go" alt="Corvus on Trendshift: daily Go repository ranking" width="250" height="55"></a>
<br>

<a href="https://github.com/corvus-gateway/corvus/releases/latest"><img src="https://img.shields.io/github/v/release/corvus-gateway/corvus?label=version&color=2ea44f&style=for-the-badge" alt="Latest release"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=for-the-badge" alt="License: Apache-2.0"></a>
<a href="https://github.com/corvus-gateway/corvus/pkgs/container/gateway"><img src="https://img.shields.io/badge/ghcr.io-corvus--gateway%2Fgateway-24292f.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: ghcr.io/corvus-gateway/gateway"></a>
<a href="https://hub.docker.com/r/corvusgateway/gateway"><img src="https://img.shields.io/badge/docker.io-corvusgateway%2Fgateway-1d63ed.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: docker.io/corvusgateway/gateway"></a>
<a href="https://github.com/corvus-gateway/corvus/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/corvus-gateway/corvus/ci.yml?branch=main&label=CI&style=for-the-badge" alt="CI status"></a>

<br><br>

<img src="assets/demo/corvus-demo.gif" alt="Corvus console: live traffic, attacks blocked by default, IP bans and an access queue" width="900">

<a href="#quick-setup"><b>Quick Setup (5 minutes)</b></a> · <a href="https://corvusgateway.org/docs/">Documentation</a> · <a href="https://youtu.be/wtd2yBssBUk">2-minute video</a> · <a href="#screenshots">Screenshots</a>

If Corvus saves you from bolting a WAF onto your reverse proxy, a star on GitHub helps other self-hosters find it.

</div>

| | Corvus | Nginx Proxy Manager | plain nginx |
|---|:---:|:---:|:---:|
| Web console for hosts and certificates | ✅ | ✅ | ❌ config files |
| Let's Encrypt with auto-renewal | ✅ | ✅ | 🧩 certbot or ACME module |
| Exploit-path blocking on by default, request body inspection | ✅ | ⚠️ exploit-path on/off switch only¹ | 🧩 ModSecurity |
| Automatic IP bans for repeat attackers | ✅ | 🧩 CrowdSec / fail2ban | 🧩 fail2ban |
| Rate limits | ✅ per host, with dry run | 🧩 custom config | 🧩 `limit_req` config |
| Country / IP / path / User-Agent rules | ✅ | ⚠️ IP access lists only¹ | 🧩 config + GeoIP2 module |
| Bot challenge without a CAPTCHA service | ✅ | ❌ | ❌ |
| Waiting room for traffic spikes | ✅ | ❌ | ❌ |
| Live traffic monitor and request log search | ✅ | ❌ log files | ❌ log files |
| Versioned config with rollback, each change tested with `openresty -t` | ✅ | ❌¹ | 🧩 by hand (`nginx -t`, your own backups) |

✅ built in · 🧩 needs extra config, a module or another tool · ⚠️ partly · ❌ not available.
¹ NPM facts from the Corvus maintainer's comparison, checked November 2026; NPM may have changed since. Corvus is young (1.x) and has no Docker-label config or SSO in front of apps — see the [full comparison](https://corvusgateway.org/docs/compare/) for where others fit better.

Corvus is a free, open-source (Apache-2.0), self-hosted **reverse proxy with a built-in web
application firewall (WAF)**. It is as easy to run as Nginx Proxy Manager (domains, forwarding
and free Let's Encrypt SSL in a few clicks in a web console), and it also **watches, protects and
controls** the traffic that passes through it: attack blocking on by default, automatic IP bans,
rate limits, a bot challenge, live monitoring and an access queue (waiting room) for traffic
spikes. One Docker container, every feature free, and no traffic is sent to a third-party cloud.
[How it compares](https://corvusgateway.org/docs/compare/) with Nginx Proxy Manager, Caddy, Traefik,
BunkerWeb, SafeLine and others.

<p align="center">
<img src="https://img.shields.io/badge/OpenResty-1.31-00b140?style=flat-square" alt="OpenResty 1.31">
<img src="https://img.shields.io/badge/Go-1.27-00add8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27">
<img src="https://img.shields.io/badge/React-18-61dafb?style=flat-square&logo=react&logoColor=black" alt="React 18">
<img src="https://img.shields.io/badge/i18n-9_languages-8250df?style=flat-square" alt="Console in 9 languages">
<img src="https://img.shields.io/badge/platform-amd64_|_arm64-555?style=flat-square&logo=docker&logoColor=white" alt="Platforms: amd64 and arm64">
<a href="https://scorecard.dev/viewer/?uri=github.com/corvus-gateway/corvus"><img src="https://api.scorecard.dev/projects/github.com/corvus-gateway/corvus/badge?style=flat-square" alt="OpenSSF Scorecard"></a>
<a href="https://www.bestpractices.dev/projects/16315"><img src="https://www.bestpractices.dev/projects/16315/badge" alt="OpenSSF Best Practices"></a>
<a href="https://corvusgateway.org/docs/reference/hardened/"><img src="https://slsa.dev/images/gh-badge-level3.svg" alt="SLSA Build Level 3"></a>
<a href="https://deepwiki.com/corvus-gateway/corvus"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
<a href="https://www.bestpractices.dev/projects/16315/baseline-1"><img src="https://www.bestpractices.dev/projects/16315/baseline" alt="OpenSSF Baseline"></a>
</p>

## Project Goal

Small teams usually end up with a reverse proxy for TLS, a separate WAF they never tune, and no
idea what is happening when a launch or an attack hits. Corvus puts these in one box with safe
defaults: basic attack detection works the moment a host is added, without writing a single rule,
and every advanced option stays optional. The goal is a gateway you can install in five minutes
and still trust on the day your traffic goes ten times higher.

Corvus is not a fork of Nginx Proxy Manager. It is a new implementation (OpenResty data plane,
Go control plane, React console) that can **import an existing NPM setup**.

## Features

**Proxy & TLS**
- Proxy hosts with wildcards, WebSocket and other upgrades (e.g. Headscale), HTTP/2, forced HTTPS and custom Nginx snippets (also for [gRPC services](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services))
- HTTP/3 (QUIC) per proxy host, off by default: it needs a certificate and UDP 443 published next to TCP 443 ([docs](https://corvusgateway.org/docs/proxy/http3/))
- Several backends per proxy host: requests spread round-robin, a failing backend skipped for 30 seconds (passive failover)
- Pages without a backend: a proxy host can serve a coming soon, maintenance or parked page (or your own HTML) with the status you choose, protections included; custom locations keep forwarding (e.g. `/api` during maintenance)
- Notes on hosts and streams, to remember what each one is for (searchable)
- Check connection: test a host's target from the gateway before saving (DNS, port, firewall, TLS), and see in the host list why visitors got a 502/504
- HTTPS backends: the backend's certificate is verified (on by default for new hosts), with an optional certificate name and your own trusted CA
- Custom locations: route paths (e.g. `/api`) to their own upstream, with the host's protections
- Redirection hosts: send domains to another domain (301/302/303/307/308, optionally keeping the path), with the same TLS and protection
- Free Let's Encrypt certificates (HTTP-01, or DNS-01 via Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP, with saved, reusable provider credentials) with automatic renewal, or upload your own (and replace it in place when it is renewed)
- Streams: forward TCP/UDP ports (databases, SSH, MQTT, game servers) to another host, with optional TLS termination and PROXY protocol (in and out) for TCP
- Unknown host names get a 404 page, a closed connection or a redirect: your choice
- Real client IP behind Cloudflare, trusted proxies or the PROXY protocol (FRP, HAProxy, load balancers); optional password protection per host
- Security header presets per host (basic / strict: nosniff, frame and referrer policy, report-only CSP, HttpOnly/SameSite/Secure cookie flags), never overriding what the app already sends
- Compression of text responses with gzip (on by default), and Brotli and Zstandard when you turn them on (`CORVUS_COMPRESSION`); per-host upload size limit and upstream timeout
- Every change is validated with `openresty -t`, applied atomically and can be rolled back
- The console shows when a new Corvus release is out, with a link to its release notes (can be turned off)

**Corvus Sentinel — security engine**
- Security rules: match IP, IP list, country, path, query, method, header or User-Agent list → block, allow, log or challenge, globally or per host
- IP and User-Agent lists kept up to date from a URL (e.g. Tor exit nodes, bad-bot lists; presets included), refreshed in the background and redeployed only when they change
- Large IP blocklists from a URL, with millions of entries (e.g. community lists of ~4 million addresses): merged into address ranges and kept in a compact file that all gateway workers share, so memory stays low even on small devices
- Browser challenge without third-party services: a JavaScript proof of work (adjustable difficulty) or a lightweight cookie check, with a signed, IP-bound pass cookie
- "Under attack" mode per host: challenge every visitor — switched on by hand, or automatically while requests per second or the share of blocked requests exceed a threshold (with alerts when it turns on and off)
- Request body inspection for JSON, form and multipart bodies (log or block)
- One-click **virtual patches** for recent CVEs (React2Shell, wp2shell, PHP-CGI, Vite, n8n …)
- Managed signature updates, accepted only when signed and newer (no tampering, no downgrade)
- Automatic IP bans for repeat offenders, with escalation and exemptions, also enforced on TCP/UDP streams; optional immediate bans on bad behaviour (too many 4xx responses per IP and site)
- Behaviour scenarios: ban clients that ask for many missing paths or sweep for sensitive files (`/.env`, `/.git/config` …); they start in simulation, so you see who would be banned first ([docs](https://corvusgateway.org/docs/security/behaviour/))
- Verified search engines and monitors (Googlebot, Bingbot, UptimeRobot …) get through under attack mode; clients that only borrow their User-Agent can be logged, challenged or blocked ([docs](https://corvusgateway.org/docs/security/bots/))
- Security exceptions for false positives: skip one detection, a category, the challenge or the access queue for chosen hosts, paths or addresses, with a reason, an expiry and an audit trail ([docs](https://corvusgateway.org/docs/security/exceptions/))
- The request log says why a request was refused, suggests the narrowest exception that would let it through, and previews what that exception would have changed over the last 7 days
- Rate limits with a dry-run mode; exploit-path blocking out of the box
- Login page in front of any proxy host: one shared PIN, or sign-in users in groups with optional two-step verification ([docs](https://corvusgateway.org/docs/security/login-page/))

**Access Queue**
- Admit visitors up to a capacity and queue the rest fairly during spikes
- Admission rate, fail-open / fail-closed policy, live active/waiting counts, emergency release
- Waiting page localized in 9 languages

**Monitoring & alerts**
- Live requests/s, status codes, p50/p95/p99 latency, per-host and per-path breakdown
- Request log search and CSV/JSON export, security events, persistent history with retention and log rotation
- Traffic sources in the request log without leaking secrets (referrer origin and UTM values only) and nginx combined export for GoAccess visitor statistics
- Alerts to Slack, Mattermost, Discord, Teams, Telegram or signed webhooks
- Prometheus `/metrics`, and an optional health listener (`/healthz`, `/readyz`) for load balancers, keepalived and container health checks

**Administration**
- Roles, MFA (TOTP + recovery codes), OIDC single sign-on, API tokens, admin recovery from the command line (`reset-admin`)
- Admin-console IP allowlist, audit log, deployment history
- SQLite by default or PostgreSQL; admin console in 9 languages with light and dark themes

**Hardened by default**
- Non-root containers with a read-only root filesystem and no Linux capabilities
- Redis protected by a generated password and a minimal ACL
- OpenResty built from signature-verified sources
- Secrets can stay in files (Docker or Kubernetes secrets): database URL, Redis password, DNS credentials, SSO and alert secrets
- Signed images (GHCR and Docker Hub) with SLSA Build Level 3 provenance, reproducible builds and a signed source archive ([docs](https://corvusgateway.org/docs/reference/hardened/))

## Screenshots

<p align="center">
  <img src="assets/screenshots/dashboard.png" alt="Dashboard" width="900">
</p>

| Traffic monitor | Security rules |
|:---:|:---:|
| <img src="assets/screenshots/traffic.png" alt="Traffic monitor"> | <img src="assets/screenshots/security-rules.png" alt="Security rules"> |
| **Proxy host** | **Access queues** |
| <img src="assets/screenshots/proxy-host.png" alt="Proxy host"> | <img src="assets/screenshots/access-queues.png" alt="Access queues"> |

## Quick Setup

1. [Install Docker](https://docs.docker.com/engine/install/) with the Compose plugin.
2. Create a `docker-compose.yml` file like this:

```yml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    restart: unless-stopped
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'   # HTTP/3
      - '9443:9443'
    volumes:
      - ./data:/data
```

This is the whole installation: gateway, admin console and access-queue store run in this one
container. See the [documentation](https://corvusgateway.org/docs/) for options.

3. Bring up your stack by running

```bash
docker compose up -d
```

4. Read the one-time setup token

```bash
docker compose logs corvus | grep setup_token
```

5. Log in to the admin console at `https://<your-server>:9443`, enter the token and create the
   first administrator. The console uses a self-signed certificate until you configure your own.

> [!TIP]
> Point your domain's DNS at the server, add a proxy host, and request a Let's Encrypt
> certificate in the same form.

### Upgrading

```bash
docker compose pull
docker compose up -d
```

Settings, certificates and history in `./data` are kept; database changes are applied
automatically on start.

## Documentation

Configuration, the hardened install, forward hosts, streams, backups, migrating from Nginx Proxy
Manager, security rules, the access queue and troubleshooting are covered in the
**[documentation](https://corvusgateway.org/docs/)** (English · [한국어](https://corvusgateway.org/ko/docs/)).

A step-by-step tutorial book in Korean is on [WikiDocs](https://wikidocs.net/book/22096).

## Performance

Measured on 22 December 2026 with the [benchmark workflow](docs/benchmark.md) on a GitHub-hosted
`ubuntu-24.04` runner (4 vCPU Intel Xeon 6975P-C), commit `522c6ab`: each gateway pinned to
**2 vCPU**, wrk and the backend on the other two, 64 keep-alive connections, 20 s per scenario,
`GET /` with a 3-byte response. All rows come from one run.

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

The WAF rows compare by role, not detection coverage: the OWASP CRS at paranoia level 1 covers far
more attack classes than Corvus' built-in exploit patterns and also inspects responses; the
CrowdSec bouncer checks only the client address. The CrowdSec row counts the OpenResty and local
API containers. Traefik with the Coraza WAF plugin is not in the table: under 64 connections it ran
out of memory ([details](docs/benchmark.md#how-the-waf-scenarios-are-set-up)).

With a default host Corvus reaches about 55 % of plain nginx's throughput. With the headers and
cookies a browser sends it reaches about 36 %; Corvus checks its exploit patterns against every
header value and cookie, and nginx was not run with these headers (the other rows send only
`Host`), so the gap to nginx for such requests is not measured. Exploit blocking on its own costs
a few percent; the full protection set (30 rules with a 1,000-CIDR list, exploit blocking,
security headers and a rate limit) brings Corvus to about 43 % of nginx.

In the same run Nginx Proxy Manager reached about 10 % of nginx (it opens a new backend connection
for every request) and Traefik about 20 %, so with default settings Corvus served about 5.5 times
as many requests as Nginx Proxy Manager and about 2.8 times as many as Traefik. Traefik used less
memory (50 MB against 94 MB). nginx with ModSecurity and the CRS reached about 2,700 req/s, and
Corvus with exploit blocking about 30 times that, with far narrower detection. The CrowdSec bouncer
served about 8 % more than Corvus' default host, since it only looks up the client address.

**Caveats:** one GitHub runner type, with the load generator on the same machine and tiny
responses, so the rows measure per-request overhead, the least favourable case for anything that
does more than nginx. Ratios differ on other CPUs; on the same CPU model the throughput of two
runs agreed within about 2 %. The numbers are for comparing scenarios and versions, not capacity
guarantees. Memory includes Corvus' control plane and embedded Valkey. Method and full results:
[docs/benchmark.md](docs/benchmark.md).

## Development

```bash
npm --prefix web ci && npm --prefix web run build      # admin UI → embedded into the Go binary
go test ./control/...                                   # unit tests
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # console only, no OpenResty
```

| Path | Contents |
|---|---|
| `gateway/` | Data plane: OpenResty + Lua (rules, body inspection, access queue) |
| `control/` | Control plane (Go): settings DB, config generation, deploy/rollback, API |
| `web/` | Admin console (React + Vite + TypeScript) |
| `deploy/` | Dockerfile, verified OpenResty build, Compose files, integration tests |
| `tools/` | Load-test and rule-bundle signing tools |

Questions, bug reports, ideas and contributions: see [where to go](https://corvusgateway.org/docs/community/) and the [contributor guide](https://corvusgateway.org/docs/contributing/).

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## AI use

Corvus is developed with the help of an AI coding assistant. Where and how much it is used, and how every change is checked, is described in [AI-DECLARATION.md](AI-DECLARATION.md).

## License

[Apache License 2.0](LICENSE) © 2026 Jikwang Moon.
IP-to-country data by [DB-IP](https://db-ip.com) (CC BY 4.0). See [NOTICE](NOTICE).
