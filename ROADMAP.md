# Roadmap

Corvus aims to be a reverse proxy that is as easy to run as Nginx Proxy Manager and protects the
services behind it without extra tools. The project prefers fewer, well-supported features and a
simple console over a long feature list.

This roadmap covers roughly the next twelve months (from November 2026). It is a direction, not a
promise; priorities change with user feedback. Ideas and votes are welcome in
[Discussions](https://github.com/corvus-gateway/corvus/discussions) and
[issues](https://github.com/corvus-gateway/corvus/issues).

## Now

- **Reliability first.** Bug-fix releases for problems reported by users, each tested as a release
  candidate before the final version.
- **Tests.** Keep test coverage of all Go and gateway Lua code at 80% or more (enforced in CI;
  [numbers and scope](docs/assurance/test-coverage.md)) and extend the integration suite (`deploy/dev/itest.sh`) to more gateway scenarios.
- **Help for contributors.** Smaller console fixes, tests and docs collected in issues labelled
  [`good first issue`](https://github.com/corvus-gateway/corvus/labels/good%20first%20issue), with
  quick reviews. More than 40 people have had pull requests merged since November 2026.

## Next

- **HTTP/3 (QUIC)** on proxy hosts, as an option per host. It is the most requested missing
  feature; it is left out of the build today to keep the attack surface small, so it comes with
  its own tests, limits and an off switch.
- **Brotli and Zstandard compression** of responses, next to the existing gzip.
- **Published comparison benchmarks** with Traefik and plain nginx on the same machine, using the
  existing benchmark workflow.
- **Translations** of the console reviewed by native speakers (de, es, fr, ja, ru, zh). Started:
  contributors have fixed wording in several languages; the rest is tracked in
  [#93](https://github.com/corvus-gateway/corvus/issues/93).
- **Migration from Nginx Proxy Manager:** cover more of the settings people bring over, based on
  reports from real migrations.
- **A ban list that a firewall bouncer on the host can read,** so repeat offenders are dropped
  before they reach nginx (streams already refuse banned clients).

## Later

- Better tuning help for security rules and the access queue, driven by false-positive reports.
- **More behaviour scenarios,** such as password guessing against apps behind Corvus, with
  challenge or throttling as well as bans.
- **Generic attack detection** (SQL injection, XSS) with libinjection and a curated subset of the
  OWASP Core Rule Set, using the same per-path exceptions.
- **Bot score and stronger challenges,** and optional integration with an existing CrowdSec.
- A second maintainer, so that reviews and releases do not depend on one person.

## Done recently

- **Fine-grained exceptions for false positives:** turn off one detection or one feature for one
  path, method or address, and find the log entry for a blocked request from its reference (1.11.0).
- **IP bans on TCP/UDP streams** (1.11.0).
- **Verified search engines and monitors** pass challenges and under-attack mode; clients that only
  claim to be one are blocked (1.11.0).
- **Behaviour scenarios** for path probing and sensitive-file sweeps, starting in simulation, and
  DNS-01 certificates with Route 53, Google Cloud DNS and RFC2136 (next release).
- **Self-hosted apps behind Corvus:** Headscale and other upgrade protocols on WebSocket hosts
  (1.10.13), gRPC services ([guide](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services)),
  and guides for Home Assistant and Cloudflare Tunnel.
- **HTTPS backends** can have their certificate verified, with an optional trusted CA (1.10.9).
- **Secrets from files** such as Docker secrets for the database, Redis and setup token (1.10.9),
  and for DNS provider credentials, the SSO client secret and alert channel secrets, which are read
  again on each use so they can be rotated without a restart (1.10.14,
  [guide](https://corvusgateway.org/docs/proxy/certificates/#secrets-from-a-file)).
- **Accessibility:** an automated axe-core check of the console and gateway pages, with 222 issues
  fixed (1.10.9).
- **Supply chain:** images on Docker Hub as well as GHCR, a signed source archive and reproducible
  builds (1.10.9), and the [OpenSSF Best Practices](https://www.bestpractices.dev/projects/16315)
  passing badge.
- **Login page** in front of any proxy host: one PIN, or sign-in users in groups with optional
  two-step verification (1.10.0).
- **Release integrity:** signed container images, and an SBOM, SLSA Build Level 3 provenance and
  signed checksums attached to every GitHub release.
- **Installation guides** for TrueNAS SCALE, Unraid, Synology and a plain `docker run`.

## Not planned

**Running several Corvus instances with shared state** is not planned until there is real demand
for it. For two machines, the [warm standby guide](https://corvusgateway.org/docs/guides/standby-pair/)
covers failover with keepalived. If you need more than that, please say so in an issue.


To keep Corvus small and easy to operate, these are out of scope for now: load balancing beyond
the simple round-robin over a proxy host's backends (active health checks, weights, sticky
sessions), forward authentication for other apps, and client-certificate (mTLS) authentication.
