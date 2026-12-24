---
description: "Environment variables Corvus reads at startup, set under environment: in docker-compose.yml."
---

# Configuration

Corvus is configured in the console. A few settings that must be known before it starts are
environment variables: set them under `environment:` in `docker-compose.yml` and run
`docker compose up -d`.

```yaml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    environment:
      CORVUS_ADMIN_HOSTS: corvus.example.com,203.0.113.10
      PUID: 1000
      PGID: 1000
```

| Variable | Description |
|---|---|
| `CORVUS_ADMIN_HOSTS` | Extra names/IPs for the admin console certificate, e.g. `corvus.example.com,203.0.113.10`. When you add one later, the self-signed certificate is created again (with a new key) at the next start; a certificate you placed in `/data/certs/default` yourself is kept. Entries are host names or IP addresses without `https://`, a port or a path; anything else is left out of the certificate with a warning in the log |
| `CORVUS_ADMIN_LISTEN` | Address and port for the admin console and API (default `:9443`). Since 1.12.2, a bare port such as `9443` is accepted, and an invalid value stops startup. If changed, update the `ports:` mapping in `docker-compose.yml`; streams cannot use this port |
| `CORVUS_HEALTH_LISTEN` | Address of an optional health listener for keepalived, load balancers and container health checks, e.g. `127.0.0.1:9200` or `:9200` (default: off). It answers `GET` without signing in, with a single word and nothing else. `/healthz` answers `ok` while Corvus runs. `/readyz` answers `ready`, or status `503` and the reason: `starting` (the configuration is still being deployed at startup), `stopping` (shutting down), `gateway-down` (the gateway is not running or not answering), `safe-mode` (the gateway runs the [safe configuration](troubleshooting.md#gateway-stopped) and serves none of your sites), `no-config` (nothing has been deployed yet) or `db-down` (the database does not answer). With `CORVUS_GATEWAY=false` only the database counts. Publish the port only to `127.0.0.1` or a trusted network, never to the internet. Streams cannot use this port. An invalid value, or a port Corvus already listens on (80, 443, the admin port, 9180, 9181 or the bundled Valkey port 6379), is logged and the listener stays off. The image's own Docker health check is not changed by it; see [A standby Corvus](../guides/standby-pair.md#readiness) for an example |
| `CORVUS_GATEWAY=false` | Run only the console and API without starting the gateway (OpenResty). Proxy hosts, streams and certificates can be edited, but nothing is served. It also skips the supervisor, the bundled Valkey access-queue store, the `gateway network` startup log, the internal gateway keys, pushes of bans, bad-behaviour hits, under-attack activations and sign-in session versions, the stream ban snapshot, and gateway/stream polling (log drops, behaviour scenarios, stream bans). Use it for development without OpenResty (see `CONTRIBUTING.md`) or on a node whose readiness only depends on the database (`CORVUS_HEALTH_LISTEN`). Default: `true` |
| `CORVUS_ADMIN_CERT` | PEM path inside the container for the admin TLS certificate (default `/data/certs/default/fullchain.pem`). Must be set together with `CORVUS_ADMIN_KEY`; setting only one stops startup with an error. Used only with `CORVUS_ADMIN_TLS` enabled and read at startup |
| `CORVUS_ADMIN_KEY` | PEM path inside the container for the admin TLS private key (default `/data/certs/default/privkey.pem`). Must be set together with `CORVUS_ADMIN_CERT`. Used only with `CORVUS_ADMIN_TLS` enabled and read at startup |
| `CORVUS_DB_URL` | Use PostgreSQL instead of SQLite, e.g. `postgres://corvus:…@db:5432/corvus`. When the database is on another machine, add `?sslmode=verify-full` (and `sslrootcert=` for a private CA) so the connection is encrypted and the server's certificate is checked; without `sslmode` the driver encrypts only if the server offers it and does not verify |
| `CORVUS_REDIS_HOST` | Use an external Redis/Valkey for the access queue (several gateways sharing one queue); with `CORVUS_REDIS_USER` and `CORVUS_REDIS_PASSWORD` for authentication. Needs Redis 6.2 or later, or any Valkey. Default: built-in |
| `CORVUS_REDIS_USER` | Username for external Redis/Valkey authentication. Default: `corvus` |
| `CORVUS_REDIS_PORT` | Port of the built-in access-queue store on 127.0.0.1 (default `6379`). An invalid value stops startup. Change it with `network_mode: host` if the host already uses 6379 |
| `CORVUS_REDIS_MAXMEMORY` | Memory limit of the built-in access-queue store (Valkey). Default: `256mb` |
| `CORVUS_REDIS_LUA_MODULE` | Path of the Lua engine module that the built-in access-queue store (Valkey) loads at start. Default: `/usr/lib/valkey/modules/lua.so`, which the image contains. The access queue needs it; leave it alone with the official image. The module is loaded only when the file exists, so an empty value or a path that does not exist starts the store without it: only for a custom image whose Valkey has Lua built in. Not used with `CORVUS_REDIS_HOST` |
| `CORVUS_GEOIP` | Disable monthly downloads of the DB-IP Lite country database used by country conditions in security rules by setting to `off`. Default: `on` |
| `CORVUS_GEOIP_URL` | Download the DB-IP Lite country CSV (`.csv.gz`) from this URL instead of the default monthly URLs. Useful for mirrors or installations without internet access. Default: monthly DB-IP Lite URLs |
| `CORVUS_IMPORT_DIR` | Directory with read-only NPM volumes for [Import from NPM](../getting-started/migrate-npm.md) |
| `CORVUS_RULES_URL` | Optional URL of a signed managed-rules bundle |
| `CORVUS_SETUP_TOKEN` | Choose the one-time [setup token](../getting-started/install.md#3-read-the-setup-token) yourself (at least 12 characters) instead of reading a random one from the logs. Only used while no administrator exists |
| `CORVUS_DB_URL_FILE`, `CORVUS_REDIS_PASSWORD_FILE`, `CORVUS_SETUP_TOKEN_FILE` | Read that value from a file instead of the environment, e.g. a [Docker secret](https://docs.docker.com/compose/how-tos/use-secrets/) at `/run/secrets/corvus_db_url`. The file holds only the value; replace it and restart the container to rotate the credential. Setting both the variable and its `_FILE` form is an error |
| `CORVUS_SECRETS_DIR` | Directory for secrets entered in the console as a file reference (default `/run/secrets`, where Docker mounts secrets; on Kubernetes mount the Secret volume below it or set this variable to its `mountPath`). A DNS credential, the SSO client secret or an alert channel's secret entered as `file:/run/secrets/<name>` is read from that file each time it is used, so replacing the file rotates it without a restart; see [Secrets from a file](../proxy/certificates.md#secrets-from-a-file). Files outside this directory, also through symbolic links, and the files of Corvus's own `*_FILE` settings are refused |
| `CORVUS_CA_BUNDLE` | PEM file with the public CAs used to [verify HTTPS backends](../proxy/proxy-hosts.md#https-backends-certificate-verification) (default `/etc/ssl/certs/ca-certificates.crt`). A host's own **Trusted CA certificate** replaces it for that host |
| `CORVUS_UPDATE_CHECK=false` | Don't check for new releases. By default Corvus asks GitHub for the latest release twice a day (nothing about your installation is sent) and shows **Update** with a link to the release notes at the bottom of the console's sidebar |
| `CORVUS_ADMIN_TLS=false` | Serve the admin console over plain HTTP instead of HTTPS, for a reverse proxy in front of it that handles TLS. Custom `CORVUS_ADMIN_CERT` and `CORVUS_ADMIN_KEY` values are ignored with a startup warning. Session cookies are marked *Secure* only when a trusted proxy (a Corvus proxy host, or one listed in `CORVUS_ADMIN_TRUSTED_PROXIES`) sends `X-Forwarded-Proto: https`; keep port 9443 reachable only from that proxy or a trusted network |
| `CORVUS_ADMIN_TRUSTED_PROXIES` | Reverse proxies in front of the admin console whose `X-Forwarded-For` and `X-Forwarded-Proto` are trusted, e.g. `10.0.0.5,172.30.0.0/16`. Corvus's own proxy hosts need no entry. Only list addresses that nobody else can connect from |
| `CORVUS_ADMIN_ALLOW_ANY=1` | Recovery switch if you locked yourself out with the admin allowlist; remove it once you can sign in again. Since 1.12.2, `true` works too, Corvus logs a warning while it is on, and a value that is not a boolean is logged and the allowlist stays on. In 1.12.1 and earlier only `1` turns it on |
| `CORVUS_RESOLVER` | DNS server for forward hosts. Separate several servers with spaces; an IPv6 address may be written with or without brackets (with a port, brackets are required: `[2001:db8::1]:53`). An invalid value is logged as a warning and the default is used. Default: Docker's DNS, or the first `nameserver` of `/etc/resolv.conf` with host networking. The `gateway network` startup log line shows the resolver in use. The optional [reverse DNS check of verified bots](../security/bots.md#confirm-crawlers-with-reverse-dns) queries the first server and needs it to be an IP address (optionally with a port) |
| `CORVUS_ACME_RESOLVER` | *Since 1.12.2.* DNS servers Corvus asks during DNS-01 certificate checks (finding the zone and its nameservers, waiting for the TXT record). Written like `CORVUS_RESOLVER`: separate several with spaces, e.g. `1.1.1.1 1.0.0.1`; a port may be added, and an IPv6 address may be written with or without brackets (with a port, brackets are required: `[2001:db8::1]:53`). An invalid value is logged as a warning and ignored. Default: empty, which uses the servers in `/etc/resolv.conf`. Set it when the local DNS holds its own copy of the zone (see [Troubleshooting](troubleshooting.md#dns01-split-horizon)). Read once at startup; when it is set, the startup log shows the servers in use |
| `CORVUS_SCENARIO_DICT_MB` | Memory for the counters of the [behaviour scenarios](../security/behaviour.md#memory), in megabytes (8–256, default `16`). An invalid value is logged and the default used. Full memory only misses detections |
| `CORVUS_LOOPBACK=container` | Make `127.0.0.1`/`localhost` forward hosts point at the container itself instead of the Docker host |
| `CORVUS_SUPERVISOR` | `auto` (default): when Corvus is the container's first process (PID 1), a small supervisor runs in its place and starts the control plane as its child. If the control plane stops unexpectedly (a crash, or the kernel ends it for lack of memory), the gateway keeps serving with its bans, counters and login sessions in memory, and the control plane starts again within seconds and takes it over; see [The control plane restarted](troubleshooting.md#control-plane-restarted) · `on`: also when Corvus is not PID 1 (for example under `docker run --init`) · `off`: no supervisor, the control plane is PID 1 as in earlier versions |
| `CORVUS_IPV6` | `auto` (default): also listen on IPv6 when the system has it · `off`: IPv4 only · `on`: always listen on IPv6 and resolve forward hosts to IPv6 addresses too |
| `CORVUS_HTTP3` | `on` (default): proxy hosts with [HTTP/3](../proxy/http3.md) switched on are also served over QUIC · `off`: no host is, and the gateway opens no UDP socket for HTTP/3, whatever the hosts say |
| `CORVUS_HTTP3_PORT` | The UDP port browsers are told to use for HTTP/3 (`Alt-Svc`): the port clients reach from the internet, after any router or NAT forwarding, which is not always the port Docker publishes. With `8443:443/udp` and a router that forwards UDP 443 to 8443, leave it at `443`. Default: `443` |
| `CORVUS_COMPRESSION` | Response compression the gateway offers: words out of `gzip`, `br` (Brotli) and `zstd` (Zstandard), separated by spaces or commas, or `off`. Default: `gzip`, as in versions before Brotli and Zstandard. Brotli and Zstandard are opt-in: each response they compress holds about 0.5 MB (Brotli) or 1 MB (Zstandard) of gateway memory while it is sent, against about 0.2 MB for gzip, and Zstandard is sent even to a client that refuses it with `zstd;q=0`. When a client accepts several, it gets `zstd`, then `br`, then `gzip`. A value with an unknown word is logged and the default used |
| `PUID` / `PGID` | User and group the container runs as and that owns `./data` (default `10001`), e.g. your NAS user |
| `CORVUS_ACME_DIRECTORY` | ACME directory URL of another CA instead of Let's Encrypt, e.g. a private step-ca `https://ca.internal/acme/acme/directory` |
| `CORVUS_ACME_DIRECTORY_SUFFIX` | Use `CORVUS_ACME_DIRECTORY` only for certificates whose domains all end with this suffix, e.g. `.home.arpa` (write the leading dot); other certificates come from Let's Encrypt. Default: empty, `CORVUS_ACME_DIRECTORY` is used for every certificate. Has no effect unless `CORVUS_ACME_DIRECTORY` is set. See [Another ACME CA](../proxy/certificates.md#another-acme-ca) |
| `LEGO_CA_CERTIFICATES` | PEM file(s) of a private CA the ACME client should trust (mount it into the container), e.g. `/data/ca.pem`. The client then trusts only these CAs, not the system's |
| `LEGO_CA_SYSTEM_CERT_POOL` | Set to `true` to trust the system's CAs as well as `LEGO_CA_CERTIFICATES`. Needed when some certificates still come from Let's Encrypt (`CORVUS_ACME_DIRECTORY_SUFFIX`) |

`CORVUS_GATEWAY`, `CORVUS_UPDATE_CHECK` and `CORVUS_ADMIN_TLS` take `true`/`false` (or `1`/`0`), and any other value is ignored with a warning in the log at startup; `CORVUS_GEOIP`, `CORVUS_SUPERVISOR`, `CORVUS_IPV6`, `CORVUS_HTTP3` and `CORVUS_COMPRESSION` take the words shown in their rows and `CORVUS_LOOPBACK` takes `host` (default) or `container` (exactly, in lower case); any other value is ignored with a warning in the log at startup.

The image's Docker health check asks the gateway. On a node that runs without it
(`CORVUS_GATEWAY=false`), set `CORVUS_HEALTH_LISTEN` and point the check at the health listener
instead:

```yaml
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:9200/healthz"]
```

## Data directory

| Path in `./data` | Contents |
|---|---|
| `corvus.db` | Settings database (SQLite) |
| `secrets/` | Encryption keys. **Back this up** |
| `certs/` | Certificates |
| `nginx/` | Generated configuration versions |
| `history/` | Traffic history and request logs |
| `geoip/` | DB-IP Lite country database (downloaded monthly; set `CORVUS_GEOIP=off` to disable updates) |

The container runs as the unprivileged user `10001` (or `PUID`) and takes ownership of `./data` on
first start.
