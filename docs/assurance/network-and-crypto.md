# Network paths, credentials and cryptography

Evidence for the cryptography claims of the [security assurance case](../SECURITY-ASSURANCE.md):
every network connection Corvus opens or accepts, how each credential and private key is stored and
replaced, and which algorithm each use depends on. File references are relative to the repository
root. Checked against the source in December 2026; the tests named here run in CI.

## 1. Network paths

"Verified" means the peer's certificate chain **and** host name are checked before any request
data is sent; a failed check aborts the TLS handshake.

### Connections Corvus accepts

| Path | Protocol | TLS versions and suites | Source |
|---|---|---|---|
| Visitors → gateway `:443` (and TLS streams) | HTTPS (HTTP/1.1, HTTP/2), TLS-terminated TCP; HTTP/3 over QUIC on UDP `:443` for proxy hosts that switch it on (none by default; `CORVUS_HTTP3=off` disables it) | TLS 1.2 and 1.3 only (QUIC: TLS 1.3 through OpenSSL's QUIC TLS API; OpenSSL's own QUIC stack is not compiled in, `no-quic`); no 0-RTT early data; QUIC Retry address validation; ECDHE with AES-GCM or ChaCha20-Poly1305 (TLS 1.2), the TLS 1.3 suites; session tickets off. SSLv3, TLS 1.0, TLS 1.1, compression and legacy algorithms are not compiled into OpenSSL (`no-ssl3 no-tls1 no-tls1_1 no-comp no-legacy no-weak-ssl-ciphers`) | `control/internal/compiler/templates/nginx.conf.tmpl` (`ssl_protocols`, `ssl_ciphers`, http and stream), `deploy/openresty/build.sh` |
| Visitors → gateway `:80` | HTTP | Plain by design (ACME HTTP-01, redirect to HTTPS). A host answers on HTTP until the operator gives it a certificate; **Force HTTPS** redirects and sends HSTS | `host.conf.tmpl` |
| Administrators → console `:9443` | HTTPS | Go `crypto/tls`, `MinVersion` TLS 1.2, Go's default suites (ECDHE, AEAD). Plain HTTP only with the explicit `CORVUS_ADMIN_TLS=false` (behind another TLS proxy) | `control/cmd/corvus-control/main.go` (`TLSConfig`) |
| Streams (TCP/UDP forwarding) | Pass-through | Bytes are forwarded unchanged; with a certificate on the stream the gateway terminates TLS as above | `stream.conf.tmpl` |

### Connections Corvus opens

| Path | Protocol and default | Certificate and name verified | Plain text possible? | Source / test |
|---|---|---|---|---|
| Gateway → backend, scheme `http` | HTTP | n/a | Yes: the operator chose `http` for that host (typical for a service on the same host or Docker network) | `host.conf.tmpl` |
| Gateway → backend, scheme `https` | TLS 1.2/1.3, SNI | **Yes for hosts created from 1.10.9 on** (`proxy_ssl_verify on`, `proxy_ssl_trusted_certificate`, `proxy_ssl_name`, `proxy_ssl_verify_depth 3`, `proxy_ssl_protocols TLSv1.2 TLSv1.3`): public CAs by default, or the host's own CA bundle; the expected name is the forward host or the host's *Certificate name*. **Off** for hosts created earlier or imported from NPM (stored explicitly, shown with a warning) and for hosts where the operator turned it off | No (TLS always; only the verification can be turned off per host) | `compiler.go` (`target.VerifyDirectives`), `validate/backendtls.go`; tests `compiler/backend_tls_test.go`, `api/backend_tls_test.go`, `store/backend_tls_test.go`, `deploy/dev/itest.sh` "[backend certificate verification]", `deploy/dev/upgrade-test.sh` |
| Gateway → backend of a stream | TCP/UDP pass-through | n/a (Corvus does not originate TLS; the client's TLS, if any, reaches the backend end to end) | n/a | `stream.conf.tmpl` |
| Gateway → console on `:9443` (host that proxies the console) | HTTPS | Yes: exactly the console's self-signed default certificate is trusted, name `localhost` | No | `compiler.go` (`consoleVerified`) |
| Gateway (Lua) → access-queue store | Redis protocol to the built-in Valkey on `127.0.0.1` with ACL user and password | n/a (loopback inside the container) | An external store (`CORVUS_REDIS_HOST`) is reached **without TLS**: use it only on a private network. Known limitation | `gateway/lua/corvus/waitroom.lua`, `control/internal/live/live.go` |
| Gateway (Lua) → control plane | Unix datagram socket (access log), Unix stream socket (sign-in check), loopback HTTP `127.0.0.1:9180/9181` (status, ACME challenges) | n/a (same container) | Internal only | `accesslog.lua`, `host.conf.tmpl` |
| Control plane → connection check of a backend | As the gateway will: TLS 1.2+, verified when the host verifies | Mirrors the host's setting | No | `conncheck/conncheck.go`; `conncheck/verify_test.go`, `api/conncheck_test.go` |
| Control plane → OIDC identity provider (discovery, token, JWKS, userinfo) | HTTPS required; `http` only for an issuer on `localhost` | Yes (Go default verification, system CAs); redirects not followed | Only `http://localhost…` issuers (development) | `sso/sso.go` (`CheckIssuer`, `guardTransport`); `sso/tlsverify_test.go` |
| Control plane → ACME CA (Let's Encrypt) and DNS provider APIs | HTTPS (lego) | Yes (system CAs; `LEGO_CA_CERTIFICATES` replaces them with a private ACME CA, unless `LEGO_CA_SYSTEM_CERT_POOL=true` keeps both) | No | `acme/acme.go`, `acme/providers.go` |
| Control plane → IP/User-Agent list feeds | HTTPS only (`http://` URLs are refused), public addresses only | Yes | No | `validate/rules.go` (`FeedURL`), `feeds/feeds.go`; `feeds/tlsverify_test.go` |
| Control plane → managed rule bundle (`CORVUS_RULES_URL`) | HTTPS only | Yes, and the bundle must carry a valid Ed25519 signature and a newer version | No | `sigs/sigs.go` |
| Control plane → GeoIP database, Cloudflare ranges, update check | HTTPS (fixed URLs; `CORVUS_GEOIP_URL` for a mirror) | Yes | A mirror URL chosen by the operator may be `http` | `geoip/geoip.go`, `netcfg/netcfg.go`, `update/update.go` |
| Control plane → alert channels (Slack, Mattermost, Discord, Teams, Telegram, webhook) | HTTPS; a webhook URL may be `http://` if the operator enters one (self-hosted chat on the LAN) | Yes for `https` | Only an `http://` URL the operator entered | `alerts/send.go`; `alerts/tlsverify_test.go` |
| Control plane → PostgreSQL (`CORVUS_DB_URL`, optional) | PostgreSQL protocol; TLS as the URL says | With `sslmode=verify-full` (recommended whenever the database is on another machine). The driver's default (`prefer`) encrypts when the server offers it but does not verify | Yes, depending on the URL | `store/store.go` |
| Control plane → MySQL/MariaDB of an NPM installation (import only) | MySQL protocol | Public addresses: TLS with verification required. Local and private addresses: TLS when offered | Local/private only | `npmimport/npmimport.go` (`mysqlTLSMode`) |
| Control plane → gateway | Loopback HTTP (`127.0.0.1:9180`) with a per-start key | n/a | Internal only | `gateway/gateway.go`, `autoban`, `underattack`, `signin` |

There is no code path that sets `InsecureSkipVerify` except the connection check for a host whose
verification the operator turned off (`conncheck.go`, mirrored setting).

### Private headers are not sent before verification

With verification on, nginx verifies the backend's certificate during the TLS handshake and closes
the connection on failure; the HTTP request (request line, `Cookie`, `Authorization`, body) is only
written after a successful handshake. The integration suite proves it on the built image: a backend
that logs every request with its `Cookie` and `Authorization` headers is put behind a host, requests
with a random secret in both headers are sent through the gateway, and

- an untrusted CA → `502`, the secret never appears in the backend's log;
- a trusted CA but another name → `502`, the secret never appears;
- a trusted CA and the right name → `200`, the secret appears once;
- verification off (explicit) → `200`, the secret appears once.

The Go clients (alerts, OIDC, feeds) have the same test with a counting TLS server: zero requests
arrive when the certificate is not trusted.

## 2. Credentials and private keys

Nothing is compiled in except the public key that verifies managed rule bundles. Everything below
can be replaced without rebuilding the image.

| Credential / key | Where it is kept | Protection | How it is replaced |
|---|---|---|---|
| Data key (encrypts the secrets kept in the database) | File `/data/secrets/data_key` | Mode 0600 in a 0700 directory, service user only | Replace the file (sealed settings must then be entered again) |
| Access-queue HMAC key, debug key, built-in store password | Files `/data/secrets/waitroom_hmac`, `debug_key`, `redis_password` | 0600 | Delete or replace the file and restart (visitors in a queue get new tickets) |
| TLS private keys of certificates (ACME, uploaded, default) | Files `/data/certs/<id>/privkey.pem` | 0600, directory 0750; never returned by the API | Renewed automatically (ACME), or *Replace* in the console / `PUT /api/certificates/{id}` |
| Console TLS key | File (`CORVUS_ADMIN_KEY`, default the self-signed default certificate) | 0600 | Point the variable at another file and restart |
| Database URL with its password, external store password, preset setup token | Environment, or a **file** named by `CORVUS_DB_URL_FILE`, `CORVUS_REDIS_PASSWORD_FILE`, `CORVUS_SETUP_TOKEN_FILE` (Docker/Kubernetes secrets) | As the secret store provides | Replace the file and restart |
| Private CA for backends | Per host (`backend_tls.ca`, public certificates only: keys are refused) or file `CORVUS_CA_BUNDLE` | Public data | Console/API, or replace the file |
| Console/gateway internal keys | Memory only, new at every start | – | Restart |
| Administrator passwords | Database, bcrypt hash (cost 12) | One-way | Console, `corvus-control reset-admin` |
| Sign-in users of the login page, access-list passwords, host PIN | Database, bcrypt hashes (access lists also accept `$apr1$` hashes created by old versions or imported from NPM until the password is next set) | One-way | Console/API |
| Session tokens, API tokens, recovery codes | Database, SHA-256 of a random 256-bit (sessions, API tokens) value; the token itself is shown once | One-way | Sign out / revoke / create a new token |
| TOTP secrets (administrators, sign-in users) | Database, AES-256-GCM with the data key (`v1:` prefix) | Encrypted; never returned | Re-enrol |
| DNS provider credentials (DNS-01) | Database, AES-256-GCM with the data key | Encrypted; never returned | *Certificates → DNS credentials* (one saved credential serves all certificates that use it) |
| ACME account key | Database, AES-256-GCM with the data key | Encrypted | Created automatically; delete the row to register a new account |
| Alert channel targets (webhook URLs, bot tokens, HMAC secrets) | Database, AES-256-GCM with the data key | Encrypted; masked in the API | Console/API |
| OIDC client secret | Database, AES-256-GCM with the data key | Encrypted; never sent to the browser | Console/API |
| Rule-bundle verification key | Public key in the binary; the private key is offline | Public data | New release (see GOVERNANCE.md, *Continuity*) |

So: every **private key** and every **start-up credential** can live in a file separate from the
configuration, the database and the logs. Credentials an administrator enters in the console at run
time (DNS tokens, alert targets, the OIDC client secret, TOTP secrets) are kept in the configuration
database, each value encrypted with a key that is itself a separate file; they are replaced through
the console or API. They cannot currently be referenced from a file (for example
`file:/run/secrets/cloudflare_token`); that would be a per-credential "secret reference" feature.

Logs: secrets are redacted before logging (`alerts/send.go` strips URL paths and queries; tests
`alerts/leak_test.go`), and the setup token is the only credential ever printed, once, on purpose.

## 3. Algorithms and how each could be changed

| Use | Algorithm today | Can it be switched without a redesign? |
|---|---|---|
| TLS for visitors | TLS 1.2/1.3, ECDHE, AES-128/256-GCM, ChaCha20-Poly1305; ECDSA P-256 or RSA certificates (uploaded certificates may be either; ACME orders EC P-256) | Yes, negotiated per connection. An operator can narrow protocols and suites today with `ssl_protocols` / `ssl_ciphers` / `ssl_conf_command` in a host's advanced configuration; the defaults change with a release |
| TLS to backends and other servers | TLS 1.2/1.3 negotiated by OpenSSL / Go | Yes, negotiated; `proxy_ssl_protocols` / `proxy_ssl_ciphers` per host |
| Password hashes | bcrypt (`$2a$`), cost 12 (console) / 6 for HTTP Basic files checked by nginx on every request | The stored value is self-describing (`$2a$…`, `$apr1$…`): a new scheme can be added next to bcrypt and hashes upgraded at the next sign-in. Not implemented for a second scheme today |
| Secrets in the database | AES-256-GCM, random 96-bit nonce | Stored with a version prefix (`v1:`), so a `v2:` format can coexist; the key is a file |
| Queue and challenge cookies | HMAC-SHA-256 | Tokens carry a key id, and the gateway code can accept a previous key next to the current one, so keys rotate without a redesign; the hash function is fixed in code |
| Webhook signatures | HMAC-SHA-256, header value `sha256=<hex>` | The algorithm name is part of the value, so another can be added |
| Session/API tokens | 256-bit random, stored as SHA-256 | Not negotiable; changing it means new tokens (users sign in again) |
| TOTP | HMAC-SHA-1, 6 digits, 30 s (RFC 6238 defaults, what authenticator apps support) | Fixed by interoperability. HMAC-SHA-1 is not affected by the SHA-1 collision attacks |
| Rule-bundle signatures | Ed25519, one public key in the binary | A new key or algorithm needs a release; bundles are optional and gateways keep working without them |
| Proof-of-work challenge | SHA-256 | Fixed in code; not a confidentiality or authenticity mechanism |

Non-security uses: SHA-1 names the Lua script in the access-queue store (`EVALSHA`), and SHA-256
checks the integrity of list files.

Not used anywhere: MD5 or SHA-1 as a signature or integrity hash, RC4, DES/3DES, CBC-mode suites,
static RSA key exchange, TLS below 1.2, home-made primitives. The one legacy format still
**accepted** (never created) is the MD5-based `$apr1$` password hash in access lists.
