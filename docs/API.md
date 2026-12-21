# Corvus HTTP API

The admin console is a client of this JSON API, so everything you can do in the console can be
automated. The API is served on the admin port (default `https://<server>:9443`) together with the
console, under `/api/`, and is subject to the same *Admin console allowed networks* setting.

## Authentication

**API tokens** (recommended for automation): create one in *Settings → API tokens* and send it as

```
Authorization: Bearer cvs_…
```

- A token has a role (`viewer`, `operator` or `admin`) and never more than its creator's current
  role. Disabling or deleting the creator invalidates the token.
- Tokens cannot call session-only endpoints: sign-in, password and MFA (`/api/auth/*`, except
  `GET /api/auth/me`), user management (`/api/users`), token management (`/api/tokens`), backup/restore
  (`/api/backup`), NPM import (`/api/import/*`), and changes to sign-in and console access settings
  (PUT `/api/settings/sso`, PUT `/api/settings/network`).
- Only a hash of the token is stored; the value is shown once when it is created.

**Browser sessions** (used by the console): `POST /api/auth/login` sets a session cookie.
State-changing requests with a session cookie must send `X-Corvus-Request: 1` (CSRF protection);
Bearer requests don't need it.

## Requests and responses

- Request and response bodies are JSON (`Content-Type: application/json`), at most 1 MiB
  (request bodies of `POST /api/ip-lists` and `PUT /api/ip-lists/{id}`: 4 MiB, so a typed list
  can hold 50,000 entries).
  Unknown fields are rejected.
- Errors share one shape:

  ```json
  { "error": "validation", "message": "…", "fields": [{ "field": "forward_port", "code": "range", "message": "…" }] }
  ```

  | Status | `error` | Meaning |
  |---|---|---|
  | 400 | `bad_request` | Malformed JSON or parameters |
  | 400 | `mfa_not_started` | `POST /api/auth/mfa/enable` before `POST /api/auth/mfa/setup`: start the setup first |
  | 401 | `unauthorized` | Missing or invalid session/token |
  | 401 | `invalid_credentials` | Sign-in: wrong email or password, or a disabled user |
  | 401 | `invalid_code` | Sign-in: wrong MFA code |
  | 401 | `mfa_expired` | Unknown, expired or exhausted `mfa_token`; sign in again |
  | 403 | `forbidden`, `csrf`, `session_required` | Role too low, missing `X-Corvus-Request`, or a token used on a session-only endpoint |
  | 403 | `invalid_token` | Wrong setup token |
  | 403 | `invalid_credentials` | Wrong current password on `POST /api/auth/password`, or a wrong password or code on `POST /api/auth/mfa/disable` |
  | 404 | `not_found` | Unknown resource or endpoint |
  | 409 | `conflict` | Conflicts with existing data (e.g. a domain already in use) |
  | 409 | `already_setup` | An administrator already exists |
  | 409 | `mfa_enabled` | `POST /api/auth/mfa/setup` or `POST /api/auth/mfa/enable` when two-factor authentication is already enabled |
  | 409 | `mfa_disabled` | `POST /api/auth/mfa/disable` when two-factor authentication is not enabled |
  | 409 | `not_acme` | `POST /api/certificates/{id}/renew` on a certificate that is not an ACME certificate; only ACME certificates can be renewed |
  | 409 | `not_active` | `POST /api/proxy-hosts/{id}/under-attack/deactivate` when Under Attack mode is not automatically active for the host |
  | 409 | `invalid_version_dir` | `GET /api/deployments/{id}/files`: the files of this version cannot be shown |
  | 413 | `too_large` | Upload larger than allowed (backup restore: 200 MB; managed-rules upload: 9 MB) |
  | 422 | `validation` | Invalid fields (see `fields`) |
  | 422 | `invalid_code` | Wrong code on `POST /api/auth/mfa/enable` |
  | 422 | `invalid_backup` | Uploaded backup failed its checks (`message` says why) |
  | 422 | `config_rejected` | The gateway rejected the generated configuration; nothing was changed (`output` contains the message; the body always has `version_id`, `0` if no version was recorded, and `hint`, empty if the cause is unknown) |
  | 422 | `reload_rejected` | The configuration passed `openresty -t`, but the gateway kept serving the previous one after the reload (e.g. a port already in use). The attempt is recorded as a failed version; `message` says why, and `hint` and `version_id` are included when available |
  | 429 | `rate_limited` | Too many attempts (sign-in, MFA) |
  | 500 | `internal` | Unexpected server error |
  | 500 | `unreadable` | `GET /api/traffic/archives/{name}?format=combined`: the log file cannot be read |
  | 501 | `unavailable` | `POST /api/certificates/acme` when ACME is not available |
  | 502 | `update_failed`, `geoip_failed` | Managed-rules check or GeoIP refresh failed (`hint` and `status` in the body) |
  | 502 | `fetch_failed` | `POST /api/settings/network/cloudflare/refresh` could not download the Cloudflare IP ranges (`hint` in the body) |
  | 503 | `busy` | Too many sign-ins being checked at once |
  | 503 | `unavailable` | List feeds are not available (`POST /api/ip-lists/{id}/refresh`), or the data directory is not configured (`GET /api/backup`, `POST /api/backup/restore`) |

- Every configuration change is validated, written as a new configuration version, tested with
  `openresty -t` and applied atomically; on failure the previous version stays live.

## Example

```bash
TOKEN=cvs_...
API=https://corvus.example.com:9443/api

# list proxy hosts
curl -s --cacert corvus-console.pem -H "Authorization: Bearer $TOKEN" $API/proxy-hosts

# create a proxy host with a Let's Encrypt certificate
curl -s --cacert corvus-console.pem -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"domains":["app.example.com"],"forward_scheme":"http","forward_host":"app","forward_port":8080,
       "websocket":true,"block_exploits":true,
       "ssl_forced":true,"certificate_request":{"email":"admin@example.com"}}' \
  $API/proxy-hosts
```

`corvus-console.pem` is a copy of the console's self-signed certificate
(`docker compose cp corvus:/data/certs/default/fullchain.pem ./corvus-console.pem`). It covers only
`localhost`, `127.0.0.1` and the names in `CORVUS_ADMIN_HOSTS`. A Python version of this example and
the details are in the user guide: <https://corvusgateway.org/docs/reference/api/>.

## Endpoints

Role: **public** = no authentication · **viewer** = any signed-in user or token ·
**operator** = may change configuration · **admin** = users and system settings ·
**session** = admin with a browser session (no tokens).

### System and authentication

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/api/status` | public | `{ "setup_required": bool, "version": "…" }` |
| POST | `/api/setup` | public | Create the first administrator (requires the setup token from the logs) |
| POST | `/api/auth/login` | public | `{ "email", "password" }` → session (or MFA challenge). An email over 254 bytes or a password over 1024 bytes is `400 bad_request` |
| POST | `/api/auth/login/mfa` | public | Complete sign-in with a TOTP or recovery code |
| GET | `/api/auth/sso` | public | Whether OIDC single sign-on is enabled |
| GET | `/api/auth/oidc/start`, `/api/auth/oidc/callback` | public | OIDC sign-in flow |
| GET | `/api/auth/me` | viewer | Current user (or token principal) |
| POST | `/api/auth/logout`, `/api/auth/password` | viewer (session) | Sign out, change password (`{ "current", "new" }`: ends your other sessions and deletes the API tokens you created; wrong current passwords count against the sign-in limits) |
| POST | `/api/auth/mfa/setup`, `/enable`, `/disable` | viewer (session) | Manage TOTP for the current user (`/disable` takes `{ "password", "code" }`; failures count against the sign-in limits) |
| GET | `/api/overview` | viewer | Dashboard summary. `redis` is whether the access-queue store answers; `redis_scripting` is `false` when it does not answer or answers but cannot run the queue's Lua script (then `redis_error` carries the store's reply, e.g. `ERR Could not find scripting engine 'lua'`, and access queues apply their failure policy instead of queueing) |
| GET | `/api/audit` | viewer | Audit log (entries are kept for 365 days, at most the newest 500,000; targets over 256 bytes are cut and details over 32 KB are replaced by a `{"truncated": true, …}` preview; `limit` defaults to `100`, and any value outside `1`–`500` also gives `100`) |

**Setup and sign-in**: `POST /api/setup` takes `{ "token", "email", "name", "password" }`. `token` is the
setup token from the container logs (surrounding spaces are ignored). An address that has failed too often
gets `429` `rate_limited` with `Retry-After` before anything else is checked. If any user exists, it
returns `409` `already_setup`; a wrong token returns `403` `invalid_token` and counts against the
per-address limit. `email` is trimmed and stored in lower case, must contain `@` and be at most 254 bytes,
otherwise `422` `validation` with field `email`, code `invalid`. An empty `name` becomes the part of the
email before `@`. `password` needs at least 10 characters and at most 72 bytes, otherwise `422` with field
`password`, code `weak`; after a `422` the same token can be used again. Success returns `201` with the
user object and sets the session cookie (`corvus_session`, HttpOnly, SameSite=Strict, valid for 12 hours).

`POST /api/auth/login`: a wrong email or password, or a disabled user, returns `401`
`invalid_credentials`; when too many sign-ins are being checked at once it returns `503` `busy` with
`Retry-After: 5`. Without two-step sign-in, success returns `200` with the user object and sets the
session cookie; with two-step sign-in it returns `200` with `{ "mfa_required": true, "mfa_token" }` and no
cookie.

`POST /api/auth/login/mfa` takes `{ "mfa_token", "code" }`. `code` is a 6-digit authenticator code or one
of the recovery codes (a recovery code works only once). The `mfa_token` is valid for 5 minutes and 5
attempts; an unknown or expired token, too many attempts, or a user who was disabled in the meantime
returns `401` `mfa_expired` (sign in again). A wrong code returns `401` `invalid_code`; a token or code
over 128 bytes returns `400` `bad_request`. Success returns `200` with the user object and sets the session
cookie.

The user object has `id`, `email`, `name`, `role`, `created_at`, `last_login_at` (left out before the first
sign-in), `mfa_enabled` and `disabled`.

### Proxy hosts, redirection hosts, streams, certificates, deployments

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/api/proxy-hosts` | viewer | List proxy hosts |
| GET | `/api/proxy-hosts/{id}` | viewer | Get one proxy host |
| POST | `/api/proxy-hosts` | operator | Create (fields below) |
| PUT | `/api/proxy-hosts/{id}` | operator | Replace |
| PATCH | `/api/proxy-hosts/{id}` | operator | Turn on or off: `{"enabled": bool}` (nothing else changes) |
| DELETE | `/api/proxy-hosts/{id}` | operator | Delete |
| POST | `/api/proxy-hosts/page-preview` | operator | Render a static page for the console preview (see `content` below) |
| GET | `/api/under-attack` | viewer | Hosts with under attack mode `on` or `auto` and whether it is active now |
| POST | `/api/proxy-hosts/{id}/under-attack/deactivate` | operator | End an automatic activation now (`409` when none is running) |
| GET | `/api/redirection-hosts` | viewer | List redirection hosts |
| GET | `/api/redirection-hosts/{id}` | viewer | Get one redirection host |
| POST | `/api/redirection-hosts` | operator | Create (fields below) |
| PUT | `/api/redirection-hosts/{id}` | operator | Replace |
| PATCH | `/api/redirection-hosts/{id}` | operator | Turn on or off: `{"enabled": bool}` |
| DELETE | `/api/redirection-hosts/{id}` | operator | Delete |
| GET | `/api/streams` | viewer | List streams (TCP/UDP port forwarding) |
| GET | `/api/streams/{id}` | viewer | Get one stream |
| POST | `/api/streams` | operator | Create (fields below) |
| PUT | `/api/streams/{id}` | operator | Replace |
| PATCH | `/api/streams/{id}` | operator | Turn on or off: `{"enabled": bool}` |
| DELETE | `/api/streams/{id}` | operator | Delete |
| GET | `/api/certificates` | viewer | List certificates |
| POST | `/api/certificates` | operator | Upload a custom certificate |
| PUT | `/api/certificates/{id}` | operator | Replace an uploaded certificate in place (`certificate`, `private_key`, optional `name`): validated like an upload, keeps its ID and host assignments, redeploys; ACME certificates → 422 |
| POST | `/api/certificates/acme` | operator | Order a Let's Encrypt certificate (HTTP-01 or DNS-01) |
| POST | `/api/certificates/{id}/renew` | operator | Renew now |
| DELETE | `/api/certificates/{id}` | operator | Delete |
| GET | `/api/acme/dns-providers` | viewer | Supported DNS-01 providers: `id`, `name`, `credentials_template`. IDs: `cloudflare`, `desec`, `digitalocean`, `duckdns`, `gandi`, `godaddy`, `google`, `hetzner`, `namecheap`, `rfc2136`, `route53`, `transip` (see [DNS credential keys](#dns-credential-keys)) |
| GET | `/api/dns-credentials` | viewer | Saved DNS-01 credentials: `id`, `name`, `provider`, `used_by` (certificates), timestamps; the secret is never returned |
| POST | `/api/dns-credentials` | operator | Save one: `provider`, `credentials` (certbot ini text), optional `name` (default: provider name, "Cloudflare 2", …) |
| PUT | `/api/dns-credentials/{id}` | operator | Rename (`name`) and/or replace the secret (`credentials`, optional `provider`); certificates use a new secret from their next renewal |
| DELETE | `/api/dns-credentials/{id}` | operator | Delete; `422` (`in_use`) while certificates use it |
| GET | `/api/deployments` | viewer | Configuration versions |
| GET | `/api/deployments/{id}/files` | viewer | Generated files of a version |
| POST | `/api/deployments` | operator | Redeploy the current configuration |
| POST | `/api/deployments/{id}/rollback` | operator | Roll back to a version |

Proxy host fields: `domains` (array), `forward_scheme` (`http`/`https`), `forward_host`,
`forward_port`, `websocket`, `ssl_forced`, `http2`, `http3`, `certificate_id` or `certificate_request`,
`client_ip` (`direct`, `cloudflare`, `trusted_proxies`), `waitroom_id`, `waitroom_path`,
`rate_limit_id`, `rate_limit_paths` (at most 20 `{"path": "/login", "rate_limit_id": 3}`: one more
policy for paths starting with the prefix, any case; policies used on one host must share `status_code`
and `dry_run`; omitted keeps the stored list), `access_list_id` or `basic_auth`, `block_exploits`, `body_inspection`
(`off`, `log`, `block`; default `log`), `body_max_kb` (KiB, 16-8192, default 1024), `body_oversize`,
`body_oversize_pass`, `exploit_exempt`, `security_headers`, `under_attack`, `under_attack_config`, `fake_bots`,
`max_upload_mb`, `upstream_timeout_s`, `gzip`, `advanced_config`, `locations`, `extra_targets`,
`content`, `page`, `notes`, `login`, `backend_tls`, `enabled`.
`websocket` and `block_exploits` are `false` when omitted, unlike in the console, which starts a new
host with both on; send them explicitly. `http2`, `enabled` and `gzip` default to `true` when omitted. `http3` (HTTP/3 over QUIC as well;
needs a certificate, else `422` with code `needs_certificate`) is `false` on a new host and keeps its
stored value when omitted from a `PUT`.
`under_attack`, `under_attack_config`, `fake_bots`, `locations`, `extra_targets`, `content`, `page`, `notes`,
`login`, `backend_tls`, `body_oversize`, `body_oversize_pass` and `exploit_exempt` keep their stored value when omitted from a `PUT` (`"locations": []` removes all locations,
`"extra_targets": []` all extra backends).

`login` is the login page in front of the host (console: *Protection → Require sign-in → Login
page*; user guide: <https://corvusgateway.org/docs/security/login-page/>): `{ "enabled", "mode": "pin" | "users", "pin", "group_ids", "session_hours",
"exclude_paths", "pass_user" }`. `pin` is write-only (at least 6 characters; omitted or `""` keeps the
current PIN, a new one ends the sessions signed in with the old one); responses report `pin_set`
instead, and `pin_short` when the stored PIN was set while 4 characters were enough. `users` mode needs at least one existing sign-in group. `session_hours` is 1-720 (default
168). `exclude_paths` (at most 20 prefixes starting with `/`, not `/` itself or `/__corvus`) need no
sign-in. `pass_user` sends the signed-in user name to the app as `X-Corvus-User` (users mode). A
host cannot have the login page and password protection (`basic_auth`) at the same time
(`422`, field `login`, code `basic_auth`).

With the login page on, the gateway checks every request after bans, security rules, attack
blocking and the under-attack challenge (allow rules with `skip_basic_auth` skip it, as do
`exclude_paths`, `/__corvus/` and certificate validation). Without a valid session, `GET`/`HEAD`
requests that accept `text/html` are redirected (`302`) to `/__corvus/login?r=<path>`; anything
else gets `401` `{"error":"login_required"}` with `Cache-Control: no-store`. The page (9 languages,
works without JavaScript) posts to `/__corvus/login`: the gateway asks corvus-control over a Unix
socket (it never sees password hashes or TOTP secrets), then sets the `__corvus_login` cookie
(HttpOnly, SameSite=Lax, Secure on HTTPS, valid for `session_hours`, not bound to the IP) and
redirects (`303`) back to `r` (same-host paths only). The form carries a signed token valid for
10 minutes. Sign-in attempts are rate-limited per client (gateway) and per client and user name
(corvus-control: `429` with `Retry-After`); users with two-step sign-in enter an authenticator code
or, the first time, enrol by scanning the QR code shown. `POST /__corvus/logout` clears the cookie.
A session ends at once when its user is disabled, deleted, removed from the host's groups or signed
out (`end-sessions`, a new password, `reset-mfa`), and when a host's PIN changes: corvus-control
pushes the session versions to the gateway after every such change and every minute. The session
cookie is not passed to the app; a client-sent `X-Corvus-User` header is always removed. Outcomes
are traffic events `login_required`, `login_succeeded`, `login_failed`, `login_limited`,
`login_totp` and `login_enroll`; `login_failed` counts as a security detection (automatic bans,
security alerts). Login page responses never count as bad behaviour.

`content` (default `forward`) is what the host answers with: `forward` proxies to the forward
target as always; `page` serves `page` for every path and method instead (no upstream; security
rules, bans, attack-pattern and body inspection, "under attack" mode, rate limit, Basic auth, the
access queue, Force HTTPS/HSTS, security headers, the access log and statistics apply as usual).
`forward_host`/`forward_port` are required only in `forward` mode; a `page` host may keep one (it
is validated when set) or send `""`/`0`. Clients that do not know `content` keep working: new
hosts forward, and updates leave the mode alone.

```json
"content": "page",
"page": {"template": "maintenance", "status": 503, "title": "", "message": "Back at 18:00 UTC", "html": ""}
```

| Field | Meaning |
|---|---|
| `template` | `coming_soon` (default), `maintenance`, `parked` or `custom` |
| `status` | `200`, `404`, `410` or `503`; omitted/`0` = `503` for `maintenance`, `200` otherwise. Answers other than 200 carry `Cache-Control: no-store` |
| `title`, `message` | Built-in templates only: replace the default heading (one line, ≤ 200 characters) and text (≤ 2000 characters, line breaks kept). Shown as plain text (HTML-escaped). Empty = the default text, shown in the visitor's browser language |
| `html` | `custom` only: the page, at most 256 KB of UTF-8, served exactly as sent (no placeholders). Omitted or `null` in a `PUT` keeps the stored HTML |
| `html_bytes` | Read-only: the size of `html`. `GET /api/proxy-hosts` (the list) leaves `html` out (`""`) and reports only `html_bytes`; `GET /api/proxy-hosts/{id}` returns both |

The page is checked whenever it is set, also in `forward` mode (switching modes keeps it). A
`page` host may have custom locations, which keep forwarding, but not a location `/` nor a
`location /` in `advanced_config` (`422`, field `locations[i].path` / `advanced_config`, code
`page_host`). The audit log records custom HTML by its size only.

`POST /api/proxy-hosts/page-preview` (operator; `{"page": {…}, "host": "example.com", "lang": "ko"}`)
answers `{"html": "…", "status": 503}`: the page as the gateway serves it, built-in texts in `lang`
and the host name filled in (custom HTML unchanged); `422` for an invalid page.

`extra_targets` (default `[]`) are further backends of the host, served round-robin together with
`forward_host`/`forward_port`, which stay the first backend (so clients that only know those two
fields keep working). Same scheme for all; at most 32 backends in total; each entry is validated
like `forward_host`/`forward_port` and may not repeat another backend (`422` with the field, e.g.
`extra_targets[1].forward_host`):

```json
"forward_host": "app1", "forward_port": 8080,
"extra_targets": [{"forward_host": "app2", "forward_port": 8080}, {"forward_host": "10.0.0.13", "forward_port": 8080}]
```

With more than one backend, a backend that fails 3 times within 30 s is skipped for 30 s, and a
failed request is retried on the next backend (nginx `proxy_next_upstream` defaults: on a
connection error or timeout; never a `POST`, `PATCH` or `LOCK` request once it was sent). The connect
timeout towards a pool is 3 s (10 s otherwise) unless `advanced_config` sets `proxy_connect_timeout`. Custom locations
and streams have a single target.

`backend_tls` is the certificate check for the host's HTTPS backends (forward host, pool and https
locations): `{"verify": true, "name": "", "ca": ""}`. With `verify` the backend's certificate must
chain to the trusted CAs and be issued for `name` (default: the forward host; also sent as SNI),
otherwise the gateway closes the connection before sending the request and answers 502. `ca` is a
PEM bundle of certificates (at most 64 KB) trusted instead of the public CAs. A host created without
`backend_tls` verifies (`{"verify": true}`); hosts that existed before the field have
`{"verify": false}`, which renders no `proxy_ssl_verify` at all.

`body_oversize` is what happens to request bodies above `body_max_kb`, which are not inspected:
`block` answers 413 while `body_inspection` is `block` (in `log` mode they pass), except under the
path prefixes in `body_oversize_pass` (at most 20, e.g. `["/upload"]`); `pass` lets them through
uninspected. A host created without `body_oversize` gets `block`; hosts that existed before the field
have `pass`. `exploit_exempt` lists attack-pattern categories that `block_exploits` does not block:
`[{"category": "sqli", "path": "/search"}, {"category": "xss", "path": ""}]` (empty path = whole host;
categories `traversal`, `dotfile`, `scanner`, `sqli`, `xss`, `lfi`, `php-cgi`, `php-code`,
`log4shell`; at most 50).

`POST /api/proxy-hosts/check` (operator; `forward_scheme`, `forward_host`, `forward_port`, optional
`backend_tls`, default verify) tries a
forward target the way the gateway reaches it. For https the certificate is verified as `backend_tls`
says; a certificate the gateway would refuse answers `ok: false` with `kind: "certificate"`. With `extra_targets` every backend is checked and the
answer adds `targets` (one result per backend, in order); `ok` is then `true` only when all work.
`GET /api/upstream-errors` (viewer) lists hosts whose upstream failed recently; for a host with
several backends it adds `backends` (their number) and `all_down` (`true` when no backend was left
to try).

`notes` (proxy hosts, redirection hosts and streams) is free text for people, at most 1000
characters; it is not used by the gateway configuration.

| Field | Default | Meaning |
|---|---|---|
| `max_upload_mb` | `null` | Largest request body in MB; `null` = global 100 MB, `0` = unlimited (0–1048576). Larger requests get 413 |
| `upstream_timeout_s` | `null` | Upstream read and send timeout in seconds (1–86400); `null` = 60 s (1 h for WebSocket hosts) |
| `gzip` | `true` | Compress text responses (HTML, CSS, JS, JSON, XML, SVG; ≥ 1 KB) with gzip, or with Zstandard or Brotli when the gateway offers them (`CORVUS_COMPRESSION`, gzip only by default) and the client accepts them (preference zstd, br, gzip). Responses the upstream already compressed pass unchanged. `false` turns every encoder off |

An advanced configuration that sets `client_max_body_size`, `gzip`, `proxy_read_timeout` or
`proxy_send_timeout` itself keeps its own value (also over `upstream_timeout_s` and the WebSocket
default).

When `advanced_config` defines locations of its own, the host's rate limit, Basic auth
(`access_list_id`/`basic_auth`) and an access queue on `/` also apply at server level, so they cover
every location in `advanced_config` (its own `location /` replaces the generated one, and a
regular-expression location takes requests over from it). A location there that sets its own
`auth_basic`, `limit_req` or `limit_conn` (for example `auth_basic off;`) keeps its own, and a
directive `advanced_config` already sets at server level is not added twice. The certificate
validation path then also counts towards the rate limit.

`locations` (custom locations, at most 50) route a path prefix to its own upstream:

```json
"locations": [
  {"path": "/api/", "forward_scheme": "http", "forward_host": "api", "forward_port": 8080,
   "forward_path": "/v2/", "advanced_config": ""}
]
```

| Field | Meaning |
|---|---|
| `path` | Path prefix (`/` followed by letters, digits, `._~/-`); `/__corvus` and `/.well-known/acme-challenge` are reserved. `/` replaces the host's forward target. A plain prefix: `/api` also matches `/apiary`; `/api/` matches only that folder (a request for `/api` is redirected to `/api/`) |
| `forward_scheme`, `forward_host`, `forward_port` | Upstream of the location (default scheme `http`) |
| `forward_path` | Optional; replaces the matched prefix exactly as written, so end both with `/` or neither: path `/api/` with `/v2/` sends `/api/x` as `/v2/x` (path `/api` with `/v2/` would send `/v2//x`). Not allowed for `/` |
| `advanced_config` | Optional nginx directives inside the location (same restrictions as the host's `advanced_config`, no nested `location`); administrators only: operators can neither set, change nor clear it, nor remove or move a location that has one |

A location keeps the host's protections: security rules, bans, exploit and body inspection,
"under attack" mode, rate limit, Basic auth, and the access queue for requests under the
protected path, as well as the host's upload limit, upstream timeout and gzip setting. It takes
precedence over regular-expression locations in `advanced_config`. NPM imports map NPM custom
locations (the path part of NPM's forward host becomes `forward_path`).

`security_headers` (default `off`; NPM imports use `off`) adds browser security headers to the
host's responses, including gateway error pages. A header the upstream already sends is never
replaced:

| Value | Effect |
|---|---|
| `off` | Responses are not changed |
| `basic` | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: browsing-topics=()`; the upstream's `X-Powered-By` is removed |
| `strict` | `basic` + `Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'`, `Cross-Origin-Opener-Policy: same-origin`, and upstream `Set-Cookie` values get `HttpOnly`, `SameSite=Lax` and (on HTTPS) `Secure`, each only when the cookie does not set that attribute |

`Strict-Transport-Security` is independent of the preset: it is sent whenever `ssl_forced` is on.

`under_attack` ("under attack" mode, default `off`) challenges every visitor of the host:

| Value | Effect |
|---|---|
| `off` | No host-wide challenge |
| `on` | Every request without a valid pass gets the challenge page |
| `auto` | Like `on`, but only while corvus-control detects an attack on the host (see below) |

`under_attack_config` (missing values get the defaults):

| Field | Default | Meaning |
|---|---|---|
| `mode` | `js` | Challenge type, as for security rules: `js` (proof of work) or `cookie` |
| `difficulty` | `16` | Proof-of-work bits (12–24, `js` only) |
| `ttl_s` | `3600` | Pass lifetime (300–604800 s) |
| `bind` | `ip` | Pass bound to the client IP (`ip`) or IP and User-Agent (`ip_ua`) |
| `rps` | `200` | `auto`: activate above this many requests per second … |
| `blocked_pct` | `50` | … or when at least this share (%) of the distinct clients (IPv4 address or IPv6 /64) had a request blocked or rate-limited (`0` = not used; needs at least 20 blocked clients and 50 counted requests in the window, and to turn on twice the host's average over the rest of the last hour; banned clients never count, and while active neither do clients without a pass) |
| `window_s` | `30` | … measured over this window (10–600 s, complete 10-second intervals) |
| `duration_s` | `900` | Activation period (60–86400 s) |
| `verified_bots` | `true` | Verified search engines and monitors (**Verified bots** under Protection) skip the challenge: a request whose User-Agent claims a bot of the catalogue and that comes from that bot's published networks. Rules, attack patterns, body inspection, rate limits, bans and the access queue still apply. Hosts stored before the field existed read as `true` |
| `cookie_domain` | – | Optional parent domain of every name of the host (`example.com`): the pass is set as the `__corvus_chd` cookie for it and accepted by every host with the same setting (`422` `domain` when a host name is not under it) |

The challenge is the security-rule challenge (same page, `/__corvus/challenge/verify` endpoint and
`__corvus_ch` pass cookie, virtual rule id `0`; rule log field `ua:challenge`, `ua:challenge_pass`,
`ua:challenge_fail`, shown as `challenge_*` traffic events). Order of evaluation: IP bans → security
rules (block, allow, skip, challenge) → exploit blocking → under attack challenge → body blocking →
login page → rate limiting, Basic auth and the access queue. Challenge pages and request bodies read
for inspection have per-client budgets of their own (a client over them gets `429`
`{"error":"rate_limited"}`). Never challenged: requests an allow rule or a skip rule with
`challenge` matched, certificate
validation (`/.well-known/acme-challenge/`), the gateway's own `/__corvus/` endpoints (challenge
answers, access queue) and client addresses in the automatic-ban exemptions (`exempt` of
`/api/settings/autoban`) and loopback.

In `auto` mode corvus-control checks every 10 seconds; once a threshold is exceeded the mode is active for
`duration_s`, and every round still over a threshold extends it to `duration_s` from then (it ends only after
the traffic stayed below the thresholds for a whole period). Challenged requests count as traffic, so an
ongoing flood keeps the mode active. Activations are pushed to the gateway's shared memory (no redeployment,
each entry also expires on its own), stored so they survive restarts of corvus-control, reported by the
`under_attack` alert rule (on and off) and listed by `GET /api/under-attack`:
`[{ "host_id", "host", "mode", "active", "since", "until", "reason" }]` (`since`/`until`/`reason` for
automatic activations). `deactivate` ends an activation early; the host is then not activated automatically
again for one `duration_s`.

Redirection host fields: `domains` (array), `forward_scheme` (`auto` keeps the request's scheme,
`http`, `https`), `forward_domain` (target `host[:port][/path]`, without `http://`), `http_code`
(`301`, `302`, `303`, `307`, `308`; default `301`), `preserve_path` (append the request path and
query; default `true`), `ssl_forced`, `http2`, `certificate_id` or `certificate_request`,
`block_exploits` (default `true`), `advanced_config`, `enabled`. Domains must not be used by another
proxy or redirection host. IP bans, security rules with scope "all" and exploit blocking apply to
redirection hosts too; rules scoped to specific hosts target proxy hosts only.

Stream fields: `incoming_port` (1–65535, the container port to listen on), `tcp_forwarding`
(default `true`), `udp_forwarding` (default `false`; at least one of the two), `forward_host`
(container name, DNS name or IPv4; `127.0.0.1`/`localhost` mean the Docker host, as for proxy hosts),
`forward_port`, `certificate_id` (optional TLS termination, TCP only: TLS from clients, plain TCP to
the forward host; the TCP listener opens once the certificate is issued), `enabled` (default `true`),
`proxy_protocol_in` and `proxy_protocol_out` (default `false`; omitted on update = unchanged; TCP
only, on a UDP-only stream `422` code `needs_tcp`; with TCP and UDP they apply to the TCP listener).
`proxy_protocol_in` makes the TCP listener expect a PROXY protocol (v1/v2) header on every
connection and take the client address from it on connections from the network settings'
`proxy_protocol.trusted` sources, which must not be empty (`422`, field `proxy_protocol_in`, code
`trusted_required`; the network `proxy_protocol.enabled` switch is not needed).
`proxy_protocol_out` sends the client address to the forward host in a PROXY protocol v1 header.
Ports Corvus listens on itself (HTTP, HTTPS, admin, internal status/ACME ports, the bundled Valkey)
are refused (`422`, field `incoming_port`), and an enabled stream may not share a port and protocol
with another enabled stream. On a Docker bridge network the port must also be published in compose.
`ignore_bans` (default `false`; omitted on update = unchanged): when `true`, banned client addresses
are not refused on this stream. Otherwise every IP ban (manual, automatic, bad behaviour) applies:
plain TCP and UDP check the client before any byte is read or forwarded, TLS-terminating streams at
the ClientHello. `GET /api/streams` adds `ban_rejects` to each stream: connections (UDP: datagrams) refused from
banned addresses since corvus-control started (after corvus-control adopts a gateway that kept
running, since that gateway started). A ban does not close connections or UDP sessions that were
already open: only new ones are checked. Streams have no access log; security rules, IP lists,
countries and rate limits do not apply to them.

`certificate_request` orders a Let's Encrypt certificate for the host's domains: `email`, `challenge`
(`http-01` or `dns-01`), `dns_provider`, `dns_credentials` (e.g. `{"api_token": "…"}` for Cloudflare), `staging`.
For DNS-01, `dns_credential_id` picks a saved DNS credential instead; new `dns_credentials` are saved
as a DNS credential (named `dns_credential_name`, or automatically) and the certificate references it.
The same fields work for `POST /api/certificates/acme`.

<a id="dns-credential-keys"></a>**DNS credential keys**: `dns_credentials` as a string, and the `credentials` of
`/api/dns-credentials`, are certbot-style `key = value` lines (as in Nginx Proxy Manager); lines starting with
`#` or `;` and section lines such as `[default]` are ignored, and any value can be a file reference
`file:/run/secrets/name`. Keys per provider (optional ones in brackets):

- `route53`: `aws_access_key_id`, `aws_secret_access_key` [`aws_region` (default `us-east-1`), `aws_hosted_zone_id`, `aws_role_arn`, `aws_external_id` (only with `aws_role_arn`)]. Only long-term `AKIA…` keys are accepted.
- `google`: `dns_google_credentials` (the service account key JSON, which may span several lines, or a path in `/run/secrets` to it; the key JSON may also be given without `dns_google_credentials =`; a `token_uri` other than `https://oauth2.googleapis.com/token` is refused) [`dns_google_project` (default: the key's `project_id`)].
- `rfc2136`: `dns_rfc2136_server` (IP or host name, optionally `:port`; loopback, link-local, unspecified and multicast addresses are refused), `dns_rfc2136_name` (TSIG key name), `dns_rfc2136_secret` (base64) [`dns_rfc2136_port` (53), `dns_rfc2136_algorithm` (`HMAC-SHA1`…`HMAC-SHA512`, default `HMAC-SHA512`; HMAC-MD5 is refused), `dns_rfc2136_zone` (skips the SOA lookup)].
- The others as in [Certificates](../website/en/proxy/certificates.md#dns-01).

Values are checked when they are saved (formats, the service account key, the TSIG secret); a `422` on
`credentials` names the key that is wrong but never quotes the value. Unknown keys are dropped.

**Certificate fields**: `POST /api/certificates` takes `certificate` and `private_key` (PEM text) and an optional `name`; when `name` is empty the first domain of the certificate is used. Success returns `201` with the certificate object, `kind` `custom` and `status` `valid`. Problems with the key (an empty key box or one without a usable private key, a certificate pasted in the key box, a key protected by a passphrase, a key that cannot be read, a key that does not belong to the first certificate, or a key larger than 64 KB) return `422` with field `private_key` and code `invalid`; problems with the certificate (no certificate, a certificate that cannot be read or has expired, a certificate larger than 256 KB, or a chain whose server certificate is not first) return `422` with field `certificate` and code `invalid`. The message says what to change. `PUT /api/certificates/{id}` takes the same body and reports the same errors; an empty `name` keeps the stored name. It returns `200` with `{ "certificate", "version" }`, where `certificate` is the updated object and `version` is the configuration version the redeploy created (an entry of `GET /api/deployments`). An ACME certificate returns `422` with field `certificate` and code `not_custom`; an unknown id returns `404` `not_found`. `DELETE /api/certificates/{id}` returns `200` with `{ "status": "ok" }`; while a proxy host, redirection host or stream still uses the certificate it returns `409` with error `conflict` and a message such as "certificate is used by 2 proxy host(s)" (or "redirection host(s)" / "stream(s)"). The certificate object, as listed by `GET /api/certificates` and returned above, has `id`, `name`, `kind` (`custom` or `acme`), `domains`, `not_after`, `created_at`, `status` (`valid`, `pending` or `error`), `last_error` and `auto_renew`, plus `challenge`, `dns_credential_id` and `last_error_hint` when they are set.

**Deployment fields** (`/api/deployments`): `GET /api/deployments` accepts query parameters `limit`
(default `50`; missing, non-numeric, or outside `1–200` falls back to `50`) and `offset` (default `0`;
negative values become `0`), returning newest first `{ "versions": [ … ], "dirty", "total", "limit",
"offset" }`, where `dirty` is true when stored settings have undeployed changes or nothing has been deployed
yet, and `total` is the total number of versions. Each version object has `id`, `created_at`, `created_by`
(user ID or `null`), `email` (user email, empty if none), `status` (`pending`, `active`, `superseded`, or
`failed`), `message`, `test_output`, `rollback_of` (target version ID or `null`), `dir`, `config_rev`,
and `automatic` (true when created automatically, such as a fallback or safe mode). `POST /api/deployments`
accepts an optional `{ "message" }` body (empty becomes `"manual deployment"`) and returns `201` with the
new version, or `422` (`config_rejected` or `reload_rejected`, see the error shapes above).
`POST /api/deployments/{id}/rollback` takes no body, creates a new version (`201`) with `message`
`"rollback to #{id}"` and `rollback_of` `{id}`, or returns `404` (`not_found`) for an unknown ID, `422`
(`config_rejected`) when the configuration test fails, or `409` (`conflict`, with reason in `message`)
if the version was never deployed, its files were pruned, or the reload was rejected.
`GET /api/deployments/{id}/files` (audited as `deploy.files_viewed`) returns `{ "version", "names",
"files" }` with `names` sorted (`files` omits files of 256 KB or more and replaces `.htpasswd` content
with a placeholder comment); a version without files returns `{ "files": {} }`, and an invalid version
directory returns `409` (`invalid_version_dir`).

### Protection

| Method | Path | Role | Description |
|---|---|---|---|
| GET / POST | `/api/security-rules` | viewer / operator | List / create security rules |
| PUT / DELETE | `/api/security-rules/{id}` | operator | Update / delete |
| PATCH | `/api/security-rules/{id}` | operator | Turn on or off: `{"enabled": bool}` |
| PUT | `/api/security-rules/order` | operator | Reorder rules |
| GET | `/api/security-rules/events` | viewer | Recent rule matches |
| GET | `/api/rule-templates` | viewer | Virtual-patch and rule templates (each item includes `needs_exempt`) |
| POST | `/api/security-rules/from-template` | operator | Create rules from a template |
| GET | `/api/security-rules/geoip` | viewer | GeoIP database status |
| POST | `/api/security-rules/geoip/refresh` | admin | Update the GeoIP database |
| GET / POST | `/api/security-exceptions` | viewer / operator | List / create security exceptions (below) |
| GET / PUT / DELETE | `/api/security-exceptions/{id}` | viewer / operator | One exception / replace / delete |
| PATCH | `/api/security-exceptions/{id}` | operator | Turn on or off: `{"enabled": bool, "confirm": [...]}` |
| GET | `/api/security-exceptions/{id}/hits` | viewer | Requests that used the exception, per hour for the last 7 days (below) |
| POST | `/api/security-exceptions/suggest` | operator | Suggest an exception for a refused request: `{"rid", "t"}` (below) |
| POST | `/api/security-exceptions/preview` | operator | Impact preview of an exception body over the stored request log (below) |
| GET | `/api/managed-rules` | viewer | Active managed rule bundle |
| GET | `/api/bots` | viewer | Verified bots (below): the catalogue and network list built into this version, global settings |
| PUT | `/api/settings/bots` | admin | Verified-bot settings: `{"reverse_dns": bool}` |
| PUT | `/api/settings/managed-rules` | admin | Managed-rule update settings |
| POST | `/api/managed-rules/check`, `/upload` | admin | Check for / upload a signed bundle; upload body limited to 9 MB (larger uploads return `413 too_large`) |
| GET / POST | `/api/ip-lists` | viewer / operator | IP and User-Agent lists |
| PUT / DELETE | `/api/ip-lists/{id}` | operator | Update / delete |
| POST | `/api/ip-lists/{id}/refresh` | operator | Fetch a URL-fed list now; returns `{ "ip_list" }` (a failed fetch is reported in `fetch_error`) |
| GET | `/api/ip-lists/{id}/entries` | viewer | Preview of a list (`limit`, at most 1000): entries of a typed list, merged ranges of a large feed |
| GET | `/api/ip-lists/{id}/check` | viewer | Whether `ip` is in the list (works for feeds with millions of entries) |
| GET / POST | `/api/bans` | viewer / operator | IP bans |
| DELETE | `/api/bans/{id}` | operator | Remove a ban |
| POST | `/api/bans/{id}/permanent` | operator | Make a ban permanent |
| GET | `/api/scenarios` | viewer | Behaviour scenarios: definitions, settings, counts and samples (see below) |
| PUT | `/api/scenarios/{name}` | operator | Change a scenario's mode, threshold, window or first ban (`{name}` is `http-probing` or `sensitive-files`) |
| POST | `/api/scenarios/{name}/reset` | operator | Back to the defaults (simulation included) |
| GET / PUT | `/api/settings/autoban` | viewer / operator | Automatic ban settings (threshold, first and longest ban, permanent ban from offense N, bad behaviour; see below) |
| GET | `/api/settings/pages` | viewer | Block and error pages plus unknown-host handling: `{ "pages": { "block" \| "error": { "custom", "html", "default_html" } }, "max_bytes", "placeholders", "unknown_hosts" }` |
| PUT | `/api/settings/pages/{page}` | operator | Set a custom page (`page` = `block` or `error`, body `{ "html" }`, at most 64 KB of UTF-8) and deploy |
| POST | `/api/settings/pages/{page}/reset` | operator | Restore the built-in page and deploy |
| PUT | `/api/settings/unknown-hosts` | operator | Set unknown-host handling (`{ "mode": "not_found" \| "close" \| "redirect", "redirect_url": "…" }`; returns `{ "unknown_hosts", "version" }`) and deploy. `redirect_url` is required for `redirect` (`http(s)://domain[:port][/path]`, at most 500 chars) and cleared for other modes |
| GET / POST | `/api/rate-limits` | viewer / operator | Rate limit policies (see fields below; duplicate `name` returns `422` with code `duplicate`) |
| PUT / DELETE | `/api/rate-limits/{id}` | operator | Replace the whole policy (omitted `enabled` defaults to `true`) / delete (`409 conflict` while attached to a proxy host) |
| GET / POST | `/api/access-lists` | viewer / operator | Password protection lists |
| PUT / DELETE | `/api/access-lists/{id}` | operator | Update / delete |
| GET / POST | `/api/signin-users` | viewer / operator | Sign-in users of login pages |
| PUT / DELETE | `/api/signin-users/{id}` | operator | Update / delete |
| POST | `/api/signin-users/{id}/end-sessions` | operator | Sign the user out everywhere |
| POST | `/api/signin-users/{id}/reset-mfa` | operator | Remove the user's authenticator and recovery codes, issue a new enrolment code and sign out |
| POST | `/api/signin-users/{id}/enroll-code` | operator | Issue a new two-step enrolment code (`422 not_pending` unless two-step is required and not set up) |
| GET / POST | `/api/signin-groups` | viewer / operator | Groups of sign-in users; `hosts` counts the login pages that allow the group |
| PUT / DELETE | `/api/signin-groups/{id}` | operator | Update / delete (`409` while a proxy host allows the group) |

**Rate limit fields** (`/api/rate-limits`): `name` (1–64 characters of `A-Z a-z 0-9`, space, `_ . -`, unique; duplicate returns `422` with code `duplicate`), `requests_per_second` (1–100000) or `requests_per_minute` (1–6000000; when set, `requests_per_second` is stored as `0`), `burst` (0–100000), `burst_mode` (`nodelay`, the default: the burst is served at once; `delay`: the first `burst_delay` excess requests at once, the rest slowed down to the rate), `burst_delay` (0–`burst`, `delay` only), `max_connections` (0–100000), `status_code` (`429`, `503` or `403`; `0` defaults to `429`), `dry_run`, `exempt_cidrs`, `enabled` (omitted means `true`); read-only `hosts` (proxy hosts using the policy). `PUT /api/rate-limits/{id}` replaces the whole policy, and `DELETE` is refused with `409 conflict` while any proxy host references it.

**Ban fields** (`POST /api/bans`): `ip` (one IPv4 or IPv6 address, or an IPv6 `/64` written as a CIDR
such as `2001:db8:1:2::/64`, the form automatic bans and alerts use for IPv6 clients; an
IPv4-mapped address is stored in IPv4 form; any other CIDR range, a loopback or an unspecified
address returns `422`, and networks belong in security rules), `duration_s` (`0` means
until removed, up to `31536000`, 365 days; anything outside returns `422`) and `reason` (optional, at
most 200 characters with no control characters; when empty or invalid, `manual` is stored). Banning an
IP that was banned before adds one to its `offenses`. A ban in a response carries `id`, `ip`,
`reason`, `source` (`auto` or `manual`), `offenses`, `created_at`, `expires_at` (`null` means until
removed), `created_by` (left out when empty) and `scenario` (the behaviour scenario of an automatic
ban such as `corvus/http-probing`; left out otherwise). `POST` returns `201` with the ban, `GET` returns the
active (not expired) bans as a bare array, newest first, `POST /api/bans/{id}/permanent` returns the
updated ban, and `DELETE` returns `{"status": "ok"}`.

**Access list fields** (`POST /api/access-lists`, `PUT /api/access-lists/{id}`): `name` (1–64
characters of `A-Z a-z 0-9`, space, `_ . -`, starting with a letter or digit, unique; a duplicate on
create returns `422` with code `duplicate`) and `users`, a list of `{ "username", "password" }` with
at least one entry and no repeated username. `username` is 1–64 characters of `A-Z a-z 0-9 . _ @ -`.
`password` is write-only, 8–72 bytes, and required for a new user; on `PUT`, an empty or missing
`password` keeps the stored one for that username. `PUT` replaces the whole user list, so users left
out are removed. The old `satisfy`, `allow` and `deny` fields are accepted and ignored: IP rules
belong in security rules. `POST` (`201`) and `PUT` return `{ "access_list", "version" }`, where the
access list has `id`, `name`, `users` (usernames only), read-only `hosts`, `created_at` and
`updated_at`. `hosts` (the proxy hosts using the list) is counted only by `GET`: in the `POST` and
`PUT` responses it is `0`, even for a list in use. `DELETE` returns `{ "version" }` and is refused with `409 conflict`
while a proxy host uses the list.

**Sign-in user fields** (`/api/signin-users`): `username` (1-64 of `a-z 0-9 . _ @ -`, stored
lower-case), `password` (write-only, at least 8 bytes; required for new users, omitted or `""` keeps
it), `totp_required` (two-step verification, enrolled by the user at the first sign-in),
`enabled`, `note`, `group_ids`; read-only `totp_enrolled`, `enroll_code_expires` (until when the
pending enrolment code works; null when none was issued), `recovery_codes_left`, `last_login_at`
(null before first sign-in), `created_at`, `updated_at`. `enroll_code` (a new one-time enrolment
code, in clear) is only in the response that issued it: creating a user with `totp_required`,
turning `totp_required` on, `reset-mfa` and `enroll-code`. The user needs it to register an
authenticator; only a keyed hash is stored. A new password, disabling the user or no longer requiring
two-step verification signs the user out. Repeated IDs in `group_ids` are saved once; responses list
them in ascending order.

**Responses & status codes (users):**
- `GET /api/signin-users` → `200` bare array of users.
- `POST /api/signin-users` → `201` with the created user.
- `PUT /api/signin-users/{id}` → `200` with the updated user; unknown id → `404 not_found`.
- `DELETE /api/signin-users/{id}` → `200` `{ "deleted": <id> }`; unknown id → `404 not_found`.
- `POST /api/signin-users/{id}/end-sessions` → `200` with the user (signs the user out everywhere);
  unknown id → `404 not_found`.
- `POST /api/signin-users/{id}/reset-mfa` → `200` with the user (removes two-step verification and
  signs the user out everywhere); unknown id → `404 not_found`.

**PUT semantics:** replaces everything except the password. Omitted `enabled` defaults to `true`;
omitted `totp_required` defaults to `false`; omitted `note` defaults to `""`; omitted `group_ids`
defaults to `[]` (removes the user from all groups); omitted or empty `password` keeps the stored
hash.

**422 validation codes (users):**
| Field | Code | Meaning |
|---|---|---|
| `username` | `invalid` | 1-64 of `a-z 0-9 . _ @ -`, starting with a letter or digit |
| `username` | `duplicate` | A user with this name already exists |
| `password` | `required` | Required when creating a user that has no password yet |
| `password` | `weak` | Fewer than 8 bytes |
| `password` | `too_long` | More than 72 bytes (bcrypt limit) |
| `group_ids` | `not_found` | Referenced group does not exist |
| `note` | `too_long` | More than 1000 characters |
| `note` | `invalid` | Not valid UTF-8, or contains control characters other than newline or tab |

**Sign-in group fields** (`/api/signin-groups`): `name` (1-64 letters, digits, spaces, `._-`,
starting with a letter or digit, any language, stored trimmed), `user_ids`; read-only `hosts`
(count of proxy hosts whose login page allows the group), `created_at`, `updated_at`. Repeated IDs
in `user_ids` are saved once; responses list them in ascending order.

**Responses & status codes (groups):**
- `GET /api/signin-groups` → `200` bare array of groups.
- `POST /api/signin-groups` → `201` with the created group (`hosts` is `0`).
- `PUT /api/signin-groups/{id}` → `200` with the updated group; unknown id → `404 not_found`. It
  replaces the whole group; omitted `user_ids` defaults to `[]` (empties the group).
- `DELETE /api/signin-groups/{id}` → `200` `{ "deleted": <id> }`; unknown id → `404 not_found`;
  group in use by proxy host(s) → `409 conflict` ("the group is allowed on N proxy host(s)").

**422 validation codes (groups):**
| Field | Code | Meaning |
|---|---|---|
| `name` | `invalid` | 1-64 letters, digits, spaces and `._-`, starting with a letter or digit |
| `name` | `duplicate` | A group with this name already exists |
| `user_ids` | `not_found` | Referenced user does not exist |

**Security rule fields**: `name`, `description`, `enabled`, `action` (`block`, `allow`, `log`,
`challenge`, `skip`), `status_code` (block only: `401`, `403`, `404`, `410`, `429`, `444`), `skip_basic_auth`
(allow only), `skip` (skip only: the checks a matching request leaves out, 1–50 of `challenge`,
`exploits`, `exploits:<category>` with a category of `traversal`, `dotfile`, `scanner`, `sqli`, `xss`,
`lfi`, `php-cgi`, `php-code`, `log4shell`, `body`, `body:<signature id>`; other actions store `[]`;
a skip rule does not stop evaluation, and an invalid entry returns `422` on `skip[<i>]`), `scope`
(`all` or `hosts` with `host_ids`), `expression` (`{ "groups": [[condition, …], …] }`:
any group whose conditions all match), and for `challenge`:

| Field | Default | Description |
|---|---|---|
| `challenge_mode` | `js` | `js`: the browser solves a SHA-256 proof of work; `cookie`: the page only posts its signed token back (no computation) |
| `challenge_difficulty` | `16` | Leading zero bits the proof of work must reach (12–24, `js` only; each step doubles the work) |
| `challenge_ttl_s` | `86400` | How long a visitor who passed is not challenged again (300–604800 s) |
| `challenge_bind` | `ip` | Pass cookie bound to the client IP (`ip`) or to the IP and User-Agent (`ip_ua`) |

Condition `{"field": "http.body_state", "operator": "in" | "not_in", "value": [...]}` tests how
completely the request body could be inspected: `none` (no body), `complete`, `too_large` (above the
host's `body_max_kb`) or `uninspectable` (compressed, unreadable, an unsupported charset, malformed
multipart, invalid JSON, normalisation limits). `http.body` and `http.body_arg` conditions of block and challenge rules
hold when the body could not be inspected completely and what was read does not decide them (as for
a regular expression that cannot be evaluated); those of allow and log rules do not. Bodies above the
limit on a host whose `body_oversize` is `pass` (or under one of its `body_oversize_pass` paths) are
matched as far as they were read.

A **challenge** answers matching requests with a challenge page (status `403`, `Cache-Control: no-store`,
`X-Corvus-Challenge: js|cookie`, localized client-side in 9 languages, no external resources). Requests
that are not page loads (`OPTIONS`, `X-Requested-With: XMLHttpRequest`, a `Sec-Fetch-Mode` other than
`navigate`, or without `Sec-Fetch-Mode` an `Accept` without `text/html`) get the same status and headers
with the JSON body `{"error":"challenge_required","message":"Open this page in a browser to continue"}`. The page
posts its answer to `/__corvus/challenge/verify` (POST only, at most 4 KB, rate-limited per IP); on success
the gateway sets the `__corvus_ch` cookie (HttpOnly, SameSite=Lax, Secure on HTTPS) and redirects (303) back
to the original URL — same-host paths only, and `/` for requests other than GET/HEAD, whose body cannot be
replayed. Requests with a valid pass skip challenge rules until it expires; block rules still apply. A pass
from a `js` challenge also satisfies `cookie` challenges and challenges of equal or lower difficulty.
Challenges and passes are HMAC-signed with a key derived from the access queue secret (`CORVUS_WR_SECRET`,
rotation via `CORVUS_WR_SECRET_PREV`) and bound to the client IP and host, so the gateway keeps no state;
a challenge must be answered within 5 minutes. Non-browser clients (API clients, feeds, monitoring, search
engine crawlers) cannot pass — put an allow rule above the challenge for them. Challenge pages are shown in
rule events (`challenge`, `challenge_pass`, `challenge_fail`) and traffic events (`challenge_issued`,
`challenge_passed`, `challenge_failed`); they are not counted as blocked requests, security detections,
scanner 4xx responses or bad behaviour. The challenge page cannot be customized yet.

**Verified bots**: corvus-control carries a catalogue of search engines and
uptime monitors (Googlebot, Bingbot, Applebot, DuckDuckBot, UptimeRobot, Pingdom) and a snapshot of
the networks they publish, built into each release; it downloads nothing at runtime. A request
whose User-Agent contains one of a bot's tokens (case-insensitive) is **verified** when the client
address is in that bot's networks, and **fake** when it is not and the snapshot is at most 30 days
old (older: **unknown**, nothing is treated as fake). With `reverse_dns` on, a miss for a bot with
reverse DNS names (Googlebot, Bingbot, Applebot) is checked with forward-confirmed reverse DNS
through `CORVUS_RESOLVER` (an IP address; otherwise the check is unavailable, `resolver_usable`
false) instead: the request is **pending** until the check finishes (the under-attack challenge
answers `503` with `Retry-After: 120`, rule field `ua:bot_retry`). The checks are bounded per node:
20 new lookups per second, 32 at a time, one per client and 5 minutes, 2 s timeout; verdicts are
cached (verified 24 h, fake 6 h, unknown 5 min); over a limit the verdict is unknown.

`GET /api/bots` returns `{ "generated", "age_days", "max_age_days", "stale", "bots": [ { "id",
"name", "category" ("search" | "monitoring"), "tokens", "networks_v4", "networks_v6", "rdns" } ],
"settings": { "reverse_dns" }, "resolver", "resolver_usable", "error"? }`. `PUT /api/settings/bots`
deploys at once, is audited (`bots.update`) and returns `{ "bots": <status>, "version" }`.

A proxy host's `fake_bots` decides what happens to fake claims: `off` (default, also for hosts
stored before the field existed), `log` (traffic event `bot_fake`), `challenge` (the under-attack
challenge with the host's `under_attack_config`, rule field `bot:challenge`) or `block` (`403`,
rule field `bot:block`, traffic event `blocked_bot`, which counts toward automatic bans and security
alerts and `corvus_blocked_total{kind="bot"}`). It runs after the attack-pattern checks and before
the under-attack challenge; allow rules and security exceptions that skip `bot` skip it, and a
challenge skip also skips the fake-bot challenge. Any other value is `422` `fake_bots`. A verified
bot let through the under-attack challenge has rule field `ua:bot` and traffic event
`bot_verified_pass`.

**Reordering rules** (`PUT /api/security-rules/order`): body `{ "ids": [ … ] }` listing every existing rule
ID exactly once in the desired order; returns `{ "version" }`, or `422` (`field: "ids"`, `code: "invalid"`)
when the list is missing, duplicates an ID (`order must list every rule exactly once`), or references an
unknown rule (`unknown rule N`).

**Creating a rule from a template** (`POST /api/security-rules/from-template`): body `{ "template_id",
"action", "status_code", "scope", "host_ids", "exempt_list_id" }` (`action` defaults to `log`). When
`exempt_list_id` is omitted or `0`, any `{exempt}` IP exemption condition on the template is dropped;
`GET /api/rule-templates` returns `needs_exempt` per template to indicate whether that condition applies.
The created rule takes the template's English title prefixed with `[CVE-…]` when present (and English
description), is validated like a normal security rule, and returns `201` `{ "rule", "version" }`; returns
`404` (`not_found`) when no rule bundle is loaded, `422` (`field: "template_id"`, `code: "not_found"`) for
an unknown template, or `409` (`conflict`) when 200 security rules already exist.

**Recent rule matches** (`GET /api/security-rules/events`): accepts optional `rule_id` and `limit` query
parameters (`limit` defaults to `100`, and values outside `1–1000` fall back to `100`). Returns an array
of recent matches newest first with fields `{ "t", "rule_id", "rule", "action", "host", "ip", "country",
"method", "path", "ua", "status" }`; `ip` is masked when **Mask IPs in logs** is enabled, and matches are
stored in memory (up to 1000 entries, cleared on restart; returns `[]` when the traffic collector is disabled).

**Managed rules and GeoIP**: `GET /api/managed-rules` returns the bundle status: `serial`, `version`,
`source` (`builtin` or `installed`), `signatures` and `templates` (counts), `installed_at` and `checked_at`
(left out when not set), `error` and `error_hint` (left out when empty), and `settings`
(`{ "url", "auto_update" }`). It returns `404 not_found` when no rule bundle service is loaded.

`PUT /api/settings/managed-rules` takes `{ "url", "auto_update" }`. `url` is trimmed; a non-empty `url`
must start with `https://`, be at most 500 characters and contain no spaces or line breaks, or the request
returns `422` with field `url`, code `invalid`. When no URL is stored, the `CORVUS_RULES_URL` environment
variable is used. With `auto_update` on, the bundle is checked once a day. The response is `200` with the
status object above.

`POST /api/managed-rules/check` takes no body. It downloads `<url>` and `<url>.sig` and installs the
bundle if its serial is newer. Success — and also "not newer than the active bundle" — returns `200` with
the status object. A failure returns `502` with `{ "error": "update_failed", "message", "hint", "status" }`.
Failures include no URL configured, a URL that is not https, a download error and a bad signature. `hint`
is a short code such as `net.dns`, or empty when the error is not recognised. `status` is the status
object.

`POST /api/managed-rules/upload` takes `{ "bundle", "signature" }`: the text of bundle.json and of
bundle.json.sig (base64). Success returns `200` with the status object. A rejected bundle returns `422`
with field `bundle`, code `rejected`, and the reason in the message. A bundle is rejected for a bad
signature, a bundle that cannot be read, or a serial that is not newer than the active one.

`GET /api/security-rules/geoip` returns `available`, `source` (for example "DB-IP Lite 2026-12"),
`updated_at` (`null` when there is no database), `ranges`, `error` (empty when fine), `attribution`,
`disabled` (true when `CORVUS_GEOIP=off`) and `error_hint` (left out when empty).
`POST /api/security-rules/geoip/refresh` (admin) takes no body and returns `200` with the same status
object. A failed download returns `502` with `{ "error": "geoip_failed", "message", "hint", "status" }`,
and so does a refresh while updates are turned off with `CORVUS_GEOIP=off`. When the country database
service is missing, it returns `409 conflict`.

**Security exceptions** (`/api/security-exceptions`, 1.11.0): skip chosen checks for chosen
requests, whatever the order of the security rules. Fields:

| Field | Description |
|---|---|
| `name` | 1–128 bytes |
| `reason` | Required, 1–500 bytes: why the exception exists (also for API tokens) |
| `enabled` | Default `true` |
| `scope`, `host_ids` | `hosts` (default) with at least one proxy host id, or `all` (every proxy host, also hosts added later) |
| `match` | `{ "groups": [[condition, …], …] }`: up to 4 groups (OR) of up to 8 conditions (AND), as in security rules but limited to `http.path_normalized` (`eq`, `under`, `matches`), `http.method` (`in`), `ip.src` (`in`, `not_in`; networks or `list:<id>`), `ip.country` (`in`), `http.host` (`eq`, `in`) and `http.header` (`exists`, `eq`). `under` is a segment-aware prefix: `/api` covers `/api` and `/api/x`, not `/apix`. Path conditions do not hold when the raw request path hides encoded separators or dot segments. Other fields or operators return `422` with code `not_allowed` |
| `skips` | 1–32 ids: `challenge`, `under_attack`, `exploits`, `exploits:<category>`, `body`, `body:<signature>`, `body:too_large`, `body:encoded`, `cat:<category>` (`sqli`, `xss`, `lfi`, `rce`, `deser`, `scanner`, `protocol`, `other`: attack patterns and signatures of that category), `ratelimit`, `waitroom`, `autoban`, `scenario:http-probing`, `scenario:sensitive-files` (not counted by that behaviour scenario). Results of bodies that could not be inspected (`body:unreadable`, `body:items-overflow`, `body:unsupported-charset`, `body:unparsed-json`, `body:regex-error`, `body:multipart-anomaly`) return `not_skippable`; `det:`, `ratelimit:` and `bot:` ids are reserved (`reserved`) |
| `expires_at`, `review_at` | Optional RFC 3339 times. After `expires_at` the gateway stops applying the exception (it checks the time itself) and corvus-control redeploys without it; an expiry that is set or changed must lie in the future. `review_at` is a reminder only and must not lie after the expiry |
| `origin` | Optional small object with a `kind` (default `{"kind":"manual"}`) |
| `confirm` | Warning classes the client confirms (write only): `all_hosts` (scope `all`), `capacity_hole` (`ratelimit`, `waitroom`, `under_attack`, `challenge`), `client_controlled` (an `http.header` condition), `body_off` (`body`, `body:too_large`, `body:encoded`). A missing one returns `422` with field `confirm`, code `confirm_required` and the class as the message, one entry per class |

Responses add `id`, `uid` (stable, audit target `exception:<uid>`), `created_by`, `updated_by`,
`created_at`, `updated_at` and the read-only `sentence` (`{ "key", "args" }` for a translated summary),
`warnings` (the classes above), `expired` and `orphaned` (scope `hosts` whose hosts were all deleted:
it applies nowhere). `POST` returns `201` `{ "exception", "version" }`, `PUT` and `PATCH` `200` with the
same, `DELETE` `{ "version" }`. More than 500 exceptions, or more than 100 that apply to one proxy
host, return `409 conflict`. Every change is deployed and audited as `exception.create`, `.update`,
`.enable`, `.disable` or `.delete` with the exception before and after, the reason and the origin.

**Exception hits** (after 1.12.0): responses also carry `hits_24h` (requests that used the exception
in the current hour and the 23 before it), `last_hit_at` (RFC 3339 or `null`) and `stale`. A request counts for an
exception when one of its skips was the reason a check was left out (the numeric sources of the
`exc` field of the request log), once per exception. `stale` is `true` for an enabled exception
that is neither expired nor orphaned, was created and last changed more than 30 days ago and was
not used for 30 days, on an installation that has counted hits for at least 30 days; it is
informational, corvus-control never disables or deletes an exception because of it. `hits_24h` is
`null` (and `stale` `false`) when hits are not counted because the history database is not
available. `GET /api/security-exceptions/{id}/hits` returns

```json
{ "counted": true, "since": "2027-01-10T08:00:00Z", "step": 3600, "hits_24h": 42, "hits_7d": 310,
  "last_hit_at": "2027-02-01T10:21:07Z", "stale": false, "stale_after_days": 30,
  "hours": [ { "t": 1801382400, "n": 0 }, … ] }
```

`hours` has 168 entries, oldest first, `t` the start of the hour (Unix seconds); the last entry is
the current, unfinished hour. `since` is the time since which hits have been counted without an
interruption: it moves to now when counting stopped for more than an hour (corvus-control down or
running without the history database) and when a backup was restored, so `stale` cannot be `true`
for 30 days after that. With
`"counted": false`, `since`, `hits_24h`, `hits_7d` and `last_hit_at` are `null` and `hours` is
empty. Hourly counts are kept as long as the statistics (`stats_days` of `/api/retention`) and for
at most 1,000,000 rows over all exceptions (the oldest hours go first), the time of the last hit
until the exception is deleted; `DELETE` removes both. The counters are not part of a backup; after
a restore, counters whose exception is gone or is another one (same id, other `uid`) are removed.

**Suggest** (`POST /api/security-exceptions/suggest`, 1.12.0, operator): `{"rid": "<32 hex digits>",
"t": <unix seconds of the request, optional>}`. Looks up the request as the reference lookup does
(recent log, then the stored request log of that day and the days around it; 5 s, one search at a
time) and returns `200` `{ "item": <log row>, "source", "suggestion", "input" }`. `input` is the
narrowest exception, ready for `POST /api/security-exceptions` once a `reason` is added: scope
`hosts` with the request's proxy host, `match` = `http.path_normalized eq <normalized path>` and
`http.method in [<method>]`, `skips` = the one deciding detection, `review_at` 90 days ahead,
`origin` `{"kind":"suggest","ref":"<rid>"}`. `suggestion` holds the parts and the alternatives:
`detection`, `where` (`body`, `header`, `decoded`), `category` (`cat:<category>`, the category the active rule bundle gives the signature; left out
for a signature the bundle no longer has), `host_id`,
`host`, `method`, `path`, `pattern` (only when a path segment looks like an id: those segments become
`[^/]+`, anchored, at most 512 bytes), `client` and `network` (its /24 or /48; left out when IPs are
masked; with masking on, an IPv6 client still gets its /48), `warnings`, `name`, `review_at`, `ref`, `status`, `ts`. Errors: `400 invalid` (reference not
32 hexadecimal digits, bad `t`), `404 not_found`, `504 timeout`, and `422`
`{ "error": "not_suggestable", "reason", "detection", "where", "message", "item" }` with `reason` one
of `passed`, `excepted`, `backend` (the backend answered, Corvus did not refuse), `ban`, `rule`,
`login`, `budget`, `feature` (challenge, under-attack, bot, rate limit, access queue), `evasion`,
`root` (path `/`), `host` (no proxy host has that domain now), `path` (not valid UTF-8, or 200 bytes
or longer: the log keeps the first 200 bytes of a path, so it may not be the request's path),
`unknown`. Audited as
`traffic.logs_viewed` with `purpose: suggest`.

**Impact preview** (`POST /api/security-exceptions/preview`, 1.12.0, operator): takes an exception
body as `POST /api/security-exceptions` does (`name` and `reason` may be left out) and validates it
the same way (`422`). Applies it to the stored request log of the last 7 days (from the same time
seven days ago, so eight day files), newest first, at most
500,000 records and 5 seconds, and returns `200` `{ "preview", "log_mode", "warnings" }` with
`preview` = `{ "from", "to", "files", "scanned", "in_scope", "skipped", "refused", "clients",
"later_banned", "other_detections", "attack_clients", "attack_share", "attack_warning",
"clients_capped"?, "samples", "approx", "truncated"?, "elapsed_ms" }`. `skipped` counts records
with a detection the exception would skip, `refused` those of them that were refused; `clients` are
distinct addresses (IPv6 per /64) among them, `later_banned` those banned after their first such
request, `other_detections` those that also sent a detection the exception does not skip;
`attack_warning` is true when `attack_share` (`attack_clients / clients`) is over 0.30. `samples`:
up to 20 `{ "ts", "host", "method", "path", "status", "ip", "detection", "why"?, "rid"? }`, IPs
masked when masking is on. `truncated` is `records` or `time` when the run stopped early (partial
counts). `approx` names the conditions that could only be approximated from the log: `host_name`
(first domain only), `header` (no headers in the log: taken as met), `raw_path` (encoded path
forms), `country`, `path_cut` (paths stored cut at 200 bytes), `feature`. `log_mode` `notable` means
clean requests were not stored. Only one preview runs at a time: `429 busy`; `409 history_off` when
the request log is not stored. A client that disconnects cancels it. Audited as
`traffic.logs_viewed` (`purpose: preview`) at most once per 10 minutes per user.

Exceptions are unioned with the checks Skip rules leave out; there is no order and no negative
exception. They never skip bans, block rules (including IP-list deny rules), the login page, Basic
auth, the per-client challenge and body budgets, or the evasion results above; an allow rule still
returns first. `autoban` keeps the request out of automatic bans, scanner detection and
attack-source alerts (it still counts as blocked in the statistics). Skip rules that name an evasion
result are refused (`not_skippable`); rules stored before 1.11.0 with one are deployed without it
(the deploy logs a warning with the rule ids).

**Automatic ban settings** (`/api/settings/autoban`):

| Field | Default | Description |
|---|---|---|
| `enabled` | `true` | Automatic bans (security detections, scanners and bad behaviour) |
| `threshold`, `window_s` | `20`, `600` | Security detections from one IP within the window (3–100000, 60–3600 s; per-IP counts cover the last hour, and a longer stored window is read as 3600) |
| `duration_s`, `max_duration_s` | `900`, `604800` | First ban; doubles for each repeat offense up to the longest ban (at most 30 days) |
| `permanent_after` | `0` | Ban permanently from this offense on (2–100, `0` = never) |
| `include_scans`, `scan_threshold` | `false`, `200` | Also ban IPs with many 4xx responses (at least half of their requests) within the window |
| `scan_exclude` | `[]` | Hosts (`app.example.com`) or path prefixes on a host (`app.example.com/api/auth/`) whose 4xx responses are not counted toward `include_scans` or the suspected scanner alert (at most 100) |
| `exempt` | `[]` | CIDRs never banned automatically (loopback is always exempt) |
| `bad_behaviour` | `false` | Ban on bad behaviour immediately (requires `enabled`) |
| `bad_behaviour_codes` | `[400, 401, 403, 404, 405, 429, 444]` | Response status codes counted (400–599) |
| `bad_behaviour_threshold`, `bad_behaviour_window_s` | `10`, `60` | Counted responses per client IP **and proxy host** within the window (3–100000, 10–3600 s) |
| `bad_behaviour_exclude` | `[]` | Hosts or path prefixes on a host, in the format of `scan_exclude`, whose responses are not counted as bad behaviour (at most 100) |

Bad behaviour is counted in the gateway, so the IP is refused from the next request on, without
waiting for corvus-control's 15-second evaluation. Requests from banned IPs, from exempt networks,
requests a security rule allowed, challenge pages and the gateway's own endpoints (ACME challenges,
access queue, challenge answers) are not counted. corvus-control then records the ban (source `auto`, reason like
`bad behaviour: 12×404 on example.com in 60s`, audit action `ban.auto`) with the usual escalation;
the first gateway-local ban lasts `duration_s`.

`scan_exclude` is for clients that legitimately get many 4xx on one host or path, such as a mobile app
retrying an expired token. The domain may be any domain of a proxy host, or a subdomain covered by a
host's wildcard domain (requests are matched by the proxy host that served them, under its first domain;
the host is picked as nginx picks a server name); the path is a plain prefix of the decoded request path
without the query string (`/api/auth/` matches `/api/auth/token`, `/api/auth` also matches `/api/authors`),
so entries with `%` are rejected.
Only the scanner count skips these responses: security detections, bad behaviour, rate limits and
attack blocking still apply. Unlike an allow security rule, nothing else is turned off. Changes apply to
responses from the next evaluation on (within seconds of saving) and are in place from startup after a
restart; 4xx already counted stay in the window.

`bad_behaviour_exclude` takes entries in the same format, with the same checks, and leaves matching
responses out of the bad-behaviour count only; security detections, the scanner count, rate limits and
attack blocking still apply. The gateway matches each entry against the domain the request names
(`$host`) and its decoded path, not against the proxy host that served it: an entry for one domain of a
host leaves the host's other domains (and, for a wildcard host, its other subdomains) counted, and a
`*.suffix` entry covers every subdomain of `suffix`. Use it for the same kind of client when `bad_behaviour` is on. The list is pushed to the
gateway with the ban list, so a change applies within seconds of saving.

**Behaviour scenarios** (`/api/scenarios`, ADR-007): two built-in scenarios count per client in the
gateway, `corvus/http-probing` (distinct paths the upstream answered with 400, 403 or 404, static
files left out; default 15 in 30 s, first ban 900 s) and `corvus/sensitive-files` (distinct paths
of the attack-pattern categories `dotfile` and `scanner`, any status; default 3 in 60 s, first ban
14400 s).

| Field (`PUT /api/scenarios/{name}`, all optional) | Allowed | Description |
|---|---|---|
| `mode` | `off`, `simulate`, `on` | Default `simulate`: hits are counted as would-ban and sampled, nobody is banned. `on` bans only while automatic bans are `enabled`; otherwise the gateway keeps simulating |
| `threshold` | 2–500 | Distinct paths within the window |
| `window_s` | 10–3600 | Window in seconds |
| `duration_s` | 60–2592000 | First ban; doubles per repeat offense up to `max_duration_s`, and `permanent_after` applies |

`PUT` returns the effective settings (`id`, `mode`, `threshold`, `window_s`, `duration_s`) and
records `scenario.update` (before and after); a value outside the limits returns `422` with the field
name. `POST …/reset` records `scenario.reset`. An unknown name returns `404`. `GET` returns
`scenarios` (each with `id`, `name`, `key`, `exception_id`, `match`, `count`, `defaults`,
`settings`, `stats` with `sim_24h`, `sim_7d`, `on_24h`, `on_7d`, `dropped_24h`, `errors_24h`, and
`samples`: up to 50 recent hits with `key`, `host`, `n`, `window_s`, up to five `paths` as
`"<status> <path>"` without query strings, `t` and `mode`), `autoban_enabled`, `limits`,
`evictions`, `errors` and `hits` since corvus-control started, `evictions_24h`, `dropped_24h`,
`errors_24h`, `last_poll` (`null` before the gateway was read) and `poll_error`. Samples are kept in
memory only; the 24-hour counts are in memory and the daily totals (7 days) in the database.

A scenario ban is stored with `source` `auto` and `scenario`, a reason like
`probing: 15 missing paths in 30s on example.com`, and the audit action `ban.auto` with
`detector: "scenario"`, `scenario`, `host`, `n` and `paths`. Requests are not counted for clients
already banned, allowed requests, Corvus's own pages, `exempt` networks, verified bots, and requests
a security exception exempts with `autoban` or `scenario:<name>`.

**Lists** (`/api/ip-lists`) are referenced from security rules and exceptions as `list:<id>`. Fields: `name`,
`description`, `kind` (`ip`, default, or `user_agent`; cannot change while rules or exceptions use the list),
`items`, `source_url`, `refresh_s`; read-only: `id`, `rules` (number of rules using it), `exceptions`
(number of security exceptions using it), `item_count`
(number of entries), `range_count` and `data_hash` (URL-fed IP lists only, whose entries are kept in a
file on disk), `data_missing` (only in `GET /api/ip-lists`: true when that file is missing or damaged),
`fetched_at` (last successful fetch), `checked_at` (last attempt), `fetch_error`, `fetch_warning`,
`fetch_error_hint` (left out when empty), `created_at`, `updated_at`.

- `ip` lists hold IPv4/IPv6 addresses and CIDRs (at most 50,000) and are used with
  `{"field": "ip.src", "operator": "in" | "not_in", "value": ["list:<id>", …]}`.
- `user_agent` lists hold plain substrings (3–256 bytes each, at most 10,000), matched
  case-insensitively against the User-Agent — no wildcards or regular expressions, so a list cannot
  cause catastrophic backtracking. They are used with
  `{"field": "http.user_agent_list", "operator": "in" | "not_in", "value": ["list:<id>", …]}`;
  `in` matches when the User-Agent contains any entry, a request without a User-Agent never does.
  The gateway scans entries linearly (stopping at the first hit), which is cheap for the few
  thousand entries typical lists have.
- With `source_url` set, the list is fetched by corvus-control and `items` in requests are ignored.
  Only `https://` URLs are accepted, without credentials; the address is checked again after DNS
  resolution at connect time and loopback, private, link-local, CGNAT and other non-public
  addresses are refused (redirects are followed only under the same rules, environment proxies
  are not used). `refresh_s` is 300–604800 seconds (default 3600; failed fetches are retried after
  at most 15 minutes). The body (at most 5 MB) has one entry per line; empty lines and lines
  starting with `#` or `;` are ignored. For IP feeds the first word of each line is used, so
  `203.0.113.0/24 ; SBL123` and `198.51.100.7 # comment` work; for User-Agent feeds the whole line
  is used and backslash escapes (`Indy\ Library`) are removed. Invalid lines are skipped
  (`fetch_warning`), entries beyond the limit are dropped. A failed fetch, or a body without any
  valid entry, keeps the previous entries and sets `fetch_error`. The configuration is redeployed
  only when the set of entries changes. Saving a list with a new URL fetches it in the background.

`POST` returns `201` and `PUT` returns `200`, both with `{ "ip_list", "version" }`. Read-only fields sent
back unchanged (`id`, `rules`, `fetched_at`, `checked_at`, `fetch_error`, `fetch_warning`,
`fetch_error_hint`, `created_at`, `updated_at`) are accepted and ignored. The read-only `item_count`,
`range_count`, `data_hash` and `data_missing` are not accepted: sending them returns `400` `bad_request`
(unknown field), so remove them before sending an object from `GET` back. On `PUT`, an empty or omitted `kind` keeps the stored kind; changing the kind while rules
use the list returns `422`, field `kind`, code `in_use`. A duplicate name returns `422`, field `name`,
code `duplicate`. `DELETE` returns `200` with `{ "version" }`, or `409 conflict` with a message such as
"list is used by 2 security rule(s)" while rules still use the list.

`POST /api/ip-lists/{id}/refresh` (the `{ "ip_list" }` answer is documented above) returns `409 conflict`
"this list has no source URL" for a list without `source_url`, or `503` `unavailable` when list feeds are
not running.

`GET /api/ip-lists/{id}/entries?limit=` returns `{ "entries", "total", "ranges", "truncated" }`, plus
`missing: true` when a URL-fed IP list has no usable data on disk. `limit` defaults to `100` and is capped
at `1000`; a value that is not a number, or is below 1, returns `400` `bad_request`. For URL-fed IP lists
the entries are merged ranges: an address, a CIDR, or `first-last`; other lists return their stored
entries.

`GET /api/ip-lists/{id}/check?ip=` returns `{ "ip", "match" }`, plus `range` (the matching entry or range)
when `match` is true, and `missing: true` when the list's data file is missing. An IPv4-mapped IPv6 address
is checked, and returned, as IPv4. An invalid address, or one with a zone such as `%eth0`, returns `400`
`bad_request`. A User-Agent list returns `409 conflict` "not an IP address list".

The **block page** is shown when a security rule, a ban or attack-pattern blocking refuses a
request; the **error page** when a proxy host's upstream cannot be reached or times out (nginx's
own 502/503/504; error responses the upstream sends itself are passed through, and a rate limit
answering 503 keeps its JSON response). Pages are served as static HTML, never as configuration;
`{{STATUS}}`, `{{RID}}` (request id), `{{HOST}}`, `{{IP}}` and `{{TIME}}` are replaced with
HTML-escaped values. Custom pages are written into the configuration version directory, so they are
tested, deployed and rolled back with the rest of the configuration.

### Access queue

| Method | Path | Role | Description |
|---|---|---|---|
| GET / POST | `/api/waitrooms` | viewer / operator | Access queues |
| PUT / DELETE | `/api/waitrooms/{id}` | operator | Update / delete |
| GET | `/api/waitrooms/{id}/live` | viewer | Live active and waiting counts |
| GET | `/preview/wait/{room}` | viewer | Preview the waiting page |

The create and update requests accept the fields below. Time values are in seconds.
See the [access queue guide](../website/en/access-queue.md) for what each
setting controls.

| Field | Default | Accepted values |
|---|---|---|
| `name` | Required | 1–32 lowercase letters, digits, or hyphens, starting with a letter or digit. On create the API trims whitespace and lowercases the name. |
| `enabled` | `true` | Boolean |
| `capacity` | Required | 1–10,000,000 |
| `active_ttl` | `120` | 10–86,400 |
| `grant_ttl` | `30` | 5–3,600 |
| `queue_ttl` | `300` | 10–86,400 |
| `refresh` | `15` | 1–3,600, and at most half of `active_ttl` |
| `admit_rate` | `0` | 0–100,000 |
| `fail_mode` | `open` | `open` or `closed` |
| `max_queue` | `100000` | 0–5,000,000; explicit `0` means unlimited |
| `max_new_per_ip` | `60` | 0–100,000; explicit `0` means unlimited |
| `bind_ip` | `false` | Boolean |

Omitting a field uses its listed default. Explicit `0` also uses the listed
default for `active_ttl`, `grant_ttl`, `queue_ttl`, and `refresh`. An empty
`fail_mode` uses `open`. The queue representation adds read-only `id`,
`created_at`, and `updated_at` fields.

- `POST` returns `201` and `PUT` returns `200`, both with `{ "waitroom": ..., "version": ... }`.
  `PUT` replaces the configuration, so omitted fields are defaulted rather than
  copied from the stored queue. Send the existing stored `name` exactly.
- Validation failures return `422` with a field and code. Numeric values outside
  their allowed ranges use `range`, and a refresh interval above half of
  `active_ttl` uses `too_long` on `refresh`. A duplicate name uses `duplicate`
  on `name`; trying to rename an existing queue uses `immutable` on `name`.
- `DELETE` returns `409 conflict` while a proxy host references the queue.
- The queue list includes a `live` object for each entry, and the live endpoint
  returns that object directly. It has `name`, `available`, `active`, `waiting`,
  and `capacity`. If the cache is unavailable, `available` is false and the
  counts should not be read as live measurements.
- On a proxy host, `waitroom_id` selects the queue. `waitroom_path` defaults to
  `/`. It must start with `/`, use only letters, digits, or `._~/-`, and may
  not include `//` or `/../` or start with `/__corvus`.

### Traffic and alerts

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/api/traffic/summary`, `/timeseries`, `/hosts`, `/top-paths`, `/events` | viewer | Traffic statistics (parameters and response fields below) |
| GET | `/api/traffic/logs` | viewer | Request log search (`q`, `host`, `status`, `limit`); `format=csv`, `json` or `combined` (nginx combined, for GoAccess) downloads the result. A `q` of 32 hexadecimal digits matches that request id only |
| GET | `/api/traffic/logs/ref/{rid}` | viewer | Find a request by the reference a block or challenge page shows (below) |
| GET | `/api/traffic/archives` | operator | Rotated request log files |
| GET | `/api/traffic/archives/{name}` | operator | Download a daily log file (JSON lines); `?format=combined` converts it to nginx combined format |
| GET / PUT | `/api/settings/retention` | admin | Retention and log rotation (`PUT` fields: `log_mode`, `log_days`, `log_max_mb`, `stats_days`, `events_days`) |
| GET / POST | `/api/alerts/channels` | viewer / operator | Alert channels (Slack, Mattermost, Discord, Teams, Telegram, webhook; fields below) |
| PUT / DELETE | `/api/alerts/channels/{id}` | operator | Update / delete |
| POST | `/api/alerts/channels/{id}/test` | operator | Send a test alert |
| GET / PUT | `/api/alerts/rules` | viewer / operator | Alert settings and the rule catalog (body below) |
| GET | `/api/alerts/history`, `/api/alerts/active` | viewer | Alert history / currently firing (`limit` on history: default `100`, and any value outside `1`–`500` also gives `100`) |

**Traffic statistics** (`/api/traffic/*`):

| Endpoint | Query parameters | Response |
|---|---|---|
| `/api/traffic/summary` | `range`, `host` | `{ "range", "requests", "rps", "avg_rps", "s2xx", "s3xx", "s4xx", "s5xx", "error_rate", "p50", "p95", "p99", "bytes_out", "blocked", "queued", "unique_ips" }` (`rps` = last complete 10 s window, `error_rate` = 5xx share `0..1`, `unique_ips` over `min(range, 1h)`) |
| `/api/traffic/timeseries` | `range`, `host` | `{ "step_s", "points" }`; `step_s` is `10` up to `1h` and `300` for `6h`/`24h`; gap-filled points `{ "t", "requests", "s2xx", "s3xx", "s4xx", "s5xx", "blocked", "queued", "p50", "p95", "p99", "bytes_out" }` |
| `/api/traffic/hosts` | `range` | Array of `{ "host", "requests", "rps", "s4xx", "s5xx", "error_rate", "p95", "bytes_out", "blocked" }` for all hosts, sorted by `requests` descending |
| `/api/traffic/top-paths` | `range` (capped at `1h`), `host`, `limit` (default `20`, max `100`) | Array of `{ "host", "path", "requests", "errors", "p95" }` |
| `/api/traffic/events` | `kind` (e.g. `rate_limited`, `banned`), `limit` (default `100`, max `500`) | Array of `{ "ts", "kind", "host", "path", "ip", "rule"?, "count" }`, newest first (merged per minute); `ip` is masked when `Mask IPs in logs` is on |

**Request log rows** (`/api/traffic/logs`): `ts`, `host`, `method`, `path`, `status`, `rt_ms`, `bytes`,
`ip`, and when set `wr` (access queue), `ua`, `ref`, `utm_source`, `utm_medium`, `utm_campaign`,
`exploit` (attack-pattern category, `exempt:<category>` when exempt), `body` (`<signature>:<log|block>`),
`rl` (rate limit status), `sec_rule` (`<id>:<action>` or a login page outcome), `ban` (`1` banned,
`c` under-attack challenge), `rid` (the request id, 32 hex digits) and `exc` (exceptions and skip
rules used: `<flags>:<entries>`, flags from `a` autoban, `b` body not read, `c` challenge skipped,
`r` rate limits, `w` access queue; entries `<exception id>><skip>` or `r<rule id>><skip>` joined by
`;`, cut at 128 bytes with `+<n>`) and `bot` (verified-bot verdict `<v|f|u|p>:<bot id>`: verified,
fake, unknown, pending; set only for requests that claimed a catalogue bot and were checked). From
1.12.0 rows of refused or challenged requests also carry `why`, the check that decided:
`ban`, `rule:<id>`, `challenge@rule:<id>`, `challenge@under_attack`, `under_attack@retry`, `bot`,
`challenge@bot`, `exploits:<category>` (`@decoded`), `body:<id>@body` or `@header`, `body:too_large`,
`body:encoded`, `body:<evasion id>`, `login`, `budget`; `-` on a record with an attack pattern
that was logged only (Corvus did not refuse the request; a 403 came from the backend); at most 160 bytes, left out when empty or
malformed (records written before 1.12.0 have none). `rule` is the same as `exploit`, kept for existing clients.

**Finding a request by reference** (`GET /api/traffic/logs/ref/{rid}?t=<unix seconds>`): looks in the
recent log, then in the stored request log (retention log mode `notable` or `all`; blocked and
challenged requests are always notable) of the day of `t` (default now) and the days before and
after it. Returns `{ "item": <log row>, "source": "recent" | "history" }`, `404 not_found`, `400` for a
reference that is not 32 hexadecimal digits, or `504 timeout` when the search of the files takes
longer than 5 seconds; one search runs at a time. Audited as `traffic.logs_viewed`.

`range` accepts `5m`, `15m` (default, and fallback for any unknown value), `1h`, `6h` or `24h`. `host` filters `summary`, `timeseries` and `top-paths` to one host.

**Alert channel fields** (`POST /api/alerts/channels`, `PUT /api/alerts/channels/{id}`): `name`
(1–64 characters, unique; a duplicate returns `422` with code `duplicate`), `kind` (`slack`,
`mattermost`, `discord`, `teams`, `telegram` or `webhook`), `enabled` (omitted means `true`),
`min_severity` (`info`, `warning` or `critical`; default `warning`), `events` (rule ids from the
catalog that this channel receives; an empty list means every rule; an unknown id returns `422`), and the destination for its kind:
`url` (Slack, Mattermost, Discord, Teams, webhook), `username` and `channel` (Mattermost),
`bot_token` and `chat_id` (Telegram), `secret` and `clear_secret` (webhook).

`url`, `bot_token`, `chat_id` and `secret` are write-only and never returned: an empty value keeps
the stored one. `username` and `channel` are returned in responses, so leaving one out keeps the
stored value and an explicit `""` clears it. `clear_secret: true` removes the webhook signing
secret. Fields that belong to another kind are cleared on every save, and a new `kind` starts with
no stored destination. `PUT` replaces the rest of the channel: `name` is required again, a missing
`enabled` sets it to `true`, a missing `min_severity` becomes `warning` and a missing `events`
becomes `[]`, so the channel then receives every rule.

A channel in a response carries `id`, `name`, `kind`, `enabled`, `min_severity`, `events`,
`target_hint` (the destination, masked), `created_at` and `updated_at`, plus `username`, `channel`
and `has_secret` (whether a signing secret is set), which are left out when empty or false. `GET`
returns a bare array of channels; `POST` and `PUT` return `{"channel": {…}}`.

**Alert settings** (`GET / PUT /api/alerts/rules`): `GET` returns `{"settings": {…}, "rules": […]}`.
`PUT` takes only the settings object as its body (`cooldown_s`, `send_resolved`, `language`,
`public_url`, `rules`) and returns the same wrapper as `GET`. Sending the wrapper back as the body
returns `400`, since unknown fields such as `settings` are refused. `rules` in the wrapper is
the read-only catalog, each entry `{"id", "default", "params", "unit"}` where `params` names the
tunable fields (`null` when a rule has none) and `unit` is left out when empty. `settings` is
`cooldown_s` (60–86400), `send_resolved`, `language` (`ko` or `en`), `public_url` (http(s) URL or
empty) and `rules`, a map of rule id → `enabled`, `severity` (`info`, `warning` or `critical`),
`threshold` (0–1e9), `window_s` (`0`, or 60–86400; at most 3600 for `attack_source` and
`scan_suspect`, which count per client IP over the last hour, and a longer stored window is read
as 3600) and `min_requests` (0–1e9). `PUT` replaces the whole object: it must carry `cooldown_s`
and `language`, every rule you send must carry `severity`, a rule left out goes back to its
default, an omitted `enabled` disables it, and an omitted `send_resolved` or `public_url` turns it
off or clears it. An unknown rule id returns `422`.

Each currently firing alert from `/api/alerts/active`:

```json
{"rule": "attack_source", "key": "192.0.2.57", "severity": "warning",
 "title": "Repeated attacks from 192.0.2.57", "subject": "192.0.2.57",
 "text": "…", "since": "2026-11-27T10:00:00Z"}
```

`title` and `text` are in the notification language (alert settings). `subject` is the variable
part of the title (host, IP, access queue, certificate, version number; empty for rules without
one such as `traffic_spike`, `redis_down`, `login_failed`), so a client can build the title from
`rule` + `subject` in its own language.

### Settings, users, tokens, import

| Method | Path | Role | Description |
|---|---|---|---|
| GET / PUT | `/api/settings/network` | viewer / admin (session) | Trusted proxies, real IP header, admin allowlist, PROXY protocol listeners (see below); GET also shows, read-only, `http3` (`enabled`: hosts may use HTTP/3, from `CORVUS_HTTP3`; `port`: the UDP port in `Alt-Svc`) and `compression` (the algorithms on offer) |
| POST | `/api/settings/network/cloudflare/refresh` | admin | Refresh Cloudflare IP ranges |
| GET / PUT | `/api/settings/sso` | admin / admin (session) | OIDC settings (see below) |
| POST | `/api/settings/sso/test` | admin | Test OIDC discovery (see below) |
| GET / POST | `/api/users` | admin (session) | Users |
| PUT / DELETE | `/api/users/{id}` | admin (session) | Update / delete (your own password goes through `/api/auth/password`) |
| POST | `/api/users/{id}/reset-mfa` | admin (session) | Reset a user's MFA |
| POST | `/api/users/{id}/reset-sso` | admin (session) | Remove a user's SSO links (`sso_linked` in the user list) |
| GET / POST | `/api/tokens` | session | API tokens (`{ "name", "role", "expires_days" }`) |
| DELETE | `/api/tokens/{id}` | session | Revoke a token |
| POST | `/api/import/npm/preview`, `/apply` | admin (session) | Import from Nginx Proxy Manager (`/apply` takes `proxy_host_ids`, `redirection_host_ids`, `stream_ids`, `certificate_ids`, `access_list_ids`; omitted = all) |

**User fields** (`POST /api/users`, `PUT /api/users/{id}`): `email` (required on `POST`, trimmed and
lower-cased; an invalid one returns `422` with code `invalid`, a duplicate `422` with code
`duplicate`), `name` (at most 64 bytes; on `POST`, an empty one becomes the part of the email before
`@`), `role` (`admin`, `operator` or `viewer`) and `password` (at least 10 characters and at most 72
bytes, else `422` with code `weak`). On `PUT`, an omitted or empty `role`, an omitted `disabled` and an
omitted `name` keep their values, `name: ""` clears the name (the email is shown instead), `email` is
ignored, and an empty `password` keeps the current one. A new role, disabling the user or a new
`password` ends the user's sessions, and a new `password` also deletes the API tokens the user
created. `409 conflict` is returned for changing your own role or disabling yourself, setting your own
password here (use the account page), and a change that leaves no active administrator. `DELETE`
returns `409 conflict` for your own account and for the last active administrator.

**Token fields** (`POST /api/tokens`): `name` (required, at most 64 bytes, no quotes, backslashes,
tabs or line breaks), `role` (`admin`, `operator` or `viewer`, and not above your own role, else `422`
with code `forbidden`) and `expires_days` (`0` never expires, up to `3650`). The `201` response is the
token record plus `token`, the plain token, which is shown only in this response.

`PUT /api/settings/network` takes `{ "trusted_proxies": [...], "real_ip_header", "mask_ips",
"admin_allow": [...], "proxy_protocol": { "enabled", "http_port", "https_port", "trusted": [...] } }`.
`trusted_proxies` is always replaced (send the current list to keep it); the other fields keep
their value when omitted. `proxy_protocol` is merged with the stored settings: each omitted field
(and a port of `0`) keeps its value.

`proxy_protocol` adds gateway listeners that expect a PROXY protocol (v1/v2) header (defaults
`8080` / `8443`; ports 80/443 are unchanged). `trusted` lists the tunnels / load balancers whose
header is believed (IPs or CIDRs, at least /8 for IPv4 and /16 for IPv6; field
`proxy_protocol.trusted`, code `invalid`). It is separate from `trusted_proxies`, which are trusted
for `X-Forwarded-For`. While enabled, the ports must differ, can't be Corvus's own ports or used by
any stream (`422`, field `proxy_protocol.http_port` / `proxy_protocol.https_port`, code
`conflict`), and `trusted` can't be empty (field `proxy_protocol.trusted`, code `required`).
Streams can't use the ports while they are enabled. `trusted` is also used by streams with
`proxy_protocol_in`, whatever `enabled` is: while such a stream exists, it can't be emptied (field
`proxy_protocol.trusted`, code `required`).

`GET /api/settings/sso` returns `{ "enabled", "display_name", "issuer", "client_id",
"client_secret_set", "scopes", "allowed_domains", "role_claim", "admin_values", "operator_values",
"default_role", "auto_provision", "sync_role", "trust_email", "redirect_uri" }`, and `PUT` returns the
same. `client_secret_set` (whether a client secret is stored; the secret is never returned) and
`redirect_uri` (the callback URL to register at the identity provider) are read-only: `PUT` accepts
and ignores them, so a client can send back what `GET` returned. `PUT` requires a signed-in session
(API tokens get `403 session_required`) and takes the same fields plus write-only `client_secret`
(an empty value keeps the stored secret; at most 1024 bytes, else `422`, field `client_secret`, code
`invalid`) and `clear_client_secret: true`, which removes the stored secret (a public client, PKCE
only). An omitted `sync_role` or `trust_email` keeps its stored value; `sync_role` is on when no
issuer was saved before. Changing `issuer` (a trailing `/` does not count) drops the stored client
secret and turns `trust_email` off unless the same request sets them. Every other field replaces the
stored value, so an omitted `auto_provision` becomes `false`. When `enabled` is `true`, the issuer's
discovery document is fetched before saving; a failure returns `422`, field `issuer`, code
`discovery`.

The settings are checked as they are saved: `display_name` defaults to `SSO` and is at most 64
characters; `issuer` and `client_id` are required while `enabled` is `true` (code `required`);
`client_id` is at most 256 characters with no spaces; `scopes` default to `openid email profile`,
`openid` is always added, and there are at most 20; `allowed_domains` holds at most 50 domains;
`admin_values` and `operator_values` at most 100 values each; `default_role` is `viewer` (the
default) or `deny`. A value outside these returns `422` with the field's name and code `invalid`.

`POST /api/settings/sso/test` takes `{ "issuer" }`, saves nothing, and returns
`{ "ok": true, "discovery": {…} }`; a discovery failure returns `422`, field `issuer`, code
`discovery`.

### Backup and restore

Admin with a signed-in session only (API tokens get `403 session_required`): the archive contains
the secrets. See *Data and backups* in the README for what is included.

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/api/backup` | admin (session) | Download `corvus-backup-<version>-<timestamp>.tar.gz` (`Cache-Control: no-store`, audited as `backup.download`) |
| GET | `/api/backup/restore` | admin (session) | Staged restore: `{ "state": "" \| "uploaded" \| "pending", "summary", "current_engine", "current_version", "restart_command" }` |
| POST | `/api/backup/restore` | admin (session) | Upload a backup (`multipart/form-data`, field `file`, at most 200 MB); validates it and returns the status with `summary` (`version`, `created_at`, `db_engine`, `has_db`, `files`, `bytes`, `secrets`, `certs`) and `state: "uploaded"` |
| POST | `/api/backup/restore/confirm` | admin (session) | Apply the uploaded backup on the next restart (`state: "pending"`) |
| DELETE | `/api/backup/restore` | admin (session) | Discard an uploaded or pending restore |

The archive is a `.tar.gz` of the data directory layout: `manifest.json`
(`{ "format": 1, "version", "created_at", "db_engine", "files": [{ "path", "size", "sha256" }] }`),
`corvus.db` (SQLite only; with PostgreSQL a `README.txt` instead), `secrets/`, `certs/` and `rules/`.

## Prometheus metrics

`GET /metrics` (any valid API token, `Authorization: Bearer cvs_…`) returns the Prometheus text
format:

| Metric | Description |
|---|---|
| `corvus_build_info` | Version information |
| `corvus_config_version` | Active configuration version |
| `corvus_gateway_up`, `corvus_redis_up` | Component health |
| `corvus_redis_scripting_ok` | `1` while the cache DB is reachable and runs the access queue's Lua script (`0`: access queues do not queue) |
| `corvus_requests_total` | Requests by host and status class |
| `corvus_blocked_total` | Blocked requests by kind (`exploit`, `rule`, `body`, `rate_limit`, `bot`) |
| `corvus_client_entries_evicted_total` | Per-client detection and request counts dropped because their limit was reached |
| `corvus_request_duration_seconds` | Request latency |
| `corvus_security_rule_hits_24h` | Security rule matches in the last 24 hours, by `rule_id` |
| `corvus_access_queue_waiting`, `corvus_access_queue_active` | Access queue counts |
| `corvus_certificate_expiry_seconds` | Certificate expiry as a Unix timestamp (seconds); alert on `corvus_certificate_expiry_seconds - time()` |
| `corvus_scenario_hits_total` | Behaviour scenario hits by `scenario` and `mode` (`sim`: would have banned, `on`: banned) since corvus-control started |
| `corvus_scenario_dropped_total`, `corvus_scenario_errors_total` | Behaviour scenario hits dropped over the per-minute cap, and scenario errors in the gateway, by `scenario` |
| `corvus_scenario_dict_evictions_total` | Behaviour scenario entries pushed out of full memory, by `dict` (`corvus_scn`, `corvus_scn_sim`) |
| `corvus_stream_ban_rejects_total` | Connections (UDP: datagrams) refused on TCP/UDP streams from banned addresses, by `stream` (ID), since corvus-control started (or an adopted gateway started) |
| `corvus_stream_bans_snapshot_ok` | `1` while every stream worker uses the current ban list (also `1` when no enabled stream applies the bans); `0` when the list file is missing, damaged or could not be written, or the workers stopped reporting |
| `corvus_stream_bans_entries` | Address ranges in the stream workers' ban list (adjacent bans merged) |
| `corvus_stream_ban_check_errors_total` | Stream ban checks that failed (the connection was let through) |

Example scrape configuration:

```yaml
scrape_configs:
  - job_name: corvus
    scheme: https
    authorization: { credentials: cvs_... }
    static_configs: [{ targets: ["corvus.example.com:9443"] }]
```

## Stability

Within 1.x, endpoints and fields are only added, not removed or renamed; a breaking change goes
into a new major version and is listed in the release notes.
