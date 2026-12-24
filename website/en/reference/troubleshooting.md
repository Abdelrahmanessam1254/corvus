---
description: "Fixes for common Corvus problems: the console won't open, 502/504/413 errors, redirect loops, Let's Encrypt failures, blocked visitors, streams and logs."
---

# Troubleshooting

## I can't open the console

- Use **https**: `https://<server>:9443`. The first certificate is self-signed, so the browser warns.
- Is the container running? `docker compose ps`, then `docker compose logs corvus`.
- A firewall or **Admin console allowed networks** may block you. To recover, start once with
  `CORVUS_ADMIN_ALLOW_ANY=1` and fix the list.
- Lost the setup token? `docker compose logs corvus | grep setup_token` (only shown until the first
  administrator exists).

## I forgot the password or lost two-step verification

Another administrator can reset your password or **Reset MFA** under **Users**. If you are the only
administrator, run this on the server:

```bash
docker compose exec corvus corvus-control reset-admin
```

It prints a new random password for the only active administrator, ends their sessions and deletes
the API tokens they created. Add `--disable-mfa` if you also lost your authenticator app and recovery
codes, and `--email you@example.com` if there are several administrators. Sign in, change the
password on the **Account security** page and set up two-step verification again. The reset is recorded in
the audit log. It works while Corvus is running, with SQLite and PostgreSQL.

## 502 Bad Gateway

Corvus can't reach the forward target. The proxy host list marks such hosts with **Upstream
error**; hover it for the reason. In the host's form, **Check connection** tries the target the way
the gateway does and suggests the fix (see
[Check connection](../proxy/proxy-hosts.md#check-connection)).

- Container name as target: Corvus must share a Docker network with it.
- `127.0.0.1` / `localhost` as target means the **Docker host**. The service must listen on
  `0.0.0.0` (or the Docker bridge), not only `127.0.0.1`, and the host firewall must allow Docker
  networks. Services bound to `127.0.0.1` only need
  [host networking](../getting-started/install.md#run-it-with-host-networking-optional).
- Service on another server: use its IP address or full DNS name (not a short name that needs a
  search domain), allow the gateway server through that server's firewall, and check that the
  Docker network's range does not overlap your network. See
  [The services run on other servers](../getting-started/how-it-works.md#services-on-other-servers).
- `upstream sent too big header`: very large cookies or headers from the app. Add
  `proxy_buffer_size 32k;` to the host's **Advanced nginx config**.
- Host with [several backends](../proxy/proxy-hosts.md#several-backends-round-robin): a 502 means
  every backend failed (**All backends failing**). When only one fails, the others answer and the
  list shows **Backend error**. A `POST` that already reached a backend is not repeated on another
  one, so requests in progress at the moment a backend stops can still get an error.

## 504 Gateway Timeout

The service took longer than the **Upstream timeout** (60 s by default). Raise it under
*Advanced* for slow endpoints such as reports or exports.

## 413 Request Entity Too Large

The upload is larger than **Maximum upload size** (100 MB by default). Raise it under *Advanced*
(`0` = unlimited). With the [hardened install](hardened.md) also mind the `/tmp` size.

## Too many redirects (redirect loop) { #redirect-loop }

The browser shows `ERR_TOO_MANY_REDIRECTS` (or *The page isn't redirecting properly*) when two
layers keep redirecting the same request back and forth. Common causes on Corvus:

- **The app redirects to HTTPS itself.** Corvus terminates TLS and forwards to the app over plain
  `http`, sending `X-Forwarded-Proto: https` (see
  [What your service receives](../proxy/proxy-hosts.md#what-your-service-receives)). If the app
  ignores `X-Forwarded-Proto` and redirects every HTTP request to HTTPS, the browser loops. Turn
  the app's own HTTPS redirect off, or configure the app to trust `X-Forwarded-Proto` from Corvus.
- **Cloudflare SSL/TLS mode is set to *Flexible*.** In **Flexible** mode, Cloudflare connects to
  Corvus over plain HTTP. With **Force HTTPS** enabled, Corvus answers every plain HTTP request
  with a `301` redirect to `https://` (and sends `Strict-Transport-Security`), so Cloudflare and
  Corvus loop. Switch Cloudflare's SSL/TLS encryption mode to **Full (strict)** (Corvus serves a
  valid certificate) and set **Client IP** to **Cloudflare** on the host (see
  [Client IP](../proxy/proxy-hosts.md#client-ip)). Corvus exempts `/.well-known/acme-challenge/`
  from **Force HTTPS** on both proxy and redirection hosts, so Let's Encrypt HTTP-01 still works as
  long as Cloudflare does not redirect or cache that path; if Cloudflare redirects (for example
  with **Always Use HTTPS**) or blocks that path, use [DNS-01](../proxy/certificates.md#dns-01)
  instead. A Cloudflare Tunnel pointed at `http://corvus:80` causes the same loop; point it at
  `https://corvus:443` instead (see
  [Corvus behind a Cloudflare Tunnel](../guides/cloudflare-tunnel.md)).
- **Two hosts redirect to each other.** For example, a
  [redirection host](../proxy/redirection-hosts.md) sends `example.com` to `www.example.com`, while
  the app behind `www.example.com` redirects back to `example.com`. Make both sides agree on one
  canonical host name.

To tell which side is redirecting, check the browser's Network tab or run:

```bash
curl -sI http://example.com
curl -sI https://example.com
```

Look at the `Location` header and status code on each response. Corvus's **Force HTTPS** only
redirects requests that reach Corvus over plain HTTP. If `https://example.com` returns a `301` to
the same `https://` URL, Cloudflare (in **Flexible** mode) or a tunnel is probably forwarding the
request to Corvus over HTTP. A redirect to a different URL comes from the app or a redirection
host.

## Let's Encrypt fails { #lets-encrypt-fails }

- **HTTP-01**: the domain must point at this server and port 80 must be reachable from the internet
  (not only 443).
- **Wildcard** domains need DNS-01.
- Use **staging** while testing.

For the errors below, the certificate's row shows a one-line hint with a link to this page (hover
the status for the full error). The *certificate issuance failed* alert includes the same hint.

### Rate limit reached { #acme-rate-limited }

`urn:ietf:params:acme:error:rateLimited`. Let's Encrypt limits how often the same set of names is
issued (5 per week) and how many validations may fail per hour. Stop retrying, fix the cause, and
wait until the time given in the error. Test with **staging**, which has much higher limits.

### Nameservers answer SERVFAIL or REFUSED { #dns01-servfail }

`propagation: time limit exceeded … NS ns1.example.net. returned SERVFAIL for _acme-challenge…`.
The domain's authoritative nameservers answer the TXT query with an error. Usual causes: broken
DNSSEC (a DS record at the registrar that no longer matches the zone), NS records at the registrar
that point to a provider which does not host the zone, or a provider that refuses some networks.
Check with `dig +dnssec _acme-challenge.example.com TXT @ns1.example.net` or an online DNSSEC
checker, and fix the delegation at the registrar.

### TXT record not visible in time { #dns01-propagation }

`propagation: time limit exceeded`, or `unauthorized … Incorrect TXT record … _acme-challenge`.
The record was created but the nameservers did not serve it within 10 minutes. Make sure the
domain's NS records point to the provider of the DNS credential (not a previous provider), then
**Renew now**. Some providers are slow; a retry usually works.

### DNS provider refused the credential { #dns01-credential }

`error presenting token: …` with `401`, `403`, `unauthorized` or `zone could not be found`. The API
token is wrong, expired or lacks permission. For Cloudflare, use an API token with
**Zone → DNS → Edit** and **Zone → Read** for this zone. Update it under
**Certificates → DNS credentials** (see [DNS-01](../proxy/certificates.md#dns-01) for each provider's keys).

### Nameservers not found { #dns01-lookup }

`could not find the start of authority`, `NS call failed`, `initial recursive nameserver`. Corvus
could not look up the domain's nameservers: the domain is not registered or delegated yet, or the
Corvus server cannot reach a DNS resolver (check `/etc/resolv.conf` and outbound port 53).

### DNS-01 waits at least 10 minutes, then fails with NXDOMAIN { #dns01-split-horizon }

`propagation: time limit exceeded … NS ns1.example.net. returned NXDOMAIN for _acme-challenge…`.
Corvus finds the zone and its nameservers through the DNS servers in `/etc/resolv.conf`. On a network where the local DNS holds its own copy of the zone
(split-horizon DNS, for example a router or Pi-hole that answers `example.com` itself), that copy
has no `_acme-challenge` record, so the check never succeeds even though the record exists in public
DNS. Since 1.12.2, set `CORVUS_ACME_RESOLVER` to public resolvers, for example `1.1.1.1 1.0.0.1` (separated like
`CORVUS_RESOLVER`; see [Configuration](configuration.md)), restart Corvus and use **Renew now**.
Name lookups for forward hosts are not affected; they use `CORVUS_RESOLVER`.

### CAA record forbids Let's Encrypt { #acme-caa }

`urn:ietf:params:acme:error:caa`. A CAA record on the domain (or a parent domain) allows other CAs
only. Add `0 issue "letsencrypt.org"` (and `issuewild` for wildcards) or remove the CAA record.

### Name not allowed { #acme-rejected-name }

`urn:ietf:params:acme:error:rejectedIdentifier`. Let's Encrypt only issues for public domain names:
not IP addresses, `localhost` or internal names such as `nas.lan`. Use a public domain, or upload
your own certificate.

### Account email rejected { #acme-email }

`urn:ietf:params:acme:error:invalidContact`. The email's domain does not accept mail or is a
placeholder such as `example.com`. Use a real address.

### Domain has no DNS records { #acme-dns }

`urn:ietf:params:acme:error:dns`, for example *NXDOMAIN looking up A*. Let's Encrypt could not
resolve the name. Check the spelling and that its A/AAAA record exists in public DNS, not only on
your LAN.

### Port 80 not reachable { #acme-port-80 }

`urn:ietf:params:acme:error:connection`, *Timeout during connect (likely firewall problem)*. Open
port 80 in the firewall and forward it to Corvus on the router; check that the A/AAAA records hold
your public address (an AAAA record pointing elsewhere is a common cause). Can't open port 80? Use
DNS-01.

### HTTP-01 reached another server { #acme-wrong-server }

`urn:ietf:params:acme:error:unauthorized … Invalid response from http://…/.well-known/acme-challenge/…`.
The request arrived, but not at Corvus: the domain points to another server, another proxy answers
port 80, or a CDN (for example Cloudflare's proxy) redirects or caches the path. Point the domain at
Corvus or use DNS-01.

### Let's Encrypt not reachable { #acme-ca-unreachable }

`get directory at 'https://acme-v02.api.letsencrypt.org/directory'`. The Corvus server has no
outbound HTTPS access or cannot resolve names. Check DNS, the firewall and any outbound proxy.

## A change is rejected { #config-rejected }

The gateway tests every change before applying it; a rejected change leaves the running
configuration untouched. The error shows nginx's output, and **Deployments** keeps it.

### Port already in use { #deploy-port-in-use }

*The gateway kept the previous configuration* (`reload_rejected`). The test passed, but nginx could
not apply the change, usually because a stream port (or 80/443) is already used by another program
on the server or by another container with host networking. Free the port or choose another;
`docker compose logs corvus` shows the exact `bind()` error.

### Advanced configuration error { #deploy-advanced-config }

`[emerg] unknown directive …`, `… is not allowed here` or `invalid number of arguments` in
`hosts/<id>.conf`. A host's **Advanced nginx config** contains something nginx does not accept. The
number in the file name is the host's ID; fix or remove the snippet on that host.

## The gateway is stopped { #gateway-stopped }

The header shows **Gateway · Stopped** (hover or focus it for the reason, e.g.
`bind() to 0.0.0.0:8443 failed (98: Address already in use)`). The console keeps running so you can
fix it; Corvus does not restart the container in a loop.

- Corvus retries starting the gateway with increasing pauses (5 seconds up to 2 minutes) and logs
  `GATEWAY DOWN` with the reason. Saving any change retries immediately.
- If the gateway stops again within 30 seconds of starting three times in a row, Corvus switches to
  the **most recent earlier configuration** that passes the test and records it as a rollback in
  **Deployments**. If that fails too, it starts a **safe configuration** with only the default
  server; the header then shows undeployed changes. Fix the cause (free the port, change the
  stream, remove the faulty advanced snippet) and save or redeploy to return to your configuration.
- Such automatic fallbacks are not kept across restarts: the next start of Corvus tries your stored
  settings again, and falls back again if the gateway still cannot start with them. A rollback
  you chose yourself in **Deployments** is kept. Deploying while the gateway is stopped always
  wins over a fallback that is in progress.
- The most common cause is a port that another program on the server took while Corvus was
  stopped — often a stream port. `docker compose logs corvus` shows the full error.

## The control plane restarted { #control-plane-restarted }

The container log shows `supervisor: corvus-control exited unexpectedly; the gateway keeps running
and corvus-control restarts`, followed by `gateway adopted`. The control plane (console, API,
statistics) stopped unexpectedly, for example because it ran out of memory, and was started again.

- The gateway kept serving the whole time. Connections stayed open, and bans, bad-behaviour
  counters, login sessions and under-attack activations in its memory were kept.
- While the control plane was down (a few seconds), the console was unavailable, new sign-ins on
  [login pages](../security/login-page.md) were refused, and access log records could not be
  delivered: they are counted as [dropped records](../operations/traffic.md#dropped-access-log-records).
  The built-in access-queue store starts empty again, so visitors waiting in an access queue get a
  new place.
- Statistics of the last hour that were not saved yet are lost, as after any crash.
- If the control plane stops again within a minute of starting five times in a row, Corvus stops the
  gateway too and the container exits, so the container's restart policy applies. The same happens
  when the gateway is not running at that moment.

Look for the cause just before the first message (a Go `panic:` with a stack trace, or `Killed`
from the out-of-memory killer in `dmesg` on the host), and please
[report it](https://github.com/corvus-gateway/corvus/issues). `CORVUS_SUPERVISOR=off` turns the
supervisor off ([Configuration](configuration.md)).

## Outbound connections fail { #outbound-errors }

List feeds, the country database, managed rules updates, alert channels, Cloudflare ranges, SSO
discovery and the NPM import connect from the Corvus server. Their errors carry a hint:

| Error contains | Meaning and fix |
| --- | --- |
| `no such host`, `server misbehaving` | The name does not resolve: check the URL and the server's DNS. |
| `connection refused` | Nothing listens there: check host, port and that the service runs. |
| `network is unreachable`, `no route to host` | No route from the server to the destination: check its outbound internet access, routes and firewall; for an IPv6 address, check IPv6 connectivity. |
| `i/o timeout`, `deadline exceeded` | No answer: check the outbound firewall or proxy. |
| `x509:` | Certificate not trusted: check the URL; use a certificate from a public CA. |
| `is not allowed`, `non-public address` | Corvus does not connect to loopback, link-local or (for list feeds) private addresses. |
| `HTTP 401`, `HTTP 403` | Credentials refused: check the token, webhook URL or password. |
| `HTTP 404`, `404 Not Found` | Wrong URL. For SSO, enter the issuer without `/.well-known/openid-configuration`. |
| `HTTP 429`, `429 Too Many Requests` | The destination is rate limiting Corvus. Wait and try again; for a list feed, use a longer refresh interval. |
| `HTTP 500`–`HTTP 599` | The problem is on the destination's side and is usually temporary. Try again later. |
| `Error 1045` | NPM import: MySQL user name or password is wrong. |
| `Error 1049` | NPM import: the MySQL database does not exist (NPM's default is `npm`). |
| `did not match the issuer URL` | SSO: the issuer differs from the provider's `issuer`, often by a trailing slash. Copy it exactly. |

## A visitor says they were blocked

The block page shows the visitor's IP and the time. Search for the IP in
**Traffic monitor → Request logs** around that time; the row shows which rule or ban blocked them. Unban under
**IP bans**, or add an **Allow** rule / exempt network.

## API clients get 429 with "cookie-check"

The host has an [access queue](../access-queue.md) and the client didn't send the admission cookie.
This is the queue asking it to wait, not an error. Protect only browser paths, or move the API to a
host without a queue.

## An access queue lets everyone in, or refuses everyone { #queue-lets-everyone-in }

A queue that is full should show new visitors the waiting page. If everybody gets in regardless of
the capacity, or everybody gets `503`, the queue is not reaching a working cache DB and is applying
its **When the cache DB is down** setting (see
[When the cache DB fails](../access-queue.md#when-the-cache-db-fails)). Look at the gateway log
(`docker compose logs corvus`) and at the cache DB status in the console:

- **`ACCESS QUEUES DO NOT QUEUE` in the log, console shows Cache DB · Scripts unavailable, or the
  log has `redis unavailable (ERR Could not find scripting engine 'lua')`:** the cache DB answers
  but cannot run the queue's Lua script.
    - *Built-in cache DB, Corvus 1.10.12 to 1.12.0:* a defect of those images. Upgrade (see the
      [upgrade notes](../getting-started/upgrade.md#notes-1-12-1)).
    - *External Redis or Valkey (`CORVUS_REDIS_HOST`):* that server has no Lua scripting, or the
      user may not run `EVAL` and `EVALSHA`. A Valkey from a distribution package may ship Lua as a
      separate module (Alpine: package `valkey-lua`, loaded with
      `loadmodule /usr/lib/valkey/modules/lua.so`). Check it on that server with
      `valkey-cli EVAL "return 1" 0` (or `redis-cli`): the answer must be `1`.
- **Console shows Cache DB · Disconnected, or the log has `redis unavailable (connect: …)`:** the
  cache DB cannot be reached. With the built-in one, look for `embedded redis` lines in the log
  (for example another server using its port: set `CORVUS_REDIS_PORT`); with an external one, check
  the address, the port (`CORVUS_REDIS_PORT`), the network and the password. `auth: WRONGPASS` in the
  log means a wrong password (`CORVUS_REDIS_PASSWORD`) or, often, the wrong user name: a server with
  only `requirepass`, or with no password, needs `CORVUS_REDIS_USER=default`.

Both states raise an alert (**Cache DB cannot run scripts**, **Cache DB disconnected**) while an
access queue is enabled.

## Streams don't answer

On a bridge network the port must also be published in `docker-compose.yml`. See
[Streams](../proxy/streams.md#publish-the-port).

## A stream connection closes at once, or TLS fails with an alert { #stream-refused }

The client's address is probably [banned](../security/bans.md): streams close the connection of a
banned client before any data (TCP), fail the TLS handshake with an alert (streams with a
certificate) or drop its datagrams (UDP). Look for the address under **IP bans**, and for a line
like `stream 3: refused 5 connections from banned addresses` in the gateway log. If every client is
refused, they may all arrive with one address, such as the Docker bridge gateway with Docker's
userland proxy: see [Streams → IP bans](../proxy/streams.md#ip-bans).

## HTTP/3 is not used { #http3-not-used }

Browsers use HTTP/3 only after an `Alt-Svc` header told them about it, so the first visit is always
over TCP. If they never switch:

- **HTTP/3** must be on for the host, and the host needs a certificate whose files exist (an order
  still pending does not count). The console warns under the switch when the gateway runs with
  `CORVUS_HTTP3=off`.
- `curl -sI https://<host>/` over TCP should show `alt-svc: h3=":443"; ma=86400`. A different port
  there comes from `CORVUS_HTTP3_PORT`.
- UDP 443 must be published (`443:443/udp`) and open in every firewall on the way: host, cloud
  provider, router. A blocked UDP port is not an error; browsers simply stay on TCP.
- Behind Cloudflare or a load balancer that speaks the PROXY protocol, HTTP/3 ends there, not at
  Corvus. See [HTTP/3](../proxy/http3.md#limits).

## `sendfile() failed (9: Bad file descriptor)` in the logs

Harmless: the backend answered before it read the whole upload. The request itself completed.

## Where are the logs?

Corvus keeps several kinds of logs:

- **Container log** — control-plane messages in `level=… msg=…` form and nginx errors:

  ```bash
  docker compose logs corvus
  ```

  Add `--since 1h` or `--tail 200` to narrow it down. Lines worth searching for:
  `setup_token` (the first-run admin setup token), `GATEWAY DOWN` (the gateway
  failed to start), `RESTORED FROM BACKUP` (a backup was restored) and `bind()`
  (a port is already in use — see [Port already in use](#deploy-port-in-use)).
  The shipped compose file keeps at most 3 files of 10 MB each. Note that nginx
  errors in this log can contain the full request line — see the warning in
  [Traffic monitor](../operations/traffic.md#request-logs).
- **Request log** — in the console under **Traffic monitor → Request logs**. On disk
  it is `./data/history/logs/access-YYYY-MM-DD.jsonl`, one file per UTC day, with
  earlier days compressed as `.jsonl.gz`. Whole days can be downloaded under
  **Data retention → Request log files**. See [Traffic monitor](../operations/traffic.md)
  for the log modes and retention settings.
- **Security events** — **Traffic monitor → Events** and **Security rules → Rule events**.
- **Audit log** — who changed what, on the **Audit log** page, kept 365 days. See
  [Users](../operations/users.md#audit-log).
- **Deployments** — the console's **Deployments** page shows nginx's output for a
  rejected configuration.

Still stuck? [Open an issue](https://github.com/corvus-gateway/corvus/issues) with the Corvus
version and the relevant log lines (remove domains and IPs you don't want to share).
