---
description: "Proxy hosts forward one or more domains to a service and apply TLS and protection on the way: forward target, certificates, WebSocket and security settings."
---

# Proxy hosts

A proxy host forwards requests for one or more domains to a service (the *forward target*) and
applies TLS and protection on the way. For a step-by-step first setup see
[Your first proxy host](../getting-started/first-host.md).

![Proxy hosts](../img/proxy-hosts.png){ .shot }

The list shows each host's target, certificate and the features that are on (HTTPS, WebSocket,
access queue, rate limit, exploit blocking, security headers …). A host that
[serves a page](#serve-a-page-instead-of-a-backend) shows the page instead of a target, for example
**Page: Maintenance (503)**. The switch in **Status** turns a host off without deleting it.

## The form, section by section

![Proxy host form](../img/proxy-host-form.png){ .shot .panel }

### Domains

Type a domain and press ++enter++ or a comma. Wildcards such as `*.example.com` work. A domain can
belong to only one proxy or redirection host.

### Forward target

**Scheme**, **Host / IP** and **Port** of your service. **WebSocket support** is on for new hosts:
the upgrade is forwarded only when a client asks for one, so other apps are unaffected. Besides
WebSocket this covers other upgrade protocols, such as the one Headscale (Tailscale) clients use;
HTTP/2 cleartext upgrades (h2c) are never forwarded. The forward target is reached over
HTTP/1.1; a gRPC service needs a location of its own (see [gRPC services](#grpc-services)). With
it on and no upstream timeout set, the timeout is 1 hour, so idle WebSocket connections and
server-sent events (SSE) stay open.

#### Forward targets

| Target | Example | Notes |
|---|---|---|
| Another container | `shop-web` port `80` | Corvus must share a Docker network with it: add that network to the `corvus` service |
| A private or public IP | `10.3.2.39` port `8084` | |
| A service on the Docker host | `127.0.0.1` or `localhost` | Inside the container these mean the Docker host, like in NPM; no `host.docker.internal` needed. The service must listen on an address the container can reach (`0.0.0.0` or the Docker bridge), and the host firewall must allow Docker networks |

To reach services that listen only on the host's `127.0.0.1`, run Corvus with
[host networking](../getting-started/install.md#run-it-with-host-networking-optional).

#### gRPC services { #grpc-services }

A gRPC service is published with a location per gRPC service in the host's **Advanced nginx
config**, next to the normal forward target. Turn on **HTTP/2** and give the host a
certificate: gRPC clients must connect over HTTPS (port 80 does not speak HTTP/2).

```nginx
location /signalexchange.SignalExchange/ {
    grpc_pass grpc://netbird-server:80;   # grpcs:// for a backend that uses TLS
    grpc_set_header X-Real-IP $remote_addr;
    grpc_read_timeout 1h;                 # long-lived streams
    grpc_send_timeout 1h;
}
```

The path is the gRPC service's full name (`/package.Service/`). The host's security rules, rate
limit, password protection and login page apply to these locations too; a refused call ends with
an HTTP status such as 403 or 429. `grpc_pass` does not take the host's forwarded headers or
upstream timeout, hence the extra lines above. HTTP/2-only backends that are not gRPC cannot be
proxied: put them on a [stream](streams.md), which forwards raw TCP without those protections.

#### HTTPS backends: certificate verification

When the scheme is **https**, the gateway encrypts the connection to your service. **Verify the
backend certificate** decides whether it also checks who answers:

- **On** (the default for hosts you create): the backend's certificate must be issued by a trusted
  CA and match the expected name. If the check fails, the TLS handshake is aborted and **nothing of
  the request is sent** to the backend (no path, no cookies, no `Authorization` header); the
  visitor gets the 502 error page and the gateway log says `upstream SSL certificate verify error`.
- **Off**: the connection is encrypted but the certificate is not checked, so someone who can
  intercept traffic between the gateway and the backend could read and change it. Use it only on a
  network you trust. The form shows a warning while it is off.

| Field | Meaning |
|---|---|
| **Certificate name** | The name the certificate must be issued for (also sent as SNI). Empty: the forward host. Set it when the forward host is an IP address or an internal name the certificate does not carry |
| **Trusted CA certificate (PEM)** | Empty: the public CAs of the image (Let's Encrypt and so on). Paste your private CA, or the backend's self-signed certificate, and this host trusts only that |

The setting applies to the forward host, to every backend of a [pool](#several-backends-round-robin)
and to the host's https [custom locations](locations.md) (each location's own forward host is the
expected name unless you set one). **Check connection** verifies the same way, and reports
*Certificate not trusted* when the gateway would refuse the backend. The gateway speaks TLS 1.2 or
1.3 to backends; older versions are not compiled in.

A host that forwards to the Corvus console itself (`https`, port 9443) needs nothing: the gateway
trusts exactly the console's own self-signed certificate.

!!! note "Hosts from before this setting"
    Hosts created with Corvus 1.10.8 or earlier, and hosts [imported from NPM](../getting-started/migrate-npm.md),
    keep working as before: they have verification **off**, and the form shows it. Turn it on per
    host when the backend has a certificate the gateway can check. Directives such as
    `proxy_ssl_trusted_certificate` in a host's advanced configuration are left alone.

#### Check connection

**Check connection** under the host and port tries the target the way the gateway reaches it,
before you save:

- the forward host is mapped like in the gateway configuration (`127.0.0.1`/`localhost` → the
  Docker host, names from `extra_hosts`/`/etc/hosts` → their address);
- names are looked up with the gateway's DNS resolver as **full names, without search domains**, so
  a short name such as `nas` fails here exactly as it would for visitors;
- a TCP connection is opened (5 second limit), and for **https** a TLS handshake is made with the
  forward host as SNI. The certificate is verified when the host
  [verifies it](#https-backends-certificate-verification), and not otherwise, as the gateway will;
- a name with several addresses is tried on each of them (up to 8), since the gateway spreads
  requests over all of them: the check fails if one fails, and names that address;
- a host with [several backends](#several-backends-round-robin) has each of them checked at once,
  with the result per backend (one check against the limit below).

The result is either *reached* with the address and time, or the reason with a hint:

| Result | Usual fix |
|---|---|
| Name does not resolve | Use the full DNS name (`nas.home.lan`) or the IP address, or add the name to `extra_hosts` |
| Connection refused | Check the port and that the service runs and listens on `0.0.0.0`, not only `127.0.0.1` |
| No answer (timed out) | Allow the gateway server in the target server's firewall; check the address |
| Network unreachable | Check the address; a Docker network may [overlap your network](../getting-started/how-it-works.md#services-on-other-servers) |
| TLS handshake failed | The port speaks plain HTTP: use the `http` scheme or the service's HTTPS port (also shown when the port accepts the connection but never answers the handshake) |

Custom locations have the same button. Operators and administrators can use it, up to 20 checks a
minute per user.

![Check connection and an upstream error in the proxy host form](../img/proxy-host-check.png){ .shot .panel }

#### Upstream errors in the list

When the gateway could not reach a host's service, for example after the service was stopped, the
list shows **Upstream error** next to the domain. Hover it for the reason (as above), the address
the gateway tried and when it happened; the host's form shows the same with nginx's message. The
warning disappears 15 minutes after the last failed request, or as soon as a saved change is
deployed. It
comes from the gateway's error log, so it shows what visitors actually got (502 or 504).

For a host with [several backends](#several-backends-round-robin) the warning reads **Backend
error** and names the backend that failed: the gateway retried the request on another backend, so
visitors were normally still served. Only when no backend was left to try does it say **All
backends failing**, which means visitors got the error page.

#### Several backends (round-robin)

A proxy host can forward to several copies of the same service, for example an app running on
several servers that keeps its sessions in a shared store (Redis, a database). Under the first
host and port, **Add backend** adds another host and port; up to 32 backends per host. The scheme
(`http`/`https`) is the same for all of them, and each backend follows the same rules as the first
one (the [forward targets](#forward-targets) above, no duplicates).

![Several backends with Check connection](../img/proxy-host-backends.png){ .shot .panel }

- **Round-robin**: requests are spread over the backends in turn. Keep-alive connections are kept
  per backend.
- **Passive failover**: when a backend refuses the connection or times out, the request is sent to
  the next backend. A backend that fails 3 times within 30 seconds is skipped for 30 seconds, then
  tried again with real requests. A `POST`, `PATCH` or `LOCK` request that already reached a backend
  is never repeated on another one (it might have been processed): that request gets the error
  page.
- With **https**, the first backend's host name (or the **Certificate name**) is sent as SNI to
  all backends, and with [certificate verification](#https-backends-certificate-verification) every
  backend's certificate must carry it.
- A host with a single target behaves exactly as before: every request goes to it, without failure
  tracking.

Deliberately not included, to keep the feature small: active health checks (backends are judged by
real requests only), weights, sticky sessions (keep sessions in a shared store instead) and other
balancing methods. [Custom locations](locations.md) and [streams](streams.md) keep a single
target. A backend that does not answer at all (rather than refusing the connection, for example a
stopped server) delays a request by the pool's connection timeout of 3 seconds (instead of the
usual 10) before the next backend is tried, until the backend is skipped. A
`proxy_connect_timeout` in the host's advanced configuration replaces these 3 seconds.

The list shows **N backends** next to the forward target; hover it for the addresses. Through the
[API](../reference/api.md), `forward_host`/`forward_port` stay the first backend and
`extra_targets` lists the others; clients that do not send `extra_targets` keep working unchanged.

### Serve a page instead of a backend

When a domain has no service yet, or its service is down for maintenance, choose **Serve a page**
instead of **Forward to a service** at the top of the forward target section. The gateway then
answers with a page itself: no forward host is needed, and **Check connection** is not shown.

![A proxy host that serves a maintenance page](../img/proxy-host-page.png){ .shot .panel }

| Template | Shows | Default status |
|---|---|---|
| Coming soon | "Coming soon" with a short text | 200 |
| Maintenance | "Down for maintenance" with a short text | 503 |
| Parked domain | "This domain is parked" | 200 |
| Custom HTML | Your own page, sent exactly as entered (up to 256 KB) | 200 |

- **HTTP status**: 200, 404, 410 or 503. 503 is the usual answer while a site is down for
  maintenance: search engines come back later instead of indexing the page. Answers other than 200
  carry `Cache-Control: no-store`, so browsers and CDNs do not keep the page once the host forwards
  again. No `Retry-After` header is sent.
- **Title** and **Message** (built-in templates): leave them empty for the default text, which the
  page shows in the visitor's browser language (the 9 console languages). Your own text is shown as
  entered, as plain text: HTML is escaped, line breaks are kept. The built-in pages also show the
  host name and look like the gateway's [block and error pages](../operations/pages.md), in light
  and dark.
- **Custom HTML**: put images (`data:` URLs) and CSS into the page or load them from another site;
  the host serves only this one page. Nothing in it is replaced (`{{HOST}}` stays as written).
- The preview in the form is rendered by the control plane with the same template, in the console
  language.
- The page answers every path and method (`GET /anything`, `POST /form` …); `HEAD` gets the headers
  only.
- Everything else applies as for a host that forwards: security rules, bans, attack-pattern
  blocking, "under attack" mode, rate limit, Basic auth or the login page, the access queue, Force HTTPS and HSTS,
  security headers, the access log and traffic statistics.
- [Custom locations](locations.md) keep forwarding, for example a maintenance page at `/` while
  `/api` still reaches the backend. A location `/` is not allowed on a host that serves a page (it
  would replace the page), nor a `location /` in its advanced configuration.
- Switching back to **Forward to a service** keeps the page (and a host that serves a page keeps a
  forward target entered before), so you can switch back and forth.

Through the [API](../reference/api.md) the host has `content` (`forward` or `page`) and `page`;
clients that do not send them keep working unchanged.

### Custom locations

Send paths such as `/api` to another service. See [Custom locations](locations.md).

In the list, a host with custom locations shows **N locations** next to its target; hover the badge
or move the keyboard focus to it to see each path with its target. The list search also finds a host
by a location's path or forward host.

### TLS

![TLS section](../img/proxy-host-tls.png){ .shot .panel }

- **Certificate**: an existing certificate, **Request a new certificate (Let's Encrypt)**, or
  **None (HTTP only)**. See [Certificates](certificates.md).
- **Force HTTPS** redirects HTTP to HTTPS and sends `Strict-Transport-Security`.
- **HTTP/2** on HTTPS connections.
- **HTTP/3** also serves the host over QUIC (UDP 443). Off by default; it needs a certificate and
  UDP 443 published and open. See [HTTP/3](http3.md).

### Client IP

Where the real visitor IP comes from. It is used by rules, bans, rate limits and logs.

| Option | Use when |
|---|---|
| **Direct** | Visitors connect straight to Corvus (default) |
| **Cloudflare** | The site is behind Cloudflare. `CF-Connecting-IP` is trusted only from Cloudflare's official ranges |
| **Trusted proxies** | Another proxy or load balancer is in front. Set its ranges and header on the **Network** page |

!!! warning
    A wrong trusted-proxy setting lets clients fake their IP and get around rate limits and bans.

#### What your service receives { #what-your-service-receives }

Corvus sets or clears these request headers before forwarding to your service:

| Header | Behavior | Notes |
| --- | --- | --- |
| `Host` | Set | The domain the visitor asked for, with the port if the visitor's URL had one (for example `example.com:8443`). |
| `X-Real-IP` | Set | The verified visitor IP address. |
| `X-Forwarded-For` | **Replaced** | Set to the single verified visitor IP address; Corvus does not append to any value the visitor sent. |
| `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `CF-Connecting-IP` | **Replaced** | Set to the same verified visitor IP address, so a visitor cannot choose the address your service reads from any of them. If a CDN in front of Corvus sends one of these headers, set up [Client IP](#client-ip) so Corvus verifies it. |
| `X-Forwarded-Proto` | Set | `http` or `https`, as the visitor connected. |
| `X-Forwarded-Host` | Set | The same value as `Host`. |
| `X-Corvus-User` | Set or cleared | Carries only the signed-in user of the [login page](../security/login-page.md#pass-the-user-name-to-the-app); any other value is removed. |
| `Upgrade` / `Connection` | Conditional | Forwarded only on hosts with **WebSocket support** enabled, for any upgrade except HTTP/2 (h2c); otherwise `Connection` is cleared. |
| `X-Forwarded-Port`, `Forwarded`, `X-Middleware-Subrequest`, `X-Original-URL`, `X-Rewrite-URL`, `X-Corvus-Gateway` | **Removed** | Sent empty so your service never sees a value a visitor sent (except hosts that forward to the Corvus console). |

Your service sees the connection coming from the Corvus container's address (on a shared Docker
network) or the gateway server's address (for services on other servers). Add that address to
your app's trusted proxies setting (see
[How it works](../getting-started/how-it-works.md#services-on-other-servers)).

#### Behind a TCP tunnel or load balancer (PROXY protocol)

A TCP tunnel or load balancer (FRP, HAProxy, a cloud load balancer) passes the connection through
without reading it, so Corvus sees the tunnel's address for every visitor. Most of them can send
the visitor's address in a [PROXY protocol](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)
header (v1 or v2) at the start of the connection. Corvus accepts that header on two extra ports:

1. On the **Network** page, in the **PROXY protocol** card, enter the address the tunnel connects
   from in **Trusted PROXY protocol sources**. The header is used only on connections from there.
   This is a separate list: don't add the tunnel to **Trusted proxies**, which are trusted for
   `X-Forwarded-For` (see below). [Streams](streams.md#proxy-protocol) use the same list.
2. In the same card, turn on **Accept PROXY protocol**. The ports default to **8080** (HTTP) and
   **8443** (HTTPS); they can't be Corvus's own ports or a stream's port, and the switch can't be
   turned on with an empty trusted list.
3. Publish the ports in `docker-compose.yml`. When the tunnel runs on the same host, publish them on
   loopback only:

    ```yaml
        ports:
          - '80:80'
          - '443:443'
          - '9443:9443'
          - '127.0.0.1:8080:8080'   # PROXY protocol, HTTP
          - '127.0.0.1:8443:8443'   # PROXY protocol, HTTPS
    ```

    When the tunnel or load balancer is on another machine, publish them without `127.0.0.1:` and
    let a firewall allow only that machine's address to reach them.

4. Point the tunnel at these ports with the PROXY protocol turned on.

Ports 80 and 443 stay as they are: visitors on your network and the tunnel can use Corvus side by
side. (A port that expects the header refuses connections without one, so the extra ports should be
used by the tunnel only.)

**Which address to trust.** Enter the address Corvus sees the tunnel connect from:

- **frpc (or HAProxy) in a container on a Docker network shared with Corvus**, connecting to the
  Corvus container by name: that container's address, or the network's subnet if it changes. The
  ports don't need to be published at all in this case.
- **frpc on the host, ports published on `127.0.0.1` as above**: the Docker bridge gateway
  (e.g. `172.18.0.1`, shown as the client address on the **Traffic** page before you add it).
- **A load balancer on another machine**: its address.

!!! warning "Don't trust the Docker gateway unless the ports are on loopback"
    With ports published on all addresses, Docker often makes outside connections appear to come
    from the bridge gateway (its userland proxy, IPv6 without ip6tables, Docker Desktop, rootless
    Docker). Trusting the gateway then lets anyone who reaches the port set their own address.

=== "FRP"

    `frpc.toml` on the machine next to Corvus (frp 0.52 or later):

    ```toml
    [[proxies]]
    name = "corvus-https"
    type = "tcp"
    localIP = "127.0.0.1"      # the Corvus host (or the Corvus container's name)
    localPort = 8443
    remotePort = 443
    transport.proxyProtocolVersion = "v2"

    [[proxies]]
    name = "corvus-http"
    type = "tcp"
    localIP = "127.0.0.1"
    localPort = 8080
    remotePort = 80
    transport.proxyProtocolVersion = "v2"
    ```

=== "HAProxy"

    ```
    frontend https_in
        mode tcp
        bind :443
        default_backend corvus_https

    backend corvus_https
        mode tcp
        server corvus 192.168.1.10:8443 send-proxy-v2
    ```

TLS still ends at Corvus, so certificates (including Let's Encrypt HTTP-01 through the HTTP port)
work as usual.

The address from the header is used by hosts set to **Direct**, by redirection hosts and for
unknown hosts. Hosts set to **Cloudflare** or **Trusted proxies** keep reading the address from
their header with their own rules, also when reached through the tunnel. Don't add the tunnel to
**Trusted proxies** for them unless the tunnel sets `X-Forwarded-For` itself: the tunnel passes on
whatever the visitor sent, so trusting it would let visitors choose their own address. With
Cloudflare in front of the tunnel, set the host to **Trusted proxies** with the `CF-Connecting-IP`
header and add the tunnel to **Trusted proxies** only when the tunnel's public ports accept nothing
but Cloudflare's addresses (a firewall on the tunnel server).

!!! note "Advanced configuration with real IP directives"
    While the PROXY protocol is on, Corvus sets `set_real_ip_from` and `real_ip_header` for all
    servers. An advanced configuration that sets only one of them (only `real_ip_header`, or only
    `set_real_ip_from`) is combined with the other one from Corvus. Set both, or neither.

!!! note
    [Streams](streams.md#proxy-protocol) accept the PROXY protocol per stream, with the same
    trusted sources; this switch is not needed for them.

### Protection

![Protection section](../img/proxy-host-protection.png){ .shot .panel }

| Option | What it does |
|---|---|
| **Rate limit policy** | Limits requests per IP. See [Bans & rate limits](../security/bans.md#rate-limits) |
| **Require sign-in** | **None**; **Password protection**: asks for a username and password before the site opens (HTTP Basic auth), good for staging sites and internal tools; or **Login page**: a Corvus login page with one PIN or password, or with sign-in users and optional two-step verification. See [Login page](../security/login-page.md) |
| **Block known exploit paths** | Blocks common attack patterns: SQL injection, path traversal, scanner probes. The request target is also checked the way an application reads it: decoded (double encoding too), with SQL comments and tabs read as spaces, so `union%09select` or `<svg onload=…>` are caught. **On by default**. See [Attack-pattern exemptions](#attack-pattern-exemptions) when ordinary requests are blocked |
| **Request body inspection** | Checks request headers, cookies and JSON, form, multipart and XML bodies for known exploit payloads: **Off**, **Log only** or **Block**. In **Block** mode, bodies that cannot be fully inspected (compressed, malformed multipart, a body declared as JSON that is not valid JSON, a charset other than UTF-8 or another ASCII-compatible one, too many fields) are refused too. The limit for **Inspection size limit (KiB)** is 1024 KiB by default, can be set from 16 to 8192, and its field appears when inspection is not **Off**; what happens to larger bodies is described in [Bodies above the inspection limit](#bodies-above-the-inspection-limit). New hosts use **Log only** |
| **Under attack mode** | Makes every visitor pass a browser challenge. See [Challenge & under attack](../security/challenge.md) |
| **Security headers** | Adds browser security headers (**Basic** or **Strict**). Headers your app already sends are never replaced. **Off** by default |

#### What body inspection reads

- **JSON**: every key and string value (also JSON inside string values), and every string in the raw
  text, so a value hidden behind a repeated key is still seen.
- **Forms**: names and values, percent-decoded twice.
- **Multipart**: field names, file names and field values; parts sent with
  `Content-Transfer-Encoding: base64` or `quoted-printable` are decoded. Of uploaded files only the
  first 8 KiB are checked, and only by the Log4Shell, Java serialization and React2Shell signatures
  (the others would misread ordinary source code and data files).
- **XML and other text**: as sent, plus a copy with character references such as `&#36;` resolved and
  CDATA markers and comments removed, as an XML parser reads the text.
- **Headers and cookies**: every request header, and cookie names and values, also percent-decoded.
  A match is logged as `header:<signature>`.

#### Bodies above the inspection limit { #bodies-above-the-inspection-limit }

A body larger than **Inspection size limit (KiB)** is not inspected: request bodies stream to your
backend as they arrive, so Corvus does not hold large uploads back to read them. A body sent without a
`Content-Length` (chunked, or HTTP/2 streams) is checked up to the limit.

With body inspection in **Block** mode, **Bodies above the limit** decides what happens:

| Setting | Effect |
|---|---|
| **Refuse** | The request is answered with `413` and logged as `too-large:block`. **Paths that accept larger bodies** lists path prefixes (such as `/upload` or `/api/files`) where large bodies still pass, uninspected. **Default for new hosts** |
| **Let through (uninspected)** | Large bodies pass and are logged as not inspected (`skip:too_large`). A payload padded past the limit then bypasses body inspection and body rules. **Hosts created before this setting existed keep this**; switch them to **Refuse** when you can |

In **Log only** mode large bodies always pass and are logged as not inspected.

!!! warning "Upload endpoints"
    With **Refuse**, any upload larger than the inspection limit fails with `413` unless its path is
    listed under **Paths that accept larger bodies**. Add your upload paths before you switch an
    existing host to **Block** with **Refuse** (for example `/api/assets` for Immich, `/remote.php`
    for Nextcloud).

#### Attack-pattern exemptions { #attack-pattern-exemptions }

When an application's ordinary requests look like an attack pattern (a database tool whose queries
contain `union select`, a CMS that stores HTML with `<script>`), switch that category off under
**Attack-pattern exemptions**: pick a category (SQL injection, XSS, path traversal, local file
inclusion, hidden files, scanner paths, PHP-CGI arguments, PHP code, Log4Shell) and a path prefix, or
leave the path empty for the whole host. An exempted match is still recorded with the request, as
`exempt:<category>`, but it is not a detection: it does not count toward automatic bans or security
alerts. The other categories are still checked on the same request. The raw path must start with the
prefix as written; a path that hides `/` or `..` behind percent-encoding is not exempted.
[Security exceptions](../security/exceptions.md) do the same across hosts, and can also be limited
to methods, addresses or countries, skip single body signatures, and carry a reason and an expiry.

### Access queue

Attach an [access queue](../access-queue.md) and choose the **Protected path** (usually `/`).

### Advanced

![Advanced section](../img/proxy-host-advanced.png){ .shot .panel }

| Option | Default | Meaning |
|---|---|---|
| **Maximum upload size** | 100 MB | Largest request body. `0` = unlimited. Larger uploads get `413` |
| **Upstream timeout** | 60 s (1 h with WebSocket) | How long Corvus waits for your service to answer. Empty: 60 s, or 1 h for WebSocket hosts; a value you set applies as is. A `proxy_read_timeout` or `proxy_send_timeout` in the advanced nginx config replaces it |
| **Compression** | On | Compresses text responses (HTML, CSS, JS, JSON, SVG …) of 1 KB or more with gzip, or with Zstandard or Brotli when the gateway offers them (`CORVUS_COMPRESSION`, [Configuration](../reference/configuration.md); gzip only by default) and the browser accepts them (`Accept-Encoding`). Responses that are already compressed pass unchanged; responses vary on `Accept-Encoding`. Off turns every encoder off. A `gzip off;` anywhere in the advanced nginx config (also inside a `location`) turns Brotli and Zstandard off for the whole host; in a custom location's advanced config, for that location |
| **Advanced nginx config** | empty | Nginx directives inserted into the host's `server` block (administrators only). Directives that run code or make the gateway write files it names are refused (`*_by_lua*`, `include`, `proxy_store`, `*_temp_path`, …); `access_log` and `error_log` may write to `off`, `stderr`, `syslog:` or a `*.log` file. A `location / { … }` here replaces the default location. The host's rate limit, password protection and access queue on `/` also apply to every location you define here (write `auth_basic off;` in a location that must stay open) |

### Notes

![Notes section](../img/proxy-host-notes.png){ .shot .panel }

Optional free text, up to 1000 characters: what the host is for, who asked for it, why it has a
special rule. The first line is shown under the domain in the list, and the search box also
searches notes. Notes are only shown in the console; they don't change the gateway configuration.

### Status

When **Enabled** is off, the host's settings are kept but it is removed from the gateway.

If you opened the console through a proxy host (for example `https://corvus.example.com`), that
host is marked **Console** in the list. Editing it shows a reminder, and disabling or deleting it
asks for confirmation first, because the console would no longer be reachable at that address. Port
9443 of the server (`https://server-ip:9443`) keeps working either way.

## How changes are applied

**Save & deploy** creates a new configuration version, tests it with `openresty -t` and applies it
without dropping connections. If the test fails, nothing changes and the error is shown. Every
version is listed under **Deployments**, where you can inspect the generated files and roll back.

![Deployments](../img/deployments.png){ .shot }
