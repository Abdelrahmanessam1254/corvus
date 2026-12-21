---
description: "How to run Grafana behind Corvus and sign in through the Corvus Login page: the proxy host, Grafana's auth proxy with X-Corvus-User, Grafana Live and Origin checks, the whitelist, paths without sign-in and shared dashboards."
keywords: [Grafana, reverse proxy, auth proxy, X-Corvus-User, header authentication, Grafana Live, WebSocket, whitelist, shared dashboards, login page]
---

# Grafana behind Corvus

Grafana can sign users in from a header set by a reverse proxy: its *auth proxy*. Corvus can
send that header. When a host has a **Login page** with **Sign-in users** and **Pass the user
name to the app** turned on, Corvus adds `X-Corvus-User` with the signed-in user's name. This
page puts the two together: one sign-in on the Corvus Login page, then straight into Grafana as
the same user.

Two things have to be true for that to be safe. Grafana must be reachable only through Corvus,
because it trusts the header; and Corvus user names and Grafana logins must be matched on
purpose, because the header picks an existing Grafana account by name.

!!! note "Checked against a running instance"
    The sign-in flow, the spoofed-header check, `/api/health`, the separate service-account host
    and the `/api/live/ws` handshake were tested with **Grafana 13.4.0** (OSS) behind
    **Corvus 1.10.17** on 2026-12-20. The shared-dashboard paths and the sign-out redirect were
    checked against Grafana 13.4.0's documentation and source. The setting names are Grafana
    13.4's.

## 1. Add the proxy host { #add-the-proxy-host }

Give Grafana its own subdomain such as `grafana.example.com`; this guide uses the root path,
not a sub-path.

Put the `grafana` service on the Docker network it shares with Corvus (see
[Connect Corvus to your other containers](../getting-started/first-host.md#before-you-start))
and create a proxy host:

| Field | Value |
|---|---|
| Domains | `grafana.example.com` |
| Scheme | `http` |
| Host / IP | the Grafana container name, `grafana` |
| Port | `3000` |
| WebSocket support | on (the default for a new host) |

In the **TLS** section, request a Let's Encrypt certificate (or pick an existing one) and turn
on **Force HTTPS**. See [Certificates](../proxy/certificates.md) if the host has no certificate
yet.

Once Corvus serves Grafana, remove the published `3000:3000` port from the Grafana service:

```yaml
services:
  grafana:
    networks:
      - proxy
#    ports:
#      - "3000:3000"   # remove once Corvus serves Grafana

networks:
  proxy:
    external: true
```

This matters more than usual here. With the auth proxy on (section 3), Grafana treats
`X-Corvus-User` as the signed-in user. Anyone who can reach port 3000 directly, from the Docker
network or through a published port, can send their own `X-Corvus-User: admin` header and be
Grafana's built-in administrator. Corvus removes that header from requests that pass through it
([What your service receives](../proxy/proxy-hosts.md#what-your-service-receives)); it cannot
protect a port that bypasses it. The whitelist below narrows who Grafana accepts the header
from; removing the published port is the fix.

## 2. Configure Grafana for a reverse proxy { #configure-grafana }

Set the public URL on the `grafana` service so links and redirects use it:

```yaml
    environment:
      - GF_SERVER_ROOT_URL=https://grafana.example.com/
```

Keep the trailing slash, as in Grafana's
[reverse proxy tutorial](https://grafana.com/tutorials/run-grafana-behind-a-proxy/) and the
default `root_url`. The other `[server]` settings are in Grafana's
[configuration reference](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/#root_url).

**WebSocket support** on the proxy host must stay on. New hosts have it on; a host imported
from Nginx Proxy Manager keeps WebSocket off if it was off there. With **WebSocket support**
enabled and **Upstream timeout** left empty, Corvus raises the default upstream read/send
timeout from 60 seconds to 1 hour, so a quiet Live connection is not cut every minute (see
[Forward target](../proxy/proxy-hosts.md#forward-target)).

Grafana Live uses the WebSocket at `/api/live/ws`. On the upgrade, Grafana checks the browser's
`Origin` header. In Grafana 13.4 a connection is accepted when:

- the request has no `Origin` header;
- the Origin's host matches the request's `Host` header (Corvus forwards the browser's `Host`,
  port included; see [What your service receives](../proxy/proxy-hosts.md#what-your-service-receives));
- the Origin matches the configured `root_url`; or
- the Origin matches an entry in `[live] allowed_origins`
  ([Set up Grafana Live](https://grafana.com/docs/grafana/latest/setup-grafana/set-up-grafana-live/)).

A normal setup behind Corvus passes because the browser sends `Origin: https://grafana.example.com`
and Corvus forwards `Host: grafana.example.com`. If the browser's WebSocket connection fails
and Grafana logs *"Request Origin is not authorized"*, add the origin to
`GF_LIVE_ALLOWED_ORIGINS`:

```yaml
    environment:
      - GF_LIVE_ALLOWED_ORIGINS=https://grafana.example.com
```

`allowed_origins` is a comma-separated list of additional origins, matched against the browser's
`Origin` header. Include the port when the public URL uses one (for example
`https://grafana.example.com:8443`). `*` accepts every origin, so do not use it on a public host.
There is no separate switch for the Origin check. A rejected upgrade answers `403`; the browser
reports a failed WebSocket handshake.

## 3. Sign in through the Corvus Login page { #login-page-auth-proxy }

Corvus has to know who the visitor is before it can pass a user name:

1. Open **Sign-in users** under *Security* and add a group, for example `grafana-users`. Add the
   people to that group (see
   [Set up sign-in users](../security/login-page.md#set-up-sign-in-users)).
2. Edit the Grafana proxy host and open **Protection**.
3. Set **Require sign-in** to **Login page** and **Sign-in method** to **Sign-in users**. Pick
   **Allowed groups**, and turn on **Pass the user name to the app**.
4. Click **Save & deploy**.

**Sign-in users** is required. A **One PIN or password** login has no user name, so Corvus sends
no `X-Corvus-User` in that mode. See
[Pass the user name to the app](../security/login-page.md#pass-the-user-name-to-the-app).

On the `grafana` service, add:

```yaml
    environment:
      - GF_AUTH_PROXY_ENABLED=true
      - GF_AUTH_PROXY_HEADER_NAME=X-Corvus-User
      - GF_AUTH_PROXY_HEADER_PROPERTY=username
      - GF_AUTH_PROXY_AUTO_SIGN_UP=true
      - GF_AUTH_PROXY_WHITELIST=172.30.250.10/32
      - GF_USERS_AUTO_ASSIGN_ORG_ROLE=Viewer
      # optional:
      - GF_AUTH_DISABLE_LOGIN_FORM=true
      - GF_AUTH_SIGNOUT_REDIRECT_URL=https://grafana.example.com/__corvus/login
```

The names are Grafana's `[auth.proxy]`, `[auth]` and `[users]` settings, as documented in
[Configure auth proxy authentication](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/auth-proxy/)
and the [configuration reference](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/).
Restart Grafana after changing them.

- `GF_AUTH_PROXY_ENABLED=true` turns on the auth proxy. `GF_AUTH_PROXY_HEADER_NAME=X-Corvus-User`
  is the header it reads, and `GF_AUTH_PROXY_HEADER_PROPERTY=username` says the header carries
  a user name (the other choice is `email`).
- `GF_AUTH_PROXY_AUTO_SIGN_UP=true` creates a Grafana user on the first sign-in.
  `GF_USERS_AUTO_ASSIGN_ORG_ROLE=Viewer` is the role those new users get in the main
  organization; `Viewer` is the default. Promote people in Grafana afterwards if they need more.
- `GF_AUTH_PROXY_WHITELIST=...` is `[auth.proxy] whitelist`: a comma-separated list of IP
  addresses or CIDR ranges from which Grafana accepts the header. Grafana checks the address of
  the connection it receives, not `X-Forwarded-For`; behind Corvus that is the Corvus
  container's address on the Docker network. An empty list accepts the header from any peer, so
  set it.

Containers can get a new address when they are recreated. Either give Corvus a fixed address on
the shared network and whitelist that address, or whitelist the network's subnet (for example
`172.30.250.0/24`). A subnet keeps working when the address changes, but trusts every container
on that network.

Docker only accepts `ipv4_address` on a network created with a subnet. Create the shared network
as the [Cloudflare Tunnel guide](cloudflare-tunnel.md) does:

```bash
docker network create --subnet 172.30.250.0/24 proxy
```

Then keep Corvus on its `default` network and give it the fixed address on `proxy`; Grafana only
needs `proxy`:

```yaml
services:
  corvus:
    networks:
      default: {}
      proxy:
        ipv4_address: 172.30.250.10
  grafana:
    networks:
      - proxy

networks:
  proxy:
    external: true
```

Use your own subnet and addresses. If `proxy` already exists without a subnet, Docker cannot use
`ipv4_address` on it; create a new network with a subnet or whitelist the existing network's
subnet. `docker network inspect <name>` shows the network's `Subnet`.

!!! warning "A Corvus user name can match a Grafana login or email"
    A Corvus sign-in user whose name matches an existing Grafana user is signed in as that
    Grafana user. Grafana looks the header value up by login and by email, checking email first.
    The built-in `admin` account has the default email `admin@localhost`, and Corvus user names
    may contain `@`: a Corvus user named `admin`, `admin@localhost`, or named after any existing
    Grafana user's email address is signed in as that Grafana user. Corvus user names are
    lower-case letters, digits and `. _ @ -` (the first character is a letter or digit), and
    matches are case-insensitive. Choose names that match the Grafana logins or email addresses
    you mean on purpose; do not create a Corvus sign-in user with one of those names unless that
    is the account you mean to hand out.

- **`GF_AUTH_DISABLE_LOGIN_FORM=true`** (optional) hides Grafana's own login form. It does not
  turn off HTTP basic auth or replace the whitelist or the network separation; see the note on
  hosts without a Login page in section 4. Keep port 3000 unpublished either way.
- **`GF_AUTH_SIGNOUT_REDIRECT_URL=https://grafana.example.com/__corvus/login`** (optional) is
  `[auth] signout_redirect_url`. After **Sign out** in Grafana the browser lands on the Corvus
  login page. Grafana's sign-out does not end the Corvus session by itself: if the Corvus session
  is still valid, `/__corvus/login` shows **You are signed in.** with **Continue** and **Sign
  out**; click **Sign out** there to end it. Point this setting at `/__corvus/login`, not at
  `/__corvus/logout` (Corvus's own sign-out button posts to that address).

## 4. Paths without sign-in { #paths-without-sign-in }

**Paths without sign-in** on the Grafana proxy host is a prefix list, up to 20 entries. Add only
what a client without a browser session needs.

**Health checks.** Add `/api/health`. Grafana's `GET /api/health` answers without a session,
with `database: "ok"` and its version
([Health API](https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/api-legacy/other/)).
The uptime monitor then sees Grafana's answer instead of Corvus's login page.

**Do not add `/api/`.** A request to an exempt path is let through before the Login page looks
at the session, so it does not receive `X-Corvus-User` either, even from a signed-in browser. If
all of `/api/` were open, the browser's API calls and `/api/live/ws` would reach Grafana without
the header and be treated as anonymous: Grafana answers `401`, and the dashboard stops loading
data. The same prefix would also drop Corvus's login gate in front of Grafana's authenticated
management API. Leave `/api/` closed and add `/api/health` only. See
[Paths without sign-in](../security/login-page.md#paths-without-sign-in).

An [allow rule](../security/rules.md#then-action) with **Also skip Basic auth** skips the Corvus
Login page as well as password protection. Its requests therefore receive no `X-Corvus-User`
header; use it only for clients that do not need Grafana to sign them in.

**Scripts with a service account token.** A bearer token is not a Corvus session, so it does not
pass the Login page: `curl -H "Authorization: Bearer <token>"
https://grafana.example.com/api/search` is answered by Corvus with
`401 {"error":"login_required"}`, before Grafana sees the token. Use a separate proxy host
without a **Login page** for the API, for example `grafana-api.example.com` → `grafana:3000`.
Corvus still strips any `X-Corvus-User` the client sends, so Grafana's own authentication is the
only way in: a
[service account](https://grafana.com/docs/grafana/latest/administration/service-accounts/)
token works with `Authorization: Bearer <token>`, and without a token Grafana answers
`401 Unauthorized`. In the test, `/api/search` with a Viewer token answered `200` through that
second host. That host is reachable without Corvus's Login page, so restrict it to the
addresses your scripts run from (for example with a rule or a firewall), or do not expose it
publicly.

!!! warning "Hosts without a Login page still have Grafana's own authentication"
    A proxy host without Corvus's **Login page** is not unauthenticated. Grafana's HTTP basic auth
    is on by default, and `GF_AUTH_DISABLE_LOGIN_FORM=true` only hides the login form; it does not
    turn basic auth off. Nobody signs in through Grafana's form when the auth proxy is in front,
    so the default administrator password may never have been changed; if it is still `admin`,
    that login can still work through basic auth on that host. Set a strong password for the
    Grafana administrator: `GF_SECURITY_ADMIN_PASSWORD` on first start, or change the password
    in Grafana afterwards. You can also set `GF_AUTH_BASIC_ENABLED=false`; service account
    tokens use the `Authorization: Bearer` header, not basic auth, and keep working. This
    applies to any host without a Login page, including the API host and the optional
    shared-dashboard host below.

**Shared dashboards.** Grafana's shared dashboards (called public dashboards before Grafana
11.5; the paths still say `public`) are meant to open without signing in. In Grafana 13.4 a
shared dashboard uses these anonymous paths:

| Path | What it is |
|---|---|
| `/public-dashboards/<accessToken>` | the shared dashboard page |
| `/bootdata/<accessToken>` | the boot data for that page |
| `/api/public/dashboards/<accessToken>/` | the shared dashboard definition |
| `/api/public/dashboards/<accessToken>/annotations` | its annotations |
| `/api/public/dashboards/<accessToken>/panels/<panelId>/query` | panel queries |
| `/public/` | Grafana's static JavaScript, CSS and images |

If you keep shared dashboards on the same host as the Login page, add `/public-dashboards/`,
`/bootdata/`, `/api/public/dashboards/` and `/public/` to **Paths without sign-in**. That opens
`/public-dashboards/list`, the signed-in list page's HTML, as well; it also opens all of
Grafana's static assets. The list page's data and the management API under
`/api/dashboards/.../public-dashboards` still require both Grafana authentication and Corvus's
Login page; they are not in the exemption list. If that is broader than you want, the simpler
arrangement is another host without a **Login page** (for example
`grafana-public.example.com` → `grafana:3000`), as for the API host. A shared dashboard is
public by design; dashboards you have not shared stay behind Grafana's authenticated UI. See
[Shared dashboards](https://grafana.com/docs/grafana/latest/visualizations/dashboards/share-dashboards-panels/shared-dashboards/).

## 5. Check that it worked { #check-that-it-worked }

Test from outside your local network (for example, mobile data).

- Opening `https://grafana.example.com/` in a browser redirects to Corvus's **Login page**. Sign
  in as a user in the allowed group; you land in Grafana without seeing Grafana's own login
  form (with `GF_AUTH_DISABLE_LOGIN_FORM=true`).
- A client with no Corvus session that sends a forged header is stopped by Corvus, not signed in
  as Grafana's admin:

  ```bash
  curl -i -H 'X-Corvus-User: admin' https://grafana.example.com/api/user
  ```

  This answers `401` from Corvus with `{"error":"login_required","message":"Sign in first"}`.
  After a real Corvus sign-in, the same request with the session cookie returns the Corvus user
  (`"login":"<user>"`, `"isGrafanaAdmin":false`); a `X-Corvus-User` sent by the client is
  replaced by Corvus's value.
- `curl https://grafana.example.com/api/health` answers `200` with `"database": "ok"` and
  `"version": "13.4.0"` (your version) without signing in.
- Open a dashboard with a Live-capable panel. It updates without reloading. In the browser's
  developer tools the WebSocket to `/api/live/ws` is `101 Switching Protocols`; if it fails, see
  the `allowed_origins` fix in section 2. A WebSocket opened without a Corvus session gets
  Corvus's `401`, and an Origin that matches neither the Host nor `root_url` gets Grafana's
  `403`.
- The new Grafana user has the Viewer role in the main organization. Promote them in Grafana
  (Administration → Users and access) if needed.
- To check sign-out, click **Sign out** in Grafana. With `GF_AUTH_SIGNOUT_REDIRECT_URL` set the
  browser opens `/__corvus/login`. The Corvus session is still active there, so the page says
  **You are signed in.** until you click **Sign out** on it; after that, opening Grafana again
  shows the Corvus **Login page**. Without the redirect setting, sign out in Corvus at
  `/__corvus/login` directly.
