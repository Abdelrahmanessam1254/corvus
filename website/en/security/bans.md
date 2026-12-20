---
description: "Corvus automatically bans IPs that keep attacking and limits request rates. Manual bans and unbans, exempt networks and rate-limit settings."
---

# Bans & rate limits

## IP bans

Corvus bans IPs that keep attacking, for a limited time, without you doing anything. You can also
ban and unban by hand. Bans apply to all proxy and redirection hosts and to
[streams](../proxy/streams.md#ip-bans) (TCP and UDP ports, unless a stream turns them off), not to
the admin console.

![IP bans](../img/bans.png){ .shot }

### Automatic bans

| Setting | Default | Meaning |
|---|---|---|
| **Enable automatic bans** | On | Ban IPs whose detections (attack patterns and body inspection, also in log-only mode, security rules that block, and failed sign-ins on a [login page](login-page.md)) exceed the threshold. Matches of rules in **Log** mode never count |
| **Detections** within **minutes** | 20 in 10 min | The threshold. The window is at most 60 minutes, as long as per-IP counts are kept |
| **First ban** | 15 min | Each repeat offense doubles the duration … |
| **Longest ban** | 7 days | … up to this (at most 30 days) |
| **Permanent ban from offense** | 0 (never) | Ban permanently from the N-th offense |
| **Also ban suspected scanners** | Off | Also ban IPs that get many 4xx responses in a short time (path scanning) |
| **Hosts and paths left out of scanner detection** | – | 4xx responses on these hosts or path prefixes don't count toward the scanner check (see [below](#leave-hosts-or-paths-out-of-scanner-detection)) |
| **Ban on bad behaviour immediately** | Off | The gateway counts error responses (e.g. 404) per IP **and site** and bans as soon as the threshold is reached, without waiting for the next check |
| **Hosts and paths left out of bad behaviour** | – | Responses on these hosts or path prefixes don't count as bad behaviour (shown with **Ban on bad behaviour immediately** on, see [below](#leave-hosts-or-paths-out-of-bad-behaviour)) |
| **Exempt networks** | – | IPs/CIDRs that are never banned automatically: office, monitoring, your own servers |

An automatic ban covers an IPv4 address, or for IPv6 the client's whole `/64` network (shown as
for example `2001:db8:1:2::/64`). An IPv6 device can switch between many addresses of its `/64`, so
banning one address would not stop it. Detections from all addresses of a `/64` count together.
An exempt address or network inside a `/64` keeps that whole `/64` from being banned automatically,
also by **Ban on bad behaviour immediately**.

Behind a proxy or load balancer that listens on a dual-stack socket, IPv4 clients can arrive as
IPv4-mapped IPv6 addresses (`::ffff:192.0.2.7`). Corvus treats them as the IPv4 address everywhere:
bans, exempt networks, [IP lists](ip-lists.md), IP and country conditions in
[security rules](rules.md), the counts below, and the request log.

#### How detections are counted { #how-detections-are-counted }

Detections and per-client request counts (for the scanner check and the
[alerts](../operations/alerts.md) about repeated attack sources and possible scanners) are kept per
IPv4 address and per IPv6 `/64`, for the last hour. Corvus tracks up to 200,000 clients over the hour
(20,000 per 10 seconds) and up to 20,000 clients per minute for the request counts. When a limit is
reached, the clients with the fewest detections are dropped to make room, so a flood of new
addresses can't hide a client that keeps attacking. The log then shows a warning, and the Prometheus
metric `corvus_client_entries_evicted_total` counts the dropped entries. The alerts name an IPv6
source by its `/64`.

The gateway enforces up to 250,000 active bans. If there are more, it enforces the manual bans and
then the newest automatic bans, and the log shows a warning with the number left out. A ban the
gateway can't store is logged as an error there and reported to Corvus, never dropped silently.
When the gateway restarts, it loads the ban list Corvus last sent it (kept in
`/data/run/bans-seed.json`), so bans apply from its first request. Corvus sends the current list
within seconds, which also removes bans lifted in the meantime.
Streams use the same list, written to `/data/run/bans` as a file every gateway worker maps, so
they keep refusing banned clients even when Corvus can't reach the gateway. On streams a ban
refuses new connections only; connections already open stay open
([details](../proxy/streams.md#ip-bans)).

!!! warning "Shared IPs"
    Where many people share one public IP (company or mobile carrier NAT), they can be banned
    together. Don't set thresholds too low, and add known shared networks to **Exempt networks**.

#### Leave hosts or paths out of scanner detection { #leave-hosts-or-paths-out-of-scanner-detection }

Some clients get many 4xx responses without scanning anything: a mobile app that keeps retrying an
expired token gets `401` from one API path, a status widget polls an endpoint that answers `404`
until there is news. With **Also ban suspected scanners** on, their IPs can be banned, and
**Exempt networks** don't help when they are phones on mobile networks.

List those places under **Hosts and paths left out of scanner detection**, one per entry. The field
is there even with automatic bans or **Also ban suspected scanners** off, because the list also keeps
the possible-scanner alert quiet:

- `app.example.com`: nothing on this proxy host counts toward the scanner check.
- `app.example.com/api/auth/`: only requests whose path starts with `/api/auth/` are left out.

The domain can be any domain of the proxy host, or a subdomain covered by its wildcard domain
(`api.example.org` on a host with `*.example.org`). The path is a plain prefix of the request path
without the query string, so `/api/auth` would also cover `/api/authors`; end it with `/` to stop at
a path segment. Write the path decoded (`/café/`, not `/caf%C3%A9/`): request paths are compared
after decoding, so entries with `%` are refused.

This list only takes these responses out of the scanner count (also for the
[suspected scanner alert](../operations/alerts.md)). Attack-pattern blocking, security rules, rate
limits, detections toward automatic bans and **Ban on bad behaviour immediately** still apply to
them. That is the difference from an **Allow** [security rule](rules.md), which turns those off for
the requests it matches: don't use an Allow rule just to stop scanner bans. If the same clients are
banned by bad behaviour, list them under **Hosts and paths left out of bad behaviour** as well (see
below).

A change applies to responses from a few seconds after saving; 4xx responses already counted stay in
the window until it passes. To let a client that was already banned back in, **Unban** it.

#### Leave hosts or paths out of bad behaviour { #leave-hosts-or-paths-out-of-bad-behaviour }

With **Ban on bad behaviour immediately** on, the same clients can be banned by the gateway after a
few error responses: an app that keeps retrying an expired token gets `401` again and again, and its
phone is then refused on every host behind the gateway, including the one where you would sign in
again. List those places under **Hosts and paths left out of bad behaviour**. The field appears
under the bad-behaviour settings and takes entries in the same format as the scanner exclusions above
(`ha.example.com` for a whole domain, `ha.example.com/api/` for a path prefix, written decoded).

Unlike the scanner exclusions, an entry here covers only the domain you write, as the request names
it, and not the proxy host behind it: if `ha.example.com` and `home.example.com` are domains of the
same proxy host, or the host serves `*.example.com`, listing `ha.example.com` leaves
`home.example.com` and every other subdomain counted. List each domain the app uses. A wildcard
entry such as `*.example.com/api/` covers all subdomains of `example.com` (not `example.com`
itself); use it only when you mean all of them.

Responses that match are not counted as bad behaviour; every other check still applies to them:
attack-pattern blocking, security rules, rate limits, detections toward automatic bans and the
scanner count. Other paths on the same host still count. A change reaches the gateway a few seconds
after saving; responses already counted stay in its window until it passes.

#### Behaviour scenarios

[Behaviour scenarios](behaviour.md) ban clients that probe for paths or look for sensitive files,
and start in simulation. Their bans appear in this list with the scenario next to the source (for
example `corvus/sensitive-files`), use the scenario's own first ban duration and escalate like every
automatic ban. They act only while **Enable automatic bans** is on.

### Manual bans

**Ban IP** bans an address, or a whole IPv6 `/64` written as `2001:db8:1:2::/64`, for 15 minutes up
to **Until removed**. In the list, **Unban** lifts a ban and **Make permanent** keeps it forever.
From an [alert](../operations/alerts.md) about a repeated attack source you can ban the IP (for IPv6,
its `/64`) for 24 hours with one click. Search the list by part of an IP
address or reason, and copy an address with the button next to it.

Bans don't apply to the admin console (port 9443). To limit who can reach the console, use
**Network → Admin console allowed networks** (see [Users & sign-in](../operations/users.md#protect-the-console)).

## Rate limits

A rate limit policy caps how fast one IP may send requests to a host. Create policies on the
**Rate limits** page and attach one in the proxy host form (**Protection → Rate limit policy**).
Click the **Name**, **Requests / s** or **Hosts** header to sort the list. Read-only users can open
a policy to see its settings.
As with bans, an IPv6 client counts by its whole `/64` network: all addresses of a `/64` share one
budget.

| Setting | Default | Meaning |
|---|---|---|
| **Allowed requests** | `10` per second | Average allowed rate per IP, per **second** (`1–100000`) or per **minute** (`1–6000000`). Use per minute for slow limits such as sign-in pages |
| **Burst** | `20` | Extra requests allowed in a short spike (`0–100000`) |
| **Burst handling** | Serve at once | **Serve at once**: requests within the burst are served without waiting. **Slow down to the rate**: they are held and served at the allowed rate; **Served without delay** of them go through at once |
| **Concurrent connections per IP** | `0` | Simultaneous connections per IP (`0–100000`; `0` = no limit). Exceeding it answers with the same status code |
| **Status when limited** | `429` | Response code for limited requests: `429`, `503` or `403` |
| **Observe mode** | Off | Nothing is blocked; would-be blocks are recorded in the traffic monitor |
| **Exempt ranges** | — | CIDRs that are never limited |
| **Enabled** | On | A disabled policy limits nothing, even on hosts it is attached to |

**Burst** lets a client send requests above the average rate up to the burst size. With **Serve at
once** (the default, nginx `burst=… nodelay`) they are served immediately; with **Slow down to the
rate** (nginx `burst=… delay=…`) they wait until the rate allows them, which smooths out bursts but
keeps the connections open meanwhile. Requests beyond the burst are refused right away. With burst
set to `0`, every request arriving faster than the rate is refused immediately.

### Rate limits by path

A host has one policy for all its paths. Under **Rate limits by path** in the proxy host form you can
add more policies for path prefixes, such as a strict `5` per minute for `/login` next to a
generous policy for the whole site. A path policy counts only requests whose path starts with the
prefix, in any case and with `;` parameters (`/login`, `/LOGIN/`, `/login;x` and `/login/reset`, not
`/loginx`), and applies on top of the host's policy: such a request counts toward both. The path is
written decoded, without the query string, and `/` is not allowed (that is the host's policy).

nginx answers every limit of a request with one status code and one observe setting, so the
policies used on one host (its own and its path policies) must have the same **Status when
limited** and **Observe mode**. Saving a host or policy that would mix them is refused.

Budgets are counted **per client and per host**: attaching one policy to several proxy hosts gives
each host its own budget rather than sharing a single bucket across them. Requests matched by an
**Allow** rule in [security rules](rules.md) are not rate limited. Budgets are kept in the gateway's
memory: with several Corvus instances behind a load balancer, each instance counts on its own.

!!! tip
    Start a new policy in **Observe mode**, watch the *Traffic monitor* for a few days, then turn
    enforcement on.
