---
description: "Behaviour scenarios count what one client does over several requests, such as probing for paths or looking for .env files, and ban it. They start in simulation so you can check them first."
---

# Behaviour scenarios

A single request for `/.env` or a missing page proves little. A client that asks for fifteen
different missing paths in thirty seconds, or for `/.env`, `/.git/config` and `/wp-config.php` in a
row, is looking for something. **Behaviour scenarios** count this kind of behaviour in the gateway,
per client, and ban the client once it goes over a threshold.

Each scenario has three modes:

| Mode | What happens |
|---|---|
| **Off** | Nothing is counted |
| **Simulate** (default) | Clients over the threshold are counted as *would ban*, and a sample of what they did is kept. Nobody is banned |
| **On** | Clients over the threshold are banned like any [automatic ban](bans.md), with escalation for repeat offenses |

**Security → Behaviour** lists the scenarios with their mode, threshold, would-ban and ban counts
for the last 24 hours and 7 days, and recent samples.

## The scenarios

| Scenario | Counts | Default threshold | First ban |
|---|---|---|---|
| `corvus/http-probing` (path probing) | Distinct paths the upstream answered with 400, 403 or 404 | 15 paths in 30 s | 15 minutes |
| `corvus/sensitive-files` (sensitive files) | Distinct paths in the attack-pattern categories `dotfile` and `scanner`, such as `/.env`, `/.git/config`, `/wp-config.php` or `/phpmyadmin/`, whatever the status | 3 paths in 60 s | 4 hours |

Both count **distinct** paths (normalised, without the query string): a page that keeps asking for
the same few missing files is counted once per path, not once per request. What a scenario matches is
fixed; you can change its mode, threshold, window and first ban duration.

**Path probing** leaves out:

- **401**. A login form that rejects a password answers 401; failed logins belong to a later
  login scenario.
- **Static files** (`.css`, `.js`, `.mjs`, `.map`, images, fonts, `.mp4`, `.webm`). A missing
  stylesheet or source map is a broken page, not a probe.
- **Answers from Corvus itself**: 403 from a security rule, an IP list or a country rule, and every
  other response the upstream did not send. Those clients are already blocked, and counting them
  again would only escalate their ban. A blocked `/.env` still counts under *sensitive files*,
  which ignores the status.
- **Hosts that answer 404 from Corvus**, for example a host that serves a static page from Corvus
  instead of an upstream. Only answers from an upstream count.

**Sensitive files** uses the same paths as the `dotfile` and `scanner` [attack patterns](rules.md).
A path the host exempts from an attack pattern (*Exempt from attack patterns*) is not counted. The
pattern must match the path itself: `/login?next=/.git/` counts for neither, since anyone can link
to it. Only the names in the patterns count; variants such as `/.env.local`, `/.env.bak`,
`/.git-credentials`, `/.npmrc` or `/phpinfo.php` are not in these categories, and a scanner that
asks only for them is left to *path probing*.

## Simulate first, then switch on

Every scenario starts in **Simulate**, on new installations and after an upgrade. To switch one on:

1. Leave it simulating for a few days of normal traffic.
2. Open **Security → Behaviour** and expand the scenario. Each sample shows the client, the host,
   how many paths it asked for, and up to five of those paths (without query strings).
3. If a sample is a legitimate user (a monitoring tool, your own app retrying, an office behind one
   address), add a [security exception](exceptions.md) for it with **Add exception**, which fills in
   the scenario, or raise the threshold.
4. Choose **On**. The confirmation shows how many clients the scenario would have banned in the last
   7 days.

A scenario set to **On** bans only while **automatic bans** are on (Security → IP bans). With
automatic bans off, it keeps simulating and the page says so; turning automatic bans off stops every
automatic ban, scenarios included.

**Ban now** on a sample bans that client by hand, for the scenario's first ban duration.

## Bans

A scenario ban works like [bad behaviour](bans.md): the gateway refuses the client from its next
request on, and corvus-control records the ban within seconds. The ban list shows the scenario
next to the source, and the reason reads, for example:

- `probing: 15 missing paths in 30s on example.com`
- `sensitive files: 3 paths (dotfile) in 60s on example.com`

The first ban lasts the scenario's first ban duration; each repeat offense doubles it up to the
**longest ban** of the automatic ban settings, and **permanent ban from offense N** applies as for
every automatic ban. The audit log records `ban.auto` with `detector: scenario`, the scenario and the
sample paths. A client counts once per ban: while it is banned (or, in simulation, for the ban it
would have got) it is not counted again.

## Limits

| Setting | Allowed | Default (probing / sensitive files) |
|---|---|---|
| Mode | Off, Simulate, On | Simulate |
| Threshold (distinct paths) | 2–500 | 15 / 3 |
| Window | 10–3600 s | 30 s / 60 s |
| First ban | 1 minute – 30 days | 15 min / 4 h |

**Reset to defaults** puts a scenario back to simulation and the numbers above.

## What is never counted

- Clients that are already banned, and requests a security rule **allowed**.
- Corvus's own pages: challenge, login page, logout, challenge answers, the access queue, ACME
  challenges and `/__corvus/`.
- Networks under **Exempt networks** of the automatic bans, and loopback.
- Hosts and paths under [**Hosts and paths left out of bad behaviour**](bans.md#leave-hosts-or-paths-out-of-bad-behaviour)
  (Security → IP bans). The field shows while bad behaviour is on; its entries apply to the
  scenarios whether bad behaviour is on or not.
- Requests a browser made for a page: an image, script or frame on a page, or a link followed
  (a `Sec-Fetch-Site` header other than `none`, or from older browsers a `Referer`). Otherwise any
  page, on another site or in a comment on yours, could get its visitors banned with a few
  `<img>` tags. Scanners do not send these headers; one that does is not counted by the scenarios,
  while the attack patterns and bad behaviour still apply to it. An address typed in the address
  bar (`Sec-Fetch-Site: none`) counts.
- [Verified bots](bots.md) (for example Googlebot from Google's networks). A client that only
  *claims* to be a bot is counted.
- Requests a [security exception](exceptions.md) exempts with **Counting for automatic bans**
  (`autoban`, all scenarios) or with the scenario's own id: `scenario:http-probing` or
  `scenario:sensitive-files`.

## How the counting works

Each gateway worker counts in shared memory (`lua_shared_dict corvus_scn`), per scenario and client
(an IPv4 address, or the /64 of an IPv6 address, as for every automatic ban):

- **Sliding window.** Time is cut into buckets of one window. The count is the current bucket plus
  the part of the previous bucket that is still inside the window:
  `previous × (1 − elapsed / window) + current`. This approximation is off by at most the previous
  bucket's count, and for random arrivals by about 0.4 × √previous on average (about 5 at 150
  paths per window); the gateway's test suite checks both bounds.
- **Distinct paths.** A path is remembered (as a CRC-32 of the normalised path) for two windows, so
  it counts once. Two paths with the same CRC-32 count as one: a collision counts less, never more.
- **Once per hit.** After a hit the client is not counted again for the ban duration (at least two
  windows), and only one worker reports it. What a client did in simulation does not hold it back
  once you switch the scenario on: it is counted again from its next request.
- **Per-minute cap.** At most 2000 hits per scenario, node and minute. Hits over the cap are counted
  as *dropped* (nothing is banned or sampled for them); the client keeps its count, so its next new
  path after that minute bans it.
- **Fail open.** If a scenario fails in the gateway, it is switched off in that worker until the
  next settings push, the error is counted, and the request is not affected.

The counting happens after the response, in the log phase, and adds a few microseconds to a
matching request. Other requests cost a status lookup and, while *sensitive files* is not off, the
read of the attack-pattern variable; a worker looks for new settings at most once a second.

## Memory

`corvus_scn` is 16 MB by default; set `CORVUS_SCENARIO_DICT_MB` (8–256) to change it. An invalid
value is reported in the log and the default is used. Simulation totals and samples use another
2 MB (`corvus_scn_sim`).

One entry takes about 128 bytes. A normal visitor uses about 3 entries for a minute; a client at the
threshold uses at most 3 × threshold + 3 entries (about 2 × threshold + 4 in practice), so 16 MB
holds roughly 3,800 probing clients at a threshold of 15 at the same time. When the memory is full,
the least recently used entries are pushed out. A client could then lose the memory of a path
while keeping its count, so while entries were pushed out within the last two windows no hit is
made (it is counted as *dropped*). Full memory only **misses** detections and never causes a wrong
ban; the evictions show on the Behaviour page, in `/metrics` and in the
[scenario pressure alert](../operations/alerts.md).

## Counters, nodes and restarts

- Each gateway node counts on its own. With a [standby node](../guides/standby-pair.md), a
  client that alternates between nodes is counted separately on each.
- Counters live in memory: they start over when OpenResty restarts, and a reload keeps them.
- The would-ban counts of the last 24 hours are kept by corvus-control in memory; the daily totals
  (7 days, kept 30 days) are in the database. Samples (up to 50 per scenario) are in memory only
  and are cleared when corvus-control restarts.

## Metrics and alerts

`/metrics` exports `corvus_scenario_hits_total{scenario,mode}` (`mode` is `sim` or `on`),
`corvus_scenario_dropped_total{scenario}`, `corvus_scenario_errors_total{scenario}` and
`corvus_scenario_dict_evictions_total{dict}`, counted since corvus-control started. The alert rule
**Behaviour scenarios missed detections** (`scenario_pressure`) fires when evictions, dropped hits
or scenario errors reach its threshold within its window.

## Upgrades and downgrades

- Upgrading keeps every automatic ban and bad-behaviour setting as it was; both scenarios start in
  simulation, so nothing new is banned until you switch one on.
- Bad behaviour (*Ban on bad behaviour immediately*) is unchanged and counts on its own. A client
  that trips both is banned once.
- Going back to an earlier version: the gateway ignores the scenario settings, existing bans stay,
  and the scenario settings and daily totals stay in the database for the next upgrade.
