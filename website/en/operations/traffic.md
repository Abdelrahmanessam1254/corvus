---
description: "Watch requests, errors and latency per host and per path in real time with the Corvus traffic monitor."
---

# Traffic monitor

The **Traffic monitor** shows requests, errors and latency in real time, per host and per path.

![Traffic monitor](../img/traffic.png){ .shot }

Choose a host (or **All hosts**) and a time range at the top. **Live** updates the page every few
seconds.

## Overview

- **Requests**, **Error rate**, **p95** latency, **Blocked** (rate limits and exploit paths),
  **Queued** (visitors who joined an access queue; reloads while waiting are not counted
  again) and **Egress**
- **Requests by status** and **Response latency** (p50 / p95 / p99) over time
- **By host** and **Top paths**: where the traffic and the errors are

## Request logs

Search requests by path, IP, referrer or UTM value, filter by status, and export them as **CSV**,
**JSON** or **Combined** (nginx's standard access log format, see
[Visitor statistics](#visitor-statistics)). Click a row to see the details: time, full request, IP,
User-Agent, referrer, UTM values, the request reference, the attack pattern, body inspection, rate
limit and security rule results, the ban state, the access-queue decision and the
[security exceptions](../security/exceptions.md) the request used. The request, IP, User-Agent and
reference each have a copy button.

### Finding a blocked request by its reference { #request-reference }

Block, error and challenge pages show a **reference** (the request id, 32 hexadecimal digits); the
JSON answers for scripts carry it as `request_id`. Paste it into the search box: the request log
shows that request only. When it is older than the recent log, Corvus looks it up in the stored
request log of that day and the days around it (give the **Day of the request** for older ones).
Blocked and challenged requests are stored in the default **Notable requests** mode.

**Exceptions used** lists each exception (`#12`) or Skip rule (`Security rule #7`) that changed
something for the request, with what it skipped, and what that meant: challenge skipped, body not
read, rate limits skipped, access queue skipped, not counted for automatic bans.

### Decision { #decision }

The **Decision** panel at the top of the details says in plain words what decided the request:
which check refused it or asked for a challenge, that it passed, that an exception let it through,
or that the error came from the backend. Since 1.12.0 the gateway records the deciding check with
each refused or challenged request (shown below the sentence); older records are explained from
their other fields. For a refused request an exception can help with, operators get
**Create exception…**: see
[Create an exception from a refused request](../security/exceptions.md#from-a-request). For a
security rule or a ban the panel says where to change it instead.

| Recorded value | Meaning |
|---|---|
| `ban` | the client is banned |
| `rule:<id>` | block rule `<id>` |
| `challenge@rule:<id>` | challenge rule `<id>` |
| `challenge@under_attack`, `under_attack@retry` | under-attack mode: challenge, or "come back later" for an unverified bot |
| `bot`, `challenge@bot` | a fake search engine bot: refused or challenged |
| `exploits:<category>` | attack pattern in the request line (`@decoded`: in the decoded request target) |
| `body:<id>@body`, `body:<id>@header` | body inspection signature, found in the body or a header |
| `body:too_large`, `body:encoded`, `body:<evasion id>` | body larger than the limit, not inspectable, or an evasion attempt |
| `login` | the host's login page |
| `budget` | the client's inspection budget is used up |

Rate limits and the access queue are explained from their own fields. Log-only detections record
nothing: the value names only what decided. A record whose attack pattern was only logged carries
`-` instead, so a 403 on a host that only logs attack patterns is shown as the backend's answer, not
as a refusal by Corvus.

![Request log details](../img/traffic-logs.png){ .shot }

Which requests are logged is set under **Data retention → Request log**:

![Data retention](../img/retention.png){ .shot }

| Mode | Logged |
|---|---|
| **Notable requests** | 4xx/5xx responses, blocks, security detections, access-queue waits |
| **All requests** | Everything (can be several GB per day on busy sites) |
| **Off** | Nothing |

Logs are written to one file per day and older days are compressed. When the size limit is reached
the oldest days are deleted first. Statistics and events are kept separately (see **Data
retention**).

| Setting | What it controls | Default | Allowed |
|---|---|---|---|
| **Keep logs (days)** | Request log files older than this many UTC days are deleted. Today's active log file is never deleted. | 14 | 1 to 365 |
| **Log size limit (MB)** | Total disk cap for request log files. When exceeded, the oldest day files are deleted first (never today's active file). | 1024 (1 GB) | 50 MB to 1 TB (1048576) |
| **Keep statistics (days)** | 5-minute per-host traffic counters stored in SQLite behind the charts. | 30 | 1 to 400 |
| **Keep events (days)** | Security events and security-rule events stored in SQLite. Each table is also capped at 1,000,000 rows regardless of age. | 30 | 1 to 400 |

Cleanup runs automatically every hour (and immediately after saving changes on **Data retention**).
The **Data retention** page is shown to **Administrator** accounts only.

!!! tip "Privacy"
    **Network → Mask IPs in logs** hides the last part of client IPs in logs and exports.

### Traffic sources: referrer and UTM

Where visitors come from is logged without the parts of URLs that can hold secrets (password reset
tokens, OAuth codes, API keys, search terms):

| Field | What is logged | Example |
|---|---|---|
| **Referrer** | Only the origin of the `Referer` header: `scheme://host[:port]`, lowercased. Never its path, query, fragment or user name | `https://www.google.com/search?q=…` → `https://www.google.com` |
| **UTM** | Only `utm_source`, `utm_medium` and `utm_campaign` from the query string (decoded, at most 100 characters each, control and invisible formatting characters removed) | `?utm_source=newsletter&token=…` → `utm_source = newsletter` |

The rest of the query string is never logged. The gateway reduces both before anything leaves nginx,
so the full Referer and the other query parameters never reach the request log, its exports or the
statistics. Request log lines written before Corvus 1.6 have no referrer or UTM values.

!!! warning "Container logs"
    This applies to the request log only. nginx's own error and warning messages, which go to the
    container log (`docker logs`), describe the request that caused them, for example a rate-limit
    rejection or an unreachable upstream: they can contain the **full request line including the
    query string** and the **full Referer**. Treat the container log as sensitive: limit who can
    read it and how long your Docker logging driver keeps it.

## Visitor statistics { #visitor-statistics }

For visitor numbers, top pages and traffic sources from the request log:

1. Under **Data retention → Request log** choose **All requests**. (Notable requests only keeps
   errors and blocks, which is not enough for statistics.)
2. Export the log in nginx's **combined** format:
    - **Traffic monitor → Request logs → Combined**: the most recent requests (up to 1000) with the
      current filters.
    - **Data retention → Request log files → Combined**: a whole day, converted while it downloads.
      That page is for **Administrator** accounts only; with an operator token, list the days with
      `GET /api/traffic/archives` and download one with
      `GET /api/traffic/archives/{name}?format=combined` (see [HTTP API](../reference/api.md)).
3. Analyse it with a log analyser such as [GoAccess](https://goaccess.io/):

    ```bash
    goaccess access-2026-11-18.log --log-format=COMBINED -o report.html
    ```

The export uses the standard format
`IP - - [time] "METHOD /path?utm_source=… HTTP/1.1" status bytes "referrer" "user-agent"`.
As Corvus does not keep the query string or the protocol version, the query contains only the
recorded UTM values (none when there are none) and the protocol is always `HTTP/1.1`; the referrer is
the recorded origin (`-` when absent). With **Mask IPs in logs** on, the export from the traffic
monitor contains masked IPs.

!!! note "Full web analytics"
    Access logs count requests, not people: they don't see visits served from a browser cache or a
    CDN, can't tell bots from browsers reliably, and have no screen sizes or conversions. For full web
    analytics run a tool such as [Umami](https://umami.is/), [Plausible](https://plausible.io/) or
    Google Analytics 4 alongside Corvus; the request log then remains the server-side view.

## Events

Blocks, rate limits, challenges, server errors, access-queue waits and sign-ins on
[login pages](../security/login-page.md) in time order. Security rule
matches are also listed under **Security rules → Rule events**.

## Dropped access log records { #dropped-access-log-records }

The gateway sends access log records to the control plane in batches and never makes a request
wait for it. When the control plane is not listening (it is restarting) or cannot keep up, or the
gateway has no timer left to send a batch, the records are dropped. The requests themselves were
served or refused as usual, but the events in those records (attack detections, rule matches,
failed sign-ins) are missing from the statistics, the automatic bans and the alerts.

Dropped records are counted. The dashboard shows how many were dropped in the last hour under
**System health**, the **Access log records dropped** [alert](alerts.md) fires on the first one,
`/metrics` exports `corvus_access_log_dropped_total`, and the gateway log has a warning at most
once a minute per worker process. If it keeps happening, check the CPU load of the control plane.

## Prometheus

`/metrics` on the admin port exports Prometheus metrics. Create an [API token](users.md#api-tokens)
with the *Viewer* role and scrape with `Authorization: Bearer <token>`.

| Metric | Labels | Meaning |
|---|---|---|
| `corvus_build_info` | `version` | Corvus build information (always `1`) |
| `corvus_config_version` | — | ID of the active (deployed) configuration version |
| `corvus_gateway_up` | — | Whether the gateway (OpenResty) is running |
| `corvus_redis_up` | — | Whether the cache DB (access queue state) is reachable |
| `corvus_redis_scripting_ok` | — | `1` while the cache DB is reachable and runs the access queue's Lua script; `0` means access queues do not queue ([details](../reference/troubleshooting.md#queue-lets-everyone-in)) |
| `corvus_requests_total` | `host`, `class` (`2xx`, `3xx`, `4xx`, `5xx`) | Requests seen by the gateway |
| `corvus_blocked_total` | `host`, `kind` (`exploit`, `rule`, `body`, `rate_limit`) | Requests blocked by the gateway |
| `corvus_client_entries_evicted_total` | — | Per-client detection and request counts dropped to make room (see [automatic bans](../security/bans.md#how-detections-are-counted)) |
| `corvus_request_duration_seconds` | `host`, `quantile` (`0.5`, `0.95`, `0.99`) | Request latency quantiles over the last 5 minutes |
| `corvus_security_rule_hits_24h` | `rule_id` | Security rule matches in the last 24 hours |
| `corvus_access_queue_waiting` | `room` | Visitors waiting in the access queue |
| `corvus_access_queue_active` | `room` | Visitors currently admitted (active) in the access queue |
| `corvus_certificate_expiry_seconds` | `certificate`, `id` | Certificate expiry as a Unix timestamp (seconds) |
| `corvus_access_log_dropped_total` | — | Access log records the gateway could not deliver to the control plane since it started ([details](#dropped-access-log-records)) |
| `corvus_scenario_hits_total` | `scenario`, `mode` (`sim`, `on`) | [Behaviour scenario](../security/behaviour.md) hits since the control plane started: would-bans in simulation and bans |
| `corvus_scenario_dropped_total` | `scenario` | Behaviour scenario hits dropped over the per-minute cap |
| `corvus_scenario_errors_total` | `scenario` | Behaviour scenario errors in the gateway (the scenario is off in that worker until the next settings push) |
| `corvus_scenario_dict_evictions_total` | `dict` (`corvus_scn`, `corvus_scn_sim`) | Behaviour scenario entries pushed out of full memory (missed detections, never wrong bans) |
| `corvus_stream_ban_rejects_total` | `stream` (ID) | Connections (UDP: datagrams) refused on [streams](../proxy/streams.md#ip-bans) from banned addresses since the control plane started |
| `corvus_stream_bans_snapshot_ok` | — | `1` while every stream worker uses the current ban list (or no enabled stream applies the bans), `0` when it is missing, damaged, outdated or not reported |
| `corvus_stream_bans_entries` | — | Address ranges in the streams' ban list (adjacent bans merged) |
| `corvus_stream_ban_check_errors_total` | — | Stream ban checks that failed; the connection was let through |

`corvus_certificate_expiry_seconds` exports the expiry time as a Unix timestamp rather than a
remaining duration, so subtract `time()` in alert expressions (for example, to alert within 14 days):

```promql
corvus_certificate_expiry_seconds - time() < 14 * 86400
```

Example scrape configuration:

```yaml
scrape_configs:
  - job_name: corvus
    scheme: https
    authorization: { credentials: cvs_... }
    static_configs: [{ targets: ["corvus.example.com:9443"] }]
```
