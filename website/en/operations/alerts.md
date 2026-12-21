---
description: "Get notified in Slack, Discord, Teams, Telegram, Mattermost or a webhook when Corvus detects attacks, latency, traffic spikes or certificate problems."
---

# Alerts

Corvus watches for problems and attacks and notifies your team chat.

![Alerts](../img/alerts.png){ .shot }

## 1. Add a channel

Open **Alerts → Channels → Add channel** and pick the type:

| Type | What you need |
|---|---|
| Slack | Slack app → enable *Incoming Webhooks* → pick a channel → copy the Webhook URL |
| Mattermost | *Integrations* → add an *Incoming Webhook* → copy the URL |
| Discord | Channel settings → *Integrations* → *Webhooks* → *New Webhook* → copy the URL |
| Microsoft Teams | Channel → *Workflows* → "Post to a channel when a webhook request is received" → copy the URL |
| Telegram | Bot token from @BotFather, and the `chat_id` of the chat you invited the bot to |
| Webhook | Any URL that accepts JSON `POST`. With a secret, requests carry an HMAC signature (`X-Corvus-Signature`) |

The webhook URL, the Telegram bot token and the signing secret can also come from a file: mount it
as a Docker secret and enter `file:/run/secrets/<name>` in the field. Corvus reads the file at every
delivery, so replacing it takes effect without saving the channel again; a URL read from a file is
checked like one typed in ([Secrets from a file](../proxy/certificates.md#secrets-from-a-file)).

```yaml
services:
  corvus:
    secrets:
      - slack_webhook
secrets:
  slack_webhook:
    file: ./secrets/slack_webhook   # https://hooks.slack.com/services/…
```

### Webhook format

A webhook channel sends a `POST` with `Content-Type: application/json` and `User-Agent: corvus-alerts`.
The body is one JSON object:

```json
{
  "source": "corvus-sentinel",
  "rule": "error_rate",
  "severity": "critical",
  "status": "firing",
  "title": "5xx error rate spike · app.example.com",
  "text": "Error rate over the last 5 min is 12.5% (50 of 400 requests returned 5xx). Check the backend.",
  "fields": { "Host": "app.example.com", "5xx": "12.5%", "Threshold": "5%" },
  "labels": { "rule": "error_rate", "key": "app.example.com" },
  "link": "https://corvus.example.com/traffic",
  "time": "2025-01-01T12:00:00Z"
}
```

- `severity` is `info`, `warning` or `critical`; `status` is `firing`, `resolved` or `test`.
- `fields` maps a label to a value; the labels are in the alert language of the global alert settings.
- `labels` is `null` for **Send test** messages (`rule` is `test`, `severity` `info`, `status` `test`).
- `link` is empty when no **Console URL** is set. `time` is RFC 3339 in UTC.
- A resolved alert's `title` starts with the localized "Resolved · " prefix.

If the channel has a secret, two more headers are added:

- `X-Corvus-Timestamp`: Unix time in seconds.
- `X-Corvus-Signature`: `sha256=` followed by the hex HMAC-SHA256 of `<timestamp>.<raw body>`, with the secret as key.

To verify a request, compute the HMAC over the timestamp, a dot and the body **exactly as received**
(before parsing the JSON), compare it with the header in constant time, and reject old timestamps
(for example older than 5 minutes) to stop replays:

```python
import hashlib, hmac, time

def verify(secret: bytes, timestamp: str, body: bytes, signature: str) -> bool:
    if abs(time.time() - int(timestamp)) > 300:
        return False
    mac = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + mac, signature)
```

Choose the **Minimum severity** and, if you like, only some rules under **Rules to receive**. Leave it
empty to receive alerts from every rule. Click **Send test** to check the connection.

Alerts are sent directly to the destination (proxy environment variables such as `HTTPS_PROXY` are
not used). Destinations on the Corvus host itself (loopback, link-local such as cloud metadata) are
refused; private network addresses are allowed for self-hosted Mattermost and similar.

## 2. Detection rules

**Detection rules** lists what Corvus watches. Each rule can be turned off and has its own
threshold.

| Rule | Fires when | Default |
|---|---|---|
| 5xx error rate | A host's share of 5xx responses exceeds the threshold | `critical` · 5 % over 5 min, at least 50 requests |
| Latency (p95) | A host's p95 response time exceeds the threshold | `warning` · 2000 ms over 5 min, at least 50 requests |
| Traffic spike | Requests per second jump to a multiple of the 1-hour average | `warning` · 5× the 1-hour average (current rate = last 10 s), at least 20 requests per second (starts 15 min after the control plane starts) |
| Rate-limit surge | Many requests of a host are rate-limited | `warning` · 100 rate-limited requests in 5 min |
| Exploit attempts | Many attack patterns are detected or blocked on a host | `warning` · 20 in 5 min |
| Security events | Many security-rule and body-inspection detections on a host | `warning` · 20 in 5 min |
| Repeated attack source | One IP triggers detections again and again, failed sign-ins on login pages included (the alert shows the IP; **Ban for 24 h** is one click) | `warning` · 10 from one IP in 10 min |
| Possible scanner | One IP gets many 4xx responses in a short time (hosts and paths [left out of scanner detection](../security/bans.md#leave-hosts-or-paths-out-of-scanner-detection) don't count) | `warning` · 100 4xx responses from one IP in 5 min, when they are at least half of its requests |
| Access queue backlog | The number of waiting visitors reaches the threshold | `info` · 1 waiting visitor |
| Cache DB disconnected | The access-queue store can't be reached | `critical` · no threshold |
| Cache DB cannot run scripts | The access-queue store answers but cannot run the queue's Lua script, so access queues do not queue ([what to do](../reference/troubleshooting.md#queue-lets-everyone-in)) | `critical` · no threshold |
| Certificate expiring / issuance failed | A certificate expires soon or its renewal failed | `warning` · 14 days before expiry / while renewal keeps failing |
| Deployment failed | The gateway rejected a configuration | `warning` · on each failure |
| Admin login failures | Many failed sign-ins to the console | `warning` · 10 failed sign-ins (MFA included) in 10 min |
| Under attack | [Under attack mode](../security/challenge.md) turned on or off automatically | `warning` · on each switch |
| Repeated login page failures | Many failed or refused sign-ins on one host's [login page](../security/login-page.md#failed-sign-ins), counted across all client addresses (the service keeps one hour) | `warning` · 20 in 10 min |
| Sign-in user two-step sign-in | A sign-in user registered an authenticator app or signed in with a recovery code ([login page](../security/login-page.md#two-step-verification)) | `warning` · on each event |
| Access log records dropped | The gateway could not deliver access log records to the control plane (it was not listening, could not keep up, or the gateway had no timer left to send them). Security events in those records, such as attack detections and failed sign-ins, are not counted for automatic bans or the other rules | `warning` · 1 record in 5 min |
| Behaviour scenarios missed detections | [Behaviour scenarios](../security/behaviour.md) may have missed clients: counters were pushed out of full memory (`CORVUS_SCENARIO_DICT_MB`), hits were dropped over the per-minute cap, or a scenario failed in the gateway | `warning` · 1 in 5 min |
| Stream IP bans not applied | An enabled [stream](../proxy/streams.md#ip-bans) applies IP bans, but the gateway's stream workers report that the ban list file is missing or damaged, or stopped reporting for 30 seconds (streams then let banned clients through), or Corvus could not write the file (streams then keep an outdated list) | `warning` |

All rules are on by default. Thresholds and windows can be changed per rule: a window must be
between 60 seconds and 24 hours (86400 s), and values can't be negative. **Repeated attack source**
and **Possible scanner** count per IP, and per-IP counts are kept for one hour, so their window is
at most 60 minutes. A longer window saved by an earlier version is read as 60 minutes. The same
one-hour limit applies to **Access log records dropped**.

**Global settings**: how often to repeat while a problem persists (default 15 min, from 1 min to
24 h), whether to send a message when it clears (on by default), the alert language (`en` or
`ko`, default `en`), and the **Console URL** used for links in messages (empty by default; an
`http(s)` address).

## History

**History** keeps every alert with its state (*Firing*, *Resolved*) and delivery result. Search it
by title, message, rule or channel. Active alerts are also shown at the top of the dashboard; hover
over a time there to see the exact date and time.

A failed delivery is retried twice (after 5 and 30 seconds; a `429` response's `Retry-After` is
followed, up to 2 minutes). Other `4xx` answers, such as a wrong URL or token, are not retried. If
no channel received a firing alert, it is sent again while it is still firing: 2 minutes after the
failed delivery, or later if the service asked for that with `Retry-After`. The history shows the
first failed delivery and the one that gets through, not every retry.

A failed delivery shows only the HTTP status (for example `HTTP 404`) or the connection error with
the destination's host name. The path of the webhook URL, which holds its secret, and the response
body of the receiving service are never shown.
