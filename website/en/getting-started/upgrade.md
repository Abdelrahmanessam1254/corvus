---
description: "Upgrade Corvus with docker compose pull. Settings, certificates and history are kept, and database changes are applied automatically."
---

# Upgrade

```bash
docker compose pull
docker compose up -d
```

Settings, certificates and history in `./data` are kept. Database changes are applied automatically
when the new version starts.

The live views (dashboard, traffic monitor, request log) also continue where they left off: Corvus
saves the last hour when it stops and loads it back on start. After a crash or a stop of more than
an hour, only the 5-minute statistics and events are kept.

!!! tip "Before a major upgrade"
    Download a backup first: *Data retention → Backup & restore → Download backup*
    (see [Backup & restore](../operations/backup.md)).

## Which version am I running? { #which-version-am-i-running }

Check it after `docker compose up -d`, in either of two places:

- **The console:** at the bottom of the expanded sidebar (on a wide screen), for example `v1.10.9`.
- **The logs:** `docker compose logs corvus | grep "admin UI/API listening"` prints a line that ends with `version=1.10.9`.

When a newer release is out, the sidebar shows an **Update** button with its version number. It opens the release notes and does not upgrade anything. Corvus asks GitHub for the latest release twice a day and sends nothing about your installation. To turn that check off, set `CORVUS_UPDATE_CHECK=false` (see [configuration](../reference/configuration.md)).

After an upgrade, both places should show the version you pulled. With `latest`, that is the newest release.

## Pin a version

`latest` always points to the newest release. To decide yourself when to upgrade, use a version tag
instead:

```yaml
    image: 'ghcr.io/corvus-gateway/gateway:1.12.2'
```

Release notes: [GitHub releases](https://github.com/corvus-gateway/corvus/releases).

## Go back to the previous version

Database migrations only go forward: when a new version starts, it applies database changes that are never undone. Pointing an older image at a database that a newer version has already changed is not supported, so use the backup you downloaded before the upgrade:

1. Stop Corvus: `docker compose down`
2. Move the current `./data` directory aside (do not delete it): `mv data data-after-upgrade`
3. Extract the pre-upgrade backup into a new `./data` directory using the *Restore by hand* steps on [Backup & restore](../operations/backup.md#restore-by-hand).
4. Set `image:` to the previous version tag (see [Pin a version](#pin-a-version)).
5. Start Corvus again: `docker compose up -d`

- **PostgreSQL (`CORVUS_DB_URL`):** The backup archive does not include an external PostgreSQL database, so restore the `pg_dump` taken before the upgrade as well.
- **What changes:** Settings changed after the upgrade are lost because the backup is from before it, and items excluded from backups (such as traffic history, request logs, and IP list entries fetched from a URL — see [Backup & restore](../operations/backup.md)) start empty again.

## Notes for 1.12.2 { #notes-1-12-2 }

- **`CORVUS_ADMIN_LISTEN` is checked at startup.** A bare port such as `9443` is accepted. A value
  Corvus cannot use, for example a named port like `:https`, now stops startup with an error that
  names the setting; before, such a value was dropped silently. If Corvus does not start after the
  upgrade, read the first error in `docker compose logs` and correct the value. See
  [Configuration](../reference/configuration.md).
- **HTTP/3 right after a configuration change.** Some new HTTP/3 connections can fail for a short
  time after Corvus applies a change. This is not new in 1.12.2; it is described in
  [HTTP/3: known limitation](../proxy/http3.md#known-limitation).

## Notes for 1.12.1 { #notes-1-12-1 }

- **Access queues did not queue in 1.10.12 to 1.12.0 with the built-in cache DB.** The access
  queue runs as a Lua script inside the cache DB, and the built-in cache DB (Valkey) of those
  images had no Lua engine. Every queue request therefore fell back to the queue's **When the cache
  DB is down** setting:
    - a queue set to **Let everyone in** (fail-open, the default) let every visitor in at once,
      without a limit and without a waiting page;
    - a queue set to **Block access** (fail-closed) refused every new visitor with `503`.

    The console still showed the cache DB as connected. The signs were the access queue's live
    numbers missing from the console and this line in the gateway log for each request:
    `redis unavailable (ERR Could not find scripting engine 'lua'), policy=fail-open`.
    Installations that use an external Redis or Valkey (`CORVUS_REDIS_HOST`) were not affected, and
    neither were rate limits, IP bans, security rules or login pages: only the access queue uses
    the cache DB. **Upgrade to fix it**; there is nothing to change in the settings. Versions up to
    1.10.11 were not affected either.
- **A cache DB that cannot run the queue script is now reported.** Corvus checks it at start and
  every 30 seconds, for the built-in and for an external cache DB. When the check fails, the gateway
  keeps serving, the log has an error that starts with `ACCESS QUEUES DO NOT QUEUE`, the console
  shows **Cache DB · Scripts unavailable**, the new alert rule **Cache DB cannot run scripts**
  (`critical`, on by default) fires while an access queue is enabled, and the metric
  `corvus_redis_scripting_ok` is `0`. See
  [Troubleshooting](../reference/troubleshooting.md#queue-lets-everyone-in).
- **Security exceptions show how often they are used.** The exceptions list has a new column,
  *Matches (24h)*, with the time of the last match, and the editor shows the last 7 days
  ([How often an exception is used](../security/exceptions.md#matches)). Counting starts with this
  version: every exception starts at zero, and requests from before the upgrade are not counted.
  Nothing changes in how requests are handled, and the access log format is the same.
- An enabled exception that no request has used for 30 days gets the badge *No recent matches*.
  It is a hint only: Corvus does not turn off or delete exceptions. The badge cannot appear before
  matches have been counted for 30 days without an interruption of more than an hour.
- The counts are stored in the history database (`data/history/traffic.db`) for as long as the
  statistics are kept. An exception holds at most one small row per used hour: 20 exceptions that
  are used every hour take about 0.4 MB with the default 30 days. The table is limited to
  1,000,000 rows (about 30 MB); beyond that the oldest hours are removed first.
- API: exceptions carry `hits_24h`, `last_hit_at` and `stale`, and there is a new viewer endpoint
  `GET /api/security-exceptions/{id}/hits` ([API](../reference/api.md#security-exceptions)).

## Notes for 1.12.0 { #notes-1-12 }

- **New DNS-01 providers**: [Amazon Route 53](../proxy/certificates.md#amazon-route-53),
  [Google Cloud DNS](../proxy/certificates.md#google-cloud-dns) and
  [RFC2136 (BIND9 and other servers with TSIG)](../proxy/certificates.md#rfc2136-bind9). Saved DNS
  credentials and certificates of the other providers are unchanged. Nginx Proxy Manager
  certificates on these providers that an earlier import brought in without automatic renewal stay
  so; order a new DNS-01 certificate for those domains to have Corvus renew it.
- The DNS credentials box now ignores INI section lines such as `[default]` (before, they were
  refused), and Google Cloud DNS's `dns_google_credentials` (a JSON key) may span several lines.
- The image is about 11 MB larger (about 3 MB more to download): the Route 53 and Google Cloud
  clients are built in.
- **Behaviour scenarios** (Security → Behaviour) count clients that probe for missing paths or look
  for files such as `.env`. Both scenarios start in **simulation** on upgrade: they count and sample
  would-be bans and ban nobody until you switch one on. Automatic ban and bad-behaviour settings
  and existing bans are unchanged. See [Behaviour scenarios](../security/behaviour.md).
- The gateway uses 18 MB more shared memory (`corvus_scn` 16 MB, set with
  `CORVUS_SCENARIO_DICT_MB`, and `corvus_scn_sim` 2 MB).
- The database gains a `scenario` column on IP bans and a table of daily scenario totals. An
  earlier version ignores both after a downgrade.
- **HTTP/3 (QUIC)** can be switched on per proxy host (TLS section). It is off on every host after
  the upgrade, and the gateway opens no UDP socket until a host with a certificate turns it on.
  The install compose files now publish `443:443/udp`; add it to your own compose file or
  `docker run` before you turn HTTP/3 on, and open UDP 443 in your firewalls. `CORVUS_HTTP3=off`
  turns HTTP/3 off for the whole gateway. See [HTTP/3](../proxy/http3.md).
- **Brotli and Zstandard compression** can be switched on for the whole gateway with
  `CORVUS_COMPRESSION=gzip br zstd` (or `gzip br`). Without it, the gateway compresses with gzip
  exactly as before. Each response Brotli compresses holds about 0.5 MB of gateway memory until
  it is sent, and Zstandard about 1 MB (gzip about 0.2 MB), so many slow downloads of large text
  responses use more memory; set a memory limit on the container if you turn them on. A client
  that refuses Zstandard with `zstd;q=0` may still get it. See
  [Configuration](../reference/configuration.md).
- The host switch **Gzip** is now called **Compression** and turns every encoder off. A
  `gzip off;` in a host's advanced nginx config, at any level (also inside a `location`), turns
  Brotli and Zstandard off for the whole host; in a custom location's advanced config, for that
  location.
- The image is about 9 MB larger (about 4 MB more to download): the gateway gains the HTTP/3 code
  and the Brotli and Zstandard compressors.
- The database gains an `http3` column on proxy hosts. An earlier version ignores it after a
  downgrade.
- **Database migrations take a lock.** When two Corvus processes start on the same database at
  once (an overlapping restart, a second container on the same PostgreSQL database), the second now
  waits for the first to finish migrating instead of failing to start. The database is still
  migrated by whichever version opens it first. A process of an earlier version does not take the
  lock, so do not start an old and a new version on the same database at the same moment.
- **Optional health listener**: `CORVUS_HEALTH_LISTEN` (for example `127.0.0.1:9200`) serves
  `/healthz` and `/readyz` for keepalived, load balancers and container health checks; `/readyz`
  also reports a gateway in the safe configuration or shutting down. Nothing changes unless you set
  it, and the port is then reserved: a stream that already uses it stops the deployment, so choose a
  free port. A port Corvus already listens on, such as 9180 or the admin port, is refused and the
  listener stays off. See [Configuration](../reference/configuration.md) and
  [A standby Corvus](../guides/standby-pair.md#readiness).
- **Why a request was refused**: the request log details start with a **Decision** panel, and
  operators can create an exception from a refused request and preview its impact over the last 7
  days of the stored request log
  ([Create an exception from a refused request](../security/exceptions.md#from-a-request)). Nothing
  changes until you save one.
- The gateway's access log records (read by corvus-control) gain one trailing field, the check
  that decided a refused or challenged request, and request log rows gain `why`. Records written
  before the upgrade have no such field and are explained from their other fields. A record with
  an attack pattern that was only logged carries `why` `-`. Counting, automatic bans, alerts and what the gateway
  refuses are unchanged.
- New operator endpoints: `POST /api/security-exceptions/suggest` and
  `POST /api/security-exceptions/preview` ([API](../reference/api.md#security-exceptions)).

## Notes for 1.11.0 { #notes-1-11 }

- **Security exceptions**: a new page under *Security*. Nothing changes until you add one.
- **Skip rules no longer skip evasion results.** A Skip checks rule that names `body:unreadable`,
  `body:items-overflow`, `body:unsupported-charset`, `body:unparsed-json`, `body:regex-error` or
  `body:multipart-anomaly` is deployed without that id (the deploy logs a warning with the rule ids),
  so such bodies are refused again on hosts in **Block** mode. Saving the rule asks you to remove the
  id. Skip rules that name an attack-pattern category or a host exemption no longer let through a
  request that also matches another category (for example `scanner` behind `traversal`); on hosts
  that only log attack patterns, that other category is now logged (and counts toward automatic
  bans and security alerts).
- **Verified search engines and monitors pass under attack mode.** On hosts with under attack mode
  on or automatic, Googlebot, Bingbot, Applebot, DuckDuckBot, UptimeRobot and Pingdom are no longer
  challenged when they come from the networks their operators publish (before, they got a
  challenge page they could not solve). Only the under-attack challenge is skipped; rules, attack
  patterns, rate limits and bans still apply. Turn off **Let verified search engines and monitors
  through** on a host to keep the old behaviour. Handling of fake bots is off on every host until
  you choose it, and Corvus makes no new outgoing connections: the bot networks ship with the
  release. See [Verified bots](../security/bots.md).
- **Access log records gain three trailing fields**, the request id, the exceptions field and the
  verified-bot verdict. Tools
  that read the gateway's syslog records by position keep working; ones that take the last field as
  `utm_campaign` must take field 20 instead.
- The JSON answer to scripts that get a challenge now includes `request_id`.
- **IP bans apply to streams.** Existing TCP/UDP streams start refusing banned clients (manual,
  automatic and bad-behaviour bans): TCP connections are closed before any data, TLS-terminating
  streams fail the handshake, UDP datagrams are dropped. Turn **Apply IP bans** off on a stream to
  keep the old behaviour there. Where every client reaches Corvus with the same address, as with
  Docker's userland proxy (the bridge gateway address), a ban of that address now blocks the
  streams too: exempt it or change the networking, see
  [Streams → IP bans](../proxy/streams.md#ip-bans).

## Notes for versions after 1.10.16 { #notes-request-inspection }

Request inspection got stricter. Check these before you upgrade:

- **Bodies above the inspection limit**: hosts you already have keep letting them through
  uninspected. New hosts with body inspection in **Block** mode refuse them with `413`, except under
  the paths you list as accepting larger bodies. To protect an existing host, open it, add its upload
  paths and choose **Refuse** (see [Bodies above the inspection limit](../proxy/proxy-hosts.md#bodies-above-the-inspection-limit)).
- **Body inspection now also checks request headers and cookies**, decodes base64 and
  quoted-printable multipart parts and XML character references, reads the first 8 KiB of uploaded
  files (Log4Shell, Java serialization and React2Shell signatures only) and every string of a JSON
  body. Hosts in **Block** mode can refuse requests that passed before; look for `header:` and
  body events under *Security rules → Rule events*, or use **Log only** first.
- **Request body and body argument rule conditions** of Block and Challenge rules now hold when the
  body could not be inspected (for example a compressed request body on a host whose body inspection
  is off or log only). Allow and Log rules no longer hold for such bodies. This includes rules added
  from the built-in virtual-patch templates.
- **Block known exploit paths** also checks the decoded request target, and no longer blocks
  the words `information_schema` or `sleep(` on their own. If an application's ordinary requests are
  now blocked, add an [attack-pattern exemption](../proxy/proxy-hosts.md#attack-pattern-exemptions).
- The built-in rule bundle is now `2026.12.18-1` (Log4Shell signature matches nested lookups).

## Notes for 1.0.3

- **Gzip** is now on for existing hosts. Turn it off per host under *Advanced* if needed.
- Request logs in the console can appear up to 0.5 s late (they are written in batches).
- Backend names are re-resolved every 30 s instead of per request.
- Advanced configs that use `$proxy_host` now see `corvus_up_<id>`.
- Streams on a bridge network need their ports published in `docker-compose.yml`
  (see [Streams](../proxy/streams.md)).

## Sign-in and SSO hardening { #sign-in-and-sso-hardening }

- **SSO:** automatic user creation now requires a verified e-mail address (`email_verified: true`,
  or no claim with **The identity provider verifies email addresses** on). SSO settings saved
  before this release keep creating users as before: **Create users from unverified emails** is
  shown turned on. Turn it off unless your provider needs it
  (see [Users](../operations/users.md)). A token with `email_verified: false` no longer creates a
  user, even with that option on: if your provider marks some addresses as unverified, those people
  need a verified address (or a user created in the console) to sign in.
- **Login page PIN:** new PINs need at least 6 characters. Existing shorter PINs keep working; the
  host form marks them with a warning so you can set a longer one.
- **Login page lock-out:** each login page now has a failure budget of its own (30 failures in 10
  minutes, then a lock-out that doubles each time). While it is locked, only browsers that signed in
  to the site before can sign in. After the upgrade no browser is known yet; they become known with
  their next successful sign-in. A new **Repeated login page failures** alert reports it.
- **Two-step verification for sign-in users:** setting up an authenticator now needs an enrolment
  code from the console. Users already waiting to set it up can still do it without one until you
  issue them a code (the user list shows **Can enrol without a code**). New users get 8 recovery
  codes when they set up two-step verification; users who set it up before have none until their
  two-step verification is reset.
- **Sign out** on a login page now ends the session itself. Sessions created before the upgrade
  can only be cleared from the browser and end when they expire.
