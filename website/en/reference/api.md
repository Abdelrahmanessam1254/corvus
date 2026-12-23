---
description: "Automate Corvus with its JSON HTTP API: create an API token and call the same endpoints the admin console uses."
---

# HTTP API

The admin console is a client of a JSON API, so everything you can do in the console can be
automated. The API is served on the admin port under `/api/`.

1. Create a token on the **API tokens** page (choose the smallest role that works).
2. Send it as a Bearer token. On a fresh install the console's certificate is self-signed, so the
   examples trust it with a copy of the certificate file; see
   [Trusting the console certificate](#console-certificate).

=== "curl"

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

=== "Python"

    Uses only the standard library. Run it with the token in `CORVUS_TOKEN`.

    ```python
    import json, os, ssl, urllib.error, urllib.request

    API = "https://corvus.example.com:9443/api"
    TOKEN = os.environ["CORVUS_TOKEN"]
    # trust the console's certificate; verification stays on
    ctx = ssl.create_default_context(cafile="corvus-console.pem")

    host = {
        "domains": ["app.example.com"],
        "forward_scheme": "http",
        "forward_host": "app",
        "forward_port": 8080,
        "websocket": True,
        "block_exploits": True,
        "ssl_forced": True,
        "certificate_request": {"email": "admin@example.com"},
    }
    req = urllib.request.Request(
        API + "/proxy-hosts",
        data=json.dumps(host).encode(),
        headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, context=ctx) as resp:
            body = json.load(resp)
        print("created proxy host", body["proxy_host"]["id"], "in version", body["version"]["id"])
    except urllib.error.HTTPError as e:
        err = json.load(e)
        print(e.code, err["error"], err["message"])
        for f in err.get("fields") or []:
            print(f"  {f['field']}: {f['code']}: {f['message']}")
    ```

    On a `422` the script prints each entry of `fields`, for example
    `domains: duplicate: app.example.com is already used by proxy host #1`.

Both examples send `"websocket": true` and `"block_exploits": true`. The console turns both on for a
new host, but the API treats a missing `websocket` or `block_exploits` as `false`, so a host created
without them has no exploit blocking. `http2`, `enabled` and `gzip` are on when left out. `http3`
([HTTP/3](../proxy/http3.md), needs a certificate) is off on a new host and unchanged when left out
of an update.

Every change goes through the same validation, test and versioned deployment as in the console.

## Security exceptions { #security-exceptions }

[Security exceptions](../security/exceptions.md) are managed under `/api/security-exceptions`
(`GET` for viewers; `POST`, `PUT /{id}`, `PATCH /{id}` and `DELETE /{id}` for operators). A
`reason` is always required, also for API tokens. An exception that turns off broad protection must
list the warnings it confirms:

```bash
curl -s --cacert corvus-console.pem -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Search box","reason":"queries look like SQL","scope":"hosts","host_ids":[1],
       "match":{"groups":[[{"field":"http.path_normalized","operator":"under","value":["/search"]}]]},
       "skips":["exploits:sqli"],"expires_at":"2027-03-01T00:00:00Z"}' \
  $API/security-exceptions
```

Without a needed confirmation the answer is `422` with `{"field":"confirm","code":"confirm_required",
"message":"<class>"}` for each class (`all_hosts`, `capacity_hole`, `client_controlled`, `body_off`);
send them again in `"confirm"`. Fields and ids are listed in the full reference (`docs/API.md`).

Since 1.12.1, every exception in the answers also carries `hits_24h` (requests that used it in the
current hour and the 23 before it), `last_hit_at` and `stale` (enabled, created and last changed more than 30 days ago,
not used for 30 days; informational, nothing is turned off). `hits_24h` is `null`, not `0`, when
matches are not counted because the history database is not available.
`GET /api/security-exceptions/{id}/hits` (viewer) returns the matches of one exception per hour:
`{"counted","since","step":3600,"hits_24h","hits_7d","last_hit_at","stale","stale_after_days":30,
"hours":[{"t":<unix seconds, start of the hour>,"n":<requests>}, …]}`, 168 hours, oldest first, the
last one being the current hour. `since` is the time since which matches have been counted without
an interruption of more than an hour (`stale` needs 30 days of it). Hourly counts are kept as long
as the statistics, at most 1,000,000 hours over all exceptions. With
`"counted": false` the numbers are `null` and `hours` is empty. See
[How often an exception is used](../security/exceptions.md#matches).

`POST /api/security-exceptions/suggest` (operator) takes `{"rid":"<reference>","t":<unix seconds>}`
and answers `{"item","source","suggestion","input"}`: `input` is the narrowest exception for that
refused request (its host, exact path and method, the one detection, review in 90 days,
`origin` `{"kind":"suggest","ref":…}`), ready to post once a `reason` is added. It answers `404`,
`504`, or `422` `{"error":"not_suggestable","reason":…}` when an exception is not the right tool
(`ban`, `rule`, `login`, `feature`, `evasion`, `root`, `backend`, `path` for a path the log may
have cut at 200 bytes, …).
`POST /api/security-exceptions/preview` (operator) takes an exception body, validates it as create
does and returns `{"preview","log_mode","warnings"}`: counts over the last 7 days of the stored
request log (at most 500,000 records, 5 seconds, `truncated` when it stopped early), the attack
share with `attack_warning` over 30%, up to 20 samples and the approximations made. One preview runs
at a time (`429 busy`); `409 history_off` when the request log is not stored.

## Request log fields and references { #request-log }

Rows of `GET /api/traffic/logs` carry `exploit`, `body`, `rl`, `sec_rule`, `ban`, `rid` (the request
id) and `exc` (the exceptions and Skip rules the request used) besides the fields of earlier
versions; `rule` is kept as the same value as `exploit`. A `q` of 32 hexadecimal digits finds that
request only. `GET /api/traffic/logs/ref/{rid}?t=<unix seconds>` also looks in the stored request log
of that day and returns `{"item": <row>, "source": "recent" | "history"}`, `404` or `504`.
Since 1.12.0 refused and challenged requests also carry `why`, the check that decided (for example
`exploits:sqli`, `rule:7`, `body:log4shell@header`; `-` when an attack pattern was only logged); see
[Traffic monitor](../operations/traffic.md#decision).

## Trusting the console certificate { #console-certificate }

Until you give the console a certificate of your own, it uses a self-signed one, and a client that
checks certificates stops with an error such as
`curl: (60) SSL certificate OpenSSL verify result: self-signed certificate (18)`.
Don't turn the check off (`curl -k`, `ssl.CERT_NONE`). Trust that certificate instead:

1. Copy it out of the container. On the host it is `./data/certs/default/fullchain.pem`, but that
   folder belongs to the container's user, so copy it with Docker from the folder with your
   `docker-compose.yml`:

    ```bash
    docker compose cp corvus:/data/certs/default/fullchain.pem ./corvus-console.pem
    ```

2. Give the file to the client: `--cacert corvus-console.pem` for curl,
   `ssl.create_default_context(cafile="corvus-console.pem")` in Python. The certificate and the host
   name are still checked.

The certificate covers only `localhost`, `127.0.0.1` and the names in `CORVUS_ADMIN_HOSTS`. On the
server itself, use `API=https://localhost:9443/api`. To call the API as `corvus.example.com`, add
that name to `CORVUS_ADMIN_HOSTS` first; otherwise the client reports that the name does not match
the certificate. When you add a name, Corvus creates a new certificate with a new key at the next
start (see [Configuration](configuration.md)), so copy the file again: the old copy no longer
works, not even for `localhost`.

If the console uses a certificate from a public certificate authority, leave out `--cacert` and
`cafile`.

**Full reference:** [docs/API.md](https://github.com/corvus-gateway/corvus/blob/main/docs/API.md),
with every endpoint, field, error code and the Prometheus metrics.
