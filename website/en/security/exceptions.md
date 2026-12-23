---
description: "Skip chosen checks for chosen requests with Corvus security exceptions: order-independent, with a reason, an expiry and an audit trail."
---

# Security exceptions

A security exception leaves out chosen checks for chosen requests: the SQL-injection patterns on a
search page, the challenge on an API path, the access queue for a payment provider's webhook. Unlike
an **Allow** rule, everything you don't choose still applies.

Open **Security → Security exceptions** and click **Add exception**. The editor has two steps.

## 1. Where

An exception applies to requests that meet **every** condition you fill in. Fields left empty are
not tested.

| Field | Notes |
|---|---|
| Hosts | **Selected hosts**, or **Every host** (also hosts added later; needs confirming) |
| Path | **Under** `/api` covers `/api` and `/api/x`, not `/apix`; **Exactly** `/search` covers that path only. Compared with the normalised path, so write non-ASCII characters and spaces as they are (`/게시판`), not percent-encoded; not applied when the raw path hides `%2f`, `%5c` or `../` |
| Methods | `GET`, `POST`, … |
| Client IP | Addresses or CIDR ranges and [IP lists](ip-lists.md), **In** or **Not in** |
| Countries | ISO codes, such as `KR, JP` |
| Host names | For a proxy host with several domains |
| Advanced: path regular expression | RE2, at most 512 bytes. A regex that cannot be evaluated does not apply |
| Advanced: request header | **Present** or **Equals**. Clients send any header they like: unless the value is a secret, anyone can use the exception (needs confirming) |

The request body, query string, User-Agent and Referer cannot be used: a client chooses those, and
an exception that a client can switch on is a hole.

## 2. What to skip

| Group | Ids | Effect |
|---|---|---|
| Features | `challenge` | Challenge rules (in any position) and the [under-attack](challenge.md) challenge (needs confirming) |
| | `under_attack` | The under-attack challenge only (needs confirming) |
| | `exploits` | All attack patterns |
| | `body` | Body inspection: the body is not read (needs confirming) |
| | `ratelimit` | The host's and the path's rate limits (needs confirming) |
| | `waitroom` | The [access queue](../access-queue.md) (needs confirming) |
| | `bot` | [Fake search engine and monitor handling](bots.md#fake-search-engines-and-monitors), for your own SEO crawler that sends a Googlebot User-Agent |
| | `autoban` | The request is not counted toward [automatic bans](bans.md), scanner detection and security alerts. It is still refused if something refuses it |
| Behaviour scenarios | `scenario:http-probing`, `scenario:sensitive-files` | The request is not counted by that [behaviour scenario](behaviour.md); `autoban` leaves it out of every scenario |
| Attack-pattern categories | `exploits:traversal`, `exploits:dotfile`, `exploits:scanner`, `exploits:sqli`, `exploits:xss`, `exploits:lfi`, `exploits:php-cgi`, `exploits:php-code`, `exploits:log4shell` | One category of **Block known exploit paths**; the others still block, and on hosts that only log attack patterns they are still logged |
| Detection categories | `cat:sqli`, `cat:xss`, `cat:lfi`, `cat:rce`, `cat:deser`, `cat:scanner`, `cat:protocol`, `cat:other` | Every attack pattern and body signature of that category |
| Body and header signatures | `body:<signature>`, for example `body:php-object` | One signature of [body inspection](../proxy/proxy-hosts.md#what-body-inspection-reads), also in headers and cookies |
| Body inspection results | `body:too_large`, `body:encoded` | Let bodies above the inspection limit, or compressed bodies, through uninspected (needs confirming) |

**Never skipped**: bodies that could not be inspected completely (`unreadable`, `items-overflow`,
`unsupported-charset`, `unparsed-json`, `regex-error`, `multipart-anomaly`) may be evasion
attempts. The editor shows them greyed out and the API refuses them.

Then give a **reason** (required, shown in the list and the audit log), and optionally an
**expiry** and a **review date**. At the expiry the gateway stops applying the exception on its
own, even while corvus-control is stopped. The review date only marks the exception in the list.

### Confirmations

Some exceptions turn off broad protection. Before saving, the console asks you to confirm each:

| Warning | When |
|---|---|
| **All hosts** | **Every host** is chosen |
| **Capacity hole** | `ratelimit`, `waitroom`, `under_attack` or `challenge` (it covers the under-attack challenge): floods reach the backend |
| **Client-controlled** | A request header condition |
| **Body off** | `body`, `body:too_large` or `body:encoded` |

## What exceptions never change

Exceptions are added together; there is no order and no exception that takes another one back.
Whatever they say:

- [bans](bans.md) and Block rules (also IP-list deny rules) still refuse the request;
- an **Allow** rule still lets the request through first;
- the [login page](login-page.md), Basic auth and the per-client challenge and body budgets still apply;
- Log rules still record matches;
- Let's Encrypt validation and the gateway's own `/__corvus/` paths are never affected.

## Exceptions, Skip rules and Allow { #exceptions-skip-allow }

| | Allow rule | Skip checks rule | Security exception |
|---|---|---|---|
| Skips | Later rules, attack patterns, body inspection, the challenge, rate limits | The checks it names, for the rules **below** it | The checks it names, wherever the rule that would apply sits |
| Conditions | Any rule field | Any rule field | Path, method, address, country, host name, header |
| Reason, expiry, audit before and after | No | No | Yes |
| Rate limits, access queue, automatic bans | Allow skips rate limits | No | Yes (with confirmation) |

Use exceptions for tuning: a false positive on one path, a webhook, an API that cannot solve a
challenge. Use Allow only for traffic you trust completely. Hosts also have
[attack-pattern exemptions](../proxy/proxy-hosts.md#attack-pattern-exemptions); they keep working
and are listed under **Other exemptions** on the exceptions page, with the other places that exempt
requests (automatic-ban exclusions, rate-limit exempt ranges, login excluded paths).

## Create an exception from a refused request { #from-a-request }

Open the request in **Traffic → Request logs** (or paste the reference a user sent you from the
block page). The **Decision** panel at the top of the details says in one sentence what decided
the request, for example *Refused: the attack pattern SQL injection was found in the request line*.
When an exception can help, an operator sees **Create exception…**. It opens a suggestion that
Corvus builds from the stored request, as narrow as it can be:

- the one detection that refused the request (not its whole category),
- the request's host only,
- the exact normalized path, and the request's method,
- anyone (no client condition).

You can widen it step by step: a **pattern** in which path segments that look like ids
(numbers, UUIDs, long hexadecimal or random-looking strings) become `[^/]+`, the detection's
whole **category** (as the active rule bundle groups signatures), **any method**, or narrow it to **this address** or **this network** (its /24
for IPv4, /48 for IPv6, never wider). The sentence at the top always says who gets through, for
example *Anyone sending GET /search to shop.example.com skips the SQL injection check*. A
**reason** is required, and the **review date** is set 90 days ahead. **Save & deploy** creates
it at once; **Open in editor** continues in the full editor with the same values. The exception
records where it came from (`origin` `{"kind":"suggest","ref":"<reference>"}`), which the audit
log shows.

Nothing is suggested when an exception is the wrong tool: a **ban** (managed on Bans), a
**security rule** (edit the rule), the **login page**, **evasion** detection, the per-client
inspection budget, features such as challenges, under-attack mode, bot checks, rate limits and the
access queue (create those in the editor if you really need them), a request that a backend, not
Corvus, answered with an error, the path `/`, and a path of 200 bytes or more: the request log keeps
only the first 200 bytes of a path, so an exact condition built from it would never match the
request again (write an `under` or `matches` condition in the editor instead).

!!! warning "A reference is not proof of a false positive"
    Anyone can trigger a block and send the reference as a "false positive" to get a hole opened
    for an attack. Check the **impact preview** (below), which runs on its own when the dialog
    opens, before saving.

## Impact preview { #impact-preview }

**Preview impact** (in the suggestion dialog, and in step 2 of the editor) applies the exception to
the stored request log of the **last 7 days** (back to the same time of day, seven days ago) and
shows:

- how many checks it would have skipped, and how many of those requests were refused,
- how many clients that concerns, how many of them were **banned later**, and how many also sent
  **other attacks** the exception would not skip,
- up to 20 example requests (IP addresses masked when **Mask IPs in logs** is on).

When more than **30%** of those clients were banned later or sent other attacks, the preview says
*This looks like attack traffic*.

The preview reads at most 500,000 records and stops after 5 seconds; it then shows partial counts
and says so. Only one preview runs at a time (a second one is answered *busy*), it can be
cancelled, and it runs in corvus-control, never on the gateway's request path. It needs the stored
request log: with **Data retention → Request log** set to **Off** there is nothing to preview. In
the default **Notable requests** mode requests that passed cleanly are not stored, so the preview
cannot tell how the exception changes clean traffic.

Some conditions can only be approximated from the stored log, and the preview names those it met:
the log keeps a host's first domain only (host-name conditions), no request headers (header
conditions are taken as met), not the original form of encoded paths, and paths cut to 200 bytes.

## Finding what an exception did

The request log shows, for every request that used one, the exceptions (and Skip rules) that
changed something: **Exceptions used** in the request details, for example `#12 exploits:sqli` or
`Security rule #7 challenge`, followed by what that meant (challenge skipped, body not read, rate
limits skipped, access queue skipped, not counted for automatic bans). See
[Traffic monitor](../operations/traffic.md#request-reference).
The **Decision** panel above the details says what decided the request; a request an exception
let through says so there too.

## How often an exception is used { #matches }

*Since 1.12.1.* The exceptions list shows **Matches (24h)** for every exception: the number of
requests that used it in the last 24 hours (the current hour and the 23 before it), and when the
last one was. Open an exception to see the
last 7 days as well, with the matches per hour as a small chart.

- A request counts when the exception was the reason a check was left out for it: the same
  requests the request log lists under **Exceptions used**. A request inside the scope whose check
  would not have acted anyway (a clean query under a path with **SQL injection** skipped) is not a
  match. Rate limits, the access queue and automatic bans are left out for every request in the
  scope, so with those skips every such request is a match.
- A request counts once per exception. When several exceptions (or a Skip checks rule) leave out
  the same check for one request, only one of them is named for it, and only that one is counted.
- Nothing is added to request handling: the counts are read from the access log the gateway already
  writes, whatever the [request log setting](../operations/traffic.md) (also with *Off*).
  Records the gateway could not deliver under load are not counted, and a request that used more
  than about eight exceptions and Skip rules is counted for the first ones only.
- The hourly counts are kept as long as the statistics (*Data retention → Keep statistics*, 30 days by
  default) and for at most 1,000,000 hours over all exceptions: beyond that the oldest hours are
  removed first (500 exceptions that are all used every hour reach it after about 83 days). The
  time of the last match is kept until the exception is deleted. Deleting an exception removes its
  counts.
- Counts are not part of a backup. After a [restore](../operations/backup.md), an exception that
  is the same one as before the restore keeps its counts; the counts of exceptions the restored
  configuration does not have, or has replaced by other ones, are removed.

An enabled exception gets the badge **No recent matches** when it was created and last changed more
than 30 days ago and no request has used it for 30 days. It may no longer be needed; check and
delete it, or leave it. Corvus never turns an exception off or deletes it because of this. The
badge does not appear in the first 30 days after the upgrade that introduced the counts, and not
for expired exceptions or exceptions without hosts.

The badge only says that no match was *counted*. Corvus therefore waits 30 days again before it
shows the badge whenever matches could not be counted for more than an hour (corvus-control was
stopped, or ran without the history database, while the gateway kept serving), and after a backup
was restored. Matches that are never counted (see above: records lost under load, and exceptions
beyond the first eight or so of one request) can still make a used exception look unused, so check
the request log before you delete an exception that should be in use.

If the history database could not be opened (the corvus-control log says
`traffic history disabled`), matches are not counted. The console then shows **Request history is
off** in place of a number, and no exception is marked as unused.

## Recipes

??? example "A search box whose queries look like SQL"
    Path **Under** `/search`, skip **SQL injection** (`exploits:sqli`). `/search?q=union select`
    passes; the same query on other paths is still refused, and `/search?q=<script>` too.

??? example "A CMS that posts serialized PHP"
    Selected hosts: the CMS, path **Under** `/wp-admin/admin-ajax.php`, method `POST`, skip
    **PHP object injection** (`body:php-object`). Every other signature still applies.

??? example "A payment webhook past the access queue"
    Path **Exactly** `/hooks/payment`, Client IP **In** the provider's ranges (or an IP list fed from
    its published list), skip **Access queue** (`waitroom`) and **Rate limits** (`ratelimit`).
    Confirm the capacity hole. Other addresses still queue.

??? example "An API under attack mode"
    Path **Under** `/api`, skip **Challenge** (`challenge`). Confirm the capacity hole. The site's
    pages keep the challenge; the API keeps attack patterns, body inspection and rate limits. Unlike
    a Skip checks rule, this also covers Challenge rules above it.

## API

`/api/security-exceptions`, `/api/security-exceptions/{id}/hits`,
`/api/security-exceptions/suggest` and `/api/security-exceptions/preview`; see the [API reference](../reference/api.md#security-exceptions).
