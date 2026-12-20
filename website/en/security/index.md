---
description: "How Corvus Sentinel checks every request before it reaches your service: exploit-path blocking, security rules, bans, rate limits and challenges, and the order they run in."
---

# How protection works

Corvus Sentinel, the security engine, checks every request before it reaches your service. You don't
have to configure anything to start: **Block known exploit paths** is on for every new host, and
repeat attackers are banned automatically.

## What runs when

Each request goes through these checks in order. The first one that blocks wins.

| # | Check | Configured in |
|---|---|---|
| 1 | **IP bans**: banned addresses are refused at once | [Bans & rate limits](bans.md) |
| 2 | **Security rules**: block, allow, log or challenge, top to bottom | [Security rules](rules.md) |
| 3 | **Exploit-path blocking** | Proxy host → *Protection* |
| 4 | **Under attack mode**: every visitor must pass a challenge | [Challenge & under attack](challenge.md) |
| 5 | **Request body inspection** | Proxy host → *Protection* |
| 6 | **Login page**: visitors without a session are sent to sign in | [Login page](login-page.md) |
| 7 | **Rate limit**, **password protection** and the **access queue** | Proxy host → *Protection*, [Access queue](../access-queue.md) |

Challenge pages and reading request bodies come before the rate limit, so each client also has a
budget for them of its own: at most 100 challenge pages at once and 5 per second after that, and at
most 16 MiB of request bodies read for inspection at once and 2 MiB per second after that. A client
over a budget gets a short `429 Too many requests`. IPs in the automatic-ban exemptions have no
budget.

An **allow** rule skips the remaining rules, exploit blocking and rate limits for that request, but
not the access queue. Password protection and the login page are skipped only by allow rules with
**Also skip Basic auth**.

Blocked visitors see the [block page](../operations/pages.md) with their IP and the time, so a user who
reports a false block can be found in the [request logs](../operations/traffic.md). The request's
[**Decision** panel](../operations/traffic.md#decision) says what refused it, and for a false
positive it suggests a [security exception](exceptions.md#from-a-request) that skips only that check,
with a [preview](exceptions.md#impact-preview) of what the exception would have let through.

## Where to see what happened

- **Traffic monitor → Events**: blocks, rate limits, challenges, access-queue waits
- **Security rules → Rule events**: which rule matched which request
- **Traffic → Request logs**: the **Decision** panel of each request, and the exceptions it used
- **IP bans**: who is banned, why and until when
- **Security → Behaviour**: clients that [behaviour scenarios](behaviour.md) banned, or would have
  banned while they simulate
- **Security rules → Verified bots**: the search engines and monitors that [pass as verified](bots.md)
- [Alerts](../operations/alerts.md): repeated attack sources, exploit attempts, scanners

## Managed signatures and virtual patches

The attack patterns are updated with Corvus releases and, optionally, from a signed rule bundle. You
can fetch the bundle from a URL or upload it yourself, in the [**Managed rules** card](#managed-rules-card)
or with `CORVUS_RULES_URL`. Bundles are accepted only when their signature is valid and they are newer
than the installed one.

For recently published vulnerabilities (React2Shell, wp2shell, PHP-CGI, Vite, n8n …) Corvus ships
**virtual-patch templates**: click **Add from template** on the *Security rules* page to add a
ready-made rule until you can update the affected application. Apply it as **Log** first, check for
false positives, then switch it to **Block**.

!!! warning "Rules added from a template before rule bundle 2026.12.18-1"
    A template makes a copy of its conditions when you add it, so later fixes to the template do not
    change rules you already have. The wp2shell, WordPress pagename/pearcmd, Craft CMS
    generate-transform, GutenKit/Hunk Companion and PHP-CGI templates used to test the raw query string
    only, which an encoded or renamed parameter (`rest%5Froute`, `rest.route`, `/%62atch/v1`) or the
    same parameter in a POST body gets past. Delete those rules and add them again from the template;
    the new versions read [decoded, PHP-style arguments](rules.md#request-values).

### Managed rules card { #managed-rules-card }

The **Managed rules** card is on the *Security rules* page, below the list of rules. It shows which
bundle is active. Every signed-in user can see it, but only administrators can change its settings.

| Shown | Meaning |
|---|---|
| **Version** | The version of the active bundle |
| **Source** | **Built-in** is the bundle that came with this Corvus release. **Updated** is a newer bundle that was downloaded or uploaded |
| **Signatures** | The number of body-inspection signatures in the bundle |
| **Templates** | The number of virtual-patch templates in the bundle |
| **Last check** | When Corvus last checked for or received a bundle, or `–` if it has not since the control plane started |

If the last check or upload failed, the reason is shown in a warning below these values.

Administrators also see these controls:

- **Update URL**: where Corvus downloads the bundle. It must start with `https://` and be at most
  500 characters. The signature is fetched from the same address with `.sig` appended, so
  `https://rules.example.com/corvus/bundle.json` also needs `https://rules.example.com/corvus/bundle.json.sig`.
  Press **Save** to keep your changes.
- **Check daily**: off by default. When it is on and an update URL is set, Corvus checks once when
  the control plane starts and then every 24 hours.
- **Check now**: checks right away. It is available only once an update URL is set, and it uses the
  saved URL, so save a changed URL first. If there is no newer bundle, nothing changes.
- **Upload**: for installations without internet access. Choose `bundle.json` and `bundle.json.sig`,
  then press **Upload**. Both files are needed. A bundle that is not newer than the active one is
  rejected with an error.

A bundle is applied only when its signature is valid and it is newer than the active bundle. This is
the same for **Check now**, the daily check and **Upload**.

### The console URL and `CORVUS_RULES_URL`

A URL saved in the console takes precedence over `CORVUS_RULES_URL`. While no URL is saved, Corvus
uses `CORVUS_RULES_URL`, and the **Update URL** field shows that value. If you clear the field and
save, Corvus goes back to `CORVUS_RULES_URL`.

Setting only `CORVUS_RULES_URL` does not start any automatic checks. Turn on **Check daily**, or press
**Check now**, to use it.

!!! note "Saving stores the URL shown in the field"
    Pressing **Save** stores whatever the **Update URL** field shows, including a value that came from
    `CORVUS_RULES_URL`. Turning on **Check daily** enables **Save**, so following the steps above saves
    the env URL too. From then on the saved URL is used, and a later change to `CORVUS_RULES_URL` has
    no effect until you clear the field and press **Save** again. **Check now** uses the URL without
    saving anything.
