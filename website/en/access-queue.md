---
description: "Keep your site up during launches and traffic spikes: the Corvus access queue (waiting room) lets in only as many visitors as your service can handle and queues the rest in order."
---

# Access queue

An access queue (waiting room) keeps your site up during a launch, a ticket sale or a sudden spike:
Corvus lets in only as many visitors as your service can handle and queues the rest **in order**.
Waiting visitors see a page with their position, localized in 9 languages, that refreshes by itself.

![Access queues](img/waitrooms.png){ .shot }

## Set it up

1. Open **Access queues** and click **Add access queue**.
2. Set the capacity (see below) and save.
3. Open the proxy host and choose the queue under **Access queue**. **Protected path** `/` protects
   the whole site; `/event` only that part.

![Access queue in the proxy host form](img/proxy-host-queue.png){ .shot .panel }

## Settings

![Access queue form](img/waitroom-form.png){ .shot .panel }

| Setting | Meaning |
|---|---|
| **Max concurrent visitors** | How many visitors can be inside at once |
| **Admission rate** | How many new visitors per second are let in (0 = as soon as a slot frees up) |
| **Inactivity expiry** | A visitor's slot is released after this long without requests |
| **Turn validity** | A visitor whose turn has come must enter within this time. If they miss it (e.g. a background tab) and check in again within the queue abandonment time, they go back to the front of the line |
| **Queue abandonment** | Waiting visitors who stop checking in for this long are removed (default 5 minutes for new queues: phones pause pages in the background, so a visitor who switches apps briefly keeps the place) |
| **When the cache DB is down** | **Let everyone in** (fail-open, favours availability) or **Block access** (fail-closed, protects capacity). This applies when Corvus cannot reach the cache DB. A cache DB that is reachable but too slow to answer counts as overload instead: new visitors are told the queue is busy and are never let through, in either mode (see [When the cache DB fails](#when-the-cache-db-fails)) |
| **Max queue length** | Beyond this, new visitors are asked to come back later (0 = unlimited) |
| **Queue joins per IP** | New queue entries one IP address (IPv6: one /64) may create per minute. The cache DB counts them, so the limit holds across all gateways |
| **Bind admission to the client network** | A visitor's place in line and admission only work from the same network (IPv4 /24, IPv6 /48), so a copied cookie does not work from other networks. Visitors who change networks (e.g. from Wi-Fi to mobile data) queue again |

!!! tip "Choosing the capacity"
    Start with the number of simultaneous users your service handled comfortably in a load test, and
    watch **Active** and **Waiting** on the dashboard during the event.

## During the event

- The dashboard and the **Access queues** page show active and waiting visitors live. **Active**
  counts reserved places: it includes visitors whose turn has come but who haven't arrived yet, and
  visitors who left without closing the page until their inactivity expiry ends.
- **Emergency release** lets everyone straight through, for example when the spike is over.
  Visitors still on the waiting page go in automatically. **Turn back on** restores the queue.
- If the cache DB restarts (for example when Corvus is upgraded), visitors who are already inside
  get their place back while there are free places, and the line starts again from the visitors
  who check in first. Visitors who were inside but come back after the room is full queue again, so
  the room never holds more than the capacity.
- A visitor whose place was released (by your site with a same-origin `POST` to
  `/__corvus/wr/<queue name>/leave`, for example after checkout) or whose inactivity expiry ran out
  has given the place up: an old admission cookie does not bring them back in ahead of the line.
- An [alert](operations/alerts.md) can notify you when the backlog grows.

!!! note "Upgrading from an earlier version"
    - A visitor whose place was released or expired no longer gets back in on an old admission
      cookie, and after a cache DB restart visitors get back in only while there are free places.
    - Visitors who join in the first 10 seconds after the line forms are put in random order (see
      [Order in line](#order-in-line)).
    - **Queue joins per IP** now counts across all gateways instead of per gateway.
    - A slow cache DB no longer lets visitors through in a fail-open room; they are told the queue is
      busy (see [When the cache DB fails](#when-the-cache-db-fails)).

## Order in line

Visitors are served in the order they joined the line, with one exception: visitors who join in the
first 10 seconds after the line forms (for example the moment a sale opens) are put in a random
order among themselves, all ahead of everyone who comes later. A script that fires at exactly the
opening second gains nothing over people who click a few seconds later. When the room is not full,
visitors go straight in without a line.

## When the cache DB fails

Each access queue has its own circuit breaker:

- **Cache DB unreachable** (connection refused or lost): the room follows **When the cache DB is
  down** for 3 seconds without trying again, then lets one request test the connection. If that
  still fails, it waits twice as long (up to 30 seconds) before the next test.
- **Cache DB slow** (connected, but no answer in time, including the sign-in on a new connection): treated as overload. New visitors are told
  the queue is busy (`429`, the same as a full queue) and retry by themselves; nobody is let in
  without a place. The same 3 to 30 second back-off applies.
- A connection attempt that times out counts as unreachable, because Corvus cannot tell a busy
  cache DB from one that is switched off.
- In both cases visitors who are already inside keep going in.
- **Cache DB cannot run the queue's script** (it answers, but has no Lua scripting): every request
  follows **When the cache DB is down**, as if it were unreachable. Corvus reports this in the log,
  in the console and with an alert: see
  [Troubleshooting](reference/troubleshooting.md#queue-lets-everyone-in).

Every change of state is written to the gateway log (`circuit open`, `circuit closed`).

## Copied cookies

A visitor's place in line and admission are a signed cookie. Corvus binds it to the kind of browser
it was issued to (the browser's User-Agent with version numbers ignored): an ordinary copy into
another browser or another device is not accepted, and that person starts at the back of the line.
A browser update keeps the place.

This is not a strong protection against someone who sets out to share a place. The User-Agent is
sent by the client, so a script that copies both the cookie and the User-Agent is accepted, and
several machines can then use one admission at the same time. For sales where that matters, also
turn on **Bind admission to the client network**, which limits a cookie to one network (IPv4 /24,
IPv6 /48), and keep connection and request limits on the protected paths. The capacity counts
admissions, not connections.

A response on which Corvus sets this cookie is sent with `Cache-Control: private, no-store`, so a
CDN or caching proxy in front of Corvus never hands one visitor's cookie to another.

## APIs and apps

Pages, images and API calls under the protected path all need an admission. A browser gets it
automatically (a cookie) while it waits on the queue page. Requests that can't show the waiting page,
such as `fetch`/XHR calls or apps, get **`429 Too Many Requests`** with a `Retry-After` header and a
small JSON body while they wait. They don't count as server errors.

A request without the queue cookie is answered before it reaches your service, so the body of a
first `POST` is not passed on. **Webhooks** and other server-to-server callbacks (payment
notifications, for example) never carry the cookie and would get `429` every time: protect only the
paths people open in a browser (**Protected path**), or receive webhooks on a host without a queue.

WebSocket and server-sent event connections are checked once, when they open; a connection that is
already open is not closed when the admission ends.

!!! warning "Cross-site clients"
    Over HTTPS the queue cookies are `SameSite=None`, so visitors who come back from another site
    (for example a payment provider's 3-D Secure step) keep their place. Over plain HTTP they are
    `SameSite=Lax` and such returns are queued again. A web app on **another site** (for example
    `app.example.org` calling `api.example.com`) must send credentials (`credentials: "include"`);
    otherwise protect only the paths people open in a browser, or put the API on a host without a
    queue.
