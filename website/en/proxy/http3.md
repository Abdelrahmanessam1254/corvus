---
description: "Serve a Corvus proxy host over HTTP/3 (QUIC on UDP 443): turning it on per host, publishing UDP 443, firewalls, the CORVUS_HTTP3 switch and what stays the same."
---

# HTTP/3 (QUIC)

HTTP/3 carries HTTPS over QUIC, on UDP instead of TCP. Browsers that support it connect a little
faster and cope better with lossy or changing networks (mobile). Corvus serves HTTP/3 **per proxy
host, off by default**. Every host keeps working over HTTP/1.1 and HTTP/2 on TCP as before;
HTTP/3 is offered in addition.

## Turn it on { #turn-it-on }

1. Publish **UDP 443** next to TCP 443 (below) and open it in your firewalls.
2. Edit the proxy host, give it a certificate, and switch on **HTTP/3** in the TLS section. A host
   without a certificate cannot use it (HTTP/3 always runs over TLS).
3. Save. Browsers learn about HTTP/3 from the `Alt-Svc` header of the host's next HTTPS answer
   over TCP, and switch to it on a later request.

Check it with a curl that has HTTP/3 (`curl -V` lists `HTTP3`):

```bash
curl --http3-only -sI https://app.example.com/
```

Redirection hosts and streams are not served over HTTP/3.

## Publish UDP 443 { #publish-udp-443 }

The install compose files publish it:

```yaml
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'   # HTTP/3
      - '9443:9443'
```

With `docker run`, add `-p 443:443/udp`. As long as no host has HTTP/3 on, the gateway does not
listen on UDP at all, so publishing the port changes nothing by itself.

Open UDP 443 in the host firewall and in your cloud provider's security group or network firewall,
and forward it on your router if Corvus runs at home. UDP that is blocked anywhere on the way is
not an error: browsers stay on TCP.

!!! note "UDP on another port"
    `Alt-Svc` tells browsers which UDP port to use, 443 by default. If clients reach Corvus from the
    internet on another UDP port, set `CORVUS_HTTP3_PORT` to that public port. It is the port after
    any router or NAT forwarding, not necessarily the one Docker publishes: with `8443:443/udp` and
    a router that forwards UDP 443 to 8443 (as on a [NAS](../getting-started/nas.md)), leave it
    at 443.

## What stays the same { #what-stays-the-same }

HTTP/3 requests go through the same checks as HTTP/1.1 and HTTP/2: security rules, attack-pattern
blocking, request body inspection, IP bans and automatic bans, rate limits, Basic auth and the
login page, the access queue, under attack mode, verified bots and the access log. The client
address is the source of the QUIC packets, or the one in a trusted header, as for TCP.

## Security choices { #security-choices }

- **No 0-RTT.** Early data (`ssl_early_data`) stays off: a request sent in the first packet can be
  replayed by anyone who captured it, and rate limits, bans and rules assume one request per send.
- **Address validation.** QUIC Retry (`quic_retry on`) makes a new client prove its address before
  Corvus keeps any connection state or sends a large handshake, so spoofed source addresses cannot
  use Corvus to flood someone else. It costs one round trip on new connections.
- **Other names on the same certificate.** A browser may reuse an HTTP/3 connection for another
  name its certificate covers (a wildcard, for example). When that name's host has HTTP/3 off, Corvus
  answers `421 Misdirected Request` and the browser repeats the request over TCP.
- **Unknown names** are refused during the QUIC handshake, as during the TLS handshake on TCP.

## Turning it off { #turning-it-off }

Switch **HTTP/3** off on the host, or set `CORVUS_HTTP3=off` for the whole gateway (see
[Configuration](../reference/configuration.md)); with that, no host is served over HTTP/3 and the
console says so under the switch. `Alt-Svc` is cached by browsers for up to a day
(`ma=86400`): until then they try UDP first and fall back to TCP when it does not answer, which can
add a short delay to the first request.

## Known limitation { #known-limitation }

After a configuration change (anything saved in the console that reloads the gateway), **new
HTTP/3 connections can fail for a while**. Usually that lasts from a few seconds to some tens of seconds, and mostly when HTTP/3 requests are
being served at the moment of the change. It lasts longer
while long-lived connections such as WebSockets or downloads are still open from before the change,
up to 10 minutes.

- Browsers normally fall back to HTTP/2 over TCP, so pages should still load, though the first
  requests can be slow or stall for a moment. This has not been tested with browsers.
- Clients that speak only HTTP/3 (`curl --http3-only`, for example) see errors during that time.
- HTTP/2 and HTTP/1.1 are not affected, and neither are hosts with HTTP/3 off.

This is tracked in [issue #1122](https://github.com/corvus-gateway/corvus/issues/1122).

## Limits { #limits }

- **Load balancers and tunnels.** Behind a TCP load balancer that sends the PROXY protocol, or
  behind Cloudflare and other CDNs, the HTTP/3 connection ends at that service, not at Corvus.
  `Alt-Svc` is never sent on the PROXY protocol listener. HTTP/3 in Corvus helps clients that
  connect to it directly.
- **Docker's port forwarding.** Where Docker's userland proxy forwards a port (for example IPv6
  clients reaching an IPv4-only container), Corvus sees Docker's address instead of the client's,
  for UDP as for TCP. Use host networking or IPv6 in Docker if that matters to you.
- **Changing networks.** QUIC can survive a client's address change, but each nginx worker has its
  own connections: after an address change, or a configuration reload, a client may have to open
  a new connection. Browsers do that on their own.
- **UDP floods.** UDP packets are handled by the gateway itself, not by the kernel as a TCP SYN
  flood is. If UDP 443 is attacked, `CORVUS_HTTP3=off` (or closing UDP 443 in the firewall) stops
  it reaching Corvus; see [DDoS](../guides/ddos.md).
- A host firewall that drops banned addresses must drop them on UDP 443 too.
