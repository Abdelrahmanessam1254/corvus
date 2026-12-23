<div align="center">

[English](../../README.md) · [한국어](README_ko.md) · [简体中文](README_zh.md) · [日本語](README_ja.md) · [Русский](README_ru.md) · [Français](README_fr.md) · [Deutsch](README_de.md) · [Español](README_es.md) · **Nederlands**

<br>

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/corvus-logo-dark.svg">
  <img src="../../assets/brand/corvus-logo.svg" alt="Corvus AWPG" width="420">
</picture>
</h1>

**Active Web Protection Gateway**

Zelf gehoste reverse proxy met ingebouwde WAF: net zo eenvoudig als Nginx Proxy Manager, plus het blokkeren van aanvallen, automatische blokkades, snelheidslimieten, een botcontrole en een wachtrij. Eén container, Apache-2.0, alle functies gratis.

<a href="https://github.com/corvus-gateway/corvus/releases/latest"><img src="https://img.shields.io/github/v/release/corvus-gateway/corvus?label=version&color=2ea44f&style=for-the-badge" alt="Latest release"></a>
<a href="../../LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=for-the-badge" alt="License: Apache-2.0"></a>
<a href="https://github.com/corvus-gateway/corvus/pkgs/container/gateway"><img src="https://img.shields.io/badge/ghcr.io-corvus--gateway%2Fgateway-24292f.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: ghcr.io/corvus-gateway/gateway"></a>
<a href="https://hub.docker.com/r/corvusgateway/gateway"><img src="https://img.shields.io/badge/docker.io-corvusgateway%2Fgateway-1d63ed.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: docker.io/corvusgateway/gateway"></a>
<a href="https://github.com/corvus-gateway/corvus/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/corvus-gateway/corvus/ci.yml?branch=main&label=CI&style=for-the-badge" alt="CI status"></a>

<br><br>

<img src="../../assets/demo/corvus-demo.gif" alt="Corvus-console: live verkeer, aanvallen standaard geblokkeerd, IP-blokkades en een wachtrij" width="900">

<a href="#snel-aan-de-slag"><b>Snel aan de slag (5 minuten)</b></a> · <a href="https://corvusgateway.org/docs/">Documentatie</a> · <a href="https://youtu.be/wtd2yBssBUk">Video van 2 minuten (Engels)</a> · <a href="#screenshots">Screenshots</a>

Bespaart Corvus je het vastschroeven van een WAF aan je reverse proxy? Een ster op GitHub helpt andere selfhosters het te vinden.

</div>

| | Corvus | Nginx Proxy Manager | kale nginx |
|---|:---:|:---:|:---:|
| Webconsole voor hosts en certificaten | ✅ | ✅ | ❌ configuratiebestanden |
| Let's Encrypt met automatische verlenging | ✅ | ✅ | 🧩 certbot of ACME-module |
| Blokkeren van exploitpaden standaard aan, inspectie van de request body | ✅ | ⚠️ alleen een aan/uit-schakelaar voor exploitpaden¹ | 🧩 ModSecurity |
| Automatische IP-blokkades voor herhaalde aanvallers | ✅ | 🧩 CrowdSec / fail2ban | 🧩 fail2ban |
| Snelheidslimieten | ✅ per host, met proefmodus | 🧩 eigen configuratie | 🧩 `limit_req`-configuratie |
| Regels op land / IP / pad / User-Agent | ✅ | ⚠️ alleen IP-toegangslijsten¹ | 🧩 configuratie + GeoIP2-module |
| Botcontrole zonder CAPTCHA-dienst | ✅ | ❌ | ❌ |
| Wachtrij voor verkeerspieken | ✅ | ❌ | ❌ |
| Live verkeersmonitor en zoeken in het verzoeklog | ✅ | ❌ logbestanden | ❌ logbestanden |
| Configuratie met versies en terugdraaien, elke wijziging getest met `openresty -t` | ✅ | ❌¹ | 🧩 handmatig (`nginx -t`, eigen back-ups) |

✅ ingebouwd · 🧩 vereist extra configuratie, een module of een ander hulpmiddel · ⚠️ gedeeltelijk · ❌ niet beschikbaar.
¹ Gegevens over NPM uit de vergelijking van de Corvus-maintainer, gecontroleerd in november 2026; NPM kan sindsdien veranderd zijn. Corvus is jong (1.x) en heeft geen configuratie via Docker-labels of SSO vóór applicaties — zie de [volledige vergelijking](https://corvusgateway.org/docs/compare/) voor situaties waarin andere oplossingen beter passen.

Corvus is een gratis, open-source (Apache-2.0), zelf gehoste **reverse proxy met een ingebouwde
web application firewall (WAF)**. Hij is net zo eenvoudig te gebruiken als Nginx Proxy Manager
(domeinen, doorsturen en gratis Let's Encrypt-SSL met een paar klikken in een webconsole) en
**bewaakt, beschermt en regelt** daarnaast het verkeer dat erdoorheen gaat: aanvallen standaard
geblokkeerd, automatische IP-blokkades, snelheidslimieten, een botcontrole, live monitoring en een
wachtrij voor verkeerspieken. Eén Docker-container, alle functies gratis, en er gaat geen verkeer
naar een cloud van derden. [Zo verhoudt hij zich](https://corvusgateway.org/docs/compare/) tot
Nginx Proxy Manager, Caddy, Traefik, BunkerWeb, SafeLine en andere.

<p align="center">
<img src="https://img.shields.io/badge/OpenResty-1.31-00b140?style=flat-square" alt="OpenResty 1.31">
<img src="https://img.shields.io/badge/Go-1.27-00add8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27">
<img src="https://img.shields.io/badge/React-18-61dafb?style=flat-square&logo=react&logoColor=black" alt="React 18">
<img src="https://img.shields.io/badge/i18n-9_languages-8250df?style=flat-square" alt="Console in 9 languages">
<img src="https://img.shields.io/badge/platform-amd64_|_arm64-555?style=flat-square&logo=docker&logoColor=white" alt="Platforms: amd64 and arm64">
<a href="https://scorecard.dev/viewer/?uri=github.com/corvus-gateway/corvus"><img src="https://api.scorecard.dev/projects/github.com/corvus-gateway/corvus/badge?style=flat-square" alt="OpenSSF Scorecard"></a>
<a href="https://www.bestpractices.dev/projects/16315"><img src="https://www.bestpractices.dev/projects/16315/badge" alt="OpenSSF Best Practices"></a>
<a href="https://corvusgateway.org/docs/reference/hardened/"><img src="https://slsa.dev/images/gh-badge-level3.svg" alt="SLSA Build Level 3"></a>
<a href="https://deepwiki.com/corvus-gateway/corvus"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
<a href="https://www.bestpractices.dev/projects/16315/baseline-1"><img src="https://www.bestpractices.dev/projects/16315/baseline" alt="OpenSSF Baseline"></a>
</p>

## Doel van het project

Kleine teams eindigen meestal met een reverse proxy voor TLS, een aparte WAF die nooit wordt
afgesteld, en geen idee wat er gebeurt als een lancering of een aanval binnenkomt. Corvus brengt
dat samen in één pakket met veilige standaardinstellingen: basisdetectie van aanvallen werkt zodra
een host is toegevoegd, zonder één regel te schrijven, en elke geavanceerde optie blijft optioneel.
Het doel is een gateway die je in vijf minuten installeert en die je ook nog vertrouwt op de dag dat
je verkeer tien keer zo hoog wordt.

Corvus is geen fork van Nginx Proxy Manager. Het is een nieuwe implementatie (OpenResty-dataplane,
Go-controlplane, React-console) die een **bestaande NPM-installatie kan importeren**.

## Functies

**Proxy & TLS**
- Proxyhosts met wildcards, WebSocket en andere upgrades (bijv. Headscale), HTTP/2, afgedwongen HTTPS en eigen Nginx-snippets (ook voor [gRPC-diensten](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services))
- HTTP/3 (QUIC) per proxyhost, standaard uit: vereist een certificaat en UDP 443 gepubliceerd naast TCP 443 ([documentatie](https://corvusgateway.org/docs/proxy/http3/))
- Meerdere backends per proxyhost: verzoeken worden round-robin verdeeld, een falende backend wordt 30 seconden overgeslagen (passieve failover)
- Pagina's zonder backend: een proxyhost kan een 'binnenkort'-, onderhouds- of geparkeerde pagina (of je eigen HTML) tonen met de status die je kiest, inclusief alle bescherming; eigen locaties blijven doorsturen (bijv. `/api` tijdens onderhoud)
- Notities bij hosts en streams, zodat je weet waar elk ervan voor dient (doorzoekbaar)
- Verbinding controleren: test het doel van een host vanaf de gateway voordat je opslaat (DNS, poort, firewall, TLS), en zie in de hostlijst waarom bezoekers een 502/504 kregen
- HTTPS-backends: het certificaat van de backend wordt gecontroleerd (standaard aan voor nieuwe hosts), met een optionele certificaatnaam en je eigen vertrouwde CA
- Eigen locaties: stuur paden (bijv. `/api`) naar een eigen upstream, met de bescherming van de host
- Doorverwijzingshosts: stuur domeinen door naar een ander domein (301/302/303/307/308, optioneel met behoud van het pad), met dezelfde TLS en bescherming
- Gratis Let's Encrypt-certificaten (HTTP-01, of DNS-01 via Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP, met opgeslagen, herbruikbare inloggegevens per provider) met automatische verlenging, of upload je eigen certificaat (en vervang het ter plekke wanneer het verlengd is)
- Streams: stuur TCP/UDP-poorten (databases, SSH, MQTT, gameservers) door naar een andere host, voor TCP optioneel met TLS-terminatie en PROXY protocol (inkomend en uitgaand)
- Onbekende hostnamen krijgen een 404-pagina, een gesloten verbinding of een doorverwijzing: jij kiest
- Echt client-IP achter Cloudflare, vertrouwde proxy's of het PROXY protocol (FRP, HAProxy, load balancers); optionele wachtwoordbeveiliging per host
- Voorinstellingen voor beveiligingsheaders per host (basis / strikt: nosniff, frame- en referrer-policy, CSP in report-only, cookievlaggen HttpOnly/SameSite/Secure), zonder te overschrijven wat de applicatie al stuurt
- Compressie van tekstantwoorden met gzip (standaard aan), en met Brotli en Zstandard als je ze inschakelt (`CORVUS_COMPRESSION`); per host een limiet voor uploadgrootte en een upstream-time-out
- Elke wijziging wordt gecontroleerd met `openresty -t`, atomisch toegepast en kan worden teruggedraaid
- De console laat zien wanneer er een nieuwe Corvus-release is, met een link naar de release notes (uit te schakelen)

**Corvus Sentinel — beveiligingsengine**
- Beveiligingsregels: match op IP, IP-lijst, land, pad, query, methode, header of User-Agent-lijst → blokkeren, toestaan, loggen of controleren, globaal of per host
- IP- en User-Agent-lijsten die via een URL actueel blijven (bijv. Tor-exitnodes, lijsten met kwaadaardige bots; voorinstellingen inbegrepen), op de achtergrond ververst en alleen opnieuw uitgerold als ze veranderen
- Grote IP-blokkeerlijsten vanaf een URL, met miljoenen items (bijv. communitylijsten van ~4 miljoen adressen): samengevoegd tot adresbereiken en bewaard in een compact bestand dat alle gatewayworkers delen, zodat het geheugengebruik ook op kleine apparaten laag blijft
- Browsercontrole zonder diensten van derden: een JavaScript-proof-of-work (instelbare moeilijkheid) of een lichte cookiecontrole, met een ondertekende, aan het IP gebonden toegangscookie
- Aanvalsmodus per host: elke bezoeker moet de controle doorstaan — handmatig ingeschakeld, of automatisch zolang het aantal verzoeken per seconde of het aandeel geblokkeerde verzoeken een drempel overschrijdt (met meldingen bij in- en uitschakelen)
- Inspectie van de request body voor JSON, formulieren en multipart (loggen of blokkeren)
- **Virtuele patches** met één klik voor recente CVE's (React2Shell, wp2shell, PHP-CGI, Vite, n8n …)
- Beheerde signatuurupdates, alleen geaccepteerd als ze ondertekend en nieuwer zijn (geen manipulatie, geen downgrade)
- Automatische IP-blokkades voor herhaalde overtreders, met escalatie en uitzonderingen, ook afgedwongen op TCP/UDP-streams; optioneel directe blokkades bij slecht gedrag (te veel 4xx-antwoorden per IP en site)
- Gedragsscenario's: blokkeer clients die veel niet-bestaande paden opvragen of naar gevoelige bestanden zoeken (`/.env`, `/.git/config` …); ze beginnen in simulatie, zodat je eerst ziet wie geblokkeerd zou worden ([documentatie](https://corvusgateway.org/docs/security/behaviour/))
- Geverifieerde zoekmachines en monitoringdiensten (Googlebot, Bingbot, UptimeRobot …) komen door de aanvalsmodus; clients die alleen hun User-Agent lenen, kun je loggen, laten controleren of blokkeren ([documentatie](https://corvusgateway.org/docs/security/bots/))
- Beveiligingsuitzonderingen voor fout-positieven: sla één detectie, een categorie, de controle of de wachtrij over voor gekozen hosts, paden of adressen, met een reden, een vervaldatum en een audittrail ([documentatie](https://corvusgateway.org/docs/security/exceptions/))
- Het verzoeklog laat zien waarom een verzoek is geweigerd, stelt de smalste uitzondering voor die het zou doorlaten en toont vooraf wat die uitzondering de afgelopen 7 dagen zou hebben veranderd
- Snelheidslimieten met een proefmodus; blokkeren van exploitpaden direct ingebouwd
- Aanmeldpagina vóór elke proxyhost: één gedeelde pincode, of aanmeldgebruikers in groepen met optionele tweestapsverificatie ([documentatie](https://corvusgateway.org/docs/security/login-page/))

**Wachtrij**
- Laat bezoekers toe tot een ingestelde capaciteit en zet de rest bij pieken eerlijk in de wachtrij
- Toelatingssnelheid, fail-open-/fail-closed-beleid, live aantallen actieve en wachtende bezoekers, noodvrijgave
- Wachtpagina vertaald in 9 talen

**Monitoring & meldingen**
- Live verzoeken/s, statuscodes, p50/p95/p99-latentie, uitsplitsing per host en per pad
- Zoeken in het verzoeklog en export naar CSV/JSON, beveiligingsgebeurtenissen, blijvende geschiedenis met bewaartermijn en logrotatie
- Verkeersbronnen in het verzoeklog zonder geheimen te lekken (alleen referrer-origin en UTM-waarden) en export in het nginx-formaat 'combined' voor bezoekersstatistieken met GoAccess
- Meldingen naar Slack, Mattermost, Discord, Teams, Telegram of ondertekende webhooks
- Prometheus `/metrics`, en een optionele health-listener (`/healthz`, `/readyz`) voor loadbalancers, keepalived en healthchecks van containers

**Beheer**
- Rollen, MFA (TOTP + herstelcodes), OIDC-single-sign-on, API-tokens, beheerdersherstel via de opdrachtregel (`reset-admin`)
- Toegestane lijst met IP-adressen voor de beheerconsole, auditlog, uitrolgeschiedenis
- Standaard SQLite of PostgreSQL; beheerconsole in 9 talen met licht en donker thema

**Standaard gehard**
- Containers zonder root, met een alleen-lezen rootbestandssysteem en zonder Linux-capabilities
- Redis beveiligd met een gegenereerd wachtwoord en een minimale ACL
- OpenResty gebouwd uit bronnen met gecontroleerde handtekening
- Geheimen kunnen in bestanden blijven (Docker- of Kubernetes-secrets): database-URL, Redis-wachtwoord, DNS-inloggegevens, SSO- en meldingsgeheimen
- Ondertekende images (GHCR en Docker Hub) met SLSA Build Level 3-herkomst, reproduceerbare builds en een ondertekend bronarchief ([documentatie](https://corvusgateway.org/docs/reference/hardened/))

## Screenshots

<p align="center">
  <img src="../../assets/screenshots/dashboard.png" alt="Dashboard" width="900">
</p>

| Verkeersmonitor | Beveiligingsregels |
|:---:|:---:|
| <img src="../../assets/screenshots/traffic.png" alt="Verkeersmonitor"> | <img src="../../assets/screenshots/security-rules.png" alt="Beveiligingsregels"> |
| **Proxyhost** | **Wachtrijen** |
| <img src="../../assets/screenshots/proxy-host.png" alt="Proxyhost"> | <img src="../../assets/screenshots/access-queues.png" alt="Wachtrijen"> |

## Snel aan de slag

1. [Installeer Docker](https://docs.docker.com/engine/install/) met de Compose-plugin.
2. Maak een bestand `docker-compose.yml` zoals dit:

```yml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    restart: unless-stopped
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'   # HTTP/3
      - '9443:9443'
    volumes:
      - ./data:/data
```

Dat is de hele installatie: gateway, beheerconsole en opslag voor de wachtrij draaien in deze ene
container. Zie de [documentatie](https://corvusgateway.org/docs/) voor opties.

3. Start je stack met

```bash
docker compose up -d
```

4. Lees het eenmalige installatietoken uit

```bash
docker compose logs corvus | grep setup_token
```

5. Meld je aan bij de beheerconsole op `https://<your-server>:9443`, voer het token in en maak de
   eerste beheerder aan. De console gebruikt een zelfondertekend certificaat totdat je een eigen
   certificaat instelt.

> [!TIP]
> Laat de DNS van je domein naar de server wijzen, voeg een proxyhost toe en vraag in hetzelfde
> formulier een Let's Encrypt-certificaat aan.

### Bijwerken

```bash
docker compose pull
docker compose up -d
```

Instellingen, certificaten en geschiedenis in `./data` blijven behouden; databasewijzigingen worden
bij het starten automatisch toegepast.

## Documentatie

Configuratie, de geharde installatie, doorstuurhosts, streams, back-ups, overstappen van Nginx Proxy
Manager, beveiligingsregels, de wachtrij en probleemoplossing staan in de
**[documentatie](https://corvusgateway.org/docs/)** (Engels · [한국어](https://corvusgateway.org/ko/docs/)).

Een stapsgewijs handboek in het Koreaans staat op [WikiDocs](https://wikidocs.net/book/22096).

## Prestaties

Gemeten op 22 december 2026 met de [benchmarkworkflow](../benchmark.md) op een door GitHub gehoste
`ubuntu-24.04`-runner (4 vCPU Intel Xeon 6975P-C), commit `522c6ab`: elke gateway vastgezet op
**2 vCPU**, wrk en de backend op de andere twee, 64 keep-aliveverbindingen, 20 s per scenario, `GET /`
met een antwoord van 3 bytes. Alle rijen komen uit één run.

| Scenario | req/s | p50 | p99 | Geheugen |
|---|---:|---:|---:|---:|
| nginx 1.28 als reverse proxy (referentie) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus, standaardhost | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus, standaardhost, request-headers en cookies van een browser | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus, exploitblokkering aan (geen regels) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus, 30 regels + lijst met 1.000 CIDR's + exploitblokkering + headers + snelheidslimiet | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus, HTTPS, nieuwe TLS-handshake per verzoek | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus, wachtrij (toegelaten bezoekers) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus, controleregel (bezoekers met toegangsbewijs) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17, standaardhost | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits aan | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8, standaardrouter | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8, middlewares voor snelheidslimiet + headers (geen WAF) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8, HTTPS (ECDSA P-256), keep-alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8, HTTPS, nieuwe TLS-handshake per verzoek | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), alleen detectie | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), blokkerend | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + CrowdSec-bouncer 1.2.5 + lokale API, lege beslissingslijst | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

De WAF-rijen vergelijken op rol, niet op detectiedekking: de OWASP CRS op paranoianiveau 1 dekt veel meer
aanvalsklassen dan de ingebouwde exploitpatronen van Corvus en controleert ook antwoorden; de
CrowdSec-bouncer controleert alleen het clientadres. De CrowdSec-rij telt de containers van OpenResty en de
lokale API samen. Traefik met de Coraza-WAF-plug-in staat niet in de tabel: bij 64 verbindingen raakte het
geheugen op ([details](../benchmark.md#how-the-waf-scenarios-are-set-up)).

Met een standaardhost haalt Corvus ongeveer 55 % van de doorvoer van kale nginx. Met de headers en cookies
die een browser meestuurt is dat ongeveer 36 %; Corvus controleert zijn exploitpatronen tegen elke
headerwaarde en elke cookie, en nginx is niet met deze headers gemeten (de andere rijen sturen alleen
`Host`), dus het verschil met nginx voor zulke verzoeken is niet gemeten. Exploitblokkering alleen kost een
paar procent; met de volledige bescherming (30 regels met een lijst van 1.000 CIDR's, exploitblokkering,
beveiligingsheaders en een snelheidslimiet) komt Corvus op ongeveer 43 % van nginx.

In dezelfde run haalde Nginx Proxy Manager ongeveer 10 % van nginx (het opent voor elk verzoek een nieuwe
verbinding naar de backend) en Traefik ongeveer 20 %. Met standaardinstellingen verwerkte Corvus dus
ongeveer 5,5 keer zoveel verzoeken als Nginx Proxy Manager en ongeveer 2,8 keer zoveel als Traefik.
Traefik gebruikte minder geheugen (50 MB tegenover 94 MB). nginx met ModSecurity en de CRS haalde ongeveer
2.700 req/s, Corvus met exploitblokkering ongeveer 30 keer zoveel, met veel beperktere detectie. De
CrowdSec-bouncer verwerkte ongeveer 8 % meer verzoeken dan de standaardhost van Corvus, omdat hij alleen
het clientadres opzoekt.

**Kanttekeningen:** één type GitHub-runner, met de lastgenerator op dezelfde machine en heel kleine
antwoorden; de rijen meten dus de kosten per verzoek, het minst gunstige geval voor alles wat meer doet
dan nginx. Op andere CPU's liggen de verhoudingen anders; de doorvoer van twee runs op hetzelfde CPU-model
kwam tot op ongeveer 2 % overeen. De cijfers zijn bedoeld om scenario's en versies te vergelijken, niet als
capaciteitsgarantie. Het geheugen omvat het controlplane en de ingebouwde Valkey van Corvus. Methode en
volledige resultaten: [docs/benchmark.md](../benchmark.md).

## Ontwikkeling

```bash
npm --prefix web ci && npm --prefix web run build      # admin UI → embedded into the Go binary
go test ./control/...                                   # unit tests
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # console only, no OpenResty
```

| Pad | Inhoud |
|---|---|
| `gateway/` | Dataplane: OpenResty + Lua (regels, inspectie van de body, wachtrij) |
| `control/` | Controlplane (Go): instellingendatabase, genereren van configuratie, uitrollen/terugdraaien, API |
| `web/` | Beheerconsole (React + Vite + TypeScript) |
| `deploy/` | Dockerfile, gecontroleerde OpenResty-build, Compose-bestanden, integratietests |
| `tools/` | Hulpmiddelen voor belastingtests en het ondertekenen van regelbundels |

Vragen, foutmeldingen, ideeën en bijdragen: zie [waar kun je terecht](https://corvusgateway.org/docs/community/) en de [handleiding voor bijdragers](https://corvusgateway.org/docs/contributing/) (Engels).

## Beveiliging

Meld kwetsbaarheden alstublieft vertrouwelijk — zie [SECURITY.md](../../SECURITY.md).

## Gebruik van AI

Corvus wordt ontwikkeld met hulp van een AI-programmeerassistent. Waar en hoeveel die wordt ingezet, en hoe elke wijziging wordt gecontroleerd, staat in [AI-DECLARATION.md](../../AI-DECLARATION.md) (Engels).

## Licentie

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon.
IP-naar-landgegevens van [DB-IP](https://db-ip.com) (CC BY 4.0). Zie [NOTICE](../../NOTICE).
