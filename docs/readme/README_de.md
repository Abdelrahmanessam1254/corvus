<div align="center">

[English](../../README.md) · [한국어](README_ko.md) · [简体中文](README_zh.md) · [日本語](README_ja.md) · [Русский](README_ru.md) · [Français](README_fr.md) · **Deutsch** · [Español](README_es.md) · [Nederlands](README_nl.md)

<br>

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/corvus-logo-dark.svg">
  <img src="../../assets/brand/corvus-logo.svg" alt="Corvus AWPG" width="420">
</picture>
</h1>

**Active Web Protection Gateway**

<a href="https://github.com/corvus-gateway/corvus/releases/latest"><img src="https://img.shields.io/github/v/release/corvus-gateway/corvus?label=version&color=2ea44f&style=for-the-badge" alt="Latest release"></a>
<a href="../../LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=for-the-badge" alt="License: Apache-2.0"></a>
<a href="https://github.com/corvus-gateway/corvus/pkgs/container/gateway"><img src="https://img.shields.io/badge/ghcr.io-corvus--gateway%2Fgateway-24292f.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: ghcr.io/corvus-gateway/gateway"></a>
<a href="https://hub.docker.com/r/corvusgateway/gateway"><img src="https://img.shields.io/badge/docker.io-corvusgateway%2Fgateway-1d63ed.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: docker.io/corvusgateway/gateway"></a>
<a href="https://github.com/corvus-gateway/corvus/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/corvus-gateway/corvus/ci.yml?branch=main&label=CI&style=for-the-badge" alt="CI status"></a>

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

</div>

Corvus ist ein kostenloser, quelloffener (Apache-2.0), selbst gehosteter **Reverse Proxy mit
integrierter Web Application Firewall (WAF)**. Er ist so einfach zu betreiben wie Nginx Proxy
Manager (Domains, Weiterleitung und kostenloses Let's-Encrypt-SSL mit wenigen Klicks in einer
Webkonsole) und **überwacht, schützt und steuert** zusätzlich den durchlaufenden Datenverkehr:
standardmäßig aktive Angriffsabwehr, automatische IP-Sperren, Ratenbegrenzung, Bot-Challenge,
Live-Monitoring und eine Zugriffswarteschlange für Lastspitzen. Ein Docker-Container, alle
Funktionen kostenlos, und es wird kein Traffic an eine Drittanbieter-Cloud gesendet.
[Vergleich](https://corvusgateway.org/docs/compare/) mit Nginx Proxy Manager, Caddy, Traefik,
BunkerWeb, SafeLine und anderen.

<p align="center"><img src="../../assets/demo/corvus-demo.gif" alt="Corvus demo" width="900"></p>
<p align="center"><a href="https://youtu.be/wtd2yBssBUk"><img src="https://img.shields.io/badge/YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white" alt="YouTube"></a> <a href="https://youtu.be/wtd2yBssBUk"><b>Das 2-minütige Vorstellungsvideo ansehen (Englisch)</b></a></p>

- [Schnellstart](#schnellstart)
- [Dokumentation](https://corvusgateway.org/docs/)
- [Screenshots](#screenshots)

## Projektziel

Kleine Teams landen meist bei einem Reverse-Proxy für TLS, einer separaten WAF, die nie
abgestimmt wird, und keiner Ahnung, was passiert, wenn ein Launch oder ein Angriff eintrifft.
Corvus vereint das in einer Lösung mit sicheren Standardeinstellungen: Die grundlegende
Angriffserkennung funktioniert, sobald ein Host hinzugefügt wird – ohne eine einzige Regel zu
schreiben –, und jede erweiterte Option bleibt optional. Das Ziel ist ein Gateway, das sich in fünf
Minuten installieren lässt und dem man auch dann noch vertraut, wenn der Traffic auf das Zehnfache steigt.

Corvus ist kein Fork von Nginx Proxy Manager. Es ist eine Neuentwicklung (OpenResty-Datenebene,
Go-Steuerungsebene, React-Konsole), die ein **bestehendes NPM-Setup importieren** kann.

## Funktionen

**Proxy & TLS**
- Proxy-Hosts mit Wildcards, WebSocket und anderen Upgrades (z. B. Headscale), HTTP/2, erzwungenem HTTPS und benutzerdefinierten Nginx-Snippets (auch für [gRPC-Dienste](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services))
- HTTP/3 (QUIC) pro Proxy-Host, standardmäßig aus: benötigt ein Zertifikat, und UDP 443 muss neben TCP 443 veröffentlicht sein ([Doku](https://corvusgateway.org/docs/proxy/http3/))
- Mehrere Backends pro Proxy-Host: Anfragen reihum (Round-Robin) verteilt, ein ausgefallenes Backend wird 30 Sekunden übersprungen (passives Failover)
- Seiten ohne Backend: ein Proxy-Host kann eine „Demnächst“-, Wartungs- oder Parkseite (oder eigenes HTML) mit wählbarem Status ausliefern, alle Schutzfunktionen inklusive; eigene Locations leiten weiter (z. B. `/api` während der Wartung)
- Notizen zu Hosts und Streams, damit klar bleibt, wofür jeder da ist (durchsuchbar)
- Verbindung prüfen: das Ziel eines Hosts vor dem Speichern vom Gateway aus testen (DNS, Port, Firewall, TLS), und in der Host-Liste sehen, warum Besucher 502/504 erhielten
- HTTPS-Backends: das Zertifikat des Backends wird geprüft (bei neuen Hosts standardmäßig an), optional mit Zertifikatsnamen und eigener vertrauenswürdiger CA
- Eigene Locations: Pfade (z. B. `/api`) an einen eigenen Upstream weiterleiten, mit dem Schutz des Hosts
- Weiterleitungs-Hosts: Domains auf eine andere Domain umleiten (301/302/303/307/308, optional mit Beibehaltung des Pfads), mit demselben TLS und Schutz
- Kostenlose Let's-Encrypt-Zertifikate (HTTP-01 oder DNS-01 über Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP, mit gespeicherten, wiederverwendbaren Anbieter-Zugangsdaten) mit automatischer Erneuerung oder eigene Zertifikate per Upload (bei Erneuerung direkt ersetzbar)
- Streams: TCP/UDP-Ports (Datenbanken, SSH, MQTT, Spieleserver) an einen anderen Host weiterleiten, für TCP optional mit TLS-Terminierung und PROXY protocol (eingehend und ausgehend)
- Unbekannte Hostnamen erhalten wahlweise eine 404-Seite, eine geschlossene Verbindung oder eine Weiterleitung
- Echte Client-IP hinter Cloudflare, vertrauenswürdigen Proxys oder per PROXY protocol (FRP, HAProxy, Load Balancer); optionaler Passwortschutz pro Host
- Voreinstellungen für Sicherheits-Header pro Host (Basis / Streng: nosniff, Frame- und Referrer-Policy, CSP im Report-Only-Modus, Cookie-Flags HttpOnly/SameSite/Secure), ohne zu überschreiben, was die Anwendung bereits sendet
- Komprimierung von Textantworten mit gzip (standardmäßig an) sowie mit Brotli und Zstandard, wenn Sie sie einschalten (`CORVUS_COMPRESSION`); Upload-Größenlimit und Upstream-Timeout pro Host
- Jede Änderung wird mit `openresty -t` geprüft, atomar angewendet und kann zurückgerollt werden
- Die Konsole zeigt an, wenn eine neue Corvus-Version erschienen ist, mit Link zu den Versionshinweisen (abschaltbar)

**Corvus Sentinel — Sicherheits-Engine**
- Sicherheitsregeln: Abgleich nach IP, IP-Liste, Land, Pfad, Query, Methode, Header oder User-Agent-Liste → blockieren, erlauben, protokollieren oder eine Challenge verlangen, global oder pro Host
- IP- und User-Agent-Listen, die über eine URL aktuell gehalten werden (z. B. Tor-Exit-Nodes, Listen bösartiger Bots; Voreinstellungen enthalten), im Hintergrund aktualisiert und nur bei Änderungen neu ausgerollt
- Große IP-Sperrlisten von einer URL mit Millionen Einträgen (z. B. Community-Listen mit ~4 Millionen Adressen): zu Adressbereichen zusammengefasst und in einer kompakten Datei gehalten, die sich alle Gateway-Worker teilen – der Speicherbedarf bleibt auch auf kleinen Geräten gering
- Browser-Challenge ohne Drittanbieterdienste: ein JavaScript-Proof-of-Work (einstellbare Schwierigkeit) oder eine leichtgewichtige Cookie-Prüfung, mit einem signierten, an die IP gebundenen Pass-Cookie
- „Angriffsmodus“ pro Host: jeder Besucher muss die Challenge bestehen — manuell eingeschaltet oder automatisch, solange die Anfragen pro Sekunde oder der Anteil blockierter Anfragen einen Schwellenwert überschreiten (mit Benachrichtigungen beim Ein- und Ausschalten)
- Prüfung des Request-Bodys für JSON-, Formular- und Multipart-Inhalte (protokollieren oder blockieren)
- **Virtuelle Patches** per Klick für aktuelle CVEs (React2Shell, wp2shell, PHP-CGI, Vite, n8n …)
- Verwaltete Signatur-Updates, die nur akzeptiert werden, wenn sie signiert und neuer sind (keine Manipulation, kein Downgrade)
- Automatische IP-Sperren für Wiederholungstäter, mit Eskalation und Ausnahmen, auch auf TCP/UDP-Streams durchgesetzt; optional sofortige Sperren bei auffälligem Verhalten (zu viele 4xx-Antworten pro IP und Website)
- Verhaltensszenarien: Clients sperren, die viele nicht vorhandene Pfade abfragen oder nach sensiblen Dateien suchen (`/.env`, `/.git/config` …); sie starten im Simulationsmodus, sodass Sie zuerst sehen, wer gesperrt würde ([Doku](https://corvusgateway.org/docs/security/behaviour/))
- Verifizierte Suchmaschinen und Monitoring-Dienste (Googlebot, Bingbot, UptimeRobot …) kommen durch den Angriffsmodus; Clients, die sich nur mit ihrem User-Agent ausgeben, lassen sich protokollieren, mit einer Challenge prüfen oder blockieren ([Doku](https://corvusgateway.org/docs/security/bots/))
- Sicherheitsausnahmen für Fehlalarme: eine einzelne Erkennung, eine Kategorie, die Challenge oder die Zugriffswarteschlange für ausgewählte Hosts, Pfade oder Adressen überspringen, mit Begründung, Ablaufdatum und Audit-Protokoll ([Doku](https://corvusgateway.org/docs/security/exceptions/))
- Das Request-Log zeigt, warum eine Anfrage abgewiesen wurde, schlägt die engste Ausnahme vor, die sie durchlassen würde, und zeigt vorab, was diese Ausnahme in den letzten 7 Tagen geändert hätte
- Ratenbegrenzungen mit Dry-Run-Modus; Blockierung von Exploit-Pfaden ab Werk
- Anmeldeseite vor jedem Proxy-Host: eine gemeinsame PIN oder Anmeldebenutzer in Gruppen mit optionaler Zwei-Faktor-Anmeldung ([Doku](https://corvusgateway.org/docs/security/login-page/))

**Zugriffswarteschlange**
- Besucher bis zu einer festgelegten Kapazität zulassen und den Rest bei Lastspitzen fair in die Warteschlange stellen
- Zulassungsrate, Fail-open-/Fail-closed-Richtlinie, Live-Zähler für aktive/wartende Besucher, Notfall-Freigabe
- Warteseite in 9 Sprachen lokalisiert

**Monitoring & Alarme**
- Live-Anfragen/s, Statuscodes, p50/p95/p99-Latenz, Aufschlüsselung nach Host und Pfad
- Suche im Request-Log und CSV/JSON-Export, Sicherheitsereignisse, persistente Historie mit Aufbewahrung und Log-Rotation
- Traffic-Herkunft im Request-Log ohne preisgegebene Geheimnisse (nur Referrer-Origin und UTM-Werte) und Export im nginx-Format „combined“ für Besucherstatistiken mit GoAccess
- Alarme an Slack, Mattermost, Discord, Teams, Telegram oder signierte Webhooks
- Prometheus-`/metrics` und ein optionaler Health-Listener (`/healthz`, `/readyz`) für Load Balancer, keepalived und Container-Healthchecks

**Administration**
- Rollen, MFA (TOTP + Wiederherstellungscodes), OIDC-Single-Sign-On, API-Tokens, Admin-Wiederherstellung per Befehlszeile (`reset-admin`)
- IP-Allowlist für die Admin-Konsole, Audit-Log, Deployment-Historie
- Standardmäßig SQLite oder PostgreSQL; Admin-Konsole in 9 Sprachen mit hellem und dunklem Design

**Standardmäßig gehärtet**
- Container ohne Root-Rechte, mit schreibgeschütztem Root-Dateisystem und ohne Linux-Capabilities
- Redis ist durch ein generiertes Passwort und eine minimale ACL geschützt
- OpenResty wird aus signaturgeprüften Quellen gebaut
- Geheimnisse können in Dateien bleiben (Docker- oder Kubernetes-Secrets): Datenbank-URL, Redis-Passwort, DNS-Zugangsdaten, SSO- und Alarm-Secrets
- Signierte Images (GHCR und Docker Hub) mit SLSA-Build-Level-3-Provenienz, reproduzierbaren Builds und einem signierten Quellarchiv ([Doku](https://corvusgateway.org/docs/reference/hardened/))

## Screenshots

<p align="center">
  <img src="../../assets/screenshots/dashboard.png" alt="Dashboard" width="900">
</p>

| Traffic-Monitor | Sicherheitsregeln |
|:---:|:---:|
| <img src="../../assets/screenshots/traffic.png" alt="Traffic-Monitor"> | <img src="../../assets/screenshots/security-rules.png" alt="Sicherheitsregeln"> |
| **Proxy-Host** | **Zugriffswarteschlangen** |
| <img src="../../assets/screenshots/proxy-host.png" alt="Proxy-Host"> | <img src="../../assets/screenshots/access-queues.png" alt="Zugriffswarteschlangen"> |

## Schnellstart

1. [Installieren Sie Docker](https://docs.docker.com/engine/install/) mit dem Compose-Plugin.
2. Erstellen Sie eine Datei `docker-compose.yml` wie diese:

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

Das ist die gesamte Installation: Gateway, Admin-Konsole und Speicher für die Zugriffswarteschlange laufen in
diesem einen Container. Optionen finden Sie in der [Dokumentation](https://corvusgateway.org/docs/).

3. Starten Sie Ihren Stack mit

```bash
docker compose up -d
```

4. Lesen Sie das einmalige Einrichtungs-Token aus

```bash
docker compose logs corvus | grep setup_token
```

5. Melden Sie sich unter `https://<your-server>:9443` an der Admin-Konsole an, geben Sie das Token ein und legen
   Sie den ersten Administrator an. Die Konsole verwendet ein selbstsigniertes Zertifikat, bis Sie ein eigenes
   einrichten.

> [!TIP]
> Richten Sie den DNS-Eintrag Ihrer Domain auf den Server, fügen Sie einen Proxy-Host hinzu und fordern Sie im
> selben Formular ein Let's-Encrypt-Zertifikat an.

### Aktualisieren

```bash
docker compose pull
docker compose up -d
```

Einstellungen, Zertifikate und der Verlauf in `./data` bleiben erhalten; Datenbankänderungen werden beim
Start automatisch angewendet.

## Dokumentation

Konfiguration, gehärtete Installation, Ziel-Hosts, Streams, Backups, Migration von Nginx Proxy Manager,
Sicherheitsregeln, Zugriffswarteschlange und Fehlerbehebung beschreibt die **[Dokumentation](https://corvusgateway.org/docs/)**
(auf Englisch und Koreanisch).

Ein Schritt-für-Schritt-Tutorial als Buch (auf Koreanisch) gibt es auf [WikiDocs](https://wikidocs.net/book/22096).

## Leistung

Gemessen am 22. Dezember 2026 mit dem [Benchmark-Workflow](../benchmark.md) auf einem von GitHub
gehosteten `ubuntu-24.04`-Runner (4 vCPU Intel Xeon 6975P-C), Commit `522c6ab`: jedes Gateway auf
**2 vCPU** festgelegt, wrk und das Backend auf den anderen beiden, 64 Keep-Alive-Verbindungen, 20 s pro
Szenario, `GET /` mit einer 3-Byte-Antwort. Alle Zeilen stammen aus einem Lauf.

| Szenario | req/s | p50 | p99 | Speicher |
|---|---:|---:|---:|---:|
| nginx 1.28 als Reverse Proxy (Vergleichswert) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus, Standard-Host | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus, Standard-Host, Anfrage-Header und Cookies eines Browsers | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus, Exploit-Blockierung an (keine Regeln) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus, 30 Regeln + Liste mit 1.000 CIDRs + Exploit-Blockierung + Header + Ratenbegrenzung | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus, HTTPS (ECDSA P-256), Keep-Alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus, HTTPS, neuer TLS-Handshake pro Anfrage | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus, Zugriffswarteschlange (eingelassene Besucher) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus, Challenge-Regel (Besucher mit Pass) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17, Standard-Host | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits an | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8, Standard-Router | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8, Middlewares für Ratenbegrenzung + Header (keine WAF) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8, HTTPS (ECDSA P-256), Keep-Alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8, HTTPS, neuer TLS-Handshake pro Anfrage | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), nur Erkennung | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), blockierend | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + CrowdSec-Bouncer 1.2.5 + lokale API, leere Entscheidungsliste | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

Die WAF-Zeilen vergleichen nach Rolle, nicht nach Erkennungsumfang: Das OWASP CRS auf Paranoia-Level 1
deckt weit mehr Angriffsklassen ab als die eingebauten Exploit-Muster von Corvus und prüft auch
Antworten; der CrowdSec-Bouncer prüft nur die Client-Adresse. Die CrowdSec-Zeile zählt die Container von
OpenResty und der lokalen API zusammen. Traefik mit dem Coraza-WAF-Plugin fehlt in der Tabelle: Bei 64
Verbindungen ging ihm der Speicher aus ([Details](../benchmark.md#how-the-waf-scenarios-are-set-up)).

Mit einem Standard-Host erreicht Corvus etwa 55 % des Durchsatzes von reinem nginx. Mit den Headern und
Cookies, die ein Browser sendet, sind es etwa 36 %; Corvus prüft seine Exploit-Muster gegen jeden
Header-Wert und jedes Cookie, und nginx wurde nicht mit diesen Headern gemessen (die anderen Zeilen senden
nur `Host`), daher ist der Abstand zu nginx für solche Anfragen nicht gemessen. Die Exploit-Blockierung
allein kostet wenige Prozent; mit allen Schutzfunktionen (30 Regeln mit einer Liste von 1.000 CIDRs,
Exploit-Blockierung, Sicherheits-Header und Ratenbegrenzung) kommt Corvus auf etwa 43 % von nginx.

Im selben Lauf erreichte Nginx Proxy Manager etwa 10 % von nginx (er öffnet für jede Anfrage eine neue
Verbindung zum Backend) und Traefik etwa 20 %. Mit Standardeinstellungen bediente Corvus damit etwa
5,5-mal so viele Anfragen wie Nginx Proxy Manager und etwa 2,8-mal so viele wie Traefik. Traefik brauchte
weniger Speicher (50 MB gegenüber 94 MB). nginx mit ModSecurity und dem CRS erreichte rund 2.700 req/s,
Corvus mit Exploit-Blockierung etwa das 30-Fache davon, bei deutlich schmalerer Erkennung. Der
CrowdSec-Bouncer bediente etwa 8 % mehr Anfragen als der Standard-Host von Corvus, da er nur die
Client-Adresse nachschlägt.

**Einschränkungen:** ein einziger GitHub-Runner-Typ, der Lastgenerator auf derselben Maschine und winzige
Antworten; die Zeilen messen also den Aufwand pro Anfrage, den ungünstigsten Fall für alles, was mehr tut
als nginx. Auf anderen CPUs fallen die Verhältnisse anders aus; beim Durchsatz stimmten zwei Läufe auf
demselben CPU-Modell auf etwa 2 % überein. Die Zahlen dienen zum Vergleich von Szenarien und Versionen,
nicht als Kapazitätsgarantie. Der Speicher umfasst die Steuerungsebene und das eingebettete Valkey von
Corvus. Methode und vollständige Ergebnisse: [docs/benchmark.md](../benchmark.md).

## Entwicklung

```bash
npm --prefix web ci && npm --prefix web run build      # admin UI → embedded into the Go binary
go test ./control/...                                   # unit tests
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # console only, no OpenResty
```

| Pfad | Inhalt |
|---|---|
| `gateway/` | Datenebene: OpenResty + Lua (Regeln, Body-Prüfung, Zugriffswarteschlange) |
| `control/` | Steuerungsebene (Go): Einstellungs-DB, Konfigurationsgenerierung, Deploy/Rollback, API |
| `web/` | Admin-Konsole (React + Vite + TypeScript) |
| `deploy/` | Dockerfile, verifizierter OpenResty-Build, Compose-Dateien, Integrationstests |
| `tools/` | Lasttest- und Regel-Bundle-Signierwerkzeuge |

Fragen, Fehlerberichte, Ideen und Beiträge: siehe [Wohin womit](https://corvusgateway.org/docs/community/) und den [Leitfaden für Mitwirkende](https://corvusgateway.org/docs/contributing/) (Englisch).

## Sicherheit

Bitte melden Sie Sicherheitslücken vertraulich — siehe [SECURITY.md](../../SECURITY.md).

## KI-Nutzung

Corvus wird mit Hilfe eines KI-Programmierassistenten entwickelt. Wo und in welchem Umfang er eingesetzt wird und wie jede Änderung geprüft wird, steht in [AI-DECLARATION.md](../../AI-DECLARATION.md) (Englisch).

## Lizenz

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon.
IP-zu-Land-Daten von [DB-IP](https://db-ip.com) (CC BY 4.0). Siehe [NOTICE](../../NOTICE).
