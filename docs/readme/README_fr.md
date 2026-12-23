<div align="center">

[English](../../README.md) · [한국어](README_ko.md) · [简体中文](README_zh.md) · [日本語](README_ja.md) · [Русский](README_ru.md) · **Français** · [Deutsch](README_de.md) · [Español](README_es.md) · [Nederlands](README_nl.md)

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

Corvus est un **reverse proxy auto-hébergé avec pare-feu applicatif web (WAF) intégré**, gratuit et
open source (Apache-2.0). Il est aussi simple à exploiter que Nginx Proxy Manager (domaines,
redirection et SSL Let's Encrypt gratuit en quelques clics dans une console web) et il
**surveille, protège et contrôle** en plus le trafic qui le traverse : blocage des attaques activé
par défaut, bannissement automatique d'IP, limitation de débit, défi anti-bots, supervision en
direct et file d'accès pour absorber les pics de trafic. Un seul conteneur Docker, toutes les
fonctions gratuites, et aucun trafic n'est envoyé vers un cloud tiers.
[Comparaison](https://corvusgateway.org/docs/compare/) avec Nginx Proxy Manager, Caddy, Traefik,
BunkerWeb, SafeLine et d'autres.

<p align="center"><img src="../../assets/demo/corvus-demo.gif" alt="Corvus demo" width="900"></p>
<p align="center"><a href="https://youtu.be/wtd2yBssBUk"><img src="https://img.shields.io/badge/YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white" alt="YouTube"></a> <a href="https://youtu.be/wtd2yBssBUk"><b>Voir la vidéo de présentation de 2 minutes (en anglais)</b></a></p>

- [Installation rapide](#installation-rapide)
- [Documentation](https://corvusgateway.org/docs/)
- [Captures d'écran](#captures-décran)

## Objectif du projet

Les petites équipes finissent généralement avec un reverse proxy pour le TLS, un WAF distinct qu'elles
ne règlent jamais, et aucune idée de ce qui se passe quand un lancement ou une attaque survient.
Corvus réunit tout cela dans un seul composant avec des valeurs par défaut sûres : la détection
des attaques de base fonctionne dès qu'un hôte est ajouté, sans écrire la moindre règle, et chaque
option avancée reste facultative. L'objectif est une passerelle que l'on installe en cinq minutes et
à laquelle on peut encore faire confiance le jour où le trafic est multiplié par dix.

Corvus n'est pas un fork de Nginx Proxy Manager. C'est une nouvelle implémentation (plan de données
OpenResty, plan de contrôle en Go, console React) capable d'**importer une configuration NPM existante**.

## Fonctionnalités

**Proxy et TLS**
- Hôtes proxy avec jokers (wildcards), WebSocket et autres upgrades (p. ex. Headscale), HTTP/2, HTTPS forcé et extraits Nginx personnalisés (également pour les [services gRPC](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services))
- HTTP/3 (QUIC) par hôte proxy, désactivé par défaut : il faut un certificat et le port UDP 443 publié à côté du TCP 443 ([docs](https://corvusgateway.org/docs/proxy/http3/))
- Plusieurs backends par hôte proxy : requêtes réparties en round-robin, un backend en échec ignoré pendant 30 secondes (basculement passif)
- Pages sans backend : un hôte proxy peut servir une page « bientôt disponible », de maintenance ou de domaine parqué (ou votre propre HTML) avec le statut de votre choix, protections comprises ; les emplacements personnalisés continuent de transférer (p. ex. `/api` pendant la maintenance)
- Notes sur les hôtes et les streams, pour se souvenir à quoi sert chacun (avec recherche)
- Tester la connexion : vérifier la cible d’un hôte depuis la passerelle avant d’enregistrer (DNS, port, pare-feu, TLS), et voir dans la liste des hôtes pourquoi les visiteurs ont reçu une 502/504
- Backends HTTPS : le certificat du backend est vérifié (activé par défaut pour les nouveaux hôtes), avec un nom de certificat optionnel et votre propre AC de confiance
- Emplacements personnalisés : des chemins (ex. `/api`) vers leur propre upstream, avec les protections de l'hôte
- Hôtes de redirection : renvoyer des domaines vers un autre domaine (301/302/303/307/308, en conservant éventuellement le chemin), avec le même TLS et la même protection
- Certificats Let's Encrypt gratuits (HTTP-01, ou DNS-01 via Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP, avec des identifiants de fournisseur enregistrés et réutilisables) avec renouvellement automatique, ou import des vôtres (remplaçables sur place lors du renouvellement)
- Flux (streams) : rediriger des ports TCP/UDP (bases de données, SSH, MQTT, serveurs de jeu) vers un autre hôte, avec terminaison TLS et PROXY protocol (entrant et sortant) optionnels pour TCP
- Les noms d’hôte inconnus reçoivent au choix une page 404, une connexion fermée ou une redirection
- Véritable IP client derrière Cloudflare, des proxys de confiance ou via le PROXY protocol (FRP, HAProxy, répartiteurs de charge) ; protection par mot de passe optionnelle par hôte
- Préréglages d'en-têtes de sécurité par hôte (Basique / Strict : nosniff, politiques de frame et de referrer, CSP en mode rapport seul, attributs de cookie HttpOnly/SameSite/Secure), sans jamais écraser ce que l'application envoie déjà
- Compression des réponses texte avec gzip (activée par défaut), et avec Brotli et Zstandard si vous les activez (`CORVUS_COMPRESSION`) ; limite de taille d'envoi et délai d'attente de l'amont par hôte
- Chaque modification est validée avec `openresty -t`, appliquée de façon atomique et peut être annulée
- La console signale une nouvelle version de Corvus, avec un lien vers ses notes de version (désactivable)

**Corvus Sentinel — moteur de sécurité**
- Règles de sécurité : correspondance sur IP, liste d'IP, pays, chemin, requête, méthode, en-tête ou liste de User-Agent → bloquer, autoriser, journaliser ou soumettre à un défi, globalement ou par hôte
- Listes d'IP et de User-Agent tenues à jour depuis une URL (p. ex. nœuds de sortie Tor, listes de bots malveillants ; préréglages inclus), actualisées en arrière-plan et redéployées uniquement lorsqu'elles changent
- Grandes listes de blocage d'IP depuis une URL, avec des millions d'entrées (p. ex. listes communautaires d'environ 4 millions d'adresses) : fusionnées en plages d'adresses et conservées dans un fichier compact partagé par tous les workers de la passerelle, pour une mémoire réduite même sur de petits appareils
- Défi navigateur sans service tiers : une preuve de travail JavaScript (difficulté réglable) ou une simple vérification par cookie, avec un cookie de passage signé et lié à l'IP
- Mode « sous attaque » par hôte : chaque visiteur doit relever le défi — activé à la main, ou automatiquement tant que le nombre de requêtes par seconde ou la part de requêtes bloquées dépasse un seuil (avec des alertes à l'activation et à la désactivation)
- Inspection du corps des requêtes JSON, formulaire et multipart (journalisation ou blocage)
- **Correctifs virtuels** en un clic pour les CVE récentes (React2Shell, wp2shell, PHP-CGI, Vite, n8n …)
- Mises à jour de signatures gérées, acceptées uniquement si elles sont signées et plus récentes (pas de falsification, pas de rétrogradation)
- Bannissement automatique des IP récidivistes, avec escalade et exemptions, appliqué aussi aux flux TCP/UDP ; bannissement immédiat optionnel en cas de mauvais comportement (trop de réponses 4xx par IP et par site)
- Scénarios de comportement : bannir les clients qui demandent beaucoup de chemins inexistants ou cherchent des fichiers sensibles (`/.env`, `/.git/config` …) ; ils démarrent en simulation, pour voir d'abord qui serait banni ([docs](https://corvusgateway.org/docs/security/behaviour/))
- Les moteurs de recherche et services de surveillance vérifiés (Googlebot, Bingbot, UptimeRobot …) passent le mode « sous attaque » ; les clients qui se contentent d'emprunter leur User-Agent peuvent être journalisés, soumis au défi ou bloqués ([docs](https://corvusgateway.org/docs/security/bots/))
- Exceptions de sécurité pour les faux positifs : ignorer une seule détection, une catégorie, le défi ou la file d'accès pour des hôtes, chemins ou adresses choisis, avec un motif, une date d'expiration et une trace d'audit ([docs](https://corvusgateway.org/docs/security/exceptions/))
- Le journal des requêtes indique pourquoi une requête a été refusée, propose l'exception la plus étroite qui la laisserait passer et montre à l'avance ce que cette exception aurait changé sur les 7 derniers jours
- Limites de débit avec mode simulation (dry-run) ; blocage des chemins d'exploitation prêt à l'emploi
- Page de connexion devant n'importe quel hôte proxy : un code PIN partagé, ou des utilisateurs regroupés avec vérification en deux étapes en option ([docs](https://corvusgateway.org/docs/security/login-page/))

**File d'accès**
- Admettre les visiteurs jusqu'à une capacité donnée et mettre les autres en file d'attente équitablement lors des pics
- Débit d'admission, politique fail-open / fail-closed, compteurs actifs/en attente en direct, libération d'urgence
- Page d'attente localisée en 9 langues

**Supervision et alertes**
- Requêtes/s en direct, codes d'état, latence p50/p95/p99, détail par hôte et par chemin
- Recherche dans le journal des requêtes et export CSV/JSON, événements de sécurité, historique persistant avec rétention et rotation des journaux
- Provenance du trafic dans le journal des requêtes sans fuite de secrets (seulement l'origine du référent et les valeurs UTM) et export au format combined de nginx pour les statistiques de visite avec GoAccess
- Alertes vers Slack, Mattermost, Discord, Teams, Telegram ou webhooks signés
- `/metrics` Prometheus, et un point de contrôle de santé optionnel (`/healthz`, `/readyz`) pour les répartiteurs de charge, keepalived et les contrôles de santé des conteneurs

**Administration**
- Rôles, MFA (TOTP + codes de récupération), authentification unique OIDC, jetons d'API, récupération de l'administrateur en ligne de commande (`reset-admin`)
- Liste d'autorisation d'IP pour la console d'administration, journal d'audit, historique des déploiements
- SQLite par défaut ou PostgreSQL ; console d'administration en 9 langues avec thèmes clair et sombre

**Durci par défaut**
- Conteneurs non root avec système de fichiers racine en lecture seule et sans capacités Linux
- Redis protégé par un mot de passe généré et une ACL minimale
- OpenResty compilé à partir de sources dont la signature est vérifiée
- Les secrets peuvent rester dans des fichiers (secrets Docker ou Kubernetes) : URL de la base de données, mot de passe Redis, identifiants DNS, secrets SSO et d'alerte
- Images signées (GHCR et Docker Hub) avec provenance SLSA Build Level 3, builds reproductibles et archive des sources signée ([docs](https://corvusgateway.org/docs/reference/hardened/))

## Captures d'écran

<p align="center">
  <img src="../../assets/screenshots/dashboard.png" alt="Tableau de bord" width="900">
</p>

| Supervision du trafic | Règles de sécurité |
|:---:|:---:|
| <img src="../../assets/screenshots/traffic.png" alt="Supervision du trafic"> | <img src="../../assets/screenshots/security-rules.png" alt="Règles de sécurité"> |
| **Hôte proxy** | **Files d'accès** |
| <img src="../../assets/screenshots/proxy-host.png" alt="Hôte proxy"> | <img src="../../assets/screenshots/access-queues.png" alt="Files d'accès"> |

## Installation rapide

1. [Installez Docker](https://docs.docker.com/engine/install/) avec le plugin Compose.
2. Créez un fichier `docker-compose.yml` comme celui-ci :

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

C'est toute l'installation : la passerelle, la console d'administration et le stockage de la file
d'attente d'accès fonctionnent dans ce seul conteneur. Consultez la [documentation](https://corvusgateway.org/docs/)
pour les options.

3. Démarrez votre stack avec

```bash
docker compose up -d
```

4. Lisez le jeton de configuration à usage unique

```bash
docker compose logs corvus | grep setup_token
```

5. Connectez-vous à la console d'administration sur `https://<your-server>:9443`, saisissez le jeton et créez
   le premier administrateur. La console utilise un certificat auto-signé tant que vous n'avez pas configuré
   le vôtre.

> [!TIP]
> Faites pointer le DNS de votre domaine vers le serveur, ajoutez un hôte proxy et demandez un certificat
> Let's Encrypt dans le même formulaire.

### Mise à jour

```bash
docker compose pull
docker compose up -d
```

Les paramètres, certificats et l'historique dans `./data` sont conservés ; les modifications de la base
de données sont appliquées automatiquement au démarrage.

## Documentation

La configuration, l'installation renforcée, les hôtes de destination, les flux, les sauvegardes, la migration
depuis Nginx Proxy Manager, les règles de sécurité, la file d'attente d'accès et le dépannage sont décrits dans la
**[documentation](https://corvusgateway.org/docs/)** (en anglais et en coréen).

Un livre tutoriel pas à pas, en coréen, est disponible sur [WikiDocs](https://wikidocs.net/book/22096).

## Performances

Mesuré le 22 décembre 2026 avec le [workflow de benchmark](../benchmark.md) sur un runner `ubuntu-24.04`
hébergé par GitHub (4 vCPU Intel Xeon 6975P-C), commit `522c6ab` : chaque passerelle limitée à
**2 vCPU**, wrk et le backend sur les deux autres, 64 connexions keep-alive, 20 s par scénario, `GET /`
avec une réponse de 3 octets. Toutes les lignes proviennent d'une seule exécution.

| Scénario | req/s | p50 | p99 | Mémoire |
|---|---:|---:|---:|---:|
| nginx 1.28 en reverse proxy (référence) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus, hôte par défaut | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus, hôte par défaut, en-têtes et cookies d'un navigateur | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus, blocage des exploits activé (sans règles) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus, 30 règles + liste de 1 000 CIDR + blocage des exploits + en-têtes + limite de débit | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus, HTTPS, nouvelle poignée de main TLS à chaque requête | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus, file d'accès (visiteurs admis) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus, règle de défi (visiteurs munis d'un passe) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17, hôte par défaut | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits activé | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8, routeur par défaut | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8, middlewares de limite de débit + en-têtes (sans WAF) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8, HTTPS (ECDSA P-256), keep-alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8, HTTPS, nouvelle poignée de main TLS à chaque requête | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), détection seule | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), blocage | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + bouncer CrowdSec 1.2.5 + API locale, liste de décisions vide | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

Les lignes WAF comparent par rôle, pas par couverture de détection : l'OWASP CRS au niveau de paranoïa 1
couvre bien plus de classes d'attaques que les motifs d'exploits intégrés à Corvus et inspecte aussi les
réponses ; le bouncer CrowdSec ne vérifie que l'adresse du client. La ligne CrowdSec additionne les
conteneurs OpenResty et API locale. Traefik avec le plugin WAF Coraza ne figure pas dans le tableau :
avec 64 connexions, il a manqué de mémoire ([détails](../benchmark.md#how-the-waf-scenarios-are-set-up)).

Avec un hôte par défaut, Corvus atteint environ 55 % du débit de nginx seul. Avec les en-têtes et cookies
qu'envoie un navigateur, il atteint environ 36 % ; Corvus vérifie ses motifs d'exploits sur chaque valeur
d'en-tête et chaque cookie, et nginx n'a pas été mesuré avec ces en-têtes (les autres lignes n'envoient que
`Host`), donc l'écart avec nginx pour ces requêtes n'est pas mesuré. Le blocage des exploits seul
coûte quelques pour cent ; avec l'ensemble complet de protections (30 règles avec une liste de 1 000 CIDR,
blocage des exploits, en-têtes de sécurité et limite de débit), Corvus atteint environ 43 % de nginx.

Dans la même exécution, Nginx Proxy Manager a atteint environ 10 % de nginx (il ouvre une nouvelle
connexion vers le backend à chaque requête) et Traefik environ 20 % : avec les réglages par défaut,
Corvus a donc traité environ 5,5 fois plus de requêtes que Nginx Proxy Manager et environ 2,8 fois plus
que Traefik. Traefik a utilisé moins de mémoire (50 MB contre 94 MB). nginx avec ModSecurity et le CRS a
atteint environ 2 700 req/s, et Corvus avec le blocage des exploits environ 30 fois plus, avec une
détection bien plus restreinte. Le bouncer CrowdSec a traité environ 8 % de requêtes de plus que l'hôte
par défaut de Corvus, car il ne fait que consulter l'adresse du client.

**Mises en garde :** un seul type de runner GitHub, avec le générateur de charge sur la même machine et
des réponses minuscules ; les lignes mesurent donc le coût par requête, le cas le moins favorable pour
tout ce qui fait plus que nginx. Les rapports diffèrent sur d'autres CPU ; le débit de deux exécutions sur
le même modèle de CPU concordait à environ 2 % près. Les chiffres servent à comparer des scénarios et des
versions, pas à garantir une capacité. La mémoire inclut le plan de contrôle et le Valkey intégré de
Corvus. Méthode et résultats complets : [docs/benchmark.md](../benchmark.md).

## Développement

```bash
npm --prefix web ci && npm --prefix web run build      # admin UI → embedded into the Go binary
go test ./control/...                                   # unit tests
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # console only, no OpenResty
```

| Chemin | Contenu |
|---|---|
| `gateway/` | Plan de données : OpenResty + Lua (règles, inspection du corps, file d'accès) |
| `control/` | Plan de contrôle (Go) : base de paramètres, génération de configuration, déploiement/rollback, API |
| `web/` | Console d'administration (React + Vite + TypeScript) |
| `deploy/` | Dockerfile, build OpenResty vérifié, fichiers Compose, tests d'intégration |
| `tools/` | Outils de test de charge et de signature des lots de règles |

Questions, signalements de bugs, idées et contributions : voir [où s'adresser](https://corvusgateway.org/docs/community/) et le [guide du contributeur](https://corvusgateway.org/docs/contributing/) (en anglais).

## Sécurité

Merci de signaler les vulnérabilités de manière privée — voir [SECURITY.md](../../SECURITY.md).

## Utilisation de l'IA

Corvus est développé avec l'aide d'un assistant de programmation IA. Où et dans quelle mesure il est utilisé, et comment chaque modification est vérifiée, est décrit dans [AI-DECLARATION.md](../../AI-DECLARATION.md) (en anglais).

## Licence

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon.
Données IP-pays fournies par [DB-IP](https://db-ip.com) (CC BY 4.0). Voir [NOTICE](../../NOTICE).
