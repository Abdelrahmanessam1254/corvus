<div align="center">

[English](../../README.md) · [한국어](README_ko.md) · [简体中文](README_zh.md) · [日本語](README_ja.md) · [Русский](README_ru.md) · [Français](README_fr.md) · [Deutsch](README_de.md) · **Español** · [Nederlands](README_nl.md)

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

Corvus es un **proxy inverso autoalojado con cortafuegos de aplicaciones web (WAF) integrado**,
gratuito y de código abierto (Apache-2.0). Es tan fácil de usar como Nginx Proxy Manager
(dominios, reenvío y SSL gratuito de Let's Encrypt en unos pocos clics desde una consola web) y
además **vigila, protege y controla** el tráfico que lo atraviesa: bloqueo de ataques activado por
defecto, bloqueo automático de IP, limitación de tasa, desafío anti-bots, monitorización en vivo
y una cola de acceso para los picos de tráfico. Un solo contenedor Docker, todas las funciones
gratuitas, y ningún tráfico se envía a una nube de terceros.
[Comparación](https://corvusgateway.org/docs/compare/) con Nginx Proxy Manager, Caddy, Traefik,
BunkerWeb, SafeLine y otros.

<p align="center"><img src="../../assets/demo/corvus-demo.gif" alt="Corvus demo" width="900"></p>
<p align="center"><a href="https://youtu.be/wtd2yBssBUk"><img src="https://img.shields.io/badge/YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white" alt="YouTube"></a> <a href="https://youtu.be/wtd2yBssBUk"><b>Ver el vídeo de presentación de 2 minutos (en inglés)</b></a></p>

- [Instalación rápida](#instalación-rápida)
- [Documentación](https://corvusgateway.org/docs/)
- [Capturas de pantalla](#capturas-de-pantalla)

## Objetivo del proyecto

Los equipos pequeños suelen acabar con un proxy inverso para TLS, un WAF aparte que nunca ajustan y
ninguna idea de lo que ocurre cuando llega un lanzamiento o un ataque. Corvus lo reúne todo en una
sola pieza con valores predeterminados seguros: la detección básica de ataques funciona en cuanto
se añade un host, sin escribir una sola regla, y cada opción avanzada sigue siendo opcional. El
objetivo es un gateway que se instala en cinco minutos y en el que aún se puede confiar el día en
que el tráfico se multiplique por diez.

Corvus no es un fork de Nginx Proxy Manager. Es una implementación nueva (plano de datos con
OpenResty, plano de control en Go, consola en React) que puede **importar una configuración de NPM existente**.

## Características

**Proxy y TLS**
- Hosts proxy con comodines, WebSocket y otros upgrades (p. ej. Headscale), HTTP/2, HTTPS forzado y fragmentos de Nginx personalizados (también para [servicios gRPC](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services))
- HTTP/3 (QUIC) por host proxy, desactivado por defecto: necesita un certificado y el puerto UDP 443 publicado junto al TCP 443 ([docs](https://corvusgateway.org/docs/proxy/http3/))
- Varios backends por host proxy: peticiones repartidas en round-robin y un backend que falla se omite durante 30 segundos (failover pasivo)
- Páginas sin backend: un host proxy puede servir una página de «próximamente», de mantenimiento o de dominio aparcado (o su propio HTML) con el estado que elija, con todas las protecciones; las ubicaciones personalizadas siguen reenviando (p. ej. `/api` durante el mantenimiento)
- Notas en hosts y streams para recordar para qué sirve cada uno (con búsqueda)
- Comprobar conexión: probar el destino de un host desde el gateway antes de guardar (DNS, puerto, firewall, TLS), y ver en la lista de hosts por qué los visitantes recibieron un 502/504
- Backends HTTPS: se verifica el certificado del backend (activado por defecto en los hosts nuevos), con un nombre de certificado opcional y su propia CA de confianza
- Ubicaciones personalizadas: rutas (p. ej. `/api`) hacia su propio upstream, con las protecciones del host
- Hosts de redirección: envíe dominios a otro dominio (301/302/303/307/308, conservando opcionalmente la ruta), con el mismo TLS y la misma protección
- Certificados gratuitos de Let's Encrypt (HTTP-01 o DNS-01 mediante Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP, con credenciales del proveedor guardadas y reutilizables) con renovación automática, o suba los suyos (y reemplácelos en su sitio al renovarlos)
- Streams: reenvíe puertos TCP/UDP (bases de datos, SSH, MQTT, servidores de juegos) a otro host, con terminación TLS y PROXY protocol (entrante y saliente) opcionales para TCP
- Los nombres de host desconocidos reciben, a su elección, una página 404, el cierre de la conexión o una redirección
- IP real del cliente detrás de Cloudflare, de proxies de confianza o mediante PROXY protocol (FRP, HAProxy, balanceadores de carga); protección opcional con contraseña por host
- Ajustes predefinidos de cabeceras de seguridad por host (Básico / Estricto: nosniff, políticas de frame y de referrer, CSP en modo solo informe, atributos de cookie HttpOnly/SameSite/Secure), sin sobrescribir nunca lo que la aplicación ya envía
- Compresión de las respuestas de texto con gzip (activada por defecto), y con Brotli y Zstandard si se activan (`CORVUS_COMPRESSION`); límite de tamaño de subida y tiempo de espera del upstream por host
- Cada cambio se valida con `openresty -t`, se aplica de forma atómica y se puede revertir
- La consola avisa cuando sale una nueva versión de Corvus, con enlace a sus notas (se puede desactivar)

**Corvus Sentinel — motor de seguridad**
- Reglas de seguridad: coincidencia por IP, lista de IP, país, ruta, query, método, cabecera o lista de User-Agent → bloquear, permitir, registrar o desafiar, de forma global o por host
- Listas de IP y de User-Agent mantenidas al día desde una URL (p. ej. nodos de salida de Tor, listas de bots maliciosos; ajustes predefinidos incluidos), actualizadas en segundo plano y redesplegadas solo cuando cambian
- Grandes listas de bloqueo de IP desde una URL, con millones de entradas (p. ej. listas comunitarias de ~4 millones de direcciones): fusionadas en rangos de direcciones y guardadas en un archivo compacto que comparten todos los workers del gateway, así el consumo de memoria sigue siendo bajo incluso en equipos pequeños
- Desafío del navegador sin servicios de terceros: una prueba de trabajo en JavaScript (dificultad ajustable) o una comprobación ligera por cookie, con una cookie de paso firmada y vinculada a la IP
- Modo «bajo ataque» por host: desafía a todos los visitantes; se activa a mano o automáticamente mientras las solicitudes por segundo o la proporción de solicitudes bloqueadas superan un umbral (con alertas al activarse y desactivarse)
- Inspección del cuerpo de las solicitudes JSON, de formulario y multipart (registrar o bloquear)
- **Parches virtuales** con un clic para CVE recientes (React2Shell, wp2shell, PHP-CGI, Vite, n8n …)
- Actualizaciones de firmas gestionadas, aceptadas solo si están firmadas y son más recientes (sin manipulación ni degradación)
- Bloqueo automático de IP reincidentes, con escalado y exenciones, aplicado también en los streams TCP/UDP; bloqueo inmediato opcional por mal comportamiento (demasiadas respuestas 4xx por IP y sitio)
- Escenarios de comportamiento: bloquean a los clientes que piden muchas rutas inexistentes o buscan archivos sensibles (`/.env`, `/.git/config` …); empiezan en modo simulación, así que primero se ve a quién se bloquearía ([docs](https://corvusgateway.org/docs/security/behaviour/))
- Los buscadores y servicios de monitorización verificados (Googlebot, Bingbot, UptimeRobot …) pasan el modo «bajo ataque»; los clientes que solo copian su User-Agent se pueden registrar, desafiar o bloquear ([docs](https://corvusgateway.org/docs/security/bots/))
- Excepciones de seguridad para falsos positivos: omiten una sola detección, una categoría, el desafío o la cola de acceso para los hosts, rutas o direcciones elegidos, con un motivo, una caducidad y un registro de auditoría ([docs](https://corvusgateway.org/docs/security/exceptions/))
- El registro de solicitudes explica por qué se rechazó una solicitud, sugiere la excepción más acotada que la dejaría pasar y muestra de antemano qué habría cambiado esa excepción en los últimos 7 días
- Límites de tasa con modo de simulación (dry-run); bloqueo de rutas de exploits listo para usar
- Página de inicio de sesión delante de cualquier host proxy: un PIN compartido, o usuarios en grupos con verificación en dos pasos opcional ([docs](https://corvusgateway.org/docs/security/login-page/))

**Cola de acceso**
- Admite visitantes hasta una capacidad determinada y pone en cola al resto de forma equitativa durante los picos
- Tasa de admisión, política fail-open / fail-closed, contadores en vivo de activos/en espera, liberación de emergencia
- Página de espera localizada en 9 idiomas

**Monitorización y alertas**
- Solicitudes/s en vivo, códigos de estado, latencia p50/p95/p99, desglose por host y por ruta
- Búsqueda en el registro de solicitudes y exportación a CSV/JSON, eventos de seguridad, historial persistente con retención y rotación de registros
- Origen del tráfico en el registro de solicitudes sin filtrar secretos (solo el origen del referente y los valores UTM) y exportación en formato combined de nginx para estadísticas de visitantes con GoAccess
- Alertas a Slack, Mattermost, Discord, Teams, Telegram o webhooks firmados
- `/metrics` de Prometheus, y un endpoint de salud opcional (`/healthz`, `/readyz`) para balanceadores de carga, keepalived y comprobaciones de salud de contenedores

**Administración**
- Roles, MFA (TOTP + códigos de recuperación), inicio de sesión único con OIDC, tokens de API, recuperación del administrador desde la línea de comandos (`reset-admin`)
- Lista de IP permitidas para la consola de administración, registro de auditoría, historial de despliegues
- SQLite por defecto o PostgreSQL; consola de administración en 9 idiomas con temas claro y oscuro

**Reforzado por defecto**
- Contenedores sin root, con sistema de archivos raíz de solo lectura y sin capacidades de Linux
- Redis protegido con una contraseña generada y una ACL mínima
- OpenResty compilado a partir de fuentes con firma verificada
- Los secretos pueden quedarse en archivos (secretos de Docker o Kubernetes): URL de la base de datos, contraseña de Redis, credenciales DNS, secretos de SSO y de alertas
- Imágenes firmadas (GHCR y Docker Hub) con procedencia SLSA Build Level 3, compilaciones reproducibles y un archivo de código fuente firmado ([docs](https://corvusgateway.org/docs/reference/hardened/))

## Capturas de pantalla

<p align="center">
  <img src="../../assets/screenshots/dashboard.png" alt="Panel" width="900">
</p>

| Monitor de tráfico | Reglas de seguridad |
|:---:|:---:|
| <img src="../../assets/screenshots/traffic.png" alt="Monitor de tráfico"> | <img src="../../assets/screenshots/security-rules.png" alt="Reglas de seguridad"> |
| **Host proxy** | **Colas de acceso** |
| <img src="../../assets/screenshots/proxy-host.png" alt="Host proxy"> | <img src="../../assets/screenshots/access-queues.png" alt="Colas de acceso"> |

## Instalación rápida

1. [Instale Docker](https://docs.docker.com/engine/install/) con el plugin Compose.
2. Cree un archivo `docker-compose.yml` como este:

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

Esta es toda la instalación: la pasarela, la consola de administración y el almacén de la cola de acceso se
ejecutan en este único contenedor. Consulte la [documentación](https://corvusgateway.org/docs/) para ver las opciones.

3. Levante su stack ejecutando

```bash
docker compose up -d
```

4. Lea el token de configuración de un solo uso

```bash
docker compose logs corvus | grep setup_token
```

5. Inicie sesión en la consola de administración en `https://<your-server>:9443`, introduzca el token y cree el
   primer administrador. La consola usa un certificado autofirmado hasta que configure el suyo.

> [!TIP]
> Apunte el DNS de su dominio al servidor, añada un host proxy y solicite un certificado de Let's Encrypt en
> el mismo formulario.

### Actualización

```bash
docker compose pull
docker compose up -d
```

Los ajustes, certificados e historial de `./data` se conservan; los cambios en la base de datos se aplican
automáticamente al iniciar.

## Documentación

La configuración, la instalación reforzada, los hosts de destino, los streams, las copias de seguridad, la migración
desde Nginx Proxy Manager, las reglas de seguridad, la cola de acceso y la solución de problemas se describen en la
**[documentación](https://corvusgateway.org/docs/)** (en inglés y coreano).

Hay un libro tutorial paso a paso, en coreano, en [WikiDocs](https://wikidocs.net/book/22096).

## Rendimiento

Medido el 22 de diciembre de 2026 con el [flujo de trabajo de benchmark](../benchmark.md) en un runner
`ubuntu-24.04` alojado por GitHub (4 vCPU Intel Xeon 6975P-C), commit `522c6ab`: cada gateway fijado a
**2 vCPU**, wrk y el backend en las otras dos, 64 conexiones keep-alive, 20 s por escenario, `GET /` con
una respuesta de 3 bytes. Todas las filas proceden de una sola ejecución.

| Escenario | req/s | p50 | p99 | Memoria |
|---|---:|---:|---:|---:|
| nginx 1.28 como proxy inverso (referencia) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus, host predeterminado | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus, host predeterminado, cabeceras y cookies de un navegador | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus, bloqueo de exploits activado (sin reglas) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus, 30 reglas + lista de 1000 CIDR + bloqueo de exploits + cabeceras + límite de tasa | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus, HTTPS, nuevo handshake TLS en cada solicitud | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus, cola de acceso (visitantes admitidos) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus, regla de desafío (visitantes con pase) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17, host predeterminado | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits activado | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8, router predeterminado | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8, middlewares de límite de tasa + cabeceras (sin WAF) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8, HTTPS (ECDSA P-256), keep-alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8, HTTPS, nuevo handshake TLS en cada solicitud | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), solo detección | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0 (PL1), bloqueo | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + bouncer de CrowdSec 1.2.5 + API local, lista de decisiones vacía | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

Las filas de WAF comparan por función, no por cobertura de detección: el OWASP CRS en el nivel de
paranoia 1 cubre muchas más clases de ataque que los patrones de exploits integrados en Corvus y también
inspecciona las respuestas; el bouncer de CrowdSec solo comprueba la dirección del cliente. La fila de
CrowdSec suma los contenedores de OpenResty y de la API local. Traefik con el plugin WAF Coraza no está en
la tabla: con 64 conexiones se quedó sin memoria ([detalles](../benchmark.md#how-the-waf-scenarios-are-set-up)).

Con un host predeterminado, Corvus alcanza alrededor del 55 % del rendimiento de nginx sin más. Con las
cabeceras y cookies que envía un navegador alcanza alrededor del 36 %; Corvus comprueba sus patrones de
exploits en cada valor de cabecera y cada cookie, y nginx no se midió con estas cabeceras (las demás filas
solo envían `Host`), así que la diferencia con nginx para esas peticiones no está medida. El bloqueo de
exploits por sí solo cuesta unos pocos puntos porcentuales; con el conjunto completo de protección (30
reglas con una lista de 1000 CIDR, bloqueo de exploits, cabeceras de seguridad y límite de tasa) Corvus
queda en alrededor del 43 % de nginx.

En la misma ejecución, Nginx Proxy Manager alcanzó alrededor del 10 % de nginx (abre una conexión nueva
con el backend en cada petición) y Traefik alrededor del 20 %, así que con la configuración predeterminada
Corvus atendió unas 5,5 veces más peticiones que Nginx Proxy Manager y unas 2,8 veces más que Traefik.
Traefik usó menos memoria (50 MB frente a 94 MB). nginx con ModSecurity y el CRS alcanzó unas 2700 req/s,
y Corvus con el bloqueo de exploits unas 30 veces más, con una detección mucho más limitada. El bouncer de
CrowdSec atendió alrededor de un 8 % más que el host predeterminado de Corvus, porque solo consulta la
dirección del cliente.

**Advertencias:** un único tipo de runner de GitHub, con el generador de carga en la misma máquina y
respuestas diminutas, de modo que las filas miden el coste por solicitud, el caso menos favorable para
cualquier cosa que haga más que nginx. Las proporciones cambian en otras CPU; el rendimiento de dos
ejecuciones en el mismo modelo de CPU coincidió con una diferencia de alrededor del 2 %. Las cifras sirven
para comparar escenarios y versiones, no como garantía de capacidad. La memoria incluye el plano de
control y el Valkey integrado de Corvus. Método y resultados completos:
[docs/benchmark.md](../benchmark.md).

## Desarrollo

```bash
npm --prefix web ci && npm --prefix web run build      # admin UI → embedded into the Go binary
go test ./control/...                                   # unit tests
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # console only, no OpenResty
```

| Ruta | Contenido |
|---|---|
| `gateway/` | Plano de datos: OpenResty + Lua (reglas, inspección del cuerpo, cola de acceso) |
| `control/` | Plano de control (Go): base de datos de ajustes, generación de configuración, despliegue/rollback, API |
| `web/` | Consola de administración (React + Vite + TypeScript) |
| `deploy/` | Dockerfile, compilación verificada de OpenResty, archivos Compose, pruebas de integración |
| `tools/` | Herramientas de pruebas de carga y de firma de paquetes de reglas |

Preguntas, informes de errores, ideas y contribuciones: consulte [dónde acudir](https://corvusgateway.org/docs/community/) y la [guía para colaboradores](https://corvusgateway.org/docs/contributing/) (en inglés).

## Seguridad

Informe de las vulnerabilidades de forma privada — consulte [SECURITY.md](../../SECURITY.md).

## Uso de IA

Corvus se desarrolla con la ayuda de un asistente de programación con IA. Dónde y en qué medida se usa, y cómo se verifica cada cambio, se describe en [AI-DECLARATION.md](../../AI-DECLARATION.md) (en inglés).

## Licencia

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon.
Datos de IP a país de [DB-IP](https://db-ip.com) (CC BY 4.0). Consulte [NOTICE](../../NOTICE).
