<div align="center">

[English](../../README.md) · [한국어](README_ko.md) · [简体中文](README_zh.md) · [日本語](README_ja.md) · **Русский** · [Français](README_fr.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Nederlands](README_nl.md)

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

Corvus — это бесплатный самостоятельно размещаемый **обратный прокси со встроенным файрволом веб-приложений (WAF)** с открытым исходным кодом (Apache-2.0). Он так же прост в запуске, как Nginx Proxy Manager: домены, проброс трафика и бесплатный SSL от Let's Encrypt настраиваются в веб-консоли в несколько кликов. Кроме того, он **наблюдает, защищает и контролирует** проходящий трафик: блокировка атак, включённая по умолчанию, автоматическая блокировка IP-адресов, ограничение частоты запросов, проверка ботов, мониторинг в реальном времени и очередь доступа на случай всплесков нагрузки. Один контейнер Docker, все функции бесплатны, трафик не отправляется в сторонние облака. См. также [сравнение](https://corvusgateway.org/docs/compare/) с Nginx Proxy Manager, Caddy, Traefik, BunkerWeb, SafeLine и другими.

<p align="center"><img src="../../assets/demo/corvus-demo.gif" alt="Corvus demo" width="900"></p>
<p align="center"><a href="https://youtu.be/wtd2yBssBUk"><img src="https://img.shields.io/badge/YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white" alt="YouTube"></a> <a href="https://youtu.be/wtd2yBssBUk"><b>Смотреть 2-минутное видео (на английском)</b></a></p>

- [Быстрая установка](#быстрая-установка)
- [Документация](https://corvusgateway.org/docs/)
- [Скриншоты](#скриншоты)

## Цель проекта

У небольших команд обычно получается так: обратный прокси для TLS, отдельный WAF, который никто никогда не настраивает, и полное непонимание происходящего в момент запуска продукта или атаки. Corvus объединяет всё это в одном решении с безопасными настройками по умолчанию: базовое обнаружение атак работает сразу после добавления хоста, без единого написанного правила, а все расширенные возможности остаются опциональными. Цель — шлюз, который можно установить за пять минут и которому по-прежнему можно доверять в тот день, когда трафик вырастет в десять раз.

Corvus — не форк Nginx Proxy Manager. Это новая реализация (плоскость данных на OpenResty, плоскость управления на Go, консоль на React), которая умеет **импортировать существующую конфигурацию NPM**.

## Возможности

**Прокси и TLS**
- Прокси-хосты с поддержкой wildcard, WebSocket и других upgrade-соединений (например, Headscale), HTTP/2, принудительного HTTPS и собственных фрагментов Nginx (в том числе для [gRPC-сервисов](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services))
- HTTP/3 (QUIC) для каждого прокси-хоста отдельно, по умолчанию выключен: нужен сертификат и опубликованный рядом с TCP 443 порт UDP 443 ([документация](https://corvusgateway.org/docs/proxy/http3/))
- Несколько бэкендов на прокси-хост: запросы распределяются по кругу (round-robin), сбойный бэкенд пропускается 30 секунд (пассивное переключение)
- Страницы без бэкенда: прокси-хост может отдавать страницу «скоро открытие», техработ или припаркованного домена (или свой HTML) с выбранным статусом, со всеми защитами; пути с отдельной переадресацией продолжают работать (например, `/api` во время техработ)
- Заметки к хостам и потокам, чтобы помнить, для чего каждый из них (с поиском)
- Проверка соединения: цель хоста проверяется со шлюза до сохранения (DNS, порт, файрвол, TLS), а в списке хостов видно, почему посетители получили 502/504
- HTTPS-бэкенды: сертификат бэкенда проверяется (по умолчанию включено для новых хостов), с возможностью указать имя сертификата и собственный доверенный CA
- Пользовательские пути: отдельный upstream для путей (например, `/api`) с защитой хоста
- Хосты перенаправления: отправка доменов на другой домен (301/302/303/307/308, по желанию с сохранением пути), с тем же TLS и той же защитой
- Бесплатные сертификаты Let's Encrypt (HTTP-01 или DNS-01 через Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP с сохраняемыми и повторно используемыми учётными данными провайдера) с автоматическим продлением, либо загрузка собственных (с заменой на месте при продлении)
- Потоки (streams): перенаправление TCP/UDP-портов (базы данных, SSH, MQTT, игровые серверы) на другой хост, для TCP — с необязательным завершением TLS и PROXY protocol (приём и отправка)
- Неизвестным именам хостов — на выбор страница 404, закрытие соединения или перенаправление
- Реальный IP клиента за Cloudflare, доверенными прокси или по PROXY protocol (FRP, HAProxy, балансировщики нагрузки); опциональная защита паролем для каждого хоста
- Наборы заголовков безопасности для каждого хоста (Базовые / Строгие: nosniff, политики frame и referrer, CSP в режиме только отчётов, флаги cookie HttpOnly/SameSite/Secure); то, что приложение уже отправляет само, никогда не перезаписывается
- Сжатие текстовых ответов через gzip (включено по умолчанию), а также Brotli и Zstandard, если их включить (`CORVUS_COMPRESSION`); лимит размера загрузки и тайм-аут апстрима для каждого хоста
- Каждое изменение проверяется командой `openresty -t`, применяется атомарно и может быть откачено
- Консоль сообщает о выходе новой версии Corvus и даёт ссылку на описание выпуска (можно отключить)

**Corvus Sentinel — модуль безопасности**
- Правила безопасности: сопоставление по IP, списку IP, стране, пути, строке запроса, методу, заголовку или списку User-Agent → блокировать, разрешить, записать в журнал или отправить на проверку, глобально или для отдельного хоста
- Списки IP и User-Agent, которые поддерживаются в актуальном состоянии по URL (например, выходные узлы Tor, списки вредоносных ботов; готовые наборы включены), обновляются в фоне и разворачиваются заново только при изменениях
- Большие блок-листы IP по URL с миллионами записей (например, общественные списки примерно из 4 миллионов адресов): объединяются в диапазоны адресов и хранятся в компактном файле, общем для всех рабочих процессов шлюза, поэтому памяти расходуется мало даже на небольших устройствах
- Проверка браузера без сторонних сервисов: доказательство работы (proof of work) на JavaScript с настраиваемой сложностью или лёгкая проверка cookie, с подписанным cookie-пропуском, привязанным к IP
- Режим «под атакой» для каждого хоста: проверка для каждого посетителя — включается вручную или автоматически, пока число запросов в секунду или доля заблокированных запросов превышает порог (с оповещениями при включении и выключении)
- Проверка тела запроса для JSON, форм и multipart (журналирование или блокировка)
- **Виртуальные патчи** для свежих CVE в один клик (React2Shell, wp2shell, PHP-CGI, Vite, n8n …)
- Управляемые обновления сигнатур, принимаемые только если они подписаны и новее текущих (без подмены и без отката версии)
- Автоматический бан IP-адресов повторных нарушителей с эскалацией и исключениями, бан действует и на потоках TCP/UDP; опционально — немедленный бан за плохое поведение (слишком много ответов 4xx для одного IP и сайта)
- Поведенческие сценарии: бан клиентов, которые запрашивают много несуществующих путей или ищут чувствительные файлы (`/.env`, `/.git/config` …); сценарии начинают работу в режиме симуляции, так что сначала видно, кто был бы забанен ([документация](https://corvusgateway.org/docs/security/behaviour/))
- Проверенные поисковые системы и сервисы мониторинга (Googlebot, Bingbot, UptimeRobot …) проходят режим «под атакой»; клиентов, которые лишь подделывают их User-Agent, можно записывать в журнал, проверять или блокировать ([документация](https://corvusgateway.org/docs/security/bots/))
- Исключения безопасности для ложных срабатываний: пропуск одного правила обнаружения, категории, проверки браузера или очереди доступа для выбранных хостов, путей или адресов, с причиной, сроком действия и записью в журнале аудита ([документация](https://corvusgateway.org/docs/security/exceptions/))
- Журнал запросов показывает, почему запрос был отклонён, предлагает самое узкое исключение, которое его пропустит, и заранее показывает, что это исключение изменило бы за последние 7 дней
- Ограничение частоты запросов с режимом пробного прогона (dry-run); блокировка путей эксплойтов из коробки
- Страница входа перед любым прокси-хостом: один общий PIN или пользователи в группах с необязательной двухэтапной проверкой ([документация](https://corvusgateway.org/docs/security/login-page/))

**Очередь доступа**
- Пропускает посетителей в пределах заданной ёмкости, а остальных справедливо ставит в очередь во время всплесков
- Скорость допуска, политика fail-open / fail-closed, актуальное число активных и ожидающих посетителей, экстренное снятие ограничений
- Страница ожидания локализована на 9 языков

**Мониторинг и оповещения**
- Запросы в секунду, коды статусов, задержки p50/p95/p99, разбивка по хостам и путям — в реальном времени
- Поиск по журналу запросов и экспорт в CSV/JSON, события безопасности, постоянная история со сроком хранения и ротацией журналов
- Источники трафика в журнале запросов без утечки секретов (только origin реферера и значения UTM) и экспорт в формате nginx combined для статистики посетителей в GoAccess
- Оповещения в Slack, Mattermost, Discord, Teams, Telegram или через подписанные webhook
- Prometheus `/metrics` и необязательный health-эндпоинт (`/healthz`, `/readyz`) для балансировщиков нагрузки, keepalived и проверок состояния контейнеров

**Администрирование**
- Роли, MFA (TOTP + коды восстановления), единый вход OIDC, API-токены, восстановление доступа администратора из командной строки (`reset-admin`)
- Белый список IP для консоли администратора, журнал аудита, история развёртываний
- По умолчанию SQLite или PostgreSQL; консоль администратора на 9 языках со светлой и тёмной темами

**Усиленная защита по умолчанию**
- Контейнеры без root-прав, с корневой файловой системой только для чтения и без Linux capabilities
- Redis защищён сгенерированным паролем и минимальным ACL
- OpenResty собирается из исходников с проверкой подписи
- Секреты можно хранить в файлах (секреты Docker или Kubernetes): URL базы данных, пароль Redis, учётные данные DNS, секреты SSO и оповещений
- Подписанные образы (GHCR и Docker Hub) с аттестацией происхождения SLSA Build Level 3, воспроизводимые сборки и подписанный архив исходного кода ([документация](https://corvusgateway.org/docs/reference/hardened/))

## Скриншоты

<p align="center">
  <img src="../../assets/screenshots/dashboard.png" alt="Панель мониторинга" width="900">
</p>

| Мониторинг трафика | Правила безопасности |
|:---:|:---:|
| <img src="../../assets/screenshots/traffic.png" alt="Мониторинг трафика"> | <img src="../../assets/screenshots/security-rules.png" alt="Правила безопасности"> |
| **Прокси-хост** | **Очереди доступа** |
| <img src="../../assets/screenshots/proxy-host.png" alt="Прокси-хост"> | <img src="../../assets/screenshots/access-queues.png" alt="Очереди доступа"> |

## Быстрая установка

1. [Установите Docker](https://docs.docker.com/engine/install/) вместе с плагином Compose.
2. Создайте файл `docker-compose.yml` следующего вида:

```yml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    restart: unless-stopped
    ports:
      - '80:80'
      - '443:443'
      - '9443:9443'
    volumes:
      - ./data:/data
```

Это вся установка: шлюз, консоль администратора и хранилище очереди доступа работают в одном
этом контейнере. Параметры описаны в [документации](https://corvusgateway.org/docs/).

3. Запустите стек командой

```bash
docker compose up -d
```

4. Прочитайте одноразовый токен настройки

```bash
docker compose logs corvus | grep setup_token
```

5. Войдите в консоль администратора по адресу `https://<your-server>:9443`, введите токен и создайте
   первого администратора. Пока вы не настроите собственный сертификат, консоль использует
   самоподписанный.

> [!TIP]
> Направьте DNS вашего домена на сервер, добавьте прокси-хост и запросите сертификат Let's Encrypt
> в той же форме.

### Обновление

```bash
docker compose pull
docker compose up -d
```

Настройки, сертификаты и история в `./data` сохраняются; изменения базы данных применяются
автоматически при запуске.

## Документация

Настройка, усиленная установка, целевые хосты, потоки, резервные копии, миграция с Nginx Proxy Manager,
правила безопасности, очередь доступа и решение проблем описаны в **[документации](https://corvusgateway.org/docs/)** (на английском и корейском).

Пошаговое руководство в виде книги (на корейском) есть на [WikiDocs](https://wikidocs.net/book/22096).

## Производительность

Измерено с помощью [workflow для бенчмарков](../benchmark.md) на размещённом в GitHub раннере `ubuntu-24.04`
(4 vCPU AMD EPYC 9V45): Corvus закреплён за **2 vCPU**, wrk и бэкенд — на двух других, 64 keep-alive
соединения, `GET /` с ответом в 3 байта.

| Сценарий | req/s | p50 | p99 | Память |
|---|---:|---:|---:|---:|
| nginx 1.28 как обратный прокси (база для сравнения) | 107,688 | 0.58 ms | 1.04 ms | 18 MB |
| Corvus, хост по умолчанию | 79,370 | 0.76 ms | 1.98 ms | 77 MB |
| Corvus, 30 правил + список из 1,000 CIDR + блокировка эксплойтов + заголовки + ограничение частоты | 55,304 | 1.09 ms | 2.93 ms | 81 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 63,506 | 0.95 ms | 2.19 ms | 85 MB |
| Corvus, HTTPS, новое TLS-рукопожатие на каждый запрос | 4,847 handshakes/s | 5.32 ms | 10.35 ms | 93 MB |
| Corvus, очередь доступа (допущенные посетители) | 56,695 | 1.09 ms | 2.17 ms | 90 MB |
| Corvus, правило проверки (посетители с пропуском) | 59,174 | 1.03 ms | 2.39 ms | 89 MB |
| Nginx Proxy Manager 2.17, хост по умолчанию | 14,364 | 2.53 ms | 93.82 ms | 132 MB |
| Nginx Proxy Manager 2.17, включён Block Common Exploits | 14,384 | 2.41 ms | 83.40 ms | 134 MB |

Nginx Proxy Manager 2.17, измеренный в том же прогоне на тех же 2 vCPU (тоже с 2 воркерами), открывает новое соединение с бэкендом на каждый запрос вместо пула keep-alive. Corvus обрабатывает примерно в 5,5 раза больше запросов с настройками по умолчанию и примерно в 3,9 раза больше со всеми защитами, при меньших задержках и меньшем расходе памяти.

На базовой обработке запроса Corvus достигает примерно трёх четвертей пропускной способности чистого nginx
(пулы keep-alive-соединений с upstream, журнал доступа отправляется пакетами по воркерам); полный набор
защиты — 30 правил со списком из 1,000 CIDR, блокировка эксплойтов, заголовки безопасности и ограничение
частоты — стоит сверх этого около 30 %. **Оговорка:** это общий CI-раннер,
генератор нагрузки работает на той же машине, а ответы крошечные — цифры консервативны и предназначены
для сравнения сценариев и версий, а не как гарантия пропускной способности. Память включает плоскость
управления и встроенный Valkey.

## Разработка

```bash
npm --prefix web ci && npm --prefix web run build      # интерфейс администратора → встраивается в бинарный файл Go
go test ./control/...                                   # модульные тесты
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # только консоль, без OpenResty
```

| Путь | Содержимое |
|---|---|
| `gateway/` | Плоскость данных: OpenResty + Lua (правила, проверка тела запроса, очередь доступа) |
| `control/` | Плоскость управления (Go): база настроек, генерация конфигурации, развёртывание/откат, API |
| `web/` | Консоль администратора (React + Vite + TypeScript) |
| `deploy/` | Dockerfile, проверенная сборка OpenResty, файлы Compose, интеграционные тесты |
| `tools/` | Инструменты нагрузочного тестирования и подписи пакетов правил |

Вопросы, сообщения об ошибках, идеи и вклад в проект: см. [куда обращаться](https://corvusgateway.org/docs/community/) и [руководство для участников](https://corvusgateway.org/docs/contributing/) (на английском).

## Безопасность

О найденных уязвимостях сообщайте в частном порядке — см. [SECURITY.md](../../SECURITY.md).

## Использование ИИ

Corvus разрабатывается с помощью ИИ-ассистента для программирования. Где и в какой мере он используется и как проверяется каждое изменение, описано в [AI-DECLARATION.md](../../AI-DECLARATION.md) (на английском).

## Лицензия

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon.
Данные соответствия IP-адресов странам предоставлены [DB-IP](https://db-ip.com) (CC BY 4.0). См. [NOTICE](../../NOTICE).
