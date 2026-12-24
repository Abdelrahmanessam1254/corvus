---
description: "Corvus가 시작할 때 읽는 환경 변수입니다. docker-compose.yml의 environment:에 설정합니다."
---

# 환경 변수

Corvus는 콘솔에서 설정합니다. 시작하기 전에 알아야 하는 몇 가지 설정만 환경 변수로 지정합니다.
`docker-compose.yml`의 `environment:` 아래에 넣고 `docker compose up -d`를 실행하세요.

```yaml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    environment:
      CORVUS_ADMIN_HOSTS: corvus.example.com,203.0.113.10
      PUID: 1000
      PGID: 1000
```

| 변수 | 설명 |
|---|---|
| `CORVUS_ADMIN_HOSTS` | 관리 콘솔 인증서에 추가할 이름/IP. 예: `corvus.example.com,203.0.113.10`. 나중에 추가하면 다음 시작 때 자체 서명 인증서를 새 키로 다시 만듭니다. `/data/certs/default`에 직접 넣은 인증서는 그대로 둡니다. 항목은 `https://`, 포트, 경로 없는 이름이나 IP여야 하며, 그 밖의 항목은 로그에 경고를 남기고 인증서에서 제외됩니다 |
| `CORVUS_ADMIN_LISTEN` | 관리 콘솔과 API의 주소와 포트(기본값 `:9443`). 1.12.2부터는 `9443`처럼 포트만 써도 되며, 올바르지 않은 값이면 시작이 중단됩니다. 변경하면 `docker-compose.yml`의 `ports:` 매핑도 바꾸세요. 스트림은 이 포트를 사용할 수 없습니다 |
| `CORVUS_HEALTH_LISTEN` | keepalived, 로드 밸런서, 컨테이너 상태 검사용 health 리스너의 주소. 예: `127.0.0.1:9200`, `:9200`(기본값: 꺼짐). 로그인 없이 `GET`에 단어 하나로만 답합니다. `/healthz`는 Corvus가 동작하는 동안 `ok`를 돌려줍니다. `/readyz`는 `ready`를, 준비되지 않았으면 상태 코드 `503`과 함께 이유를 돌려줍니다. `starting`(시작하면서 설정을 아직 배포하는 중), `stopping`(종료하는 중), `gateway-down`(게이트웨이가 동작하지 않거나 응답하지 않음), `safe-mode`(게이트웨이가 [안전 설정](troubleshooting.md#gateway-stopped)으로 동작하여 사이트를 하나도 서비스하지 않음), `no-config`(아직 배포한 설정이 없음), `db-down`(데이터베이스가 응답하지 않음) 중 하나입니다. `CORVUS_GATEWAY=false`이면 데이터베이스만 봅니다. 포트는 `127.0.0.1`이나 신뢰하는 네트워크에만 공개하고 인터넷에는 열지 마세요. 스트림은 이 포트를 사용할 수 없습니다. 잘못된 값이나 Corvus가 이미 쓰는 포트(80, 443, 관리 포트, 9180, 9181, 내장 Valkey 포트 6379)를 지정하면 로그에 남기고 리스너를 켜지 않습니다. 이미지에 들어 있는 Docker 상태 검사는 바뀌지 않습니다. 예시는 [대기 Corvus](../guides/standby-pair.md#readiness)를 참고하세요 |
| `CORVUS_GATEWAY=false` | 게이트웨이(OpenResty)를 시작하지 않고 콘솔과 API만 실행합니다. 프록시 호스트, 스트림, 인증서를 편집할 수 있지만 아무 트래픽도 서비스하지 않습니다. 감독 프로세스, 내장 Valkey 접속 대기열 저장소, 시작 시 `gateway network` 로그, 내부 게이트웨이 키 생성, 차단 목록·이상 행동 히트·공격 받는 중 활성화·로그인 세션 버전 전송, 스트림 차단 스냅샷 기록, 게이트웨이·스트림 폴링(로그 드롭, 행동 시나리오, 스트림 차단)도 건너뜁니다. OpenResty 없이 개발할 때(`CONTRIBUTING.md` 참고)나 준비 상태가 데이터베이스에만 의존하는 노드(`CORVUS_HEALTH_LISTEN`)에 씁니다. 기본값: `true` |
| `CORVUS_ADMIN_CERT` | 컨테이너 안의 관리 TLS 인증서 PEM 경로(기본값 `/data/certs/default/fullchain.pem`). `CORVUS_ADMIN_KEY`와 함께 설정해야 합니다. 하나만 설정하면 시작 시 오류가 발생합니다. `CORVUS_ADMIN_TLS`가 켜져 있을 때만 사용하며 시작할 때 읽습니다 |
| `CORVUS_ADMIN_KEY` | 컨테이너 안의 관리 TLS 개인 키 PEM 경로(기본값 `/data/certs/default/privkey.pem`). `CORVUS_ADMIN_CERT`와 함께 설정해야 합니다. `CORVUS_ADMIN_TLS`가 켜져 있을 때만 사용하며 시작할 때 읽습니다 |
| `CORVUS_DB_URL` | SQLite 대신 PostgreSQL 사용. 예: `postgres://corvus:…@db:5432/corvus`. 데이터베이스가 다른 서버에 있다면 `?sslmode=verify-full`(사설 CA는 `sslrootcert=`도)을 붙여 연결을 암호화하고 서버 인증서를 확인하세요. `sslmode`가 없으면 드라이버는 서버가 지원할 때만 암호화하고 인증서를 확인하지 않습니다 |
| `CORVUS_REDIS_HOST` | 접속 대기열에 외부 Redis/Valkey를 사용합니다(여러 게이트웨이가 하나의 대기열을 공유할 때). 인증에는 `CORVUS_REDIS_USER` 및 `CORVUS_REDIS_PASSWORD`를 사용합니다. Redis 6.2 이상 또는 Valkey가 필요합니다. 기본값: 내장 저장소 |
| `CORVUS_REDIS_USER` | 외부 Redis/Valkey 인증에 사용되는 사용자 이름. 기본값: `corvus` |
| `CORVUS_REDIS_PORT` | 127.0.0.1에서 동작하는 내장 접속 대기열 저장소의 포트(기본값 `6379`). 올바르지 않은 값이면 시작이 중단됩니다. `network_mode: host`에서 호스트가 이미 6379를 쓰고 있다면 바꾸세요 |
| `CORVUS_REDIS_MAXMEMORY` | 내장 접속 대기열 저장소(Valkey)의 메모리 제한. 기본값: `256mb` |
| `CORVUS_REDIS_LUA_MODULE` | 내장 접속 대기열 저장소(Valkey)가 시작할 때 불러오는 Lua 엔진 모듈의 경로. 기본값: 이미지에 들어 있는 `/usr/lib/valkey/modules/lua.so`. 접속 대기열에 꼭 필요하므로 공식 이미지에서는 바꾸지 마세요. 파일이 있을 때만 불러오므로, 값을 비우거나 없는 경로를 넣으면 모듈 없이 시작합니다. Valkey에 Lua가 내장된 사용자 지정 이미지에서만 쓰세요. `CORVUS_REDIS_HOST`를 쓰면 사용되지 않습니다 |
| `CORVUS_GEOIP` | `off`로 설정하여 보안 규칙의 국가 조건에 사용되는 DB-IP Lite 국가 데이터베이스의 월별 다운로드를 비활성화합니다. 기본값: `on` |
| `CORVUS_GEOIP_URL` | 기본 월별 URL 대신 이 URL에서 DB-IP Lite 국가 CSV(`.csv.gz`)를 다운로드합니다. 미러 서버나 인터넷에 접속할 수 없는 설치 환경에서 유용합니다. 기본값: 월별 DB-IP Lite URL |
| `CORVUS_IMPORT_DIR` | [NPM 가져오기](../getting-started/migrate-npm.md)에 쓸, 읽기 전용 NPM 볼륨이 있는 디렉터리 |
| `CORVUS_RULES_URL` | 선택 사항. 서명된 관리형 규칙 번들의 URL |
| `CORVUS_SETUP_TOKEN` | 로그에서 무작위 값을 찾는 대신 일회용 [설정 토큰](../getting-started/install.md)을 직접 정합니다(12자 이상). 관리자가 아직 없을 때만 쓰입니다 |
| `CORVUS_DB_URL_FILE`, `CORVUS_REDIS_PASSWORD_FILE`, `CORVUS_SETUP_TOKEN_FILE` | 해당 값을 환경 변수 대신 파일에서 읽습니다. 예: `/run/secrets/corvus_db_url`의 [Docker secret](https://docs.docker.com/compose/how-tos/use-secrets/). 파일에는 값만 넣습니다. 자격 증명을 바꾸려면 파일을 교체하고 컨테이너를 다시 시작하세요. 변수와 `_FILE` 형태를 함께 설정하면 오류입니다 |
| `CORVUS_SECRETS_DIR` | 콘솔에서 파일 참조로 입력한 비밀 값이 있어야 하는 디렉터리(기본값 `/run/secrets`, Docker가 secret을 마운트하는 곳. Kubernetes에서는 Secret 볼륨을 그 아래에 마운트하거나 이 변수를 `mountPath`로 지정하세요). DNS 인증 정보, SSO 클라이언트 시크릿, 알림 채널의 비밀 값을 `file:/run/secrets/<이름>`으로 입력하면 쓸 때마다 그 파일을 읽으므로, 파일만 교체하면 재시작 없이 값이 바뀝니다. [파일에서 비밀 값 읽기](../proxy/certificates.md#secrets-from-a-file)를 참고하세요. 이 디렉터리 밖의 파일(심볼릭 링크를 거치더라도)과 Corvus 자체 `*_FILE` 설정의 파일은 거부합니다 |
| `CORVUS_CA_BUNDLE` | [HTTPS 백엔드 검증](../proxy/proxy-hosts.md#https-backends-certificate-verification)에 쓰는 공개 CA PEM 파일(기본값 `/etc/ssl/certs/ca-certificates.crt`). 호스트에 **신뢰할 CA 인증서**를 넣으면 그 호스트에서는 그것이 대신 쓰입니다 |
| `CORVUS_UPDATE_CHECK=false` | 새 릴리스 확인을 끕니다. 기본적으로 Corvus는 하루 두 번 GitHub에 최신 릴리스를 묻고(설치 정보는 보내지 않습니다), 새 버전이 있으면 콘솔 사이드바 아래에 릴리스 노트로 가는 **업데이트** 버튼을 보여 줍니다 |
| `CORVUS_ADMIN_TLS=false` | 관리 콘솔을 HTTPS 대신 일반 HTTP로 엽니다. 앞단의 리버스 프록시가 TLS를 처리할 때 씁니다. 설정된 `CORVUS_ADMIN_CERT`와 `CORVUS_ADMIN_KEY` 값은 무시되며 시작 시 경고가 기록됩니다. 이때 세션 쿠키의 *Secure* 표시는 신뢰하는 프록시(Corvus 프록시 호스트나 `CORVUS_ADMIN_TRUSTED_PROXIES`에 넣은 프록시)가 `X-Forwarded-Proto: https`를 보낼 때만 붙으므로, 9443 포트는 그 프록시나 신뢰하는 네트워크에서만 접근할 수 있게 하세요 |
| `CORVUS_ADMIN_TRUSTED_PROXIES` | 관리 콘솔 앞에 둔 리버스 프록시 중 `X-Forwarded-For`와 `X-Forwarded-Proto`를 믿을 주소. 예: `10.0.0.5,172.30.0.0/16`. Corvus 자체 프록시 호스트는 넣지 않아도 됩니다. 다른 사람이 접속해 올 수 없는 주소만 넣으세요 |
| `CORVUS_ADMIN_ALLOW_ANY=1` | 관리 콘솔 접근 허용 목록 때문에 접속이 막혔을 때 쓰는 복구 스위치. 다시 로그인할 수 있으면 제거하세요. 1.12.2부터는 `true`도 쓸 수 있고, 켜져 있는 동안 Corvus가 경고를 로그에 남기며, 불리언이 아닌 값은 로그에 남기고 허용 목록은 그대로 유지됩니다. 1.12.1까지는 `1`만 적용됩니다 |
| `CORVUS_RESOLVER` | 전달 대상 호스트 이름을 조회할 DNS 서버. 여러 서버는 공백으로 구분하며, IPv6 주소는 대괄호 없이 써도 됩니다(포트를 붙일 때는 `[2001:db8::1]:53`처럼 대괄호가 필요합니다). 값이 잘못되면 경고 로그를 남기고 기본값을 사용합니다. 기본값: Docker의 DNS, 호스트 네트워크에서는 `/etc/resolv.conf`의 첫 번째 `nameserver`. 시작 시 `gateway network` 로그에 사용 중인 DNS 서버가 표시됩니다. 선택 기능인 [확인된 봇의 역방향 DNS 확인](../security/bots.md#confirm-crawlers-with-reverse-dns)은 첫 번째 서버에 조회하며, 그 값이 IP 주소(포트 지정 가능)여야 합니다 |
| `CORVUS_ACME_RESOLVER` | *1.12.2부터.* DNS-01 인증서 확인(영역과 네임서버 찾기, TXT 레코드 대기) 때 Corvus가 질의할 DNS 서버. `CORVUS_RESOLVER`와 같은 방식으로 씁니다. 여러 서버는 공백으로 구분하고(예: `1.1.1.1 1.0.0.1`), 포트를 붙일 수 있으며 IPv6 주소는 대괄호 없이 써도 됩니다(포트를 붙일 때는 `[2001:db8::1]:53`처럼 대괄호가 필요합니다). 값이 잘못되면 경고 로그를 남기고 무시합니다. 기본값: 비어 있음(이때는 `/etc/resolv.conf`의 서버를 씁니다). 내부 DNS가 해당 영역의 사본을 따로 갖고 있을 때 설정하세요([문제 해결](troubleshooting.md#dns01-split-horizon) 참고). 시작할 때 한 번만 읽으며, 값이 설정되어 있으면 시작 로그에 사용 중인 서버가 표시됩니다 |
| `CORVUS_SCENARIO_DICT_MB` | [행동 시나리오](../security/behaviour.md#memory) 카운터에 쓰는 메모리(MB, 8–256, 기본값 `16`). 잘못된 값은 로그에 남기고 기본값을 씁니다. 메모리가 가득 차면 탐지를 놓칠 뿐입니다 |
| `CORVUS_LOOPBACK=container` | 전달 대상 `127.0.0.1`/`localhost`가 Docker 호스트 대신 컨테이너 자신을 가리키게 합니다 |
| `CORVUS_SUPERVISOR` | `auto`(기본값): Corvus가 컨테이너의 첫 프로세스(PID 1)이면 작은 감독 프로세스가 대신 실행되고 컨트롤 플레인을 자식으로 시작합니다. 컨트롤 플레인이 예기치 않게 멈추면(비정상 종료, 메모리 부족으로 커널이 종료) 게이트웨이는 메모리에 있는 차단 목록, 카운터, 로그인 세션을 그대로 유지한 채 계속 서비스하고, 컨트롤 플레인은 몇 초 안에 다시 시작해 게이트웨이를 이어받습니다. [컨트롤 플레인이 다시 시작되었습니다](troubleshooting.md#control-plane-restarted) 참고 · `on`: Corvus가 PID 1이 아닐 때도(예: `docker run --init`) 사용 · `off`: 감독 프로세스 없이 이전 버전처럼 컨트롤 플레인이 PID 1 |
| `CORVUS_IPV6` | `auto`(기본값): 시스템에 IPv6가 있으면 IPv6로도 수신 · `off`: IPv4만 · `on`: 항상 IPv6로 수신하고 전달 대상도 IPv6 주소로 조회 |
| `CORVUS_HTTP3` | `on`(기본값): [HTTP/3](../proxy/http3.md)를 켠 프록시 호스트를 QUIC으로도 제공 · `off`: 호스트 설정과 관계없이 어떤 호스트도 HTTP/3로 제공하지 않고, 게이트웨이가 HTTP/3용 UDP 소켓을 열지 않음 |
| `CORVUS_HTTP3_PORT` | 브라우저에 HTTP/3용으로 알려 주는 UDP 포트(`Alt-Svc`). 공유기나 NAT 포워딩을 거친 뒤 인터넷에서 클라이언트가 접속하는 포트를 적으며, Docker가 게시한 포트와 다를 수 있습니다. `8443:443/udp`로 게시하고 공유기가 UDP 443을 8443으로 넘겨 준다면 `443` 그대로 두세요. 기본값: `443` |
| `CORVUS_COMPRESSION` | 게이트웨이가 쓰는 응답 압축 방식. `gzip`, `br`(Brotli), `zstd`(Zstandard) 중에서 공백이나 쉼표로 구분해 적거나 `off`로 끕니다. 기본값: `gzip`(Brotli·Zstandard가 생기기 전 버전과 같음). Brotli와 Zstandard는 직접 켜야 합니다. 압축 중인 응답 하나가 보내는 동안 게이트웨이 메모리를 Brotli는 약 0.5 MB, Zstandard는 약 1 MB 차지하고(gzip은 약 0.2 MB), Zstandard는 `zstd;q=0`으로 거부한 클라이언트에게도 보내집니다. 클라이언트가 여러 방식을 받으면 `zstd`, `br`, `gzip` 순으로 고릅니다. 모르는 단어가 있으면 로그에 남기고 기본값을 씁니다 |
| `PUID` / `PGID` | 컨테이너를 실행하고 `./data`를 소유할 사용자와 그룹(기본값 `10001`). 예: NAS 사용자 |
| `CORVUS_ACME_DIRECTORY` | Let's Encrypt 대신 쓸 다른 CA의 ACME 디렉터리 URL. 예: 사설 step-ca `https://ca.internal/acme/acme/directory` |
| `CORVUS_ACME_DIRECTORY_SUFFIX` | 도메인이 모두 이 접미사로 끝나는 인증서에만 `CORVUS_ACME_DIRECTORY`를 사용합니다. 예: `.home.arpa`(맨 앞의 점까지 쓰세요). 나머지 인증서는 Let's Encrypt에서 발급됩니다. 기본값: 비어 있음(모든 인증서에 `CORVUS_ACME_DIRECTORY` 사용). `CORVUS_ACME_DIRECTORY`가 없으면 효과가 없습니다. [다른 ACME CA](../proxy/certificates.md#another-acme-ca)를 참고하세요 |
| `LEGO_CA_CERTIFICATES` | ACME 클라이언트가 신뢰할 사설 CA의 PEM 파일(컨테이너에 마운트). 예: `/data/ca.pem`. 설정하면 시스템 CA는 신뢰하지 않고 이 CA만 신뢰합니다 |
| `LEGO_CA_SYSTEM_CERT_POOL` | `true`로 설정하면 `LEGO_CA_CERTIFICATES`와 함께 시스템 CA도 신뢰합니다. 일부 인증서를 계속 Let's Encrypt에서 발급할 때(`CORVUS_ACME_DIRECTORY_SUFFIX`) 필요합니다 |

`CORVUS_GATEWAY`, `CORVUS_UPDATE_CHECK`, `CORVUS_ADMIN_TLS`는 `true`/`false`(또는 `1`/`0`)를 사용하며, 그 밖의 값은 무시되고 시작 시 로그에 경고가 남습니다. `CORVUS_GEOIP`, `CORVUS_SUPERVISOR`, `CORVUS_IPV6`, `CORVUS_HTTP3`, `CORVUS_COMPRESSION`은 각 행에 적힌 단어를, `CORVUS_LOOPBACK`은 `host`(기본값) 또는 `container`(소문자 그대로)를 사용하며, 그 밖의 값은 무시되고 시작 시 로그에 경고가 남습니다.

이미지의 Docker 상태 검사는 게이트웨이에 묻습니다. 게이트웨이 없이 동작하는 노드(`CORVUS_GATEWAY=false`)에서는
`CORVUS_HEALTH_LISTEN`을 설정하고 상태 검사가 health 리스너를 보게 바꾸세요.

```yaml
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:9200/healthz"]
```

## 데이터 디렉터리

| `./data` 안의 경로 | 내용 |
|---|---|
| `corvus.db` | 설정 데이터베이스(SQLite) |
| `secrets/` | 암호화 키. **반드시 백업하세요** |
| `certs/` | 인증서 |
| `nginx/` | 생성된 설정 버전 |
| `history/` | 트래픽 기록과 요청 로그 |
| `geoip/` | DB-IP Lite 국가 데이터베이스(월별 다운로드, 업데이트를 비활성화하려면 `CORVUS_GEOIP=off`로 설정) |

컨테이너는 권한 없는 사용자 `10001`(또는 `PUID`)로 실행되며, 처음 시작할 때 `./data`의 소유권을
가져옵니다.
