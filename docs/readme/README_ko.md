<div align="center">

[English](../../README.md) · **한국어** · [简体中文](README_zh.md) · [日本語](README_ja.md) · [Русский](README_ru.md) · [Français](README_fr.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Nederlands](README_nl.md)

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
<a href="https://corvusgateway.org/ko/docs/reference/hardened/"><img src="https://slsa.dev/images/gh-badge-level3.svg" alt="SLSA Build Level 3"></a>
<a href="https://deepwiki.com/corvus-gateway/corvus"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
<a href="https://www.bestpractices.dev/projects/16315/baseline-1"><img src="https://www.bestpractices.dev/projects/16315/baseline" alt="OpenSSF Baseline"></a>

</div>

Corvus는 **웹 방화벽(WAF)을 내장한** 무료 오픈소스(Apache-2.0) 셀프 호스팅 **리버스 프록시**입니다.
Nginx Proxy Manager만큼 운영이 쉬워서 웹 콘솔에서 도메인, 포워딩, 무료 Let's Encrypt SSL을 몇 번의
클릭으로 설정할 수 있으며, 여기에 더해 통과하는 트래픽을 **감시하고, 보호하고, 제어**합니다. 기본으로
켜진 공격 차단, 자동 IP 차단, 속도 제한(Rate Limit), 봇 확인, 실시간 모니터링, 트래픽 급증에 대비한
접속 대기열까지 제공합니다. Docker 컨테이너 하나로 동작하고 모든 기능이 무료이며, 트래픽이 외부
클라우드로 전송되지 않습니다. Nginx Proxy Manager, Caddy, Traefik, BunkerWeb, SafeLine 등과의
[비교](https://corvusgateway.org/ko/docs/compare/)도 참고하세요.

<p align="center"><img src="../../assets/demo/corvus-demo-ko.gif" alt="Corvus demo" width="900"></p>
<p align="center"><a href="https://youtu.be/wtd2yBssBUk"><img src="https://img.shields.io/badge/YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white" alt="YouTube"></a> <a href="https://youtu.be/wtd2yBssBUk"><b>2분 소개 영상 보기 (영어)</b></a></p>

- [빠른 설정](#빠른-설정)
- [문서](https://corvusgateway.org/ko/docs/)
- [스크린샷](#스크린샷)

## 프로젝트 목표

작은 팀은 대개 TLS용 리버스 프록시 하나, 제대로 튜닝해 본 적 없는 별도의 WAF 하나를 두고, 서비스
오픈이나 공격이 닥쳤을 때 무슨 일이 벌어지는지는 알지 못한 채 지냅니다. Corvus는 이 모든 것을
안전한 기본값과 함께 하나의 상자에 담았습니다. 호스트를 추가하는 순간 규칙을 한 줄도 쓰지 않아도
기본적인 공격 탐지가 동작하고, 고급 옵션은 모두 선택 사항으로 남아 있습니다. 5분 만에 설치할 수
있고, 트래픽이 열 배로 늘어나는 날에도 믿고 맡길 수 있는 게이트웨이를 목표로 합니다.

Corvus는 Nginx Proxy Manager의 포크가 아닙니다. 기존 NPM 설정을 **가져올 수 있는** 새로운
구현체(OpenResty 데이터 플레인, Go 컨트롤 플레인, React 콘솔)입니다.

## 주요 기능

**프록시 및 TLS**
- 와일드카드, WebSocket 등 업그레이드 연결(예: Headscale), HTTP/2, HTTPS 강제 전환, 사용자 정의 Nginx 스니펫을 지원하는 프록시 호스트([gRPC 서비스](https://corvusgateway.org/ko/docs/proxy/proxy-hosts/#grpc-services)에도 사용 가능)
- 프록시 호스트별 HTTP/3(QUIC), 기본값은 꺼짐: 인증서가 필요하고 TCP 443과 함께 UDP 443을 게시해야 합니다 ([문서](https://corvusgateway.org/ko/docs/proxy/http3/))
- 프록시 호스트마다 여러 백엔드: 요청을 라운드 로빈으로 나누고, 실패한 백엔드는 30초 동안 건너뜀(수동 장애 조치)
- 백엔드 없는 페이지: 프록시 호스트가 준비 중·점검 중·주차된 도메인 페이지(또는 직접 작성한 HTML)를 원하는 상태 코드로 응답하며 보호 기능은 그대로 적용, 사용자 지정 위치는 계속 전달(예: 점검 중에도 `/api`는 전달)
- 호스트와 스트림마다 용도를 적어 두는 메모(검색 가능)
- 연결 확인: 저장하기 전에 게이트웨이에서 전달 대상에 접속해 봅니다(DNS, 포트, 방화벽, TLS). 방문자가 502/504를 받은 이유도 호스트 목록에 표시됩니다
- HTTPS 백엔드: 백엔드의 인증서를 검증합니다(새 호스트는 기본으로 켜짐). 인증서 이름과 직접 신뢰하는 CA도 선택적으로 지정할 수 있습니다
- 사용자 지정 위치: 경로(예: `/api`)별로 다른 업스트림으로 전달하며 호스트의 보호가 그대로 적용됩니다
- 리디렉션 호스트: 도메인을 다른 도메인으로 보냅니다(301/302/303/307/308, 경로 유지 선택). TLS와 보호 기능도 똑같이 적용됩니다
- 자동 갱신되는 무료 Let's Encrypt 인증서(HTTP-01, 또는 DNS-01: Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP, DNS 인증 정보는 한 번 저장해 다시 사용) 또는 직접 업로드한 인증서(갱신 시 그 자리에서 교체 가능)
- 스트림: TCP/UDP 포트(데이터베이스, SSH, MQTT, 게임 서버)를 다른 호스트로 전달하고, TCP는 TLS 종료와 PROXY protocol(받기·보내기)도 선택할 수 있습니다
- 등록되지 않은 호스트 이름에 404 페이지, 연결 끊기, 리디렉션 중 원하는 방식으로 응답
- Cloudflare, 신뢰할 수 있는 프록시, PROXY protocol(FRP, HAProxy, 로드 밸런서) 뒤에서도 실제 클라이언트 IP 확인, 호스트별 비밀번호 보호(선택)
- 호스트별 보안 헤더 프리셋(기본 / 엄격: nosniff, 프레임 및 리퍼러 정책, 보고 전용 CSP, HttpOnly/SameSite/Secure 쿠키 플래그). 애플리케이션이 이미 보내는 헤더는 덮어쓰지 않습니다
- 텍스트 응답 압축: gzip(기본 켜짐), 직접 켜면 Brotli와 Zstandard도 사용(`CORVUS_COMPRESSION`), 호스트별 업로드 크기 제한과 업스트림 타임아웃
- 모든 변경은 `openresty -t`로 검증하고, 원자적으로 적용하며, 롤백할 수 있습니다
- 새 Corvus 릴리스가 나오면 콘솔에 표시하고 릴리스 노트로 바로 이동합니다(끌 수 있음)

**Corvus Sentinel — 보안 엔진**
- 보안 규칙: IP, IP 목록, 국가, 경로, 쿼리, 메서드, 헤더, User-Agent 목록을 매칭하여 차단·허용·기록·챌린지, 전역 또는 호스트별 적용
- URL에서 최신 상태로 유지되는 IP 및 User-Agent 목록(예: Tor 출구 노드, 악성 봇 목록, 프리셋 포함). 백그라운드에서 갱신되며 내용이 바뀔 때만 다시 배포합니다
- URL에서 가져오는 수백만 항목 규모의 대형 IP 차단 목록(예: 약 400만 개 주소의 커뮤니티 목록). 주소 범위로 합친 압축 파일을 모든 게이트웨이 워커가 공유하므로 작은 장비에서도 메모리 사용량이 적습니다
- 외부 서비스 없이 동작하는 브라우저 챌린지: JavaScript 작업 증명(난이도 조절 가능) 또는 가벼운 쿠키 확인, 서명되고 IP에 묶인 통과 쿠키 발급
- 호스트별 "공격 대응 모드": 모든 방문자에게 챌린지를 요구합니다. 직접 켜거나, 초당 요청 수 또는 차단된 요청 비율이 기준을 넘는 동안 자동으로 켜집니다(켜지고 꺼질 때 알림)
- JSON, 폼, multipart 요청 본문 검사(기록 또는 차단)
- 최신 CVE(React2Shell, wp2shell, PHP-CGI, Vite, n8n …)에 대한 원클릭 **가상 패치**
- 서명되어 있고 더 최신인 경우에만 적용하는 관리형 시그니처 업데이트(변조 및 다운그레이드 방지)
- 반복 위반자에 대한 자동 IP 차단(단계적 가중 및 예외 지정 지원, TCP/UDP 스트림에도 적용), 이상 행동 시 즉시 차단(선택: IP·사이트별 4xx 응답이 너무 많은 경우)
- 행동 시나리오: 없는 경로를 잇달아 요청하거나 민감한 파일(`/.env`, `/.git/config` …)을 훑는 클라이언트를 차단합니다. 처음에는 시뮬레이션으로 시작하므로 누가 차단될지 먼저 확인할 수 있습니다 ([문서](https://corvusgateway.org/ko/docs/security/behaviour/))
- 확인된 검색 엔진과 모니터링 서비스(Googlebot, Bingbot, UptimeRobot …)는 공격 대응 모드를 통과하고, User-Agent만 흉내 낸 클라이언트는 기록하거나 챌린지를 보내거나 차단할 수 있습니다 ([문서](https://corvusgateway.org/ko/docs/security/bots/))
- 오탐을 위한 보안 예외: 선택한 호스트·경로·주소에 대해 탐지 하나, 카테고리, 챌린지, 접속 대기열 등을 건너뜁니다. 사유, 만료일, 감사 기록이 함께 남습니다 ([문서](https://corvusgateway.org/ko/docs/security/exceptions/))
- 요청 로그에서 요청이 왜 거부되었는지 보여 주고, 그 요청을 통과시킬 가장 좁은 예외를 제안하며, 그 예외가 지난 7일 동안 무엇을 바꿨을지 미리 보여 줍니다
- 드라이런 모드를 갖춘 속도 제한, 기본으로 제공되는 익스플로잇 경로 차단
- 프록시 호스트 앞의 로그인 페이지: 모두가 쓰는 PIN 하나, 또는 그룹으로 묶은 로그인 사용자와 선택적 2단계 인증 ([문서](https://corvusgateway.org/ko/docs/security/login-page/))

**접속 대기열(Access Queue)**
- 수용 한도까지만 방문자를 입장시키고, 트래픽이 몰리면 나머지는 공정하게 대기열에 세웁니다
- 입장 속도, fail-open / fail-closed 정책, 실시간 입장/대기 인원, 긴급 해제
- 9개 언어로 현지화된 대기 페이지

**모니터링 및 알림**
- 실시간 초당 요청 수, 상태 코드, p50/p95/p99 지연 시간, 호스트별·경로별 분석
- 요청 로그 검색과 CSV/JSON 내보내기, 보안 이벤트, 보존 기간과 로그 로테이션을 갖춘 영구 이력
- 비밀이 새지 않는 유입 출처 기록(리퍼러 출처와 UTM 값만)과 GoAccess 방문자 통계용 nginx combined 형식 내보내기
- Slack, Mattermost, Discord, Teams, Telegram 또는 서명된 웹훅으로 알림 전송
- Prometheus `/metrics`, 로드 밸런서·keepalived·컨테이너 헬스 체크용 선택형 헬스 리스너(`/healthz`, `/readyz`)

**관리**
- 역할, MFA(TOTP + 복구 코드), OIDC 싱글 사인온, API 토큰, 명령줄로 관리자 계정 복구(`reset-admin`)
- 관리 콘솔 IP 허용 목록, 감사 로그, 배포 이력
- 기본 SQLite 또는 PostgreSQL, 라이트/다크 테마를 지원하는 9개 언어 관리 콘솔

**기본값부터 견고하게**
- 읽기 전용 루트 파일시스템과 Linux capability 없이 비루트로 실행되는 컨테이너
- 자동 생성된 비밀번호와 최소 ACL로 보호되는 Redis
- 서명 검증을 거친 소스로 빌드한 OpenResty
- 비밀 값은 파일(Docker 또는 Kubernetes secret)로 둘 수 있습니다: 데이터베이스 URL, Redis 비밀번호, DNS 인증 정보, SSO 및 알림 비밀 값
- 서명된 이미지(GHCR, Docker Hub)와 SLSA Build Level 3 출처 증명, 재현 가능한 빌드, 서명된 소스 아카이브 ([문서](https://corvusgateway.org/ko/docs/reference/hardened/))

## 스크린샷

<p align="center">
  <img src="../../assets/screenshots/dashboard.png" alt="Dashboard" width="900">
</p>

| 트래픽 관제 | 보안 규칙 |
|:---:|:---:|
| <img src="../../assets/screenshots/traffic.png" alt="Traffic monitor"> | <img src="../../assets/screenshots/security-rules.png" alt="Security rules"> |
| **프록시 호스트** | **접속 대기열** |
| <img src="../../assets/screenshots/proxy-host.png" alt="Proxy host"> | <img src="../../assets/screenshots/access-queues.png" alt="Access queues"> |

## 빠른 설정

1. Compose 플러그인이 포함된 [Docker를 설치](https://docs.docker.com/engine/install/)합니다.
2. 다음과 같은 `docker-compose.yml` 파일을 만듭니다.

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

이것이 설치의 전부입니다. 게이트웨이, 관리 콘솔, 접속 대기열 저장소가 이 컨테이너 하나에서
실행됩니다. 옵션은 [문서](https://corvusgateway.org/ko/docs/)를 참고하세요.

3. 스택을 시작합니다.

```bash
docker compose up -d
```

4. 일회용 설정 토큰을 확인합니다.

```bash
docker compose logs corvus | grep setup_token
```

5. `https://<your-server>:9443`에서 관리 콘솔에 로그인하고, 토큰을 입력한 뒤 첫 번째 관리자를
   만듭니다. 직접 인증서를 설정하기 전까지 콘솔은 자체 서명 인증서를 사용합니다.

> [!TIP]
> 도메인의 DNS를 서버로 향하게 한 뒤 프록시 호스트를 추가하고, 같은 폼에서 Let's Encrypt
> 인증서를 발급받으세요.

### 업그레이드

```bash
docker compose pull
docker compose up -d
```

`./data`에 있는 설정, 인증서, 이력은 그대로 유지되며, 데이터베이스 변경 사항은 시작할 때
자동으로 적용됩니다.

## 문서

구성, 강화된 설치, 포워드 호스트, 스트림, 백업, Nginx Proxy Manager에서 마이그레이션, 보안 규칙,
접속 대기열, 문제 해결은 **[문서 사이트](https://corvusgateway.org/ko/docs/)**에서 화면과 함께 설명합니다 (한국어 · [English](https://corvusgateway.org/docs/)).

설치부터 보안 설정, 접속 대기열까지 차례로 따라 하는 책은 [위키독스](https://wikidocs.net/book/22096)에 있습니다.

## 성능

2026년 12월 22일, GitHub 호스팅 `ubuntu-24.04` 러너(4 vCPU Intel Xeon 6975P-C)에서
[벤치마크 워크플로](../benchmark.md)로 커밋 `522c6ab`을 측정했습니다. 게이트웨이는 각각 **2 vCPU**에
고정하고 wrk와 백엔드는 나머지 두 개에서 실행했으며, keep-alive 연결 64개로 시나리오마다 20초 동안
3바이트 응답을 돌려주는 `GET /`를 요청했습니다. 모든 행은 한 번의 실행에서 나온 값입니다.

| 시나리오 | req/s | p50 | p99 | 메모리 |
|---|---:|---:|---:|---:|
| nginx 1.28 리버스 프록시(기준) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus, 기본 호스트 | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus, 기본 호스트, 브라우저 요청 헤더와 쿠키 | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus, 익스플로잇 차단 켬(규칙 없음) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus, 규칙 30개 + CIDR 1,000개 목록 + 익스플로잇 차단 + 헤더 + 속도 제한 | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus, HTTPS(ECDSA P-256), keep-alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus, HTTPS, 요청마다 새 TLS 핸드셰이크 | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus, 접속 대기열(입장한 방문자) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus, 챌린지 규칙(통과 쿠키가 있는 방문자) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17, 기본 호스트 | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits 켬 | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8, 기본 라우터 | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8, 속도 제한 + 헤더 미들웨어(WAF 없음) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8, HTTPS(ECDSA P-256), keep-alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8, HTTPS, 요청마다 새 TLS 핸드셰이크 | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0(PL1), 탐지만 | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0(PL1), 차단 | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + CrowdSec 바운서 1.2.5 + 로컬 API, 빈 결정 목록 | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

WAF 행은 역할 기준의 비교이며 탐지 범위의 비교가 아닙니다. 편집증 수준(PL) 1의 OWASP CRS는 Corvus에
내장된 익스플로잇 패턴보다 훨씬 많은 공격 유형을 다루고 응답도 검사합니다. CrowdSec 바운서는
클라이언트 주소만 확인합니다. CrowdSec 행은 OpenResty와 로컬 API 컨테이너를 합한 값입니다. Coraza WAF
플러그인을 쓴 Traefik은 표에 없습니다. 연결 64개에서 메모리가 바닥났기 때문입니다
([자세히](../benchmark.md#how-the-waf-scenarios-are-set-up)).

기본 호스트에서 Corvus는 일반 nginx 처리량의 약 55 %를 냅니다. 브라우저가 보내는 헤더와 쿠키를 붙이면
약 36 %입니다. Corvus는 익스플로잇 패턴을 모든 헤더 값과 쿠키에 대해 검사하고, nginx는 이 헤더로
측정하지 않았으므로(다른 행은 `Host`만 보냅니다) 이런 요청에서 nginx와의 차이는 측정되지 않았습니다.
익스플로잇 차단만 켜면 몇 % 줄어드는 정도이고, 전체 보호 기능(CIDR 1,000개 목록을 포함한
규칙 30개, 익스플로잇 차단, 보안 헤더, 속도 제한)을 켜면 nginx의 약 43 %가 됩니다.

같은 실행에서 Nginx Proxy Manager는 nginx의 약 10 %(요청마다 백엔드 연결을 새로 엽니다), Traefik은
약 20 %였습니다. 따라서 기본 설정에서 Corvus는 Nginx Proxy Manager의 약 5.5배, Traefik의 약 2.8배
요청을 처리했습니다. 메모리는 Traefik이 더 적게 썼습니다(50 MB 대 94 MB). ModSecurity와 CRS를 쓴
nginx는 약 2,700 req/s였고, 익스플로잇 차단을 켠 Corvus는 그 약 30배였지만 탐지 범위는 훨씬
좁습니다. CrowdSec 바운서는 클라이언트 주소만 조회하므로 Corvus 기본 호스트보다 약 8 % 많은 요청을
처리했습니다.

**주의:** GitHub 러너 한 종류에서, 부하 생성기가 같은 머신에서 돌아가고 응답도 아주 작습니다. 따라서
각 행은 요청 하나당 오버헤드를 재며, 이는 nginx보다 하는 일이 많은 제품에 가장 불리한 조건입니다.
CPU가 다르면 비율도 달라집니다. 같은 CPU 모델에서 두 번 실행한 결과, 처리량은 약 2 % 안에서
일치했습니다.
수치는 시나리오와 버전을 비교하기 위한 것이지 처리 용량을 보장하는 값이 아닙니다. 메모리에는
Corvus의 컨트롤 플레인과 내장 Valkey가 포함됩니다. 측정 방법과 전체 결과:
[docs/benchmark.md](../benchmark.md).

## 개발

```bash
npm --prefix web ci && npm --prefix web run build      # admin UI → embedded into the Go binary
go test ./control/...                                   # unit tests
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # console only, no OpenResty
```

| 경로 | 내용 |
|---|---|
| `gateway/` | 데이터 플레인: OpenResty + Lua (규칙, 본문 검사, 접속 대기열) |
| `control/` | 컨트롤 플레인(Go): 설정 DB, 설정 생성, 배포/롤백, API |
| `web/` | 관리 콘솔(React + Vite + TypeScript) |
| `deploy/` | Dockerfile, 검증된 OpenResty 빌드, Compose 파일, 통합 테스트 |
| `tools/` | 부하 테스트 및 규칙 번들 서명 도구 |

질문, 버그 신고, 아이디어, 기여는 [커뮤니티 안내](https://corvusgateway.org/ko/docs/community/)와 [기여 가이드](https://corvusgateway.org/ko/docs/contributing/)를 참고하세요.

## 보안

취약점은 비공개로 제보해 주세요. 자세한 내용은 [SECURITY.md](../../SECURITY.md)를 참고하세요.

## AI 사용

Corvus는 AI 코딩 도우미의 도움을 받아 개발합니다. 어디에 얼마나 쓰는지, 모든 변경을 어떻게 검증하는지는 [AI-DECLARATION.md](../../AI-DECLARATION.md)(영어)에 정리되어 있습니다.

## 라이선스

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon.
IP-국가 매핑 데이터는 [DB-IP](https://db-ip.com)(CC BY 4.0)에서 제공합니다. [NOTICE](../../NOTICE)를 참고하세요.
