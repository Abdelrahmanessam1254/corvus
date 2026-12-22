---
description: "Corvus AWPG에 대해 자주 묻는 질문입니다. 무엇인지, 라이선스와 비용, Nginx Proxy Manager와의 차이, WAF와 자동 차단, DDoS, 요구 사항, 이전 방법, 백업, 비밀번호 복구, API, 그리고 하지 않는 일을 다룹니다."
faq: true
---

# 자주 묻는 질문

## Corvus 소개

### Corvus AWPG는 무엇인가요?

Corvus AWPG(Active Web Protection Gateway)는 웹 애플리케이션 방화벽(WAF)이 내장된 셀프 호스팅
리버스 프록시입니다. 80·443 포트에서 웹 서비스 앞에 자리 잡고, 무료 Let's Encrypt 인증서를 받고,
도메인마다 알맞은 서비스로 요청을 전달하면서 그 과정에서 공격을 막습니다. 공격 경로 차단, 보안
규칙, 자동 IP 차단, Rate Limit, 브라우저 챌린지, 그리고 트래픽이 몰릴 때를 위한 접속 대기열이
들어 있습니다. Nginx Proxy Manager처럼 웹 콘솔에서 관리합니다. Docker 컨테이너 하나(OpenResty + Go)로
동작하며 amd64와 arm64를 지원합니다.

### Corvus는 무료이고 오픈 소스인가요?

네. Corvus는 Apache-2.0 라이선스이며 모든 기능이 무료입니다. 유료 에디션도, "프로" 버전을 위해
빼 둔 기능도, 만들어야 하는 계정도 없습니다. 소스 코드는
[GitHub](https://github.com/corvus-gateway/corvus)에 있습니다.

### Corvus는 누구를 위한 것인가요?

웹 앱(Nextcloud, Vaultwarden, Immich, Home Assistant, 블로그, 쇼핑몰, API)을 인터넷에 공개하는
셀프 호스팅 사용자, 홈랩 사용자, 작은 팀을 위한 것입니다. 리버스 프록시, WAF, fail2ban, 로그
뷰어를 손으로 하나씩 엮지 않고도 서비스 앞에 HTTPS와 보호 기능을 두고 싶은 분에게 맞습니다.

### 내 트래픽이 외부 클라우드로 나가나요?

아니요. 요청, 로그, 통계는 내 서버에 그대로 있습니다. 밖으로 나가는 연결은 Let's Encrypt(인증서),
새 릴리스를 확인하려고 하루 두 번 접속하는 GitHub(끌 수 있으며, 설치 환경에 대한 정보는 아무것도
보내지 않습니다), 국가 규칙에 쓰는 무료 국가 데이터베이스를 받는 DB-IP(`CORVUS_GEOIP=off`로 끌 수
있습니다), 그리고 직접 설정한 알림 채널과 선택 사항인 규칙 번들뿐입니다.

## 다른 도구와 비교

### Corvus는 Nginx Proxy Manager와 무엇이 다른가요?

평소 쓰는 방식은 같습니다. 도메인을 넣고, 대상을 고르고, 인증서를 요청합니다. Corvus는 NPM이
추가 도구에 맡기는 것을 더합니다. 자동 차단, 보안 규칙(IP, 국가, 경로, 헤더, User-Agent),
Rate Limit, 브라우저 챌린지와 공격 대응 모드, 접속 대기열, 실시간 트래픽 관제, 알림입니다. NPM
포크가 아니며, 기존 NPM 설정을 가져올 수 있습니다.
[Corvus와 NPM 비교](getting-started/compare-npm.md)를 참고하세요.

### 어떤 리버스 프록시를 골라야 하나요?

무엇이 필요한지에 따라 다릅니다. 설정 파일이나 Docker 라벨을 선호한다면 Caddy와 Traefik이
훌륭합니다. 서버에 공인 IP가 없다면 Pangolin, OWASP CRS 기반이나 의미 분석 방식의 WAF를 원한다면
BunkerWeb이나 SafeLine, 커뮤니티 차단 목록이 필요하다면 어떤 프록시든 그 옆에 CrowdSec을 두면
됩니다. Corvus는 웹 콘솔과 보호 기능을 컨테이너 하나로 쓰고 싶은 사람을 위한 것입니다.
[Corvus와 다른 리버스 프록시 비교](compare/index.md)를 참고하세요.

### Corvus가 fail2ban이나 CrowdSec을 대체하나요?

Corvus를 지나는 웹 트래픽에 대해서는 대부분 그렇습니다. 공격을 반복하는 IP를 Corvus가 자체
탐지 결과와 [행동 시나리오](security/behaviour.md)(경로 탐색, 민감한 파일 훑기)를 바탕으로 스스로 차단하고, 차단 시간을 점점 늘리며, 예외 네트워크를 지원하고, 로그를
파싱할 필요가 없습니다. CrowdSec에는 Corvus에 없는 것이 하나 있습니다. 많은 사용자의 신고로
만들어지는 공유 차단 목록입니다. 외부 차단 목록은 Corvus의 [IP 목록](security/ip-lists.md)에
불러올 수 있으며, SSH를 비롯해 웹이 아닌 서비스에는 여전히 fail2ban이나 CrowdSec이 알맞은
도구입니다.

### Corvus는 WAF인가요? ModSecurity나 OWASP Core Rule Set을 쓰나요?

Corvus에는 웹 애플리케이션 방화벽이 들어 있지만, ModSecurity나 OWASP Core Rule Set은 쓰지
않습니다. 엔진인 Corvus Sentinel이 요청 경로, 쿼리 문자열, 헤더, 본문을 흔한 공격(SQL 인젝션,
경로 탐색, 원격 코드 실행, 스캐너)에 대한 자체 시그니처로 검사하고, 최근 취약점에 대한 가상 패치
템플릿을 함께 제공합니다. 기본으로 켜 둘 수 있도록 오탐이 적게 나오게 조정되어 있습니다.
paranoia level까지 포함한 OWASP CRS 전체가 필요하다면 BunkerWeb이나 ModSecurity/Coraza 구성을
살펴보세요.

## 보안

### Corvus가 DDoS 공격을 막을 수 있나요?

애플리케이션 계층의 대량 요청은 일부 막을 수 있습니다. Rate Limit, 자동 차단, 브라우저 챌린지,
공격 대응 모드가 봇과 HTTP 요청 폭주를 막고, 접속 대기열은 실제 방문자가 몰릴 때 앱을 계속 쓸 수
있게 해 줍니다. 인터넷 회선 자체를 가득 채우는 대용량 공격은 어떤 셀프 호스팅 소프트웨어로도
막을 수 없습니다. 이 경우에는 호스팅 업체나 앞에 둔 CDN이 필요합니다.
[트래픽 폭주와 DDoS 대응](guides/ddos.md)을 참고하세요.

### Corvus는 CAPTCHA 없이 어떻게 봇을 막나요?

브라우저가 스스로 푸는 챌린지를 씁니다. 작은 JavaScript 작업 증명이나 쿠키 확인입니다. CAPTCHA
업체도 외부 서비스도 필요 없습니다. 통과한 방문자는 서명된 쿠키를 받고, 기본값으로 24시간 동안
다시 챌린지를 받지 않습니다. [챌린지와 공격 대응 모드](security/challenge.md)를 참고하세요.

### 공격 대응 모드를 켜면 검색 엔진이 막히나요? { #does-under-attack-mode-keep-search-engines-out }

아니요. Googlebot, Bingbot, Applebot, DuckDuckBot, UptimeRobot, Pingdom은 User-Agent와 주소가 모두
운영사가 공개한 대역과 맞으면 공격 대응 모드의 챌린지를 통과합니다. User-Agent만 흉내 낸 클라이언트는
다른 방문자처럼 챌린지를 받으며, 이런 클라이언트를 기록하거나 아예 차단하도록 정할 수도 있습니다.
[확인된 봇](security/bots.md)을 참고하세요.

### 정상 요청이 차단되었습니다. 어떻게 하나요? { #a-legitimate-request-was-blocked-what-do-i-do }

**트래픽 → 요청 로그**에서 요청을 펼치거나, 차단 페이지의 참조 ID를 붙여 넣으세요. **판정** 칸에
무엇이 그 요청을 거부했는지 나옵니다. 예외로 풀 수 있는 경우에는 **예외 만들기…**가 그 호스트, 경로,
메서드에서 그 검사만 건너뛰는 예외를 제안하고, 그 예외가 지난 7일 동안 무엇을 통과시켰을지 미리
보여 줍니다. 저장하기 전에 미리보기를 확인하세요. 누구나 일부러 차단을 일으킨 뒤 오탐이라고 알릴 수
있습니다. [보안 예외](security/exceptions.md#from-a-request)를 참고하세요.

### 클라이언트가 '차단할 뻔함'으로 표시되는 이유는? { #why-is-a-client-listed-as-would-ban }

[행동 시나리오](security/behaviour.md)는 시뮬레이션으로 시작합니다. *차단할 뻔함*으로 표시된
클라이언트는 많은 없는 경로나 `.env` 파일을 요청하는 등 시나리오의 기준을 넘었지만 차단되지
않았습니다. 시나리오가 세고 표본만 남겼기 때문입니다. 표본을 확인하고 정상 클라이언트는 예외에 추가한
뒤, 믿을 만하면 시나리오를 켜세요.

### 국가를 차단할 수 있나요?

네. 보안 규칙은 방문자의 국가(내려받은 국가 데이터베이스를 사용합니다)를 조건으로 요청을 차단하거나,
챌린지를 걸거나, 기록만 할 수 있습니다. [보안 규칙](security/rules.md#country-database)을 참고하세요.

### 관리 콘솔이 인터넷에 노출되나요?

콘솔은 사이트와 분리된 자체 포트(9443)에서 동작합니다. **관리 콘솔 접근 허용 네트워크**로 신뢰하는
네트워크에서만 접속하게 제한하거나, 사설 주소에만 공개하거나, VPN을 쓰세요. 2단계 인증, 통합
로그인(OIDC), 역할을 지원합니다. ufw와 firewalld는 Docker가 공개한 포트를 걸러 내지 않는다는 점에
주의하세요. [설치](getting-started/install.md)를 참고하세요.

## Corvus 운영

### Corvus를 실행하려면 무엇이 필요한가요?

Docker와 Compose 플러그인이 설치된 Linux 서버(amd64 또는 arm64), 그리고 80·443 포트가 필요합니다.
작은 VPS, NAS(TrueNAS SCALE, Unraid), 64비트 Raspberry Pi면 충분합니다. 벤치마크에서 Corvus는
메모리를 약 100 MB 사용했습니다(공개한 측정에서 94~109 MB). [설치](getting-started/install.md)를 참고하세요.

### Nginx Proxy Manager에서 어떻게 옮기나요?

콘솔의 **NPM 가져오기**를 사용하세요. NPM의 프록시 호스트, 리디렉션, 스트림, 인증서, Access List를
읽기만 하고 NPM은 바꾸지 않으므로 언제든 돌아갈 수 있습니다.
[NPM에서 이전](getting-started/migrate-npm.md)을 참고하세요.

### Docker로 돌리지 않는 서비스에도 전달할 수 있나요?

네. Corvus는 닿을 수 있는 주소라면 어디로든 전달합니다. 다른 컨테이너, 같은 서버의 서비스(Docker
호스트 주소를 통해), 네트워크 안의 다른 기기 모두 가능합니다.
[동작 방식](getting-started/how-it-works.md)을 참고하세요.

### Corvus는 Cloudflare나 터널 뒤에서도 동작하나요?

네. Corvus는 Cloudflare와 그 밖의 신뢰하는 프록시에서 실제 클라이언트 IP를 받아 오고, 앞에 TCP
터널이나 로드 밸런서가 있을 때는 PROXY protocol에서 받아 옵니다. 서버에 공인 IP가 없다면
터널(예: Cloudflare Tunnel, Pangolin, WireGuard를 쓰는 VPS)을 운영하고 그 끝을 Corvus로 향하게
하세요. 전체 설정 방법은 [Cloudflare Tunnel 뒤의 Corvus](guides/cloudflare-tunnel.md)를 참고하세요.
Cloudflare 뒤에서 리디렉션 루프가 발생하면
[리디렉션이 너무 많습니다 (리디렉션 루프)](reference/troubleshooting.md#redirect-loop)를 확인하세요.

### Corvus는 와일드카드 인증서를 지원하나요?

네, DNS 인증으로 지원합니다. 저장해 두고 쓰는 DNS 인증 정보는 Amazon Route 53, Cloudflare, deSEC,
DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136(BIND9 등 TSIG 동적
업데이트를 받는 서버), TransIP를 지원합니다. 직접 가진 인증서를 올릴 수도 있습니다.
[인증서](proxy/certificates.md)를 참고하세요.

### 관리자 비밀번호를 잊어버렸습니다. 어떻게 다시 로그인하나요?

다른 관리자가 있다면 **사용자** 화면에서 비밀번호를 재설정해 줄 수 있습니다. 관리자가 한 명뿐이라면
서버에서 `docker compose exec corvus corvus-control reset-admin`을 실행하세요. 새 비밀번호를 출력하고,
그 계정의 세션을 끝내고, 그 계정이 만든 API 토큰을 삭제합니다. 2단계 인증까지 잃어버렸다면
`--disable-mfa`를 붙이세요.
[문제 해결](reference/troubleshooting.md#i-forgot-the-password-or-lost-two-step-verification)을
참고하세요.

### Corvus는 어떻게 백업하나요?

모든 데이터는 `./data`에 있고, 그중 `secrets/`는 절대 잃어버리면 안 됩니다. 데이터베이스 안의 MFA 비밀
값과 DNS 토큰을 복호화하는 키가 들어 있기 때문입니다. 백업 파일은 브라우저로 로그인한 관리자가
**데이터 보관 → 백업 및 복원**에서 내려받습니다(API 토큰으로는 내려받을 수 없습니다). PostgreSQL을
쓴다면 데이터베이스도 `pg_dump`로 따로 백업하세요. [백업과 복원](operations/backup.md)과
[새 서버로 옮기기](operations/backup.md#move-to-a-new-server)를 참고하세요.

### 스크립트로 Corvus를 관리할 수 있나요?

네. 콘솔은 JSON HTTP API를 사용하는 클라이언트이고, 스크립트도 API 토큰으로 같은 API를 호출할 수
있습니다. 토큰에는 역할(조회자, 운영자, 관리자)이 있고, 만든 사람의 역할을 넘을 수 없습니다. 사용자,
토큰, 백업 관리는 브라우저 세션이 필요하므로 토큰으로는 할 수 없습니다. Prometheus로 `/metrics`를
수집할 때는 조회자 토큰이면 충분합니다. [HTTP API](reference/api.md),
[API 토큰](operations/users.md#api-tokens), [Prometheus](operations/traffic.md#prometheus)를
참고하세요.

### Corvus는 HTTP/3를 지원하나요?

네, 프록시 호스트별로 지원하며 기본값은 꺼짐입니다. 호스트의 TLS 섹션에서 **HTTP/3**를 켜고, TCP 443과 함께
UDP 443을 게시하세요. 켜지 않은 호스트는 지금처럼 TLS 위의 HTTP/1.1과 HTTP/2로 제공합니다.
[HTTP/3](proxy/http3.md)를 참고하세요.

## Corvus가 하지 않는 일

### Corvus는 Kubernetes ingress로 동작하거나 Docker 라벨을 읽나요?

아니요. Corvus는 웹 콘솔이나 HTTP API로 설정하며, Kubernetes 리소스나 Docker 라벨로 설정하지
않습니다. 컨테이너 라벨만으로 경로가 자동으로 생기기를 원한다면 Traefik이나 Docker 플러그인을
붙인 Caddy가 더 잘 맞습니다.

### Corvus로 앱 앞에 로그인(SSO)을 붙일 수 있나요?

로그인은 되고, SSO는 안 됩니다. 호스트 앞에 [로그인 페이지](security/login-page.md)를 둘 수 있습니다.
모두가 쓰는 PIN 하나, 또는 그룹으로 묶은 로그인 사용자와 선택적 2단계 인증으로 들어옵니다. 그 밖에
비밀번호 보호(Basic auth), IP 허용 목록, 챌린지로도 보호할 수 있습니다. 로그인 사용자는 Corvus 안에만
있고, 호스트마다 따로 로그인합니다. 뒤에 있는 앱을 위한 forward-auth나 ID 공급자(OIDC, LDAP)는 들어
있지 않으며, SSO는 Corvus 콘솔에만 적용됩니다. 여러 앱에 걸친 SSO가 필요하다면 Authelia, Authentik,
또는 앱 자체의 로그인을 앞에 두세요.
