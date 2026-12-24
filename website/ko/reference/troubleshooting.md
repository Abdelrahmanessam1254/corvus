---
description: "자주 겪는 Corvus 문제 해결: 콘솔이 안 열릴 때, 502·504·413 오류, 리디렉션 루프, Let's Encrypt 실패, 차단된 방문자, 스트림, 로그 위치."
---

# 문제 해결

## 콘솔이 열리지 않습니다

- **https**로 접속하세요: `https://<server>:9443`. 처음 인증서는 자체 서명이라 브라우저가 경고합니다.
- 컨테이너가 실행 중인가요? `docker compose ps`를 실행한 다음 `docker compose logs corvus`를 확인하세요.
- 방화벽이나 **관리 콘솔 접근 허용 네트워크** 때문에 막혔을 수 있습니다. 복구하려면
  `CORVUS_ADMIN_ALLOW_ANY=1`로 한 번 시작해 목록을 고치세요.
- 설정 토큰을 잃어버렸나요? `docker compose logs corvus | grep setup_token`(첫 관리자를 만들기
  전까지만 표시됩니다).

## 비밀번호를 잊었거나 2단계 인증을 잃어버렸습니다 { #i-forgot-the-password-or-lost-two-step-verification }

다른 관리자가 있다면 **사용자** 화면에서 비밀번호를 재설정하거나 **MFA 초기화**를 해 줄 수 있습니다.
관리자가 한 명뿐이라면 서버에서 다음을 실행하세요.

```bash
docker compose exec corvus corvus-control reset-admin
```

하나뿐인 활성 관리자에게 새 무작위 비밀번호를 만들어 출력하고, 그 계정의 세션을 끝내고, 그 계정이
만든 API 토큰을 삭제합니다. 인증 앱과 복구 코드도 잃어버렸다면 `--disable-mfa`를, 관리자가 여럿이면
`--email you@example.com`을 붙이세요. 로그인한 뒤 **계정 보안** 화면에서 비밀번호를 바꾸고 2단계 인증을
다시 설정하세요. 재설정은 감사 로그에 남습니다. Corvus가 실행 중일 때도 쓸 수 있고 SQLite와
PostgreSQL 모두 지원합니다.

## 502 Bad Gateway

Corvus가 전달 대상에 접속하지 못합니다. 프록시 호스트 목록에서 이런 호스트에는 **업스트림 오류**가
표시되며, 마우스를 올리면 원인이 보입니다. 호스트 편집 화면의 **연결 확인**은 게이트웨이와 같은
방식으로 대상에 접속해 보고 해결 방법을 알려 줍니다
([연결 확인](../proxy/proxy-hosts.md#check-connection) 참고).

- 컨테이너 이름이 대상이라면: Corvus와 같은 Docker 네트워크에 있어야 합니다.
- 대상이 `127.0.0.1` / `localhost`라면 **Docker 호스트**를 뜻합니다. 서비스가 `127.0.0.1`만이 아니라
  `0.0.0.0`(또는 Docker 브리지)에서 수신해야 하고, 호스트 방화벽이 Docker 네트워크를 허용해야
  합니다. `127.0.0.1`에만 묶인 서비스는
  [호스트 네트워크](../getting-started/install.md#run-it-with-host-networking-optional)가 필요합니다.
- 다른 서버의 서비스라면: IP 주소나 전체 DNS 이름을 쓰고(search 도메인이 필요한 짧은 이름은 안 됩니다),
  그 서버의 방화벽에서 게이트웨이 서버를 허용하고, Docker 네트워크 대역이 사내망과 겹치지 않는지
  확인하세요. [서비스가 다른 서버에 있어요](../getting-started/how-it-works.md#services-on-other-servers)를
  참고하세요.
- `upstream sent too big header`: 앱이 보내는 쿠키나 헤더가 너무 큽니다. 호스트의
  **고급 nginx 설정**에 `proxy_buffer_size 32k;`를 추가하세요.
- [백엔드가 여러 개](../proxy/proxy-hosts.md#several-backends-round-robin)인 호스트라면 502는 모든
  백엔드가 실패했다는 뜻입니다(**모든 백엔드 실패**). 백엔드 하나만 실패하면 다른 백엔드가 응답하고
  목록에는 **백엔드 오류**만 표시됩니다. 이미 백엔드에 도달한 `POST` 요청은 다른 백엔드로 다시
  보내지 않으므로, 백엔드가 멈추는 순간에 처리 중이던 요청은 오류를 받을 수 있습니다.

## 504 Gateway Timeout

서비스가 **업스트림 타임아웃**(기본 60초)보다 오래 걸렸습니다. 보고서나 내보내기처럼 느린
엔드포인트라면 *고급*에서 값을 늘리세요.

## 413 Request Entity Too Large

업로드가 **최대 업로드 크기**(기본 100 MB)보다 큽니다. *고급*에서 값을 늘리세요(`0`은 무제한).
[강화 설치](hardened.md)라면 `/tmp` 크기도 확인하세요.

## 리디렉션이 너무 많습니다 (리디렉션 루프) { #redirect-loop }

두 계층이 같은 요청을 서로 계속 리디렉션하면 브라우저에 `ERR_TOO_MANY_REDIRECTS`(또는 *페이지가
올바르게 리디렉션되지 않음*)가 표시됩니다. Corvus에서 흔한 원인은 세 가지입니다.

- **앱이 스스로 HTTPS로 리디렉션합니다.** Corvus는 TLS를 종료하고 일반 `http`로 앱에 전달하면서
  `X-Forwarded-Proto: https`를 보냅니다
  ([서비스가 받는 헤더](../proxy/proxy-hosts.md#what-your-service-receives) 참고). 앱이
  `X-Forwarded-Proto`를 무시하고 모든 HTTP 요청을 HTTPS로 돌리면 브라우저가 무한 루프에 빠집니다.
  앱 자체의 HTTPS 리디렉션을 끄거나, 앱이 Corvus가 보낸 `X-Forwarded-Proto`를 신뢰하도록 설정하세요.
- **Cloudflare의 SSL/TLS 모드가 *Flexible*로 되어 있습니다.** **Flexible** 모드에서는 Cloudflare가
  Corvus에 일반 HTTP로 접속합니다. 이때 **HTTPS로 강제 이동**이 켜져 있으면 Corvus는 모든 일반 HTTP
  요청에 `https://`로 가는 `301` 응답을 보내므로(`Strict-Transport-Security` 포함) Cloudflare와
  Corvus 사이에 루프가 생깁니다. Cloudflare의 SSL/TLS 암호화 모드를 **Full (strict)**로 바꾸고(Corvus는
  유효한 인증서를 제공합니다) 호스트의 **클라이언트 IP**를 **Cloudflare**로 설정하세요
  ([클라이언트 IP](../proxy/proxy-hosts.md#client-ip) 참고). Corvus는 프록시 호스트와 리디렉션
  호스트 모두에서 `/.well-known/acme-challenge/` 경로를 **HTTPS로 강제 이동** 대상에서 제외하므로,
  Cloudflare가 해당 경로를 리디렉션하거나 캐시하지 않는 한 Let's Encrypt HTTP-01도 그대로 동작합니다.
  Cloudflare가 이 경로를 리디렉션하거나(예: **Always Use HTTPS**) 막는다면
  [DNS-01](../proxy/certificates.md#dns-01)을 사용하세요. Cloudflare Tunnel을 `http://corvus:80`으로
  향하게 해도 같은 루프가 생기므로 `https://corvus:443`을 가리키도록 설정하세요
  ([Cloudflare Tunnel 뒤의 Corvus](../guides/cloudflare-tunnel.md) 참고).
- **두 호스트가 서로 리디렉션합니다.** 예를 들어 [리디렉션 호스트](../proxy/redirection-hosts.md)가
  `example.com`을 `www.example.com`으로 보내는데, `www.example.com` 뒤의 앱은 다시 `example.com`으로
  돌려보내는 경우입니다. 양쪽이 하나의 대표 도메인으로 일치하도록 맞추세요.

어느 쪽이 리디렉션을 보내는지 확인하려면 브라우저의 네트워크 탭을 보거나 다음 명령을 실행하세요.

```bash
curl -sI http://example.com
curl -sI https://example.com
```

각 응답의 상태 코드와 `Location` 헤더를 확인하세요. Corvus의 **HTTPS로 강제 이동**은 평문 HTTP로
Corvus에 도착한 요청만 리디렉션합니다. `https://example.com`이 같은 `https://` 주소로 `301`을
돌려준다면, Cloudflare(**Flexible** 모드)나 터널이 요청을 HTTP로 Corvus에 넘기고 있을
가능성이 큽니다. 다른 주소로 리디렉션된다면 앱이나 리디렉션 호스트가 보내는 것입니다.

## Let's Encrypt 발급에 실패합니다 { #lets-encrypt-fails }

- **HTTP-01**: 도메인이 이 서버를 가리키고, 인터넷에서 80 포트로 접속할 수 있어야 합니다(443만으로는
  안 됩니다).
- **와일드카드** 도메인은 DNS-01이 필요합니다.
- 테스트할 때는 **staging**을 쓰세요.

아래 오류라면 인증서 행에 한 줄 안내와 이 페이지로 가는 링크가 표시됩니다(전체 오류는 상태에 마우스를
올리면 보입니다). *인증서 발급/갱신 실패* 알림에도 같은 안내가 붙습니다.

### 발급 한도에 걸렸습니다 { #acme-rate-limited }

`urn:ietf:params:acme:error:rateLimited`. Let's Encrypt는 같은 이름 조합의 발급 횟수(주 5회)와
시간당 검증 실패 횟수를 제한합니다. 재시도를 멈추고 원인을 고친 다음, 오류에 표시된 시각 이후에 다시
시도하세요. 테스트는 한도가 훨씬 넉넉한 **staging**으로 하세요.

### 네임서버가 SERVFAIL 또는 REFUSED로 응답합니다 { #dns01-servfail }

`propagation: time limit exceeded … NS ns1.example.net. returned SERVFAIL for _acme-challenge…`.
도메인의 권한 네임서버가 TXT 조회에 오류로 응답합니다. 흔한 원인은 깨진 DNSSEC(등록 기관의 DS 레코드가
현재 영역과 맞지 않음), 영역을 관리하지 않는 공급자를 가리키는 등록 기관의 NS 레코드, 일부 네트워크의
조회를 거부하는 공급자입니다. `dig +dnssec _acme-challenge.example.com TXT @ns1.example.net`이나
온라인 DNSSEC 검사 도구로 확인하고 등록 기관에서 위임 설정을 고치세요.

### TXT 레코드가 제때 보이지 않습니다 { #dns01-propagation }

`propagation: time limit exceeded`, 또는 `unauthorized … Incorrect TXT record … _acme-challenge`.
레코드는 만들어졌지만 네임서버가 10분 안에 내보내지 않았습니다. 도메인의 NS 레코드가 (예전 공급자가
아니라) DNS 인증 정보의 공급자를 가리키는지 확인한 뒤 **지금 갱신**을 누르세요. 느린 공급자도 있어서
다시 시도하면 대개 됩니다.

### DNS 공급자가 자격 증명을 거부했습니다 { #dns01-credential }

`401`, `403`, `unauthorized`, `zone could not be found`가 포함된 `error presenting token: …`.
API 토큰이 틀렸거나 만료됐거나 권한이 없습니다. Cloudflare라면 해당 영역에 **Zone → DNS → Edit**
및 **Zone → Read** 권한이 있는 API 토큰을 쓰세요. **인증서 → DNS 인증 정보**에서 바꿀 수 있습니다(업체별 키는 [DNS-01](../proxy/certificates.md#dns-01) 참고).

### 네임서버를 찾지 못했습니다 { #dns01-lookup }

`could not find the start of authority`, `NS call failed`, `initial recursive nameserver`.
Corvus가 도메인의 네임서버를 조회하지 못했습니다. 도메인이 아직 등록·위임되지 않았거나, Corvus 서버가
DNS 리졸버에 접속하지 못합니다(`/etc/resolv.conf`와 외부 53번 포트를 확인하세요).

### DNS-01이 10분 이상 기다린 뒤 NXDOMAIN으로 실패합니다 { #dns01-split-horizon }

`propagation: time limit exceeded … NS ns1.example.net. returned NXDOMAIN for _acme-challenge…`.
Corvus는 `/etc/resolv.conf`의 DNS 서버로 영역과 네임서버를
찾습니다. 내부 DNS가 해당 영역의 사본을 따로 갖고 있는 네트워크(스플릿 호라이즌 DNS, 예: `example.com` 질의에
직접 응답하는 공유기나 Pi-hole)에서는 그 사본에 `_acme-challenge` 레코드가 없어서, 공개 DNS에는 레코드가
있어도 확인이 끝내 성공하지 못합니다. 1.12.2부터는 `CORVUS_ACME_RESOLVER`를 공개 리졸버로 설정하세요. 예: `1.1.1.1 1.0.0.1`
(`CORVUS_RESOLVER`처럼 공백으로 구분, [설정](configuration.md) 참고). 그런 다음 Corvus를 다시 시작하고
**지금 갱신**을 누르세요. 전달 대상 호스트 이름 조회에는 영향이 없으며, 그쪽은 `CORVUS_RESOLVER`를 씁니다.

### CAA 레코드가 Let's Encrypt를 막습니다 { #acme-caa }

`urn:ietf:params:acme:error:caa`. 도메인(또는 상위 도메인)의 CAA 레코드가 다른 인증 기관만 허용합니다.
`0 issue "letsencrypt.org"`(와일드카드는 `issuewild`도)를 추가하거나 CAA 레코드를 지우세요.

### 허용되지 않는 이름입니다 { #acme-rejected-name }

`urn:ietf:params:acme:error:rejectedIdentifier`. Let's Encrypt는 공개 도메인 이름에만 발급합니다.
IP 주소, `localhost`, `nas.lan` 같은 내부 이름은 안 됩니다. 공개 도메인을 쓰거나 인증서를 직접
업로드하세요.

### 계정 이메일이 거부되었습니다 { #acme-email }

`urn:ietf:params:acme:error:invalidContact`. 이메일 도메인이 메일을 받지 않거나 `example.com` 같은
예시 주소입니다. 실제 주소를 쓰세요.

### 도메인에 DNS 레코드가 없습니다 { #acme-dns }

`urn:ietf:params:acme:error:dns`(예: *NXDOMAIN looking up A*). Let's Encrypt가 이름을 조회하지
못했습니다. 철자를 확인하고, A/AAAA 레코드가 내부망이 아닌 공개 DNS에 있는지 확인하세요.

### 80번 포트에 접속할 수 없습니다 { #acme-port-80 }

`urn:ietf:params:acme:error:connection`, *Timeout during connect (likely firewall problem)*.
방화벽에서 80번 포트를 열고 공유기에서 Corvus로 포워딩하세요. A/AAAA 레코드가 공인 주소를 가리키는지도
확인하세요(다른 곳을 가리키는 AAAA 레코드가 흔한 원인입니다). 80번 포트를 열 수 없다면 DNS-01을 쓰세요.

### HTTP-01 요청이 다른 서버에 도착했습니다 { #acme-wrong-server }

`urn:ietf:params:acme:error:unauthorized … Invalid response from http://…/.well-known/acme-challenge/…`.
요청은 도착했지만 Corvus가 아닌 곳이었습니다. 도메인이 다른 서버를 가리키거나, 다른 프록시가 80번
포트를 받거나, CDN(예: Cloudflare 프록시)이 경로를 리디렉션·캐시합니다. 도메인이 Corvus를 가리키게
하거나 DNS-01을 쓰세요.

### Let's Encrypt에 연결할 수 없습니다 { #acme-ca-unreachable }

`get directory at 'https://acme-v02.api.letsencrypt.org/directory'`. Corvus 서버가 외부 HTTPS에
접속하지 못하거나 이름을 조회하지 못합니다. DNS, 방화벽, 외부 프록시 설정을 확인하세요.

## 변경이 거부됩니다 { #config-rejected }

게이트웨이는 모든 변경을 적용하기 전에 검사하며, 거부된 변경은 실행 중인 설정에 영향을 주지 않습니다.
오류에 nginx 출력이 표시되고 **배포 이력**에도 남습니다.

### 포트가 이미 사용 중입니다 { #deploy-port-in-use }

*게이트웨이가 이전 설정을 유지했습니다*(`reload_rejected`). 검사는 통과했지만 nginx가 변경을 적용하지
못했습니다. 대개 스트림 포트(또는 80/443)를 서버의 다른 프로그램이나 호스트 네트워크를 쓰는 다른
컨테이너가 이미 쓰고 있기 때문입니다. 포트를 비우거나 다른 포트를 고르세요. 정확한 `bind()` 오류는
`docker compose logs corvus`에서 볼 수 있습니다.

### 고급 설정 오류 { #deploy-advanced-config }

`hosts/<id>.conf`에서 `[emerg] unknown directive …`, `… is not allowed here`,
`invalid number of arguments`. 호스트의 **고급 nginx 설정**에 nginx가 받아들이지 않는 내용이
있습니다. 파일 이름의 숫자가 호스트 ID이니, 그 호스트의 설정을 고치거나 지우세요.

## 게이트웨이가 멈췄습니다 { #gateway-stopped }

화면 위쪽에 **게이트웨이 · 중지됨**이 표시됩니다. 마우스를 올리거나 키보드로 선택하면 원인이 나옵니다(예:
`bind() to 0.0.0.0:8443 failed (98: Address already in use)`). 이때도 관리 콘솔은 계속 동작하므로
콘솔에서 원인을 고칠 수 있습니다. Corvus가 컨테이너를 계속 재시작하지는 않습니다.

- Corvus는 게이트웨이 시작을 점점 긴 간격(5초에서 최대 2분)으로 다시 시도하고, 원인과 함께
  `GATEWAY DOWN`을 로그에 남깁니다. 설정을 하나라도 저장하면 즉시 다시 시도합니다.
- 시작하고 30초 안에 멈추는 일이 세 번 연속되면, 검사를 통과하는 **가장 최근의 이전 설정**으로 바꾸고
  **배포 이력**에 롤백으로 남깁니다. 그것도 실패하면 기본 서버만 있는 **안전 설정**으로 시작하며, 화면
  위쪽에 배포되지 않은 변경이 있다고 표시됩니다. 원인(포트 비우기, 스트림 수정, 잘못된 고급 설정 제거)을
  고친 뒤 저장하거나 다시 배포하면 원래 설정으로 돌아옵니다.
- 이렇게 자동으로 바꾼 설정은 재시작 후에는 유지되지 않습니다. Corvus를 다시 시작하면 저장된 설정을 다시
  시도하고, 게이트웨이가 여전히 시작되지 않으면 다시 이전 설정으로 바꿉니다. **배포 이력**에서 직접 고른
  롤백은 그대로 유지됩니다. 게이트웨이가 멈춘 동안 배포하면, 진행 중인 자동 전환보다 그 배포가 우선합니다.
- 가장 흔한 원인은 Corvus가 멈춰 있는 동안 서버의 다른 프로그램이 포트를 차지한 경우이며, 스트림 포트인
  경우가 많습니다. 전체 오류는 `docker compose logs corvus`로 볼 수 있습니다.

## 컨트롤 플레인이 다시 시작되었습니다 { #control-plane-restarted }

컨테이너 로그에 `supervisor: corvus-control exited unexpectedly; the gateway keeps running and
corvus-control restarts`가 보이고 이어서 `gateway adopted`가 나옵니다. 컨트롤 플레인(콘솔, API, 통계)이
메모리 부족 같은 이유로 예기치 않게 멈췄다가 다시 시작된 것입니다.

- 게이트웨이는 그동안 계속 서비스했습니다. 연결은 끊기지 않았고, 메모리에 있던 차단 목록, 나쁜 행동
  카운터, 로그인 세션, 공격 대응 모드 자동 전환 상태도 그대로입니다.
- 컨트롤 플레인이 멈춘 몇 초 동안에는 콘솔을 쓸 수 없었고, [로그인 페이지](../security/login-page.md)의
  새 로그인은 거부되었으며, 접근 로그를 전달하지 못했습니다. 이 기록은
  [접근 로그 유실](../operations/traffic.md#dropped-access-log-records)로 집계됩니다. 내장 접속 대기열
  저장소는 비어 있는 상태로 다시 시작하므로, 접속 대기열에서 기다리던 방문자는 새 순번을 받습니다.
- 아직 저장되지 않은 최근 1시간 통계는 다른 비정상 종료 때와 같이 사라집니다.
- 컨트롤 플레인이 시작 후 1분 안에 다시 멈추는 일이 다섯 번 이어지면, Corvus는 게이트웨이도 멈추고
  컨테이너를 종료해 컨테이너 재시작 정책이 적용되게 합니다. 그 시점에 게이트웨이가 실행 중이 아니어도
  마찬가지입니다.

첫 메시지 바로 앞에서 원인(Go `panic:`과 스택 추적, 또는 호스트 `dmesg`의 메모리 부족 `Killed`)을 찾아
[알려 주세요](https://github.com/corvus-gateway/corvus/issues). `CORVUS_SUPERVISOR=off`로 감독 프로세스를
끌 수 있습니다([설정](configuration.md)).

## 외부 연결에 실패합니다 { #outbound-errors }

목록 피드, 국가 데이터베이스, 관리형 규칙 업데이트, 알림 채널, Cloudflare 대역, SSO 디스커버리, NPM
가져오기는 Corvus 서버에서 외부로 접속합니다. 이 오류들에는 안내가 함께 표시됩니다.

| 오류에 포함된 내용 | 의미와 해결 방법 |
| --- | --- |
| `no such host`, `server misbehaving` | 이름을 조회할 수 없습니다. URL과 서버의 DNS를 확인하세요. |
| `connection refused` | 그 주소에서 수신하는 서비스가 없습니다. 호스트, 포트, 서비스 실행 여부를 확인하세요. |
| `network is unreachable`, `no route to host` | 서버에서 목적지까지 가는 경로가 없습니다. 외부 인터넷 접속과 라우팅, 방화벽을 확인하고, IPv6 주소라면 IPv6 연결을 확인하세요. |
| `i/o timeout`, `deadline exceeded` | 응답이 없습니다. 외부 방화벽이나 프록시를 확인하세요. |
| `x509:` | 인증서를 신뢰할 수 없습니다. URL을 확인하고 공인 인증 기관의 인증서를 쓰세요. |
| `is not allowed`, `non-public address` | Corvus는 루프백, 링크 로컬, (목록 피드는) 사설 주소로 접속하지 않습니다. |
| `HTTP 401`, `HTTP 403` | 인증 정보가 거부되었습니다. 토큰, 웹훅 URL, 비밀번호를 확인하세요. |
| `HTTP 404`, `404 Not Found` | URL이 틀렸습니다. SSO는 `/.well-known/openid-configuration`을 뺀 발급자 URL을 입력하세요. |
| `HTTP 429`, `429 Too Many Requests` | 대상 서버가 요청 횟수를 제한하고 있습니다. 잠시 후 다시 시도하고, 목록 피드라면 갱신 주기를 늘리세요. |
| `HTTP 500`–`HTTP 599` | 대상 서버 쪽 문제이며 대개 일시적입니다. 잠시 후 다시 시도하세요. |
| `Error 1045` | NPM 가져오기: MySQL 사용자 이름이나 비밀번호가 틀렸습니다. |
| `Error 1049` | NPM 가져오기: MySQL 데이터베이스가 없습니다(NPM 기본값은 `npm`). |
| `did not match the issuer URL` | SSO: 발급자 URL이 공급자의 `issuer`와 다릅니다(대개 끝의 슬래시). 그대로 복사하세요. |

## 방문자가 차단되었다고 합니다

차단 페이지에는 방문자의 IP와 시각이 표시됩니다. 그 시각 전후로 **트래픽 관제 → 요청 로그**에서
IP를 검색하면, 어떤 규칙이나 차단에 막혔는지 행에 표시됩니다. **IP 차단**에서 해제하거나, **허용**
규칙 또는 예외 네트워크를 추가하세요.

## API 클라이언트가 "cookie-check"와 함께 429를 받습니다

호스트에 [접속 대기열](../access-queue.md)이 있는데 클라이언트가 입장권 쿠키를 보내지 않았습니다.
오류가 아니라 대기열이 기다리라고 요청하는 것입니다. 브라우저 경로만 보호하거나, API를 대기열이 없는
호스트로 옮기세요.

## 접속 대기열이 모두 들여보내거나 모두 거부합니다 { #queue-lets-everyone-in }

대기열이 가득 차면 새 방문자에게 대기 화면이 보여야 합니다. 정원과 상관없이 모두 들어가거나 모두
`503`을 받는다면, 대기열이 정상 동작하는 캐시 DB를 쓰지 못해 **캐시 DB 장애 시** 설정대로 동작하고
있는 것입니다([캐시 DB 장애](../access-queue.md#when-the-cache-db-fails) 참고). 게이트웨이
로그(`docker compose logs corvus`)와 콘솔의 캐시 DB 상태를 확인하세요.

- **로그에 `ACCESS QUEUES DO NOT QUEUE`가 있거나, 콘솔에 캐시 DB · 스크립트 실행 불가가 표시되거나,
  로그에 `redis unavailable (ERR Could not find scripting engine 'lua')`가 있을 때:** 캐시 DB가 응답은
  하지만 대기열의 Lua 스크립트를 실행하지 못합니다.
    - *내장 캐시 DB, Corvus 1.10.12~1.12.0:* 해당 이미지의 결함입니다. 업그레이드하세요
      ([업그레이드 참고 사항](../getting-started/upgrade.md#notes-1-12-1)).
    - *외부 Redis 또는 Valkey(`CORVUS_REDIS_HOST`):* 그 서버에 Lua 스크립팅이 없거나, 사용자에게
      `EVAL`과 `EVALSHA` 권한이 없습니다. 배포판 패키지의 Valkey는 Lua를 별도 모듈로 제공하기도
      합니다(Alpine: `valkey-lua` 패키지, `loadmodule /usr/lib/valkey/modules/lua.so`로 불러옴).
      그 서버에서 `valkey-cli EVAL "return 1" 0`(또는 `redis-cli`)으로 확인하세요. 응답이 `1`이어야
      합니다.
- **콘솔에 캐시 DB · 연결 끊김이 표시되거나 로그에 `redis unavailable (connect: …)`가 있을 때:** 캐시
  DB에 연결할 수 없습니다. 내장 캐시 DB라면 로그에서 `embedded redis` 줄을 찾아보세요(예: 다른
  서버가 같은 포트를 쓰는 경우 `CORVUS_REDIS_PORT`를 설정). 외부 캐시 DB라면 주소, 포트
  (`CORVUS_REDIS_PORT`), 네트워크, 비밀번호를 확인하세요. 로그의 `auth: WRONGPASS`는 비밀번호
  (`CORVUS_REDIS_PASSWORD`)나 사용자 이름이 틀렸다는 뜻이며, 사용자 이름이 원인인 경우가 많습니다.
  `requirepass`만 쓰거나 비밀번호가 없는 서버에는 `CORVUS_REDIS_USER=default`가 필요합니다.

두 상태 모두 접속 대기열이 켜져 있는 동안 알림(**캐시 DB 스크립트 실행 불가**, **캐시 DB 연결 끊김**)이
울립니다.

## 스트림이 응답하지 않습니다

브리지 네트워크에서는 `docker-compose.yml`에서도 포트를 공개해야 합니다.
[스트림](../proxy/streams.md#publish-the-port)을 참고하세요.

## 스트림 연결이 바로 끊기거나 TLS가 경고와 함께 실패합니다 { #stream-refused }

클라이언트 주소가 [차단](../security/bans.md)되었을 가능성이 큽니다. 스트림은 차단된 클라이언트의
연결을 데이터 전에 닫고(TCP), TLS 핸드셰이크를 경고와 함께 실패시키며(인증서가 있는 스트림), 데이터그램을
버립니다(UDP). **IP 차단**에서 그 주소를 찾고, 게이트웨이 로그에서
`stream 3: refused 5 connections from banned addresses` 같은 줄을 확인하세요. 모든 클라이언트가
거부된다면 모두 한 주소(예: Docker userland proxy의 브리지 게이트웨이 주소)로 들어오고 있을 수 있습니다.
[스트림 → IP 차단](../proxy/streams.md#ip-bans)을 참고하세요.

## HTTP/3가 쓰이지 않습니다 { #http3-not-used }

브라우저는 `Alt-Svc` 헤더로 HTTP/3를 알게 된 뒤에야 쓰기 때문에, 첫 방문은 항상 TCP입니다. 계속 바뀌지 않는다면
다음을 확인하세요.

- 호스트에서 **HTTP/3**가 켜져 있어야 하고, 호스트의 인증서 파일이 있어야 합니다(아직 발급 중인 주문은 해당되지
  않습니다). 게이트웨이가 `CORVUS_HTTP3=off`로 실행 중이면 콘솔의 스위치 아래에 경고가 표시됩니다.
- TCP로 `curl -sI https://<호스트>/`를 실행하면 `alt-svc: h3=":443"; ma=86400`이 보여야 합니다. 포트가 다르다면
  `CORVUS_HTTP3_PORT` 설정 때문입니다.
- UDP 443이 게시되어 있어야 하고(`443:443/udp`), 경로상의 모든 방화벽(호스트, 클라우드, 공유기)에서 열려 있어야
  합니다. UDP가 막혀도 오류는 아니며, 브라우저는 TCP를 계속 씁니다.
- Cloudflare나 PROXY protocol을 쓰는 로드 밸런서 뒤에서는 HTTP/3가 Corvus가 아니라 그곳에서 끝납니다.
  [HTTP/3](../proxy/http3.md#limits)를 참고하세요.

## 로그에 `sendfile() failed (9: Bad file descriptor)`가 보입니다

무시해도 됩니다. 백엔드가 업로드를 다 읽기 전에 응답한 것이며, 요청 자체는 정상적으로 끝났습니다.

## 로그는 어디에 있나요?

Corvus는 여러 종류의 로그를 남깁니다:

- **컨테이너 로그** — `level=… msg=…` 형태의 제어 평면 메시지와 nginx 오류:

  ```bash
  docker compose logs corvus
  ```

  `--since 1h`나 `--tail 200`을 붙이면 범위를 좁힐 수 있습니다. 찾아볼 만한 줄:
  `setup_token`(최초 실행 시 관리자 설정 토큰), `GATEWAY DOWN`(게이트웨이 시작 실패),
  `RESTORED FROM BACKUP`(백업에서 복원됨), `bind()`(포트가 이미 사용 중 —
  [포트가 이미 사용 중](#deploy-port-in-use) 참고). 기본 compose 파일은 최대 10 MB
  파일 3개까지만 유지합니다. 이 로그의 nginx 오류에는 전체 요청 줄이 들어갈 수 있으니
  [트래픽 관제](../operations/traffic.md#request-logs)의 경고를 참고하세요.
- **요청 로그** — 콘솔의 **트래픽 관제 → 요청 로그**에서 볼 수 있습니다. 디스크에는
  `./data/history/logs/access-YYYY-MM-DD.jsonl`로 남으며, UTC 기준 하루에 한 파일씩,
  지난 날짜는 `.jsonl.gz`로 압축됩니다. 하루치 전체는 **데이터 보관 → 요청 로그 파일**에서
  내려받을 수 있습니다. 로그 모드와 보관 설정은 [트래픽 관제](../operations/traffic.md)를
  참고하세요.
- **보안 이벤트** — **트래픽 관제 → 이벤트**와 **보안 규칙 → 규칙 이벤트**에서 볼 수 있습니다.
- **감사 로그** — 누가 무엇을 바꿨는지 **감사 로그** 페이지에서 볼 수 있으며 365일간
  보관됩니다. [사용자](../operations/users.md#audit-log)를 참고하세요.
- **배포 이력** — 콘솔의 **배포 이력** 페이지에서 거부된 설정의 nginx 출력을 볼 수 있습니다.

그래도 해결되지 않나요? Corvus 버전과 관련 로그 줄을 담아
[이슈를 등록하세요](https://github.com/corvus-gateway/corvus/issues)(공유하고 싶지 않은 도메인과 IP는
지우세요).
