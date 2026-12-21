---
description: "Corvus 뒤에 Grafana를 두고 Corvus 로그인 페이지로 로그인하는 방법입니다. 프록시 호스트, X-Corvus-User를 쓰는 Grafana 인증 프록시, Grafana Live와 Origin 검사, whitelist, 로그인 없이 열 경로, 공유 대시보드를 설명합니다."
keywords: [Grafana, 리버스 프록시, 인증 프록시, X-Corvus-User, 헤더 인증, Grafana Live, WebSocket, whitelist, 공유 대시보드, 로그인 페이지]
---

# Corvus 뒤의 Grafana

Grafana는 리버스 프록시가 설정한 헤더로 사용자를 로그인시킬 수 있습니다. Grafana의 *인증
프록시*(auth proxy)입니다. Corvus도 그 헤더를 보낼 수 있습니다. 프록시 호스트에서 **로그인
페이지**를 쓰고 **로그인 방식**을 **로그인 사용자**로 고른 뒤 **앱에 사용자 이름 전달**을 켜면,
로그인한 사용자의 이름을 `X-Corvus-User`로 보냅니다. 이 페이지는 둘을 이어, Corvus 로그인
페이지에서 한 번 로그인하면 같은 사용자로 Grafana까지 바로 들어가게 합니다.

이 방식이 안전하려면 두 가지가 지켜져야 합니다. Grafana는 그 헤더를 믿으므로 Corvus를 거쳐서만
닿아야 하고, 헤더가 이름으로 기존 Grafana 계정을 고르므로 Corvus 사용자 이름과 Grafana 로그인을
의도적으로 맞춰야 합니다.

!!! note "실제로 돌려 보고 확인한 내용"
    로그인 흐름, 헤더 위조 검사, `/api/health`, 서비스 계정용 별도 호스트, `/api/live/ws`
    핸드셰이크는 **Grafana 13.4.0**(OSS)을 **Corvus 1.10.17** 뒤에 두고 2026-12-20에
    시험했습니다. 공유 대시보드 경로와 로그아웃 리디렉션은 Grafana 13.4.0 문서와 소스로
    확인했습니다. 설정 이름은 Grafana 13.4 기준입니다.

## 1. 프록시 호스트 추가하기 { #add-the-proxy-host }

Grafana에는 `grafana.example.com` 같은 전용 서브도메인을 주세요. 이 안내는 하위 경로가 아니라
도메인 루트를 씁니다.

`grafana` 서비스를 Corvus와 공유하는 Docker 네트워크에 두고(방법은
[Corvus를 다른 컨테이너와 연결하기](../getting-started/first-host.md#before-you-start) 참고),
프록시 호스트를 만듭니다.

| 항목 | 값 |
|---|---|
| 도메인 | `grafana.example.com` |
| 프로토콜 | `http` |
| 호스트 / IP | Grafana 컨테이너 이름, `grafana` |
| 포트 | `3000` |
| WebSocket 지원 | 켬(새 호스트의 기본값) |

**TLS** 섹션에서 Let's Encrypt 인증서를 요청(또는 기존 인증서 선택)하고 **HTTPS로 강제 이동**을
켭니다. 아직 인증서가 없다면 [인증서](../proxy/certificates.md)를 참고하세요.

Corvus가 Grafana를 서비스하기 시작하면 Grafana 서비스에서 게시하던 `3000:3000` 포트를
지우세요.

```yaml
services:
  grafana:
    networks:
      - proxy
#    ports:
#      - "3000:3000"   # Corvus가 서비스하면 지웁니다

networks:
  proxy:
    external: true
```

여기서는 이 포트를 지우는 일이 특히 중요합니다. 3절의 인증 프록시를 켜면 Grafana는
`X-Corvus-User`를 곧 로그인한 사용자로 받아들입니다. 3000 포트에 직접 닿을 수 있는
사람은, Docker 네트워크에서든 게시한 포트를 통해서든, 자기 `X-Corvus-User: admin` 헤더를 보내
Grafana의 내장 관리자가 될 수 있습니다. Corvus는 자기를 거쳐 온 요청에서 그 헤더를
지우지만([서비스가 받는 헤더](../proxy/proxy-hosts.md#what-your-service-receives) 참고),
Corvus를 우회하는 포트는 막을 수 없습니다. 아래의 whitelist는 Grafana가 헤더를 받아들일
상대를 좁혀 줄 뿐이고, 게시한 포트를 지우는 것이 근본적인 조치입니다.

## 2. 리버스 프록시용 Grafana 설정하기 { #configure-grafana }

링크와 리디렉션이 공개 주소를 쓰도록 `grafana` 서비스에 공개 URL을 설정합니다.

```yaml
    environment:
      - GF_SERVER_ROOT_URL=https://grafana.example.com/
```

Grafana의 [리버스 프록시 튜토리얼](https://grafana.com/tutorials/run-grafana-behind-a-proxy/)과
기본 `root_url`처럼 끝에 `/`를 붙이세요. 나머지 `[server]` 설정은 Grafana
[설정 참고](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/#root_url)를
보세요.

프록시 호스트의 **WebSocket 지원**은 켜 두어야 합니다. 새 호스트에는 기본으로 켜져 있고,
Nginx Proxy Manager에서 가져온 호스트는 NPM에서 꺼져 있었다면 여전히 꺼져 있습니다.
**WebSocket 지원**이 켜져 있고 **업스트림 타임아웃**을 비워 두면 Corvus는 기본 업스트림
읽기·쓰기 타임아웃을 60초에서 1시간으로 늘려, 조용한 Live 연결이 1분마다 끊기지 않게 합니다
([전달 대상](../proxy/proxy-hosts.md#forward-target) 참고).

Grafana Live는 `/api/live/ws` WebSocket을 씁니다. 업그레이드할 때 Grafana는 브라우저가 보낸
`Origin` 헤더를 검사합니다. Grafana 13.4는 다음 경우에 연결을 받아들입니다.

- 요청에 `Origin` 헤더가 없을 때
- Origin의 호스트가 요청의 `Host` 헤더와 같을 때(Corvus는 브라우저가 보낸 `Host`를 포트까지
  그대로 넘깁니다 — [서비스가 받는 헤더](../proxy/proxy-hosts.md#what-your-service-receives) 참고)
- Origin이 설정한 `root_url`과 맞을 때
- Origin이 `[live] allowed_origins`의 항목과 맞을 때
  ([Grafana Live 설정](https://grafana.com/docs/grafana/latest/setup-grafana/set-up-grafana-live/) 참고)

Corvus 뒤의 보통 설정은 통과합니다. 브라우저는 `Origin: https://grafana.example.com`을 보내고
Corvus는 `Host: grafana.example.com`을 넘기기 때문입니다. 브라우저의 WebSocket 연결이 실패하고
Grafana 로그에 *"Request Origin is not authorized"*가 남으면 그 Origin을
`GF_LIVE_ALLOWED_ORIGINS`에 추가하세요.

```yaml
    environment:
      - GF_LIVE_ALLOWED_ORIGINS=https://grafana.example.com
```

`allowed_origins`는 추가로 받아들일 Origin을 쉼표로 구분해 적는 목록이며 브라우저의 `Origin`
헤더와 맞대어 봅니다. 공개 주소에 포트가 있다면 포트까지 적으세요(예:
`https://grafana.example.com:8443`). `*`는 모든 Origin을 받아들이므로 공개 호스트에는 쓰지
마세요. Origin 검사를 따로 끄는 설정은 없습니다. 거부된 업그레이드는 `403`으로 답하고,
브라우저에는 WebSocket 핸드셰이크 실패로 보입니다.

## 3. Corvus 로그인 페이지로 로그인하기 { #login-page-auth-proxy }

Corvus가 사용자 이름을 넘기려면 먼저 방문자가 누구인지 알아야 합니다.

1. 메뉴의 *보안* 아래 **로그인 사용자**에서 그룹을 하나 만들고(예: `grafana-users`) 사람들을
   그 그룹에 넣습니다([로그인 사용자 만들기](../security/login-page.md#set-up-sign-in-users) 참고).
2. Grafana 프록시 호스트를 편집해 **보호** 섹션으로 갑니다.
3. **로그인 요구**를 **로그인 페이지**로, **로그인 방식**을 **로그인 사용자**로 정합니다.
   **허용 그룹**을 고르고 **앱에 사용자 이름 전달**을 켭니다.
4. **저장 및 배포**를 누릅니다.

**로그인 사용자** 방식이어야 합니다. **PIN·비밀번호 하나** 방식에는 사용자 이름이 없으므로
Corvus는 그 방식에서 `X-Corvus-User`를 보내지 않습니다. 자세한 내용은
[앱에 사용자 이름 전달](../security/login-page.md#pass-the-user-name-to-the-app)을 참고하세요.

`grafana` 서비스에 다음을 추가합니다.

```yaml
    environment:
      - GF_AUTH_PROXY_ENABLED=true
      - GF_AUTH_PROXY_HEADER_NAME=X-Corvus-User
      - GF_AUTH_PROXY_HEADER_PROPERTY=username
      - GF_AUTH_PROXY_AUTO_SIGN_UP=true
      - GF_AUTH_PROXY_WHITELIST=172.30.250.10/32
      - GF_USERS_AUTO_ASSIGN_ORG_ROLE=Viewer
      # 선택 사항:
      - GF_AUTH_DISABLE_LOGIN_FORM=true
      - GF_AUTH_SIGNOUT_REDIRECT_URL=https://grafana.example.com/__corvus/login
```

설정 이름은 Grafana의 `[auth.proxy]`, `[auth]`, `[users]` 설정이며 Grafana의
[인증 프록시 인증 설정](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/auth-proxy/)과
[설정 참고](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/)에
문서화되어 있습니다. 설정을 바꾼 뒤 Grafana를 다시 시작하세요.

- `GF_AUTH_PROXY_ENABLED=true`는 인증 프록시를 켭니다.
  `GF_AUTH_PROXY_HEADER_NAME=X-Corvus-User`는 읽을 헤더, `GF_AUTH_PROXY_HEADER_PROPERTY=username`은
  헤더에 사용자 이름이 들어 있다는 뜻입니다(다른 값은 `email`입니다).
- `GF_AUTH_PROXY_AUTO_SIGN_UP=true`는 처음 로그인할 때 Grafana 사용자를 만듭니다.
  `GF_USERS_AUTO_ASSIGN_ORG_ROLE=Viewer`는 새 사용자가 기본 조직에서 받을 역할이며 기본값이
  `Viewer`입니다. 더 많은 권한이 필요한 사람은 나중에 Grafana에서 승격하세요.
- `GF_AUTH_PROXY_WHITELIST=...`는 `[auth.proxy] whitelist`입니다. Grafana가 헤더를 받아들일 IP
  주소나 CIDR 대역을 쉼표로 구분해 적습니다. Grafana는 `X-Forwarded-For`가 아니라 Grafana에
  직접 연결한 상대의 주소를 확인합니다. Corvus 뒤에서는 그 주소가 Docker 네트워크에 있는
  Corvus 컨테이너의 주소입니다. 목록이 비어 있으면 어느 상대에게서든 헤더를 받아들이므로
  반드시 설정하세요.

컨테이너는 다시 만들 때 주소가 바뀔 수 있습니다. 그래서 공유 네트워크에서 Corvus에 고정
주소를 주고 그 주소만 whitelist에 넣거나, 네트워크의 대역(예: `172.30.250.0/24`)을
whitelist에 넣습니다. 대역을 넣으면 주소가 바뀌어도 계속 동작하지만, 그 네트워크의 모든
컨테이너를 신뢰하게 됩니다.

Docker는 서브넷을 지정해 만든 네트워크에서만 `ipv4_address`를 받아들입니다. [Cloudflare
Tunnel 안내](cloudflare-tunnel.md)처럼 공유 네트워크를 서브넷과 함께 만드세요.

```bash
docker network create --subnet 172.30.250.0/24 proxy
```

그다음 Corvus는 `default` 네트워크에 그대로 두고 `proxy`에서 고정 주소를 줍니다.
Grafana에는 `proxy`만 있으면 됩니다.

```yaml
services:
  corvus:
    networks:
      default: {}
      proxy:
        ipv4_address: 172.30.250.10
  grafana:
    networks:
      - proxy

networks:
  proxy:
    external: true
```

서브넷과 주소는 환경에 맞게 바꾸세요. `proxy` 네트워크가 서브넷 없이 이미 있다면 그
네트워크에는 `ipv4_address`를 쓸 수 없으므로, 서브넷이 있는 새 네트워크를 만들거나 기존
네트워크의 대역을 whitelist에 넣으세요. 네트워크의 `Subnet`은
`docker network inspect <이름>`에서 확인합니다.

!!! warning "Corvus 사용자 이름은 Grafana 로그인이나 이메일과 같을 수 있습니다"
    Corvus 로그인 사용자의 이름이 이미 있는 Grafana 사용자의 로그인이나 이메일과 같으면 그
    Grafana 사용자로 로그인됩니다. Grafana는 이 값을 이메일과 로그인으로 차례로 찾으며
    이메일을 먼저 확인합니다. 내장 `admin` 계정의 기본 이메일은 `admin@localhost`이고 Corvus
    사용자 이름에는 `@`가 허용되므로, `admin`, `admin@localhost` 또는 기존 Grafana 사용자의
    이메일을 이름으로 쓴 Corvus 사용자도 그 Grafana 사용자로 로그인됩니다. Corvus 사용자
    이름은 소문자, 숫자, `. _ @ -`로 이루어지고(첫 글자는 문자나 숫자) 대소문자를 구별하지
    않습니다. Grafana 로그인이나 이메일과 의도적으로 맞추고, 그 계정을 넘겨줄 뜻이 아니라면
    그런 이름의 Corvus 로그인 사용자는 만들지 마세요.

- **`GF_AUTH_DISABLE_LOGIN_FORM=true`** (선택)는 Grafana 자체의 로그인 폼을 숨깁니다. HTTP
  기본 인증을 끄거나 whitelist·네트워크 분리를 대신하지 않으므로, 4절의 로그인 페이지가 없는
  호스트 관련 주의를 보세요. 어느 경우든 3000 포트는 게시하지 마세요.
- **`GF_AUTH_SIGNOUT_REDIRECT_URL=https://grafana.example.com/__corvus/login`** (선택)는
  `[auth] signout_redirect_url`입니다. Grafana에서 **Sign out**을 누르면 브라우저가 Corvus
  로그인 페이지로 이동합니다. 다만 Grafana의 로그아웃이 Corvus 세션을 끝내지는 않습니다.
  Corvus 세션이 아직 살아 있으면 `/__corvus/login`은 **로그인되어 있습니다.**와 **계속**,
  **로그아웃**을 보여 줍니다. 그 화면에서 **로그아웃**을 눌러야 Corvus 세션이 끝납니다. 이
  값에는 `/__corvus/logout`이 아니라 `/__corvus/login`을 넣으세요. Corvus 자신의 로그아웃
  버튼은 `/__corvus/logout`으로 POST 요청을 보냅니다.

## 4. 로그인 없이 열 경로 { #paths-without-sign-in }

Grafana 프록시 호스트의 **로그인 없이 열 경로**는 접두사 목록이며 최대 20개입니다. 브라우저
세션이 없는 클라이언트가 실제로 필요한 경로만 넣으세요.

**상태 확인.** `/api/health`를 넣습니다. Grafana의 `GET /api/health`는 세션 없이
`database: "ok"`와 버전을 돌려줍니다
([Health API](https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/api-legacy/other/)).
그러면 업타임 모니터가 Corvus의 로그인 페이지 대신 Grafana의 응답을 받습니다.

**`/api/`는 넣지 마세요.** 예외 경로로 들어온 요청은 로그인 페이지가 세션을 보기 전에
통과하므로, 로그인한 브라우저에서 보낸 요청이라도 `X-Corvus-User`를 받지 못합니다. `/api/`
전체를 열면 브라우저의 API 호출과 `/api/live/ws`가 헤더 없이 Grafana에 닿아 익명 요청이 되고,
Grafana는 `401`로 답하며 대시보드가 데이터를 불러오지 못합니다. 같은 접두사가 Grafana의
인증된 관리 API 앞에 세운 Corvus 로그인 관문도 없애는 셈입니다. `/api/`는 닫아 두고
`/api/health`만 넣으세요([로그인 없이 열 경로](../security/login-page.md#paths-without-sign-in) 참고).

[보안 규칙](../security/rules.md)의 허용 규칙에서 **Basic 인증도 건너뛰기**를 켜면 비밀번호
보호와 마찬가지로 Corvus 로그인 페이지도 건너뜁니다. 그런 요청에는 `X-Corvus-User` 헤더가
전달되지 않으므로, Grafana가 사용자를 로그인시켜야 하는 클라이언트에는 쓰지 마세요.

**서비스 계정 토큰을 쓰는 스크립트.** 베어러 토큰은 Corvus 세션이 아니므로 로그인 페이지를
통과하지 못합니다. `curl -H "Authorization: Bearer <토큰>" https://grafana.example.com/api/search`는
Grafana가 토큰을 보기도 전에 Corvus가 `401 {"error":"login_required"}`로 답합니다. API에는
**로그인 페이지**를 켜지 않은 별도 프록시 호스트를 쓰세요. 예를 들어 `grafana-api.example.com`
→ `grafana:3000`입니다. 그래도 Corvus가 클라이언트가 보낸 `X-Corvus-User`는 지우므로 남는
인증은 Grafana 자신의 인증입니다. Grafana에서
[서비스 계정](https://grafana.com/docs/grafana/latest/administration/service-accounts/) 토큰을
만들어 `Authorization: Bearer <토큰>`으로 부르면 되고, 토큰이 없으면 Grafana가
`401 Unauthorized`로 답합니다. 시험에서는 Viewer 토큰으로 `/api/search`가 그 두 번째 호스트를
거쳐 `200`으로 답했습니다. 이 호스트는 Corvus 로그인 페이지 없이 닿으므로 스크립트가 도는
주소만 허용하도록 제한하세요(예: 규칙이나 방화벽, 또는 공개하지 않기).

!!! warning "로그인 페이지가 없는 호스트에도 Grafana 자체 인증이 있습니다"
    Corvus **로그인 페이지**가 없는 프록시 호스트가 인증 없이 열리는 것은 아닙니다. Grafana의
    HTTP 기본 인증은 기본으로 켜져 있고, `GF_AUTH_DISABLE_LOGIN_FORM=true`는 로그인 폼만
    숨길 뿐 기본 인증을 끄지 않습니다. 인증 프록시가 앞에 있으면 보통 Grafana 폼으로 로그인할
    일이 없으므로 기본 관리자 비밀번호를 바꾸지 않았을 수 있고, 비밀번호가 아직 `admin`이면
    그 기본 `admin` 로그인이 그 호스트의 기본 인증으로 여전히 통할 수 있습니다. Grafana
    관리자에게 강한 비밀번호를 설정하세요. 처음 시작할 때 `GF_SECURITY_ADMIN_PASSWORD`를
    설정하고, 이미 시작한 뒤에는 Grafana에서 비밀번호를 바꿉니다. `GF_AUTH_BASIC_ENABLED=false`도
    고려할 수 있습니다. 서비스 계정 토큰은 기본 인증이 아니라 `Authorization: Bearer`
    헤더를 쓰므로 이 설정을 꺼도 계속 동작합니다. 이 내용은 아래의 API 호스트와 선택 사항인
    공유 대시보드 호스트를 포함해 로그인 페이지가 없는 모든 호스트에 적용됩니다.

**공유 대시보드.** Grafana의 공유 대시보드(Grafana 11.5 전에는 공개 대시보드였고, 경로에는
여전히 `public`이 들어갑니다)는 로그인 없이 열도록 만든 기능입니다. Grafana 13.4에서 공유
대시보드는 다음 익명 경로를 씁니다.

| 경로 | 용도 |
|---|---|
| `/public-dashboards/<accessToken>` | 공유 대시보드 페이지 |
| `/bootdata/<accessToken>` | 페이지의 부트 데이터 |
| `/api/public/dashboards/<accessToken>/` | 공유 대시보드 정의 |
| `/api/public/dashboards/<accessToken>/annotations` | 주석 |
| `/api/public/dashboards/<accessToken>/panels/<panelId>/query` | 패널 쿼리 |
| `/public/` | Grafana의 정적 JavaScript, CSS, 이미지 |

공유 대시보드를 로그인 페이지와 같은 호스트에 두려면 **로그인 없이 열 경로**에
`/public-dashboards/`, `/bootdata/`, `/api/public/dashboards/`, `/public/`를 넣습니다. 이렇게
하면 로그인한 사용자용 목록 페이지인 `/public-dashboards/list`의 HTML과 Grafana의 모든 정적
자산도 열립니다. 목록 페이지의 데이터와 `/api/dashboards/.../public-dashboards` 관리
API에는 Grafana 인증과 Corvus 로그인 페이지가 모두 필요합니다(예외 목록에 없습니다). 이보다
좁게 두고 싶다면 API 호스트처럼 로그인 페이지 없는 호스트를 하나 더 두면 됩니다(예:
`grafana-public.example.com` → `grafana:3000`). 공유
대시보드는 아무나 볼 수 있게 만든 것이고, 공유하지 않은 대시보드는 Grafana의 인증 화면 뒤에
남습니다.
[공유 대시보드](https://grafana.com/docs/grafana/latest/visualizations/dashboards/share-dashboards-panels/shared-dashboards/)를
참고하세요.

## 5. 제대로 됐는지 확인하기 { #check-that-it-worked }

로컬 네트워크 밖(예: 모바일 데이터)에서 확인합니다.

- 브라우저에서 `https://grafana.example.com/`을 열면 Corvus **로그인 페이지**로 이동합니다.
  허용 그룹의 사용자로 로그인하면 Grafana 자체 로그인 폼 없이 Grafana로 들어갑니다
  (`GF_AUTH_DISABLE_LOGIN_FORM=true`일 때).
- Corvus 세션 없이 헤더를 위조한 요청은 Grafana 관리자가 아니라 Corvus가 막습니다.

  ```bash
  curl -i -H 'X-Corvus-User: admin' https://grafana.example.com/api/user
  ```

  Corvus가 `401`과 `{"error":"login_required","message":"Sign in first"}`로 답합니다. 실제로
  Corvus에 로그인한 뒤 세션 쿠키와 함께 같은 요청을 보내면 `"login":"<사용자>"`,
  `"isGrafanaAdmin":false`인 Corvus 사용자의 응답이 돌아옵니다. 클라이언트가 보낸
  `X-Corvus-User`는 Corvus가 자기 값으로 바꿉니다.
- `curl https://grafana.example.com/api/health`는 로그인하지 않고도 `200`과
  `"database": "ok"`, `"version": "13.4.0"`(사용 중인 버전)을 돌려줍니다.
- Live를 지원하는 패널이 있는 대시보드를 엽니다. 새로고침 없이 갱신됩니다. 브라우저 개발자
  도구에서 `/api/live/ws` WebSocket이 `101 Switching Protocols`로 연결됩니다. 실패하면 2절의
  `allowed_origins` 해결 방법을 보세요. Corvus 세션 없이 연 WebSocket은 Corvus가 `401`로
  답하고, Host나 `root_url` 어느 쪽과도 맞지 않는 Origin은 Grafana가 `403`으로 거부합니다.
- 새 Grafana 사용자는 기본 조직에서 Viewer 역할을 받습니다. 필요하면 Grafana의
  Administration → Users and access에서 승격하세요.
- 로그아웃을 확인합니다. Grafana에서 **Sign out**을 누릅니다.
  `GF_AUTH_SIGNOUT_REDIRECT_URL`을 설정했다면 브라우저가 `/__corvus/login`을 엽니다. Corvus
  세션은 아직 살아 있으므로 그 화면은 **로그인되어 있습니다.**와 **계속**, **로그아웃**을
  보여 줍니다. 거기서 **로그아웃**을 눌러 Corvus 세션을 끝내세요. 그 뒤 Grafana를 다시 열면
  Corvus **로그인 페이지**가 나옵니다. 리디렉션 설정을 하지 않았다면 `/__corvus/login`에서
  직접 Corvus 로그아웃을 하면 됩니다.
