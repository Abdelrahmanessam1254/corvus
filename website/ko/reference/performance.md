---
description: "2 vCPU에서 측정한 Corvus 벤치마크: 기본 프록시, 보안 규칙, HTTPS, 접속 대기열, 챌린지의 초당 요청 수, 지연 시간, 메모리를 순수 nginx, Nginx Proxy Manager, Traefik, ModSecurity와 OWASP CRS를 쓴 nginx, CrowdSec 바운서와 나란히 봅니다. 측정 방법, 결과, 주의할 점."
---

# 성능

Corvus는 [벤치마크 워크플로](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md)로
측정합니다. 이 워크플로는 순수 nginx 리버스 프록시, 기능을 단계별로 켠 Corvus, Nginx Proxy Manager,
Traefik, ModSecurity와 OWASP Core Rule Set을 쓴 nginx, CrowdSec 바운서를 쓴 OpenResty를 같은 머신에서
같은 부하로 하나씩 차례로 실행합니다. 이 문서는 측정 방법과 가장 최근에 공개한 수치, 그리고 이
수치로 알 수 없는 것을 설명합니다.

## 결과 { #results }

**2026년 12월 22일 측정.** GitHub 호스팅 `ubuntu-24.04` 러너(4 vCPU Intel Xeon 6975P-C)에서 커밋
`522c6ab`의 Corvus로 측정했습니다. 게이트웨이는 각각 **2 vCPU**에 고정하고, 부하 생성기와 백엔드는
나머지 두 개에서 실행했으며, keep-alive 연결 64개로 시나리오마다 20초 동안 3바이트 응답을 주는
`GET /`를 요청했습니다. 모든 행은 한 번의 실행에서 나온 값입니다.

| 시나리오 | req/s | p50 | p99 | 메모리 |
|---|---:|---:|---:|---:|
| nginx 1.28 리버스 프록시(기준) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus, 기본 호스트 | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus, 기본 호스트, 브라우저 요청 헤더와 쿠키 | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus, 공격 차단 켬(규칙 없음) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus, 규칙 30개 + CIDR 1,000개 목록 + 공격 차단 + 헤더 + Rate Limit | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus, HTTPS, 요청마다 새 TLS 핸드셰이크 | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus, 접속 대기열(입장한 방문자) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus, 챌린지 규칙(통과 쿠키가 있는 방문자) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17, 기본 호스트 | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits 켬 | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8, 기본 라우터 | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8, Rate Limit + 헤더 미들웨어(WAF 없음) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8, HTTPS (ECDSA P-256), keep-alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8, HTTPS, 요청마다 새 TLS 핸드셰이크 | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0(PL1), 탐지 전용 | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0(PL1), 차단 모드 | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + CrowdSec 바운서 1.2.5 + 로컬 API, 빈 결정 목록 | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

WAF 행은 역할 기준의 비교이며 탐지 범위의 비교가 아닙니다. 편집증 수준(PL) 1의 OWASP CRS는 Corvus에
내장된 공격 패턴보다 훨씬 많은 공격 유형을 다루고 응답도 검사합니다. CrowdSec 바운서는 클라이언트
주소만 확인합니다. CrowdSec 행은 OpenResty와 로컬 API 컨테이너를 합한 값입니다.
[Coraza](https://coraza.io/) WAF 플러그인을 쓴 Traefik은 표에 없습니다. 연결 64개에서 메모리가 몇 초
만에 13 GB를 넘었고 커널이 프로세스를 종료했으므로, 그 구성에서 나온 수치는 WAF의 성능을 보여 주지
않습니다([자세히](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md#how-the-waf-scenarios-are-set-up)).

이 측정에서 알 수 있는 것:

- **Corvus와 순수 nginx.** 기본 호스트는 nginx 처리량의 약 55 %를 냅니다. 브라우저가 보통 보내는
  요청 헤더 13개와 쿠키 4개를 붙이면 약 36 %입니다. Corvus는 모든 헤더 값과 쿠키에 공격 패턴을
  검사하고, 다른 행은 `Host` 헤더만 보냅니다. nginx는 이 헤더로 측정하지 않았으므로 이런 요청에서
  nginx와의 차이는 측정되지 않았습니다. 공격 차단만 켜면 기본 호스트보다 몇 %
  줄어드는 정도이고, 전체 보호 기능(CIDR 1,000개 목록을 포함한 규칙 30개, 공격 차단, 보안 헤더,
  Rate Limit)을 켜면 기본 호스트보다 약 22 % 줄어 nginx의 약 43 %가 됩니다.
- **Nginx Proxy Manager**는 "Block Common Exploits"를 켜든 끄든 nginx의 약 10 %입니다. keep-alive
  연결 풀을 재사용하지 않고 요청마다 백엔드 연결을 새로 열며, p99 지연 시간은 50 ms 안팎입니다.
  기본 설정에서 Corvus는 약 5.5배, 전체 보호 기능을 켜고도 약 4.3배 많은 요청을 처리합니다.
- **Traefik**은 기본 라우터로 nginx의 약 20 %입니다. 따라서 Corvus 기본 호스트는 약 2.8배, keep-alive
  HTTPS에서는 약 2.5배 많은 요청을 처리합니다. 메모리는 Traefik이 더 적게 씁니다(50 MB 대 94 MB).
  새 TLS 핸드셰이크는 Traefik이 초당 약 10 % 더 많이 처리하지만, 이 행에서는 두 게이트웨이 모두
  CPU를 다 쓰지 않았습니다(주의할 점 참고).
- **ModSecurity와 CRS를 쓴 nginx**는 탐지 전용과 차단 모드 모두 약 2,700 req/s(nginx의 약 1.8 %)입니다.
  약 25 ms의 지연 시간은 연결 64개에서 이 처리량이 나올 때 생기는 값입니다. 공격 차단을 켠 Corvus는
  약 30배 많은 요청을 처리하지만, 탐지 범위는 훨씬 좁습니다.
- **CrowdSec 바운서**와 로컬 API는 클라이언트 주소만 조회하므로 Corvus 기본 호스트보다 약 8 % 많은
  요청을 처리합니다(nginx의 약 60 %). 클라이언트 주소 하나에 대한 캐시된 결정이 1초마다 만료되므로
  p99가 더 높습니다.

메모리에는 Corvus의 컨트롤 플레인과 내장 접속 대기열 저장소가 포함됩니다. 같은 CPU 모델에서 한 번
더 실행한 결과는 처리량(req/s)이 이 수치와 약 2 % 안에서 일치했습니다(지연 시간 백분위수와 메모리는
더 많이 달랐습니다).

## 측정 방법 { #method }

모든 구성 요소를 한 머신에서, 호스트 네트워크로 실행합니다.

- **백엔드**: 메모리에서 `200 ok`를 응답하는 nginx 1.28. 접근 로그는 끕니다.
- **부하 생성기**: [wrk](https://github.com/wg/wrk)로 `GET /`를 연결 64개로 요청합니다. 시나리오마다
  5초 동안 예열한 뒤 20초 동안 측정합니다.
- **게이트웨이**: 제품을 한 번에 하나씩, 같은 CPU에 고정한 컨테이너로 실행합니다. CPU가 4개인
  러너에서는 wrk가 CPU 0, 백엔드가 CPU 1, 게이트웨이가 CPU 2와 3을 씁니다.
- **메모리와 CPU**: 측정하는 동안 게이트웨이 컨테이너를 `docker stats`로 샘플링합니다. 표의 메모리는
  가장 높았던 샘플입니다. CrowdSec 바운서는 OpenResty와 로컬 API 컨테이너를 합산합니다.
- **접근 로그**: 모든 게이트웨이에서 켭니다. Traefik은 기본값이 꺼짐이므로 비교를 위해 켰습니다(버퍼를
  쓰는 파일). 요청 경로에서 Traefik의 기본값과 다른 설정은 이것 하나입니다. 스크립트는 Traefik이
  주기적으로 새 버전을 확인하는 기능도 끄는데, 이는 프록시 동작과 무관한 외부 요청입니다.
- **WAF 동작 확인**: WAF 시나리오를 측정하기 전에 뻔한 공격 문자열이 든 요청 하나가 차단되거나(차단
  모드) 일치 항목으로 기록되어야(탐지 모드) 합니다. CrowdSec 바운서는 클라이언트 차단이 적용되었다가
  다시 풀려야 합니다. 그렇지 않으면 시나리오를 건너뛰므로, 동작하지 않는 WAF가 순수 프록시로 측정될
  수 없습니다.
- **프로토콜**: HTTP/1.1만 측정합니다. wrk가 HTTP/2와 HTTP/3을 지원하지 않으므로 둘은 측정하지
  않습니다.
- **버전**: nginx 1.28, Nginx Proxy Manager 2.17.0, Traefik 3.8.3, ModSecurity 3.0.18과 OWASP CRS
  4.31.0을 쓴 nginx 1.30.9(`owasp/modsecurity-crs` 이미지), CrowdSec Lua 바운서 1.2.5를 쓴 OpenResty
  1.31.9.1과 CrowdSec 1.8.3. 스크립트에서 모두 이미지 다이제스트로 고정합니다.

스크립트는 [`deploy/bench/bench.sh`](https://github.com/corvus-gateway/corvus/blob/main/deploy/bench/bench.sh)이며,
직접 실행해 볼 수 있습니다. CPU 사용량과 시나리오별 세부 사항이 담긴 워크플로의 전체 표는
[docs/benchmark.md](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md#latest-results)에 있습니다.

## 각 행의 의미 { #scenarios }

| 행 | 구성 |
|---|---|
| nginx 기준 | 순수 리버스 프록시: 업스트림 keep-alive 연결 풀, 버퍼를 쓰는 접근 로그 |
| Corvus, 기본 호스트 | 기본 설정의 프록시 호스트, HTTP. 공격 패턴은 탐지 전용으로 동작하며 일치 항목을 기록합니다 |
| Corvus, 브라우저 요청 헤더 | 기본 호스트에 브라우저가 보내는 것처럼 요청 헤더 13개와 쿠키 4개(그중 하나는 퍼센트 인코딩된 JSON)를 붙입니다. nginx는 이 헤더로 다시 측정하지 않습니다 |
| Corvus, 공격 차단 켬 | 공격 차단만 켜고 다른 것은 없는 호스트(규칙, 목록, 헤더, Rate Limit 없음) |
| Corvus, 규칙 30개 + … | 트래픽과 일치하지 않는 차단 규칙 30개, CIDR 1,000개가 든 IP 목록 하나, 공격 차단, 보안 헤더 `basic`, 도달하지 않는 100,000 r/s Rate Limit |
| Corvus, HTTPS keep-alive | 자체 서명 ECDSA P-256 인증서를 쓴 기본 호스트, HTTPS |
| Corvus, 새 TLS 핸드셰이크 | 위와 같되 `Connection: close`를 보내 요청마다 전체 핸드셰이크를 합니다 |
| Corvus, 접속 대기열 | 요청이 유효한 입장 쿠키를 가지고 있습니다 |
| Corvus, 챌린지 규칙 | 요청이 유효한 통과 쿠키를 가지고 있습니다 |
| Nginx Proxy Manager | 기본 설정의 프록시 호스트 하나, 그리고 "Block Common Exploits"를 켠 호스트. 워커 수는 게이트웨이 CPU 수에 맞춥니다 |
| Traefik, 기본 라우터 | 파일 프로바이더로 만든 라우터 하나와 서비스 하나, HTTP. nginx 기준, Corvus 기본 호스트와 비교할 수 있습니다 |
| Traefik, 미들웨어 | `rateLimit` 미들웨어(100,000 r/s, 도달하지 않음)와 Corvus의 `basic` 세트와 같은 응답 헤더 네 개를 넣는 `headers` 미들웨어. Traefik에는 내장 WAF가 없으므로 이 행은 보호 기능을 모두 켠 Corvus 행과 **동등하지 않습니다** |
| Traefik, HTTPS keep-alive | Corvus와 같은 인증서 파일을 쓴 기본 라우터, HTTPS |
| Traefik, 새 TLS 핸드셰이크 | 위와 같되 `Connection: close`를 보냅니다 |
| nginx + ModSecurity + CRS, 탐지 전용 | CRS 이미지의 기본값(편집증 수준 1, 이상 점수 임계값 5, 요청과 응답 본문 검사)에 `SecRuleEngine DetectionOnly`, nginx 설정은 기준과 같습니다. 공격 패턴이 탐지 전용인 Corvus 기본 호스트와 비교합니다 |
| nginx + ModSecurity + CRS, 차단 모드 | 위와 같되 `SecRuleEngine On`. 공격 차단을 켠 Corvus와 비교합니다 |
| OpenResty + CrowdSec 바운서 | 기본 설정 그대로인 CrowdSec Lua 바운서가 모든 클라이언트 주소를 로컬 CrowdSec API(에이전트 없음, Central API 없음)에 묻고 1초 동안 캐시합니다. 측정 중 결정 목록은 비어 있습니다. 모든 요청을 차단 목록과 대조하는 Corvus 기본 호스트와 비교합니다 |

측정 트래픽은 모든 행에서 같은 단순 `GET /`이므로, 요청이 차단될 때의 비용을 재는 행은 없습니다.

## 주의할 점 { #caveats }

- **러너 한 종류.** 모든 수치는 GitHub 호스팅 러너 한 종류(Intel Xeon 6975P-C)에서 나왔습니다. 호스팅
  러너는 CPU 모델이 그때그때 다른 공유 가상 머신이며, CPU가 다르면 행 사이의 비율도 달라집니다. 한
  번의 실행 안에서만 행끼리 비교하세요.
- **같은 머신의 부하 생성기.** wrk와 백엔드가 게이트웨이와 같은 머신에서(다른 CPU로) 실행됩니다.
- **아주 작은 응답.** keep-alive 연결로 3바이트 응답을 주고받으면 요청 하나당 오버헤드를 재게 됩니다.
  nginx보다 하는 일이 많은 게이트웨이에는 가장 불리한 조건입니다. 실제 페이지와 실제 백엔드에서는
  이 오버헤드가 전체 시간에서 차지하는 비중이 더 작습니다.
- **기본 구성.** 어떤 제품도 튜닝하지 않았습니다. 설정이 다르면 결과도 다릅니다.
- **WAF 행은 탐지 범위가 아니라 역할로 비교합니다.** CRS를 쓴 ModSecurity는 Corvus의 공격 패턴보다
  훨씬 많은 것을 검사하고, CrowdSec 바운서는 주소 외에는 아무것도 검사하지 않습니다. 이 행들은 각
  구성이 요청 경로에서 드는 비용을 보여 줄 뿐, 얼마나 잘 막는지는 보여 주지 않습니다.
- **포화 상태의 처리량.** keep-alive 행에서는 게이트웨이 CPU를 전부 썼습니다(2 vCPU의 약 200 %).
  따라서 이 수치는 2 vCPU에서의 상한이며, 일반적인 설치에 필요한 양도, 처리 용량을 보장하는 값도
  아닙니다. 새 핸드셰이크 행은 다릅니다. 게이트웨이가 200 % 중 Corvus는 124 %, Traefik은 146 %만
  썼으므로, 두 수치 모두 게이트웨이의 한계가 아니며 두 게이트웨이의 한계를 비교한 값도 아닙니다.
  요청마다 연결을 새로 여는 wrk가 CPU 하나에서 두 수치를 제한했을 가능성이 가장 높습니다(wrk의 CPU
  사용량은 기록하지 않았습니다). 워크플로의 전체 표에는 행마다 CPU % 열이 있으니 각 행을 이 값과
  함께 읽으세요.
- **TLS 핸드셰이크.** 핸드셰이크 행은 두 제품이 같은 키 교환 방식을 협상했을 때만 비교할 수 있습니다.
  어떤 방식이 선택되는지는 부하 생성기의 OpenSSL 버전에 따라 달라지며, 워크플로는 HTTPS 행마다
  협상한 프로토콜, 암호 스위트, 키 교환 그룹을 출력합니다(이번 측정에서는 둘 다 X25519).
  Traefik(Go)과 Corvus(OpenSSL)는 서로 다른 TLS 1.3 암호 스위트(AES-128-GCM과 AES-256-GCM)를
  선택하며, 이는 맞출 수 없습니다.
- **메모리.** 수치는 `docker stats`에서 가져오며, 컨테이너에 계산된 페이지 캐시가 포함됩니다.
  Traefik처럼 큰 단일 실행 파일은 실행할 때마다 값이 달라질 수 있어, 워크플로는 프로세스의 익명
  메모리도 함께 기록합니다.
- **기능은 비교하지 않습니다.** 벤치마크는 요청 경로만 측정합니다. 제품별 기능은
  [Corvus와 Traefik 비교](../compare/traefik.md)와 다른 [비교 문서](../compare/index.md)를 보세요.
