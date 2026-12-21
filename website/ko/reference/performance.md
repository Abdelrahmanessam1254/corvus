---
description: "2 vCPU에서 측정한 Corvus 벤치마크: 기본 프록시, 보안 규칙, HTTPS, 접속 대기열, 챌린지의 초당 요청 수, 지연 시간, 메모리를 순수 nginx, Nginx Proxy Manager, Traefik과 나란히 봅니다. 측정 방법, 결과, 주의할 점."
---

# 성능

Corvus는 [벤치마크 워크플로](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md)로
측정합니다. 이 워크플로는 순수 nginx 리버스 프록시, 기능을 단계별로 켠 Corvus, Nginx Proxy Manager,
Traefik을 같은 머신에서 같은 부하로 하나씩 차례로 실행합니다. 이 문서는 측정 방법과 가장 최근에
공개한 수치, 그리고 이 수치로 알 수 없는 것을 설명합니다.

## 결과 { #results }

**2026년 11월 측정.** GitHub 호스팅 `ubuntu-24.04` 러너(4 vCPU AMD EPYC 9V45)에서 Corvus 1.5.0
코드로 측정했습니다. 게이트웨이는 **2 vCPU**에 고정하고, 부하 생성기와 백엔드는 나머지 두 개에서
실행했으며, keep-alive 연결 64개로 3바이트 응답을 주는 `GET /`를 요청했습니다.

| 시나리오 | req/s | p50 | p99 | 메모리 |
|---|---:|---:|---:|---:|
| nginx 1.28 리버스 프록시(기준) | 107,688 | 0.58 ms | 1.04 ms | 18 MB |
| Corvus, 기본 호스트 | 79,370 | 0.76 ms | 1.98 ms | 77 MB |
| Corvus, 규칙 30개 + CIDR 1,000개 목록 + 공격 차단 + 헤더 + Rate Limit | 55,304 | 1.09 ms | 2.93 ms | 81 MB |
| Corvus, HTTPS (ECDSA P-256), keep-alive | 63,506 | 0.95 ms | 2.19 ms | 85 MB |
| Corvus, HTTPS, 요청마다 새 TLS 핸드셰이크 | 4,847 handshakes/s | 5.32 ms | 10.35 ms | 93 MB |
| Corvus, 접속 대기열(입장한 방문자) | 56,695 | 1.09 ms | 2.17 ms | 90 MB |
| Corvus, 챌린지 규칙(통과 쿠키가 있는 방문자) | 59,174 | 1.03 ms | 2.39 ms | 89 MB |
| Nginx Proxy Manager 2.17, 기본 호스트 | 14,364 | 2.53 ms | 93.82 ms | 132 MB |
| Nginx Proxy Manager 2.17, Block Common Exploits 켬 | 14,384 | 2.41 ms | 83.40 ms | 134 MB |
| Traefik 3.8, 기본 라우터 | 아직 측정 전 | | | |
| Traefik 3.8, Rate Limit + 헤더 미들웨어(WAF 없음) | 아직 측정 전 | | | |
| Traefik 3.8, HTTPS (ECDSA P-256), keep-alive | 아직 측정 전 | | | |
| Traefik 3.8, HTTPS, 요청마다 새 TLS 핸드셰이크 | 아직 측정 전 | | | |

Traefik 시나리오는 이 측정 이후에 벤치마크에 추가했습니다. Traefik 행은 워크플로를 다음에 실행할 때
채우며, 모든 행이 한 머신의 한 번의 실행에서 나오도록 나머지 행의 수치도 그때 함께 바꿉니다.
그때까지 이 문서는 Traefik의 성능에 대해 아무것도 말하지 않습니다.

이 측정에서 Corvus는 순수 nginx 처리량의 약 4분의 3을 냈고, 보호 기능을 모두 켜면 여기서 약 30 %가
더 줄었습니다. Nginx Proxy Manager 2.17은 keep-alive 연결 풀을 재사용하지 않고 요청마다 백엔드
연결을 새로 열기 때문에 처리량이 낮습니다. 메모리에는 Corvus의 컨트롤 플레인과 내장 접속 대기열
저장소가 포함됩니다.

## 측정 방법 { #method }

모든 구성 요소를 한 머신에서, 호스트 네트워크로 실행합니다.

- **백엔드**: 메모리에서 `200 ok`를 응답하는 nginx 1.28. 접근 로그는 끕니다.
- **부하 생성기**: [wrk](https://github.com/wg/wrk)로 `GET /`를 연결 64개로 요청합니다. 시나리오마다
  5초 동안 예열한 뒤 20초 동안 측정합니다.
- **게이트웨이**: 제품을 한 번에 하나씩, 같은 CPU에 고정한 컨테이너로 실행합니다. CPU가 4개인
  러너에서는 wrk가 CPU 0, 백엔드가 CPU 1, 게이트웨이가 CPU 2와 3을 씁니다.
- **메모리와 CPU**: 측정하는 동안 게이트웨이 컨테이너를 `docker stats`로 샘플링합니다. 표의 메모리는
  가장 높았던 샘플입니다.
- **접근 로그**: 모든 게이트웨이에서 켭니다. Traefik은 기본값이 꺼짐이므로 비교를 위해 켰습니다(버퍼를
  쓰는 파일). 요청 경로에서 Traefik의 기본값과 다른 설정은 이것 하나입니다. 스크립트는 Traefik이
  주기적으로 새 버전을 확인하는 기능도 끄는데, 이는 프록시 동작과 무관한 외부 요청입니다.
- **프로토콜**: HTTP/1.1만 측정합니다. wrk가 HTTP/2와 HTTP/3을 지원하지 않으므로 둘은 측정하지
  않습니다.
- **버전**: nginx 1.28, Nginx Proxy Manager 2.17.0, Traefik 3.8.3. 스크립트에서 이미지 다이제스트로
  고정합니다.

스크립트는 [`deploy/bench/bench.sh`](https://github.com/corvus-gateway/corvus/blob/main/deploy/bench/bench.sh)이며,
직접 실행해 볼 수 있습니다.

## 각 행의 의미 { #scenarios }

| 행 | 구성 |
|---|---|
| nginx 기준 | 순수 리버스 프록시: 업스트림 keep-alive 연결 풀, 버퍼를 쓰는 접근 로그 |
| Corvus, 기본 호스트 | 기본 설정의 프록시 호스트, HTTP |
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

## 주의할 점 { #caveats }

- **공유 러너.** GitHub 호스팅 러너는 CPU 모델이 그때그때 다른 공유 가상 머신입니다. 절대 수치는
  실행할 때마다 달라지므로 한 번의 실행 안에서만 행끼리 비교하세요.
- **같은 머신의 부하 생성기.** wrk와 백엔드가 게이트웨이와 같은 머신에서(다른 CPU로) 실행됩니다.
- **아주 작은 응답.** keep-alive 연결로 3바이트 응답을 주고받으면 요청 하나당 오버헤드를 재게 됩니다.
  nginx보다 하는 일이 많은 게이트웨이에는 가장 불리한 조건입니다. 실제 페이지와 실제 백엔드에서는
  이 오버헤드가 전체 시간에서 차지하는 비중이 더 작습니다.
- **기본 구성.** 어떤 제품도 튜닝하지 않았습니다. 설정이 다르면 결과도 다릅니다.
- **포화 상태의 처리량.** 공개한 측정의 keep-alive 행에서는 게이트웨이 CPU를 전부 썼습니다(2 vCPU의
  약 200 %). 따라서 이 수치는 2 vCPU에서의 상한이며, 일반적인 설치에 필요한 양도, 처리 용량을 보장하는
  값도 아닙니다. 새 핸드셰이크 행은 다릅니다. 게이트웨이가 200 % 중 169 %만 썼으므로, 요청마다 연결을
  새로 여는 부하 생성기의 CPU 하나가 이 수치를 일부 제한합니다. 워크플로의 전체 표에는 행마다 CPU %
  열이 있으니 각 행을 이 값과 함께 읽으세요. Traefik 행의 CPU 사용량은 아직 알 수 없습니다.
- **TLS 핸드셰이크.** 핸드셰이크 행은 두 제품이 같은 키 교환 방식을 협상했을 때만 비교할 수 있습니다.
  어떤 방식이 선택되는지는 부하 생성기의 OpenSSL 버전에 따라 달라지며, 워크플로는 HTTPS 행마다
  협상한 프로토콜, 암호 스위트, 키 교환 그룹을 출력합니다. Traefik(Go)과 Corvus(OpenSSL)는 서로 다른
  TLS 1.3 암호 스위트(AES-128-GCM과 AES-256-GCM)를 선택하며, 이는 맞출 수 없습니다.
- **메모리.** 수치는 `docker stats`에서 가져오며, 컨테이너에 계산된 페이지 캐시가 포함됩니다.
  Traefik처럼 큰 단일 실행 파일은 실행할 때마다 값이 달라질 수 있어, 워크플로는 프로세스의 익명
  메모리도 함께 기록합니다.
- **기능은 비교하지 않습니다.** 벤치마크는 요청 경로만 측정합니다. 제품별 기능은
  [Corvus와 Traefik 비교](../compare/traefik.md)와 다른 [비교 문서](../compare/index.md)를 보세요.
