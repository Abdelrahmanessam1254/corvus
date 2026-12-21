---
description: "트래픽 관제로 호스트별·경로별 요청, 오류, 응답 시간을 실시간으로 봅니다."
---

# 트래픽 관제

**트래픽 관제**는 요청, 오류, 응답 지연을 호스트별·경로별로 실시간으로 보여 줍니다.

![트래픽 관제](../img/traffic.png){ .shot }

맨 위에서 호스트(또는 **모든 호스트**)와 기간을 고릅니다. **실시간**을 켜면 몇 초마다 페이지가
갱신됩니다.

## 개요

- **요청 수**, **오류율**, **p95** 지연, **차단**(Rate Limit과 공격 경로), **대기 처리**(접속 대기열에
  새로 줄을 선 방문자. 기다리는 동안의 새로고침은 다시 세지 않습니다), **송신량**
- 시간에 따른 **상태별 요청**과 **응답 지연**(p50 / p95 / p99)
- **호스트별**, **상위 경로**: 트래픽과 오류가 어디에 몰리는지

## 요청 로그 { #request-logs }

경로, IP, 유입 출처, UTM 값으로 요청을 검색하고, 상태로 거르고, **CSV**, **JSON**, **Combined 형식**(nginx의
표준 액세스 로그 형식, [방문자 통계](#visitor-statistics) 참고)로 내보낼 수 있습니다. 행을 누르면 시각,
전체 요청, IP, User-Agent, 유입 출처, UTM 값, 요청 참조 ID, 공격 패턴·본문 검사·Rate Limit·보안 규칙
결과, 차단 상태, 접속 대기열 판정, 그 요청에 적용된 [보안 예외](../security/exceptions.md) 같은 상세
정보가 보입니다. 요청, IP, User-Agent, 참조 ID에는 각각 복사 버튼이 있습니다.

### 참조 ID로 차단된 요청 찾기 { #request-reference }

차단·오류·챌린지 페이지에는 **참조 ID**(요청 ID, 16진수 32자)가 표시되고, 스크립트에 보내는 JSON 응답에는
`request_id`로 들어 있습니다. 검색창에 붙여 넣으면 그 요청만 보입니다. 최근 로그에 없으면 그날과 앞뒤
하루의 저장된 요청 로그에서 찾습니다(오래된 요청은 **요청 날짜**를 지정하세요). 차단되거나 챌린지를 받은
요청은 기본값인 **주요 요청만** 모드에서도 저장됩니다.

**적용된 예외**에는 그 요청에서 무언가를 바꾼 예외(`#12`)나 검사 건너뛰기 규칙(`보안 규칙 #7`)이 건너뛴
검사와 함께 표시되고, 그 의미(챌린지 건너뜀, 본문 읽지 않음, Rate Limit 건너뜀, 접속 대기열 건너뜀, 자동 차단
집계 안 함)가 이어집니다.

### 판정 { #decision }

상세 맨 위의 **판정** 칸은 무엇이 요청을 결정했는지 쉬운 말로 알려 줍니다. 어떤 검사가 거부하거나
챌린지를 요구했는지, 통과했는지, 예외 덕분에 통과했는지, 오류가 백엔드에서 왔는지를 보여 줍니다.
1.12.0부터 게이트웨이는 거부하거나 챌린지를 요구한 요청마다 결정한 검사를 기록하며(문장 아래에 표시),
그 전의 기록은 다른 필드로 설명합니다. 예외로 풀 수 있는 거부라면 운영자에게 **예외 만들기…**가
보입니다. [거부된 요청에서 예외 만들기](../security/exceptions.md#from-a-request)를 참고하세요. 보안 규칙이나
차단 목록 때문이라면 어디서 바꿔야 하는지 알려 줍니다.

| 기록된 값 | 의미 |
|---|---|
| `ban` | 차단 목록에 있는 클라이언트 |
| `rule:<id>` | 차단 규칙 `<id>` |
| `challenge@rule:<id>` | 챌린지 규칙 `<id>` |
| `challenge@under_attack`, `under_attack@retry` | 공격 대응 모드의 챌린지, 또는 확인되지 않은 봇에게 보낸 "잠시 뒤 다시 오기" |
| `bot`, `challenge@bot` | 검색엔진 봇 사칭: 거부 또는 챌린지 |
| `exploits:<분류>` | 요청 줄의 공격 패턴(`@decoded`: 디코딩한 요청 대상에서 발견) |
| `body:<id>@body`, `body:<id>@header` | 본문 검사 시그니처, 본문 또는 헤더에서 발견 |
| `body:too_large`, `body:encoded`, `body:<우회 id>` | 한도보다 큰 본문, 검사할 수 없는 본문, 우회 시도 |
| `login` | 호스트의 로그인 페이지 |
| `budget` | 클라이언트의 검사 예산 소진 |

Rate Limit과 접속 대기열은 각자의 필드로 설명합니다. 기록만 하는 탐지는 아무것도 남기지 않습니다. 이
값은 결정한 것만 가리킵니다. 공격 패턴을 기록만 한 요청에는 대신 `-`가 남습니다. 그래서 공격 패턴을
기록만 하는 호스트에서 나온 403은 Corvus의 거부가 아니라 백엔드의 응답으로 표시됩니다.

![요청 로그 상세](../img/traffic-logs.png){ .shot }

어떤 요청을 기록할지는 **데이터 보관 → 요청 로그 저장**에서 정합니다.

![데이터 보관](../img/retention.png){ .shot }

| 모드 | 기록 대상 |
|---|---|
| **주요 요청만** | 4xx/5xx 응답, 차단, 보안 탐지, 접속 대기열 대기 |
| **모든 요청** | 전부(바쁜 사이트는 하루에 몇 GB가 될 수 있습니다) |
| **저장 안 함** | 기록하지 않음 |

로그는 하루에 파일 하나로 기록되며, 지난 날짜의 파일은 압축됩니다. 용량 한도에 닿으면 가장 오래된
날짜부터 지웁니다. 통계와 이벤트는 따로 보관합니다(**데이터 보관** 참고).

| 설정 | 제어 대상 | 기본값 | 허용 범위 |
|---|---|---|---|
| **로그 보관 기간(일)** | 지정한 UTC 일수가 지난 요청 로그 파일을 삭제합니다. 오늘 기록 중인 로그 파일은 삭제하지 않습니다. | 14 | 1~365 |
| **로그 최대 용량(MB)** | 요청 로그 파일의 총 용량 한도입니다. 한도를 넘으면 가장 오래된 날짜 파일부터 삭제합니다(오늘 기록 중인 파일은 제외). | 1024 (1 GB) | 50 MB~1 TB (1048576) |
| **통계 보관 기간(일)** | 차트에 쓰이는 5분 단위 호스트별 트래픽 통계(SQLite 저장)의 보관 기간입니다. | 30 | 1~400 |
| **이벤트 보관 기간(일)** | 보안 이벤트와 보안 규칙 이벤트(SQLite 저장)의 보관 기간입니다. 기간과 별개로 각 테이블은 최대 1,000,000건으로 제한됩니다. | 30 | 1~400 |

정리 작업은 매시간 자동으로 실행되며, **데이터 보관**에서 설정을 저장한 직후에도 바로 실행됩니다.
**데이터 보관** 페이지는 **관리자** 계정에만 표시됩니다.

!!! tip "개인정보 보호"
    **네트워크 → 로그에서 IP 마스킹**을 켜면 로그와 내보낸 파일에서 클라이언트 IP의 마지막 부분을
    가립니다.

### 유입 출처와 UTM

방문자가 어디서 왔는지는 기록하되, 비밀이 담길 수 있는 URL 부분(비밀번호 재설정 토큰, OAuth 코드,
API 키, 검색어)은 기록하지 않습니다.

| 항목 | 기록하는 내용 | 예 |
|---|---|---|
| **유입 출처** | `Referer` 헤더의 출처(origin)만: 소문자로 바꾼 `scheme://host[:port]`. 경로, 쿼리, 프래그먼트, 사용자 이름은 기록하지 않습니다 | `https://www.google.com/search?q=…` → `https://www.google.com` |
| **UTM** | 쿼리 문자열의 `utm_source`, `utm_medium`, `utm_campaign`만(디코딩, 각 최대 100자, 제어 문자와 보이지 않는 서식 문자 제거) | `?utm_source=newsletter&token=…` → `utm_source = newsletter` |

나머지 쿼리 문자열은 기록하지 않습니다. 두 값 모두 게이트웨이(nginx)에서 먼저 줄인 뒤 넘기므로 전체
Referer와 다른 쿼리 파라미터는 요청 로그, 내보낸 파일, 통계에 들어가지 않습니다. Corvus 1.6 이전에
기록된 로그 줄에는 유입 출처와 UTM 값이 없습니다.

!!! warning "컨테이너 로그"
    이 내용은 요청 로그에만 해당합니다. 컨테이너 로그(`docker logs`)로 나가는 nginx 자체의 오류·경고
    메시지는 그 원인이 된 요청을 함께 적습니다(예: 요청 수 제한으로 거부된 요청, 응답하지 않는
    업스트림). 여기에는 **쿼리 문자열을 포함한 전체 요청 줄**과 **전체 Referer**가 들어갈 수 있습니다.
    컨테이너 로그는 민감한 정보로 다루고, 읽을 수 있는 사람과 Docker 로깅 드라이버의 보관 기간을
    제한하세요.

## 방문자 통계 { #visitor-statistics }

요청 로그로 방문자 수, 많이 본 페이지, 유입 출처를 보려면:

1. **데이터 보관 → 요청 로그 저장**에서 **모든 요청**을 고릅니다. (**주요 요청만**은 오류와 차단만
   남기므로 통계에는 부족합니다.)
2. 로그를 nginx **combined** 형식으로 내보냅니다.
    - **트래픽 관제 → 요청 로그 → Combined 형식**: 지금 필터에 맞는 최근 요청(최대 1000개)
    - **데이터 보관 → 요청 로그 파일 → Combined 형식**: 하루치 전체를 내려받으면서 변환. 이 페이지는
      **관리자** 계정에만 표시됩니다. 운영자 토큰으로 `GET /api/traffic/archives`로 날짜 목록을 받고
      `GET /api/traffic/archives/{name}?format=combined`로 파일을 내려받을 수 있습니다
      ([HTTP API](../reference/api.md) 참고).
3. [GoAccess](https://goaccess.io/) 같은 로그 분석 도구로 분석합니다.

    ```bash
    goaccess access-2026-11-18.log --log-format=COMBINED -o report.html
    ```

내보내는 형식은 표준인
`IP - - [시각] "METHOD /path?utm_source=… HTTP/1.1" status bytes "referrer" "user-agent"`입니다.
Corvus는 쿼리 문자열과 프로토콜 버전을 보관하지 않으므로, 쿼리에는 기록된 UTM 값만 들어가고(없으면
쿼리도 없음) 프로토콜은 항상 `HTTP/1.1`입니다. referrer는 기록된 출처이며 없으면 `-`입니다. **로그에서
IP 마스킹**을 켜면 트래픽 관제에서 내보낸 파일의 IP도 가려집니다.

!!! note "본격적인 웹 분석"
    액세스 로그는 사람이 아니라 요청을 셉니다. 브라우저 캐시나 CDN이 응답한 방문은 보이지 않고,
    봇과 브라우저를 확실히 구분하지 못하며, 화면 크기나 전환 같은 정보도 없습니다. 본격적인 웹
    분석이 필요하면 [Umami](https://umami.is/), [Plausible](https://plausible.io/), Google Analytics 4
    같은 도구를 Corvus와 함께 쓰세요. 요청 로그는 서버 쪽 기록으로 남습니다.

## 이벤트 { #events }

차단, Rate Limit, 챌린지, 서버 오류, 접속 대기열 대기, [로그인 페이지](../security/login-page.md)의
로그인 성공·실패를 시간순으로 보여 줍니다. 보안 규칙 일치는
**보안 규칙 → 규칙 이벤트**에도 나열됩니다.

## 접근 로그 유실 { #dropped-access-log-records }

게이트웨이는 접근 로그를 묶어서 컨트롤 플레인에 보내고, 이 때문에 요청을 기다리게 하지 않습니다. 컨트롤
플레인이 받을 준비가 안 되었거나(재시작 중) 처리가 밀리면, 또는 게이트웨이에 묶음을 보낼 타이머가 남지
않으면 그 기록은 버려집니다. 요청 자체는 평소대로 처리되었지만, 그 기록에 담긴 이벤트(공격 탐지, 규칙 일치,
로그인 실패)는 통계, 자동 차단, 알림에서 빠집니다.

버려진 기록은 셉니다. 대시보드의 **시스템 상태** 아래에 최근 1시간 동안 유실된 수가 나오고,
**접근 로그 유실** [알림](alerts.md)이 첫 건부터 울리며, `/metrics`가 `corvus_access_log_dropped_total`을
내보냅니다. 게이트웨이 로그에는 작업 프로세스마다 최대 1분에 한 번 경고가 남습니다. 계속 발생하면 컨트롤
플레인의 CPU 부하를 확인하세요.

## Prometheus

관리 포트의 `/metrics`가 Prometheus 메트릭을 내보냅니다. *조회자* 권한으로 [API 토큰](users.md#api-tokens)을
만들고 `Authorization: Bearer <token>`으로 수집하세요.

| 메트릭 | 레이블 | 설명 |
|---|---|---|
| `corvus_build_info` | `version` | Corvus 빌드 정보(항상 `1`) |
| `corvus_config_version` | — | 활성(배포된) 설정 버전 ID |
| `corvus_gateway_up` | — | 게이트웨이(OpenResty) 실행 여부 |
| `corvus_redis_up` | — | 캐시 DB(접속 대기열 상태) 연결 가능 여부 |
| `corvus_redis_scripting_ok` | — | 캐시 DB에 연결되고 접속 대기열의 Lua 스크립트를 실행할 수 있으면 `1`. `0`이면 접속 대기열이 대기시키지 않습니다([자세히](../reference/troubleshooting.md#queue-lets-everyone-in)) |
| `corvus_requests_total` | `host`, `class` (`2xx`, `3xx`, `4xx`, `5xx`) | 게이트웨이가 처리한 요청 수 |
| `corvus_blocked_total` | `host`, `kind` (`exploit`, `rule`, `body`, `rate_limit`) | 게이트웨이가 차단한 요청 수 |
| `corvus_client_entries_evicted_total` | — | 한도에 도달해 자리를 비우려고 버린 클라이언트별 탐지·요청 집계 수([자동 차단](../security/bans.md#how-detections-are-counted) 참고) |
| `corvus_request_duration_seconds` | `host`, `quantile` (`0.5`, `0.95`, `0.99`) | 최근 5분간 호스트별 요청 지연 시간 분위수 |
| `corvus_security_rule_hits_24h` | `rule_id` | 최근 24시간 보안 규칙 일치 횟수 |
| `corvus_access_queue_waiting` | `room` | 접속 대기열에서 대기 중인 방문자 수 |
| `corvus_access_queue_active` | `room` | 접속 대기열에서 현재 입장(활성) 중인 방문자 수 |
| `corvus_certificate_expiry_seconds` | `certificate`, `id` | 인증서 만료 시각(Unix 타임스탬프, 초) |
| `corvus_access_log_dropped_total` | — | 컨트롤 플레인이 시작된 뒤 게이트웨이가 전달하지 못한 접근 로그 수([설명](#dropped-access-log-records)) |
| `corvus_scenario_hits_total` | `scenario`, `mode`(`sim`, `on`) | 컨트롤 플레인이 시작된 뒤 [행동 시나리오](../security/behaviour.md) 적중 수: 시뮬레이션의 차단할 뻔함과 차단 |
| `corvus_scenario_dropped_total` | `scenario` | 분당 상한을 넘어 버린 행동 시나리오 적중 수 |
| `corvus_scenario_errors_total` | `scenario` | 게이트웨이의 행동 시나리오 오류 수(다음 설정 반영까지 그 워커에서 시나리오가 꺼짐) |
| `corvus_scenario_dict_evictions_total` | `dict`(`corvus_scn`, `corvus_scn_sim`) | 메모리가 가득 차 밀려난 행동 시나리오 항목 수(탐지를 놓칠 뿐 잘못 차단하지 않음) |
| `corvus_stream_ban_rejects_total` | `stream`(ID) | 컨트롤 플레인이 시작된 뒤 [스트림](../proxy/streams.md#ip-bans)에서 차단된 주소의 연결(UDP는 데이터그램)을 거부한 수 |
| `corvus_stream_bans_snapshot_ok` | — | 모든 스트림 워커가 현재 차단 목록을 쓰면(또는 차단을 적용하는 사용 중인 스트림이 없으면) `1`, 목록이 없거나 손상되었거나 오래되었거나 보고되지 않으면 `0` |
| `corvus_stream_bans_entries` | — | 스트림 차단 목록의 주소 범위 수(인접한 차단은 합쳐짐) |
| `corvus_stream_ban_check_errors_total` | — | 실패한 스트림 차단 검사 수(연결은 통과됨) |

`corvus_certificate_expiry_seconds`는 남은 기간이 아니라 만료 시각을 Unix 타임스탬프로 내보내므로,
경고 식에서는 `time()`을 빼야 합니다(예: 만료 14일 이내 경고):

```promql
corvus_certificate_expiry_seconds - time() < 14 * 86400
```

수집 설정 예시:

```yaml
scrape_configs:
  - job_name: corvus
    scheme: https
    authorization: { credentials: cvs_... }
    static_configs: [{ targets: ["corvus.example.com:9443"] }]
```
