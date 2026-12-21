---
description: "공격, 응답 지연, 트래픽 급증, 인증서 문제를 감지하면 Slack, Discord, Teams, Telegram, Mattermost, 웹훅으로 알립니다."
---

# 알림

Corvus는 문제와 공격을 감시하다가 팀 채팅으로 알려 줍니다.

![알림](../img/alerts.png){ .shot }

## 1. 채널 추가

**알림 → 채널 → 채널 추가**를 열고 종류를 고릅니다.

| 종류 | 필요한 것 |
|---|---|
| Slack | Slack 앱 → *Incoming Webhooks* 사용 → 채널 선택 → Webhook URL 복사 |
| Mattermost | *Integrations* → *Incoming Webhook* 추가 → URL 복사 |
| Discord | 채널 설정 → *연동(Integrations)* → *웹후크(Webhooks)* → *새 웹후크* → URL 복사 |
| Microsoft Teams | 채널 → *Workflows* → "Post to a channel when a webhook request is received" → URL 복사 |
| Telegram | @BotFather에서 받은 봇 토큰, 그리고 봇을 초대한 채팅의 `chat_id` |
| Webhook | JSON `POST`를 받는 아무 URL. 비밀 값을 설정하면 요청에 HMAC 서명(`X-Corvus-Signature`)이 붙습니다 |

웹훅 URL, Telegram 봇 토큰, 서명용 비밀 값은 파일에서 읽게 할 수도 있습니다. Docker secret으로
마운트한 뒤 입력란에 `file:/run/secrets/<이름>`을 넣으세요. 알림을 보낼 때마다 파일을 읽으므로 파일만
교체하면 채널을 다시 저장하지 않아도 반영되며, 파일에서 읽은 URL도 직접 입력한 URL과 똑같이
검사합니다([파일에서 비밀 값 읽기](../proxy/certificates.md#secrets-from-a-file)).

```yaml
services:
  corvus:
    secrets:
      - slack_webhook
secrets:
  slack_webhook:
    file: ./secrets/slack_webhook   # https://hooks.slack.com/services/…
```

### 웹훅 형식

웹훅 채널은 `Content-Type: application/json`, `User-Agent: corvus-alerts`로 `POST`를 보냅니다.
본문은 하나의 JSON 객체입니다.

```json
{
  "source": "corvus-sentinel",
  "rule": "error_rate",
  "severity": "critical",
  "status": "firing",
  "title": "5xx error rate spike · app.example.com",
  "text": "Error rate over the last 5 min is 12.5% (50 of 400 requests returned 5xx). Check the backend.",
  "fields": { "Host": "app.example.com", "5xx": "12.5%", "Threshold": "5%" },
  "labels": { "rule": "error_rate", "key": "app.example.com" },
  "link": "https://corvus.example.com/traffic",
  "time": "2025-01-01T12:00:00Z"
}
```

- `severity`는 `info`, `warning`, `critical` 중 하나이고, `status`는 `firing`, `resolved`, `test` 중 하나입니다.
- `fields`는 라벨과 값을 짝지은 객체이며, 라벨은 전역 알림 설정의 알림 언어로 표시됩니다.
- **테스트 전송** 메시지는 `labels`가 `null`이고 `rule`은 `test`, `severity`는 `info`, `status`는 `test`입니다.
- `link`는 **관리 콘솔 주소**를 설정하지 않으면 빈 문자열입니다. `time`은 UTC 기준 RFC 3339 형식입니다.
- 해제된 알림의 `title`은 현지화된 접두사로 시작합니다. 알림 언어가 한국어이면 "해제됨 · "입니다.

채널에 비밀 값이 있으면 헤더가 두 개 더 붙습니다.

- `X-Corvus-Timestamp`: 초 단위 Unix 시간.
- `X-Corvus-Signature`: `sha256=` 뒤에 `<timestamp>.<원본 본문>`의 HMAC-SHA256(비밀 값이 키) 16진수 값.

검증하려면 타임스탬프, 점, 본문을 **받은 그대로**(JSON을 파싱하기 전) 이어 붙여 HMAC을 계산하고,
헤더 값과 상수 시간으로 비교하세요. 재전송 공격을 막으려면 오래된 타임스탬프(예: 5분 이상)는 거부합니다.

```python
import hashlib, hmac, time

def verify(secret: bytes, timestamp: str, body: bytes, signature: str) -> bool:
    if abs(time.time() - int(timestamp)) > 300:
        return False
    mac = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + mac, signature)
```

**최소 등급**을 고르고, 원하면 **받을 규칙**에서 일부 규칙만 고릅니다. 선택하지 않으면 모든 규칙의
알림을 받습니다. **테스트 전송**을 눌러 연결을 확인하세요.

알림은 목적지로 직접 전송됩니다(`HTTPS_PROXY` 같은 프록시 환경 변수는 쓰지 않습니다). Corvus 호스트
자신을 가리키는 주소(루프백, 클라우드 메타데이터 같은 링크 로컬)는 거부하며, 직접 운영하는
Mattermost 등을 위해 사설 네트워크 주소는 허용합니다.

## 2. 탐지 규칙

**탐지 규칙**에는 Corvus가 감시하는 항목이 나열됩니다. 규칙마다 끌 수 있고 각자의 기준값이 있습니다.

| 규칙 | 알림 조건 | 기본값 |
|---|---|---|
| 5xx 오류율 | 호스트의 5xx 응답 비율이 기준을 넘을 때 | `critical` · 5분 동안 5%, 요청 50건 이상 |
| 응답 지연 (p95) | 호스트의 p95 응답 시간이 기준을 넘을 때 | `warning` · 5분 동안 2000 ms, 요청 50건 이상 |
| 트래픽 급증 | 초당 요청 수가 1시간 평균의 몇 배로 뛸 때 | `warning` · 최근 10초의 초당 요청 수가 1시간 평균의 5배, 초당 20건 이상(컨트롤 플레인 시작 15분 뒤부터 확인) |
| Rate Limit 차단 급증 | 호스트의 많은 요청이 Rate Limit에 걸릴 때 | `warning` · 5분 동안 100건 |
| 공격 패턴 탐지 | 호스트에서 공격 패턴이 많이 탐지·차단될 때 | `warning` · 5분 동안 20건 |
| 보안 이벤트 증가 | 호스트에서 보안 규칙·본문 검사 탐지가 많을 때 | `warning` · 5분 동안 20건 |
| 반복 공격 IP | IP 하나가 탐지(로그인 페이지의 로그인 실패 포함)를 계속 일으킬 때(알림에 IP가 표시되며 **24시간 차단**을 한 번에 누를 수 있습니다) | `warning` · IP 하나에서 10분 동안 10건 |
| 스캐너 의심 | IP 하나가 짧은 시간에 4xx 응답을 많이 받을 때([스캐너 판정에서 뺀 호스트·경로](../security/bans.md#leave-hosts-or-paths-out-of-scanner-detection)는 세지 않음) | `warning` · IP 하나가 5분 동안 4xx 응답 100건, 그 IP 요청의 절반 이상일 때 |
| 접속 대기열 대기 발생 | 대기 중인 방문자 수가 기준에 닿을 때 | `info` · 대기자 1명 |
| 캐시 DB 연결 끊김 | 접속 대기열 저장소에 접속할 수 없을 때 | `critical` · 기준값 없음 |
| 캐시 DB 스크립트 실행 불가 | 접속 대기열 저장소가 응답은 하지만 대기열의 Lua 스크립트를 실행하지 못해 대기열이 대기시키지 않을 때([해결 방법](../reference/troubleshooting.md#queue-lets-everyone-in)) | `critical` · 기준값 없음 |
| 인증서 만료 임박 / 인증서 발급·갱신 실패 | 인증서가 곧 만료되거나 갱신에 실패했을 때 | `warning` · 만료 14일 전 / 갱신 실패가 계속되는 동안 |
| 배포 실패 | 게이트웨이가 설정을 거부했을 때 | `warning` · 실패할 때마다 |
| 관리자 로그인 실패 | 콘솔 로그인 실패가 많을 때 | `warning` · 10분 동안 로그인 실패 10회(MFA 실패 포함) |
| 공격 대응 모드 자동 전환 | [공격 대응 모드](../security/challenge.md)가 자동으로 켜지거나 꺼졌을 때 | `warning` · 전환될 때마다 |
| 로그인 페이지 실패 반복 | 한 호스트의 [로그인 페이지](../security/login-page.md#failed-sign-ins)에서 실패하거나 제한된 로그인이 많을 때(모든 클라이언트 주소 합산, 최근 1시간까지) | `warning` · 10분에 20번 |
| 로그인 사용자 2단계 인증 | 로그인 사용자가 인증 앱을 등록하거나 복구 코드로 로그인했을 때([로그인 페이지](../security/login-page.md#two-step-verification)) | `warning` · 일이 생길 때마다 |
| 접근 로그 유실 | 게이트웨이가 접근 로그를 컨트롤 플레인에 전달하지 못했을 때(받을 준비가 안 되었거나 처리가 밀렸거나, 게이트웨이에 보낼 타이머가 남지 않은 경우). 그 기록에 담긴 공격 탐지, 로그인 실패 같은 보안 이벤트는 자동 차단과 다른 규칙에 집계되지 않습니다 | `warning` · 5분 동안 1건 |
| 행동 시나리오 탐지 누락 | [행동 시나리오](../security/behaviour.md)가 클라이언트를 놓쳤을 수 있을 때: 메모리가 가득 차 카운터가 밀려났거나(`CORVUS_SCENARIO_DICT_MB`), 분당 상한을 넘어 적중이 버려졌거나, 게이트웨이에서 시나리오 오류가 났을 때 | `warning` · 5분에 1건 |
| 스트림 IP 차단 미적용 | IP 차단을 적용하는 [스트림](../proxy/streams.md#ip-bans)이 있는데, 게이트웨이 스트림 워커가 차단 목록 파일이 없거나 손상되었다고 보고하거나 30초 동안 보고하지 않을 때(이때 스트림은 차단된 클라이언트를 통과시킴), 또는 Corvus가 그 파일을 기록하지 못할 때(이때 스트림은 오래된 목록을 계속 씀) | `warning` |

모든 규칙은 기본으로 켜져 있습니다. 기준값과 시간 범위는 규칙마다 바꿀 수 있으며, 시간 범위는 60초에서
24시간(86400초) 사이여야 하고 값은 음수일 수 없습니다. **반복 공격 IP**와 **스캐너 의심**은 IP별로
세는데, IP별 집계는 1시간 동안만 보관하므로 이 두 규칙의 시간 범위는 최대 60분입니다. 이전 버전에서 더 길게
저장한 시간 범위는 60분으로 읽습니다. **접근 로그 유실**도 같은 이유로 최대 60분입니다.

**공통 설정**: 문제가 계속되는 동안 얼마나 자주 다시 알릴지(기본 15분, 1분~24시간), 해결되었을 때
메시지를 보낼지(기본 켜짐), 알림 언어(`en` 또는 `ko`, 기본 `en`), 메시지 속 링크에 쓸
**관리 콘솔 주소**(기본 비어 있음, `http(s)` 주소)를 정합니다.

## 알림 이력

**알림 이력**에는 모든 알림이 상태(*발생*, *해제*)와 전송 결과와 함께 남으며, 제목, 메시지, 규칙,
채널로 검색할 수 있습니다. 현재 발생 중인 알림은 대시보드 맨 위에도 표시되고, 시각에 마우스를 올리면
정확한 날짜와 시각이 보입니다.

전송에 실패하면 두 번 더 시도합니다(5초, 30초 뒤. `429` 응답의 `Retry-After`는 최대 2분까지 따릅니다).
잘못된 URL이나 토큰처럼 그 밖의 `4xx` 응답은 다시 시도하지 않습니다. 발생한 알림이 어느 채널에도
전달되지 않았다면, 계속 발생 중인 동안 실패한 전송 2분 뒤(서비스가 `Retry-After`로 더 늦게 요청하면
그때) 다시 보냅니다. 이력에는 모든 재시도가 아니라 처음 실패한 전송과 성공한 전송이 남습니다.

전송에 실패하면 HTTP 상태(예: `HTTP 404`) 또는 목적지 호스트 이름이 들어간 연결 오류만 표시합니다.
비밀 값이 담긴 웹훅 URL 경로와 받는 서비스의 응답 본문은 표시하지 않습니다.
