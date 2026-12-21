---
description: "JSON HTTP API로 Corvus를 자동화합니다. API 토큰을 만들고 관리 콘솔이 쓰는 것과 같은 엔드포인트를 호출합니다."
---

# HTTP API

관리 콘솔은 JSON API의 클라이언트이므로, 콘솔에서 할 수 있는 모든 작업을 자동화할 수 있습니다.
API는 관리 포트의 `/api/` 아래에서 제공됩니다.

1. **API 토큰** 페이지에서 토큰을 만듭니다(필요한 만큼의 가장 낮은 역할을 고르세요).
2. Bearer 토큰으로 보냅니다. 새로 설치한 콘솔은 자체 서명 인증서를 쓰기 때문에, 아래 예제는
   복사해 둔 인증서 파일로 이 인증서를 신뢰하도록 설정합니다.
   [콘솔 인증서 신뢰하기](#console-certificate)를 참고하세요.

=== "curl"

    ```bash
    TOKEN=cvs_...
    API=https://corvus.example.com:9443/api

    # list proxy hosts
    curl -s --cacert corvus-console.pem -H "Authorization: Bearer $TOKEN" $API/proxy-hosts

    # create a proxy host with a Let's Encrypt certificate
    curl -s --cacert corvus-console.pem -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d '{"domains":["app.example.com"],"forward_scheme":"http","forward_host":"app","forward_port":8080,
           "websocket":true,"block_exploits":true,
           "ssl_forced":true,"certificate_request":{"email":"admin@example.com"}}' \
      $API/proxy-hosts
    ```

=== "Python"

    표준 라이브러리만 사용합니다. 토큰을 `CORVUS_TOKEN` 환경 변수에 넣고 실행합니다.

    ```python
    import json, os, ssl, urllib.error, urllib.request

    API = "https://corvus.example.com:9443/api"
    TOKEN = os.environ["CORVUS_TOKEN"]
    # trust the console's certificate; verification stays on
    ctx = ssl.create_default_context(cafile="corvus-console.pem")

    host = {
        "domains": ["app.example.com"],
        "forward_scheme": "http",
        "forward_host": "app",
        "forward_port": 8080,
        "websocket": True,
        "block_exploits": True,
        "ssl_forced": True,
        "certificate_request": {"email": "admin@example.com"},
    }
    req = urllib.request.Request(
        API + "/proxy-hosts",
        data=json.dumps(host).encode(),
        headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, context=ctx) as resp:
            body = json.load(resp)
        print("created proxy host", body["proxy_host"]["id"], "in version", body["version"]["id"])
    except urllib.error.HTTPError as e:
        err = json.load(e)
        print(e.code, err["error"], err["message"])
        for f in err.get("fields") or []:
            print(f"  {f['field']}: {f['code']}: {f['message']}")
    ```

    응답이 `422`이면 스크립트가 `fields`의 각 항목을 출력합니다. 예를 들면
    `domains: duplicate: app.example.com is already used by proxy host #1`과 같이 출력됩니다.

두 예제는 모두 `"websocket": true`와 `"block_exploits": true`를 보냅니다. 콘솔에서 새 호스트를
만들면 두 설정이 켜진 상태로 시작하지만, API는 요청에 `websocket`이나 `block_exploits`가 없으면
`false`로 처리합니다. 따라서 두 필드를 빼고 만든 호스트에는 익스플로잇 차단이 적용되지 않습니다.
반면 `http2`, `enabled`, `gzip`은 요청에서 빼면 켜진 상태가 됩니다. `http3`([HTTP/3](../proxy/http3.md),
인증서 필요)는 새 호스트에서는 꺼져 있고, 수정할 때 빼면 저장된 값을 그대로 둡니다.

모든 변경은 콘솔과 똑같이 검증, 검사, 버전 관리 배포를 거칩니다.

## 보안 예외 { #security-exceptions }

[보안 예외](../security/exceptions.md)는 `/api/security-exceptions`에서 관리합니다(조회는 viewer,
`POST`, `PUT /{id}`, `PATCH /{id}`, `DELETE /{id}`는 operator). `reason`은 API 토큰으로 호출할 때도
항상 필요합니다. 넓은 보호를 끄는 예외는 확인한 경고를 함께 보내야 합니다.

```bash
curl -s --cacert corvus-console.pem -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"검색창","reason":"검색어가 SQL처럼 보임","scope":"hosts","host_ids":[1],
       "match":{"groups":[[{"field":"http.path_normalized","operator":"under","value":["/search"]}]]},
       "skips":["exploits:sqli"],"expires_at":"2027-03-01T00:00:00Z"}' \
  $API/security-exceptions
```

필요한 확인이 없으면 클래스마다(`all_hosts`, `capacity_hole`, `client_controlled`, `body_off`)
`{"field":"confirm","code":"confirm_required","message":"<클래스>"}`가 담긴 `422`가 돌아옵니다.
`"confirm"`에 넣어 다시 보내세요. 필드와 ID는 전체 참고 문서(`docs/API.md`)에 있습니다.

1.12.0 이후 버전에서는 응답의 예외마다 `hits_24h`(현재 시간과 그 앞의 23시간 동안 그 예외를 사용한 요청 수),
`last_hit_at`, `stale`(켜져 있고, 만들어지고 마지막으로 수정된 지 30일이 넘었고, 30일 동안 사용되지
않음. 알림일 뿐이며 아무것도 꺼지지 않습니다)이 함께 들어 있습니다. 기록 데이터베이스를 쓸 수 없어
일치를 세지 않으면 `hits_24h`는 `0`이 아니라 `null`입니다.
`GET /api/security-exceptions/{id}/hits`(viewer)는 예외 하나의 시간별 일치 수를 돌려줍니다:
`{"counted","since","step":3600,"hits_24h","hits_7d","last_hit_at","stale","stale_after_days":30,
"hours":[{"t":<유닉스 초, 그 시간의 시작>,"n":<요청 수>}, …]}`. 168시간이 오래된 순서로 들어 있고 마지막이
현재 시간입니다. `since`는 한 시간 넘게 끊기지 않고 일치를 집계해 온 시작 시각입니다(`stale`에는 이 기간이 30일 필요합니다).
시간별 횟수는 통계와 같은 기간 동안, 모든 예외를 합쳐 최대 1,000,000시간까지 보관합니다. `"counted": false`이면 숫자는 `null`,
`hours`는 빈 배열입니다. [예외가 얼마나 쓰이는지](../security/exceptions.md#matches)를 참고하세요.

`POST /api/security-exceptions/suggest`(operator)는 `{"rid":"<참조 ID>","t":<유닉스 초>}`를 받아
`{"item","source","suggestion","input"}`로 답합니다. `input`은 그 거부된 요청에 맞춘 가장 좁은 예외(그
호스트, 정확히 같은 경로와 메서드, 결정한 검사 하나, 90일 뒤 검토, `origin` `{"kind":"suggest","ref":…}`)로,
`reason`만 채우면 바로 보낼 수 있습니다. 찾지 못하면 `404`, 시간이 초과되면 `504`, 예외가 맞는 도구가
아니면(`ban`, `rule`, `login`, `feature`, `evasion`, `root`, `backend`, 로그에서 200바이트로 잘렸을 수
있는 경로인 `path` 등) `422`
`{"error":"not_suggestable","reason":…}`로 답합니다.
`POST /api/security-exceptions/preview`(operator)는 예외 본문을 받아 만들 때와 똑같이 검증하고
`{"preview","log_mode","warnings"}`로 답합니다. 저장된 요청 로그의 최근 7일(최대 50만 건, 5초, 일찍 멈추면
`truncated`)에 대한 집계, 30%를 넘으면 `attack_warning`이 켜지는 공격 비율, 예시 최대 20건, 근사로 판단한
조건이 들어 있습니다. 미리보기는 한 번에 하나만 실행되며(`429 busy`), 요청 로그를 저장하지 않으면
`409 history_off`로 답합니다.

## 요청 로그 필드와 참조 ID { #request-log }

`GET /api/traffic/logs`의 각 행에는 이전 버전의 필드 외에 `exploit`, `body`, `rl`, `sec_rule`, `ban`,
`rid`(요청 ID), `exc`(그 요청에 적용된 예외와 검사 건너뛰기 규칙)가 들어 있습니다. `rule`은 `exploit`과
같은 값으로 유지됩니다. 16진수 32자인 `q`는 그 요청만 찾습니다.
`GET /api/traffic/logs/ref/{rid}?t=<유닉스 초>`는 그날의 저장된 요청 로그까지 찾아
`{"item": <행>, "source": "recent" | "history"}`, `404`, `504` 중 하나로 답합니다.
1.12.0부터 거부되거나 챌린지를 받은 요청에는 결정한 검사인 `why`도 들어 있습니다(예: `exploits:sqli`,
`rule:7`, `body:log4shell@header`. 공격 패턴을 기록만 했으면 `-`). [트래픽 관제](../operations/traffic.md#decision)를 참고하세요.

## 콘솔 인증서 신뢰하기 { #console-certificate }

콘솔에 직접 준비한 인증서를 넣기 전까지는 자체 서명 인증서가 쓰입니다. 그래서 인증서를 검사하는
클라이언트는 `curl: (60) SSL certificate OpenSSL verify result: self-signed certificate (18)` 같은
오류를 내고 멈춥니다. 이때 검사를 끄지 말고(`curl -k`, `ssl.CERT_NONE`), 다음과 같이 이 인증서를
신뢰하도록 설정합니다.

1. 인증서를 컨테이너에서 복사합니다. 호스트에서는 `./data/certs/default/fullchain.pem`에 있지만,
   이 폴더는 컨테이너 사용자의 소유라서 일반 사용자 권한으로는 읽을 수 없습니다.
   `docker-compose.yml`이 있는 폴더에서 Docker로 복사합니다.

    ```bash
    docker compose cp corvus:/data/certs/default/fullchain.pem ./corvus-console.pem
    ```

2. 복사한 파일을 클라이언트에 지정합니다. curl에서는 `--cacert corvus-console.pem`을,
   Python에서는 `ssl.create_default_context(cafile="corvus-console.pem")`을 사용합니다. 이렇게
   해도 인증서와 호스트 이름 검사는 그대로 이루어집니다.

이 인증서는 `localhost`, `127.0.0.1`과 `CORVUS_ADMIN_HOSTS`에 지정한 이름에만 유효합니다. 서버에서
직접 호출할 때는 `API=https://localhost:9443/api`를 사용합니다. `corvus.example.com`이라는 이름으로
API를 호출하려면 먼저 그 이름을 `CORVUS_ADMIN_HOSTS`에 추가해야 하며, 추가하지 않으면 클라이언트가
이름이 인증서와 일치하지 않는다는 오류를 냅니다. 이름을 추가하면 Corvus는 다음 시작 때 새 키로
인증서를 다시 만듭니다([환경 변수](configuration.md) 참고). 그러므로 파일을 다시 복사해야 하며,
예전에 복사한 파일은 `localhost`에서도 더 이상 통하지 않습니다.

콘솔이 공인 인증 기관에서 발급받은 인증서를 쓴다면 `--cacert`와 `cafile`을 빼면 됩니다.

**전체 레퍼런스:** [docs/API.md](https://github.com/corvus-gateway/corvus/blob/main/docs/API.md)에
모든 엔드포인트, 필드, 오류 코드와 Prometheus 메트릭이 정리되어 있습니다.
