---
description: "NAS에 Corvus 설치하기: TrueNAS SCALE 앱 카탈로그, Unraid Community Applications, Synology Container Manager, 포트, 설정 토큰, 다른 NAS에서 주의할 점."
---

# NAS에 설치

## TrueNAS SCALE

Corvus는 TrueNAS 앱 카탈로그의 **Community** 트레인에 있습니다.

1. **Apps → Discover Apps**에서 **Corvus**를 검색해 **Install**을 누릅니다.
2. 포트는 기본값을 쓰거나 바꿉니다.

    | 항목 | 기본값 | 용도 |
    |---|---|---|
    | Admin Console Port | **30553** | 관리 콘솔 (처음에는 자체 서명 인증서의 HTTPS) |
    | HTTP Port | **30554** | 사이트의 HTTP 접속과 Let's Encrypt HTTP 인증 |
    | HTTPS Port | **30555** | 사이트의 HTTPS 접속 |

    TrueNAS 웹 화면이 이미 80과 443을 쓰기 때문에 앱은 다른 포트를 씁니다.

3. **Data Storage**에서 데이터 위치를 고릅니다. 데이터베이스, 인증서, 암호화 키가 들어 있으니
   다른 앱 데이터처럼 이 데이터셋을 백업하세요.
4. 앱이 시작되면 Apps 화면에서 앱의 **로그**를 열고 `setup_token`이 있는 줄을 찾습니다. 토큰을 직접
   정하려면 설치 전에 **Additional Environment Variables**에 `CORVUS_SETUP_TOKEN`(12자 이상)을 넣으세요.
5. `https://<TrueNAS-IP>:30553`을 열고 인증서 경고를 넘긴 뒤 토큰을 넣고 관리자 계정을 만듭니다.
   이어서 [첫 프록시 호스트](first-host.md)를 만들어 보세요.

### 인터넷에서 사이트에 접속하려면

공유기에서 **80 → 30554**, **443 → 30555**로 TrueNAS 주소에 포트 포워딩하세요. 그러면 방문자와
Let's Encrypt가 평소 포트로 Corvus에 닿습니다. 80 포트를 열 수 없다면 인증서는
[DNS 인증](../proxy/certificates.md)으로 받으세요.

콘솔 포트(30553)는 인터넷에 열지 마세요. [콘솔 보호](../operations/users.md#protect-the-console)를 참고하세요.

### 업데이트

카탈로그에 새 Corvus 버전이 올라오면 TrueNAS가 앱 업데이트를 표시합니다. 데이터는 시작할 때 자동으로
옮겨집니다.

## Unraid

Corvus는 **Community Applications**(**Apps** 탭)에 있습니다.

1. **Apps**에서 **Corvus**를 검색하고 **Install**을 누릅니다.
2. 포트는 기본값을 쓰거나 바꿉니다.

    | 포트 | 기본값 | 용도 |
    |---|---|---|
    | 관리 콘솔 | **9443** | 콘솔(HTTPS, 처음에는 자체 서명 인증서) |
    | HTTP | **1880** | 사이트의 HTTP 접속과 Let's Encrypt HTTP 인증 |
    | HTTPS | **18443** | 사이트의 HTTPS 접속 |

    Unraid 웹 화면이 보통 80과 443을 쓰기 때문에 템플릿은 다른 포트를 씁니다. 80/443을 그대로
    쓰려면 컨테이너에 별도 IP를 주세요(**Network Type**을 `br0` 또는 사용자 지정 네트워크로).

3. 데이터는 `/mnt/user/appdata/corvus`에 저장되고 소유자는 `nobody:users`(PUID 99, PGID 100)입니다.
   데이터베이스, 인증서, 암호화 키가 들어 있으니 다른 앱 데이터처럼 백업하세요.
4. 설정 토큰을 직접 정하려면 처음 시작하기 전에 **Setup Token**(12자 이상)을 입력합니다. 비워 두면
   컨테이너 **Logs**에서 `setup_token`이 있는 줄을 찾으세요.
5. 컨테이너 메뉴의 **WebUI**(또는 `https://<unraid-ip>:9443`)를 열고 인증서 경고를 수락한 뒤 토큰을
   입력하고 관리자 계정을 만듭니다.

인터넷에서 사이트에 접속하려면 공유기에서 **80 → 1880**, **443 → 18443**으로 포워딩하세요. 콘솔 포트는
인터넷에 열지 마세요. 업데이트는 다른 컨테이너처럼 **Docker** 탭에 표시됩니다.

## Synology (Container Manager)

DSM 7.2 이상에서는 Container Manager의 **프로젝트**로 설치합니다.

1. **File Station**에서 폴더를 만듭니다. 예: `volume1`의 `docker/corvus`
2. **Container Manager → 프로젝트 → 생성**. 이름은 `corvus`, 경로는 1에서 만든 폴더로 정하고
   **docker-compose.yml 만들기**를 고릅니다.

    ```yaml
    services:
      corvus:
        image: 'ghcr.io/corvus-gateway/gateway:latest'
        restart: unless-stopped
        environment:
          PUID: 1026   # DSM 사용자, 아래 참고
          PGID: 100
        ports:
          - '8080:80'
          - '8443:443'
          - '8443:443/udp'   # HTTP/3
          - '9443:9443'
        volumes:
          - ./data:/data
    ```

    DSM이 80·443 포트를 직접 쓰기 때문에(웹 서비스와 DSM 자체 역방향 프록시) Corvus는 8080과 8443으로
    엽니다. 콘솔 포트 9443은 기본 DSM에서 비어 있습니다.

3. **PUID/PGID**는 데이터 폴더의 주인을 정합니다. 1에서 만든 폴더의 주인인 DSM 사용자로 맞추세요.
   DSM에서 처음 만든 사용자는 보통 ID가 1026이고, `users` 그룹은 100입니다. 확실하지 않으면 SSH로
   `id <사용자 이름>`을 실행해 확인하세요.
4. 마법사를 끝내면 Container Manager가 이미지를 받아 프로젝트를 시작합니다. **컨테이너 → corvus →
   로그**에서 `setup_token`이 있는 줄을 찾으세요(처음 시작하기 전에 `environment`에
   `CORVUS_SETUP_TOKEN`을 넣어 직접 정할 수도 있습니다).
5. `https://<NAS-IP>:9443`을 열고 인증서 경고를 넘긴 뒤 토큰을 입력해 관리자 계정을 만듭니다.

**인터넷에서 접속하려면:** 공유기에서 **80 → 8080**, **443 → 8443**을 NAS로 포워딩하세요.
[HTTP/3](../proxy/http3.md)를 쓰려면 UDP 443 → 8443도 포워딩합니다. 브라우저는 여전히 443 포트로 접속하므로
`CORVUS_HTTP3_PORT`는 설정하지 마세요. DSM 방화벽을 켜 두었다면 8080, 8443(TCP와 UDP)을 허용하고, 9443은
내부망에서만 허용하세요. 콘솔 포트는 인터넷에 열지 마세요.

**업데이트:** **프로젝트 → corvus → 작업 → 빌드**를 누르면 최신 이미지를 받아 컨테이너를 다시
만듭니다. `./data`의 데이터는 유지됩니다.

## 다른 NAS

Docker Compose를 쓸 수 있는 다른 NAS(QNAP Container Station 등)라면
일반 [설치](install.md) 방법을 그대로 쓰면 됩니다. 주의할 점:

- **NAS가 이미 80/443을 쓰는 경우.** Corvus를 다른 포트(예: `8080:80`, `8443:443`)로 열고 공유기에서
  80/443을 그 포트로 포워딩하거나, NAS 화면의 포트를 바꾸세요.
- **폴더 권한.** `PUID`/`PGID`를 데이터 폴더 주인인 NAS 사용자로 맞추세요([환경 변수](../reference/configuration.md) 참고).
- **설정 토큰**은 컨테이너 로그에 있습니다. `CORVUS_SETUP_TOKEN`으로 직접 정할 수도 있습니다.

여기 없는 NAS에서 쓰고 계신다면 [이슈 #94](https://github.com/corvus-gateway/corvus/issues/94)에 경험을 남겨 주세요.
