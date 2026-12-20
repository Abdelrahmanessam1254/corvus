---
description: "Docker Compose로 Corvus를 설치합니다. 게이트웨이, 관리 콘솔, 접속 대기열 저장소가 컨테이너 하나에 들어 있습니다. 요구 사항, 포트, 첫 로그인."
---

# 설치

Corvus는 **컨테이너 하나**로 동작합니다. 게이트웨이, 관리 콘솔, 접속 대기열 저장소가 모두
그 안에 들어 있습니다.

## 요구 사항

- [Docker와 Compose 플러그인](https://docs.docker.com/engine/install/)이 설치된 Linux 서버(amd64 또는 arm64)
- 게이트웨이용 **80**, **443** 포트와 관리 콘솔용 **9443** 포트가 비어 있어야 합니다. 이미 80·443을 쓰는
  웹 서버가 있다면 먼저 다른 포트로 옮기세요:
  [이미 웹 서버가 있어요](how-it-works.md#i-already-have-a-web-server-on-ports-80-and-443)
- Let's Encrypt 인증서를 쓰려면 도메인의 DNS가 서버를 가리켜야 합니다

## 1. `docker-compose.yml` 만들기

```yaml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: '10m'
        max-file: '3'
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'
      - '9443:9443'
    volumes:
      - ./data:/data
```

| 포트 | 용도 |
|---|---|
| 80 / 443 | 게이트웨이: 프록시하는 트래픽 |
| 443/udp | HTTP/3(QUIC). [HTTP/3](../proxy/http3.md)를 켠 프록시 호스트만 사용합니다 |
| 9443 | 관리 콘솔과 API. 신뢰하는 네트워크에서만 접속하도록 제한하세요(방화벽 또는 *네트워크 → 관리 콘솔 접근 허용 네트워크*) |

!!! warning "ufw·firewalld는 Docker가 연 포트를 막지 못합니다"
    Docker는 `ports:`에 적은 포트에 자체 NAT 규칙을 추가하기 때문에, 그 포트로 오는 연결은 ufw(또는
    firewalld)의 입력 규칙을 거치지 않습니다. `ufw status`에서 닫혀 있다고 나와도 인터넷에서 접속될 수
    있습니다. 콘솔을 외부에서 막으려면 다음 중 하나를 쓰세요.

    - *네트워크* 페이지의 **관리 콘솔 접근 허용 네트워크** (Corvus가 직접 막습니다)
    - 공개되지 않은 주소에만 콘솔을 여세요. 예: `'127.0.0.1:9443:9443'`(SSH 터널로 접속) 또는
      `'10.0.0.5:9443:9443'`(사내망·VPN 주소)
    - Docker가 손대지 않는 `DOCKER-USER` iptables 체인에 차단 규칙을 넣습니다.

    [호스트 네트워크](#run-it-with-host-networking-optional)로 실행하면 Docker NAT가 없어서 서버
    방화벽이 평소대로 적용됩니다.

모든 설정, 인증서, 기록은 `./data`에 저장됩니다.

1.10.9부터는 같은 이미지가 Docker Hub에도 `corvusgateway/gateway`로 올라갑니다(태그와 다이제스트가
같습니다). 원하면 `ghcr.io/corvus-gateway/gateway` 대신 써도 되고, 둘 다 서명되어 있습니다.

## 2. 시작

```bash
docker compose up -d
```

??? note "Compose 없이: `docker run`"
    Compose가 없는 시스템이나 NAS 화면에서는 같은 컨테이너를 `docker run`으로 실행할 수 있습니다.
    `./data`를 둘 폴더에서 실행하세요.

    ```bash
    docker run -d --name corvus --restart unless-stopped \
      -p 80:80 -p 443:443 -p 443:443/udp -p 9443:9443 \
      -v "$PWD/data:/data" \
      --log-opt max-size=10m --log-opt max-file=3 \
      ghcr.io/corvus-gateway/gateway:latest
    ```

    설정 토큰은 `docker logs corvus 2>&1 | grep setup_token`으로 확인합니다. 업그레이드할 때는 새 이미지를
    받은 뒤 컨테이너를 지우고 같은 명령으로 다시 시작하면 됩니다. `./data`의 내용은 그대로 유지됩니다.

    ```bash
    docker pull ghcr.io/corvus-gateway/gateway:latest
    docker rm -f corvus
    # 위의 docker run 명령을 다시 실행
    ```

## 3. 설정 토큰 확인

처음 시작할 때 서버 소유자임을 확인하는 일회용 토큰이 출력됩니다.

```bash
docker compose logs corvus | grep setup_token
```

토큰을 직접 정하고 싶다면 `CORVUS_SETUP_TOKEN`을 설정하세요(12자 이상,
[설정](../reference/configuration.md) 참고).

## 4. 관리자 계정 만들기

브라우저에서 `https://<서버 주소>:9443`을 엽니다. 처음에는 관리 콘솔이 자체 서명 인증서를 쓰므로
브라우저에 경고가 표시됩니다. 페이지로 계속 진행한 뒤 **설정 토큰**, 이메일, 비밀번호(10자 이상)를
입력합니다.

![로그인 화면](../img/login.png){ .shot }

!!! tip "다음 단계"
    [첫 프록시 호스트를 추가하세요](first-host.md). 1분 정도면 됩니다.

## 호스트 네트워크로 실행하기(선택) { #run-it-with-host-networking-optional }

프록시할 서비스가 서버의 `127.0.0.1`에서만 수신하거나, 기존 NPM이 `network_mode: host`를
썼다면 `ports:` 대신 호스트 네트워크를 사용합니다.

```yaml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./data:/data
```

호스트에서 6379 포트를 이미 쓰고 있다면 `CORVUS_REDIS_PORT`도 설정하세요
([환경 변수](../reference/configuration.md) 참고).

## 관련 문서

- [NAS에 설치](nas.md): TrueNAS SCALE·Unraid 앱, Synology Container Manager, 포트, 다른 NAS에서 주의할 점
- [환경 변수](../reference/configuration.md): 환경 변수 설정
- [강화 설치](../reference/hardened.md): 읽기 전용 루트 파일 시스템, capability 없음
- [업그레이드](upgrade.md)
