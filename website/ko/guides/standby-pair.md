---
description: "두 번째 Corvus를 대기 서버로 둡니다. 첫 번째가 멈추면 keepalived가 가상 IP를 넘기고, 타이머가 몇 분마다 설정 데이터베이스, 비밀 키, 인증서, 구성을 복사합니다."
keywords: [고가용성, 장애 조치, 대기 서버, keepalived, VRRP, 가상 IP, Proxmox, LXC, 백업]
---

# keepalived로 대기 Corvus 두기

Corvus는 인스턴스 하나로 동작하며 클러스터 모드가 없습니다. 그래도 다른 서버에 두 번째
Corvus를 준비해 두고, 첫 번째가 멈추면 트래픽을 그쪽으로 넘길 수 있습니다. **keepalived**가
정상인 서버에 가상 IP 주소를 두고, 타이머가 첫 번째 서버의 설정을 두 번째로 복사합니다.
공유기와 DNS는 가상 IP를 가리킵니다.

클러스터가 아니라 웜 스탠바이(warm standby)입니다. 모든 변경은 주 서버에서 합니다. 대기
서버는 서비스만 하고, 다음 복사 때 주 서버의 설정을 다시 받습니다.

!!! note "실제 두 대로 확인한 내용"
    **Corvus 1.10.16**으로 2026-12-18에, Proxmox VE 노드 두 대의 비특권 Debian 13
    컨테이너(LXC)에서 Docker CE 29와 keepalived 2.3.3으로 시험했습니다. 주 서버 컨테이너를
    멈추자 4초 안에 가상 IP가 넘어갔고(0.2초마다 보낸 요청 중 3개 실패), 다시 켜자 실패한
    요청 없이 주소가 돌아왔습니다. 복사 단계가 실패한 경우와 적용이 실패한 경우 모두 다음 실행
    때 적용되었고, 적용이 실패해도 대기 서버는 계속 실행되었으며, 대기 서버가 가상 IP를 가진
    동안에는 아무것도 복사하지 않았고, 대기 서버의 알림 채널은 꺼진 채로 유지되었습니다. 아래
    내용은 그 실행에서 확인한 것입니다.

## 필요한 것 { #what-you-need }

- 같은 네트워크에 있는 Linux 서버 두 대(VM이나 컨테이너도 됩니다). 각각 Docker와 고정
  주소가 있어야 합니다. 예시에서는 `192.168.1.11`(주 서버)과 `192.168.1.12`(대기 서버)를
  씁니다.
- 가상 IP로 쓸, 그 네트워크의 빈 주소 하나. DHCP 범위 밖이어야 합니다. 여기서는
  `192.168.1.10`입니다.
- 두 서버에 같은 버전의 Corvus(`/opt/corvus`에 설치, 경로가 다르면 맞게 바꾸세요).

LXC 컨테이너에서 Docker를 쓰려면 nesting이 필요합니다. Proxmox VE에서는 **Options →
Features → Nesting**을 켭니다(비특권 컨테이너는 **keyctl**도).

## 1. 호스트 네트워크로 Corvus 실행 { #host-networking }

두 서버 모두 포트 공개가 아니라
[호스트 네트워크](../getting-started/install.md#run-it-with-host-networking-optional)를
씁니다. `/opt/corvus/docker-compose.yml`:

```yaml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:1.10.16'   # the same tag on both
    container_name: corvus
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./data:/data
```

포트를 공개하면 Docker가 Corvus에서 서비스로 보내는 요청의 출발 주소를 서버 자신의 주소로
바꿉니다. 호스트 네트워크에서는 게이트웨이가 가상 IP를 씁니다([3단계](#source-address)
참고). 그래서 프록시를 주소로 신뢰하는 서비스(Nextcloud, Immich, Home Assistant 등)는
어느 서버가 서비스하든 같은 주소를 봅니다.

주 서버는 평소처럼 설정합니다(첫 관리자, 호스트, 인증서). 대기 서버에서는 이미지만 받아 두고
복사본이 들어올 폴더를 만듭니다. 대기 서버의 Corvus는 첫 복사 뒤에 시작합니다.

```bash
cd /opt/corvus && docker compose pull
mkdir -p -m 700 /opt/corvus/incoming
```

## 2. keepalived { #keepalived }

두 서버에 keepalived와 curl을 설치합니다(`apt install keepalived curl`). 상태 점검은
게이트웨이에 80 포트의 자체 상태 경로를 묻습니다. 기본 서버는
[알 수 없는 호스트 설정](../operations/pages.md#unknown-hosts)과 관계없이 이 경로에
응답합니다. `/usr/local/sbin/corvus-ha-check`로 저장하고 실행 권한을 줍니다.

```sh
#!/bin/sh
exec curl -fs -o /dev/null -m 2 http://127.0.0.1/__corvus/healthz
```

주 서버의 `/etc/keepalived/keepalived.conf`입니다(대기 서버에서는 `priority 100`으로 하고 두
주소를 서로 바꿉니다).

```text
global_defs {
    enable_script_security
    script_user root
}

vrrp_script chk_corvus {
    script "/usr/local/sbin/corvus-ha-check"
    interval 2
    timeout 3
    fall 2
    rise 2
}

vrrp_instance CORVUS {
    state BACKUP              # both start as backup; the higher priority takes the address
    interface eth0
    virtual_router_id 51      # any 1-255 not used by other VRRP on the network
    priority 150
    advert_int 1
    unicast_src_ip 192.168.1.11
    unicast_peer {
        192.168.1.12
    }
    virtual_ipaddress {
        192.168.1.10/32 dev eth0
    }
    virtual_routes {
        src 192.168.1.10 192.168.1.0/24 dev eth0 scope link
    }
    track_script {
        chk_corvus
    }
}
```

### 사이트를 서비스하지 못할 때도 넘기기(선택) { #readiness }

위의 점검은 게이트웨이가 응답하는지만 봅니다. 게이트웨이가
[안전 설정](../reference/troubleshooting.md#gateway-stopped)으로 바뀌어 사이트를 하나도 서비스하지
않는 주 서버나, 종료하는 중인 주 서버도 이 점검을 통과합니다. 이런 경우에도 주소를 넘기려면 두 서버의
`docker-compose.yml`에서 health 리스너를 켭니다.

```yaml
    environment:
      CORVUS_HEALTH_LISTEN: 127.0.0.1:9200
```

호스트 네트워킹에서는 그 서버의 루프백 주소에서만 받습니다. 그다음
`/usr/local/sbin/corvus-ha-check`가 준비 상태를 보게 바꿉니다.

```sh
#!/bin/sh
exec curl -fs -o /dev/null -m 2 http://127.0.0.1:9200/readyz
```

달라지는 점:

- 게이트웨이가 응답하지 않을 때뿐 아니라 주 서버가 재시작하거나, 컨트롤 플레인이 비정상 종료 후 다시
  시작할 때도 주소가 넘어갑니다. 주 서버가 설정을 다시 배포하면 주소를 되찾습니다.
- [4단계](#copy)의 복사도 같은 점검을 쓰므로, 준비되지 않은 주 서버에서는 복사하지 않습니다. 주 서버를
  안전 설정으로 보낸 설정이 대기 서버로 넘어가지 않습니다.
- 두 서버 모두 준비되지 않으면 keepalived가 양쪽에서 주소를 뺍니다. 기본 점검이라면 안전 설정인 주
  서버가 주소를 계속 갖지만, 그때도 사이트는 서비스하지 못합니다.
- 컨테이너의 Docker 상태 검사는 영향을 받지 않고 계속 게이트웨이에 묻습니다.

## 3. 가상 IP를 출발 주소로 쓰기 { #source-address }

위의 `virtual_routes` 줄은 서버가 가상 IP를 가진 동안 그 주소를 출발 주소로 하는 네트워크
경로를 추가합니다. 이 경로가 우선 적용되도록 keepalived가 시작하기 전에 서버 자신의 경로를 더
높은 metric으로 옮깁니다. 자신의 주소, 네트워크, 인터페이스로 바꿔
`/usr/local/sbin/corvus-ha-route`로 저장합니다(실행 권한).

```sh
#!/bin/sh
set -eu
OWN_IP=192.168.1.11 SUBNET=192.168.1.0/24 DEV=eth0
ip route replace "$SUBNET" dev "$DEV" scope link src "$OWN_IP" metric 100
if ip route show "$SUBNET" dev "$DEV" | grep -v metric | grep -qE "src $OWN_IP( |\$)"; then
    ip route del "$SUBNET" dev "$DEV" src "$OWN_IP" metric 0
fi
```

서버 자신의 네트워크 경로에 metric이 없다고 가정합니다. Debian에서 고정 주소를 쓰면 그렇습니다.
`ip route show 192.168.1.0/24`로 확인하세요.

drop-in 파일 `/etc/systemd/system/keepalived.service.d/corvus.conf`로 keepalived보다 먼저
실행합니다.

```ini
[Service]
ExecStartPre=/usr/local/sbin/corvus-ha-route
Restart=always
RestartSec=5
```

두 서버에서 `systemctl daemon-reload && systemctl enable --now keepalived`를 실행합니다. 이제 주
서버의 `ip -4 addr show eth0`에 가상 IP가 보이고, `ip route get <서비스 주소>`의 `src`에도 가상
IP가 나옵니다.

## 4. 대기 서버로 설정 복사 { #copy }

Corvus에 필요한 것은 모두 `./data`에 있습니다([백업과 복원](../operations/backup.md) 참고).
복사본에는 `corvus.db`의 일관된 스냅샷(`sqlite3 .backup`은 Corvus가 실행 중이어도 됩니다)과,
`history/`(트래픽 통계와 요청 로그는 서버마다 따로 둡니다)와 `run/`을 뺀 `data/`의 나머지가
모두 들어갑니다. 다음이 포함됩니다.

- `secrets/`: 데이터베이스의 비밀 값(MFA, DNS 인증 정보, SSO, 알림 채널)을 복호화하는 데이터
  키, 접속 대기열 키, Valkey 비밀번호. 데이터 키가 없으면 대기 서버가 이 비밀 값을 읽지
  못합니다. 콘솔 세션은 데이터베이스에 있습니다
- `certs/`와 `rules/`
- `nginx/`와 `lists/`: 데이터베이스가 가리키는 설정 버전과, 그 설정이 참조하는 IP 목록 파일
- `geoip/`

복사본은 대기 서버의 Corvus가 실행 중일 때 `/opt/corvus/incoming`에 들어오고, 그곳의
Corvus를 멈춘 동안에만 적용됩니다. 그래서 데이터베이스, 비밀 키, 설정이 항상 서로 맞습니다.
그때 대기 서버는 서비스하지 않으므로 아무도 알아채지 못합니다.

**대기 서버에서** `rsync`와 `sqlite3`를 설치하고 `/usr/local/sbin/corvus-ha-apply`로
저장합니다(실행 권한). 어느 단계가 실패해도 Corvus를 다시 시작하고, 알림이 두 번 가지 않도록
복사할 때마다 대기 서버의 알림 채널을 끕니다(이 가이드에서 Corvus 데이터베이스에 직접 쓰는 곳은
여기 하나이며, 테이블은 `alert_channels`입니다). 컨테이너의 entrypoint가 시작할 때 파일 소유자를
Corvus 사용자로 돌려놓습니다.

```bash
#!/bin/bash
set -euo pipefail
cd /opt/corvus
# start Corvus again however this ends, so a failed step does not leave the standby down
trap 'docker compose up -d >/dev/null' EXIT
docker compose stop -t 20 corvus >/dev/null
rsync -a --numeric-ids --delete --exclude=/history/ --exclude=/run/ --exclude='/corvus.db*' incoming/ data/
cp incoming/corvus.db data/corvus.db.new
# no second copy of the primary's alerts (the copy turns the channels back on)
sqlite3 data/corvus.db.new "UPDATE alert_channels SET enabled = 0"
rm -f data/corvus.db-wal data/corvus.db-shm
mv -f data/corvus.db.new data/corvus.db
```

**주 서버에서** `rsync`와 `sqlite3`를 설치하고, 복사용 SSH 키를 만들고 대기 서버의 호스트 키를
신뢰하도록 등록합니다.

```bash
ssh-keygen -t ed25519 -N "" -f /root/.ssh/corvus-ha
ssh-keyscan -t ed25519 192.168.1.12 >> /root/.ssh/known_hosts
```

공개 키(`/root/.ssh/corvus-ha.pub`)를 대기 서버의 `/root/.ssh/authorized_keys`에
`from="192.168.1.11" `을 앞에 붙여 추가합니다. 그런 다음
`/usr/local/sbin/corvus-ha-sync`로 저장합니다(실행 권한).

```bash
#!/bin/bash
set -euo pipefail
PEER=192.168.1.12 OWN_IP=192.168.1.11 VIP=192.168.1.10 DEV=eth0 D=/opt/corvus/data
# BindAddress: while this machine holds the virtual IP, SSH would otherwise use it as source.
SSH=(ssh -i /root/.ssh/corvus-ha -o BindAddress="$OWN_IP" -o BatchMode=yes -o ConnectTimeout=10)

# Copy only from a healthy primary that holds the virtual IP: a copy restarts the standby,
# which must not happen while the standby is the one serving.
if ! /usr/local/sbin/corvus-ha-check || ! ip -4 -o addr show dev "$DEV" | grep -q " $VIP/"; then
    echo "not the healthy master: nothing copied" >&2
    exit 1
fi

install -d -m 700 /run/corvus-ha
rm -f /run/corvus-ha/corvus.db
sqlite3 -cmd ".timeout 10000" "$D/corvus.db" ".backup /run/corvus-ha/corvus.db"

rs() { rsync -a --numeric-ids --itemize-changes -e "${SSH[*]}" "$@"; }
# A copy that was staged but not applied (the apply or a later copy step failed)
# is applied on the next run.
PENDING=/var/lib/corvus-ha/apply-pending
install -d /var/lib/corvus-ha
# each step exits on failure: errexit does not apply inside a tested $(...)
if ! changed=$(
    rs --delete --exclude=/history/ --exclude=/run/ --exclude='/corvus.db*' \
       --exclude='/restore-*' "$D/" "root@$PEER:/opt/corvus/incoming/" || exit 1
    # compare content, not times: each snapshot is a new file
    rs -c --no-times /run/corvus-ha/corvus.db "root@$PEER:/opt/corvus/incoming/corvus.db" || exit 1
); then
    touch "$PENDING"   # part of the copy may have arrived
    exit 1
fi
[ -n "$changed" ] && touch "$PENDING"
if [ -e "$PENDING" ]; then
    "${SSH[@]}" "root@$PEER" /usr/local/sbin/corvus-ha-apply
    rm -f "$PENDING"
    echo "standby updated"
fi
```

주 서버에서 5분마다 실행합니다. 예를 들어 systemd 타이머를 쓰면 다음과 같습니다.

```ini
# /etc/systemd/system/corvus-ha-sync.service
[Unit]
Description=Copy Corvus settings to the standby

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/corvus-ha-sync

# /etc/systemd/system/corvus-ha-sync.timer
[Unit]
Description=Copy Corvus settings to the standby every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
```

`systemctl daemon-reload && systemctl enable --now corvus-ha-sync.timer`. 첫 실행 때 대기 서버의
Corvus가 시작합니다. 복사한 데이터 키로 복사한 데이터베이스를 열며, 설정 토큰을 묻지 않습니다.
대기 서버에도 주 서버의 계정으로 로그인할 수 있습니다.

## 5. 시험하기 { #test }

세 번째 서버에서 가상 IP로 호스트를 반복해서 요청하면서, 주 서버의 Corvus(`docker compose
stop`)나 서버 전체를 멈춥니다.

```bash
while true; do
  curl -sk -o /dev/null -m 1 -w "%{http_code}\n" --resolve app.example.com:443:192.168.1.10 https://app.example.com/
  sleep 0.2
done
```

keepalived가 알아채고(2초 간격 점검 두 번 실패) 주소를 옮기는 동안 몇 개의 요청이 실패하고,
그 뒤로는 대기 서버가 응답합니다. 주 서버가 다시 정상이 되면 주소를 되찾습니다.

시험이 성공하면 공유기의 포트 포워딩과 DNS 레코드를 가상 IP로 바꿉니다.

## 알아 둘 점 { #things-to-know }

- **주 서버만 바꿉니다.** 장애 조치 뒤 대기 서버의 알림 채널(아래)만 예외입니다. 대기 서버에서
  바꾼 것은 다음 복사 때 덮어써집니다. 주 서버가 멈추기
  직전 몇 분 동안의 변경은 대기 서버에 없습니다.
- **장애 조치 뒤에는 대기 서버의 알림 채널을 켭니다.** 대기 서버에서 바꾸는 것은 이것
  하나뿐입니다. 알림 채널은 복사할 때마다 꺼지므로, 멈춘 주 서버 대신 서비스하는 동안 대기 서버는
  알림을 보내지 않습니다. 그동안 알림을 받으려면 **알림 → 채널**에서 알림 채널을 켜세요. 주 서버가
  돌아오면 대기 서버 자체 주소(`https://192.168.1.12:9443`)의 콘솔에서 다시 끄세요. 가상 IP는 다시
  주 서버로 연결되며, 주 서버의 채널은 켜 두어야 합니다. 복사본은 주 서버의 데이터가 바뀌었을 때만
  적용되므로, 그 전까지는 두 서버가 모두 알림을 보냅니다. 또는 주 서버에서
  `touch /var/lib/corvus-ha/apply-pending`을 실행하세요. 다음 실행 때 복사본을 다시 적용하면서
  채널을 끕니다.
- **둘 다 업그레이드합니다.** 두 서버에 같은 이미지 태그를 씁니다. 데이터베이스는 그것을 여는
  버전이 마이그레이션하므로, 새 버전 주 서버의 데이터베이스가 이전 버전 대기 서버로 가지 않게
  업그레이드하는 동안 타이머를 멈추세요.
- **인증서는 양쪽에서 갱신되며, 대기 서버에서는 실패할 수 있습니다.** 각 Corvus가 Let's Encrypt
  갱신을 따로 시작합니다. HTTP-01에서는 챌린지 토큰이 주문한 인스턴스의 메모리에만 있고 Let's
  Encrypt는 가상 IP를 통해 주 서버에 닿으므로, 대기 서버가 시작한 갱신은 실패합니다(알림 채널이
  꺼져 있어 알림은 가지 않습니다). DNS-01에서는 대기 서버가 중복 인증서를 하나 더 받을 수
  있습니다. 어느 경우든 다음 복사 때 주 서버의 인증서로 바뀝니다.
- **대기 서버는 설정이 바뀔 때보다 자주 다시 시작됩니다.** 매시간 IP 목록 확인과 콘솔 로그인도
  데이터베이스를 바꾸므로, 그때마다 다음 복사에서 대기 서버가 다시 시작됩니다. 그동안 서비스는
  하지 않지만, 그 몇 초 동안은 장애 조치를 넘겨받을 수 없습니다.
- **서버마다 따로 유지되는 상태.** IP 차단은 데이터베이스에 있어 함께 복사되지만, 장애 조치
  직전 몇 분 사이에 생긴 차단은 빠질 수 있습니다. 아직 차단으로 이어지지 않은 차단 카운터, 접속
  대기열, 실시간 트래픽, 트래픽 통계, 요청 로그는 복사하지 않습니다. 장애 조치 뒤 대기 서버는
  이를 새로 시작하고, 주 서버의 기록은 주 서버에 남습니다.
