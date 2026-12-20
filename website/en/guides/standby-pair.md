---
description: "Run a second Corvus as a warm standby: keepalived moves a virtual IP to it when the first one stops, and a timer copies the settings database, secrets, certificates and configuration to it every few minutes."
keywords: [high availability, failover, standby, keepalived, VRRP, virtual IP, Proxmox, LXC, backup]
---

# A standby Corvus with keepalived

Corvus runs as one instance; it has no cluster mode. You can still keep a second Corvus
ready on another machine and move traffic to it when the first one stops: **keepalived**
holds a virtual IP address on whichever machine is healthy, and a timer copies the first
one's settings to the second. Your router and DNS point at the virtual IP.

This is a warm standby, not a cluster. Make every change on the primary; the standby only
serves, and it gets the primary's settings again on the next copy.

!!! note "Checked against a running pair"
    This setup was tested with **Corvus 1.10.16** on 2026-12-18, in two unprivileged
    Debian 13 containers (LXC) on two Proxmox VE nodes, with Docker CE 29 and keepalived
    2.3.3. Stopping the primary's container moved the virtual IP in under 4 seconds (3 failed
    requests at one request every 0.2 seconds); starting it again moved the address back with
    no failed request. A failed copy step and a failed apply were both applied on the next run,
    the standby kept running after a failed apply, a sync while the standby held the virtual IP
    copied nothing, and the standby's alert channels stayed off. What follows is what those runs
    showed.

## What you need { #what-you-need }

- Two Linux machines (or VMs, or containers) on the same network, each with Docker and its
  own fixed address. The examples use `192.168.1.11` (primary) and `192.168.1.12`
  (standby).
- A free address on that network for the virtual IP, outside your DHCP range:
  `192.168.1.10` here.
- The same Corvus version on both, installed in `/opt/corvus` (adjust the paths if yours
  differs).

In an LXC container, Docker needs nesting; on Proxmox VE turn on **Options → Features →
Nesting** (and **keyctl** for an unprivileged container).

## 1. Run Corvus with host networking { #host-networking }

Use [host networking](../getting-started/install.md#run-it-with-host-networking-optional) on
both machines, not published ports. `/opt/corvus/docker-compose.yml`:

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

With published ports, Docker rewrites the source address of the requests Corvus sends to
your services to the machine's own address. With host networking the gateway uses the
virtual IP (see [step 3](#source-address)), so services that trust the proxy by address
(Nextcloud, Immich, Home Assistant and others) see the same address whichever machine is
serving.

Set up the primary as usual (first administrator, hosts, certificates). On the standby, only
pull the image and create the folder the copies arrive in; Corvus starts there after the
first copy.

```bash
cd /opt/corvus && docker compose pull
mkdir -p -m 700 /opt/corvus/incoming
```

## 2. keepalived { #keepalived }

Install keepalived and curl on both machines (`apt install keepalived curl`). The health
check asks the gateway for its own health path on port 80, which the default server answers
whatever the [Unknown hosts setting](../operations/pages.md#unknown-hosts) is. Save it as
`/usr/local/sbin/corvus-ha-check` and make it executable:

```sh
#!/bin/sh
exec curl -fs -o /dev/null -m 2 http://127.0.0.1/__corvus/healthz
```

`/etc/keepalived/keepalived.conf` on the primary (on the standby, use `priority 100` and swap
the two addresses):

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

### Fail over when no site is served (optional) { #readiness }

The check above asks whether the gateway answers. A primary whose gateway fell back to the
[safe configuration](../reference/troubleshooting.md#gateway-stopped) (it serves none of your
sites) still passes it, and so does one that is shutting down. To move the address in those
cases too, turn on the health listener on both machines in `docker-compose.yml`:

```yaml
    environment:
      CORVUS_HEALTH_LISTEN: 127.0.0.1:9200
```

With host networking it listens on the machine's own loopback address only. Then check readiness
instead in `/usr/local/sbin/corvus-ha-check`:

```sh
#!/bin/sh
exec curl -fs -o /dev/null -m 2 http://127.0.0.1:9200/readyz
```

What changes:

- The address also moves while the primary restarts or its control plane restarts after a crash,
  not only when its gateway stops answering. It comes back once the primary has deployed its
  configuration again.
- The copy in [step 4](#copy) uses the same check, so a primary that is not ready is not copied
  from: settings that sent it to the safe configuration do not reach the standby.
- When neither machine is ready, keepalived takes the address away from both. With the default
  check, a primary in the safe configuration would keep it, though it serves no site either.
- The container's Docker health check is not affected: it keeps asking the gateway.

## 3. Use the virtual IP as the source address { #source-address }

The `virtual_routes` line above adds a route to your network with the virtual IP as its
source while the machine holds that address. For that route to win, move the machine's own
route to a higher metric before keepalived starts. Save as `/usr/local/sbin/corvus-ha-route`
(executable), with your own address, network and interface:

```sh
#!/bin/sh
set -eu
OWN_IP=192.168.1.11 SUBNET=192.168.1.0/24 DEV=eth0
ip route replace "$SUBNET" dev "$DEV" scope link src "$OWN_IP" metric 100
if ip route show "$SUBNET" dev "$DEV" | grep -v metric | grep -qE "src $OWN_IP( |\$)"; then
    ip route del "$SUBNET" dev "$DEV" src "$OWN_IP" metric 0
fi
```

This assumes the machine's own route to the network has no metric, as a static address on
Debian gives it; check with `ip route show 192.168.1.0/24`.

Run it before keepalived with a drop-in, `/etc/systemd/system/keepalived.service.d/corvus.conf`:

```ini
[Service]
ExecStartPre=/usr/local/sbin/corvus-ha-route
Restart=always
RestartSec=5
```

Then `systemctl daemon-reload && systemctl enable --now keepalived` on both machines.
`ip -4 addr show eth0` on the primary now lists the virtual IP, and `ip route get <a service
address>` shows it as `src`.

## 4. Copy the settings to the standby { #copy }

Everything Corvus needs is in `./data` (see [Backup & restore](../operations/backup.md)). The
copy takes a consistent snapshot of `corvus.db` (`sqlite3 .backup` works while Corvus runs)
and everything else in `data/` except `history/` (traffic statistics and request logs stay
per machine) and `run/`. That includes:

- `secrets/`: the data key that decrypts the secrets in the database (MFA, DNS credentials,
  SSO and alert channels), the access queue key and the Valkey password. Without the data key
  the standby cannot read those secrets. Console sessions are in the database,
- `certs/` and `rules/`,
- `nginx/` and `lists/`: the configuration versions the database names, and the IP list files
  they refer to,
- `geoip/`.

The copy arrives in `/opt/corvus/incoming` on the standby while its Corvus keeps running, and
is only applied while Corvus is stopped there, so the database, secrets and configuration
always match. The standby is not serving at that moment, so nobody notices.

**On the standby**, install `rsync` and `sqlite3` and save as `/usr/local/sbin/corvus-ha-apply`
(executable). It starts Corvus again even when a step fails, and turns the standby's alert
channels off after every copy, so alerts are not sent twice (this is the one place the guide
writes to Corvus's database; the table is `alert_channels`). The container's entrypoint gives
the files back to Corvus's user when it starts.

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

**On the primary**, install `rsync` and `sqlite3`, make an SSH key for the copy and trust the
standby's host key:

```bash
ssh-keygen -t ed25519 -N "" -f /root/.ssh/corvus-ha
ssh-keyscan -t ed25519 192.168.1.12 >> /root/.ssh/known_hosts
```

Add the public key (`/root/.ssh/corvus-ha.pub`) to the standby's `/root/.ssh/authorized_keys`
with `from="192.168.1.11" ` in front. Then save as
`/usr/local/sbin/corvus-ha-sync` (executable):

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

Run it every 5 minutes on the primary, for example with a systemd timer:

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

`systemctl daemon-reload && systemctl enable --now corvus-ha-sync.timer`. The first run starts
Corvus on the standby: it opens the copied database with the copied data key and does not ask
for a setup token. Sign-in on the standby works with the primary's accounts.

## 5. Test it { #test }

From a third machine, request a host through the virtual IP in a loop and stop the
primary's Corvus (`docker compose stop`) or the whole machine:

```bash
while true; do
  curl -sk -o /dev/null -m 1 -w "%{http_code}\n" --resolve app.example.com:443:192.168.1.10 https://app.example.com/
  sleep 0.2
done
```

Expect a few failed requests while keepalived notices (two failed checks, 2 seconds apart)
and moves the address, then the standby's answers. When the primary is healthy again it
takes the address back.

Point your router's port forwarding and your DNS records at the virtual IP once the test
passes.

## Things to know { #things-to-know }

- **Change only the primary,** apart from the standby's alert channels after a failover (below).
  A change made on the standby is overwritten by the next copy.
  Changes made on the primary in the last minutes before it fails are not on the standby.
- **Turn the standby's alert channels on after a failover.** This is the one change to make on
  the standby. Its channels are turned off after every copy, so while it serves in place of a
  failed primary it sends no alerts. To get alerts during that time, turn them on under
  **Alerts → Channels**. Once the primary is back, turn them off again in the standby's console at
  its own address (`https://192.168.1.12:9443`): the virtual IP leads to the primary again, and its
  channels must stay on. A copy is applied only when the primary's data has changed, so until then
  both machines send alerts. Or run `touch /var/lib/corvus-ha/apply-pending` on the primary: the
  next run applies the copy again, which turns them off.
- **Upgrade both.** Use the same image tag on both machines. The database is migrated by
  whichever version opens it, so do not let a newer primary's database reach an older
  standby: stop the timer while you upgrade.
- **Certificates renew on both, and on the standby that can fail.** Each Corvus starts its own
  Let's Encrypt renewals. With HTTP-01 the challenge token is only in the memory of the instance
  that placed the order, and Let's Encrypt reaches the primary through the virtual IP, so a renewal
  started on the standby fails (with its alert channels off, nobody is told). With DNS-01 the
  standby can get a second, duplicate certificate. Either way the primary's certificate replaces
  the standby's on the next copy.
- **The standby restarts more often than settings change.** Hourly IP list checks and console
  sign-ins change the database too, so each such change restarts the standby on the next copy.
  It is not serving then, but for those seconds it could not take over.
- **What each machine keeps to itself.** IP bans are in the database and are copied with it,
  but a ban made in the minutes before a failover may not be. Ban counters that have not led to
  a ban yet, the access queue, live traffic, traffic statistics and request logs are not copied:
  after a failover the standby starts them fresh, and the primary's history stays on the
  primary.
