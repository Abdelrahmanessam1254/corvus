#!/usr/bin/env bash
# Upgrade test: what an older Corvus image created must survive a switch to a newer image
# on the same /data volume — the new image starts, applies its migrations, keeps every
# object and still serves it, and the console login works.
#   deploy/dev/upgrade-test.sh ghcr.io/corvus-gateway/gateway:latest corvus/gateway:ci
# Requires docker, curl, python3 and openssl. Publishes host ports 8081 (HTTP), 8443 (HTTPS),
# 9443 (admin) and 8090 (TCP stream), like the dev stack — set UPG_PORTS="http https admin
# stream" to use others, CORVUS_HOST if the published ports are not on 127.0.0.1. Removes
# every container, volume and network it creates. Throwaway admin credentials per run.
set -uo pipefail
OLD=${1:?usage: upgrade-test.sh OLD_IMAGE NEW_IMAGE}
NEW=${2:?usage: upgrade-test.sh OLD_IMAGE NEW_IMAGE}
DIR=$(cd "$(dirname "$0")" && pwd)
P=${UPG_PREFIX:-itestci-upgrade}
read -r PH PS PA PT <<<"${UPG_PORTS:-8081 8443 9443 8090}"
H=${CORVUS_HOST:-127.0.0.1}
PY=${PYTHON:-python3}
HIP=$($PY -c 'import socket,sys; print(socket.gethostbyname(sys.argv[1]))' "$H")
A=https://$H:$PA
DOM=upgrade.corvus.test
DEMO=$(awk '/image: traefik\/whoami/ {print $2; exit}' "$DIR/docker-compose.yml")
T=$(mktemp -d)
EMAIL=upgrade-admin@corvus.test
PASS=$(openssl rand -hex 18)
J=$T/jar
pass=0; failn=0
ok()   { pass=$((pass+1)); echo "  PASS  $*"; }
bad()  { failn=$((failn+1)); echo "  FAIL  $*"; }
chk()  { if [ "$1" = "$2" ]; then ok "$3 ($1)"; else bad "$3 (got $1, want $2)"; fi; }
c()    { curl -sk -b "$J" -c "$J" -H 'X-Corvus-Request: 1' -H 'Content-Type: application/json' "$@"; }
js()   { $PY -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
die()  { echo "upgrade test: $*"; logs; exit 1; }
logs() { docker logs "$P-gw" 2>&1 | grep -v setup_token | tail -40; }
remove() {
  docker rm -f "$P-gw" "$P-demo" >/dev/null 2>&1
  docker volume rm "$P-data" >/dev/null 2>&1
  docker network rm "$P-net" >/dev/null 2>&1
}
trap 'remove; rm -rf "$T"' EXIT
remove

start() { # image
  docker run -d --name "$P-gw" --network "$P-net" -v "$P-data:/data" \
    -p "$PH:80" -p "$PS:443" -p "$PS:443/udp" -p "$PA:9443" -p "$PT:8090" "$1" >/dev/null || die "cannot start $1"
  local s=""
  for _ in $(seq 1 90); do
    s=$(docker inspect -f '{{.State.Health.Status}}' "$P-gw" 2>/dev/null)
    [ "$s" = healthy ] && break; sleep 2
  done
  [ "$s" = healthy ] || die "$1 did not become healthy ($s)"
  for _ in $(seq 1 30); do [ "$(curl -sk -o /dev/null -w '%{http_code}' "$A/api/status")" = 200 ] && return; sleep 1; done
  die "$1: admin API not answering"
}
stop() { docker stop -t 30 "$P-gw" >/dev/null && docker cp "$P-gw:/data/corvus.db" "$T/$1.db" && docker rm "$P-gw" >/dev/null; }
migrations() { $PY -c 'import sqlite3,sys; print(" ".join(r[0] for r in sqlite3.connect(sys.argv[1]).execute("SELECT version FROM schema_migrations ORDER BY version")))' "$T/$1.db"; }

# Everything the old image was given must be served the same way (run before and after).
served() { # label
  local h="-H Host:$DOM" u="-u ann:ann-pass-1234"
  chk "$(curl -s -o /dev/null -w '%{http_code}' $h "http://$H:$PH/")" 401 "$1: proxy host asks for the access-list password"
  chk "$(curl -s -o /dev/null -w '%{http_code}' $h $u "http://$H:$PH/")" 200 "$1: proxy host answers with the password"
  chk "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$T/cert.pem" --resolve "$DOM:$PS:$HIP" $u "https://$DOM:$PS/")" 200 \
    "$1: HTTPS with the uploaded certificate (verified against it)"
  chk "$(curl -s -o /dev/null -w '%{http_code}' $h $u "http://$H:$PH/upgrade-blocked/x")" 410 "$1: security rule blocks"
  chk "$(curl -s -o /dev/null -w '%{http_code}' $h $u "http://$H:$PH/.env")" 403 "$1: exploit blocking on"
  curl -s -m 5 --http1.0 "http://$H:$PT/stream-check" | grep '^GET /stream-check' >/dev/null \
    && ok "$1: TCP stream forwards to the backend" || bad "$1: TCP stream does not forward"
  chk "$(curl -s -o /dev/null -w '%{http_code}' -H "Host:ua-$DOM" "http://$H:$PH/")" 403 "$1: under attack host challenges a browser"
  chk "$(curl -s -o /dev/null -w '%{http_code}' -H "Host:ua-$DOM" -A 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' "http://$H:$PH/")" 403 \
    "$1: under attack host challenges a Googlebot User-Agent from outside Google's networks"
  # an HTTPS backend with a certificate no public CA issued (the console's self-signed one)
  local st; st=$(curl -s -o /dev/null -m 20 -w '%{http_code}' -H "Host:tls-$DOM" "http://$H:$PH/")
  [ "$st" != 502 ] && [ "$st" != 000 ] && ok "$1: host with a self-signed HTTPS backend reaches it ($st)" || bad "$1: host with a self-signed HTTPS backend: $st"
}

echo "[old image: $OLD]"
docker network create "$P-net" >/dev/null || die "network"
docker run -d --name "$P-demo" --network "$P-net" --network-alias demo "$DEMO" >/dev/null || die "demo backend"
start "$OLD"
OLDV=$(curl -sk "$A/api/status" | js "d['version']")
TOK=$(docker logs "$P-gw" 2>&1 | grep -o 'setup_token=[^ ]*' | tail -1 | cut -d= -f2)
chk "$(c -o /dev/null -w '%{http_code}' -X POST "$A/api/setup" -d "{\"token\":\"$TOK\",\"email\":\"$EMAIL\",\"password\":\"$PASS\"}")" 201 "first-run setup (version $OLDV)"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -set_serial 4242 -subj "/CN=$DOM" \
  -addext "subjectAltName=DNS:$DOM" -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null || die "openssl"
CID=$(c -X POST "$A/api/certificates" -d "$($PY -c "import json,sys; print(json.dumps({'name':'upgrade-cert','certificate':open(sys.argv[1]).read(),'private_key':open(sys.argv[2]).read()}))" "$T/cert.pem" "$T/key.pem")" | js "d['id']")
ACL=$(c -X POST "$A/api/access-lists" -d '{"name":"upgrade-office","users":[{"username":"ann","password":"ann-pass-1234"}]}' | js "d['access_list']['id']")
HID=$(c -X POST "$A/api/proxy-hosts" -d "{\"domains\":[\"$DOM\"],\"forward_host\":\"demo\",\"forward_port\":80,\"block_exploits\":true,\"certificate_id\":$CID,\"access_list_id\":$ACL}" | js "d['proxy_host']['id']")
# A host with an HTTPS backend whose certificate is self-signed (the console): created by
# the old image, it must keep working after the upgrade (backend certificate verification
# is a per-host setting that existing hosts get as "off").
TID=$(c -X POST "$A/api/proxy-hosts" -d "{\"domains\":[\"tls-$DOM\"],\"forward_scheme\":\"https\",\"forward_host\":\"$P-gw\",\"forward_port\":9443}" | js "d['proxy_host']['id']")
# A host in under attack mode: from 1.11 on verified search engines and monitors pass it by
# default (only they; everybody else is challenged as before) and fake bots are not handled.
UID_=$(c -X POST "$A/api/proxy-hosts" -d "{\"domains\":[\"ua-$DOM\"],\"forward_host\":\"demo\",\"forward_port\":80,\"under_attack\":\"on\",\"under_attack_config\":{\"mode\":\"cookie\"}}" | js "d['proxy_host']['id']")
RID=$(c -X POST "$A/api/security-rules" -d '{"name":"upgrade-block","action":"block","status_code":410,"expression":{"groups":[[{"field":"http.path","operator":"starts_with","value":["/upgrade-blocked"]}]]}}' | js "d['rule']['id']")
# A Skip rule naming a result of a body that could not be inspected: older images accepted
# it; from 1.11.0 the rule is kept as stored but deployed without that id.
KID=$(c -X POST "$A/api/security-rules" -d '{"name":"upgrade-skip","action":"skip","skip":["exploits:sqli","body:regex-error"],"expression":{"groups":[[{"field":"http.path","operator":"starts_with","value":["/upgrade-skip"]}]]}}' | $PY -c 'import sys,json; print(json.load(sys.stdin).get("rule",{}).get("id",""))')
SID=$(c -X POST "$A/api/streams" -d '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80}' | js "d['stream']['id']")
RET='{"log_mode":"notable","log_days":21,"log_max_mb":512,"stats_days":40,"events_days":45}'
chk "$(c -o /dev/null -w '%{http_code}' -X PUT "$A/api/settings/retention" -d "$RET")" 200 "retention settings saved"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT "$A/api/settings/network" -d '{"trusted_proxies":["10.123.0.0/16"],"real_ip_header":"X-Forwarded-For"}')" 200 "network settings saved"
# automatic bans with bad behaviour on, and a ban: kept as they are by the upgrade (behaviour
# scenarios arrive in simulation and change neither)
AB_OLD=$(c "$A/api/settings/autoban" | js "__import__('json').dumps(dict(d, enabled=True, bad_behaviour=True, bad_behaviour_threshold=50, exempt=['192.0.2.0/24']), sort_keys=True)")
chk "$(c -o /dev/null -w '%{http_code}' -X PUT "$A/api/settings/autoban" -d "$AB_OLD")" 200 "automatic bans with bad behaviour saved"
AB_OLD=$(c "$A/api/settings/autoban" | js "__import__('json').dumps(d, sort_keys=True)")
BID=$(c -X POST "$A/api/bans" -d '{"ip":"198.51.100.77","duration_s":0,"reason":"upgrade-ban"}' | js "d['id']")
echo "  created: certificate $CID, access list $ACL, proxy host $HID, security rule $RID, stream $SID, ban $BID"
sleep 3
served old
# a refused request of the old image (no deciding-check field in its record): its reference,
# when the old image's block page shows one, is explained and suggested after the upgrade
OLDRID=$(curl -s -H "Host:$DOM" -u ann:ann-pass-1234 "http://$H:$PH/upgrade-sg/7/find?q=union%20select%201" | sed -n 's/.*Request ID<\/dt><dd>\([0-9a-f]\{32\}\)<.*/\1/p')
sleep 3
stop old || die "cannot stop the old image"
BEFORE=$(migrations old)

echo "[new image: $NEW]"
start "$NEW"
NEWV=$(curl -sk "$A/api/status" | js "d['version']")
echo "  version $OLDV -> $NEWV"
chk "$(curl -sk "$A/api/status" | js "d['setup_required']")" False "no new setup required"
rm -f "$J"
chk "$(c -o /dev/null -w '%{http_code}' -X POST "$A/api/auth/login" -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}")" 200 "console login with the old credentials"
chk "$(c "$A/api/auth/me" | js "(d['email'], d['role'])")" "('$EMAIL', 'admin')" "signed in as the admin"
curl -sk "$A/" | grep -i '<div id="root"' >/dev/null && ok "console page served" || bad "console page not served"
chk "$(c "$A/api/certificates" | js "[(x['name'], x['domains']) for x in d if x['id']==$CID]")" "[('upgrade-cert', ['$DOM'])]" "certificate kept"
chk "$(c "$A/api/access-lists" | js "[x['name'] for x in d if x['id']==$ACL]")" "['upgrade-office']" "access list kept"
chk "$(c "$A/api/proxy-hosts/$HID" | js "(d['domains'], d['certificate_id'], d['access_list_id'], d['block_exploits'])")" "(['$DOM'], $CID, $ACL, True)" "proxy host kept"
case "$(migrations old)" in
  *0037_backend_tls*) echo "  the old image already has backend certificate verification: nothing to migrate" ;;
  *) chk "$(c "$A/api/proxy-hosts/$TID" | js "d['backend_tls']['verify']")" False "existing HTTPS host: backend verification explicitly off after the upgrade"
     chk "$(c "$A/api/proxy-hosts/$HID" | js "d['backend_tls']['verify']")" False "existing HTTP host: the same" ;;
esac
chk "$(c "$A/api/proxy-hosts/$UID_" | js "(d['under_attack'], d['under_attack_config']['mode'], d['under_attack_config'].get('verified_bots'), d.get('fake_bots'))")" "('on', 'cookie', True, 'off')" \
  "under attack host kept: verified bots let through, fake bots off"
chk "$(c "$A/api/security-rules" | js "[(r['name'], r['action'], r['status_code']) for r in d if r['id']==$RID]")" "[('upgrade-block', 'block', 410)]" "security rule kept"
if [ -n "$KID" ]; then
  chk "$(c "$A/api/security-rules" | js "[r['skip'] for r in d if r['id']==$KID]")" "[['exploits:sqli', 'body:regex-error']]" "skip rule with an evasion id kept as stored"
  chk "$(c -o /dev/null -w '%{http_code}' -X PATCH "$A/api/security-rules/$KID" -d '{"enabled":true}')" 200 "configuration with that rule still deploys"
fi
case "$(c -o /dev/null -w '%{http_code}' "$A/api/security-exceptions")" in
  404) echo "  this image has no security exceptions" ;;
  *) chk "$(c "$A/api/security-exceptions" | js "len(d)")" 0 "no security exceptions after the upgrade" ;;
esac
chk "$(c "$A/api/streams" | js "[(s['incoming_port'], s['forward_host'], s['forward_port']) for s in d if s['id']==$SID]")" "[(8090, 'demo', 80)]" "stream kept"
# IP bans apply to streams from 1.11 on: a stream of an older image applies them too (the
# test client is not banned, so it still forwards: served below)
chk "$(c "$A/api/streams" | js "[s.get('ignore_bans') for s in d if s['id']==$SID]")" "[False]" "stream applies IP bans after the upgrade"
chk "$(c "$A/api/settings/retention" | js "(d['settings']['log_days'], d['settings']['stats_days'], d['settings']['events_days'])")" "(21, 40, 45)" "retention settings kept"
chk "$(c "$A/api/settings/network" | js "d['trusted_proxies']")" "['10.123.0.0/16']" "network settings kept"
chk "$(c "$A/api/settings/autoban" | js "(lambda o: sorted(k for k in o if o[k] != d.get(k)))(__import__('json').loads('''$AB_OLD'''))")" "[]" "automatic ban and bad-behaviour settings kept"
chk "$(c "$A/api/bans" | js "[(b['ip'], b['reason'], b.get('scenario')) for b in d if b['id']==$BID]")" "[('198.51.100.77', 'upgrade-ban', None)]" "ban kept, without a scenario"
chk "$(c "$A/api/scenarios" | js "[(s['id'], s['settings']['mode']) for s in d['scenarios']]")" "[('corvus/http-probing', 'simulate'), ('corvus/sensitive-files', 'simulate')]" "behaviour scenarios arrive in simulation"
r=""; for _ in $(seq 1 30); do r=$(c "$A/api/scenarios" | js "(d['last_poll'] is not None, d.get('poll_error', ''))"); [ "$r" = "(True, '')" ] && break; sleep 1; done
chk "$r" "(True, '')" "the gateway answers /scenarios"
served new
# Access queue on the built-in store (Valkey), which this test runs with (itest.sh uses an
# external Redis): with one place the second visitor has to wait. In 1.10.12 to 1.12.0 the
# built-in Valkey had no Lua engine, the queue script failed and a queue let everyone in
# (fail-open), so this is checked on the new image only.
QID=$(c -X POST "$A/api/waitrooms" -d '{"name":"upgrade-queue","capacity":1,"max_new_per_ip":0}' | js "d['waitroom']['id']")
chk "$(c -o /dev/null -w '%{http_code}' -X POST "$A/api/proxy-hosts" -d "{\"domains\":[\"q-$DOM\"],\"forward_host\":\"demo\",\"forward_port\":80,\"waitroom_id\":$QID,\"waitroom_path\":\"/\"}")" 201 "host with an access queue of one place"
sleep 3
qv() { curl -s -o "$T/qbody" -w '%{http_code}' -c "$T/$1" -b "$T/$1" -H "Host:q-$DOM" -H 'Accept: application/json' "http://$H:$PH/q"; }
qv qa >/dev/null   # cookie check
chk "$(qv qa)" 200 "built-in queue store: first visitor admitted"
qv qb >/dev/null
chk "$(qv qb)" 429 "built-in queue store: second visitor at capacity is not let in"
chk "$(js "(d['status'], d['rank'])" < "$T/qbody")" "('waiting', 1)" "built-in queue store: second visitor waits, first in line"
chk "$(qv qa)" 200 "built-in queue store: the admitted visitor still passes"
OV=$(c "$A/api/overview")
chk "$(echo "$OV" | js "(d['redis'], d['redis_scripting'], d.get('redis_error'))")" "(True, True, None)" "built-in queue store reachable and runs scripts"
chk "$(echo "$OV" | js "[(r['available'], r['active'], r['waiting']) for r in d['rooms'] if r['name']=='upgrade-queue']")" "[(True, 1, 1)]" "console numbers: 1 inside, 1 waiting"
chk "$(docker logs "$P-gw" 2>&1 | grep -cE 'scripting engine|redis unavailable|ACCESS QUEUES DO NOT QUEUE')" 0 "no access queue store failure in the new image's log"
docker logs "$P-gw" 2>&1 | grep 'access queue store runs Lua scripts' >/dev/null && ok "startup check: the store runs Lua scripts" || bad "startup check did not report that the store runs scripts"
# HTTP/3 arrives off for every host: no UDP listener, nothing QUIC in the configuration
chk "$(c "$A/api/proxy-hosts" | js "sorted({h.get('http3') for h in d})")" "[False]" "every existing host has HTTP/3 off"
chk "$(docker exec "$P-gw" grep -c quic /data/nginx/current/nginx.conf)" 0 "no QUIC listener after the upgrade"
# compression: gzip as before; Brotli and Zstandard are opt-in (CORVUS_COMPRESSION)
PADU=$(head -c 3000 /dev/zero | tr '\0' a)
# (the demo backend echoes the request headers as text: the padding makes the answer > 1 KB)
cenc() { curl -s -o /dev/null -D - -H "Host:$DOM" -u ann:ann-pass-1234 -H "Accept-Encoding: $1" -H "X-Pad: $PADU" "http://$H:$PH/" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-encoding"{print $2}'; }
chk "$(cenc gzip)" gzip "existing host: gzip as before"
chk "$(cenc br)" "" "existing host: no Brotli unless switched on"
chk "$(cenc 'gzip, deflate, br, zstd')" gzip "existing host: gzip for a browser that accepts all three"
chk "$(docker exec "$P-gw" grep -c -E 'brotli|zstd' /data/nginx/current/nginx.conf)" 0 "no Brotli or Zstandard in the configuration after the upgrade"
sleep 3
# records of the new image (with the appended fields) are parsed
chk "$(c "$A/api/traffic/logs?q=/upgrade-blocked/x&limit=5" | js "sorted({l['status'] for l in d['items']})")" "[410]" "request log reads the new image's records"
# fake only while the built-in bot list is younger than its limit (30 days), else unknown
FV=$(c "$A/api/bots" | js "'u' if d['stale'] else 'f'")
chk "$(c "$A/api/traffic/logs?limit=200" | js "sorted({l.get('bot','') for l in d['items'] if l['host']=='ua-$DOM'})")" "['', '$FV:googlebot']" "bot verdict logged for the Googlebot claim only"
# the deciding check (1.12.0): new records carry it, records of the old image are explained
# from their other fields, suggested and previewed all the same
chk "$(c "$A/api/traffic/logs?q=/.env&limit=50" | js "any((l.get('why') or '').startswith('exploits:') for l in d['items'] if l['status']==403)")" True "new records carry the deciding check"
if [ -n "$OLDRID" ]; then
  # an old image from 1.12.0 on already writes the deciding check itself
  OLDWHY=None
  [ "$(printf '%s\n' "${OLDV%%-*}" 1.12.0 | sort -V | head -1)" = 1.12.0 ] && OLDWHY="'exploits:sqli'"
  chk "$(c "$A/api/traffic/logs/ref/$OLDRID?t=$(date +%s)" | js "(d['item']['path'], d['item']['status'], d['item'].get('why'))")" "('/upgrade-sg/7/find', 403, $OLDWHY)" "old record found by its reference (deciding check: $OLDWHY)"
  SG=$(c -X POST "$A/api/security-exceptions/suggest" -d "{\"rid\":\"$OLDRID\",\"t\":$(date +%s)}")
  chk "$(echo "$SG" | js "(d['suggestion']['detection'], d['input']['host_ids'])")" "('exploits:sqli', [$HID])" "suggestion from an old record (from its other fields)"
  chk "$(c -X POST "$A/api/security-exceptions/preview" -d "$(echo "$SG" | js "__import__('json').dumps(d['input'])")" | js "(d['preview']['scanned'] > 0, d['preview']['skipped'] >= 1)")" "(True, True)" "impact preview reads the old image's records"
else
  echo "  the old image shows no request reference: legacy suggestion not checked"
fi
chk "$(docker logs "$P-gw" 2>&1 | grep -cE 'level=ERROR|GATEWAY DOWN')" 0 "no errors in the new image's log"
stop new || die "cannot stop the new image"
AFTER=$(migrations new)
WANT=$(cd "$DIR/../../control/internal/store/migrations" && ls *.sql | sed 's/\.sql$//' | sort | tr '\n' ' ' | sed 's/ $//')
miss=""; for v in $WANT; do case " $AFTER " in *" $v "*) ;; *) miss="$miss $v";; esac; done
chk "${miss:-none}" none "every migration of this source tree applied (missing)"
echo "  migrations: $(echo "$BEFORE" | wc -w) before, $(echo "$AFTER" | wc -w) after"

echo
echo "upgrade: $pass passed, $failn failed"
[ "$failn" = 0 ]
