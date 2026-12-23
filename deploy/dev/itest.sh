#!/usr/bin/env bash
# Corvus integration checks against a running dev stack (deploy/dev). Run from a
# machine on the same network as the server, NOT on the gateway itself.
#   CORVUS_HOST=203.0.113.10 CORVUS_ADMIN_FILE=admin.txt ./itest.sh
# admin file: line 1 email, line 2 password. Requires curl, python3, openssl.
set -uo pipefail
H=${CORVUS_HOST:?set CORVUS_HOST}
A=https://$H:9443
G=http://$H:8081
# shellcheck disable=SC2034 # the URL is kept for reference but not read here
GS=https://$H:8443
J=$(mktemp)
EMAIL=$(sed -n 1p "${CORVUS_ADMIN_FILE:?}")
PASS=$(sed -n 2p "$CORVUS_ADMIN_FILE")
PY=${PYTHON:-python3}
# curl --resolve needs an address, not a name (CORVUS_HOST may be "localhost").
HIP=$($PY -c 'import socket,sys; print(socket.gethostbyname(sys.argv[1]))' "$H")
# Scratch files. Under Git Bash on Windows, curl and python are native programs that do
# not understand /tmp, so they get the Windows form of the path (cygpath -m).
T=$(mktemp -d)
TN=$T; command -v cygpath >/dev/null 2>&1 && TN=$(cygpath -m "$T")
pass=0; failn=0
ok()   { pass=$((pass+1)); echo "  PASS  $*"; }
bad()  { failn=$((failn+1)); echo "  FAIL  $*"; }
chk()  { if [ "$1" = "$2" ]; then ok "$3 ($1)"; else bad "$3 (got $1, want $2)"; fi; }
c()    { curl -sk -b "$J" -c "$J" -H 'X-Corvus-Request: 1' -H 'Content-Type: application/json' "$@"; }
code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }
# Checks on a response body read all of it (grep without -q): grep -q stops at the first
# match, and with pipefail curl's failed write (SIGPIPE) would then decide the result.
js()   { $PY -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

echo "[login]"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/auth/login -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}")" 200 "admin login"

# Remove objects created by earlier runs (hosts/certs under *.corvus.test, itest/npm access lists & policies).
cleanup() {
  for id in $(c $A/api/proxy-hosts | js "' '.join(str(h['id']) for h in d if any(x.endswith('.corvus.test') for x in h['domains']))"); do c -o /dev/null -X DELETE $A/api/proxy-hosts/$id; done
  for id in $(c $A/api/certificates | js "' '.join(str(x['id']) for x in d if any(y.endswith('.corvus.test') for y in x['domains']))"); do c -o /dev/null -X DELETE $A/api/certificates/$id; done
  for id in $(c $A/api/access-lists | js "' '.join(str(x['id']) for x in d if x['name'].startswith(('itest','office')))"); do c -o /dev/null -X DELETE $A/api/access-lists/$id; done
  for id in $(c $A/api/alerts/channels | js "' '.join(str(x['id']) for x in d if x['name'].startswith('itest'))"); do c -o /dev/null -X DELETE $A/api/alerts/channels/$id; done
  for id in $(c $A/api/security-rules | js "' '.join(str(x['id']) for x in d if x['name'].startswith('itest') or '(converted from access list)' in x['name'])"); do c -o /dev/null -X DELETE $A/api/security-rules/$id; done
  for id in $(c $A/api/ip-lists | js "' '.join(str(x['id']) for x in d if x['name'].startswith('itest'))"); do c -o /dev/null -X DELETE $A/api/ip-lists/$id; done
  for id in $(c $A/api/rate-limits | js "' '.join(str(x['id']) for x in d if x['name'].startswith('itest'))"); do c -o /dev/null -X DELETE $A/api/rate-limits/$id; done
  for id in $(c $A/api/signin-users | js "' '.join(str(x['id']) for x in d if x['username'].startswith('itest'))"); do c -o /dev/null -X DELETE $A/api/signin-users/$id; done
  for id in $(c $A/api/signin-groups | js "' '.join(str(x['id']) for x in d if x['name'].startswith('itest'))"); do c -o /dev/null -X DELETE $A/api/signin-groups/$id; done
  for id in $(c $A/api/security-exceptions | js "' '.join(str(x['id']) for x in d if x['name'].startswith('itest'))" 2>/dev/null); do c -o /dev/null -X DELETE $A/api/security-exceptions/$id; done
}
cleanup
AUTOBAN=$(c $A/api/settings/autoban)
c -o /dev/null -X PUT $A/api/settings/autoban -d "$(echo "$AUTOBAN" | js "__import__('json').dumps(dict(d, enabled=False))")"
for id in $(c $A/api/bans | js "' '.join(str(b['id']) for b in d)"); do c -o /dev/null -X DELETE $A/api/bans/$id; done

HOST1=$(c $A/api/proxy-hosts | js "[h['id'] for h in d if '$H' in h['domains']][0]")
put_host() { c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$HOST1 -d "{\"domains\":[\"$H\"],\"forward_host\":\"demo\",\"forward_port\":80$1}"; }
put_host ',"under_attack":"off"' >/dev/null  # an aborted earlier run may have left it on

echo "[rate limit]"
RL=$(c -X POST $A/api/rate-limits -d '{"name":"itest-strict","requests_per_second":2,"burst":0}' | js "d['rate_limit']['id']")
chk "$(put_host ",\"rate_limit_id\":$RL")" 200 "attach rate limit"
codes=$(for i in $(seq 1 20); do code "$G/rl-$i"; echo; done | sort | uniq -c | tr '\n' ' ')
case "$codes" in *429*) ok "burst of 20 requests limited: $codes";; *) bad "no 429 in: $codes";; esac
ra=$(for i in 1 2 3 4 5 6; do curl -s -D - -o /dev/null "$G/ra-$i"; done | grep -ci '^retry-after')
[ "$ra" -ge 1 ] && ok "Retry-After sent with 429 ($ra)" || bad "no Retry-After header"
c -o /dev/null -X PUT $A/api/rate-limits/$RL -d '{"name":"itest-strict","requests_per_second":2,"burst":0,"dry_run":true}'
codes=$(for i in $(seq 1 15); do code "$G/dry-$i"; echo; done | sort | uniq -c | tr '\n' ' ')
case "$codes" in *429*) bad "dry run still blocks: $codes";; *) ok "dry run never blocks: $codes";; esac

echo "[exploit blocking]"
# --path-as-is: newer curl versions resolve dot segments (also %2e) before sending.
chk "$(code "$G/.env")" 200 "/.env passes when blocking is off (detect only)"
chk "$(put_host ",\"block_exploits\":true")" 200 "enable block exploits"
chk "$(code "$G/.env")" 403 "/.env blocked"
chk "$(code "$G/?q=1%20union%20select%201")" 403 "SQL injection pattern blocked"
chk "$(code "$G/normal/page?q=hello")" 200 "normal request allowed"
chk "$(code --path-as-is "$G/a/b/.%2e/x")" 403 "encoded traversal (.%2e/) blocked"
chk "$(code --path-as-is "$G/a/.%2e/.%2e/etc/x")" 400 "traversal above the root rejected by nginx"
chk "$(code "$G/a?f=%252e%252e%252fetc")" 403 "double-encoded traversal blocked"
chk "$(code "$G/vendor/%70hpunit/src/Util/PHP/eval-stdin.php")" 403 "encoded scanner path (decoded check) blocked"
chk "$(code "$G/index.php?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp%3a%2f%2finput")" 403 "PHP-CGI argument injection (CVE-2024-4577) blocked"
chk "$(code "$G/index.php?p=admin&a=%3C%3Fphp+system(1)%3B")" 403 "PHP code in query blocked"
chk "$(code "$G/?page_id=1&pagename=..%2f..%2fpearcmd")" 403 "pearcmd LFI chain blocked"
chk "$(code "$G/@fs/app/config.json?import&raw??")" 403 "Vite /@fs/ blocked"
chk "$(code "$G/search?q=%EA%B5%AD%EC%96%B4")" 200 "Korean query (%AD bytes) not a false positive"
curl -s -H 'X-Middleware-Subrequest: middleware:middleware:middleware' "$G/echo" | grep -i 'x-middleware-subrequest' >/dev/null && bad "X-Middleware-Subrequest forwarded" || ok "X-Middleware-Subrequest stripped (CVE-2025-29927)"
curl -s -H 'X-Original-URL: /itest-override' -H 'X-Rewrite-URL: /itest-override' "$G/echo" | grep -i 'itest-override' >/dev/null && bad "URL override headers forwarded" || ok "X-Original-URL / X-Rewrite-URL stripped"
curl -s -H 'True-Client-IP: 6.6.6.6' -H 'X-Client-IP: 6.6.6.6' -H 'X-Cluster-Client-IP: 6.6.6.6' -H 'CF-Connecting-IP: 6.6.6.6' "$G/echo" | grep '6\.6\.6\.6' >/dev/null && bad "spoofed client-address header forwarded" || ok "client-address headers overwritten"

echo "[forwarded Host]"
# The upstream sees the name nginx validated (lowercased) plus the visitor's port, for
# every domain of the host, not only the first (#887). whoami ends lines with CRLF.
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$HOST1 -d "{\"domains\":[\"$H\",\"alias.corvus.test\"],\"forward_host\":\"demo\",\"forward_port\":80}")" 200 "second domain on the test host"
out=$(curl -s -H 'Host: ALIAS.corvus.test:8081' "$G/host-echo" | tr -d '\r')
echo "$out" | grep -Fx 'Host: alias.corvus.test:8081' >/dev/null && ok "Host keeps the second domain and the port" || bad "Host not forwarded as alias.corvus.test:8081: $(echo "$out" | grep -i '^Host:')"
echo "$out" | grep -Fx 'X-Forwarded-Host: alias.corvus.test:8081' >/dev/null && ok "X-Forwarded-Host matches Host" || bad "X-Forwarded-Host: $(echo "$out" | grep -i '^X-Forwarded-Host:')"
out=$(curl -s -H 'Host: alias.corvus.test' "$G/host-echo" | tr -d '\r')
echo "$out" | grep -Fx 'Host: alias.corvus.test' >/dev/null && ok "Host without a port stays the bare name" || bad "Host without a port: $(echo "$out" | grep -i '^Host:')"
put_host '' >/dev/null

echo "[client IP]"
chk "$(put_host ",\"client_ip\":\"cloudflare\"")" 200 "client_ip=cloudflare"
curl -s -o /dev/null -H 'CF-Connecting-IP: 6.6.6.6' "$G/cf-spoof"
sleep 3
ip=$(c "$A/api/traffic/logs?q=/cf-spoof&limit=1" | js "d['items'][0]['ip']")
[ "$ip" != "6.6.6.6" ] && ok "spoofed CF-Connecting-IP from non-Cloudflare address ignored (ip=$ip)" || bad "spoofed header trusted"
MYNET=$(echo "$ip" | cut -d. -f1-3).0/24
c -o /dev/null -X PUT $A/api/settings/network -d "{\"trusted_proxies\":[\"$MYNET\"],\"real_ip_header\":\"X-Forwarded-For\"}"
chk "$(put_host ",\"client_ip\":\"trusted_proxies\"")" 200 "client_ip=trusted_proxies ($MYNET)"
curl -s -o /dev/null -H 'X-Forwarded-For: 7.7.7.7' "$G/xff-trusted"
sleep 3
chk "$(c "$A/api/traffic/logs?q=/xff-trusted&limit=1" | js "d['items'][0]['ip']")" 7.7.7.7 "X-Forwarded-For honoured from trusted proxy"
put_host ',"client_ip":"direct"' >/dev/null

echo "[basic auth (access list) + security rules]"
ACL=$(c -X POST $A/api/access-lists -d '{"name":"itest-office","users":[{"username":"bob","password":"bob-pass-123"}]}' | js "d['access_list']['id']")
chk "$(put_host ",\"access_list_id\":$ACL")" 200 "attach Basic auth list"
chk "$(code "$G/private")" 401 "no credentials"
chk "$(code -u bob:wrong "$G/private")" 401 "wrong password"
chk "$(code -u bob:bob-pass-123 "$G/private")" 200 "Basic auth accepted"
SKIP=$(c -X POST $A/api/security-rules -d "{\"name\":\"itest-office-skip\",\"action\":\"allow\",\"skip_basic_auth\":true,\"expression\":{\"groups\":[[{\"field\":\"ip.src\",\"operator\":\"in\",\"value\":[\"$ip\"]}]]}}" | js "d['rule']['id']")
chk "$(code "$G/private")" 200 "allow rule with skip Basic auth (office network, no password)"
c -o /dev/null -X DELETE $A/api/security-rules/$SKIP
put_host '' >/dev/null
chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/access-lists/$ACL)" 200 "delete access list"

echo "[password protection in the host form]"
chk "$(put_host ',"basic_auth":{"enabled":true,"users":[{"username":"carol","password":"carol-pass-1"}]}')" 200 "enable password protection on the host"
chk "$(code "$G/pw")" 401 "password required"
chk "$(code -u carol:carol-pass-1 "$G/pw")" 200 "correct password accepted"
chk "$(c $A/api/proxy-hosts/$HOST1 | js "d['basic_auth_users']")" "['carol']" "host shows its users (no hashes)"
chk "$(put_host ',"basic_auth":{"enabled":true,"users":[{"username":"carol","password":""},{"username":"dave","password":"dave-pass-12"}]}')" 200 "add a user, keep the existing password"
chk "$(code -u carol:carol-pass-1 "$G/pw")" 200 "existing password kept"
chk "$(code -u dave:dave-pass-12 "$G/pw")" 200 "new user accepted"
chk "$(put_host ',"basic_auth":{"enabled":true,"users":[{"username":"erin","password":""}]}')" 422 "new user without a password rejected"
chk "$(put_host ',"basic_auth":{"enabled":false,"users":[]}')" 200 "disable password protection"
chk "$(code "$G/pw")" 200 "open again"
chk "$(c $A/api/access-lists | js "any(x['name']=='host-$HOST1' for x in d)")" False "host's own password list removed"
put_host '' >/dev/null

echo "[security rules]"
rule() { c -X POST $A/api/security-rules -d "$1" | js "d['rule']['id']"; }
cond() { echo "{\"name\":\"$1\",\"action\":\"$2\"$3,\"expression\":{\"groups\":[[$4]]}}"; }
chk "$(put_host ",\"block_exploits\":true")" 200 "host with attack-pattern blocking"
B1=$(rule "$(cond itest-block-path block '' '{"field":"http.path","operator":"starts_with","value":["/itest-blocked"]}')")
chk "$(code "$G/itest-blocked/x")" 403 "block: path starts_with"
curl -s "$G/itest-blocked/x" | grep "Request ID" >/dev/null && ok "block page with request ID" || bad "block page"
chk "$(code "$G/itest-open")" 200 "unmatched request passes"
c -o /dev/null -X PUT $A/api/security-rules/$B1 -d "$(cond itest-block-path block ',"status_code":410' '{"field":"http.path","operator":"starts_with","value":["/itest-blocked"]}')"
chk "$(code "$G/itest-blocked/x")" 410 "custom block status"
# shellcheck disable=SC2034 # the rule is created for its side effect; the id is not read
B2=$(rule "$(cond itest-ua block '' '{"field":"http.user_agent","operator":"matches","value":["(?i)sqlmap|nikto"]}')")
chk "$(code -A 'sqlmap/1.8' "$G/ua")" 403 "block: user agent regex"
chk "$(code -A 'Mozilla/5.0' "$G/ua")" 200 "normal user agent passes"
# shellcheck disable=SC2034 # the rule is created for its side effect; the id is not read
B3=$(rule "$(cond itest-header block '' '{"field":"http.header","name":"X-Itest-Evil","operator":"exists"}')")
chk "$(code -H 'X-Itest-Evil: 1' "$G/h")" 403 "block: header exists"
chk "$(code "$G/h")" 200 "header absent passes"
# ordering: an allow rule below the block rule has no effect until moved above it
MINE="{\"field\":\"ip.src\",\"operator\":\"in\",\"value\":[\"$ip\"]}"
AL=$(rule "{\"name\":\"itest-allow-mine\",\"action\":\"allow\",\"expression\":{\"groups\":[[$MINE,{\"field\":\"http.path\",\"operator\":\"starts_with\",\"value\":[\"/itest-blocked/ok\"]}],[$MINE,{\"field\":\"http.path\",\"operator\":\"starts_with\",\"value\":[\"/itest-x\"]}]]}}")
chk "$(code "$G/itest-blocked/ok")" 410 "allow rule below block rule: still blocked"
IDS=$(c $A/api/security-rules | js "','.join([str($AL)]+[str(r['id']) for r in d if r['id']!=$AL])")
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/security-rules/order -d "{\"ids\":[$IDS]}")" 200 "reorder (allow first)"
chk "$(code "$G/itest-blocked/ok")" 200 "allow rule above block rule wins"
chk "$(code "$G/itest-x/?q=%3Cscript%3E")" 200 "allow skips attack-pattern blocking"
chk "$(code "$G/other/?q=%3Cscript%3E")" 403 "attack pattern still blocked elsewhere"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/security-rules/order -d "{\"ids\":[$AL]}")" 422 "partial order rejected"
# IP lists
L=$(c -X POST $A/api/ip-lists -d "{\"name\":\"itest-list\",\"items\":[\"$ip\",\"10.9.0.0/16\"]}" | js "d['ip_list']['id']")
# shellcheck disable=SC2034 # the rule is created for its side effect; the id is not read
B4=$(rule "$(cond itest-list block '' "{\"field\":\"ip.src\",\"operator\":\"in\",\"value\":[\"list:$L\"]},{\"field\":\"http.path\",\"operator\":\"eq\",\"value\":[\"/itest-list\"]}")")
chk "$(code "$G/itest-list")" 403 "block: client IP in IP list"
c -o /dev/null -X PUT $A/api/ip-lists/$L -d '{"name":"itest-list","items":["10.9.0.0/16"]}'
chk "$(code "$G/itest-list")" 200 "IP list update applies"
chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/ip-lists/$L)" 409 "IP list in use cannot be deleted"
# country (the database is installed in the background after start: wait for it, up to 90 s)
geo() { c $A/api/security-rules/geoip | js "d['available'] and d['ranges']>100000"; }
for _ in $(seq 1 45); do [ "$(geo)" = True ] && break; sleep 2; done
chk "$(geo)" True "country database available"
B5=$(rule "$(cond itest-geo block '' '{"field":"ip.country","operator":"in","value":["XX"]},{"field":"http.path","operator":"eq","value":["/itest-geo"]}')")
chk "$(code "$G/itest-geo")" 403 "block: country (private address = XX)"
c -o /dev/null -X PUT $A/api/security-rules/$B5 -d "$(cond itest-geo block '' '{"field":"ip.country","operator":"in","value":["US"]},{"field":"http.path","operator":"eq","value":["/itest-geo"]}')"
chk "$(code "$G/itest-geo")" 200 "other country passes"
# log, 444, scope
# shellcheck disable=SC2034 # the rule is created for its side effect; the id is not read
LG=$(rule "$(cond itest-log log '' '{"field":"http.path","operator":"eq","value":["/itest-log"]}')")
chk "$(code "$G/itest-log")" 200 "log action does not block"
# shellcheck disable=SC2034 # the rule is created for its side effect; the id is not read
B6=$(rule "$(cond itest-close block ',"status_code":444' '{"field":"http.path","operator":"eq","value":["/itest-close"]}')")
chk "$(code "$G/itest-close")" 000 "444 closes the connection"
SH=$(c -X POST $A/api/proxy-hosts -d '{"domains":["scope.corvus.test"],"forward_host":"demo","forward_port":80}' | js "d['proxy_host']['id']")
# shellcheck disable=SC2034 # the rule is created for its side effect; the id is not read
B7=$(rule "{\"name\":\"itest-scope\",\"action\":\"block\",\"scope\":\"hosts\",\"host_ids\":[$SH],\"expression\":{\"groups\":[[{\"field\":\"http.path\",\"operator\":\"eq\",\"value\":[\"/itest-scope\"]}]]}}")
chk "$(code -H 'Host: scope.corvus.test' "$G/itest-scope")" 403 "host-scoped rule applies to its host"
chk "$(code "$G/itest-scope")" 200 "host-scoped rule ignores other hosts"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$SH
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/deployments)" 201 "deploy still works after the scoped host is deleted"
# rate limit skipped by allow
RL2=$(c -X POST $A/api/rate-limits -d '{"name":"itest-rl2","requests_per_second":2,"burst":0}' | js "d['rate_limit']['id']")
put_host ",\"block_exploits\":true,\"rate_limit_id\":$RL2" >/dev/null
codes=$(for i in $(seq 1 15); do code "$G/itest-x/$i"; echo; done | sort | uniq -c | tr '\n' ' ')
case "$codes" in *429*) bad "allowed requests rate limited: $codes";; *) ok "allow skips rate limiting: $codes";; esac
codes=$(for i in $(seq 1 15); do code "$G/rl-other-$i"; echo; done | sort | uniq -c | tr '\n' ' ')
case "$codes" in *429*) ok "others still rate limited: $codes";; *) bad "rate limit gone: $codes";; esac
put_host '' >/dev/null
c -o /dev/null -X DELETE $A/api/rate-limits/$RL2
# validation, events, hits
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-rules -d "$(cond itest-bad block '' '{"field":"http.path","operator":"matches","value":["(a)\\1"]}')")" 422 "invalid regex rejected"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-rules -d "$(cond itest-bad block '' '{"field":"ip.src","operator":"in","value":["10.0.0.0/40"]}')")" 422 "invalid CIDR rejected"
sleep 3
chk "$(c "$A/api/security-rules/events?limit=200" | js "sorted({e['action'] for e in d if e['rule'].startswith('itest')})")" "['allow', 'block', 'log']" "rule events recorded (block/allow/log)"
chk "$(c $A/api/security-rules | js "[r['hits_24h']>0 for r in d if r['id']==$B1][0]")" True "hit counter"
chk "$(c "$A/api/traffic/events?limit=200" | js "'blocked_rule' in {e['kind'] for e in d}")" True "blocked_rule traffic event"
for id in $(c $A/api/security-rules | js "' '.join(str(r['id']) for r in d if r['name'].startswith('itest'))"); do c -o /dev/null -X DELETE $A/api/security-rules/$id; done
c -o /dev/null -X DELETE $A/api/ip-lists/$L
put_host '' >/dev/null
chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/rate-limits/$RL)" 200 "delete rate limit"

echo "[large IP list feed]"
# A blocklist of 1.2 million entries from the fixtures file server (setup-fixtures.sh): kept as a
# range file mapped by the gateway, not in the database or in Lua tables per worker.
# CORVUS_FIXTURE_FEEDS: base URL of that server as corvus sees it; CORVUS_CONTAINER: the corvus
# container (memory via docker stats). Both are set by ci-itest.sh.
if [ -z "${CORVUS_FIXTURE_FEEDS:-}" ]; then
  echo "  SKIP  CORVUS_FIXTURE_FEEDS not set"
else
  now() { $PY -c 'import time; print(time.time())'; }
  since() { $PY -c "import sys,time; print('%.1f' % (time.time()-float(sys.argv[1])))" "$1"; }
  mib() { [ -n "${CORVUS_CONTAINER:-}" ] && docker stats --no-stream --format '{{.MemUsage}}' "$CORVUS_CONTAINER" | $PY -c "
import sys,re
v,u=re.match(r'([0-9.]+)\s*([KMG]i?B)',sys.stdin.read()).groups()
print(round(float(v)*{'KiB':1/1024,'MiB':1,'GiB':1024,'KB':1/1024,'MB':1,'GB':1024}[u]))"; }
  workers() { [ -n "${CORVUS_CONTAINER:-}" ] && docker exec "$CORVUS_CONTAINER" sh -c 'for p in $(pgrep -f "nginx: worker"); do awk -v p=$p '"'"'/^(Rss|Pss|Private_Clean|Private_Dirty):/ {printf "%s %s=%dMiB", (n++?"":"worker " p), $1, $2/1024} END {print ""}'"'"' /proc/$p/smaps_rollup; done' 2>/dev/null; }
  waitfetch() { # list id, previous fetched_at → wait until fetched again (max 3 min)
    for _ in $(seq 1 180); do
      st=$(c $A/api/ip-lists | js "[(x['fetched_at'] or '')+'|'+(x['fetch_error'] or '') for x in d if x['id']==$1][0]")
      case "$st" in "$2|"*) ;; *"|") echo ok; return;; *) [ "${st#*|}" != "" ] && { echo "error: ${st#*|}"; return; };; esac
      sleep 1
    done; echo timeout; }
  M0=$(mib)
  t0=$(now)
  FL=$(c -X POST $A/api/ip-lists -d "{\"name\":\"itest-feed\",\"source_url\":\"$CORVUS_FIXTURE_FEEDS/blocklist-out.txt\",\"refresh_s\":86400}" | js "d['ip_list']['id']")
  chk "$(waitfetch $FL '')" ok "feed of 1.2 million entries fetched and deployed (${t0:+$(since $t0)} s)"
  FD=$(c $A/api/ip-lists | js "__import__('json').dumps([x for x in d if x['id']==$FL][0])")
  chk "$(echo "$FD" | js "d['item_count']>=1200000 and 0<d['range_count']<=d['item_count'] and d['items']==[] and len(d['data_hash'])==64")" True \
    "entries kept as a range file ($(echo "$FD" | js "'%d entries, %d ranges' % (d['item_count'], d['range_count'])"))"
  chk "$(c "$A/api/ip-lists/$FL/check?ip=198.51.100.7" | js "d['match']")" True "check an IP: listed address"
  chk "$(c "$A/api/ip-lists/$FL/check?ip=203.0.113.200" | js "d['match']")" False "check an IP: other address"
  chk "$(c "$A/api/ip-lists/$FL/entries?limit=5" | js "len(d['entries'])==5 and d['truncated']")" True "bounded preview"
  B8=$(rule "$(cond itest-feed block '' "{\"field\":\"ip.src\",\"operator\":\"in\",\"value\":[\"list:$FL\"]},{\"field\":\"http.path\",\"operator\":\"eq\",\"value\":[\"/itest-feed\"]}")")
  chk "$(code "$G/itest-feed")" 200 "client outside the feed list passes"
  M1=$(mib); W1=$(workers)
  # the same list with the private ranges the checks connect from
  c -o /dev/null -X PUT $A/api/ip-lists/$FL -d "{\"name\":\"itest-feed\",\"source_url\":\"$CORVUS_FIXTURE_FEEDS/blocklist-in.txt\",\"refresh_s\":86400}"
  chk "$(waitfetch $FL '')" ok "changed feed URL fetched"
  chk "$(code "$G/itest-feed")" 403 "block: client IP in a 1.2-million-entry feed list"
  chk "$(code "$G/itest-feed-other")" 200 "other paths pass"
  t0=$(now)
  chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/deployments)" 201 "full deployment with the large list (openresty -t, reload: $(since $t0) s)"
  [ "$(since $t0 | cut -d. -f1)" -lt 15 ] && ok "deployment under 15 s" || bad "deployment took $(since $t0) s"
  chk "$(code "$G/itest-feed")" 403 "still blocked after the reload"
  M2=$(mib)
  if [ -n "$M0" ] && [ -n "$M2" ]; then
    echo "  info  container memory: ${M0} MiB before, ${M1} MiB with the list, ${M2} MiB after redeploying"
    [ -n "$W1" ] && echo "$W1" | sed 's/^/  info  /'
    [ $((M2 - M0)) -lt 120 ] && ok "memory growth with a 1.2-million-entry list: $((M2 - M0)) MiB" || bad "memory grew by $((M2 - M0)) MiB"
  fi
  c -o /dev/null -X DELETE $A/api/security-rules/$B8
  chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/ip-lists/$FL)" 200 "delete the feed list"
  chk "$(code "$G/itest-feed")" 200 "unblocked after deleting the rule"
fi

echo "[request body inspection]"
chk "$(put_host ',"body_inspection":"block"')" 200 "enable body inspection (block)"
post() { curl -s -o /dev/null -w '%{http_code}' -X POST "$@"; }
chk "$(post -H 'Next-Action: x' -F '0={"then":"$1:__proto__:then","status":"resolved_model"}' -F '1="$@0"' "$G/rsc")" 403 "React2Shell multipart payload blocked"
chk "$(post -H 'Content-Type: application/json' --data-binary '{"a":"$@0:__proto__:then"}' "$G/api")" 403 "JSON unicode-escape evasion decoded and blocked"
chk "$(post -H 'Content-Type: application/json' --data-binary '{"user":{"__proto__":{"isAdmin":true}}}' "$G/api")" 403 "prototype pollution blocked"
chk "$(post --data-binary 'a=O%253A8%253A%2522stdClass%2522%253A0%253A%257B%257D' "$G/form")" 403 "double-encoded PHP object injection blocked"
chk "$(post -F 'PHP_SESSION_UPLOAD_PROGRESS=x' -F 'f=@/dev/null' "$G/upload.php")" 403 "PHP upload-progress field (php2shell vector) blocked"
chk "$(post -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' --data-binary 'xxxx' "$G/api")" 403 "compressed request body refused in block mode"
chk "$(post -H 'Content-Type: application/json' --data-binary '{"handle":{"__class":"GuzzleHttp\\Psr7\\FnStream"}}' "$G/api")" 403 "Craft CMS __class / gadget class blocked"
chk "$(post -H 'Content-Type: application/json' --data-binary '{"name":"hello","items":[1,2],"note":"한글 본문 constructor 테스트"}' "$G/api")" 200 "normal JSON passes (no false positive)"
printf '{"__proto__":1}' > "$T/file.json"
chk "$(post -F 'title=report' -F "file=@$TN/file.json" "$G/upload")" 200 "uploaded file contents are not inspected"
chk "$(curl -s -o /dev/null -w '%{http_code}' "$G/plain-get")" 200 "requests without a body are unaffected"
chk "$(put_host ',"body_inspection":"block","body_max_kb":16')" 200 "body limit 16 KiB"
{ printf '{"pad":"'; head -c 40000 /dev/zero | tr '\0' 'a'; printf '","__proto__":{}}'; } > "$T/big.json"
chk "$(post -H 'Content-Type: application/json' --data-binary "@$TN/big.json" "$G/api")" 413 "body above the limit refused (new hosts in block mode)"
chk "$(put_host ',"body_inspection":"block","body_max_kb":16,"body_oversize":"pass"')" 200 "bodies above the limit let through"
chk "$(post -H 'Content-Type: application/json' --data-binary "@$TN/big.json" "$G/api")" 200 "body above the limit is passed (not inspected)"
chk "$(put_host ',"body_inspection":"log"')" 200 "body inspection: log only"
chk "$(post -H 'Content-Type: application/json' --data-binary '{"x":{"__proto__":{}}}' "$G/api-log")" 200 "log mode does not block"
BR=$(c -X POST $A/api/security-rules -d '{"name":"itest-body-rule","action":"block","expression":{"groups":[[{"field":"http.body","operator":"contains","value":["evil-marker"],"ci":true}]]}}' | js "d['rule']['id']")
chk "$(post -H 'Content-Type: application/json' --data-binary '{"q":"EVIL-MARKER"}' "$G/api")" 403 "security rule on request body"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-rules -d '{"name":"itest-bad","action":"block","expression":{"groups":[[{"field":"http.body","operator":"eq","value":["x"]}]]}}')" 422 "body field only accepts contains/matches operators"
sleep 3
chk "$(c "$A/api/security-rules/events?limit=200" | js "sorted({(e['rule'], e['action']) for e in d if e['rule'].startswith('body:')} & {('body:react2shell','block'),('body:proto-pollution','log')})")" "[('body:proto-pollution', 'log'), ('body:react2shell', 'block')]" "body events recorded (block and log)"
c -o /dev/null -X DELETE $A/api/security-rules/$BR
put_host '' >/dev/null

echo "[IP bans]"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/bans -d '{"ip":"10.0.0.0/8"}')" 422 "networks are rejected for bans (use security rules)"
BID=$(c -X POST $A/api/bans -d "{\"ip\":\"$ip\",\"duration_s\":600,\"reason\":\"itest\"}" | js "d['id']")
sleep 2
chk "$(code "$G/ban-check")" 403 "manually banned IP refused by the gateway"
curl -s "$G/ban-check" | grep "Request ID" >/dev/null && ok "ban uses the block page" || bad "ban page"
chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/bans/$BID)" 200 "unban"
sleep 2
chk "$(code "$G/ban-check")" 200 "unbanned IP allowed again"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/autoban -d '{"enabled":true,"threshold":3,"window_s":60,"duration_s":120,"include_scans":false,"scan_threshold":200,"exempt":[]}')" 200 "auto ban: threshold 3 in 1 min"
# Detections are counted in 10-second slots; right after the unban above only slots that
# start after it count, so attack in the next slot.
sleep 11
for i in 1 2 3 4 5; do code "$G/.git/config?n=$i" >/dev/null; done
banned=""
for i in $(seq 1 12); do sleep 2; if [ "$(code "$G/after-attack")" = 403 ]; then banned=1; break; fi; done
[ -n "$banned" ] && ok "repeated attacks → automatic ban" || bad "no automatic ban"
chk "$(c $A/api/bans | js "[b['source'] for b in d if b['ip']=='$ip']")" "['auto']" "automatic ban listed"
ABID=$(c $A/api/bans | js "[b['id'] for b in d if b['ip']=='$ip'][0]")
c -o /dev/null -X PUT $A/api/settings/autoban -d '{"enabled":false,"threshold":20,"window_s":600,"duration_s":900,"include_scans":false,"scan_threshold":200,"exempt":[]}'
c -o /dev/null -X DELETE $A/api/bans/$ABID
sleep 2
chk "$(code "$G/after-unban")" 200 "automatic ban lifted"

echo "[bad behaviour]"
# the demo origin answers 200 everywhere: a rule answering 404 stands in for missing paths
BBR=$(rule "$(cond itest-bb-404 block ',"status_code":404' '{"field":"http.path","operator":"starts_with","value":["/itest-bb-missing"]}')")
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/autoban -d '{"enabled":true,"threshold":20,"window_s":600,"duration_s":120,"include_scans":false,"scan_threshold":200,"exempt":[],"bad_behaviour":true,"bad_behaviour_codes":[404],"bad_behaviour_threshold":5,"bad_behaviour_window_s":60,"bad_behaviour_exclude":["'"$H"'/itest-bb-missing/excluded/"]}')" 200 "bad behaviour: five 404s in 60 s"
sleep 3
chk "$(code "$G/bb-before")" 200 "client allowed before misbehaving"
# #902: responses on an excluded path prefix are not counted
codes=$(for i in 1 2 3 4 5 6 7; do code "$G/itest-bb-missing/excluded/$i"; echo; done | tr '\n' ' ')
chk "$codes" "404 404 404 404 404 404 404 " "404s on an excluded path are not counted as bad behaviour"
chk "$(code "$G/bb-excluded-after")" 200 "client still allowed after 404s on the excluded path"
codes=$(for i in 1 2 3 4 5 6; do code "$G/itest-bb-missing/$i"; echo; done | tr '\n' ' ')
chk "$codes" "404 404 404 404 404 403 " "request after five 404s refused immediately"
chk "$(code "$G/bb-after")" 403 "banned by the gateway without waiting for corvus-control"
listed=""; r=""
for i in $(seq 1 15); do sleep 2; r=$(c $A/api/bans | js "[b['reason'] for b in d if b['ip']=='$ip' and b['source']=='auto']"); case "$r" in *"bad behaviour: 5×404 on "*) listed=1; break;; esac; done
[ -n "$listed" ] && ok "bad-behaviour ban recorded by corvus-control ($r)" || bad "bad-behaviour ban not listed (got $r)"
sleep 2
chk "$(code "$G/bb-after-push")" 403 "still banned after the authoritative push"
c -o /dev/null -X PUT $A/api/settings/autoban -d '{"enabled":false,"threshold":20,"window_s":600,"duration_s":900,"include_scans":false,"scan_threshold":200,"exempt":[],"bad_behaviour":false}'
for id in $(c $A/api/bans | js "' '.join(str(b['id']) for b in d if b['ip']=='$ip')"); do c -o /dev/null -X DELETE $A/api/bans/$id; done
c -o /dev/null -X DELETE $A/api/security-rules/$BBR
sleep 2
chk "$(code "$G/bb-after-unban")" 200 "bad-behaviour ban lifted"

echo "[behaviour scenarios]"
# ADR-007 M1: both scenarios simulate by default. A proxy host in front of the fixtures file
# server, whose missing files are real upstream 404s; the client address comes from
# X-Forwarded-For (trusted proxy $MYNET, set above), so each check uses its own client.
SCH=$(c -X POST $A/api/proxy-hosts -d '{"domains":["scn.corvus.test"],"forward_scheme":"https","forward_host":"fixtures","forward_port":8443,"backend_tls":{"verify":false},"client_ip":"trusted_proxies"}' | js "d.get('id') or d.get('proxy_host',{}).get('id')")
scn() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: scn.corvus.test' -H "X-Forwarded-For: $1" "$G$2"; }
scnstat() { c $A/api/scenarios | js "[(s['settings']['mode'], s['stats']['$2'], ' '.join(p for x in s['samples'] if x['key']=='$3' for p in x['paths'])) for s in d['scenarios'] if s['id']=='$1'][0]"; }
chk "$(c $A/api/scenarios | js "[s['settings']['mode'] for s in d['scenarios']]")" "['simulate', 'simulate']" "both scenarios simulate by default"
sleep 2
S1=203.0.113.61; S2=203.0.113.62; S3=203.0.113.63
codes=$(for p in /.env /.git/config /.aws/credentials; do scn $S1 $p; echo; done | tr '\n' ' ')
chk "$(scn $S1 /scn-after-sweep)" 404 "simulation: the client still gets the upstream's answer after a sensitive-file sweep ($codes)"
r=""; for _ in $(seq 1 20); do r=$(scnstat corvus/sensitive-files sim_24h $S1); case "$r" in *"/.env"*"/.git/config"*|*"/.git/config"*"/.env"*) break;; esac; sleep 2; done
case "$r" in *", 0, "*|"") bad "sensitive-files would-ban not reported (got $r)";; *"/.git/config"*) ok "sensitive-files would-ban counted with the sampled paths ($r)";; *) bad "sensitive-files sample without the paths (got $r)";; esac
chk "$(c $A/api/bans | js "len([b for b in d if b['ip']=='$S1'])")" 0 "simulation bans nobody"
# path probing: 15 distinct paths the upstream answered with 404 (static files do not count)
for i in $(seq 1 5); do scn $S3 /itest-scn/asset-$i.js >/dev/null; done
for i in $(seq 1 15); do scn $S3 /itest-scn/missing-$i >/dev/null; done
chk "$(scn $S3 /itest-scn/after)" 404 "simulation: probing client not refused"
r=""; for _ in $(seq 1 20); do r=$(scnstat corvus/http-probing sim_24h $S3); case "$r" in *"/itest-scn/missing-"*) break;; esac; sleep 2; done
case "$r" in *"404 /itest-scn/missing-"*) ok "http-probing would-ban sampled ($r)";; *) bad "http-probing would-ban not sampled (got $r)";; esac
case "$r" in *".js"*) bad "static files sampled ($r)";; *) ok "static 404s are not counted";; esac
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/scenarios/sensitive-files -d '{"threshold":1}')" 422 "threshold below the limit refused"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/scenarios/nope -d '{"mode":"on"}')" 404 "unknown scenario"
# on: bans only while automatic bans are on
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/autoban -d '{"enabled":true,"threshold":20,"window_s":600,"duration_s":120,"include_scans":false,"scan_threshold":200,"exempt":[]}')" 200 "automatic bans on"
chk "$(c -X PUT $A/api/scenarios/sensitive-files -d '{"mode":"on"}' | js "d['mode']")" on "sensitive-files switched on"
sleep 3
codes=$(for p in /.env /.git/config /.aws/credentials; do scn $S2 $p; echo; done | tr '\n' ' ')
chk "$(scn $S2 /scn-after-on)" 403 "on: the client is refused on its next request ($codes)"
chk "$(scn 203.0.113.64 /scn-other)" 404 "on: other clients are not affected"
r=""; for _ in $(seq 1 20); do r=$(c $A/api/bans | js "[(b['source'], b.get('scenario'), b['reason']) for b in d if b['ip']=='$S2']"); case "$r" in *"corvus/sensitive-files"*) break;; esac; sleep 2; done
case "$r" in *"'auto', 'corvus/sensitive-files', 'sensitive files: 3 paths"*) ok "scenario ban recorded by corvus-control ($r)";; *) bad "scenario ban not recorded (got $r)";; esac
chk "$(c $A/api/audit | js "len([a for a in d if a['action']=='scenario.update'])>0")" True "scenario change audited"
chk "$(c -X POST $A/api/scenarios/sensitive-files/reset | js "d['mode']")" simulate "reset to simulation"
c -o /dev/null -X PUT $A/api/settings/autoban -d '{"enabled":false,"threshold":20,"window_s":600,"duration_s":900,"include_scans":false,"scan_threshold":200,"exempt":[]}'
for id in $(c $A/api/bans | js "' '.join(str(b['id']) for b in d if b['ip'] in ('$S1','$S2','$S3'))"); do c -o /dev/null -X DELETE $A/api/bans/$id; done
c -o /dev/null -X DELETE $A/api/proxy-hosts/$SCH
chk "$(c $A/api/scenarios | js "(d['last_poll'] is not None, d.get('poll_error', ''))")" "(True, '')" "corvus-control reads the gateway's /scenarios"

echo "[challenge]"
field() { sed -n "s/.*name=\"$1\" value=\"\([^\"]*\)\".*/\1/p" | head -1; }
status() { head -1 | cut -d' ' -f2; }
verify() { curl -s -o /dev/null -D - -c "$1" -b "$1" --data-urlencode "t=$2" --data-urlencode "c=$3" --data-urlencode "r=$4" "$G/__corvus/challenge/verify"; }
CHC=$(rule "$(cond itest-ch-cookie challenge ',"challenge_mode":"cookie"' '{"field":"http.path","operator":"starts_with","value":["/itest-ch-cookie"]}')")
CHB=$(rule "$(cond itest-ch-block block '' '{"field":"http.path","operator":"eq","value":["/itest-ch-cookie/blocked"]}')")
chk "$(c $A/api/security-rules | js "[(r['action'], r['challenge_mode'], r['challenge_ttl_s'], r['challenge_bind']) for r in d if r['id']==$CHC][0]")" "('challenge', 'cookie', 86400, 'ip')" "challenge rule stored with defaults"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-rules -d "$(cond itest-bad challenge ',"challenge_difficulty":30' '{"field":"http.path","operator":"eq","value":["/x"]}')")" 422 "challenge difficulty above 24 rejected"
CJ=$(mktemp)
# a browser page load (Sec-Fetch-Mode: navigate) gets the challenge page; other requests
# get a JSON answer with the same status and headers
NAV=(-H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html')
CJS=$(curl -s -D - "$G/itest-ch-cookie/page?x=1" | tr -d '\r')
grep -q '"error":"challenge_required"' <<<"$CJS" && ok "challenge for a non-page request: JSON answer" || bad "challenge for a non-page request: $(tail -1 <<<"$CJS")"
R=$(curl -s -D - -c "$CJ" -b "$CJ" "${NAV[@]}" "$G/itest-ch-cookie/page?x=1")
chk "$(echo "$R" | status)" 403 "cookie challenge: first request gets the challenge page"
grep -qi '^cache-control: no-store' <<<"$R" && ok "challenge page is not cacheable" || bad "challenge page without Cache-Control: no-store"
grep -qi '^x-corvus-challenge: cookie' <<<"$R" && ok "challenge mode header" || bad "no X-Corvus-Challenge header"
TOK=$(echo "$R" | field t)
chk "$(echo "$R" | field r)" "/itest-ch-cookie/page?x=1" "return path in the challenge form"
chk "$(code -X POST "$G/itest-ch-cookie/form")" 403 "POST without a pass is challenged too"
chk "$(code "$G/__corvus/challenge/verify")" 405 "verify endpoint accepts POST only"
chk "$(verify "$CJ" "${TOK}x" "" /itest-ch-cookie/page | status)" 403 "tampered challenge token refused"
V=$(verify "$CJ" "$TOK" "" "/itest-ch-cookie/page?x=1")
chk "$(echo "$V" | status)" 303 "cookie challenge: answer accepted (303)"
grep -qi '^location: .*/itest-ch-cookie/page?x=1' <<<"$V" && ok "redirected back to the original URL" || bad "redirect target: $(grep -i '^location' <<<"$V")"
SC=$(echo "$V" | grep -i '^set-cookie: __corvus_ch=')
case "$SC" in *HttpOnly*SameSite=Lax*) ok "pass cookie is HttpOnly, SameSite=Lax";; *) bad "pass cookie flags: $SC";; esac
chk "$(curl -s -o /dev/null -w '%{http_code}' -b "$CJ" "$G/itest-ch-cookie/page?x=1")" 200 "cookie challenge: request with the pass reaches the backend"
chk "$(curl -s -o /dev/null -w '%{http_code}' -b "$CJ" "$G/itest-ch-cookie/blocked")" 403 "block rules still apply with a pass"
curl -s -b "$CJ" "$G/itest-ch-cookie/blocked" | grep 'name="t"' >/dev/null && bad "block rule answered with a challenge" || ok "blocked with the block page"
chk "$(code "$G/itest-ch-cookie/page")" 403 "without the cookie: challenged again"
V=$(verify "$CJ" "$TOK" "" "//evil.example/x")
grep -qi 'evil' < <(grep -i '^location:' <<<"$V") && bad "open redirect: $(grep -i '^location' <<<"$V")" || ok "network-path return target replaced by /"
# js mode: compute the proof of work here (difficulty 12 ≈ 4k hashes)
CHJ=$(rule "$(cond itest-ch-js challenge ',"challenge_mode":"js","challenge_difficulty":12,"challenge_ttl_s":300' '{"field":"http.path","operator":"starts_with","value":["/itest-ch-js"]}')")
JJ=$(mktemp)
P=$(curl -s -c "$JJ" -b "$JJ" "${NAV[@]}" "$G/itest-ch-js/x")
grep -q 'data-mode="js" data-bits="12"' <<<"$P" && ok "js challenge page with difficulty 12" || bad "js challenge page"
chk "$(curl -s -o /dev/null -w '%{http_code}' -b "$CJ" "$G/itest-ch-js/x")" 403 "a cookie-check pass does not satisfy a js challenge"
TOK=$(echo "$P" | field t)
chk "$(verify "$JJ" "$TOK" 0x /itest-ch-js/x | status)" 403 "js challenge: invalid proof of work refused"
CNT=$($PY -c '
import hashlib, sys
nonce, bits, i = sys.argv[1].split(".")[8], int(sys.argv[2]), 0
while int.from_bytes(hashlib.sha256((nonce + str(i)).encode()).digest(), "big") >> (256 - bits):
    i += 1
print(i)' "$TOK" 12)
chk "$(verify "$JJ" "$TOK" "$CNT" /itest-ch-js/x | status)" 303 "js challenge: proof of work accepted (counter $CNT)"
chk "$(curl -s -o /dev/null -w '%{http_code}' -b "$JJ" "$G/itest-ch-js/x")" 200 "js challenge: pass reaches the backend"
chk "$(curl -s -o /dev/null -w '%{http_code}' -b "$JJ" "$G/itest-ch-cookie/page")" 200 "a js pass also satisfies a cookie challenge"
# challenge pages never count as bad behaviour
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/autoban -d '{"enabled":true,"threshold":20,"window_s":600,"duration_s":120,"include_scans":false,"scan_threshold":200,"exempt":[],"bad_behaviour":true,"bad_behaviour_codes":[403],"bad_behaviour_threshold":3,"bad_behaviour_window_s":60}')" 200 "bad behaviour: three 403s in 60 s"
sleep 3
codes=$(for i in 1 2 3 4 5; do code "$G/itest-ch-cookie/bb-$i"; echo; done | tr '\n' ' ')
chk "$codes" "403 403 403 403 403 " "challenge pages served repeatedly"
chk "$(code "$G/ch-not-banned")" 200 "challenge pages do not count toward bad-behaviour bans"
c -o /dev/null -X PUT $A/api/settings/autoban -d '{"enabled":false,"threshold":20,"window_s":600,"duration_s":900,"include_scans":false,"scan_threshold":200,"exempt":[],"bad_behaviour":false}'
for id in $(c $A/api/bans | js "' '.join(str(b['id']) for b in d if b['ip']=='$ip')"); do c -o /dev/null -X DELETE $A/api/bans/$id; done
sleep 3
chk "$(c "$A/api/security-rules/events?limit=500" | js "sorted({e['action'] for e in d if e['rule_id'] in ($CHC, $CHJ)})")" "['challenge', 'challenge_fail', 'challenge_pass']" "challenge events recorded (issued / passed / failed)"
chk "$(c "$A/api/traffic/events?limit=500" | js "sorted({e['kind'] for e in d if e['kind'].startswith('challenge')})")" "['challenge_failed', 'challenge_issued', 'challenge_passed']" "challenge traffic events"
rm -f "$CJ" "$JJ"
for id in $CHC $CHB $CHJ; do c -o /dev/null -X DELETE $A/api/security-rules/$id; done

echo "[under attack]"
chk "$(put_host ',"under_attack":"sometimes"')" 422 "invalid under attack mode rejected"
chk "$(put_host ',"under_attack":"on","under_attack_config":{"mode":"cookie","ttl_s":600}')" 200 "under attack mode on (cookie check)"
chk "$(c $A/api/proxy-hosts/$HOST1 | js "(d['under_attack'], d['under_attack_config']['mode'], d['under_attack_config']['difficulty'], d['under_attack_config']['ttl_s'], d['under_attack_config']['bind'], d['under_attack_config']['rps'], d['under_attack_config']['duration_s'])")" "('on', 'cookie', 16, 600, 'ip', 200, 900)" "under attack settings stored with defaults"
chk "$(put_host '')" 200 "host saved without under attack fields"
chk "$(c $A/api/proxy-hosts/$HOST1 | js "d['under_attack']")" on "omitted under attack fields keep the mode"
chk "$(c $A/api/under-attack | js "[(s['mode'], s['active']) for s in d if s['host_id']==$HOST1]")" "[('on', True)]" "host listed as under attack"
UAA=$(rule "$(cond itest-ua-allow allow '' '{"field":"http.path","operator":"starts_with","value":["/itest-ua-allowed"]}')")
UAB=$(rule "$(cond itest-ua-block block '' '{"field":"http.path","operator":"starts_with","value":["/itest-ua-blocked"]}')")
UJ=$(mktemp)
R=$(curl -s -D - -c "$UJ" -b "$UJ" "${NAV[@]}" "$G/itest-ua/page?x=1")
chk "$(echo "$R" | status)" 403 "under attack: request without a pass gets the challenge"
grep -qi '^x-corvus-challenge: cookie' <<<"$R" && ok "under attack: cookie challenge page" || bad "under attack: no X-Corvus-Challenge header"
TOK=$(echo "$R" | field t)
chk "$(echo "$TOK" | cut -d. -f3)" 0 "under attack: challenge token names virtual rule 0"
chk "$(code "$G/")" 403 "under attack: site root challenged too"
chk "$(code "$G/itest-ua-allowed/x")" 200 "under attack: requests an allow rule matched are not challenged"
chk "$(code "$G/itest-ua-blocked/x")" 403 "under attack: block rule still answers"
curl -s "$G/itest-ua-blocked/x" | grep 'name="t"' >/dev/null && bad "block rule answered with a challenge" || ok "under attack: block rules come first (block page)"
A1=$(curl -s -D - -o /dev/null "$G/.well-known/acme-challenge/itest-ua" | tr -d '\r')
chk "$(echo "$A1" | status)" 404 "under attack: ACME path reaches the ACME responder"
grep -qi '^x-corvus-challenge:' <<<"$A1" && bad "ACME path challenged" || ok "under attack: ACME path not challenged"
V=$(verify "$UJ" "$TOK" "" "/itest-ua/page?x=1")
chk "$(echo "$V" | status)" 303 "under attack: answer accepted (303)"
grep -qi '^location: .*/itest-ua/page?x=1' <<<"$V" && ok "under attack: redirected back" || bad "under attack redirect: $(grep -i '^location' <<<"$V")"
chk "$(curl -s -o /dev/null -w '%{http_code}' -b "$UJ" "$G/itest-ua/page?x=1")" 200 "under attack: request with the pass reaches the backend"
chk "$(curl -s -o /dev/null -w '%{http_code}' -b "$UJ" "$G/itest-ua/other")" 200 "under attack: the pass covers the whole host"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/proxy-hosts/$HOST1/under-attack/deactivate)" 409 "deactivate: nothing automatic to end"
sleep 3
chk "$(c "$A/api/traffic/events?limit=500" | js "sorted({e['kind'] for e in d if (e['kind']=='challenge_issued' and e['path'].startswith('/itest-ua')) or (e['kind']=='challenge_passed' and e['path']=='/__corvus/challenge/verify')})")" "['challenge_issued', 'challenge_passed']" "under attack challenges recorded as challenge events (passes are logged on the verify path)"
chk "$(put_host ',"under_attack":"auto"')" 200 "under attack mode auto"
chk "$(c $A/api/under-attack | js "[(s['mode'], s['active']) for s in d if s['host_id']==$HOST1]")" "[('auto', False)]" "auto: not active without an attack"
chk "$(code "$G/itest-ua/auto")" 200 "auto: not active, no challenge"
chk "$(put_host ',"under_attack":"off"')" 200 "under attack mode off"
chk "$(code "$G/itest-ua/page")" 200 "under attack off: no challenge"
chk "$(c $A/api/under-attack | js "[s for s in d if s['host_id']==$HOST1]")" "[]" "host no longer listed"
rm -f "$UJ"

echo "[verified bots]"
# The client address comes from X-Forwarded-For (trusted proxy $MYNET, set above).
# 66.249.66.1 is in Google's published crawler networks; 192.0.2.1 is not.
GBOT='Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
BROWSER='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
GIP=66.249.66.1; FIP=192.0.2.1
vb() { code -A "$1" -H "X-Forwarded-For: $2" "${NAV[@]}" "$G$3"; }
# A claim from outside the networks is fake only while the built-in list is younger than
# its limit (30 days, against the real clock): with an older list it is unknown, and is
# neither blocked nor recorded as fake. Checked both ways, so CI does not start failing on
# the day the list in the tree gets old (a release refreshes it: build-image.yml).
VB_STALE=$(c $A/api/bots | js "__import__('time').time() - __import__('datetime').datetime.fromisoformat(d['generated'].replace('Z','+00:00')).timestamp() > d['max_age_days']*86400")
if [ "$VB_STALE" = True ]; then
  echo "  note: the built-in bot list is older than its limit: claims from outside it are unknown"
  FV=u; FAKE_EV="['bot_verified_pass']"; BLOCK7=200; LOG7="[('u:googlebot', '')]"; BB7=False
else
  FV=f; FAKE_EV="['bot_fake', 'bot_verified_pass']"; BLOCK7=403; LOG7="[('f:googlebot', 'bot:block')]"; BB7=True
fi
chk "$(c $A/api/bots | js "(d['settings']['reverse_dns'], d['stale'], [b['networks_v4']>0 for b in d['bots'] if b['id']=='googlebot'])")" "(False, $VB_STALE, [True])" "bot list built in, reverse DNS off"
chk "$(put_host ',"client_ip":"trusted_proxies","fake_bots":"sometimes"')" 422 "invalid fake_bots rejected"
chk "$(c $A/api/proxy-hosts/$HOST1 | js "(d['fake_bots'], d['under_attack_config'].get('verified_bots'))")" "('off', True)" "defaults: fake bots off, verified bots let through"
chk "$(put_host ',"client_ip":"trusted_proxies","under_attack":"on","under_attack_config":{"mode":"cookie"}')" 200 "under attack on, client address from X-Forwarded-For"
sleep 2
chk "$(vb "$GBOT" $GIP /itest-vb/1)" 200 "under attack: Googlebot from Google's network passes"
chk "$(vb "$GBOT" $FIP /itest-vb/2)" 403 "under attack: Googlebot from elsewhere is challenged"
chk "$(vb "$BROWSER" $GIP /itest-vb/3)" 403 "under attack: a browser from Google's network is still challenged"
chk "$(vb "$BROWSER" 7.7.7.7 /itest-vb/4)" 403 "under attack: normal visitors still challenged"
curl -s -A "$GBOT" -H "X-Forwarded-For: $FIP" "${NAV[@]}" "$G/itest-vb/5" | grep 'name="t"' >/dev/null && ok "under attack: fake Googlebot gets the challenge page" || bad "fake Googlebot: no challenge page"
sleep 3
chk "$(c "$A/api/traffic/logs?limit=50&q=/itest-vb/" | js "sorted({(l['path'], l.get('bot',''), l.get('sec_rule','')) for l in d['items'] if l['path'] in ('/itest-vb/1','/itest-vb/2','/itest-vb/3')})")" "[('/itest-vb/1', 'v:googlebot', 'ua:bot'), ('/itest-vb/2', '$FV:googlebot', 'ua:challenge'), ('/itest-vb/3', '', 'ua:challenge')]" "request log: bot verdicts"
chk "$(c "$A/api/traffic/events?limit=500" | js "sorted({e['kind'] for e in d if e['path'].startswith('/itest-vb/') and e['kind'].startswith('bot_')})")" "$FAKE_EV" "traffic events for verified and fake bots"
chk "$(put_host ',"client_ip":"trusted_proxies","under_attack":"on","under_attack_config":{"mode":"cookie","verified_bots":false}')" 200 "verified bots turned off"
sleep 2
chk "$(vb "$GBOT" $GIP /itest-vb/6)" 403 "verified bots off: Googlebot challenged too"
# fake bots: block, without under attack mode
chk "$(put_host ',"client_ip":"trusted_proxies","under_attack":"off","fake_bots":"block"')" 200 "fake bots: block"
sleep 2
chk "$(vb "$GBOT" $FIP /itest-vb/7)" $BLOCK7 "block: Googlebot from elsewhere refused (list fresh) or let through (list old)"
chk "$(vb "$GBOT" $GIP /itest-vb/8)" 200 "block: real Googlebot passes"
chk "$(vb "$BROWSER" $FIP /itest-vb/9)" 200 "block: a browser from the same address passes"
chk "$(vb "$BROWSER" 7.7.7.7 /itest-vb/10)" 200 "block: normal visitors unchanged"
EXB=$(c -X POST $A/api/security-exceptions -d "{\"name\":\"itest-own-seo\",\"reason\":\"itest\",\"host_ids\":[$HOST1],\"skips\":[\"bot\"],\"match\":{\"groups\":[[{\"field\":\"http.path_normalized\",\"operator\":\"under\",\"value\":[\"/itest-vb-own\"]}]]}}" | js "d['exception']['id']")
sleep 2
chk "$(vb "$GBOT" $FIP /itest-vb-own/a)" 200 "block: a bot exception lets the own SEO crawler through"
sleep 3
chk "$(c "$A/api/traffic/logs?limit=50&q=/itest-vb/7" | js "[(l.get('bot'), l.get('sec_rule') or '') for l in d['items']][:1]")" "$LOG7" "request log: fake bot blocked (list fresh)"
chk "$(c "$A/api/traffic/events?limit=500" | js "any(e['kind']=='blocked_bot' and e['path']=='/itest-vb/7' and e['ip']=='$FIP' for e in d)")" $BB7 "blocked fake bot recorded as blocked_bot (list fresh)"
c -o /dev/null -X DELETE $A/api/security-exceptions/$EXB
# reverse DNS: an unlisted address claiming Googlebot waits for the check (503 Retry-After)
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/bots -d '{"reverse_dns":true}')" 200 "reverse DNS check on"
chk "$(c $A/api/bots | js "(d['settings']['reverse_dns'], d['resolver_usable'])")" "(True, True)" "reverse DNS on, resolver usable"
chk "$(put_host ',"client_ip":"trusted_proxies","under_attack":"on","under_attack_config":{"mode":"cookie"},"fake_bots":"off"')" 200 "under attack on again"
sleep 2
R=$(curl -s -o /dev/null -D - -A "$GBOT" -H "X-Forwarded-For: 192.0.2.77" "${NAV[@]}" "$G/itest-vb/11" | tr -d '\r')
chk "$(echo "$R" | status)" 503 "reverse DNS: first request from an unlisted address waits for the check"
grep -qi '^retry-after: 120' <<<"$R" && ok "reverse DNS: Retry-After 120" || bad "reverse DNS: no Retry-After"
chk "$(vb "$GBOT" $GIP /itest-vb/12)" 200 "reverse DNS: listed address needs no lookup"
c -o /dev/null -X PUT $A/api/settings/bots -d '{"reverse_dns":false}'
# a damaged bot list disables that bot only: the gateway keeps serving
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  BL=$(docker exec "$CORVUS_CONTAINER" cat /data/nginx/current/rules.json | js "[b['l']['p'] for b in d['bots']['list'] if b['id']=='googlebot'][0]")
  # replaced, not overwritten: running workers keep their mapping of the old file
  docker exec "$CORVUS_CONTAINER" sh -c "printf 'damaged' > '$BL.tmp' && mv '$BL.tmp' '$BL' && kill -HUP \$(cat /data/run/nginx.pid)"
  sleep 3
  chk "$(vb "$BROWSER" 7.7.7.7 /itest-vb/13)" 403 "damaged bot list: gateway still applies under attack mode"
  chk "$(vb "$GBOT" $GIP /itest-vb/14)" 403 "damaged bot list: Googlebot no longer verified"
  grep -q 'verified bots.*googlebot' < <(docker logs --since 10s "$CORVUS_CONTAINER" 2>&1) && ok "damaged bot list: warning in the gateway log" || bad "damaged bot list: no warning in the gateway log"
  chk "$(put_host ',"client_ip":"trusted_proxies","under_attack":"on","under_attack_config":{"mode":"cookie"}')" 200 "deploy with a damaged bot list succeeds"
  sleep 2
  chk "$(vb "$GBOT" $GIP /itest-vb/15)" 200 "deploy rewrote the bot list: Googlebot verified again"
fi
put_host ',"client_ip":"direct","under_attack":"off","fake_bots":"off"' >/dev/null
for id in $UAA $UAB; do c -o /dev/null -X DELETE $A/api/security-rules/$id; done

echo "[login page]"
# A proxy host with a login page (#294): PIN mode, sign-in users and groups, two-step
# sign-in, sessions ended from the API, failed sign-ins leading to an automatic ban.
LGH='"domains":["login.corvus.test"],"forward_host":"demo","forward_port":80'
LJ=$TN/login.jar
lcurl()   { curl -s -H 'Host: login.corvus.test' "$@"; }
lstatus() { lcurl -o /dev/null -w '%{http_code}' "$@"; }
lput()    { c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$LGID -d "{$LGH,$1}"; }
# POST the login form with the session jar; headers on stdout, the page in lp.html
lpost()   { lcurl -D - -o "$TN/lp.html" -c "$LJ" -b "$LJ" "$@" "$G/__corvus/login" | tr -d '\r'; }
# sign in as user $1 with password $2 (fresh form token): status of the answer
lsign()   { local cs; cs=$(lcurl -c "$LJ" -b "$LJ" "$G/__corvus/login" | field csrf)
            lpost --data-urlencode "csrf=$cs" --data-urlencode "r=/hdr" --data-urlencode "username=$1" --data-urlencode "secret=$2" | status; }
LGID=$(c -X POST $A/api/proxy-hosts -d "{$LGH,\"login\":{\"enabled\":true,\"mode\":\"pin\",\"pin\":\"itest-pin-1234\",\"exclude_paths\":[\"/api/\"]}}" | js "d['proxy_host']['id']")
chk "$(c $A/api/proxy-hosts/$LGID | js "(d['login']['enabled'], d['login']['mode'], d['login']['pin_set'], 'pin' in d['login'])")" "(True, 'pin', True, False)" "host with a PIN login page (PIN never returned)"
sleep 2
R=$(lcurl -D - -o /dev/null -H 'Accept: text/html' "$G/photos?x=1" | tr -d '\r')
chk "$(echo "$R" | status)" 302 "no session: a page request goes to the login page"
grep -qi '^location: .*/__corvus/login?r=%2Fphotos%3Fx%3D1$' <<<"$R" && ok "the login page keeps the original URL" || bad "login redirect: $(grep -i '^location' <<<"$R")"
lcurl -H 'Accept: text/html' "$G/photos" | grep '^Hostname:' >/dev/null && bad "backend reached without a session" || ok "backend not reached without a session"
R=$(lcurl -D - -H 'Accept: application/json' "$G/photos" | tr -d '\r')
chk "$(echo "$R" | status)" 401 "API client without a session: 401"
grep -q '"error":"login_required"' <<<"$R" && ok "401 names login_required" || bad "401 body: $(echo "$R" | tail -1)"
grep -qi '^cache-control: no-store' <<<"$R" && ok "401 is not cacheable" || bad "401 without Cache-Control: no-store"
chk "$(lstatus -X POST -H 'Accept: text/html' "$G/form")" 401 "form post without a session: 401"
chk "$(lstatus "$G/api/items")" 200 "excluded path /api/ reaches the backend without a session"
case "$(lstatus --path-as-is -H 'Accept: application/json' "$G/api%2F..%2Fsecret")" in 401|400) ok "encoded separators do not escape the excluded path";; *) bad "encoded separators passed the excluded path";; esac
P=$(lcurl -c "$LJ" -b "$LJ" "$G/__corvus/login?r=/photos?x=1")
grep -q 'data-mode="pin" data-state="signin"' <<<"$P" && ok "login page in PIN mode" || bad "login page state: $(grep -o 'data-mode="[^"]*" data-state="[^"]*"' <<<"$P")"
grep -q 'autocomplete="current-password"' <<<"$P" && ok "password field marked for password managers" || bad "no autocomplete attribute"
CS=$(echo "$P" | field csrf)
chk "$(echo "$P" | field r)" "/photos?x=1" "return path in the form"
R=$(lpost --data-urlencode "csrf=$CS" --data-urlencode "r=/photos?x=1" --data-urlencode "secret=wrong-pin")
chk "$(echo "$R" | status)" 401 "wrong PIN refused"
grep -q 'data-error="fail"' "$T/lp.html" && ok "wrong PIN: the page again with a generic error" || bad "wrong PIN page"
R=$(lpost --data-urlencode "r=/photos" --data-urlencode "secret=itest-pin-1234")
chk "$(echo "$R" | status)" 403 "sign-in without the form token refused"
grep -q 'data-error="expired"' "$T/lp.html" && ok "missing form token: a fresh form" || bad "missing form token page"
chk "$(lstatus --data-urlencode "csrf=$CS" --data-urlencode "secret=itest-pin-1234" "$G/__corvus/login")" 403 "form token used from another browser refused"
R=$(lpost --data-urlencode "csrf=$CS" --data-urlencode "r=/photos?x=1" --data-urlencode "secret=itest-pin-1234")
chk "$(echo "$R" | status)" 303 "right PIN accepted (303)"
grep -qi '^location: .*/photos?x=1$' <<<"$R" && ok "back to the original URL" || bad "redirect after sign-in: $(grep -i '^location' <<<"$R")"
SC=$(echo "$R" | grep -i '^set-cookie: __corvus_login=')
case "$SC" in *HttpOnly*SameSite=Lax*) ok "session cookie is HttpOnly, SameSite=Lax";; *) bad "session cookie flags: $SC";; esac
case "$SC" in *Max-Age=604800*) ok "a sign-in lasts 7 days by default";; *) bad "session lifetime: $SC";; esac
B=$(lcurl -b "$LJ" -H 'X-Corvus-User: mallory' "$G/hdr")
grep -q '^Hostname:' <<<"$B" && ok "signed in: the backend answers" || bad "signed in: no backend answer"
grep -qi '^x-corvus-user:' <<<"$B" && bad "X-Corvus-User passed on in PIN mode" || ok "client X-Corvus-User removed (PIN mode)"
grep -q '__corvus_login' <<<"$B" && bad "session cookie passed to the backend" || ok "session cookie not passed to the backend"
curl -s -H 'X-Corvus-User: mallory' "$G/hdr" | grep -i '^x-corvus-user:' >/dev/null && bad "X-Corvus-User passed on by a host without login page" || ok "client X-Corvus-User removed on other hosts too"
R=$(lpost --data-urlencode "csrf=$CS" --data-urlencode "r=//evil.example/x" --data-urlencode "secret=itest-pin-1234")
grep -qi 'evil' < <(grep -i '^location:' <<<"$R") && bad "open redirect: $(grep -i '^location' <<<"$R")" || ok "open redirect refused (r=//evil.example)"
P=$(lcurl -c "$LJ" -b "$LJ" "$G/__corvus/login")
grep -q 'data-state="signedin"' <<<"$P" && ok "login page shows the signed-in state" || bad "signed-in state missing"
chk "$(lstatus -X POST "$G/__corvus/logout")" 403 "sign out without form token or same-site origin refused"
R=$(lcurl -D - -o /dev/null -c "$LJ" -b "$LJ" --data-urlencode "csrf=$(echo "$P" | field csrf)" "$G/__corvus/logout" | tr -d '\r')
chk "$(echo "$R" | status)" 303 "sign out"
chk "$(lstatus -b "$LJ" -H 'Accept: application/json' "$G/photos")" 401 "signed out: the session is gone"
chk "$(lsign "" itest-pin-1234)" 303 "signed in again"
chk "$(lstatus -b "$LJ" -H 'Accept: application/json' "$G/photos")" 200 "session valid"
chk "$(lput '"login":{"enabled":true,"mode":"pin","pin":"itest-pin-5678","exclude_paths":["/api/"]}')" 200 "change the PIN"
sleep 1
chk "$(lstatus -b "$LJ" -H 'Accept: application/json' "$G/photos")" 401 "a new PIN ends the sessions at once"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$LGID -d "{$LGH,\"basic_auth\":{\"enabled\":true,\"users\":[{\"username\":\"lx\",\"password\":\"lx-pass-1234\"}]}}")" 422 "login page and Basic auth together refused"

# sign-in users: only the host's groups get in; the user name goes to the app
GF=$(c -X POST $A/api/signin-groups -d '{"name":"itest-family"}' | js "d['id']")
GO=$(c -X POST $A/api/signin-groups -d '{"name":"itest-other"}' | js "d['id']")
UA=$(c -X POST $A/api/signin-users -d "{\"username\":\"itest-alice\",\"password\":\"alice-pass-123\",\"group_ids\":[$GF]}" | js "d['id']")
c -o /dev/null -X POST $A/api/signin-users -d "{\"username\":\"itest-bob\",\"password\":\"bob-pass-1234\",\"group_ids\":[$GO]}"
CEC=$(c -X POST $A/api/signin-users -d "{\"username\":\"itest-carol\",\"password\":\"carol-pass-12\",\"totp_required\":true,\"group_ids\":[$GF]}" | js "d.get('enroll_code', '')")
[ -n "$CEC" ] && ok "two-step user created with an enrolment code" || bad "no enrolment code for a new two-step user"
chk "$(lput "\"login\":{\"enabled\":true,\"mode\":\"users\",\"group_ids\":[$GF],\"pass_user\":true}")" 200 "users mode for one group, user name passed to the app"
sleep 1
rm -f "$T/login.jar"
lcurl "$G/__corvus/login" | grep 'data-mode="users"' >/dev/null && ok "login page asks for a user name" || bad "login page not in users mode"
chk "$(lsign itest-bob bob-pass-1234)" 401 "user of another group refused"
chk "$(lsign itest-alice alice-pass-123)" 303 "user of the allowed group signs in"
B=$(lcurl -b "$LJ" -H 'X-Corvus-User: mallory' "$G/hdr")
grep -qi '^x-corvus-user: itest-alice' <<<"$B" && ok "X-Corvus-User is the signed-in user (spoofed value replaced)" || bad "X-Corvus-User: $(grep -i '^x-corvus-user' <<<"$B")"
chk "$(echo "$B" | grep -ci '^x-corvus-user:')" 1 "a single X-Corvus-User header"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/signin-users/$UA -d "{\"username\":\"itest-alice\",\"enabled\":false,\"group_ids\":[$GF]}")" 200 "disable the user"
sleep 1
chk "$(lstatus -b "$LJ" -H 'Accept: application/json' "$G/hdr")" 401 "disabled user: the session ends at once"
chk "$(lsign itest-alice alice-pass-123)" 401 "disabled user cannot sign in"
c -o /dev/null -X PUT $A/api/signin-users/$UA -d "{\"username\":\"itest-alice\",\"enabled\":true,\"group_ids\":[$GF]}"
sleep 1
chk "$(lsign itest-alice alice-pass-123)" 303 "enabled again: signs in"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/signin-users/$UA/end-sessions)" 200 "end the user's sessions"
sleep 1
chk "$(lstatus -b "$LJ" -H 'Accept: application/json' "$G/hdr")" 401 "ended sessions refused"

# two-step sign-in: enrolment at the first sign-in, then the code from the authenticator
# totp <base32 secret> [offset in 30 s steps]: the authenticator code (also used by [MFA])
totp() { $PY -c '
import base64, hashlib, hmac, struct, sys, time
k = sys.argv[1]; k = base64.b32decode(k + "=" * (-len(k) % 8)); n = int(time.time()) // 30 + int(sys.argv[2])
h = hmac.new(k, struct.pack(">Q", n), hashlib.sha1).digest(); o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000))' "$1" "${2:-0}"; }
rm -f "$T/login.jar"
chk "$(lsign itest-carol carol-pass-12)" 200 "two-step user: password accepted, enrolment shown"
grep -q 'data-state="enroll"' "$T/lp.html" && ok "enrolment page" || bad "no enrolment page"
grep -q 'src="data:image/png;base64,' "$T/lp.html" && ok "enrolment shows the QR code" || bad "no QR code"
KEY=$(sed -n 's/.*<div class="key"[^>]*>\([A-Z2-7]*\)<\/div>.*/\1/p' "$T/lp.html")
[ -n "$KEY" ] && ok "enrolment shows the key" || bad "no key on the enrolment page"
ST=$(field step < "$T/lp.html")
chk "$(lpost --data-urlencode "csrf=$(field csrf < "$T/lp.html")" --data-urlencode "r=/hdr" --data-urlencode "step=$ST" --data-urlencode "enroll_code=$CEC" --data-urlencode "code=$(totp "$KEY" 5)" | status)" 401 "wrong code refused"
grep -q 'data-error="code"' "$T/lp.html" && ok "wrong code: asked again" || bad "wrong code page"
chk "$(lpost --data-urlencode "csrf=$(field csrf < "$T/lp.html")" --data-urlencode "r=/hdr" --data-urlencode "step=$ST" --data-urlencode "enroll_code=$CEC" --data-urlencode "code=$(totp "$KEY" 0)" | status)" 200 "enrolled with the authenticator code"
grep -q 'data-state="recovery"' "$T/lp.html" && ok "enrolment shows the recovery codes once" || bad "no recovery codes after enrolment"
chk "$(lstatus -b "$LJ" "$G/hdr")" 200 "two-step user signed in"
rm -f "$T/login.jar"
chk "$(lsign itest-carol carol-pass-12)" 200 "next sign-in asks for the code"
grep -q 'data-state="totp"' "$T/lp.html" && ok "code page" || bad "no code page"
chk "$(lpost --data-urlencode "csrf=$(field csrf < "$T/lp.html")" --data-urlencode "r=/hdr" --data-urlencode "step=$(field step < "$T/lp.html")" --data-urlencode "code=$(totp "$KEY" 1)" | status)" 303 "authenticator code accepted"

# a static page host can be behind a login page too
c -o /dev/null -X POST $A/api/proxy-hosts -d '{"domains":["loginpage.corvus.test"],"content":"page","page":{"template":"maintenance"},"login":{"enabled":true,"mode":"pin","pin":"itest-pin-1234"}}'
sleep 2
chk "$(code -H 'Host: loginpage.corvus.test' -H 'Accept: text/html' "$G/")" 302 "static page host behind the login page"

# guessing passwords: failed sign-ins are detections for automatic bans
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/autoban -d '{"enabled":true,"threshold":3,"window_s":60,"duration_s":120,"include_scans":false,"scan_threshold":200,"exempt":[]}')" 200 "auto ban: threshold 3 in 1 min"
sleep 11
rm -f "$T/login.jar"
for i in 1 2 3 4; do lsign itest-alice "wrong-pass-$i" >/dev/null; done
banned=""
for i in $(seq 1 12); do sleep 2; if [ "$(lstatus "$G/api/after-guessing")" = 403 ]; then banned=1; break; fi; done
[ -n "$banned" ] && ok "repeated failed sign-ins → automatic ban" || bad "no automatic ban after failed sign-ins"
c -o /dev/null -X PUT $A/api/settings/autoban -d '{"enabled":false,"threshold":20,"window_s":600,"duration_s":900,"include_scans":false,"scan_threshold":200,"exempt":[]}'
for id in $(c $A/api/bans | js "' '.join(str(b['id']) for b in d if b['ip']=='$ip')"); do c -o /dev/null -X DELETE $A/api/bans/$id; done
sleep 2
chk "$(lstatus -H 'Accept: application/json' "$G/after-unban")" 401 "ban lifted (login required again, not banned)"
chk "$(c "$A/api/traffic/events?limit=500" | js "sorted({e['kind'] for e in d} & {'login_required','login_failed','login_succeeded','login_enroll','login_totp'})")" "['login_enroll', 'login_failed', 'login_required', 'login_succeeded', 'login_totp']" "login traffic events"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$LGID
rm -f "$T/login.jar" "$T/lp.html"

echo "[admin console allowlist]"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/network -d '{"trusted_proxies":[],"admin_allow":["10.255.255.0/24"]}')" 422 "allowlist without my address refused (lock-out guard)"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/network -d "{\"trusted_proxies\":[],\"admin_allow\":[\"$ip/32\"]}")" 200 "allowlist with my address saved"
chk "$(c -o /dev/null -w '%{http_code}' $A/api/auth/me)" 200 "console still reachable from the allowed address"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/network -d '{"trusted_proxies":[],"admin_allow":[]}')" 200 "allowlist cleared"

echo "[virtual-patch templates & managed rules]"
chk "$(c $A/api/rule-templates | js "len(d)>=10 and all(t['title'].get('en') for t in d)")" True "templates listed"
TL=$(c -X POST $A/api/ip-lists -d "{\"name\":\"itest-admins\",\"items\":[\"$ip\"]}" | js "d['ip_list']['id']")
TR=$(c -X POST $A/api/security-rules/from-template -d "{\"template_id\":\"wp2shell\",\"action\":\"block\",\"scope\":\"all\",\"exempt_list_id\":$TL}" | js "d['rule']['id']")
chk "$(c $A/api/security-rules | js "[r['expression']['groups'][0][1]['value'] for r in d if r['id']==$TR][0]")" "['list:$TL']" "template exemption bound to the IP list"
chk "$(code "$G/wp-json/batch/v1")" 200 "exempt admin network passes the virtual patch"
# the response comes once the gateway serves the new list and no worker of the previous
# configuration accepts connections any more (#978): the next request is checked at once
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/ip-lists/$TL -d '{"name":"itest-admins","items":["10.9.9.9"]}')" 200 "exemption list changed and deployed"
chk "$(code "$G/wp-json/batch/v1")" 403 "virtual patch blocks everyone else"
chk "$(code "$G/?rest_route=%2Fbatch%2Fv1")" 403 "virtual patch covers the rest_route variant"
chk "$(code "$G/?rest.route=/%62atch/v1")" 403 "virtual patch covers PHP name mangling and encoded values"
chk "$(code -X POST --data 'rest%5Froute=%2Fbatch%2Fv1' "$G/")" 403 "virtual patch covers rest_route in a form body"
c -o /dev/null -X DELETE $A/api/security-rules/$TR; c -o /dev/null -X DELETE $A/api/ip-lists/$TL
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-rules/from-template -d '{"template_id":"nope"}')" 422 "unknown template rejected"
chk "$(c $A/api/managed-rules | js "d['signatures']>=8 and d['templates']>=10")" True "managed rule bundle status"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/managed-rules/upload -d '{"bundle":"{\"serial\":99999999999,\"version\":\"evil\"}","signature":"AAAA"}')" 422 "unsigned bundle rejected"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/managed-rules -d '{"url":"http://insecure.example/bundle.json","auto_update":true}')" 422 "update URL must be https"

echo "[data retention]"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/retention -d '{"log_mode":"notable","log_days":0,"log_max_mb":1024,"stats_days":30,"events_days":30}')" 422 "invalid retention rejected"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/retention -d '{"log_mode":"notable","log_days":14,"log_max_mb":1024,"stats_days":30,"events_days":30}')" 200 "retention saved"
code "$G/.git/retention-check" >/dev/null; sleep 4
TODAY=$(date -u +%Y-%m-%d)
chk "$(c $A/api/traffic/archives | js "any(a['name']=='access-$TODAY.jsonl' for a in d)")" True "today's request log file listed"
found=""; for i in 1 2 3 4 5 6; do c "$A/api/traffic/archives/access-$TODAY.jsonl" | grep 'retention-check' >/dev/null && { found=1; break; }; sleep 2; done
[ -n "$found" ] && ok "request log download contains the notable request" || bad "request log content"
chk "$(c -o /dev/null -w '%{http_code}' "$A/api/traffic/archives/..%2Fcorvus.db")" 404 "archive path traversal refused"
chk "$(c $A/api/settings/retention | js "d['usage']['db_bytes']>0")" True "storage usage reported"

echo "[traffic sources]"
# Only the Referer's origin and the three UTM values are logged: never the search terms,
# other query parameters or their values (proxy host: Lua log; unknown host: nginx syslog).
c -o /dev/null -X PUT $A/api/settings/retention -d '{"log_mode":"all","log_days":14,"log_max_mb":1024,"stats_days":30,"events_days":30}'
sleep 1
code -H 'Referer: https://user:pw@WWW.Google.com/search?q=secret#frag' "$G/src-check?utm_source=ig&utm_campaign=fall&token=abc" >/dev/null
code -H 'Host: src-unknown.corvus.test' -H 'Referer: https://news.example.org:8443/a?b=secret' "$G/src-unknown?utm_medium=email&key=abc" >/dev/null
# a malformed authority ("?" ends it before the "@") logs no part of the credentials
code -H 'Referer: https://bob:pa?ss@evil.example/' "$G/src-cred" >/dev/null
code -H 'Host: src-unknown.corvus.test' -H 'Referer: https://bob:pa?ss@evil.example/' "$G/src-cred-unknown" >/dev/null
# UTM names in any case (nginx matches $arg_ names case-insensitively)
code "$G/src-upper?UTM_Source=ig" >/dev/null
# a User-Agent that escape=json expands to ~90 KB: bounded by nginx, the request is logged
code -H 'Host: src-unknown.corvus.test' -H "User-Agent: $(head -c 15000 /dev/zero | tr '\0' '\001')" "$G/src-long?utm_source=$(head -c 3000 /dev/zero | tr '\0' 'u')" >/dev/null
sleep 3
chk "$(c "$A/api/traffic/logs?q=/src-cred&limit=5" | js "(len(d['items']), all(i.get('ref') in (None, '', 'https://evil.example') for i in d['items']))")" "(2, True)" "malformed Referer authority: no credentials logged"
chk "$(c "$A/api/traffic/logs?q=/src-upper&limit=1" | js "d['items'][0].get('utm_source')")" ig "upper-case UTM name"
chk "$(c "$A/api/traffic/logs?q=/src-long&limit=1" | js "(len(d['items']), len(d['items'][0].get('utm_source') or ''))")" "(1, 100)" "oversized User-Agent and UTM value (unknown host): logged, bounded"
l=$(c "$A/api/traffic/logs?q=/src-check&limit=1")
chk "$(echo "$l" | js "d['items'][0].get('ref')")" https://www.google.com "referrer reduced to its origin"
chk "$(echo "$l" | js "(d['items'][0].get('utm_source'), d['items'][0].get('utm_medium'), d['items'][0].get('utm_campaign'))")" "('ig', None, 'fall')" "only the UTM values logged"
chk "$(c "$A/api/traffic/logs?q=google.com&limit=5" | js "any(i['path']=='/src-check' for i in d['items'])")" True "log search matches the referrer"
chk "$(c "$A/api/traffic/logs?q=/src-unknown&limit=1" | js "(d['items'][0].get('ref'), d['items'][0].get('utm_medium'))")" "('https://news.example.org:8443', 'email')" "referrer and UTM from the nginx access log (unknown host)"
src=""; for i in 1 2 3 4 5 6; do src=$(c "$A/api/traffic/archives/access-$TODAY.jsonl" | grep -E '"/src-(check|unknown)"'); [ "$(echo "$src" | grep -c .)" = 2 ] && break; sleep 2; done
chk "$(echo "$src" | grep -c '"rf":"https://www.google.com","us":"ig","uc":"fall"')" 1 "request log file: referrer origin and UTM values"
# drop the request id first: 32 random hex digits can contain "abc"
chk "$(echo "$src" | sed -E 's/"rid":"[0-9a-f]{32}"//' | grep -cE 'secret|token|abc|key=|user|frag')" 0 "request log file: no search terms, other parameters or credentials"
chk "$(c "$A/api/traffic/archives/access-$TODAY.jsonl?format=combined" | grep -c '"GET /src-check?utm_source=ig&utm_campaign=fall HTTP/1.1" [0-9]* [0-9]* "https://www.google.com" "curl/')" 1 "combined export of a log file"
chk "$(c "$A/api/traffic/logs?q=/src-&format=combined" | grep -cE 'secret|token|abc')" 0 "combined export: nothing but the UTM values"
chk "$(c "$A/api/traffic/logs?q=/src-check&format=csv&limit=1" | head -1 | cut -d, -f12-)" "referrer,utm_source,utm_medium,utm_campaign" "CSV export: source columns"
c -o /dev/null -X PUT $A/api/settings/retention -d '{"log_mode":"notable","log_days":14,"log_max_mb":1024,"stats_days":30,"events_days":30}'

echo "[traffic API]"
sleep 3
s=$(c "$A/api/traffic/summary?range=15m")
grep -q True < <(echo "$s" | js "('requests' in d and d['requests']>0 and d['p95']>0)") && ok "summary: $(echo "$s" | js "'req=%d 4xx=%d blocked=%d p95=%sms ips=%d' % (d['requests'],d['s4xx'],d['blocked'],d['p95'],d['unique_ips'])")" || bad "summary $s"
chk "$(c "$A/api/traffic/timeseries?range=5m" | js "d['step_s']==10 and len(d['points'])==30")" True "timeseries 5m = 30 x 10s points"
chk "$(c "$A/api/traffic/hosts?range=15m" | js "any(h['host']=='$H' for h in d)")" True "per-host stats"
chk "$(c "$A/api/traffic/top-paths?range=15m&limit=5" | js "len(d)>0")" True "top paths"
chk "$(c "$A/api/traffic/events?limit=200" | js "sorted({e['kind'] for e in d} & {'rate_limited','rate_limit_dry_run','blocked_exploit','exploit_detected'})==['blocked_exploit','exploit_detected','rate_limit_dry_run','rate_limited']")" True "events: rate_limited, dry run, exploit blocked/detected"
chk "$(c "$A/api/traffic/logs?status=403&format=csv&limit=5" | head -1 | cut -d, -f1-5)" "time,host,method,path,status" "CSV export header"

echo "[MFA]"
MS=$(c -X POST $A/api/auth/mfa/setup); SECRET=$(echo "$MS" | js "d['secret']")
grep -q True < <(echo "$MS" | js "d['qr_png'].startswith('data:image/png;base64,')") && ok "QR code returned" || bad "no QR"
# start inside a fresh 30 s TOTP window so the enable code and the replay check share one step
[ $(( $(date +%s) % 30 )) -gt 20 ] && sleep $((31 - $(date +%s) % 30))
REC=$(c -X POST $A/api/auth/mfa/enable -d "{\"code\":\"$(totp "$SECRET")\"}" | js "d['recovery_codes'][0]")
[ -n "$REC" ] && ok "MFA enabled, recovery codes issued" || bad "enable failed"
c -o /dev/null -X POST $A/api/auth/logout
R=$(c -X POST $A/api/auth/login -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}")
chk "$(echo "$R" | js "d.get('mfa_required')")" True "password alone no longer signs in"
MT=$(echo "$R" | js "d['mfa_token']")
chk "$(c -o /dev/null -w '%{http_code}' $A/api/auth/me)" 401 "no session before second factor"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/auth/login/mfa -d "{\"mfa_token\":\"$MT\",\"code\":\"$(totp "$SECRET")\"}")" 401 "same TOTP code cannot be replayed"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/auth/login/mfa -d "{\"mfa_token\":\"$MT\",\"code\":\"$REC\"}")" 200 "recovery code signs in"
c -o /dev/null -X POST $A/api/auth/logout
MT=$(c -X POST $A/api/auth/login -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}" | js "d['mfa_token']")
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/auth/login/mfa -d "{\"mfa_token\":\"$MT\",\"code\":\"$REC\"}")" 401 "recovery code is single use"
echo "  ...waiting for the next TOTP window"; sleep $((31 - $(date +%s) % 30))
MT=$(c -X POST $A/api/auth/login -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}" | js "d['mfa_token']")
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/auth/login/mfa -d "{\"mfa_token\":\"$MT\",\"code\":\"$(totp "$SECRET")\"}")" 200 "fresh TOTP code signs in"
sleep $((31 - $(date +%s) % 30))
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/auth/mfa/disable -d "{\"password\":\"$PASS\",\"code\":\"$(totp "$SECRET")\"}")" 200 "MFA disabled"

echo "[security headers]"
# The demo backend cannot set cookies, so a second host plays the origin: its advanced
# config answers /itest-cookies with Set-Cookie, X-Frame-Options and X-Powered-By, and the
# host under test proxies to it through the gateway itself.
hdr_host() { $PY -c 'import json,sys; print(json.dumps({"domains":[sys.argv[1]],"forward_host":"demo","forward_port":80,"block_exploits":True,"security_headers":sys.argv[2],"advanced_config":sys.argv[3]}))' "$@"; }
ORIGIN_CONF='location = /itest-cookies {
    add_header Set-Cookie "sid=abc; Path=/" always;
    add_header Set-Cookie "pref=1; Path=/; secure; HttpOnly; SameSite=Strict" always;
    add_header X-Frame-Options DENY always;
    add_header X-Powered-By itest always;
    return 200 "ok";
}'
FRONT_CONF='location / {
    proxy_set_header Host hdr-origin.corvus.test;
    proxy_pass http://127.0.0.1:80;
}'
hdrs() { curl -s -D - -o /dev/null -H "Host: $1" "$G$2" | tr -d '\r'; }
has()  { echo "$1" | grep -ciE "$2"; }
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/proxy-hosts -d "$(hdr_host hdr-origin.corvus.test off "$ORIGIN_CONF")")" 201 "origin host (security headers off)"
HID=$(c -X POST $A/api/proxy-hosts -d "$(hdr_host hdr-front.corvus.test strict "$FRONT_CONF")" | js "d['proxy_host']['id']")
R=$(hdrs hdr-origin.corvus.test /itest-cookies)
chk "$(has "$R" '^x-content-type-options:')/$(has "$R" '^x-powered-by: itest')" "0/1" "off: responses unchanged"
R=$(hdrs hdr-front.corvus.test /itest-cookies)
chk "$(has "$R" '^x-content-type-options: nosniff$')/$(has "$R" '^referrer-policy: strict-origin-when-cross-origin$')/$(has "$R" '^permissions-policy:')" "1/1/1" "strict: basic headers added"
chk "$(has "$R" '^x-frame-options:')/$(has "$R" '^x-frame-options: DENY$')" "1/1" "strict: upstream X-Frame-Options kept, not duplicated"
chk "$(has "$R" '^x-powered-by:')" 0 "strict: X-Powered-By hidden"
chk "$(has "$R" "^content-security-policy-report-only: default-src 'self'")/$(has "$R" '^cross-origin-opener-policy: same-origin$')" "1/1" "strict: report-only CSP and COOP"
chk "$(has "$R" '^set-cookie: sid=abc; Path=/; HttpOnly; SameSite=Lax$')" 1 "strict: missing cookie flags added (HTTP: no Secure)"
chk "$(has "$R" '^set-cookie: pref=1; Path=/; secure; HttpOnly; SameSite=Strict$')" 1 "strict: cookie with its own flags untouched"
R=$(curl -s -D - -o /dev/null -H 'Host: hdr-front.corvus.test' "$G/.env" | tr -d '\r')
chk "$(echo "$R" | head -1 | cut -d' ' -f2)/$(has "$R" '^x-content-type-options: nosniff$')" "403/1" "headers on gateway error responses"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$HID -d "$(hdr_host hdr-front.corvus.test basic "$FRONT_CONF")")" 200 "switch to basic"
R=$(hdrs hdr-front.corvus.test /itest-cookies)
chk "$(has "$R" '^x-content-type-options: nosniff$')/$(has "$R" '^content-security-policy-report-only:')/$(has "$R" '^set-cookie: sid=abc; Path=/$')" "1/0/1" "basic: no CSP, cookies untouched"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$HID
for id in $(c $A/api/proxy-hosts | js "' '.join(str(h['id']) for h in d if 'hdr-origin.corvus.test' in h['domains'])"); do c -o /dev/null -X DELETE $A/api/proxy-hosts/$id; done

echo "[ACME (Pebble test CA)]"
CID=$(c -X POST $A/api/certificates/acme -d '{"domains":["acme1.corvus.test"],"email":"ops@corvus.test","challenge":"http-01"}' | js "d['id']")
st=pending; for i in $(seq 1 40); do st=$(c $A/api/certificates | js "[x['status'] for x in d if x['id']==$CID][0]"); [ "$st" != pending ] && break; sleep 2; done
chk "$st" valid "ACME certificate issued"
[ "$st" != valid ] && c $A/api/certificates | js "[x['last_error'] for x in d if x['id']==$CID][0]"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/proxy-hosts -d "{\"domains\":[\"acme1.corvus.test\"],\"forward_host\":\"demo\",\"forward_port\":80,\"certificate_id\":$CID}")" 201 "host with ACME certificate"
issuer=$(echo | openssl s_client -connect $H:8443 -servername acme1.corvus.test 2>/dev/null | openssl x509 -noout -issuer 2>/dev/null)
case "$issuer" in *ebble*) ok "HTTPS served with ACME certificate ($issuer)";; *) bad "issuer: $issuer";; esac
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/certificates/acme -d '{"domains":["*.corvus.test"],"email":"ops@corvus.test","challenge":"http-01"}')" 422 "wildcard requires DNS-01"

echo "[host with new certificate request (NPM-style)]"
TPL=$(c $A/api/acme/dns-providers | js "d[0]['credentials_template']")
case "$TPL" in *dns_cloudflare_api_token=*) ok "Cloudflare credentials template served";; *) bad "template: $TPL";; esac
chk "$(c $A/api/acme/dns-providers | js "[p['id'] for p in d if p['id'] in ('google','rfc2136','route53')]")" "['google', 'rfc2136', 'route53']" "Google Cloud DNS, RFC2136 and Route 53 offered"
TSIG=c2VjcmV0LXRzaWcta2V5LXZhbHVlLTEyMzQ1Ng==
dnscred() { $PY -c "import json,sys; print(json.dumps({'provider':sys.argv[1],'credentials':sys.argv[2],'name':sys.argv[3]}))" "$@"; }
R=$(c -X POST $A/api/dns-credentials -d "$(dnscred rfc2136 "dns_rfc2136_server = 192.0.2.1
dns_rfc2136_name = acme-key.
dns_rfc2136_secret = $TSIG
dns_rfc2136_algorithm = HMAC-MD5" "itest md5")")
chk "$(echo "$R" | js "[f['field'] for f in d.get('fields',[])]")" "['credentials']" "RFC2136 HMAC-MD5 key refused"
case "$R" in *"$TSIG"*) bad "RFC2136 error quotes the secret";; *) ok "RFC2136 error does not quote the secret";; esac
R=$(c -X POST $A/api/dns-credentials -d "$(dnscred rfc2136 "dns_rfc2136_server = 192.0.2.1
dns_rfc2136_name = acme-key.
dns_rfc2136_secret = $TSIG" "itest rfc2136")")
RID=$(echo "$R" | js "d.get('id', 0)")
chk "$(echo "$R" | js "(d.get('provider'), 'secret' in d)")" "('rfc2136', False)" "RFC2136 credential saved, secret not returned"
chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/dns-credentials/$RID)" 200 "unused RFC2136 credential deleted"
body() { $PY -c "import json,sys; print(json.dumps({'domains':[sys.argv[1]],'forward_host':'demo','forward_port':80,'ssl_forced':True,'certificate_request':json.loads(sys.argv[2])}))" "$1" "$2"; }
R=$(c -X POST $A/api/proxy-hosts -d "$(body dns1.corvus.test "{\"email\":\"ops@corvus.test\",\"dns_challenge\":true,\"dns_provider\":\"cloudflare\",\"dns_credentials\":$($PY -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$TPL")}")")
chk "$(echo "$R" | js "[f['field'] for f in d.get('fields',[])]")" "['certificate_request.dns_credentials']" "unchanged template token rejected"
R=$(c -X POST $A/api/proxy-hosts -d "$(body '*.wild.corvus.test' '{"email":"ops@corvus.test","dns_challenge":false}')")
chk "$(echo "$R" | js "[f['code'] for f in d.get('fields',[])]")" "['wildcard_needs_dns']" "wildcard without DNS challenge rejected"
R=$(c -X POST $A/api/proxy-hosts -d "$(body inline1.corvus.test '{"email":"ops@corvus.test","dns_challenge":false}')")
CID=$(echo "$R" | js "d['certificate']['id']"); chk "$(echo "$R" | js "d['certificate']['status']")" pending "host saved with certificate pending"
chk "$(code -H 'Host: inline1.corvus.test' "$G/")" 200 "serves HTTP while the certificate is pending"
st=pending; for i in $(seq 1 40); do st=$(c $A/api/certificates | js "[x['status'] for x in d if x['id']==$CID][0]"); [ "$st" != pending ] && break; sleep 2; done
chk "$st" valid "certificate issued in the background"
# the redeploy follows the issuance shortly (bursts are combined into one redeploy)
rc=0; for i in $(seq 1 20); do rc=$(code -H 'Host: inline1.corvus.test' "$G/x"); [ "$rc" = 301 ] && break; sleep 2; done
chk "$rc" 301 "HTTPS redirect activated after issuance"
chk "$(curl -sk -o /dev/null -w '%{http_code}' --resolve inline1.corvus.test:8443:$HIP https://inline1.corvus.test:8443/)" 200 "HTTPS with issued certificate"
chk "$(c $A/api/certificates | js "[x['auto_renew'] for x in d if x['id']==$CID][0]")" True "auto renew enabled"
CREQ=$($PY -c 'import json; print(json.dumps({"email":"ops@corvus.test","dns_challenge":True,"dns_provider":"cloudflare","dns_credentials":"# Cloudflare API token" + chr(10) + "dns_cloudflare_api_token=invalid-test-token"}))')
R=$(c -X POST $A/api/proxy-hosts -d "$(body dns2.corvus.test "$CREQ")")
CID=$(echo "$R" | js "d['certificate']['id']")
st=pending; for i in $(seq 1 60); do st=$(c $A/api/certificates | js "[x['status'] for x in d if x['id']==$CID][0]"); [ "$st" != pending ] && break; sleep 2; done
chk "$st" error "invalid Cloudflare token ends in error (not stuck pending)"
echo "  last_error: $(c $A/api/certificates | js "[x['last_error'] for x in d if x['id']==$CID][0][:140]")"
chk "$(code -H 'Host: dns2.corvus.test' "$G/")" 200 "host still serves HTTP after a failed order"

echo "[alerts]"
CH=$(c -X POST $A/api/alerts/channels -d '{"name":"itest-hook","kind":"webhook","url":"http://demo/alert","secret":"s3cret","min_severity":"info"}' | js "d['channel']['id']")
chk "$(c -X POST $A/api/alerts/channels/$CH/test | js "d['ok']")" True "webhook test delivery"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/alerts/channels -d '{"name":"itest-meta","kind":"slack","url":"http://169.254.169.254/x"}')" 422 "metadata/loopback webhook URL rejected"
chk "$(c $A/api/alerts/channels | js "'s3cret' not in json.dumps(d) and 'demo/alert' not in json.dumps(d)")" True "channel secrets never returned by the API"
c -o /dev/null -X POST $A/api/proxy-hosts -d '{"domains":["broken.corvus.test"],"forward_host":"demo","forward_port":9999}'
for i in $(seq 1 80); do curl -s -o /dev/null -H 'Host: broken.corvus.test' "$G/e$i"; done
n=0; for i in $(seq 1 15); do n=$(c $A/api/alerts/active | js "len([a for a in d if a['rule']=='error_rate' and a['key']=='broken.corvus.test'])"); [ "$n" -ge 1 ] && break; sleep 5; done
chk "$n" 1 "5xx spike detected (error_rate alert active)"
chk "$(c "$A/api/alerts/history?limit=20" | js "any(h['rule']=='error_rate' and h['status']=='firing' and h['results'] and h['results'][0]['ok'] for h in d)")" True "alert delivered to the channel"
c -o /dev/null -X DELETE $A/api/alerts/channels/$CH

echo "[users & roles]"
OPW="Op-$(date +%s)-pass"; VPW="Vw-$(date +%s)-pass"
OID=$(c -X POST $A/api/users -d "{\"email\":\"op@corvus.test\",\"name\":\"Operator\",\"role\":\"operator\",\"password\":\"$OPW\"}" | js "d['id']")
VID=$(c -X POST $A/api/users -d "{\"email\":\"viewer@corvus.test\",\"name\":\"Viewer\",\"role\":\"viewer\",\"password\":\"$VPW\"}" | js "d['id']")
[ -n "$OID" ] && [ -n "$VID" ] && ok "operator and viewer accounts created" || bad "user creation"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/users -d '{"email":"op@corvus.test","role":"viewer","password":"another-pass-1"}')" 422 "duplicate email rejected"
JO=$(mktemp); JV=$(mktemp)
co() { curl -sk -b "$JO" -c "$JO" -H 'X-Corvus-Request: 1' -H 'Content-Type: application/json' "$@"; }
cv() { curl -sk -b "$JV" -c "$JV" -H 'X-Corvus-Request: 1' -H 'Content-Type: application/json' "$@"; }
co -o /dev/null -X POST $A/api/auth/login -d "{\"email\":\"op@corvus.test\",\"password\":\"$OPW\"}"
cv -o /dev/null -X POST $A/api/auth/login -d "{\"email\":\"viewer@corvus.test\",\"password\":\"$VPW\"}"
chk "$(cv -o /dev/null -w '%{http_code}' $A/api/proxy-hosts)" 200 "viewer can read"
chk "$(cv -o /dev/null -w '%{http_code}' -X POST $A/api/proxy-hosts -d '{"domains":["v.corvus.test"],"forward_host":"demo","forward_port":80}')" 403 "viewer cannot change configuration"
chk "$(cv -o /dev/null -w '%{http_code}' $A/api/users)" 403 "viewer cannot list users"
chk "$(cv -o /dev/null -w '%{http_code}' -X POST $A/api/security-exceptions/suggest -d '{"rid":"0123456789abcdef0123456789abcdef","t":1}')" 403 "viewer cannot ask for an exception suggestion"
chk "$(cv -o /dev/null -w '%{http_code}' -X POST $A/api/security-exceptions/preview -d '{"skips":["exploits:sqli"],"match":{"groups":[]}}')" 403 "viewer cannot run an impact preview"
chk "$(co -o /dev/null -w '%{http_code}' -X POST $A/api/proxy-hosts -d '{"domains":["op.corvus.test"],"forward_host":"demo","forward_port":80}')" 201 "operator can create a proxy host"
chk "$(co -X POST $A/api/proxy-hosts -d '{"domains":["op2.corvus.test"],"forward_host":"demo","forward_port":80,"advanced_config":"client_max_body_size 1m;"}' | js "[f['field'] for f in d.get('fields',[])]")" "['advanced_config']" "operator cannot set advanced configuration"
chk "$(co -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/network -d '{"trusted_proxies":[]}')" 403 "operator cannot change network settings"
chk "$(co -o /dev/null -w '%{http_code}' -X POST $A/api/users -d '{"email":"x@corvus.test","role":"admin","password":"another-pass-1"}')" 403 "operator cannot create users"
MEID=$(c $A/api/auth/me | js "d['id']")
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/users/$MEID -d '{"role":"viewer"}')" 409 "admin cannot demote themselves"
chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/users/$MEID)" 409 "admin cannot delete themselves"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/users/$VID -d '{"disabled":true}')" 200 "disable viewer"
chk "$(cv -o /dev/null -w '%{http_code}' $A/api/auth/me)" 401 "disabled account's session is revoked"
chk "$(cv -o /dev/null -w '%{http_code}' -X POST $A/api/auth/login -d "{\"email\":\"viewer@corvus.test\",\"password\":\"$VPW\"}")" 401 "disabled account cannot sign in"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/users/$OID -d '{"role":"viewer"}')" 200 "demote operator to viewer"
chk "$(co -o /dev/null -w '%{http_code}' $A/api/auth/me)" 401 "role change revokes sessions"
for id in $(c $A/api/proxy-hosts | js "' '.join(str(h['id']) for h in d if any(x.endswith('.corvus.test') and x.startswith('op') for x in h['domains']))"); do c -o /dev/null -X DELETE $A/api/proxy-hosts/$id; done
chk "$(c -o /dev/null -w '%{http_code}' -X DELETE $A/api/users/$OID)" 200 "delete user"
c -o /dev/null -X DELETE $A/api/users/$VID; rm -f "$JO" "$JV"

echo "[redirection hosts]"
for id in $(c $A/api/redirection-hosts | js "' '.join(str(h['id']) for h in d if any(x.endswith('.corvus.test') for x in h['domains']))"); do c -o /dev/null -X DELETE $A/api/redirection-hosts/$id; done
RD=$(c -X POST $A/api/redirection-hosts -d '{"domains":["redir.corvus.test"],"forward_scheme":"https","forward_domain":"example.org","http_code":308,"preserve_path":true,"enabled":true}')
RDID=$(echo "$RD" | js "d.get('id') or d.get('redirection_host',{}).get('id')")
sleep 2
R=$(curl -s -D - -o /dev/null -H 'Host: redir.corvus.test' "$G/some/path?x=1" | tr -d '\r')
chk "$(echo "$R" | awk 'NR==1{print $2}')" 308 "redirection host answers with its status code"
chk "$(echo "$R" | awk -F': ' 'tolower($1)=="location"{print $2}')" "https://example.org/some/path?x=1" "redirect keeps path and query"
c -o /dev/null -X DELETE $A/api/redirection-hosts/$RDID

echo "[error pages]"
EH=$(c -X POST $A/api/proxy-hosts -d '{"domains":["err.corvus.test"],"forward_scheme":"http","forward_host":"demo","forward_port":1}' | js "d.get('id') or d.get('proxy_host',{}).get('id')")
sleep 2
EB=$(curl -s -w '\n%{http_code}' -H 'Host: err.corvus.test' "$G/")
chk "$(echo "$EB" | tail -1)" 502 "unreachable backend answers 502"
grep -q 'Temporarily unavailable' <<<"$EB" && ok "502 uses the Corvus error page" || bad "502 without the Corvus error page"
grep -q 'err.corvus.test' <<<"$EB" && ok "error page shows the host" || bad "error page without host"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$EH

echo "[upstream pool]"
# A forward host whose name does not resolve (container not created yet) must not block
# deployment (resolved at run time): the host is created and answers with the error page.
NH=$(c -X POST $A/api/proxy-hosts -d '{"domains":["nores.corvus.test"],"forward_scheme":"http","forward_host":"corvus-missing-backend","forward_port":80}' | js "d.get('id') or d.get('proxy_host',{}).get('id')")
[ -n "$NH" ] && [ "$NH" != None ] && ok "host with an unresolvable forward host deploys" || bad "host with an unresolvable forward host rejected"
sleep 2
chk "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: nores.corvus.test' "$G/")" 502 "unresolvable forward host answers 502"
chk "$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $H" "$G/")" 200 "other hosts unaffected"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$NH
# Keep-alive pool: repeated requests reuse upstream connections (whoami shows the gateway's
# source address and port), so there are fewer distinct ports than requests.
PORTS=$(for i in $(seq 1 20); do curl -s -H "Host: $H" "$G/pool-$i" | sed -n 's/^RemoteAddr: //p'; done | sort -u | wc -l)
[ "$PORTS" -ge 1 ] && [ "$PORTS" -lt 20 ] && ok "upstream connections reused ($PORTS connections for 20 requests)" || bad "no upstream connection reuse ($PORTS connections for 20 requests)"

echo "[backend pool]"
# Two whoami backends (pool-a, pool-b in deploy/dev/docker-compose.yml) behind one host:
# requests alternate between them; with one stopped, requests still succeed (it is skipped
# for 30 s after failing), and it serves again once it is back and fail_timeout passed.
BH=$(c -X POST $A/api/proxy-hosts -d '{"domains":["pool.corvus.test"],"forward_host":"pool-a","forward_port":80,"extra_targets":[{"forward_host":"pool-b","forward_port":80}]}' | js "d.get('id') or d.get('proxy_host',{}).get('id')")
[ -n "$BH" ] && [ "$BH" != None ] && ok "host with two backends deploys" || bad "host with two backends rejected"
chk "$(c $A/api/proxy-hosts/$BH | js "[(t['forward_host'],t['forward_port']) for t in d['extra_targets']]")" "[('pool-b', 80)]" "extra backend stored"
sleep 2
pnames() { for i in $(seq 1 "$1"); do curl -s -m 30 -H 'Host: pool.corvus.test' "$G/rr-$i" | sed -n 's/^Hostname: //p' | tr -d '\r'; done | tr '\n' ' '; }
N=$(pnames 10)
na=$(echo "$N" | tr ' ' '\n' | grep -c '^pool-a$'); nb=$(echo "$N" | tr ' ' '\n' | grep -c '^pool-b$')
[ "$na" -ge 4 ] && [ "$nb" -ge 4 ] && [ $((na+nb)) = 10 ] && ok "requests alternate between the backends ($na x pool-a, $nb x pool-b: $N)" || bad "no round-robin: $N"
CK=$(c -X POST $A/api/proxy-hosts/check -d '{"forward_scheme":"http","forward_host":"pool-a","forward_port":80,"extra_targets":[{"forward_host":"pool-b","forward_port":80}]}')
chk "$(echo "$CK" | js "(d['ok'], [t['ok'] for t in d['targets']])")" "(True, [True, True])" "check connection answers per backend"
chk "$(c -X POST $A/api/proxy-hosts/check -d '{"forward_scheme":"http","forward_host":"demo","forward_port":80}' | js "'targets' in d")" False "check connection of a single target answers as before"
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  PC=$(docker exec "$CORVUS_CONTAINER" cat /data/nginx/current/hosts/$BH.conf 2>/dev/null)
  chk "$(echo "$PC" | grep -cE 'server pool-[ab]:80 max_fails=3 fail_timeout=30s resolve;')" 2 "pool upstream: both backends with passive failover"
  SC=$(docker exec "$CORVUS_CONTAINER" cat /data/nginx/current/hosts/$HOST1.conf 2>/dev/null)
  grep -q 'server demo:80 max_fails=0 resolve;' <<<"$SC" && ! grep -q 'fail_timeout' <<<"$SC" && ok "single-target host unchanged (max_fails=0)" || bad "single-target upstream changed: $(grep -E '^\s*server ' <<<"$SC")"
fi
if [ -n "${CORVUS_POOL_B_CONTAINER:-}" ]; then
  docker stop -t 1 "$CORVUS_POOL_B_CONTAINER" >/dev/null
  t0=$(date +%s)
  R=$(for i in $(seq 1 12); do curl -s -m 30 -o /dev/null -w '%{http_code}/%{time_total}s ' -H 'Host: pool.corvus.test' "$G/fo-$i"; done)
  bad200=$(echo "$R" | tr ' ' '\n' | grep -v '^$' | grep -vc '^200/')
  [ "$bad200" = 0 ] && ok "pool-b stopped: every request still answered 200 by pool-a ($R)" || bad "requests failed with pool-b stopped: $R"
  # a backend that does not answer is given up after the pool's 3 s connect timeout (not 10 s)
  slow=$(echo "$R" | tr ' ' '\n' | sed -n 's|^200/\(.*\)s$|\1|p' | sort -n | tail -1)
  $PY -c "import sys; sys.exit(0 if float(sys.argv[1]) < 6 else 1)" "${slow:-99}" && ok "failover to the next backend within the pool connect timeout (slowest ${slow}s)" || bad "failover too slow (slowest ${slow}s)"
  chk "$(pnames 6)" "pool-a pool-a pool-a pool-a pool-a pool-a " "the stopped backend is skipped"
  UE=$(c $A/api/upstream-errors | js "[(e.get('backends'), e.get('all_down', False), bool(e.get('upstream'))) for e in d if e['host_id']==$BH]")
  chk "$UE" "[(2, False, True)]" "upstream error names the failing backend of the pool (not all down)"
  docker start "$CORVUS_POOL_B_CONTAINER" >/dev/null
  t1=$(date +%s); back=""
  for _ in $(seq 1 30); do
    case "$(pnames 4)" in *pool-b*) back=$(( $(date +%s) - t1 )); break;; esac
    sleep 5
  done
  [ -n "$back" ] && ok "pool-b serves again ${back}s after it was started (stopped for $((t1 - t0))s)" || bad "pool-b did not come back within 150 s"
fi
c -o /dev/null -X DELETE $A/api/proxy-hosts/$BH

echo "[backend certificate verification]"
# The fixtures server (setup-fixtures.sh) as an HTTPS backend: its certificate is issued
# for "fixtures" by the test CA, and it logs every request that reaches /probe with its
# Cookie and Authorization headers. With verification on, a certificate that is not
# trusted or is issued for another name ends in 502 and nothing reaches the backend:
# the secrets in the request headers never appear in its log.
# CORVUS_FIXTURES_CONTAINER and CORVUS_FIXTURE_CA are set by ci-itest.sh.
if [ -z "${CORVUS_FIXTURES_CONTAINER:-}" ] || [ ! -s "${CORVUS_FIXTURE_CA:-}" ]; then
  echo "  SKIP  CORVUS_FIXTURES_CONTAINER / CORVUS_FIXTURE_CA not set"
else
  CAJ=$($PY -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()))' "$CORVUS_FIXTURE_CA")
  tv_body() { echo "{\"domains\":[\"tlsverify.corvus.test\"],\"forward_scheme\":\"https\",\"forward_host\":\"fixtures\",\"forward_port\":8443$1}"; }
  TV=$(c -X POST $A/api/proxy-hosts -d "$(tv_body '')")
  TVH=$(echo "$TV" | js "d['proxy_host']['id']")
  chk "$(echo "$TV" | js "d['proxy_host']['backend_tls']['verify']")" True "a new HTTPS host verifies its backend by default"
  # one request with secrets in the headers; prints the status and whether the backend saw them
  tv_try() { # label
    local s="itest-$1-$RANDOM$RANDOM" st seen
    sleep 2
    st=$(code -m 20 -H 'Host: tlsverify.corvus.test' -H "Cookie: session=$s" -H "Authorization: Bearer $s" "$G/probe")
    sleep 1
    seen=$(docker logs "$CORVUS_FIXTURES_CONTAINER" 2>&1 | grep -c "$s")
    echo "$st seen=$seen"
  }
  chk "$(tv_try public-ca)" "502 seen=0" "certificate from an unknown CA: 502, request and its secrets never sent"
  if [ -n "${CORVUS_CONTAINER:-}" ]; then
    TC=$(docker exec "$CORVUS_CONTAINER" cat /data/nginx/current/hosts/$TVH.conf 2>/dev/null)
    chk "$(echo "$TC" | grep -cE 'proxy_ssl_verify on;|proxy_ssl_name fixtures;|proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;|proxy_ssl_protocols TLSv1.2 TLSv1.3;')" 4 "rendered: verify on, expected name, public CAs, TLS 1.2+"
    grep -q 'upstream SSL certificate verify error' < <(docker logs --since 30s "$CORVUS_CONTAINER" 2>&1) && ok "gateway log names the certificate verification error" || bad "no verification error in the gateway log"
  fi
  chk "$(c -X POST $A/api/proxy-hosts/check -d '{"forward_scheme":"https","forward_host":"fixtures","forward_port":8443}' | js "(d['ok'], d.get('kind'))")" "(False, 'certificate')" "check connection reports the untrusted certificate"
  chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$TVH -d "$(tv_body ",\"backend_tls\":{\"verify\":true,\"ca\":$CAJ}")")" 200 "trust the backend's CA for this host"
  chk "$(tv_try own-ca)" "200 seen=1" "trusted CA and matching name: request delivered"
  chk "$(c -X POST $A/api/proxy-hosts/check -d "{\"forward_scheme\":\"https\",\"forward_host\":\"fixtures\",\"forward_port\":8443,\"backend_tls\":{\"verify\":true,\"ca\":$CAJ}}" | js "d['ok']")" True "check connection passes with the CA"
  chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$TVH -d "$(tv_body ",\"backend_tls\":{\"verify\":true,\"name\":\"other.corvus.test\",\"ca\":$CAJ}")")" 200 "expect another name"
  chk "$(tv_try wrong-name)" "502 seen=0" "trusted CA but the certificate has another name: 502, nothing sent"
  chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$TVH -d "$(tv_body ",\"backend_tls\":{\"verify\":true,\"ca\":\"-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----\"}")")" 422 "a CA bundle with anything but certificates is refused"
  chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$TVH -d "$(tv_body ',"backend_tls":{"verify":false}')")" 200 "turn verification off for this host"
  chk "$(tv_try off)" "200 seen=1" "verification off (explicit): request delivered as before"
  c -o /dev/null -X DELETE $A/api/proxy-hosts/$TVH
  # The admin console as an HTTPS backend (self-signed default certificate): a new host
  # verifies it against exactly that certificate, with nothing to configure.
  TVC=$(c -X POST $A/api/proxy-hosts -d '{"domains":["consoletls.corvus.test"],"forward_scheme":"https","forward_host":"corvus","forward_port":9443}' | js "d['proxy_host']['id']")
  sleep 2
  st=$(code -m 20 -H 'Host: consoletls.corvus.test' "$G/")
  [ "$st" != 502 ] && [ "$st" != 000 ] && ok "console behind a verifying host answers ($st)" || bad "console behind a verifying host: $st"
  if [ -n "${CORVUS_CONTAINER:-}" ]; then
    chk "$(docker exec "$CORVUS_CONTAINER" grep -cE 'proxy_ssl_verify on;|proxy_ssl_name localhost;|proxy_ssl_trusted_certificate /data/certs/default/fullchain.pem;' /data/nginx/current/hosts/$TVC.conf)" 3 "rendered: the console's own certificate is the only one trusted"
  fi
  c -o /dev/null -X DELETE $A/api/proxy-hosts/$TVC
fi

echo "[custom locations]"
# The host's own forward target is unreachable (demo:1); the locations route to demo:80.
# whoami echoes the request line, so the forward path is visible.
LH=$(c -X POST $A/api/proxy-hosts -d '{"domains":["loc.corvus.test"],"forward_host":"demo","forward_port":1,"block_exploits":true,"locations":[{"path":"/loc-path","forward_host":"demo","forward_port":80,"forward_path":"/path"},{"path":"/keep/","forward_host":"demo","forward_port":80}]}' | js "d.get('id') or d.get('proxy_host',{}).get('id')")
[ -n "$LH" ] && [ "$LH" != None ] && ok "host with custom locations deploys" || bad "host with custom locations rejected"
sleep 2
lget() { curl -s -H 'Host: loc.corvus.test' "$G$1"; }
lcode() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: loc.corvus.test' "$@"; }
lget '/loc-path/x?a=1' | grep '^GET /path/x?a=1 HTTP/1.1' >/dev/null && ok "location forwards with its forward path (/loc-path/x -> /path/x)" || bad "forward path not applied: $(lget '/loc-path/x?a=1' | grep '^GET ')"
lget /keep/y | grep '^GET /keep/y HTTP/1.1' >/dev/null && ok "location without forward path keeps the URI" || bad "location URI changed: $(lget /keep/y | grep '^GET ')"
chk "$(lcode "$G/other")" 502 "other paths still go to the host's forward target"
chk "$(lcode "$G/loc-path/.env")" 403 "host protections apply inside a location (exploit blocking)"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$LH -d '{"domains":["loc.corvus.test"],"forward_host":"demo","forward_port":1,"basic_auth":{"enabled":true,"users":[{"username":"locu","password":"loc-pass-123"}]}}')" 200 "enable password protection (locations kept when omitted)"
sleep 1
chk "$(lcode "$G/loc-path/x")" 401 "password required inside a location"
chk "$(lcode -u locu:loc-pass-123 "$G/loc-path/x")" 200 "correct password accepted inside a location"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$LH -d '{"domains":["loc.corvus.test"],"forward_host":"demo","forward_port":1,"basic_auth":{"enabled":false,"users":[]},"locations":[{"path":"/","forward_host":"demo","forward_port":80}]}')" 200 "location / replaces the forward target"
sleep 1
chk "$(lcode "$G/anything")" 200 "root location answers from its upstream"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$LH -d '{"domains":["loc.corvus.test"],"forward_host":"demo","forward_port":1,"locations":[{"path":"/__corvus/x","forward_host":"demo","forward_port":80}]}')" 422 "reserved location path rejected"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$LH

echo "[static pages]"
# A host that serves a page instead of forwarding: no forward target, the same page for
# every path and method, and the host's protections still apply.
SPJ='{"domains":["page.corvus.test"],"block_exploits":true,"content":"page"'
SP=$(c -X POST $A/api/proxy-hosts -d "$SPJ,\"page\":{\"template\":\"maintenance\"}}" | js "d.get('id') or d.get('proxy_host',{}).get('id')")
[ -n "$SP" ] && [ "$SP" != None ] && ok "host that serves a page deploys without a forward target" || bad "page host rejected"
chk "$(c $A/api/proxy-hosts/$SP | js "(d['content'], d['page']['template'], d['page']['status'], d['forward_host'])")" "('page', 'maintenance', 503, '')" "page host stored (maintenance defaults to 503)"
sleep 2
spget() { curl -s -H 'Host: page.corvus.test' "$@"; }
R=$(spget -D - "$G/any/path?x=1" | tr -d '\r')
chk "$(echo "$R" | awk 'NR==1{print $2}')" 503 "maintenance page answers 503 for any path"
chk "$(echo "$R" | awk -F': ' 'tolower($1)=="cache-control"{print $2}')" no-store "503 page is not cached (no-store)"
chk "$(echo "$R" | awk -F': ' 'tolower($1)=="content-type"{print $2}')" "text/html; charset=utf-8" "page is HTML (UTF-8)"
grep -q 'Down for maintenance' <<<"$R" && ok "built-in maintenance template served" || bad "maintenance template missing"
grep -q '<div class="site">page.corvus.test</div>' <<<"$R" && ok "page shows the host name" || bad "host name not filled in"
chk "$(spget -o /dev/null -w '%{http_code}' -X POST -d 'a=1' "$G/form")" 503 "POST gets the page too"
chk "$(spget -o /dev/null -w '%{http_code}/%{size_download}' -I "$G/")" 503/0 "HEAD: status without a body"
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  SPC=$(docker exec "$CORVUS_CONTAINER" cat /data/nginx/current/hosts/$SP.conf 2>/dev/null)
  grep -q 'require("corvus.page").serve(' <<<"$SPC" && ! grep -q "upstream corvus_up_$SP {" <<<"$SPC" && ok "page host rendered without an upstream block" || bad "page host config: $(grep -E 'upstream|corvus.page' <<<"$SPC")"
fi
chk "$(spget -o /dev/null -w '%{http_code}' "$G/.env")" 403 "attack-pattern blocking still applies on a page host"
SPR=$(rule "$(cond itest-page-block block '' '{"field":"http.path","operator":"starts_with","value":["/itest-page-blocked"]}')")
chk "$(spget -o /dev/null -w '%{http_code}' "$G/itest-page-blocked/x")" 403 "security rule blocks on a page host"
c -o /dev/null -X DELETE $A/api/security-rules/$SPR
# custom HTML, served byte for byte
$PY -c "import json; print(json.dumps({'template':'custom','status':200,'html':'<!doctype html>\n<title>itest</title>\n<p>{{HOST}} é✓ \$host ; } \"q\" &amp;</p>\n'}))" > "$T/page.json"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$SP -d "$SPJ,\"page\":$(cat "$T/page.json")}")" 200 "switch to custom HTML (200)"
sleep 1
spget -o "$TN/page.out" "$G/"
chk "$($PY -c "import json,sys; print(open(sys.argv[1],'rb').read().decode() == json.load(open(sys.argv[2]))['html'])" "$TN/page.out" "$TN/page.json")" True "custom HTML served exactly"
SPB=$($PY -c "import json,sys; print(len(json.load(open(sys.argv[1]))['html'].encode()))" "$TN/page.json")
chk "$(c $A/api/proxy-hosts | js "[(h['page']['html'], h['page']['html_bytes']) for h in d if h['id']==$SP][0]")" "('', $SPB)" "host list leaves the HTML out and reports its size"
chk "$(c $A/api/proxy-hosts/$SP | js "d['page']['html_bytes'] == len(d['page']['html'].encode()) > 0")" True "single host returns the HTML"
chk "$(spget -o /dev/null -D - "$G/" | tr -d '\r' | awk -F': ' 'tolower($1)=="cache-control"{print $2}')" "" "200 page without no-store"
# Basic auth and a custom location that still forwards
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$SP -d "$SPJ,\"basic_auth\":{\"enabled\":true,\"users\":[{\"username\":\"pageu\",\"password\":\"page-pass-123\"}]},\"locations\":[{\"path\":\"/api\",\"forward_host\":\"demo\",\"forward_port\":80}]}")" 200 "password protection and a location on the page host"
sleep 1
chk "$(spget -o /dev/null -w '%{http_code}' "$G/")" 401 "password required for the page"
chk "$(spget -o /dev/null -w '%{http_code}' -u pageu:page-pass-123 "$G/")" 200 "page with the correct password"
grep -q '^GET /api/x HTTP/1.1' < <(spget -u pageu:page-pass-123 "$G/api/x") && ok "location /api still forwards to its backend" || bad "location on a page host does not forward"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$SP -d "$SPJ,\"locations\":[{\"path\":\"/\",\"forward_host\":\"demo\",\"forward_port\":80}]}")" 422 "location / on a page host rejected"
# back to forwarding
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$SP -d '{"domains":["page.corvus.test"],"content":"forward","basic_auth":{"enabled":false,"users":[]}}')" 422 "forward mode needs a forward target"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$SP -d '{"domains":["page.corvus.test"],"content":"forward","forward_host":"demo","forward_port":80,"basic_auth":{"enabled":false,"users":[]}}')" 200 "switch the host back to forwarding"
sleep 1
grep -q '^GET /back HTTP/1.1' < <(spget "$G/back") && ok "host forwards again" || bad "host does not forward after switching back"
chk "$(c $A/api/proxy-hosts/$SP | js "(d['content'], d['page']['template'])")" "('forward', 'custom')" "page kept for switching again"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$SP
rm -f "$T/page.json" "$T/page.out"

echo "[health]"
# The optional health listener (CORVUS_HEALTH_LISTEN, not published): reached from inside
# the container. Liveness answers "ok"; readiness "ready" once the gateway serves the
# deployed configuration; only fixed words, nothing else.
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  hz() { docker exec "$CORVUS_CONTAINER" wget -q -O - "http://127.0.0.1:9200$1" 2>/dev/null; }
  chk "$(hz /healthz)" ok "health listener: /healthz"
  chk "$(hz /readyz)" ready "health listener: /readyz"
  chk "$(hz /metrics; echo "status $?")" "status 1" "health listener: other paths are not served"
else
  echo "  SKIP  health listener (needs CORVUS_CONTAINER)"
fi

echo "[streams]"
# TCP port forwarding: container port 8090 (published by deploy/dev/docker-compose.yml) → demo:80.
for id in $(c $A/api/streams | js "' '.join(str(s['id']) for s in d if s['incoming_port']==8090)"); do c -o /dev/null -X DELETE $A/api/streams/$id; done
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/streams -d '{"incoming_port":9443,"tcp_forwarding":true,"forward_host":"demo","forward_port":80}')" 422 "port used by Corvus (admin) rejected"
# the health listener's port (CORVUS_HEALTH_LISTEN=:9200 in deploy/dev/docker-compose.yml)
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/streams -d '{"incoming_port":9200,"tcp_forwarding":true,"forward_host":"demo","forward_port":80}')" 422 "port used by Corvus (health checks) rejected"
SID=$(c -X POST $A/api/streams -d '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80}' | js "d.get('stream',{}).get('id')")
[ -n "$SID" ] && [ "$SID" != None ] && ok "TCP stream created" || bad "TCP stream not created"
sleep 2
# Stream ports are checked from the Docker host when CORVUS_SSH is set (e.g. "ssh user@host"):
# a NAT in front of the test server may forward only the gateway's HTTP/HTTPS/admin ports.
scurl() { if [ -n "${CORVUS_SSH:-}" ]; then $CORVUS_SSH curl "$@" "http://127.0.0.1:8090/stream-check"; else curl "$@" "http://$H:8090/stream-check"; fi; }
SB=$(scurl -s -m 5 --http1.0)
grep -q '^Hostname:' <<<"$SB" && ok "TCP stream forwards to the demo backend" || bad "no whoami answer through the stream: $SB"
grep -q 'GET /stream-check' <<<"$SB" && ok "stream passes the request through unchanged" || bad "request not passed through: $SB"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/streams -d '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80}')" 422 "second TCP stream on the same port rejected"
c -o /dev/null -X PUT $A/api/streams/$SID -d '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80,"enabled":false}'
sleep 2
chk "$(scurl -s -m 5 -o /dev/null -w '%{http_code}')" 000 "disabled stream closes the port"
c -o /dev/null -X DELETE $A/api/streams/$SID

echo "[stream bans]"
# IP bans on streams (ADR-008 M1): TCP 8090 and UDP 8091 (published by deploy/dev/docker-compose.yml)
# to the demo backend and the socat service (UDP echo on 9000, a TCP server that speaks first on
# 2525, a TCP echo on 2526 that logs each connection). Needs the streams reached directly from
# here: with CORVUS_SSH the stream source address differs from $ip.
if [ -n "${CORVUS_SSH:-}" ]; then
  echo "  SKIP  stream bans (CORVUS_SSH is set: the stream source address is not $ip)"
else
cat > "$T/sb.py" <<'PYEOF'
import socket, ssl, sys, time
def pp(src): return ("PROXY TCP4 %s 192.0.2.254 40000 8090\r\n" % src).encode() if src else b""
def conn(host, port):
    s = socket.create_connection((host, port), timeout=3); s.settimeout(3); return s
def read_all(s, limit=5.0):
    data, end = b"", time.time() + limit
    while time.time() < end:
        try: b = s.recv(65536)
        except OSError: break
        if not b: break
        data += b
    return data
cmd, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
src = sys.argv[4] if len(sys.argv) > 4 else ""
try:
    if cmd == "tcp":       # bytes answered to an HTTP request sent through the stream
        s = conn(host, port)
        try: s.sendall(pp(src) + b"GET /stream-ban HTTP/1.0\r\nHost: stream\r\n\r\n")
        except OSError: pass
        print(len(read_all(s)))
    elif cmd == "banner":  # first line the server sends without any client byte
        print(read_all(conn(host, port), 3).split(b"\n")[0].decode(errors="replace").strip() or "none")
    elif cmd == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
        s.sendto(b"corvus-ping", (host, port))
        try: print(s.recvfrom(2048)[0].decode(errors="replace").strip() or "none")
        except socket.timeout: print("none")
    elif cmd == "tls":     # a certificate is only seen when the handshake succeeds
        raw = conn(host, port)
        if src: raw.sendall(pp(src))
        ctx = ssl.create_default_context(); ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        print("ok" if ctx.wrap_socket(raw, server_hostname="acme1.corvus.test").getpeercert(binary_form=True) else "nocert")
except Exception as e:
    print("fail:" + type(e).__name__)
PYEOF
sp() { $PY "$TN/sb.py" "$1" "$HIP" "$2" "${3:-}"; }
# within SECONDS CMD...: run CMD every half second until it succeeds; prints the seconds it took
within() { local lim=$1 t0; shift; t0=$($PY -c 'import time; print(time.time())')
  for _ in $(seq 1 $((lim * 2 + 2))); do
    if "$@"; then $PY -c "import time; print(round(time.time() - $t0, 1))"; return 0; fi; sleep 0.5
  done; echo "timeout"; return 1; }
closed() { [ "$(sp tcp 8090 "${1:-}")" = 0 ]; }
served() { [ "$(sp tcp 8090 "${1:-}")" -gt 0 ] 2>/dev/null; }
tlsfail() { case "$(sp tls 8090 "${1:-}")" in fail:*) return 0;; esac; return 1; }
tlsok() { [ "$(sp tls 8090 "${1:-}")" = ok ]; }
lt8() { $PY -c "import sys; sys.exit(0 if sys.argv[1] != 'timeout' and float(sys.argv[1]) <= 8 else 1)" "$1"; }
banip() { c -X POST $A/api/bans -d "{\"ip\":\"$1\",\"duration_s\":600,\"reason\":\"itest stream bans\"}" | js "d['id']"; }
sput() { c -o /dev/null -w '%{http_code}' -X PUT "$A/api/streams/$1" -d "$2"; }
for id in $(c $A/api/streams | js "' '.join(str(s['id']) for s in d if s['incoming_port'] in (8090, 8091))"); do c -o /dev/null -X DELETE $A/api/streams/$id; done
MTOK=$(c -X POST $A/api/tokens -d '{"name":"itest-stream-bans","role":"viewer","expires_days":1}' | js "d['token']")
MTID=$(c $A/api/tokens | js "[t['id'] for t in d if t['name']=='itest-stream-bans'][0]")
metric() { curl -sk -H "Authorization: Bearer $MTOK" "$A/metrics" | grep -E "^$1( |\{)" | awk '{print $NF}' | head -1; }
SB=$(c -X POST $A/api/streams -d '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"socat","forward_port":2525}' | js "d['stream']['id']")
chk "$(c $A/api/streams/$SB | js "d['ignore_bans']")" False "new stream applies IP bans"
sleep 2
chk "$(sp banner 8090)" "220 corvus-itest ready" "server-first TCP: banner arrives without client bytes (preread does not wait)"
chk "$(sput $SB '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80}')" 200 "stream to the demo backend"
sleep 2
served && ok "stream forwards before the ban" || bad "stream does not forward before the ban"
SBAN=$(banip "$ip")
d=$(within 8 closed); lt8 "$d" && ok "banned client's TCP connection closed with 0 bytes within 8 s (${d} s)" || bad "banned client still served ($d)"
r=""; for _ in $(seq 1 20); do r=$(metric "corvus_stream_ban_rejects_total\\{stream=\"$SB\"\\}"); [ "${r:-0}" -ge 1 ] 2>/dev/null && break; sleep 2; done
[ "${r:-0}" -ge 1 ] 2>/dev/null && ok "corvus_stream_ban_rejects_total{stream=\"$SB\"} counts the refusal ($r)" || bad "refusal not counted (got '$r')"
chk "$(c $A/api/streams | js "[s['ban_rejects'] > 0 for s in d if s['id']==$SB]")" "[True]" "stream list shows the refused connections"
chk "$(sput $SB '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80,"ignore_bans":true}')" 200 "ignore_bans on"
sleep 2
served && ok "stream with ignore_bans serves the banned client" || bad "ignore_bans: banned client refused"
sput $SB '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80,"ignore_bans":false}' >/dev/null
SU=$(c -X POST $A/api/streams -d '{"incoming_port":8091,"tcp_forwarding":false,"udp_forwarding":true,"forward_host":"socat","forward_port":9000}' | js "d['stream']['id']")
sleep 2
closed && ok "bans apply again after ignore_bans off" || bad "ignore_bans off: banned client served"
chk "$(sp udp 8091)" none "UDP stream: no answer to a banned client"
c -o /dev/null -X DELETE $A/api/bans/$SBAN
d=$(within 8 served); lt8 "$d" && ok "unbanned client served again within 8 s (${d} s)" || bad "unbanned client still refused ($d)"
chk "$(sp udp 8091)" corvus-ping "UDP stream: echo after the unban"
chk "$(metric corvus_stream_bans_snapshot_ok)" 1 "corvus_stream_bans_snapshot_ok"
# PROXY protocol: the address in the header (from a trusted source) is checked
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/settings/network -d "{\"trusted_proxies\":[],\"proxy_protocol\":{\"trusted\":[\"$ip/32\"]}}")" 200 "trusted PROXY protocol source $ip/32"
chk "$(sput $SB '{"incoming_port":8090,"tcp_forwarding":true,"forward_host":"demo","forward_port":80,"proxy_protocol_in":true}')" 200 "stream accepts the PROXY protocol"
PBAN=$(banip 203.0.113.9)
d=$(within 8 closed 203.0.113.9); lt8 "$d" && ok "PROXY protocol: banned header address gets 0 bytes (${d} s)" || bad "PROXY protocol: banned header address served ($d)"
served 203.0.113.10 && ok "PROXY protocol: other header address served" || bad "PROXY protocol: other header address refused"
# TLS terminated by the gateway: the handshake fails before a certificate is sent
TCID=$(c $A/api/certificates | js "([x['id'] for x in d if x.get('status')=='valid' and 'acme1.corvus.test' in x['domains']] or [0])[0]")
if [ "$TCID" != 0 ]; then
  logn() { if [ -n "${CORVUS_SOCAT_CONTAINER:-}" ]; then docker logs "$CORVUS_SOCAT_CONTAINER" 2>&1 | grep -c 'accepting connection from.*:2526'; else echo 0; fi; }
  chk "$(sput $SB "{\"incoming_port\":8090,\"tcp_forwarding\":true,\"forward_host\":\"socat\",\"forward_port\":2526,\"certificate_id\":$TCID,\"proxy_protocol_in\":false}")" 200 "TLS stream with the ACME certificate"
  sleep 2
  tlsok && ok "TLS stream: handshake before the ban" || bad "TLS stream: no handshake before the ban"
  SBAN=$(banip "$ip")
  d=$(within 8 tlsfail); lt8 "$d" && ok "TLS stream: banned client's handshake fails, no certificate (${d} s)" || bad "TLS stream: banned client got a certificate ($d)"
  # once the ban applies, a refused handshake never reaches the upstream
  n0=$(logn); tlsfail; tlsfail; sleep 1
  [ -z "${CORVUS_SOCAT_CONTAINER:-}" ] || chk "$(( $(logn) - n0 ))" 0 "TLS stream: the upstream saw no connection from the banned client"
  c -o /dev/null -X DELETE $A/api/bans/$SBAN
  d=$(within 8 tlsok); lt8 "$d" && ok "TLS stream: handshake again after the unban (${d} s)" || bad "TLS stream: still refused after the unban ($d)"
  chk "$(sput $SB "{\"incoming_port\":8090,\"tcp_forwarding\":true,\"forward_host\":\"socat\",\"forward_port\":2526,\"certificate_id\":$TCID,\"proxy_protocol_in\":true}")" 200 "TLS stream accepting the PROXY protocol"
  sleep 2
  tlsfail 203.0.113.9 && ok "PROXY protocol TLS: banned header address fails the handshake" || bad "PROXY protocol TLS: banned header address got a certificate"
  tlsok 203.0.113.10 && ok "PROXY protocol TLS: other header address completes the handshake" || bad "PROXY protocol TLS: other header address refused"
else
  bad "TLS stream checks need the ACME certificate for acme1.corvus.test (none valid)"
fi
c -o /dev/null -X DELETE $A/api/bans/$PBAN
c -o /dev/null -X DELETE $A/api/streams/$SB
c -o /dev/null -X DELETE $A/api/streams/$SU
c -o /dev/null -X PUT $A/api/settings/network -d '{"trusted_proxies":[]}'
c -o /dev/null -X DELETE "$A/api/tokens/$MTID"
fi

echo "[access queue]"
WR=$(c -X POST $A/api/waitrooms -d '{"name":"itest-queue","capacity":1000,"max_new_per_ip":0}' | js "d['waitroom']['id']")
chk "$(put_host ",\"waitroom_id\":$WR,\"waitroom_path\":\"/\"")" 200 "attach access queue"
WQ=$(mktemp)
r=$(curl -s -D - -o /dev/null -c "$WQ" -b "$WQ" -H 'Accept: application/json' "$G/wq-api" | tr -d '\r')
chk "$(echo "$r" | head -1 | cut -d' ' -f2)" 429 "cookie check for an API request: 429, not a server error"
grep -qi '^retry-after: 1' <<<"$r" && ok "cookie check sends Retry-After" || bad "cookie check without Retry-After"
chk "$(code -c "$WQ" -b "$WQ" -H 'Accept: application/json' "$G/wq-api")" 200 "with the queue cookie: admitted"
chk "$(code -H 'Accept: text/html' "$G/wq-page")" 302 "cookie check for a page: redirect to itself"
sleep 2
chk "$(c "$A/api/traffic/logs?range=1h&limit=50&q=/wq-api" | js "(429,'cookie-check') in [(l['status'],l.get('wr')) for l in d['items'] if l['path']=='/wq-api']")" True "cookie check logged as 429 cookie-check"
chk "$(c "$A/api/traffic/events?range=1h" | js "any(e['kind'] in ('rate_limited','server_error') and e['path']=='/wq-api' for e in d)")" False "cookie check is neither a rate limit nor a server error event"
put_host ',"waitroom_id":null' >/dev/null
c -o /dev/null -X DELETE $A/api/waitrooms/$WR
rm -f "$WQ"

echo "[access queue at capacity]"
# The checks above pass just as well when the queue does not work: a queue whose store is
# unreachable, or cannot run the queue script, lets everyone in (fail-open). These do not:
# with one place, the second visitor has to wait. (Images 1.10.12 to 1.12.0: the built-in
# Valkey had no Lua engine and every queue failed open; upgrade-test.sh checks that store,
# this stack uses an external one.)
WRC=$(c -X POST $A/api/waitrooms -d '{"name":"itest-queue-cap","capacity":1,"max_new_per_ip":0}' | js "d['waitroom']['id']")
chk "$(put_host ",\"waitroom_id\":$WRC,\"waitroom_path\":\"/\"")" 200 "attach an access queue with one place"
# visit JAR PATH: one API request of a visitor (its cookies in JAR); the answer in $T/qbody
visit() { curl -s -o "$TN/qbody" -w '%{http_code}' -c "$TN/$1" -b "$TN/$1" -H 'Accept: application/json' "$G/$2"; }
visit qa cap-a >/dev/null   # cookie check
chk "$(visit qa cap-a)" 200 "first visitor: admitted"
visit qb cap-b >/dev/null
chk "$(visit qb cap-b)" 429 "second visitor at capacity: not let in"
chk "$(js "(d['status'], d['rank'], d['waiting'])" < "$T/qbody")" "('waiting', 1, 1)" "second visitor: waiting, first in line"
r=$(curl -s -D - -o /dev/null -c "$TN/qb" -b "$TN/qb" -H 'Accept: text/html' "$G/cap-b" | tr -d '\r')
chk "$(echo "$r" | head -1 | cut -d' ' -f2)" 302 "second visitor's page request: redirected"
grep -i '^location: /__corvus/wait/itest-queue-cap?' <<<"$r" >/dev/null && ok "redirect goes to the waiting page" || bad "redirect is not to the waiting page: $(grep -i '^location' <<<"$r")"
chk "$(code -c "$TN/qb" -b "$TN/qb" -H 'Accept: text/html' "$G/__corvus/wait/itest-queue-cap?r=%2Fcap-b")" 200 "waiting page served"
chk "$(curl -s -c "$TN/qb" -b "$TN/qb" "$G/__corvus/wr/itest-queue-cap/status" | js "(d['status'], d['rank'], d['active'], d['capacity'])")" "('waiting', 1, 1, 1)" "waiting page status: position 1, the place is taken"
visit qc cap-c >/dev/null
visit qc cap-c >/dev/null
# (who joins in the first seconds after the line forms is put in a random order: 1 or 2)
chk "$(js "(d['status'], d['rank'] in (1, 2), d['waiting'])" < "$T/qbody")" "('waiting', True, 2)" "third visitor: waits as well, two in line"
chk "$(visit qa cap-a)" 200 "the admitted visitor still passes"
chk "$(visit qb cap-b)" 429 "the waiting visitor still waits"
OV=$(c $A/api/overview)
chk "$(echo "$OV" | js "[(r['available'], r['active'], r['waiting']) for r in d['rooms'] if r['name']=='itest-queue-cap']")" "[(True, 1, 2)]" "console numbers: 1 inside, 2 waiting"
chk "$(echo "$OV" | js "(d['redis'], d['redis_scripting'], d.get('redis_error'))")" "(True, True, None)" "the queue store is reachable and runs scripts"
sleep 2
chk "$(c "$A/api/traffic/logs?range=1h&limit=100&q=/cap-" | js "sorted({l.get('wr') for l in d['items'] if str(l.get('wr','')).startswith('fail')})")" "[]" "no request decided by the failure policy"
chk "$(c "$A/api/traffic/logs?range=1h&limit=100&q=/cap-" | js "{'admit','queue','wait'} <= {l.get('wr') for l in d['items']}")" True "admission, queueing and waiting logged"
put_host ',"waitroom_id":null' >/dev/null
c -o /dev/null -X DELETE $A/api/waitrooms/$WRC
rm -f "$T/qa" "$T/qb" "$T/qc" "$T/qbody"

echo "[security exceptions]"
# exc NAME SKIPS MATCH [EXTRA]: create an exception on the test host and print its id
exc() { c -X POST $A/api/security-exceptions -d "{\"name\":\"$1\",\"reason\":\"itest\",\"host_ids\":[$HOST1],\"skips\":$2,\"match\":{\"groups\":[[$3]]}${4:-}}" | js "d['exception']['id']"; }
under() { echo "{\"field\":\"http.path_normalized\",\"operator\":\"under\",\"value\":[\"$1\"]}"; }
put_host ',"block_exploits":true' >/dev/null
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-exceptions -d "{\"name\":\"itest-x\",\"host_ids\":[$HOST1],\"skips\":[\"exploits:sqli\"],\"match\":{\"groups\":[[$(under /x)]]}}")" 422 "exception without a reason rejected"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-exceptions -d "{\"name\":\"itest-x\",\"reason\":\"r\",\"host_ids\":[$HOST1],\"skips\":[\"body:regex-error\"],\"match\":{\"groups\":[[$(under /x)]]}}")" 422 "evasion result not skippable"
chk "$(c -X POST $A/api/security-exceptions -d "{\"name\":\"itest-x\",\"reason\":\"r\",\"host_ids\":[$HOST1],\"skips\":[\"waitroom\"],\"match\":{\"groups\":[[$(under /x)]]}}" | js "[f['message'] for f in d['fields'] if f['code']=='confirm_required']")" "['capacity_hole']" "access queue skip needs confirming"
EX1=$(exc itest-search '["exploits:sqli"]' "$(under /itest-search)")
sleep 2
chk "$(code "$G/itest-search?q=union%20select%201")" 200 "exception: SQL pattern on /itest-search passes"
chk "$(code "$G/itest-other?q=union%20select%201")" 403 "same query elsewhere still refused"
chk "$(code "$G/itest-search?q=%3Cscript%3Ealert(1)")" 403 "another category on the same path still refused"
chk "$(code "$G/itest-search%2f..%2fadmin?q=union%20select%201")" 403 "path hiding separators: exception not applied"
sleep 2
chk "$(c "$A/api/traffic/logs?limit=50&q=/itest-search" | js "[l.get('exc') for l in d['items'] if l['status']==200][:1]")" "[':$EX1>exploits:sqli']" "request log names the exception used"
# hits (ADR-010 M2): counted from that log field; a request the exception changed nothing for is not a hit
chk "$(c $A/api/security-exceptions | js "[x['hits_24h'] for x in d if x['id']==$EX1]")" "[1]" "exception hits: the request it let through is counted, the refused ones are not"
code "$G/itest-search?q=union%20select%202" >/dev/null
code "$G/itest-search?q=union%20select%203" >/dev/null
code "$G/itest-search?q=hello" >/dev/null
sleep 2
chk "$(c $A/api/security-exceptions | js "[(x['hits_24h'], x['last_hit_at'] is not None, x['stale']) for x in d if x['id']==$EX1]")" "[(3, True, False)]" "exception hits: hits_24h rises with matching requests only"
chk "$(c $A/api/security-exceptions/$EX1/hits | js "(d['counted'], d['hits_24h'], d['hits_7d'], len(d['hours']), sum(h['n'] for h in d['hours'][-2:]), d['since'] is not None)")" "(True, 3, 3, 168, 3, True)" "exception hits: hourly series of the last 7 days"
# reference on the block page finds the logged request
RID=$(curl -s "$G/itest-other?q=union%20select%202" | sed -n 's/.*Request ID<\/dt><dd>\([0-9a-f]\{32\}\)<.*/\1/p')
sleep 2
chk "$(c "$A/api/traffic/logs/ref/$RID?t=$(date +%s)" | js "(d['item']['rid'], d['item']['path'], d['item']['status'])")" "('$RID', '/itest-other', 403)" "block page reference finds the request"
chk "$(c "$A/api/traffic/logs?q=$RID" | js "len(d['items'])")" 1 "searching the reference shows that request only"
# under attack: /itest-api skips the challenge
EX2=$(exc itest-api '["challenge"]' "$(under /itest-api)" ',"confirm":["capacity_hole"]')
put_host ',"block_exploits":true,"under_attack":"on","under_attack_config":{"mode":"cookie"}' >/dev/null
sleep 2
chk "$(code "$G/itest-api/v1")" 200 "under attack: exception skips the challenge on /itest-api"
chk "$(code "${NAV[@]}" "$G/itest-page")" 403 "under attack: other paths challenged"
J403=$(curl -s -H 'Accept: application/json' "$G/itest-page")
chk "$(echo "$J403" | js "len(d.get('request_id',''))")" 32 "JSON challenge answer carries request_id"
put_host ',"block_exploits":true,"under_attack":"off"' >/dev/null
# access queue: a webhook from an allowed address skips it, another address queues
WR2=$(c -X POST $A/api/waitrooms -d '{"name":"itest-queue-x","capacity":1000,"max_new_per_ip":0}' | js "d['waitroom']['id']")
put_host ",\"block_exploits\":true,\"waitroom_id\":$WR2,\"waitroom_path\":\"/\"" >/dev/null
EX3=$(exc itest-hook '["waitroom"]' "$(under /itest-hook),{\"field\":\"ip.src\",\"operator\":\"in\",\"value\":[\"$ip\"]}" ',"confirm":["capacity_hole"]')
sleep 2
chk "$(code -H 'Accept: application/json' "$G/itest-hook/pay")" 200 "webhook from the allowed address skips the access queue"
chk "$(code -H 'Accept: application/json' "$G/itest-nohook")" 429 "other paths still go through the queue"
c -o /dev/null -X PUT $A/api/security-exceptions/$EX3 -d "{\"name\":\"itest-hook\",\"reason\":\"itest\",\"host_ids\":[$HOST1],\"skips\":[\"waitroom\"],\"match\":{\"groups\":[[$(under /itest-hook),{\"field\":\"ip.src\",\"operator\":\"in\",\"value\":[\"192.0.2.1\"]}]]},\"confirm\":[\"capacity_hole\"]}"
sleep 2
chk "$(code -H 'Accept: application/json' "$G/itest-hook/pay")" 429 "webhook path from another address queues"
sleep 2
chk "$(c "$A/api/traffic/logs?limit=50&q=/itest-hook/pay" | js "sorted({l.get('wr') for l in d['items']})")" "['cookie-check', 'exempt']" "queue decision logged as exempt"
put_host ',"block_exploits":true,"waitroom_id":null' >/dev/null
c -o /dev/null -X DELETE $A/api/waitrooms/$WR2
# autoban: refusals on a path with an autoban exception do not ban
BBX=$(rule "$(cond itest-bb-block block '' '{"field":"http.path","operator":"starts_with","value":["/itest-nb"]}')")
EX4=$(exc itest-nb '["autoban"]' "$(under /itest-nb)")
# the refusals of the sections above are still inside the 60 s window: a ban lifted now
# makes only what this client does next count (autoban.Evaluate)
BLB=$(c -X POST $A/api/bans -d "{\"ip\":\"$ip\",\"duration_s\":600,\"reason\":\"itest\"}" | js "d['id']")
c -o /dev/null -X DELETE $A/api/bans/$BLB
c -o /dev/null -X PUT $A/api/settings/autoban -d '{"enabled":true,"threshold":3,"window_s":60,"duration_s":120,"include_scans":false,"scan_threshold":200,"exempt":[],"bad_behaviour":true,"bad_behaviour_codes":[403],"bad_behaviour_threshold":3,"bad_behaviour_window_s":60}'
sleep 11
for i in 1 2 3 4 5 6; do code "$G/itest-nb/x$i?q=union%20select" >/dev/null; done
sleep 6
chk "$(code "$G/itest-after-nb")" 200 "refusals with an autoban exception create no ban"
chk "$(c $A/api/bans | js "[b['source'] for b in d if b['ip']=='$ip']")" "[]" "no automatic ban listed"
c -o /dev/null -X PUT $A/api/settings/autoban -d '{"enabled":false,"threshold":20,"window_s":600,"duration_s":900,"include_scans":false,"scan_threshold":200,"exempt":[],"bad_behaviour":false}'
for id in $(c $A/api/bans | js "' '.join(str(b['id']) for b in d if b['ip']=='$ip')"); do c -o /dev/null -X DELETE $A/api/bans/$id; done
c -o /dev/null -X DELETE $A/api/security-rules/$BBX
# expiry: the gateway stops applying an expired exception on its own (corvus-control
# redeploys too, within 30 s; checked right after the expiry, before that can happen)
EXP=$(date -u -d "@$(( $(date +%s) + 25 ))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || $PY -c 'import datetime,sys; print((datetime.datetime.utcnow()+datetime.timedelta(seconds=25)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
EX5=$(exc itest-exp '["exploits:sqli"]' "$(under /itest-exp)" ",\"expires_at\":\"$EXP\"")
sleep 3
chk "$(code "$G/itest-exp?q=union%20select%201")" 200 "exception applies before its expiry"
sleep 24
chk "$(code "$G/itest-exp?q=union%20select%201")" 403 "expired exception no longer applies"
# error_page: the skip state survives the internal redirect to the error page
EH2=$(c -X POST $A/api/proxy-hosts -d '{"domains":["excerr.corvus.test"],"forward_scheme":"http","forward_host":"demo","forward_port":1,"block_exploits":true}' | js "d.get('id') or d.get('proxy_host',{}).get('id')")
EX6=$(c -X POST $A/api/security-exceptions -d "{\"name\":\"itest-err\",\"reason\":\"itest\",\"host_ids\":[$EH2],\"skips\":[\"exploits:sqli\",\"autoban\"],\"match\":{\"groups\":[[$(under /)]]}}" | js "d['exception']['id']")
sleep 2
chk "$(code -H 'Host: excerr.corvus.test' "$G/e?q=union%20select%201")" 502 "skipped detection reaches the backend (502 error page)"
sleep 2
chk "$(c "$A/api/traffic/logs?limit=20&q=/e" | js "[ (l['status'], (l.get('exc') or '').split(':')[0]) for l in d['items'] if l['host']=='excerr.corvus.test'][:1]")" "[(502, 'a')]" "exceptions field kept across the error page"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$EH2
for id in $EX1 $EX2 $EX3 $EX4 $EX5 $EX6; do c -o /dev/null -X DELETE $A/api/security-exceptions/$id; done
chk "$(c -o /dev/null -w '%{http_code}' $A/api/security-exceptions/$EX1/hits)" 404 "exception hits: gone with the deleted exception"

echo "[explain, suggest, preview]"
# a refused request → its reference → the deciding check → a suggested exception → its
# impact over the stored request log → saved → the same request passes (ADR-010 M2)
RID2=$(curl -s "$G/itest-sg/42/find?q=union%20select%201" | sed -n 's/.*Request ID<\/dt><dd>\([0-9a-f]\{32\}\)<.*/\1/p')
chk "${#RID2}" 32 "refused request: block page shows the reference"
sleep 3
chk "$(c "$A/api/traffic/logs/ref/$RID2?t=$(date +%s)" | js "(d['item']['status'], d['item'].get('why'))")" "(403, 'exploits:sqli')" "request log records the deciding check"
SG=$(c -X POST $A/api/security-exceptions/suggest -d "{\"rid\":\"$RID2\",\"t\":$(date +%s)}")
chk "$(echo "$SG" | js "(d['input']['skips'], d['input']['host_ids'], d['input']['scope'], [(x['field'], x['operator'], x['value']) for x in d['input']['match']['groups'][0]])")" \
  "(['exploits:sqli'], [$HOST1], 'hosts', [('http.path_normalized', 'eq', ['/itest-sg/42/find']), ('http.method', 'in', ['GET'])])" "suggestion: one detection, exact path, method, one host"
chk "$(echo "$SG" | js "(d['suggestion']['pattern'], d['suggestion']['category'], d['input']['origin'])")" \
  "('^/itest-sg/[^/]+/find\$', 'cat:sqli', {'kind': 'suggest', 'ref': '$RID2'})" "suggestion: id-like segment pattern, category, origin"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-exceptions/suggest -d '{"rid":"../../etc/passwd","t":1}')" 400 "suggest: malformed reference rejected"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-exceptions/suggest -d "{\"rid\":\"ffffffffffffffffffffffffffffffff\",\"t\":$(date +%s)}")" 404 "suggest: unknown reference"
PV=$(echo "$SG" | js "__import__('json').dumps(d['input'])")
P=$(c -X POST $A/api/security-exceptions/preview -d "$PV")
chk "$(echo "$P" | js "(d['preview']['skipped'] >= 1, d['preview']['clients'], '$RID2' in [x.get('rid') for x in d['preview']['samples']], d['preview'].get('truncated'))")" "(True, 1, True, None)" "impact preview finds the refused request in the stored log"
BADPV=$(echo "$SG" | js "__import__('json').dumps(dict(d['input'], match={'groups':[[{'field':'http.body','operator':'contains','value':['x']}]]}))")
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/security-exceptions/preview -d "$BADPV")" 422 "impact preview validates like create (http.body refused)"
NEW=$(echo "$SG" | js "__import__('json').dumps(dict(d['input'], name='itest-sg', reason='itest: search form'))")
EXS=$(c -X POST $A/api/security-exceptions -d "$NEW" | js "d['exception']['id']")
sleep 2
chk "$(code "$G/itest-sg/42/find?q=union%20select%201")" 200 "suggested exception: the refused request now passes"
chk "$(code "$G/itest-sg/42/find?q=%3Cscript%3Ealert(1)")" 403 "another category on the same path still refused"
chk "$(code "$G/itest-sg/43/find?q=union%20select%201")" 403 "another path (exact match) still refused"
chk "$(code -X POST "$G/itest-sg/42/find?q=union%20select%201")" 403 "another method still refused"
sleep 3
chk "$(c "$A/api/traffic/logs?limit=50&q=/itest-sg/42/find" | js "[(l.get('exc'), l.get('why')) for l in d['items'] if l['status']==200][:1]")" "[(':$EXS>exploits:sqli', None)]" "the passing request names the exception and has no deciding check"
c -o /dev/null -X DELETE $A/api/security-exceptions/$EXS
# a path the request log cuts (200 bytes) gets no suggestion: the exact path would never match
LONGP="/itest-sg/$(printf 'a%.0s' $(seq 1 230))"
RID3=$(curl -s "$G$LONGP?q=union%20select%201" | sed -n 's/.*Request ID<\/dt><dd>\([0-9a-f]\{32\}\)<.*/\1/p')
sleep 3
chk "$(c -X POST $A/api/security-exceptions/suggest -d "{\"rid\":\"$RID3\",\"t\":$(date +%s)}" | js "(d.get('error'), d.get('reason'))")" "('not_suggestable', 'path')" "suggest: a path cut in the log is not suggested"
# attack patterns logged only: the record says Corvus did not decide (why "-"), so a 403
# from the backend is never put down to the attack pattern
chk "$(put_host ',"block_exploits":false')" 200 "attack patterns logged only"
chk "$(code "$G/itest-sg/44/find?q=union%20select%201")" 200 "logged-only attack pattern passes"
sleep 3
chk "$(c "$A/api/traffic/logs?limit=50&q=/itest-sg/44/find" | js "[(l.get('exploit'), l.get('why')) for l in d['items']][:1]")" "[('sqli', '-')]" "logged-only attack pattern: why says Corvus did not refuse"
put_host ',"block_exploits":true' >/dev/null

echo "[ipv6]"
# IPv4 keeps working whatever CORVUS_IPV6 decided; IPv6 is checked only when the server
# has an IPv6 address reachable from here (CORVUS_HOST6, e.g. 2001:db8::10).
chk "$(code "$G/__corvus/healthz" -H 'Host: unknown.corvus.test')" 200 "IPv4 listener serves"
chk "$(code -H "Host: $H" "$G/")" 200 "proxy host serves over IPv4"
if [ -n "${CORVUS_HOST6:-}" ]; then
  chk "$(code -g -H "Host: $H" "http://[$CORVUS_HOST6]:8081/")" 200 "proxy host serves over IPv6"
  chk "$(code -g "http://[$CORVUS_HOST6]:8081/__corvus/healthz")" 200 "default server listens on IPv6"
else
  ok "ipv6 not available (set CORVUS_HOST6 to test IPv6 listeners)"
fi
echo "[upload limits and gzip]"
LIMJ='{"domains":["limits.corvus.test"],"forward_scheme":"http","forward_host":"demo","forward_port":80,"max_upload_mb":1,"upstream_timeout_s":30'
LH=$(c -X POST $A/api/proxy-hosts -d "$LIMJ}" | js "d.get('id') or d.get('proxy_host',{}).get('id')")
chk "$(c $A/api/proxy-hosts/$LH | js "(d.get('max_upload_mb'),d.get('upstream_timeout_s'),d.get('gzip'))")" "(1, 30, True)" "host stores upload size, timeout and gzip (default on)"
sleep 2
UP=$T/upload.bin
head -c 2097152 /dev/zero > "$UP"
chk "$(code -H 'Host: limits.corvus.test' -H 'Content-Type: application/octet-stream' --data-binary "@$TN/upload.bin" "$G/upload")" 413 "2 MB upload to a 1 MB host: 413"
head -c 524288 /dev/zero > "$UP"
chk "$(code -H 'Host: limits.corvus.test' -H 'Content-Type: application/octet-stream' --data-binary "@$TN/upload.bin" "$G/upload")" 200 "512 KB upload accepted"
rm -f "$UP"
# whoami echoes the request headers as text/plain: a padded header makes the answer > 1 KB.
PAD=$(head -c 3000 /dev/zero | tr '\0' a)
ce() { curl -s -o /dev/null -D - -H 'Host: limits.corvus.test' -H 'Accept-Encoding: gzip' -H "X-Pad: $PAD" "$G/gz" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-encoding"{print $2}'; }
chk "$(ce)" gzip "text response compressed"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$LH -d "$LIMJ,\"gzip\":false}")" 200 "turn gzip off"
sleep 2
chk "$(ce)" "" "gzip off: response not compressed"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$LH
echo "[HTTP/3 and compression]"
# Compression: whoami echoes the request headers as text/plain; a padded header makes the
# answer larger than the 1 KB minimum.
# The dev stack offers all three (CORVUS_COMPRESSION, docker-compose.yml); the default is gzip.
chk "$(c "$A/api/settings/network" | js "d['compression']")" "['gzip', 'br', 'zstd']" "gateway offers gzip, Brotli and Zstandard (CORVUS_COMPRESSION)"
# /nogz: a custom location whose advanced config turns gzip off (no Brotli or Zstandard
# there either); /nested: a nested "gzip off;" in the host's advanced config (Brotli and
# Zstandard off for the whole host, gzip stays where it was not turned off)
CPJ='{"domains":["compress.corvus.test"],"forward_scheme":"http","forward_host":"demo","forward_port":80,"locations":[{"path":"/nogz","forward_host":"demo","forward_port":80,"advanced_config":"gzip off;"}]'
CPH=$(c -X POST $A/api/proxy-hosts -d "$CPJ}" | js "d['proxy_host']['id']")
# (/quiet goes back through the gateway to compress.corvus.test, asking for no encoding)
NGC='location /quiet {
    gzip off;
    proxy_set_header Host compress.corvus.test;
    proxy_set_header Accept-Encoding "";
    proxy_pass http://127.0.0.1:80;
}'
NGH=$($PY -c 'import json,sys; print(json.dumps({"domains":["nested-gz.corvus.test"],"forward_host":"demo","forward_port":80,"advanced_config":sys.argv[1]}))' "$NGC" | c -X POST $A/api/proxy-hosts -d @- | js "d['proxy_host']['id']")
sleep 2
PAD=$(head -c 3000 /dev/zero | tr '\0' a)
enc() { curl -s -o /dev/null -D - -H 'Host: compress.corvus.test' -H "Accept-Encoding: $1" -H "X-Pad: $PAD" "$G/cz" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-encoding"{print $2}'; }
chk "$(enc br)" br "Accept-Encoding br: Brotli"
chk "$(enc zstd)" zstd "Accept-Encoding zstd: Zstandard"
chk "$(enc gzip)" gzip "Accept-Encoding gzip: gzip as before"
chk "$(enc 'gzip, deflate, br, zstd')" zstd "a browser accepting all three gets zstd (the gateway's preference)"
chk "$(enc 'gzip, deflate, br')" br "without zstd: Brotli before gzip"
chk "$(enc identity)" "" "identity: not compressed"
encp() { curl -s -o /dev/null -D - -H "Host: $1" -H "Accept-Encoding: gzip, deflate, br, zstd" -H "X-Pad: $PAD" "$G$2" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-encoding"{print $2}'; }
chk "$(encp compress.corvus.test /nogz/x)" "" "custom location with gzip off: neither gzip, Brotli nor Zstandard"
chk "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: nested-gz.corvus.test' "$G/quiet")" 200 "nested location answers"
chk "$(encp nested-gz.corvus.test /quiet)" "" "nested location with gzip off in the advanced config: not compressed"
chk "$(encp nested-gz.corvus.test /other)" gzip "nested gzip off: the rest of that host gets gzip, no Brotli or Zstandard"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$NGH
chk "$(curl -s -o /dev/null -D - -H 'Host: compress.corvus.test' -H 'Accept-Encoding: br' "$G/small" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-encoding"{print $2}')" "" "response under 1 KB not compressed"
grep -qi '^vary: accept-encoding' <<<"$(curl -s -o /dev/null -D - -H 'Host: compress.corvus.test' -H 'Accept-Encoding: br' -H "X-Pad: $PAD" "$G/cz" | tr -d '\r')" && ok "Brotli response has Vary: Accept-Encoding" || bad "no Vary: Accept-Encoding on a Brotli response"
curl -s -o "$T/cz.br" -H 'Host: compress.corvus.test' -H 'Accept-Encoding: br' -H "X-Pad: $PAD" "$G/cz"
curl -s -o "$T/cz.zst" -H 'Host: compress.corvus.test' -H 'Accept-Encoding: zstd' -H "X-Pad: $PAD" "$G/cz"
[ "$(wc -c < "$T/cz.br")" -lt 1000 ] && [ "$(wc -c < "$T/cz.zst")" -lt 1000 ] && ok "compressed bodies are smaller ($(wc -c < "$T/cz.br") B br, $(wc -c < "$T/cz.zst") B zstd)" || bad "compressed bodies are not smaller"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$CPH -d "$CPJ,\"gzip\":false}")" 200 "compression off for the host"
sleep 2
chk "$(enc 'gzip, deflate, br, zstd')" "" "compression off: neither gzip, Brotli nor Zstandard"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$CPH

if [ -z "${CORVUS_H3_IMAGE:-}" ]; then
  echo "  SKIP  HTTP/3 checks: no HTTP/3 client image (CORVUS_H3_IMAGE, set by ci-itest.sh)"
elif ! grep -q 'ngtcp2' <<<"$(docker run --rm "$CORVUS_H3_IMAGE" curl -V 2>&1)"; then
  # curl's other QUIC backend (OpenSSL's, as in Debian trixie's curl 8.14) leaves a request
  # unanswered now and then, which reads like a gateway fault: see the note below.
  bad "HTTP/3 checks not run: the curl in $CORVUS_H3_IMAGE is not built with ngtcp2 (curl -V does not name it) or the image cannot be run; ci-itest.sh builds a client that is"
else
# HTTP/3 client: curl with HTTP/3 (ngtcp2) in its own container on the host's network; UDP
# 443 of the gateway is published on 8443. Every request is a new QUIC connection.
#
# Reading a failure here. No check is repeated when it fails, and a failed one says how
# curl ended, "got 000, want 200; curl exit 28 after 10.0s":
#   - exit 28 after the whole --max-time (10 s): the request was never answered. With the
#     client used until #1122 was found (curl 8.14 on OpenSSL's QUIC) that was the client's
#     own fault, about 1 request in 100 to 1000; with ngtcp2 it was not seen, so look at the
#     gateway.
#   - exit 7 or 56 within about a second, right after a configuration change:
#     https://github.com/corvus-gateway/corvus/issues/1122. A worker of the previous
#     configuration read the packet and refused the new connection. Such a worker leaves
#     the QUIC socket when it starts shutting down (corvus/h3reload.lua): at once when it
#     is answering no HTTP/3 request and logged none in the last 2 seconds, else 2 seconds
#     after the last one (longer after a request that took longer, up to 10 seconds). So
#     the checks here wait 3 seconds after a change ($H3W) before the next HTTP/3 request;
#     "across two configuration changes" below checks the rest.
#   - where 000 is what the check wants (HTTP/3 off, unknown name), curl's exit is not looked at.
# Every curl here has --max-time, so a request without an answer cannot hold the run.
H3W=3   # seconds from a configuration change to the next HTTP/3 request (see above)
H3X=' %{exitcode} %{time_total}'   # appended to each --write-out: how curl ended, for h3verdict
h3() { docker run --rm --network host "$CORVUS_H3_IMAGE" curl --http3-only -sk --max-time 10 --resolve "h3.corvus.test:8443:$HIP" --resolve "nope.corvus.test:8443:$HIP" "$@"; }
# h3verdict WANT DESCRIPTION "RESULT EXIT SECONDS": RESULT is what the check compares (the
# status code, or more than one word); the last two words are curl's exit code and total time.
h3verdict() {
  local got=${3% * *} rest=${3#"${3% * *}"} ex secs
  read -r ex secs <<<"$rest"
  if [ -z "$3" ]; then bad "$2 (the client container printed nothing, want $1)"
  elif [ "$got" = "$1" ]; then ok "$2 ($got)"
  else bad "$2 (got $got, want $1; curl exit ${ex:-?} after $(LC_ALL=C printf '%.1f' "${secs:-0}" 2>/dev/null)s)"; fi
}
# h3chk WANT DESCRIPTION CURL-ARGUMENTS...: one request, its status code compared.
h3chk() { local want=$1 desc=$2; shift 2; h3verdict "$want" "$desc" "$(h3 -o /dev/null -w "%{http_code}$H3X" "$@")"; }
# Checks on response headers: fetched with -D - and -w "$H3HOW", which adds a last line
# saying how curl ended. h3hchk GOT WANT DESCRIPTION HEADERS is chk with that in the FAIL line.
H3HOW='curl-ended: exit %{exitcode} after %{time_total}s\n'
h3how() { awk -F': ' '$1=="curl-ended"{print "curl " $2}' <<<"$1"; }
h3hchk() { if [ "$1" = "$2" ]; then ok "$3 ($1)"; else bad "$3 (got ${1:-nothing}, want $2; $(h3how "$4"))"; fi; }
# h3sh runs a shell in the client container (several requests, a cookie jar), with two
# functions: h3c is curl with the same options as h3, and h3cc prints the status code of
# one request, followed by how curl ended when there was none: 000(curl exit 28 after 10.0s).
H3PRE='h3c() { curl --http3-only -sk --max-time 10 --resolve "h3.corvus.test:8443:$HIP" "$@"; }
h3cc() { r=$(h3c -o /dev/null -w "%{http_code} %{exitcode} %{time_total}" "$@"); set -- $r
  if [ "${1:-000}" = 000 ]; then printf "000(curl exit %s after %.1fs)" "${2:-?}" "${3:-0}"; else printf %s "$1"; fi; }
'
h3sh() { docker run --rm --network host -e HIP="$HIP" -e PAD="$PAD" "$CORVUS_H3_IMAGE" sh -c "$H3PRE$1"; }
H3U=https://h3.corvus.test:8443
CID3=$(c -X POST $A/api/certificates/acme -d '{"domains":["h3.corvus.test","tcp3.corvus.test"],"email":"ops@corvus.test","challenge":"http-01"}' | js "d['id']")
st=pending; for i in $(seq 1 40); do st=$(c $A/api/certificates | js "[x['status'] for x in d if x['id']==$CID3][0]"); [ "$st" != pending ] && break; sleep 2; done
chk "$st" valid "certificate for the HTTP/3 hosts issued"
H3J='{"domains":["h3.corvus.test"],"forward_host":"demo","forward_port":80,"block_exploits":true,"body_inspection":"block","certificate_id":'$CID3
R=$(c -X POST $A/api/proxy-hosts -d "$H3J}")
H3H=$(echo "$R" | js "d['proxy_host']['id']")
chk "$(echo "$R" | js "d['proxy_host']['http3']")" False "a new host has HTTP/3 off"
T3H=$(c -X POST $A/api/proxy-hosts -d '{"domains":["tcp3.corvus.test"],"forward_host":"demo","forward_port":80,"certificate_id":'$CID3'}' | js "d['proxy_host']['id']")
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/proxy-hosts -d '{"domains":["noh3.corvus.test"],"forward_host":"demo","forward_port":80,"http3":true}')" 422 "HTTP/3 without a certificate refused"
sleep 2
h3chk 000 "HTTP/3 off: no QUIC answer" "$H3U/"
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  chk "$(docker exec "$CORVUS_CONTAINER" grep -c quic /data/nginx/current/nginx.conf)" 0 "no host with HTTP/3: nothing QUIC in nginx.conf"
fi
h3put() { c -o /dev/null -w '%{http_code}' -X PUT $A/api/proxy-hosts/$H3H -d "$H3J$1}"; }
chk "$(h3put ',"http3":true')" 200 "HTTP/3 on for h3.corvus.test"
sleep $H3W
h3verdict "200 3" "HTTP/3 request answered over HTTP/3" "$(h3 -o /dev/null -w "%{http_code} %{http_version}$H3X" "$H3U/")"
ALT=$(curl -sk -o /dev/null -D - --resolve "h3.corvus.test:8443:$HIP" "https://h3.corvus.test:8443/" | tr -d '\r' | awk -F': ' 'tolower($1)=="alt-svc"{print $2}')
chk "$ALT" 'h3=":8443"; ma=86400' "Alt-Svc over TCP names the published UDP port"
chk "$(curl -sk -o /dev/null -D - --resolve "tcp3.corvus.test:8443:$HIP" "https://tcp3.corvus.test:8443/" | tr -d '\r' | grep -ci '^alt-svc')" 0 "no Alt-Svc for a host with HTTP/3 off"
chk "$(curl -s -o /dev/null -D - -H 'Host: h3.corvus.test' "$G/" | tr -d '\r' | grep -ci '^alt-svc')" 0 "no Alt-Svc on plain HTTP"
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  # nginx allows reuseport on one listen per address: one for IPv4 and, when the gateway
  # listens on IPv6 (CORVUS_IPV6), one for [::].
  RP=$(docker exec "$CORVUS_CONTAINER" sh -c 'f="/data/nginx/current/nginx.conf /data/nginx/current/hosts/*.conf"; v6=0; grep -q "listen \[::\]:443 ssl default_server" /data/nginx/current/nginx.conf && v6=1; echo "$(cat $f | grep -c "listen 443 quic reuseport") $(cat $f | grep -c "listen \[::\]:443 quic reuseport") $v6"')
  chk "${RP% *}" "1 ${RP##* }" "exactly one quic listen with reuseport per address (IPv4, IPv6 when on)"
fi
h3chk 421 "a host without HTTP/3 on a shared certificate: 421 over HTTP/3 (coalescing)" -H 'Host: tcp3.corvus.test' "$H3U/"
h3chk 000 "unknown name: QUIC handshake refused" "https://nope.corvus.test:8443/"
# the gateway's checks, over HTTP/3
h3chk 403 "HTTP/3: attack pattern in the query blocked" "$H3U/?q=1%20union%20select%201"
h3chk 403 "HTTP/3: request body inspected and blocked" -X POST -H 'Content-Type: application/json' --data-binary '{"user":{"__proto__":{"isAdmin":true}}}' "$H3U/api"
h3chk 200 "HTTP/3: a clean body passes" -X POST -H 'Content-Type: application/json' --data-binary '{"name":"ok"}' "$H3U/api"
H3R=$(rule "$(cond itest-h3-rule block '' '{"field":"http.path","operator":"starts_with","value":["/itest-h3-blocked"]}')")
sleep "$H3W"   # a rule is a configuration change too
h3chk 403 "HTTP/3: security rule applied" "$H3U/itest-h3-blocked/x"
c -o /dev/null -X DELETE $A/api/security-rules/$H3R
sleep "$H3W"
H3L=$(h3 -o /dev/null -w "%{http_code}$H3X" "$H3U/itest-h3-logged")
sleep 3
IP3=$(c "$A/api/traffic/logs?q=/itest-h3-logged&limit=1" | js "d['items'][0]['ip'] if d['items'] else ''")
[ -n "$IP3" ] && ok "HTTP/3 request in the access log (client $IP3)" || bad "HTTP/3 request not in the access log (the request: status, curl exit, seconds = ${H3L:-nothing})"
if [ -n "$IP3" ]; then
  BID3=$(c -X POST $A/api/bans -d "{\"ip\":\"$IP3\",\"duration_s\":600,\"reason\":\"itest-h3\"}" | js "d['id']")
  sleep "$H3W"
  h3chk 403 "HTTP/3: banned client refused" "$H3U/ban-check"
  c -o /dev/null -X DELETE $A/api/bans/$BID3
  sleep "$H3W"
  h3chk 200 "HTTP/3: allowed again after the unban" "$H3U/ban-check"
fi
RL3=$(c -X POST $A/api/rate-limits -d '{"name":"itest-h3-strict","requests_per_second":2,"burst":0}' | js "d['rate_limit']['id']")
chk "$(h3put ',"http3":true,"rate_limit_id":'$RL3)" 200 "rate limit on the HTTP/3 host"
sleep $H3W
codes=$(h3sh 'for i in $(seq 1 20); do h3cc https://h3.corvus.test:8443/rl-$i; echo; done' | sort | uniq -c | tr '\n' ' ')
case "$codes" in *000*) bad "HTTP/3: burst of 20 requests, some without an answer: $codes";; *429*) ok "HTTP/3: burst of 20 requests limited: $codes";; *) bad "HTTP/3: no 429 in: $codes";; esac
WR3=$(c -X POST $A/api/waitrooms -d '{"name":"itest-h3-queue","capacity":1000,"max_new_per_ip":0}' | js "d['waitroom']['id']")
chk "$(h3put ',"http3":true,"waitroom_id":'$WR3',"waitroom_path":"/"')" 200 "access queue on the HTTP/3 host"
sleep $H3W
chk "$(h3sh 'J=/tmp/j; q() { h3cc -c $J -b $J -H "Accept: application/json" https://h3.corvus.test:8443/wq-api; }; echo "$(q) $(q)"')" "429 200" "HTTP/3: access queue cookie check, then admitted"
chk "$(h3put ',"http3":true,"under_attack":"on","under_attack_config":{"mode":"cookie","ttl_s":600}')" 200 "under attack mode on the HTTP/3 host"
sleep $H3W
R=$(h3 -D - -o /dev/null -w "$H3HOW" -H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html' "$H3U/ua" | tr -d '\r')
h3hchk "$(awk 'NR==1 && /^HTTP/{print $2}' <<<"$R")" 403 "HTTP/3: under attack challenge page" "$R"
grep -qi '^x-corvus-challenge: cookie' <<<"$R" && ok "HTTP/3: challenge mode header" || bad "HTTP/3: no X-Corvus-Challenge header ($(h3how "$R"))"
chk "$(h3put ',"http3":true,"under_attack":"off","login":{"enabled":true,"mode":"pin","pin":"itest-h3-pin-1"}')" 200 "login page on the HTTP/3 host"
sleep $H3W
h3chk 302 "HTTP/3: no session, sent to the login page" -H 'Accept: text/html' "$H3U/photos"
R=$(h3sh 'J=/tmp/j; u=https://h3.corvus.test:8443; k() { h3c -c $J -b $J "$@"; }; kc() { h3cc -c $J -b $J "$@"; }
  cs=$(k "$u/__corvus/login" | sed -n "s/.*name=\"csrf\" value=\"\([^\"]*\)\".*/\1/p" | head -1)
  a=$(kc --data-urlencode "csrf=$cs" --data-urlencode "r=/photos" --data-urlencode "secret=itest-h3-pin-1" "$u/__corvus/login")
  b=$(kc -H "Accept: application/json" "$u/photos"); echo "$a $b"')
chk "$R" "303 200" "HTTP/3: signed in with the PIN, then the backend answers"
chk "$(h3put ',"http3":true,"login":{"enabled":false}')" 200 "HTTP/3 host back to plain settings"
sleep $H3W
R=$(h3 -o /dev/null -D - -w "$H3HOW" -H 'Accept-Encoding: br' -H "X-Pad: $PAD" "$H3U/cz" | tr -d '\r')
h3hchk "$(awk -F': ' 'tolower($1)=="content-encoding"{print $2}' <<<"$R")" br "HTTP/3: Brotli" "$R"
# HTTP/3 over IPv6: a client on the gateway's IPv6 network (CORVUS_H3_NET6, set by
# ci-itest.sh when Docker could create one) sends a request to the gateway container's
# IPv6 address, UDP 443. Skipped where there is no such network.
H6=""
if [ -n "${CORVUS_H3_NET6:-}" ] && [ -n "${CORVUS_CONTAINER:-}" ]; then
  H6=$(docker inspect -f "{{with index .NetworkSettings.Networks \"$CORVUS_H3_NET6\"}}{{.GlobalIPv6Address}}{{end}}" "$CORVUS_CONTAINER" 2>/dev/null)
fi
if [ -z "$H6" ]; then
  echo "  SKIP  HTTP/3 over IPv6: the gateway has no IPv6 network (ci-itest.sh adds one where the Docker daemon can create an IPv6 network)"
else
  chk "$(docker exec "$CORVUS_CONTAINER" sh -c 'cat /data/nginx/current/nginx.conf /data/nginx/current/hosts/*.conf | grep -c "listen \[::\]:443 quic reuseport"')" 1 "IPv6 network: the gateway has a quic listen on [::]"
  h3verdict "200 3 $H6" "HTTP/3 request over IPv6 answered over HTTP/3" "$(docker run --rm --network "$CORVUS_H3_NET6" "$CORVUS_H3_IMAGE" curl --http3-only -sk --max-time 10 --resolve "h3.corvus.test:443:[$H6]" -o /dev/null -w "%{http_code} %{http_version} %{remote_ip}$H3X" "https://h3.corvus.test/itest-h3-ipv6")"
  sleep 3
  IP6=$(c "$A/api/traffic/logs?q=/itest-h3-ipv6&limit=1" | js "d['items'][0]['ip'] if d['items'] else ''")
  case "$IP6" in *:*) ok "HTTP/3 over IPv6: request logged with the client's IPv6 address ($IP6)" ;; *) bad "HTTP/3 over IPv6: request not logged with an IPv6 client address (got '$IP6')" ;; esac
  # The next configuration change replaces the workers that served the IPv6 client. A worker
  # of the old configuration that stayed (its QUIC connection not closed) would read the
  # same UDP socket as the new ones and could leave new requests unanswered, so this is
  # checked: the request right after the reload is answered, over IPv4 as before.
  chk "$(h3put ',"http3":true,"block_exploits":false')" 200 "configuration change after the IPv6 request"
  h3chk 200 "HTTP/3 over IPv4 answered right after the reload that follows the IPv6 request" "$H3U/itest-h3-after-ipv6"
fi
# HTTP/3 across a configuration change (#1122). A reload keeps the QUIC sockets, and each
# worker of the previous configuration shares its socket with a new one. It has to stop
# reading it when it shuts down (corvus/h3reload.lua): a worker that went on reading would
# refuse the new connections whose packets it gets (curl exit 7 or 56 within a second), for
# as long as it lives. But not while it is still answering an HTTP/3 request: from then on
# it hears nothing from that client, and what is left of the response is lost.
# h3fails FILE [FROM TO]...: FILE has one request a line, "START STATUS EXIT SECONDS" (START
# in epoch seconds). Prints "FAILED TOTAL SPARED: how the failed ones ended"; a failed
# request that was under way between a FROM and its TO is spared (counted apart).
h3fails() {
  $PY -c '
import sys, collections
w = [float(x) for x in sys.argv[2:]]
spans = list(zip(w[0::2], w[1::2]))
total = spared = 0; how = collections.Counter()
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) != 4: continue
    total += 1
    if f[1] == "200": continue
    start, secs = float(f[0]), float(f[3])
    if any(start <= hi and start + secs >= lo for lo, hi in spans): spared += 1
    else: how["%s curl exit %s after %.1fs" % (f[1], f[2], secs)] += 1
print("%d %d %d: %s" % (sum(how.values()), total, spared, ", ".join("%d x %s" % (n, k) for k, n in how.most_common(4)) or "none"))' "$@"
}
# h3now [PLUS]: the time in epoch seconds, PLUS seconds later
h3now() { $PY -c 'import sys, time; print("%.3f" % (time.time() + float(sys.argv[1])))' "${1:-0}"; }
# h3loop: requests one after the other, each a new connection, in the format h3fails reads;
# $1 requests, or with a second argument for that many seconds
H3LOOP='h3loop() { i=0; end=$(( $(date +%s) + ${2:-100000} )); while [ $i -lt $1 ] && [ $(date +%s) -lt $end ]; do i=$((i+1))
  echo "$(date +%s.%N) $(h3c --max-time 5 -o /dev/null -w "%{http_code} %{exitcode} %{time_total}" https://h3.corvus.test:8443/itest-h3-reload)"; done; }
'
# 1. Workers of the previous configuration held by long requests over TCP (as a download
#    or a WebSocket holds them, up to worker_shutdown_timeout): new HTTP/3 connections are
#    answered all the same. 24 requests, so that every worker has one.
H3HOLD=()
for _ in $(seq 1 24); do
  curl -sk -o /dev/null --max-time 60 --resolve "h3.corvus.test:8443:$HIP" "$H3U/?wait=40s" &
  H3HOLD+=($!)
done
sleep 1
chk "$(h3put ',"http3":true,"upstream_timeout_s":61')" 200 "configuration change while long requests are being answered"
sleep "$H3W"
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  OLDW=$(docker top "$CORVUS_CONTAINER" 2>/dev/null | grep -c 'worker process is shutting down')
  [ "$OLDW" -gt 0 ] && ok "$OLDW worker(s) of the previous configuration held by the long requests" || bad "no worker of the previous configuration is held by the long requests: the next check shows nothing"
fi
h3sh "$H3LOOP"'h3loop 20' > "$T/h3held.txt"
R=$(h3fails "$T/h3held.txt")
read -r H3F H3N _ <<<"${R%%:*}"
[ "$H3F $H3N" = "0 20" ] && ok "HTTP/3: 20 of 20 new connections answered while workers of the previous configuration are held" || bad "HTTP/3: new connections while workers of the previous configuration are held: $H3F of $H3N failed (${R#*: }); #1122"
kill "${H3HOLD[@]}" 2>/dev/null
wait "${H3HOLD[@]}" 2>/dev/null
# 2. Short requests, one after the other, across two configuration changes: none fails
#    from 3 seconds after a change on. Before that they may: for about 100 ms nginx runs
#    the workers of both configurations side by side, and a worker that has just answered
#    an HTTP/3 request stays on the socket for 2 more seconds (the end of that response
#    may still be on its way), in which it refuses the new connections it reads.
#    Two changes, because without the fix a worker now and then leaves in under a second.
h3sh "$H3LOOP"'h3loop 100000 20' > "$T/h3loop.txt" &
H3LP=$!
sleep 4
T1=$(h3now)
chk "$(h3put ',"http3":true,"upstream_timeout_s":62')" 200 "configuration change during short HTTP/3 requests"
T2=$(h3now "$H3W")
sleep 7
T3=$(h3now)
chk "$(h3put ',"http3":true,"upstream_timeout_s":63')" 200 "a second configuration change during short HTTP/3 requests"
T4=$(h3now "$H3W")
wait "$H3LP"
R=$(h3fails "$T/h3loop.txt" "$T1" "$T2" "$T3" "$T4")
read -r H3F H3N H3S <<<"${R%%:*}"
if [ "${H3N:-0}" -lt 50 ]; then bad "HTTP/3 across configuration changes: only ${H3N:-0} requests were sent in 20 s"
elif [ "$H3F" = 0 ]; then ok "HTTP/3: $H3N requests across two configuration changes, none failed later than $H3W s after a change ($H3S failed within)"
else bad "HTTP/3: $H3F of $H3N requests across two configuration changes failed later than $H3W s after a change (${R#*: }; $H3S more within); #1122"; fi
# 3. Downloads under way when a change is applied are completed: four of 4 MB that the
#    client reads at 500 KB a second (8 seconds), the change 2 seconds in. The workers
#    answering them must stay on the QUIC socket until the client has everything: one
#    that leaves earlier (after 3 seconds, in a first version of the fix) no longer gets
#    the client's acknowledgements, the download stops after 2 to 3 MB and never ends
#    (curl exit 18 at the 60 s QUIC idle timeout, or 28 at --max-time): none of four
#    completes then. While both generations read the socket a download is slower (the
#    client sends again what the other worker read): 8 to 20 seconds as a rule, but 1 in
#    60 took 41 seconds and 1 in 87 stopped for good in the tests, with the fix as
#    without it. Hence --max-time 90, and three of the four are enough.
sleep "$H3W"
h3sh 'for i in 1 2 3 4; do
  curl --http3-only -sk --max-time 90 --limit-rate 500k --resolve "h3.corvus.test:8443:$HIP" -o /dev/null -w "%{http_code} %{exitcode} %{size_download} %{time_total}\n" "https://h3.corvus.test:8443/data?size=4&unit=MB" &
done; wait' > "$T/h3dl.txt" &
H3DP=$!
sleep 2
chk "$(h3put ',"http3":true,"upstream_timeout_s":64')" 200 "configuration change during HTTP/3 downloads"
wait "$H3DP"
H3D=$(awk '$1=="200" && $2=="0" && $3=="4194304" && $4>=6 {n++} END{print n+0}' "$T/h3dl.txt")
H3DH=$(awk '{printf "%sstatus %s curl exit %s after %.0fs with %d KB", (NR>1?"; ":""), $1, $2, $4, $3/1024}' "$T/h3dl.txt")
[ "$H3D" -ge 3 ] && ok "HTTP/3: $H3D of 4 downloads under way during a configuration change completed ($H3DH)" || bad "HTTP/3: downloads under way during a configuration change: only $H3D of 4 completed ($H3DH); #1122"
chk "$(h3put ',"http3":false')" 200 "HTTP/3 off again"
sleep 2
# Workers of the configuration that still had HTTP/3 keep their UDP socket until they have
# exited; they are waited for, so that no answer means HTTP/3 is off and not a request
# that reached a worker on its way out. A worker that was answering an HTTP/3 request when
# a change came (the checks above) can stay until that connection's idle timeout, 65 s
# (keepalive_timeout), when the packet that closes the connection went to the other worker.
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  OLDW=1
  for _ in $(seq 1 80); do
    OLDW=$(docker top "$CORVUS_CONTAINER" 2>/dev/null | grep -c 'worker process is shutting down')
    [ "$OLDW" = 0 ] && break; sleep 1
  done
  chk "$OLDW" 0 "HTTP/3 off: no worker of the previous configuration left after 80 s"
fi
h3chk 000 "HTTP/3 off: no QUIC answer any more" "$H3U/"
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  chk "$(docker exec "$CORVUS_CONTAINER" grep -c quic /data/nginx/current/nginx.conf)" 0 "no host with HTTP/3: the QUIC listener is gone"
fi
c -o /dev/null -X DELETE $A/api/proxy-hosts/$H3H
c -o /dev/null -X DELETE $A/api/proxy-hosts/$T3H
c -o /dev/null -X DELETE $A/api/waitrooms/$WR3
c -o /dev/null -X DELETE $A/api/rate-limits/$RL3
c -o /dev/null -X DELETE $A/api/certificates/$CID3
fi

echo "[certificate replace]"
mkdir -p "$T/certs"; CT=$TN/certs
for n in 1 2; do
  san="DNS:replace.corvus.test"; [ $n = 2 ] && san="$san,DNS:www.replace.corvus.test"
  MSYS2_ARG_CONV_EXCL="/CN" openssl req -x509 -newkey rsa:2048 -nodes -days 30 -set_serial $((1000+n)) -subj /CN=replace.corvus.test \
    -addext "subjectAltName=$san" -keyout "$CT/k$n.pem" -out "$CT/c$n.pem" 2>/dev/null
done
certjson() { $PY -c "import json,sys; print(json.dumps({'name':'itest-replace','certificate':open(sys.argv[1]).read(),'private_key':open(sys.argv[2]).read()}))" "$CT/c$1.pem" "$CT/k$1.pem"; }
CRID=$(c -X POST $A/api/certificates -d "$(certjson 1)" | js "d['id']")
RH=$(c -X POST $A/api/proxy-hosts -d "{\"domains\":[\"replace.corvus.test\"],\"forward_scheme\":\"http\",\"forward_host\":\"demo\",\"forward_port\":80,\"certificate_id\":$CRID}" | js "d.get('id') or d.get('proxy_host',{}).get('id')")
sleep 2
serial() { echo | openssl s_client -connect "$H:8443" -servername replace.corvus.test 2>/dev/null | openssl x509 -noout -serial 2>/dev/null | cut -d= -f2; }
chk "$(serial)" 03E9 "host serves the uploaded certificate"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/certificates/$CRID -d "$($PY -c "import json,sys; print(json.dumps({'certificate':open(sys.argv[1]).read(),'private_key':open(sys.argv[2]).read()}))" "$CT/c2.pem" "$CT/k1.pem")")" 422 "replacement with a key that does not match: 422"
chk "$(c -o /dev/null -w '%{http_code}' -X PUT $A/api/certificates/$CRID -d "$(certjson 2)")" 200 "replace the certificate in place"
sleep 2
chk "$(serial)" 03EA "host serves the replacement without being edited"
chk "$(c $A/api/certificates | js "[(x['name'],len(x['domains'])) for x in d if x['id']==$CRID][0]")" "('itest-replace', 2)" "same ID, name kept, domains updated"
chk "$(c $A/api/proxy-hosts/$RH | js "d['certificate_id']")" "$CRID" "host still uses the certificate"
c -o /dev/null -X DELETE $A/api/proxy-hosts/$RH
c -o /dev/null -X DELETE $A/api/certificates/$CRID
rm -rf "$CT"

echo "[backup]"
BK=$(mktemp)
chk "$(curl -sk -b "$J" -o "$BK" -w '%{http_code}' "$A/api/backup")" 200 "backup download"
chk "$($PY -c "import tarfile,sys; n=tarfile.open(sys.argv[1]).getnames(); print('manifest.json' in n and any(x.endswith('.db') for x in n) and any(x.startswith('secrets/') for x in n) and not any(x.startswith('nginx/') for x in n))" "$BK")" True "backup contains manifest, database and secrets but no generated config"
rm -f "$BK"

echo "[NPM import]"
P=$(c -X POST $A/api/import/npm/preview -d '{}')
chk "$(echo "$P" | js "(len(d['proxy_hosts']),len(d['certificates']),len(d['access_lists']))")" "(3, 2, 1)" "preview hosts/certs/acls (soft-deleted excluded)"
chk "$(c -o /dev/null -w '%{http_code}' -X POST $A/api/import/npm/preview -d '{"path":"/data"}')" 422 "paths outside /import rejected"
R=$(c -X POST $A/api/import/npm/apply -d '{}')
chk "$(echo "$R" | js "sorted((k,v) for k,v in d['imported'].items() if k not in ('security_rules','redirection_hosts','streams'))")" "[('access_lists', 1), ('certificates', 2), ('proxy_hosts', 3)]" "import applied"
chk "$(code -H 'Host: npm-shop.corvus.test' "$G/")" 301 "imported host forces HTTPS"
chk "$(curl -sk -o /dev/null -w '%{http_code}' --resolve npm-shop.corvus.test:8443:$HIP https://npm-shop.corvus.test:8443/)" 200 "imported certificate serves HTTPS"
chk "$(code -H 'Host: npm-custom.corvus.test' -u alice:alice-secret-1 "$G/")" 200 "imported access list password works"
chk "$(c -X POST $A/api/import/npm/apply -d '{}' | js "len(d['skipped'])>=3")" True "re-import skips conflicting hosts"

# The queue store answered every queue request of this run: a store that cannot run the
# queue script, or cannot be reached, is logged by the gateway (and the queue then follows
# its failure policy instead of queueing).
if [ -n "${CORVUS_CONTAINER:-}" ]; then
  chk "$(docker logs "$CORVUS_CONTAINER" 2>&1 | grep -cE "scripting engine|redis unavailable|ACCESS QUEUES DO NOT QUEUE")" 0 "gateway log: no access queue store failure"
fi

cleanup
c -o /dev/null -X PUT $A/api/settings/autoban -d "$AUTOBAN"
echo
echo "integration: $pass passed, $failn failed"
rm -rf "$J" "$T"
[ "$failn" = 0 ]
