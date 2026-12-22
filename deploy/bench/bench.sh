#!/usr/bin/env bash
# Corvus throughput / latency benchmark (GitHub issue #43).
#
# Measures requests/s and latency (p50/p90/p99, wrk) plus the gateway container's CPU% and
# memory (docker stats) for a plain nginx reverse proxy (baseline), for Corvus with increasing
# feature sets, for Nginx Proxy Manager and Traefik with comparable settings, and for the common
# self-hosted WAF setups (nginx with ModSecurity v3 and the OWASP CRS, nginx with the CrowdSec
# bouncer). Everything runs on this machine with --network host, one gateway at a time on the
# same CPUs.
#
# Usage (Linux with Docker; needs curl, openssl, python3, wrk, taskset, timeout, ss and
# passwordless sudo or root for adding /etc/hosts entries if the bench names do not resolve):
#
#   docker build -f deploy/Dockerfile -t corvus:bench .
#   CORVUS_IMAGE=corvus:bench DURATION=20s CONNECTIONS=64 deploy/bench/bench.sh
#
# Environment:
#   CORVUS_IMAGE   image to test (default corvus:bench)
#   DURATION       measured run per scenario in seconds, "20" or "20s" (default 20s)
#   WARMUP         warm-up run before each scenario (default 5s)
#   CONNECTIONS    concurrent wrk connections (default 64)
#   OUT_DIR        results directory (default ./bench-out): bench-results.json, summary.md,
#                  docs-table.md (the short table used in the README and on the website),
#                  wrk-<scenario>.txt (raw wrk output), stats-<scenario>.txt (docker stats samples)
#   WRK_CPUS, BACKEND_CPUS, GW_CPUS   CPU sets (taskset / --cpuset-cpus syntax), see below
#   SCENARIOS      subset to run, separated by spaces or commas (default: all); an unknown
#                  name ends the script before anything is started
#
# CPU layout (pinned so results stay comparable over time):
#   4–7 CPUs: wrk on CPU 0, backend on CPU 1, gateway (nginx baseline, Corvus, Nginx Proxy
#             Manager or Traefik) on CPUs 2..n-1
#   ≥8 CPUs:  wrk on CPUs 0-1, backend on CPUs 2-3, gateway on CPUs 4..n-1
#   <4 CPUs:  no pinning (numbers are then only a rough indication)
#
# Ports used on the host (must be free): 80, 443, 9443, 9180, 9181 (Corvus), 6390 (embedded
# Valkey, CORVUS_REDIS_PORT), 18080 (nginx baseline), 18081 (backend), 81 (Nginx Proxy Manager
# admin API; NPM also uses 80 and 443 after Corvus has stopped), 18082 and 18443 (Traefik),
# 18083 (nginx with ModSecurity), 18084 (nginx with the CrowdSec bouncer), 18090 and 6092
# (CrowdSec local API and its pprof listener, both on 127.0.0.1).
#
# Not measured: HTTP/2 and HTTP/3. wrk speaks HTTP/1.1 only, so every scenario is HTTP/1.1.
#
# Every network call and wrk run is bounded by a timeout. A scenario that fails or times out is
# recorded as skipped (with the reason) and the next one runs. The script removes its
# containers and volume on exit; it does not publish anything.
set -euo pipefail

CORVUS_IMAGE=${CORVUS_IMAGE:-corvus:bench}
DURATION=${DURATION:-20s}
WARMUP=${WARMUP:-5s}
CONNECTIONS=${CONNECTIONS:-64}
OUT_DIR=${OUT_DIR:-./bench-out}
ALL_SCENARIOS="nginx-baseline corvus-default corvus-browser-headers corvus-block-exploits corvus-protected corvus-https-keepalive corvus-https-newconn corvus-queue corvus-challenge-pass npm-default npm-block-exploits traefik-default traefik-middlewares traefik-https-keepalive traefik-https-newconn nginx-modsec-crs-detect nginx-modsec-crs-block nginx-crowdsec-bouncer"
SCENARIOS=${SCENARIOS:-$ALL_SCENARIOS}
# Commas are accepted as separators; an unknown name or an empty list is an error, not an empty
# (and successful) run.
SCENARIOS=$(echo "${SCENARIOS//,/ }" | xargs)
[ -n "$SCENARIOS" ] || { echo "[bench] SCENARIOS selects no scenario (known: $ALL_SCENARIOS)" >&2; exit 2; }
for s in $SCENARIOS; do
  case " $ALL_SCENARIOS " in
    *" $s "*) ;;
    *) echo "[bench] unknown scenario: $s (known: $ALL_SCENARIOS)" >&2; exit 2;;
  esac
done
# nginx 1.28 (stable), multi-arch index digest
NGINX_IMAGE=nginx:1.28-alpine@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236
# Nginx Proxy Manager 2.17.0, multi-arch index digest
NPM_IMAGE=jc21/nginx-proxy-manager:2.17.0@sha256:91277490a919c792aa73b8d291af1ca84d32be74df988e543137976515763534
# Traefik Proxy v3.8.3 (current stable v3), multi-arch index digest
TRAEFIK_IMAGE=traefik:v3.8.3@sha256:1b619d8d1a5b81c0669c88bb131d09e8fbf578f5105e6d4bc516121ef7db0a09
# OWASP CRS 4.31.0 with ModSecurity v3 on nginx (the CRS project's image, the Debian-based
# variant that the plain "nginx" tag points to), multi-arch index digest; the exact nginx,
# ModSecurity and CRS versions are read from the running container
MODSEC_IMAGE=owasp/modsecurity-crs:4.31.0-nginx-202612200312@sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd
# CrowdSec 1.8.3 (local API only, no Central API) and the CrowdSec OpenResty image with the Lua
# bouncer 1.2.5, multi-arch index digests
CROWDSEC_IMAGE=crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42
CS_OPENRESTY_IMAGE=crowdsecurity/openresty:v1.31.9.1-2-v1.2.5@sha256:bdf79665afd1b535d03486c56d6f60a116ed903d2df1f4d52a9ab996cdbf27cf

BACKEND_PORT=18081
BASELINE_PORT=18080
TRAEFIK_PORT=18082
TRAEFIK_TLS_PORT=18443
MODSEC_PORT=18083
CS_BOUNCER_PORT=18084
CS_LAPI_PORT=18090
CS_PPROF_PORT=6092
REDIS_PORT=6390
A=https://127.0.0.1:9443
H_PLAIN=bench-plain.test
H_PROT=bench-protected.test
H_BLOCKX=bench-block-exploits.test
H_QUEUE=bench-queue.test
H_CHAL=bench-challenge.test
H_NPM=bench-npm.test
H_NPMX=bench-npm-exploits.test
H_TRAEFIK=bench-traefik.test
H_TRAEFIK_MW=bench-traefik-mw.test
H_MODSEC=bench-modsec.test
HOSTS_MARK="# corvus-bench"

C_BACKEND=corvus-bench-backend
C_BASELINE=corvus-bench-nginx
C_CORVUS=corvus-bench-corvus
VOL=corvus-bench-data
C_NPM=corvus-bench-npm
VOL_NPM=corvus-bench-npm-data
VOL_NPM_LE=corvus-bench-npm-le
C_TRAEFIK=corvus-bench-traefik
C_MODSEC=corvus-bench-modsec
C_CROWDSEC=corvus-bench-crowdsec
C_CS_BOUNCER=corvus-bench-openresty

log() { echo "[bench] $(date -u +%H:%M:%S) $*" >&2; }
# Inside a scenario (a subshell) die ends only that scenario; the reason is kept for the report.
die() { log "ERROR: $*"; echo "$*" > "$WORK/reason" 2>/dev/null || true; exit 1; }

for t in docker curl openssl python3 wrk taskset timeout ss; do
  command -v "$t" >/dev/null || { echo "[bench] missing tool: $t" >&2; exit 1; }
done

secs() { # "20s" / "20" / "1m" → seconds
  case "$1" in *m) echo $(( ${1%m} * 60 ));; *s) echo "${1%s}";; *) echo "$1";; esac
}
DUR_S=$(secs "$DURATION")
WARM_S=$(secs "$WARMUP")

mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
WORK=$(mktemp -d)
JAR="$WORK/jar"
RESULTS="$WORK/results.jsonl"
: > "$RESULTS"
ADDED_HOSTS=""

cleanup() {
  log "cleanup"
  timeout 60 docker rm -f "$C_BACKEND" "$C_BASELINE" "$C_CORVUS" "$C_NPM" "$C_TRAEFIK" "$C_MODSEC" "$C_CROWDSEC" "$C_CS_BOUNCER" >/dev/null 2>&1 || true
  timeout 30 docker volume rm "$VOL" "$VOL_NPM" "$VOL_NPM_LE" >/dev/null 2>&1 || true
  if [ -n "$ADDED_HOSTS" ]; then
    # Rewritten in place, not with sed -i: in a container /etc/hosts is a bind mount and cannot
    # be replaced by a rename. A failure here must not change the script's exit status.
    local kept
    kept=$(grep -v "$HOSTS_MARK\$" /etc/hosts || true)
    if [ -n "$kept" ]; then
      if [ "$(id -u)" = 0 ]; then printf '%s\n' "$kept" > /etc/hosts || true
      else printf '%s\n' "$kept" | sudo -n tee /etc/hosts >/dev/null || true
      fi
    fi
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# ---------------------------------------------------------------- CPU layout

NPROC=$(nproc)
if [ -z "${GW_CPUS:-}" ]; then
  if [ "$NPROC" -ge 8 ]; then WRK_CPUS=0-1; BACKEND_CPUS=2-3; GW_CPUS=4-$((NPROC - 1))
  elif [ "$NPROC" -ge 4 ]; then WRK_CPUS=0; BACKEND_CPUS=1; GW_CPUS=2-$((NPROC - 1))
  else WRK_CPUS=""; BACKEND_CPUS=""; GW_CPUS=""
  fi
fi
WRK_CPUS=${WRK_CPUS:-}; BACKEND_CPUS=${BACKEND_CPUS:-}
# number of CPUs in a cpuset list such as "0", "2-3" or "0,2-5"
count_cpus() {
  [ -z "$1" ] && { echo "$NPROC"; return; }
  python3 -c '
import sys
n = 0
for part in sys.argv[1].split(","):
    a, _, b = part.partition("-")
    n += (int(b) - int(a) + 1) if b else 1
print(n)' "$1"
}
GW_VCPUS=$(count_cpus "$GW_CPUS")
# worker_processes of the nginx-based WAF gateways: one per gateway CPU when the gateway is
# pinned (nginx's "auto" may count the machine's CPUs instead of the container's CPU set)
NGX_WORKERS=auto
[ -n "$GW_CPUS" ] && NGX_WORKERS=$GW_VCPUS
WRK_THREADS=$(count_cpus "$WRK_CPUS")
BACKEND_WORKERS=$(count_cpus "$BACKEND_CPUS")
cpuset() { [ -n "$1" ] && echo "--cpuset-cpus=$1"; true; }
WRK=(wrk)
[ -n "$WRK_CPUS" ] && WRK=(taskset -c "$WRK_CPUS" wrk)
CPU_MODEL=$(lscpu | sed -n 's/^Model name: *//p' | head -1)
log "nproc=$NPROC cpu=\"$CPU_MODEL\" wrk=${WRK_CPUS:-any} (threads $WRK_THREADS) backend=${BACKEND_CPUS:-any} gateway=${GW_CPUS:-any} ($GW_VCPUS vCPU)"

# ---------------------------------------------------------------- preflight

log "preflight: ports, /etc/hosts, images"
for p in 80 81 443 9443 9180 9181 $REDIS_PORT $BASELINE_PORT $BACKEND_PORT $TRAEFIK_PORT $TRAEFIK_TLS_PORT \
         $MODSEC_PORT $CS_BOUNCER_PORT $CS_LAPI_PORT $CS_PPROF_PORT; do
  if grep -q . < <(ss -Hltn "sport = :$p"); then die "port $p is in use"; fi
done

for h in $H_PLAIN $H_PROT $H_BLOCKX $H_QUEUE $H_CHAL $H_NPM $H_NPMX $H_TRAEFIK $H_TRAEFIK_MW $H_MODSEC; do
  if [ "$(getent ahostsv4 "$h" | awk 'NR==1 {print $1}')" != "127.0.0.1" ]; then
    line="127.0.0.1 $h $HOSTS_MARK"
    if [ "$(id -u)" = 0 ]; then echo "$line" >> /etc/hosts
    else echo "$line" | sudo -n tee -a /etc/hosts >/dev/null || die "cannot add $h to /etc/hosts (run as root or add '127.0.0.1 $h' yourself)"
    fi
    ADDED_HOSTS=1
  fi
done

docker image inspect "$CORVUS_IMAGE" >/dev/null 2>&1 || die "image $CORVUS_IMAGE not found (build it first, see the top of this script)"
timeout 300 docker pull -q "$NGINX_IMAGE" >/dev/null || die "cannot pull $NGINX_IMAGE"

# ---------------------------------------------------------------- helpers

# -4: the bench names resolve to 127.0.0.1 and wrk connects there; cookies bound to the client
# address (challenge pass) must be obtained from the same address.
CURL=(curl -4 -sk --connect-timeout 5 --max-time 20)
# JSON API with the admin session (cookie jar + CSRF header)
api() { "${CURL[@]}" -b "$JAR" -c "$JAR" -H 'X-Corvus-Request: 1' -H 'Content-Type: application/json' "$@"; }
js()  { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
# POST to the API and print a field of the response; dies (ends the scenario) on an error
create() { # path body python-expr
  local r
  r=$(api -w '\n%{http_code}' -X POST "$A$1" -d "$2") || die "POST $1: no response"
  case "$(echo "$r" | tail -1)" in 2??) ;; *) die "POST $1 failed: $(echo "$r" | head -c 600 | tr '\n' ' ')";; esac
  echo "$r" | sed '$d' | js "$3"
}
code() { "${CURL[@]}" -o /dev/null -w '%{http_code}' "$@" || true; }
# One request with obvious attacks in the query string (SQL injection 1' OR '1'='1 and a script
# tag), sent once before a protection scenario to prove that the WAF or exploit blocking is
# active. The measured wrk traffic stays the plain GET / of every other scenario.
ATTACK_QUERY="id=1%27%20OR%20%271%27%3D%271&q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

wait_200() { # url [curl args...] — wait (≤ ~60 s) until the URL answers 200 (config deployed)
  local url=$1; shift
  for _ in $(seq 1 60); do
    [ "$(code --max-time 2 "$@" "$url")" = 200 ] && return 0
    sleep 1
  done
  return 1
}

# One self-signed ECDSA P-256 certificate for every HTTPS scenario (Corvus and Traefik serve
# the same file), created once.
gen_cert() {
  [ -s "$WORK/cert.pem" ] && return 0
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -subj "/CN=$H_PLAIN" -addext "subjectAltName=DNS:$H_PLAIN,DNS:$H_TRAEFIK" \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null || die "cannot create the certificate"
}
# Protocol, cipher and key exchange group a server negotiates with this machine's OpenSSL, e.g.
# "TLSv1.3 TLS_AES_256_GCM_SHA384, key exchange X25519". The group is printed because it
# depends on what the client offers: with OpenSSL 3.5 or later (wrk links the system OpenSSL) a
# server may choose a hybrid post-quantum group that another server does not support, and the
# handshake scenarios would then measure different handshakes.
tls_info() { # port server-name
  local out cipher group
  out=$(echo | timeout 10 openssl s_client -connect "127.0.0.1:$1" -servername "$2" 2>/dev/null || true)
  cipher=$(sed -n 's/^New, \(.*\), Cipher is \(.*\)/\1 \2/p' <<<"$out" | head -1)
  # OpenSSL 3.2+: "Negotiated TLS1.3 group: X25519MLKEM768"; before: "Server Temp Key: X25519, 253 bits"
  group=$(sed -n 's/^Negotiated TLS1\.3 group: *//p' <<<"$out" | head -1)
  [ -n "$group" ] || group=$(sed -n 's/^Server Temp Key: *\([^,]*\).*/\1/p' <<<"$out" | head -1)
  echo "${cipher:-unknown}, key exchange ${group:-unknown}"
}

# A gateway is one container or, for a setup that needs a second one on the gateway CPUs (the
# CrowdSec bouncer and its local API), a space-separated list of containers: CPU and memory are
# then the sums over the list, and the per-container split is recorded as well.

# Samples `docker stats` for the containers until the marker file disappears: one line per
# sample, "name cpu% used / limit;" per container (all containers in one docker stats call).
sample_stats() { # "containers" outfile marker
  local line n
  local -a ctrs
  read -ra ctrs <<<"$1"
  while [ -e "$3" ]; do
    line=$(timeout 10 docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}};' "${ctrs[@]}" 2>/dev/null | tr -d '\n' || true)
    n=$(tr -cd ';' <<<"$line" | wc -c)
    # keep only complete samples taken entirely inside the measured run
    if [ -e "$3" ] && [ "$n" = "${#ctrs[@]}" ]; then echo "$line" >> "$2"; fi
  done
  true
}

# CPU seconds (utime+stime) per process name inside the containers: "name seconds" lines. With
# more than one container the name is prefixed with the container's short name ("crowdsec/").
proc_cpu() { # "containers"
  local hz pid comm c pre
  local -a ctrs
  read -ra ctrs <<<"$1"
  hz=$(getconf CLK_TCK)
  for c in "${ctrs[@]}"; do
    pre=""; [ "${#ctrs[@]}" = 1 ] || pre="${c#corvus-bench-}/"
    { timeout 10 docker top "$c" -eo pid,comm 2>/dev/null || true; } | tail -n +2 | while read -r pid comm; do
      [ -r "/proc/$pid/stat" ] || continue
      awk -v c="$pre$comm" -v hz="$hz" '{ sub(/^.*\) /, ""); print c, ($12 + $13) / hz }' "/proc/$pid/stat" || true
    done
  done
}

# Anonymous resident memory (RssAnon, MB) of all processes per container: "name MB" lines.
# Reported next to the docker stats figure, which also counts page cache charged to the
# container (for example the pages of a large executable when this container was the first to
# read them).
proc_rss() { # "containers"
  local pid c
  local -a ctrs
  read -ra ctrs <<<"$1"
  for c in "${ctrs[@]}"; do
    { timeout 10 docker top "$c" -eo pid 2>/dev/null || true; } | tail -n +2 | while read -r pid; do
      [ -r "/proc/$pid/status" ] && sed -n 's/^RssAnon:[[:space:]]*\([0-9]*\) kB/\1/p' "/proc/$pid/status" || true
    done | awk -v c="$c" '{ s += $1 } END { printf "%s %.1f\n", c, s / 1024 }'
  done
}

# Warm-up, measured wrk run with docker stats sampling, records the result.
# run_wrk name "containers" note [wrk args...]
# POST_MEASURE: optional command run after the measured run and before the result is recorded,
# to check what the measured traffic did (it calls die to drop the result).
run_wrk() {
  local name=$1 ctr=$2 note=$3; shift 3
  log "$name: warm-up ${WARM_S}s"
  timeout $((WARM_S + 30)) "${WRK[@]}" -t"$WRK_THREADS" -c"$CONNECTIONS" -d"${WARM_S}s" "$@" > /dev/null \
    || die "wrk warm-up failed or timed out (exit $?)"
  sleep 1
  log "$name: measuring ${DUR_S}s, $CONNECTIONS connections"
  local marker="$WORK/sampling" stats="$OUT_DIR/stats-$name.txt" spid t0 t1 rc=0
  : > "$stats"; touch "$marker"
  sample_stats "$ctr" "$stats" "$marker" < /dev/null > /dev/null 2>&1 &
  spid=$!
  proc_cpu "$ctr" > "$WORK/cpu0"; t0=$(date +%s.%N)
  timeout $((DUR_S + 30)) "${WRK[@]}" -t"$WRK_THREADS" -c"$CONNECTIONS" -d"${DUR_S}s" --latency "$@" > "$OUT_DIR/wrk-$name.txt" || rc=$?
  t1=$(date +%s.%N); proc_cpu "$ctr" > "$WORK/cpu1"; proc_rss "$ctr" > "$WORK/rss"
  rm -f "$marker"; timeout 15 tail --pid="$spid" -f /dev/null || kill "$spid" 2>/dev/null || true
  [ "$rc" = 0 ] || die "wrk failed or timed out (exit $rc)"
  cat "$OUT_DIR/wrk-$name.txt" >&2
  # A run answered mostly with errors (a cookie not accepted, a rate limit hit) measures the
  # error path, not the scenario: it is reported as skipped instead of as a result.
  local total bad
  total=$(sed -n 's/^ *\([0-9][0-9]*\) requests in .*/\1/p' "$OUT_DIR/wrk-$name.txt" | head -1)
  bad=$(sed -n 's/.*Non-2xx or 3xx responses: \([0-9][0-9]*\).*/\1/p' "$OUT_DIR/wrk-$name.txt" | head -1)
  [ "${total:-0}" -gt 0 ] || die "wrk completed no requests"
  [ "${bad:-0}" -le $((total / 100)) ] || die "${bad} of ${total} responses were not 2xx/3xx"
  if [ -n "${POST_MEASURE:-}" ]; then "$POST_MEASURE"; fi
  log "$name: recording result"
  python3 - "$name" "$OUT_DIR/wrk-$name.txt" "$stats" "$note" "$WORK/cpu0" "$WORK/cpu1" "$t0" "$t1" "$WORK/rss" >> "$RESULTS" <<'PY'
import json, re, sys
from collections import defaultdict
name, wrk_file, stats_file, note, cpu0, cpu1, t0, t1, rss_file = sys.argv[1:10]
def proc(path):
    d = defaultdict(float)
    for line in open(path):
        p = line.rsplit(None, 1)
        if len(p) == 2:
            d[p[0]] += float(p[1])
    return d
b, a = proc(cpu0), proc(cpu1)
wall = float(t1) - float(t0)
by_proc = {k: round(100 * (a[k] - b.get(k, 0)) / wall, 1) for k in a}
by_proc = dict(sorted(((k, v) for k, v in by_proc.items() if v >= 0.5), key=lambda kv: -kv[1]))
txt = open(wrk_file).read()
def dur_ms(v):
    m = re.match(r"([\d.]+)(us|ms|s|m)$", v)
    n, u = float(m.group(1)), m.group(2)
    return n * {"us": 0.001, "ms": 1, "s": 1000, "m": 60000}[u]
lat = dict((p, dur_ms(v)) for p, v in re.findall(r"^\s+(50|75|90|99)%\s+(\S+)", txt, re.M))
rps = float(re.search(r"Requests/sec:\s+([\d.]+)", txt).group(1))
total = int(re.search(r"(\d+) requests in", txt).group(1))
non2xx = int((re.search(r"Non-2xx or 3xx responses: (\d+)", txt) or [0, 0])[1])
sock = re.search(r"Socket errors: connect (\d+), read (\d+), write (\d+), timeout (\d+)", txt)
errors = sum(int(x) for x in sock.groups()) if sock else 0
# one line per docker stats sample: "name cpu% used / limit;" per container; a sample's CPU and
# memory are the sums over the containers
cpu, mem = [], []
per = defaultdict(lambda: {"cpu": [], "mem": []})
units = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024, "kB": 1e3 / 2**20, "MB": 1e6 / 2**20, "GB": 1e9 / 2**20}
for line in open(stats_file):
    parts = [m for m in (re.match(r"\s*(\S+)\s+([\d.]+)%\s+([\d.]+)(\w+)\s*/", e) for e in line.split(";") if e.strip())]
    if not parts or not all(parts):
        continue
    for m in parts:
        per[m.group(1)]["cpu"].append(float(m.group(2)))
        per[m.group(1)]["mem"].append(float(m.group(3)) * units.get(m.group(4), 1))
    cpu.append(sum(float(m.group(2)) for m in parts))
    mem.append(sum(float(m.group(3)) * units.get(m.group(4), 1) for m in parts))
rss = {}
for line in open(rss_file):
    p = line.split()
    if len(p) == 2 and float(p[1]) > 0:
        rss[p[0]] = float(p[1])
row = {
    "scenario": name, "rps": round(rps, 1), "requests": total,
    "p50_ms": round(lat.get("50", 0), 3), "p90_ms": round(lat.get("90", 0), 3), "p99_ms": round(lat.get("99", 0), 3),
    "non_2xx": non2xx, "socket_errors": errors,
    "cpu_mean_pct": round(sum(cpu) / len(cpu), 1) if cpu else None,
    "mem_peak_mb": round(max(mem), 1) if mem else None, "stats_samples": len(cpu),
    "rss_anon_mb": round(sum(rss.values()), 1) if rss else None,
    "cpu_by_process_pct": by_proc,
    "note": note,
}
if len(per) > 1:
    row["by_container"] = {k: {
        "cpu_mean_pct": round(sum(v["cpu"]) / len(v["cpu"]), 1),
        "mem_peak_mb": round(max(v["mem"]), 1),
        "rss_anon_mb": rss.get(k),
    } for k, v in per.items()}
print(json.dumps(row))
PY
  sleep 2
}

skip() { # name reason
  log "$1: SKIPPED — $2"
  python3 -c 'import json,sys; print(json.dumps({"scenario": sys.argv[1], "skipped": True, "note": sys.argv[2]}))' "$1" "$2" >> "$RESULTS"
}

want() { case " $SCENARIOS " in *" $1 "*) return 0;; *) return 1;; esac; }

# Runs a scenario function in a subshell with errexit; on failure records it as skipped.
# (errexit must not be inherited from a condition context, hence the explicit set +e/-e.)
scenario() { # name function
  want "$1" || return 0
  log "=== $1"
  rm -f "$WORK/reason"
  set +e
  ( set -e; "$2" )
  local rc=$?
  set -e
  if [ "$rc" != 0 ]; then
    skip "$1" "$(cat "$WORK/reason" 2>/dev/null || echo "failed (exit $rc)")"
  fi
}

# ---------------------------------------------------------------- backend

log "starting backend (nginx, 127.0.0.1:$BACKEND_PORT)"
cat > "$WORK/backend.conf" <<EOF
worker_processes $BACKEND_WORKERS;
error_log /dev/stderr warn;
events { worker_connections 16384; }
http {
    access_log off;
    keepalive_requests 1000000;
    server {
        listen 127.0.0.1:$BACKEND_PORT reuseport backlog=4096;
        location / { default_type text/plain; return 200 "ok\n"; }
    }
}
EOF
# shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
timeout 60 docker run -d --name "$C_BACKEND" --network host $(cpuset "$BACKEND_CPUS") \
  -v "$WORK/backend.conf:/etc/nginx/nginx.conf:ro" "$NGINX_IMAGE" >/dev/null
wait_200 "http://127.0.0.1:$BACKEND_PORT/" || die "backend did not start"

# ---------------------------------------------------------------- 1. nginx baseline

BASELINE_WORKERS=""
s_baseline() {
  cat > "$WORK/baseline.conf" <<EOF
worker_processes auto;
error_log /dev/stderr warn;
events { worker_connections 8192; }
http {
    log_format main '\$remote_addr - \$remote_user [\$time_local] "\$request" \$status \$body_bytes_sent "\$http_referer" "\$http_user_agent" \$request_time';
    access_log /tmp/access.log main buffer=64k flush=1s;
    keepalive_timeout 65s;
    keepalive_requests 1000;
    upstream backend {
        server 127.0.0.1:$BACKEND_PORT;
        keepalive 128;
    }
    server {
        listen $BASELINE_PORT;
        location / {
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_pass http://backend;
        }
    }
}
EOF
  log "nginx-baseline: starting nginx on CPUs ${GW_CPUS:-any}"
  # shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
  timeout 60 docker run -d --name "$C_BASELINE" --network host $(cpuset "$GW_CPUS") \
    -v "$WORK/baseline.conf:/etc/nginx/nginx.conf:ro" "$NGINX_IMAGE" >/dev/null || die "cannot start nginx"
  wait_200 "http://127.0.0.1:$BASELINE_PORT/" || die "nginx baseline did not answer"
  local workers
  workers=$(timeout 10 docker top "$C_BASELINE" | grep -c "nginx: worker" || true)
  echo "$workers" > "$WORK/baseline_workers"
  run_wrk nginx-baseline "$C_BASELINE" "nginx 1.28, keep-alive upstream, buffered access log, $workers workers" \
    "http://127.0.0.1:$BASELINE_PORT/"
}
scenario nginx-baseline s_baseline
timeout 60 docker rm -f "$C_BASELINE" >/dev/null 2>&1 || true
BASELINE_WORKERS=$(cat "$WORK/baseline_workers" 2>/dev/null || true)

# ---------------------------------------------------------------- Corvus

CORVUS_VERSION=""; CORVUS_WORKERS=""
s_corvus_setup() {
  log "corvus: starting $CORVUS_IMAGE on CPUs ${GW_CPUS:-any}"
  timeout 30 docker volume create "$VOL" >/dev/null
  # shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
  timeout 60 docker run -d --name "$C_CORVUS" --network host $(cpuset "$GW_CPUS") \
    -e CORVUS_REDIS_PORT=$REDIS_PORT -e CORVUS_LOOPBACK=container \
    -v "$VOL:/data" "$CORVUS_IMAGE" >/dev/null || die "cannot start Corvus"
  log "corvus: waiting for healthy (≤ 120 s)"
  local st=""
  for _ in $(seq 1 60); do
    st=$(timeout 10 docker inspect -f '{{.State.Health.Status}}' "$C_CORVUS" 2>/dev/null || true)
    [ "$st" = healthy ] && break
    [ "$(timeout 10 docker inspect -f '{{.State.Running}}' "$C_CORVUS" 2>/dev/null)" = true ] || break
    sleep 2
  done
  if [ "$st" != healthy ]; then
    timeout 10 docker logs "$C_CORVUS" 2>&1 | grep -v setup_token | tail -30 >&2 || true
    die "Corvus not healthy ($st)"
  fi
  log "corvus: creating the administrator"
  local tok pw
  tok=$(timeout 10 docker logs "$C_CORVUS" 2>&1 | sed -n 's/.*setup_token=\([^ ]*\).*/\1/p' | tail -1)
  [ -n "$tok" ] || die "no setup token in the Corvus log"
  pw="Bench-$(openssl rand -hex 12)"
  create /api/setup "{\"token\":\"$tok\",\"email\":\"bench@corvus.test\",\"password\":\"$pw\"}" "d['id']" >/dev/null
  "${CURL[@]}" "$A/api/status" | js "d['version']" > "$WORK/corvus_version"
  timeout 10 docker top "$C_CORVUS" | grep -c "nginx: worker" > "$WORK/corvus_workers" || true

  log "corvus: uploading a self-signed ECDSA P-256 certificate"
  gen_cert
  local body cert
  body=$(python3 -c 'import json,sys; print(json.dumps({"name":"bench","certificate":open(sys.argv[1]).read(),"private_key":open(sys.argv[2]).read()}))' "$WORK/cert.pem" "$WORK/key.pem")
  cert=$(create /api/certificates "$body" "d['id']")
  # default host (also used for the HTTPS scenarios): certificate attached, HTTPS not forced
  log "corvus: creating proxy host $H_PLAIN"
  create /api/proxy-hosts "$(host_body $H_PLAIN ",\"certificate_id\":$cert")" "d['proxy_host']['id']" >/dev/null
  wait_200 "http://$H_PLAIN/" || die "Corvus host $H_PLAIN not reachable"
  touch "$WORK/corvus_ready"
}
host_body() { # domain extra-json-fields
  echo "{\"domains\":[\"$1\"],\"forward_scheme\":\"http\",\"forward_host\":\"127.0.0.1\",\"forward_port\":$BACKEND_PORT$2}"
}

# Activity check, the counterpart of nginx-modsec-crs-detect's: the attack request must be
# answered 200 (detect-only) and its access log record (GET /api/traffic/logs, the console's
# log view) must carry an attack-pattern category, so the pairing compares two detectors.
s_default() {
  local c found=""
  c=$(code "http://$H_PLAIN/?$ATTACK_QUERY")
  [ "$c" = 200 ] || die "exploit patterns not detect-only on the default host: the attack request answered $c, not 200"
  for _ in $(seq 1 15); do
    found=$(api "$A/api/traffic/logs?host=$H_PLAIN&limit=1000" 2>/dev/null \
      | js 'next((i["exploit"] for i in d.get("items") or [] if i.get("exploit") and not i["exploit"].startswith("exempt:")), "")' 2>/dev/null || true)
    [ -n "$found" ] && break
    sleep 1
  done
  [ -n "$found" ] || die "no exploit detection in the access log for the attack request: detect-only logging is not active"
  run_wrk corvus-default "$C_CORVUS" "defaults (detect-only exploit patterns, access log); the attack request was answered 200 and logged as a detection (category $found) before the run" "http://$H_PLAIN/"
}

# The corvus-default host with the request headers of a browser (wrk alone sends only Host):
# the exploit-pattern signatures are matched against every header value and cookie.
s_browser_headers() {
  run_wrk corvus-browser-headers "$C_CORVUS" "corvus-default host, 13 browser request headers (with Host) and 4 cookies, one percent-encoded JSON" \
    -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
    -H "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" \
    -H "Accept-Language: ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7" \
    -H "Accept-Encoding: gzip, deflate, br, zstd" \
    -H 'sec-ch-ua: "Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"' \
    -H "sec-ch-ua-mobile: ?0" \
    -H 'sec-ch-ua-platform: "Windows"' \
    -H "Sec-Fetch-Dest: document" \
    -H "Sec-Fetch-Mode: navigate" \
    -H "Sec-Fetch-Site: same-origin" \
    -H "Upgrade-Insecure-Requests: 1" \
    -H "Referer: http://$H_PLAIN/articles/2026/12/index.html?page=2" \
    -H "Cookie: _ga=GA1.1.1234567890.1734567890; _ga_ABC123=GS1.1.1734567890.3.1.1734567999.0.0.0; session=4f9c1e2a7b3d4c5e8f6a9b0c1d2e3f4a; prefs=%7B%22lang%22%3A%22ko%22%2C%22theme%22%3A%22dark%22%7D" \
    "http://$H_PLAIN/"
}

s_protected() {
  log "corvus-protected: IP list (1000 CIDRs), rate limit, host"
  local body list rl host n=0
  # ~1000 CIDRs that never contain the client (10.x.y.0/24 + a few IPv6 networks)
  body=$(python3 -c '
import json
items = ["10.%d.%d.0/24" % (i // 256, i % 256) for i in range(990)] + ["2001:db8:%x::/48" % i for i in range(10)]
print(json.dumps({"name": "bench-blocklist", "items": items}))')
  list=$(create /api/ip-lists "$body" "d['ip_list']['id']")
  rl=$(create /api/rate-limits '{"name":"bench-rl","requests_per_second":100000,"burst":100000}' "d['rate_limit']['id']")
  host=$(create /api/proxy-hosts "$(host_body $H_PROT ",\"block_exploits\":true,\"security_headers\":\"basic\",\"rate_limit_id\":$rl")" "d['proxy_host']['id']")
  # 30 block rules scoped to this host; none matches the benchmark request (GET / with wrk's
  # headers). String operators other than in/not_in take exactly one value.
  python3 - "$list" "$host" > "$WORK/rules.jsonl" <<'PY'
import json, sys
lst, host = sys.argv[1], int(sys.argv[2])
c = lambda f, op, v=None, **kw: dict(field=f, operator=op, **({"value": v} if v is not None else {}), **kw)
conds = [
    # path (8)
    [c("http.path", "in", ["/wp-admin/", "/wp-login.php"])],
    [c("http.path", "starts_with", ["/admin-internal"])],
    [c("http.path", "eq", ["/xmlrpc.php"])],
    [c("http.path", "ends_with", [".bak"])],
    [c("http.path", "contains", ["/.svn/"])],
    [c("http.path", "matches", ["(?i)^/(?:phpmyadmin|pma|myadmin)"])],
    [c("http.path", "matches", ["(?i)\\.(?:asp|aspx|jsp|cgi)$"])],
    [c("http.path", "starts_with", ["/api/internal"]), c("http.method", "in", ["POST", "PUT", "DELETE"])],
    # query (6)
    [c("http.query", "contains", ["cmd="])],
    [c("http.query", "contains", ["../"])],
    [c("http.query", "matches", ["(?i)(?:^|&)debug=(?:1|true)"])],
    [c("http.query", "matches", ["(?i)base64_decode|eval\\("])],
    [c("http.query", "starts_with", ["__proto__"])],
    [c("http.query", "ends_with", ["%00"])],
    # headers, user agent, referer, method, host, scheme (10)
    [c("http.header", "exists", name="X-Bench-Evil")],
    [c("http.header", "eq", ["1"], name="X-Debug-Mode")],
    [c("http.header", "contains", ["${jndi"], name="X-Api-Version")],
    [c("http.header", "matches", ["(?i)^(?:gopher|dict)://"], name="X-Original-URL")],
    [c("http.user_agent", "matches", ["(?i)sqlmap|nikto|masscan|zgrab|nuclei"])],
    [c("http.user_agent", "contains", ["python-requests/0."])],
    [c("http.referer", "contains", ["casino-spam.example"])],
    [c("http.method", "in", ["TRACE", "TRACK", "CONNECT"])],
    [c("http.host", "eq", ["internal.bench-protected.test"])],
    [c("http.scheme", "in", ["https"]), c("http.path", "starts_with", ["/insecure-only"])],
    # client IP / country (6), one with the ~1000-CIDR list
    [c("ip.src", "in", ["list:" + lst])],
    [c("ip.src", "in", ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"])],
    [c("ip.src", "in", ["100.64.0.0/10"]), c("http.path", "starts_with", ["/"])],
    [c("ip.country", "in", ["KP", "IR"])],
    [c("ip.src", "not_in", ["127.0.0.0/8", "::1/128"]), c("http.path", "starts_with", ["/localonly"])],
    [c("ip.src", "in", ["169.254.0.0/16", "fe80::/10"])],
]
assert len(conds) == 30, len(conds)
for i, g in enumerate(conds):
    print(json.dumps({"name": "bench-rule-%02d" % i, "action": "block", "scope": "hosts", "host_ids": [host],
                      "expression": {"groups": [g]}}))
PY
  log "corvus-protected: creating 30 security rules"
  while IFS= read -r body; do
    create /api/security-rules "$body" "d['rule']['id']" >/dev/null
    n=$((n + 1))
  done < "$WORK/rules.jsonl"
  log "corvus-protected: $n rules created, checking the host"
  wait_200 "http://$H_PROT/" || die "protected host not reachable"
  [ "$(code "http://$H_PROT/admin-internal/x")" = 403 ] || die "rule not effective (/admin-internal not blocked)"
  [ "$(code "http://$H_PROT/.env")" = 403 ] || die "block exploits not effective (/.env not blocked)"
  grep -qi '^x-content-type-options: nosniff' < <("${CURL[@]}" -D - -o /dev/null "http://$H_PROT/") || die "security headers missing"
  run_wrk corvus-protected "$C_CORVUS" "30 block rules (1000-CIDR IP list), block exploits, security headers basic, rate limit 100k r/s" "http://$H_PROT/"
}

# Block exploits on and nothing else (no rules, lists, headers or rate limit): the Corvus
# counterpart of nginx-modsec-crs-block, as corvus-default (exploit patterns detect-only) is the
# counterpart of nginx-modsec-crs-detect. corvus-protected adds rules, a list, headers and a rate
# limit on top.
s_block_exploits() {
  log "corvus-block-exploits: creating host $H_BLOCKX"
  create /api/proxy-hosts "$(host_body $H_BLOCKX ',"block_exploits":true')" "d['proxy_host']['id']" >/dev/null
  wait_200 "http://$H_BLOCKX/" || die "host $H_BLOCKX not reachable"
  local c
  c=$(code "http://$H_BLOCKX/?$ATTACK_QUERY")
  [ "$c" = 403 ] || die "block exploits not active: the attack request (SQL injection and script tag) answered $c, not 403"
  run_wrk corvus-block-exploits "$C_CORVUS" "a host with block exploits on and nothing else (no rules, lists, headers or rate limit); the attack request was answered 403 before the run" \
    "http://$H_BLOCKX/"
}

s_https_keepalive() {
  wait_200 "https://$H_PLAIN/" || die "HTTPS not reachable"
  local tls
  tls=$(tls_info 443 "$H_PLAIN")
  run_wrk corvus-https-keepalive "$C_CORVUS" "corvus-default host over HTTPS, ECDSA P-256 ($tls), keep-alive" "https://$H_PLAIN/"
}

s_https_newconn() {
  wait_200 "https://$H_PLAIN/" || die "HTTPS not reachable"
  local tls
  tls=$(tls_info 443 "$H_PLAIN")
  run_wrk corvus-https-newconn "$C_CORVUS" "HTTPS with Connection: close: one full TLS handshake per request (no session resumption), ECDSA P-256 ($tls)" \
    -H "Connection: close" "https://$H_PLAIN/"
}

s_queue() {
  log "corvus-queue: creating the access queue and host"
  local wr qj r adm ua
  wr=$(create /api/waitrooms '{"name":"bench-queue","capacity":1000000,"active_ttl":7200,"refresh":3600,"max_new_per_ip":0}' "d['waitroom']['id']")
  create /api/proxy-hosts "$(host_body $H_QUEUE ",\"waitroom_id\":$wr,\"waitroom_path\":\"/\"")" "d['proxy_host']['id']" >/dev/null
  qj="$WORK/qjar"
  # Queue cookies are bound to the browser (User-Agent), so curl and wrk must send the
  # same one: wrk sends none by default, and curl's cookie would then get 429 (cookie check).
  ua="User-Agent: corvus-bench"
  # 1st request: signed queue cookie (cookie check, no Redis); 2nd: enters the queue → admitted
  log "corvus-queue: obtaining an admission cookie"
  for _ in $(seq 1 60); do [ "$(code -H "$ua" -c "$qj" -b "$qj" "http://$H_QUEUE/")" = 429 ] && break; sleep 1; done
  r=$("${CURL[@]}" -H "$ua" -D - -o /dev/null -c "$qj" -b "$qj" "http://$H_QUEUE/" | tr -d '\r' || true)
  adm=$(echo "$r" | sed -n 's/^[Ss]et-[Cc]ookie: \(corvus_a_bench_queue=[^;]*\).*/\1/p' | head -1)
  if [ -z "$adm" ]; then
    # 200 without an admission cookie: the queue lets everyone through. It fails open when its
    # Redis scripts cannot run (gateway log: "redis unavailable ... policy=fail-open").
    case "$(echo "$r" | head -1)" in
      *" 200"*) die "the access queue is not enforced: a request got 200 without an admission cookie (queue failing open; see the gateway log for 'redis unavailable')";;
      *) die "no admission cookie (response: $(echo "$r" | head -1))";;
    esac
  fi
  [ "$(code -H "$ua" -H "Cookie: $adm" "http://$H_QUEUE/")" = 200 ] || die "admission cookie not accepted"
  run_wrk corvus-queue "$C_CORVUS" "access queue (capacity 1M), admitted session cookie (signed-token fast path; Redis heartbeat at most hourly)" \
    -H "$ua" -H "Cookie: $adm" "http://$H_QUEUE/"
}

s_challenge() {
  log "corvus-challenge-pass: creating the host and the challenge rule"
  local host p tok v pass ua
  # The pass cookie is bound to the browser (User-Agent), so curl and wrk must send the same one.
  ua="User-Agent: corvus-bench"
  host=$(create /api/proxy-hosts "$(host_body $H_CHAL "")" "d['proxy_host']['id']")
  create /api/security-rules "{\"name\":\"bench-challenge\",\"action\":\"challenge\",\"challenge_mode\":\"cookie\",\"scope\":\"hosts\",\"host_ids\":[$host],\"expression\":{\"groups\":[[{\"field\":\"http.path\",\"operator\":\"starts_with\",\"value\":[\"/\"]}]]}}" "d['rule']['id']" >/dev/null
  log "corvus-challenge-pass: obtaining a pass cookie"
  p=""
  for _ in $(seq 1 60); do
    # without "Accept: text/html" the gateway answers a non-browser client with JSON, not the page
    p=$("${CURL[@]}" -H "$ua" -H 'Accept: text/html' "http://$H_CHAL/" || true)
    grep -q 'name="t"' <<<"$p" && break
    sleep 1
  done
  tok=$(echo "$p" | sed -n 's/.*name="t" value="\([^"]*\)".*/\1/p' | head -1)
  [ -n "$tok" ] || die "no challenge page"
  v=$("${CURL[@]}" -H "$ua" -o /dev/null -D - --data-urlencode "t=$tok" --data-urlencode "c=" --data-urlencode "r=/" "http://$H_CHAL/__corvus/challenge/verify" | tr -d '\r' || true)
  pass=$(echo "$v" | sed -n 's/^[Ss]et-[Cc]ookie: \(__corvus_ch=[^;]*\).*/\1/p' | head -1)
  [ -n "$pass" ] || die "no pass cookie (verify answered: $(echo "$v" | head -1))"
  [ "$(code -H "$ua" -H "Cookie: $pass" "http://$H_CHAL/")" = 200 ] || die "pass cookie not accepted"
  [ "$(code -H "$ua" "http://$H_CHAL/")" = 403 ] || die "challenge not active without the cookie"
  run_wrk corvus-challenge-pass "$C_CORVUS" "cookie-mode challenge on every path, requests carry a valid pass cookie" \
    -H "$ua" -H "Cookie: $pass" "http://$H_CHAL/"
}

CORVUS_SCENARIOS="corvus-default corvus-browser-headers corvus-block-exploits corvus-protected corvus-https-keepalive corvus-https-newconn corvus-queue corvus-challenge-pass"
need_corvus=""
for s in $CORVUS_SCENARIOS; do want "$s" && need_corvus=1; done
if [ -n "$need_corvus" ]; then
  log "=== corvus setup"
  rm -f "$WORK/reason"
  set +e
  ( set -e; s_corvus_setup )
  set -e
  CORVUS_VERSION=$(cat "$WORK/corvus_version" 2>/dev/null || true)
  CORVUS_WORKERS=$(cat "$WORK/corvus_workers" 2>/dev/null || true)
  if [ -e "$WORK/corvus_ready" ]; then
    log "Corvus $CORVUS_VERSION ($CORVUS_WORKERS OpenResty workers)"
    scenario corvus-default s_default
    scenario corvus-browser-headers s_browser_headers
    scenario corvus-block-exploits s_block_exploits
    scenario corvus-protected s_protected
    scenario corvus-https-keepalive s_https_keepalive
    scenario corvus-https-newconn s_https_newconn
    scenario corvus-queue s_queue
    scenario corvus-challenge-pass s_challenge
  else
    reason="Corvus setup failed: $(cat "$WORK/reason" 2>/dev/null || echo unknown)"
    for s in $CORVUS_SCENARIOS; do want "$s" && skip "$s" "$reason"; done
  fi
fi

# ---------------------------------------------------------------- Nginx Proxy Manager

# The same backend behind Nginx Proxy Manager with its defaults, set up through its API as a
# user would in the UI. NPM proxies with proxy_pass to a variable (no keep-alive upstream pool)
# and writes a per-host access log file.
timeout 60 docker rm -f "$C_CORVUS" >/dev/null 2>&1 || true
NPM_VERSION=""; NPM_WORKERS=""
npm_api() { "${CURL[@]}" -H 'Content-Type: application/json' "$@"; }
s_npm_setup() {
  timeout 300 docker pull -q "$NPM_IMAGE" >/dev/null || die "cannot pull $NPM_IMAGE"
  log "npm: starting $NPM_IMAGE on CPUs ${GW_CPUS:-any}"
  # shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
  timeout 60 docker run -d --name "$C_NPM" --network host $(cpuset "$GW_CPUS") \
    -v "$VOL_NPM:/data" -v "$VOL_NPM_LE:/etc/letsencrypt" "$NPM_IMAGE" >/dev/null || die "cannot start NPM"
  local st="" pw tok r h
  for _ in $(seq 1 90); do
    st=$("${CURL[@]}" --max-time 3 http://127.0.0.1:81/api/ 2>/dev/null || true)
    case "$st" in *'"status":"OK"'*) break;; esac
    sleep 2
  done
  case "$st" in
    *'"status":"OK"'*) ;;
    *) timeout 10 docker logs "$C_NPM" 2>&1 | tail -20 >&2 || true; die "NPM API not ready";;
  esac
  echo "$st" | js "'%d.%d.%d' % (d['version']['major'], d['version']['minor'], d['version']['revision'])" > "$WORK/npm_version"
  pw="Bench-$(openssl rand -hex 12)"
  # NPM 2.17 has no default account: the first user is created without authentication
  r=$(npm_api -X POST http://127.0.0.1:81/api/users -d "$(python3 -c 'import json,sys; print(json.dumps({"name":"Bench","nickname":"bench","email":"bench@corvus.test","roles":["admin"],"is_disabled":False,"auth":{"type":"password","secret":sys.argv[1]}}))' "$pw")") || die "NPM: create user"
  echo "$r" | js "d['id']" >/dev/null || die "NPM: create user failed: $(echo "$r" | head -c 300)"
  tok=$(npm_api -X POST http://127.0.0.1:81/api/tokens -d "$(python3 -c 'import json,sys; print(json.dumps({"identity":"bench@corvus.test","secret":sys.argv[1]}))' "$pw")" | js "d['token']") || die "NPM: login failed"
  for h in "$H_NPM false" "$H_NPMX true"; do
    set -- $h
    r=$(npm_api -X POST http://127.0.0.1:81/api/nginx/proxy-hosts -H "Authorization: Bearer $tok" -d "$(python3 -c '
import json, sys
print(json.dumps({"domain_names": [sys.argv[1]], "forward_scheme": "http", "forward_host": "127.0.0.1",
  "forward_port": int(sys.argv[2]), "access_list_id": 0, "certificate_id": 0, "ssl_forced": False,
  "caching_enabled": False, "block_exploits": sys.argv[3] == "true", "allow_websocket_upgrade": False,
  "http2_support": False, "hsts_enabled": False, "hsts_subdomains": False, "meta": {},
  "advanced_config": "", "locations": []}))' "$1" "$BACKEND_PORT" "$2")") || die "NPM: create host $1"
    echo "$r" | js "d['id']" >/dev/null || die "NPM: create host $1 failed: $(echo "$r" | head -c 300)"
    wait_200 "http://$1/" || die "NPM host $1 not reachable"
  done
  # NPM's "worker_processes auto" counts the machine's CPUs, not the container's cpuset, and would
  # run more workers than the pinned CPUs. Match the workers to the gateway CPUs, as Corvus and the
  # nginx baseline do, so the comparison is about the configuration and not about oversubscription.
  if [ -n "$GW_CPUS" ]; then
    timeout 30 docker exec "$C_NPM" sh -c "sed -i 's/^worker_processes .*/worker_processes $GW_VCPUS;/' /etc/nginx/nginx.conf && nginx -t -q && nginx -s reload" \
      || die "NPM: cannot set worker_processes"
    sleep 3
    wait_200 "http://$H_NPM/" || die "NPM not reachable after the reload"
  fi
  timeout 10 docker top "$C_NPM" | grep -c "nginx: worker process$" > "$WORK/npm_workers" || true
  touch "$WORK/npm_ready"
}
s_npm_default() {
  run_wrk npm-default "$C_NPM" "Nginx Proxy Manager $NPM_VERSION, proxy host with defaults (per-host access log, no upstream keep-alive), workers matched to the gateway CPUs" "http://$H_NPM/"
}
s_npm_exploits() {
  run_wrk npm-block-exploits "$C_NPM" "Nginx Proxy Manager $NPM_VERSION, \"Block Common Exploits\" on" "http://$H_NPMX/"
}
NPM_SCENARIOS="npm-default npm-block-exploits"
need_npm=""
for s in $NPM_SCENARIOS; do want "$s" && need_npm=1; done
if [ -n "$need_npm" ]; then
  log "=== npm setup"
  rm -f "$WORK/reason"
  set +e
  ( set -e; s_npm_setup )
  set -e
  NPM_VERSION=$(cat "$WORK/npm_version" 2>/dev/null || true)
  NPM_WORKERS=$(cat "$WORK/npm_workers" 2>/dev/null || true)
  if [ -e "$WORK/npm_ready" ]; then
    log "Nginx Proxy Manager $NPM_VERSION ($NPM_WORKERS nginx workers)"
    scenario npm-default s_npm_default
    scenario npm-block-exploits s_npm_exploits
  else
    reason="NPM setup failed: $(cat "$WORK/reason" 2>/dev/null || echo unknown)"
    for s in $NPM_SCENARIOS; do want "$s" && skip "$s" "$reason"; done
  fi
  timeout 60 docker rm -f "$C_NPM" >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------- Traefik

# The same backend behind Traefik Proxy, configured with the file provider. Traefik keeps its
# defaults (keep-alive connections to the backend, X-Forwarded-* headers, Go runtime threads
# from the container's CPU set). Two settings differ from the defaults: the access log, off by
# default in Traefik, is switched on (buffered file) because every other gateway in this
# benchmark writes one; and the periodic check for a new version (checkNewVersion, an outbound
# request that is not part of the request path) is switched off so that it cannot fall into a
# measured run.
# Traefik has no WAF: traefik-middlewares (rate limit + response headers) is its closest
# built-in "with protection" setup and is not equivalent to corvus-protected. Traefik with the
# Coraza http-wasm plugin and the CRS was tried and left out (it ran out of memory under the
# benchmark's concurrency, see docs/benchmark.md).
TRAEFIK_VERSION=""; TRAEFIK_GO=""
s_traefik_setup() {
  timeout 300 docker pull -q "$TRAEFIK_IMAGE" >/dev/null || die "cannot pull $TRAEFIK_IMAGE"
  gen_cert
  cat > "$WORK/traefik.yml" <<EOF
global:
  checkNewVersion: false
  sendAnonymousUsage: false
entryPoints:
  web:
    address: ":$TRAEFIK_PORT"
  websecure:
    address: ":$TRAEFIK_TLS_PORT"
providers:
  file:
    filename: /etc/traefik/dynamic.yml
    watch: false
accessLog:
  filePath: /tmp/access.log
  bufferingSize: 100
EOF
  cat > "$WORK/traefik-dynamic.yml" <<EOF
http:
  routers:
    plain:
      rule: "Host(\`$H_TRAEFIK\`)"
      entryPoints: [web]
      service: backend
    plain-tls:
      rule: "Host(\`$H_TRAEFIK\`)"
      entryPoints: [websecure]
      service: backend
      tls: {}
    middlewares:
      rule: "Host(\`$H_TRAEFIK_MW\`)"
      entryPoints: [web]
      service: backend
      middlewares: [bench-ratelimit, bench-headers]
  services:
    backend:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:$BACKEND_PORT"
  middlewares:
    bench-ratelimit:
      rateLimit:
        average: 100000
        period: 1s
        burst: 100000
    bench-headers:
      headers:
        contentTypeNosniff: true
        customFrameOptionsValue: SAMEORIGIN
        referrerPolicy: strict-origin-when-cross-origin
        permissionsPolicy: "browsing-topics=()"
tls:
  certificates:
    - certFile: /etc/traefik/cert.pem
      keyFile: /etc/traefik/key.pem
EOF
  log "traefik: starting $TRAEFIK_IMAGE on CPUs ${GW_CPUS:-any}"
  # shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
  timeout 60 docker run -d --name "$C_TRAEFIK" --network host $(cpuset "$GW_CPUS") \
    -v "$WORK/traefik.yml:/etc/traefik/traefik.yml:ro" -v "$WORK/traefik-dynamic.yml:/etc/traefik/dynamic.yml:ro" \
    -v "$WORK/cert.pem:/etc/traefik/cert.pem:ro" -v "$WORK/key.pem:/etc/traefik/key.pem:ro" \
    "$TRAEFIK_IMAGE" >/dev/null || die "cannot start Traefik"
  if ! wait_200 "http://$H_TRAEFIK:$TRAEFIK_PORT/"; then
    timeout 10 docker logs "$C_TRAEFIK" 2>&1 | tail -20 >&2 || true
    die "Traefik host $H_TRAEFIK not reachable"
  fi
  local v
  v=$(timeout 10 docker exec "$C_TRAEFIK" traefik version 2>/dev/null || true)
  sed -n 's/^Version: *//p' <<<"$v" | head -1 > "$WORK/traefik_version"
  sed -n 's/^Go version: *//p' <<<"$v" | head -1 > "$WORK/traefik_go"
  # an unknown host must not reach the backend (the routers match by Host)
  [ "$(code -H 'Host: bench-unknown.test' "http://127.0.0.1:$TRAEFIK_PORT/")" = 404 ] || die "Traefik routes an unknown host"
  touch "$WORK/traefik_ready"
}
# The four Traefik scenarios share one container: each starts with an empty access log, so the
# file in the container's writable layer does not grow with the number and length of the runs.
# Traefik opens the file for appending, so truncating it while it is open is safe.
traefik_log_reset() {
  timeout 10 docker exec "$C_TRAEFIK" sh -c ': > /tmp/access.log' || die "cannot truncate the Traefik access log"
}
# After a run the log must have been written, otherwise Traefik did less work than the others.
traefik_log_check() {
  timeout 10 docker exec "$C_TRAEFIK" sh -c '[ -s /tmp/access.log ]' || die "Traefik wrote no access log during the run"
}
s_traefik_default() {
  traefik_log_reset
  run_wrk traefik-default "$C_TRAEFIK" "Traefik $TRAEFIK_VERSION, one router and service (file provider), defaults plus a buffered access log file" \
    "http://$H_TRAEFIK:$TRAEFIK_PORT/"
  traefik_log_check
}
s_traefik_middlewares() {
  wait_200 "http://$H_TRAEFIK_MW:$TRAEFIK_PORT/" || die "Traefik host $H_TRAEFIK_MW not reachable"
  grep -qi '^x-content-type-options: nosniff' < <("${CURL[@]}" -D - -o /dev/null "http://$H_TRAEFIK_MW:$TRAEFIK_PORT/") || die "headers middleware not effective"
  traefik_log_reset
  run_wrk traefik-middlewares "$C_TRAEFIK" "Traefik $TRAEFIK_VERSION, rateLimit middleware (100k r/s, never triggered) and headers middleware (the four headers of Corvus' basic set); no WAF, not equivalent to corvus-protected" \
    "http://$H_TRAEFIK_MW:$TRAEFIK_PORT/"
  traefik_log_check
}
# The HTTPS scenarios must use the benchmark's ECDSA certificate, not Traefik's generated default.
traefik_tls_ready() {
  wait_200 "https://$H_TRAEFIK:$TRAEFIK_TLS_PORT/" || die "Traefik HTTPS not reachable"
  local subj
  subj=$(echo | timeout 10 openssl s_client -connect "127.0.0.1:$TRAEFIK_TLS_PORT" -servername "$H_TRAEFIK" 2>/dev/null | openssl x509 -noout -subject 2>/dev/null || true)
  case "$subj" in *"$H_PLAIN"*) ;; *) die "Traefik does not serve the benchmark certificate ($subj)";; esac
}
s_traefik_https_keepalive() {
  traefik_tls_ready
  local tls
  tls=$(tls_info "$TRAEFIK_TLS_PORT" "$H_TRAEFIK")
  traefik_log_reset
  run_wrk traefik-https-keepalive "$C_TRAEFIK" "traefik-default router over HTTPS, the same ECDSA P-256 certificate as Corvus ($tls), keep-alive" \
    "https://$H_TRAEFIK:$TRAEFIK_TLS_PORT/"
  traefik_log_check
}
s_traefik_https_newconn() {
  traefik_tls_ready
  local tls
  tls=$(tls_info "$TRAEFIK_TLS_PORT" "$H_TRAEFIK")
  traefik_log_reset
  run_wrk traefik-https-newconn "$C_TRAEFIK" "HTTPS with Connection: close: one full TLS handshake per request (no session resumption), the same ECDSA P-256 certificate as Corvus ($tls)" \
    -H "Connection: close" "https://$H_TRAEFIK:$TRAEFIK_TLS_PORT/"
  traefik_log_check
}
TRAEFIK_SCENARIOS="traefik-default traefik-middlewares traefik-https-keepalive traefik-https-newconn"
need_traefik=""
for s in $TRAEFIK_SCENARIOS; do want "$s" && need_traefik=1; done
if [ -n "$need_traefik" ]; then
  # one gateway at a time on the gateway CPUs
  timeout 60 docker rm -f "$C_CORVUS" "$C_NPM" >/dev/null 2>&1 || true
  log "=== traefik setup"
  rm -f "$WORK/reason"
  set +e
  ( set -e; s_traefik_setup )
  set -e
  TRAEFIK_VERSION=$(cat "$WORK/traefik_version" 2>/dev/null || true)
  TRAEFIK_GO=$(cat "$WORK/traefik_go" 2>/dev/null || true)
  if [ -e "$WORK/traefik_ready" ]; then
    log "Traefik $TRAEFIK_VERSION ($TRAEFIK_GO)"
    scenario traefik-default s_traefik_default
    scenario traefik-middlewares s_traefik_middlewares
    scenario traefik-https-keepalive s_traefik_https_keepalive
    scenario traefik-https-newconn s_traefik_https_newconn
  else
    reason="Traefik setup failed: $(cat "$WORK/reason" 2>/dev/null || echo unknown)"
    for s in $TRAEFIK_SCENARIOS; do want "$s" && skip "$s" "$reason"; done
  fi
  timeout 60 docker rm -f "$C_TRAEFIK" >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------- nginx + ModSecurity v3 + OWASP CRS

# The CRS project's image (nginx, ModSecurity v3 and the OWASP CRS 4) with the ModSecurity and
# CRS configuration that its entrypoint writes from the image defaults: paranoia level 1,
# anomaly scoring with an inbound threshold of 5, request and response body inspection on, audit
# log of relevant (4xx/5xx) transactions to stdout. Only SecRuleEngine differs between the two
# scenarios (DetectionOnly or On). The image's own nginx server template is not used: it sends
# "Connection: close" to the backend (no keep-alive pool) and adds CORS headers, so nginx runs
# with a configuration like nginx-baseline's (keep-alive upstream, buffered access log) plus
# "modsecurity on" with the rules file the entrypoint generated (/etc/modsecurity.d/setup.conf).
# Requests are sent with a host name: CRS rule 920350 flags a numeric IP address in the Host
# header (as wrk sends for a URL with 127.0.0.1) and every request would then write an audit
# log record. ModSecurity writes the matches of a transaction to its JSON audit log (stdout,
# docker logs), in detection mode too.
MODSEC_NGINX=""; MODSEC_LIB=""; MODSEC_CONNECTOR=""; MODSEC_CRS=""; MODSEC_CRS_RULES=""; AUDIT0=""
s_modsec_setup() {
  timeout 300 docker pull -q "$MODSEC_IMAGE" >/dev/null || die "cannot pull $MODSEC_IMAGE"
  touch "$WORK/modsec_ready"
}
s_modsec() { # scenario-name SecRuleEngine-value
  local name=$1 engine=$2 v c n0 n1 workers
  timeout 60 docker rm -f "$C_MODSEC" >/dev/null 2>&1 || true
  cat > "$WORK/modsec.conf" <<EOF
load_module modules/ngx_http_modsecurity_module.so;
worker_processes $NGX_WORKERS;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 8192; }
http {
    log_format main '\$remote_addr - \$remote_user [\$time_local] "\$request" \$status \$body_bytes_sent "\$http_referer" "\$http_user_agent" \$request_time';
    access_log /tmp/access.log main buffer=64k flush=1s;
    keepalive_timeout 65s;
    keepalive_requests 1000;
    modsecurity on;
    modsecurity_rules_file /etc/modsecurity.d/setup.conf;
    upstream backend {
        server 127.0.0.1:$BACKEND_PORT;
        keepalive 128;
    }
    server {
        listen $MODSEC_PORT;
        location / {
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_pass http://backend;
        }
    }
}
EOF
  log "$name: starting $MODSEC_IMAGE (SecRuleEngine $engine) on CPUs ${GW_CPUS:-any}"
  # shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
  timeout 60 docker run -d --name "$C_MODSEC" --network host $(cpuset "$GW_CPUS") \
    -e MODSEC_RULE_ENGINE="$engine" -e BLOCKING_PARANOIA=1 -e BACKEND="http://127.0.0.1:$BACKEND_PORT" \
    -v "$WORK/modsec.conf:/etc/nginx/bench.conf:ro" "$MODSEC_IMAGE" nginx -c /etc/nginx/bench.conf -g 'daemon off;' >/dev/null \
    || die "cannot start nginx with ModSecurity"
  if ! wait_200 "http://127.0.0.1:$MODSEC_PORT/"; then
    timeout 10 docker logs "$C_MODSEC" 2>&1 | tail -20 >&2 || true
    die "nginx with ModSecurity did not answer"
  fi
  # versions and the effective settings, read from the running container
  v=$(timeout 10 docker exec "$C_MODSEC" sh -c '
    nginx -v 2>&1
    ls /usr/local/modsecurity/lib/
    grep -ao "ModSecurity-nginx v[0-9.]*" /etc/nginx/modules/ngx_http_modsecurity_module.so | head -1
    sed -n "s|^SecComponentSignature \"OWASP_CRS/\(.*\)\"|crs \1|p" /etc/modsecurity.d/owasp-crs/rules/REQUEST-901-INITIALIZATION.conf
    grep -i "^SecRuleEngine" /etc/modsecurity.d/modsecurity.conf
    cd /etc/modsecurity.d/owasp-crs
    echo "pl_blocking $(grep -c "^ *setvar:tx.blocking_paranoia_level=1\"" crs-setup.conf)"
    echo "pl_detection $(grep -o "^ *setvar:tx.detection_paranoia_level=[0-9]*" crs-setup.conf | sed "s/.*=//" | sort -u | tr "\n" " ")"
    echo "crs_rule_ids $(cat rules/*.conf | grep -o "id:[0-9]*" | sort -u | wc -l)"' 2>/dev/null || true)
  sed -n 's|^nginx version: nginx/||p' <<<"$v" | head -1 > "$WORK/modsec_nginx"
  sed -n 's/^libmodsecurity\.so\.\([0-9]*\.[0-9]*\.[0-9]*\)$/\1/p' <<<"$v" | head -1 > "$WORK/modsec_lib"
  sed -n 's/^ModSecurity-nginx v//p' <<<"$v" | head -1 > "$WORK/modsec_connector"
  sed -n 's/^crs //p' <<<"$v" | head -1 > "$WORK/modsec_crs"
  [ -s "$WORK/modsec_lib" ] && [ -s "$WORK/modsec_crs" ] || die "cannot read the ModSecurity and CRS versions from the container"
  grep -qix "SecRuleEngine $engine" <<<"$v" || die "SecRuleEngine is not $engine in the generated modsecurity.conf"
  # exactly one uncommented "blocking_paranoia_level=1" line; detection level unset (it then
  # defaults to the blocking level) or 1
  grep -qx 'pl_blocking 1' <<<"$v" || die "CRS blocking paranoia level is not 1 in crs-setup.conf"
  grep -qxE 'pl_detection (1 )?' <<<"$v" || die "CRS detection paranoia level is not 1 in crs-setup.conf ($(grep '^pl_detection' <<<"$v"))"
  sed -n 's/^crs_rule_ids \([0-9][0-9]*\)$/\1/p' <<<"$v" | head -1 > "$WORK/modsec_crs_rules"
  # The measured request must not match any rule: ten of them, sent like wrk's (Host only, no
  # User-Agent or Accept; CRS has rules for a missing User-Agent or Accept at higher paranoia
  # levels), then no new audit log record. After the measured run the audit log is checked again
  # (modsec_no_audit_records). (docker logs: the audit log is on stdout, nginx's error log on
  # stderr.)
  n0=$(audit_records)
  for _ in $(seq 1 10); do
    [ "$(code -A '' -H 'Accept:' "http://$H_MODSEC:$MODSEC_PORT/")" = 200 ] || die "the plain request is not answered 200"
  done
  sleep 1
  n1=$(audit_records)
  [ "$n1" = "$n0" ] || die "the plain request matched CRS rules (audit log records: $n0 before, $n1 after ten requests)"
  # Activity check: the attack request must reach the CRS anomaly threshold (rule 949110 in its
  # audit log record) and be answered 403 in blocking mode, 200 in detection mode.
  n0=$(timeout 10 docker logs "$C_MODSEC" 2>/dev/null | grep -c '"ruleId":"949110"' || true)
  c=$(code "http://$H_MODSEC:$MODSEC_PORT/?$ATTACK_QUERY")
  case "$engine" in
    On) [ "$c" = 403 ] || die "ModSecurity not blocking: the attack request answered $c, not 403";;
    *) [ "$c" = 200 ] || die "ModSecurity in detection mode answered the attack request with $c, not 200";;
  esac
  sleep 1
  n1=$(timeout 10 docker logs "$C_MODSEC" 2>/dev/null | grep -c '"ruleId":"949110"' || true)
  [ "${n1:-0}" -gt "${n0:-0}" ] || die "no CRS match (rule 949110) in the audit log for the attack request: the WAF is not active"
  workers=$(timeout 10 docker top "$C_MODSEC" | grep -c "nginx: worker" || true)
  # the warm-up and the measured run must not add audit log records either: a record per
  # request (a rule that matches wrk's requests) would measure audit logging in DetectionOnly
  AUDIT0=$(audit_records)
  POST_MEASURE=modsec_no_audit_records run_wrk "$name" "$C_MODSEC" "nginx $(cat "$WORK/modsec_nginx") with ModSecurity $(cat "$WORK/modsec_lib") (ModSecurity-nginx $(cat "$WORK/modsec_connector")) and OWASP CRS $(cat "$WORK/modsec_crs") ($(cat "$WORK/modsec_crs_rules") rule ids across all paranoia levels), paranoia level 1, SecRuleEngine $engine, image defaults otherwise (anomaly threshold 5, request and response body inspection); keep-alive upstream, buffered access log, $workers workers; the attack request was answered $c with a CRS match (rule 949110) in the audit log before the run, and the warm-up and measured requests added no audit log record" \
    "http://$H_MODSEC:$MODSEC_PORT/"
}
audit_records() { timeout 10 docker logs "$C_MODSEC" 2>/dev/null | grep -c '^{"transaction"' || true; }
modsec_no_audit_records() {
  local n
  sleep 1
  n=$(audit_records)
  [ "$n" = "$AUDIT0" ] || die "the measured requests matched CRS rules (audit log records: $AUDIT0 before the warm-up, $n after the run)"
}
s_modsec_detect() { s_modsec nginx-modsec-crs-detect DetectionOnly; }
s_modsec_block() { s_modsec nginx-modsec-crs-block On; }
MODSEC_SCENARIOS="nginx-modsec-crs-detect nginx-modsec-crs-block"
need_modsec=""
for s in $MODSEC_SCENARIOS; do want "$s" && need_modsec=1; done
if [ -n "$need_modsec" ]; then
  timeout 60 docker rm -f "$C_CORVUS" "$C_NPM" "$C_TRAEFIK" >/dev/null 2>&1 || true
  log "=== modsecurity setup"
  rm -f "$WORK/reason"
  set +e
  ( set -e; s_modsec_setup )
  set -e
  if [ -e "$WORK/modsec_ready" ]; then
    scenario nginx-modsec-crs-detect s_modsec_detect
    timeout 60 docker rm -f "$C_MODSEC" >/dev/null 2>&1 || true
    scenario nginx-modsec-crs-block s_modsec_block
    timeout 60 docker rm -f "$C_MODSEC" >/dev/null 2>&1 || true
  else
    reason="ModSecurity setup failed: $(cat "$WORK/reason" 2>/dev/null || echo unknown)"
    for s in $MODSEC_SCENARIOS; do want "$s" && skip "$s" "$reason"; done
  fi
  MODSEC_NGINX=$(cat "$WORK/modsec_nginx" 2>/dev/null || true)
  MODSEC_LIB=$(cat "$WORK/modsec_lib" 2>/dev/null || true)
  MODSEC_CONNECTOR=$(cat "$WORK/modsec_connector" 2>/dev/null || true)
  MODSEC_CRS=$(cat "$WORK/modsec_crs" 2>/dev/null || true)
  MODSEC_CRS_RULES=$(cat "$WORK/modsec_crs_rules" 2>/dev/null || true)
fi

# ---------------------------------------------------------------- nginx + CrowdSec bouncer

# CrowdSec's OpenResty image with the Lua bouncer, asking a local CrowdSec API. The CrowdSec
# container runs the local API only (DISABLE_AGENT, DISABLE_ONLINE_API: no log processing, no
# Central API, no account, no blocklists from the network), so the decision list is empty during
# the run. The bouncer keeps the configuration shipped in the image (MODE=live: a request from
# an address that is not in the bouncer's cache asks the local API; CACHE_EXPIRATION=1 s); only
# API_URL and API_KEY are set. As for ModSecurity, nginx runs with a configuration like
# nginx-baseline's plus the image's crowdsec_openresty.conf (bouncer init, access-phase check).
# The local API runs on the gateway CPUs as well and is part of the setup: the CPU and memory
# columns are the sums of both containers (run_wrk samples both; the split is in the details).
CS_VERSION=""; CS_BOUNCER_VERSION=""; CS_OPENRESTY=""; CS_WORKERS=""
cscli() { timeout 30 docker exec "$C_CROWDSEC" cscli "$@"; }
s_crowdsec_setup() {
  timeout 300 docker pull -q "$CROWDSEC_IMAGE" >/dev/null || die "cannot pull $CROWDSEC_IMAGE"
  timeout 300 docker pull -q "$CS_OPENRESTY_IMAGE" >/dev/null || die "cannot pull $CS_OPENRESTY_IMAGE"
  local key ok="" v
  key=$(openssl rand -hex 16)
  cat > "$WORK/crowdsec.yaml.local" <<EOF
api:
  server:
    listen_uri: 127.0.0.1:$CS_LAPI_PORT
prometheus:
  enabled: false
EOF
  log "crowdsec: starting the local API ($CROWDSEC_IMAGE) on CPUs ${GW_CPUS:-any}"
  # shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
  timeout 60 docker run -d --name "$C_CROWDSEC" --network host $(cpuset "$GW_CPUS") \
    -e DISABLE_AGENT=true -e DISABLE_ONLINE_API=true -e NO_HUB_UPGRADE=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
    -e BOUNCER_KEY_bench="$key" -v "$WORK/crowdsec.yaml.local:/etc/crowdsec/config.yaml.local:ro" \
    "$CROWDSEC_IMAGE" >/dev/null || die "cannot start CrowdSec"
  for _ in $(seq 1 60); do
    [ "$(code --max-time 2 -H "X-Api-Key: $key" "http://127.0.0.1:$CS_LAPI_PORT/v1/decisions?ip=192.0.2.1")" = 200 ] && { ok=1; break; }
    sleep 1
  done
  if [ -z "$ok" ]; then
    timeout 10 docker logs "$C_CROWDSEC" 2>&1 | tail -20 >&2 || true
    die "CrowdSec local API not ready"
  fi
  v=$(cscli version 2>&1 || true)
  sed -n 's/^version: *v\{0,1\}\([0-9][0-9.]*\).*/\1/p' <<<"$v" | head -1 > "$WORK/cs_version"
  cat > "$WORK/cs-openresty.conf" <<EOF
worker_processes $NGX_WORKERS;
pcre_jit on;
error_log /dev/stderr warn;
events { worker_connections 8192; }
http {
    include mime.types;
    default_type application/octet-stream;
    client_body_temp_path /var/run/openresty/nginx-client-body;
    proxy_temp_path       /var/run/openresty/nginx-proxy;
    fastcgi_temp_path     /var/run/openresty/nginx-fastcgi;
    uwsgi_temp_path       /var/run/openresty/nginx-uwsgi;
    scgi_temp_path        /var/run/openresty/nginx-scgi;
    log_format main '\$remote_addr - \$remote_user [\$time_local] "\$request" \$status \$body_bytes_sent "\$http_referer" "\$http_user_agent" \$request_time';
    access_log /tmp/access.log main buffer=64k flush=1s;
    keepalive_timeout 65s;
    keepalive_requests 1000;
    include /etc/nginx/conf.d/crowdsec_openresty.conf;
    upstream backend {
        server 127.0.0.1:$BACKEND_PORT;
        keepalive 128;
    }
    server {
        listen $CS_BOUNCER_PORT;
        location / {
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_pass http://backend;
        }
    }
}
EOF
  log "crowdsec: starting the OpenResty bouncer ($CS_OPENRESTY_IMAGE) on CPUs ${GW_CPUS:-any}"
  # shellcheck disable=SC2046 # cpuset prints one flag per argument on purpose
  timeout 60 docker run -d --name "$C_CS_BOUNCER" --network host $(cpuset "$GW_CPUS") \
    -e API_URL="http://127.0.0.1:$CS_LAPI_PORT" -e API_KEY="$key" \
    -v "$WORK/cs-openresty.conf:/usr/local/openresty/nginx/conf/nginx.conf:ro" \
    "$CS_OPENRESTY_IMAGE" >/dev/null || die "cannot start the OpenResty bouncer"
  if ! wait_200 "http://127.0.0.1:$CS_BOUNCER_PORT/"; then
    timeout 10 docker logs "$C_CS_BOUNCER" 2>&1 | tail -20 >&2 || true
    die "OpenResty bouncer did not answer"
  fi
  v=$(timeout 10 docker exec "$C_CS_BOUNCER" sh -c '
    openresty -v 2>&1
    grep -o "crowdsec-openresty-bouncer/v[0-9.]*" /etc/nginx/conf.d/crowdsec_openresty.conf | head -1
    grep "^MODE=" /etc/crowdsec/bouncers/crowdsec-openresty-bouncer.conf' 2>/dev/null || true)
  sed -n 's|^nginx version: openresty/||p' <<<"$v" | head -1 > "$WORK/cs_openresty"
  sed -n 's|^crowdsec-openresty-bouncer/v||p' <<<"$v" | head -1 > "$WORK/cs_bouncer_version"
  sed -n 's/^MODE=//p' <<<"$v" | head -1 > "$WORK/cs_mode"
  timeout 10 docker top "$C_CS_BOUNCER" | grep -c "nginx: worker" > "$WORK/cs_workers" || true
  touch "$WORK/crowdsec_ready"
}
s_crowdsec() {
  local c="" list
  # activity check: a decision for the client address must be enforced (403) and, once deleted,
  # lifted again; the run itself starts with an empty decision list
  log "nginx-crowdsec-bouncer: checking that a ban decision for 127.0.0.1 is enforced"
  cscli decisions add --ip 127.0.0.1 --duration 10m --reason corvus-bench-check >/dev/null 2>&1 || die "cannot add a decision"
  for _ in $(seq 1 30); do
    c=$(code --max-time 2 "http://127.0.0.1:$CS_BOUNCER_PORT/")
    [ "$c" = 403 ] && break
    sleep 1
  done
  [ "$c" = 403 ] || die "bouncer not active: the banned address got $c, not 403"
  cscli decisions delete --ip 127.0.0.1 >/dev/null 2>&1 || die "cannot delete the decision"
  wait_200 "http://127.0.0.1:$CS_BOUNCER_PORT/" || die "still blocked after the decision was deleted"
  list=$(cscli decisions list -o json 2>/dev/null) || die "cannot list the decisions"
  case "$(tr -d '[:space:]' <<<"$list")" in null|"[]"|"") ;; *) die "the decision list is not empty: $(head -c 200 <<<"$list")";; esac
  run_wrk nginx-crowdsec-bouncer "$C_CS_BOUNCER $C_CROWDSEC" "OpenResty $CS_OPENRESTY with the CrowdSec Lua bouncer $CS_BOUNCER_VERSION (MODE=$(cat "$WORK/cs_mode" 2>/dev/null), image defaults) asking a local CrowdSec $CS_VERSION API (no agent, no Central API) with an empty decision list; keep-alive upstream, buffered access log, $CS_WORKERS workers; a ban decision for the client was enforced (403) and lifted before the run; CPU and memory are the sums of the OpenResty and the local API containers" \
    "http://127.0.0.1:$CS_BOUNCER_PORT/"
}
CROWDSEC_SCENARIOS="nginx-crowdsec-bouncer"
need_crowdsec=""
for s in $CROWDSEC_SCENARIOS; do want "$s" && need_crowdsec=1; done
if [ -n "$need_crowdsec" ]; then
  timeout 60 docker rm -f "$C_CORVUS" "$C_NPM" "$C_TRAEFIK" "$C_MODSEC" >/dev/null 2>&1 || true
  log "=== crowdsec setup"
  rm -f "$WORK/reason"
  set +e
  ( set -e; s_crowdsec_setup )
  set -e
  CS_VERSION=$(cat "$WORK/cs_version" 2>/dev/null || true)
  CS_BOUNCER_VERSION=$(cat "$WORK/cs_bouncer_version" 2>/dev/null || true)
  CS_OPENRESTY=$(cat "$WORK/cs_openresty" 2>/dev/null || true)
  CS_WORKERS=$(cat "$WORK/cs_workers" 2>/dev/null || true)
  if [ -e "$WORK/crowdsec_ready" ]; then
    log "CrowdSec $CS_VERSION, OpenResty $CS_OPENRESTY with bouncer $CS_BOUNCER_VERSION ($CS_WORKERS workers)"
    scenario nginx-crowdsec-bouncer s_crowdsec
  else
    reason="CrowdSec setup failed: $(cat "$WORK/reason" 2>/dev/null || echo unknown)"
    for s in $CROWDSEC_SCENARIOS; do want "$s" && skip "$s" "$reason"; done
  fi
  timeout 60 docker rm -f "$C_CS_BOUNCER" "$C_CROWDSEC" >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------- report

log "writing the report"
COMMIT=$(git -C "$(dirname "$0")" rev-parse --short HEAD 2>/dev/null || echo unknown)
WRK_VERSION=$(timeout 5 wrk -v 2>&1 < /dev/null | head -1 | cut -c1-80 || true)
KERNEL=$(uname -r)
RUN_DATE=$(date -u +%Y-%m-%d)
timeout 60 python3 - "$RESULTS" "$OUT_DIR" <<PY
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
out = sys.argv[2]
gw_vcpus = $GW_VCPUS
env = {
    "corvus_image": "$CORVUS_IMAGE", "corvus_version": "$CORVUS_VERSION", "commit": "$COMMIT",
    "nginx_image": "$NGINX_IMAGE", "npm_image": "$NPM_IMAGE", "npm_version": "$NPM_VERSION", "npm_nginx_workers": "$NPM_WORKERS",
    "traefik_image": "$TRAEFIK_IMAGE", "traefik_version": "$TRAEFIK_VERSION", "traefik_go": "$TRAEFIK_GO", "wrk": "$WRK_VERSION", "date": "$RUN_DATE",
    "modsec_image": "$MODSEC_IMAGE", "modsec_nginx_version": "$MODSEC_NGINX", "modsecurity_version": "$MODSEC_LIB",
    "modsecurity_nginx_version": "$MODSEC_CONNECTOR", "crs_version": "$MODSEC_CRS", "crs_rule_ids": "$MODSEC_CRS_RULES", "nginx_waf_workers": "$NGX_WORKERS",
    "crowdsec_image": "$CROWDSEC_IMAGE", "crowdsec_version": "$CS_VERSION", "crowdsec_openresty_image": "$CS_OPENRESTY_IMAGE",
    "crowdsec_openresty_version": "$CS_OPENRESTY", "crowdsec_bouncer_version": "$CS_BOUNCER_VERSION",
    "kernel": "$KERNEL", "nproc": $NPROC, "cpu_model": "$CPU_MODEL",
    "cpus": {"wrk": "${WRK_CPUS:-any}", "backend": "${BACKEND_CPUS:-any}", "gateway": "${GW_CPUS:-any}"},
    "gateway_vcpus": gw_vcpus, "wrk_threads": $WRK_THREADS, "connections": $CONNECTIONS,
    "duration_s": $DUR_S, "warmup_s": $WARM_S,
    "corvus_openresty_workers": "$CORVUS_WORKERS", "baseline_nginx_workers": "$BASELINE_WORKERS",
}
base = next((r["rps"] for r in rows if r["scenario"] == "nginx-baseline" and not r.get("skipped")), None)
for r in rows:
    if r.get("skipped"):
        continue
    r["rps_per_vcpu"] = round(r["rps"] / gw_vcpus, 1)
    r["vs_baseline_pct"] = round(100 * r["rps"] / base, 1) if base else None
    if r["scenario"] in ("corvus-https-newconn", "traefik-https-newconn"):
        r["handshakes_per_s"] = r["rps"]
json.dump({"environment": env, "results": rows}, open(out + "/bench-results.json", "w"), indent=2)

f = lambda v, fmt="{:,.0f}": "–" if v is None else fmt.format(v)
lines = [
    "## Corvus benchmark",
    "",
    "Corvus **%s** (commit \`%s\`), %d connections, %d s per scenario after a %d s warm-up." % (env["corvus_version"] or "?", env["commit"], env["connections"], env["duration_s"], env["warmup_s"]),
    "",
    "| Scenario | req/s | req/s per gateway vCPU | p50 | p90 | p99 | CPU % (mean) | Peak MB | vs nginx | Errors |",
    "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
]
for r in rows:
    if r.get("skipped"):
        lines.append("| %s | skipped | | | | | | | | |" % r["scenario"])
        continue
    rps = f(r["rps"]) + (" (handshakes/s)" if "handshakes_per_s" in r else "")
    err = r["non_2xx"] + r["socket_errors"]
    lines.append("| %s | %s | %s | %s ms | %s ms | %s ms | %s | %s | %s | %s |" % (
        r["scenario"], rps, f(r["rps_per_vcpu"]), f(r["p50_ms"], "{:.2f}"), f(r["p90_ms"], "{:.2f}"), f(r["p99_ms"], "{:.2f}"),
        f(r["cpu_mean_pct"], "{:.0f}"), f(r["mem_peak_mb"], "{:.0f}"), f(r["vs_baseline_pct"], "{:.0f} %"), f"{err:,}"))
lines += ["", "Scenario details:", ""]
for r in rows:
    procs = ", ".join("%s %.0f %%" % kv for kv in (r.get("cpu_by_process_pct") or {}).items())
    rss = " — anonymous RSS %.0f MB" % r["rss_anon_mb"] if r.get("rss_anon_mb") else ""
    split = "; ".join("%s CPU %.0f %%, peak %.0f MB%s" % (k, v["cpu_mean_pct"], v["mem_peak_mb"], ", RSS %.0f MB" % v["rss_anon_mb"] if v.get("rss_anon_mb") else "")
                      for k, v in (r.get("by_container") or {}).items())
    split = " — per container: " + split if split else ""
    lines.append("- **%s**: %s%s%s%s%s" % (r["scenario"], "SKIPPED: " if r.get("skipped") else "", r.get("note", ""), " — CPU by process: " + procs if procs else "", rss, split))
lines += [
    "",
    "Machine: %d CPUs (%s), kernel %s. CPU layout: wrk on CPUs %s (threads: %d), backend on %s, gateway on %s (%d vCPU; Corvus %s OpenResty workers, nginx baseline %s workers, Nginx Proxy Manager %s workers, Traefik %s built with %s, nginx with ModSecurity and with the CrowdSec bouncer worker_processes %s). CPU %% is per gateway setup (100 %% = one core): it includes Corvus' control plane and embedded Valkey, and for the CrowdSec bouncer the sum of the OpenResty and the local API containers; memory is the peak \`docker stats\` sample, summed over the containers of a setup (it includes page cache charged to the container; the anonymous RSS of the container's processes at the end of the run is listed per scenario). Load generator, backend and gateway share the machine." % (
        env["nproc"], env["cpu_model"], env["kernel"], env["cpus"]["wrk"], env["wrk_threads"], env["cpus"]["backend"], env["cpus"]["gateway"], gw_vcpus,
        env["corvus_openresty_workers"] or "?", env["baseline_nginx_workers"] or "?", env["npm_nginx_workers"] or "?", env["traefik_version"] or "?", env["traefik_go"] or "?",
        env["nginx_waf_workers"]),
    "Backend: \`%s\` answering \`200 ok\` from memory. %s. All scenarios are HTTP/1.1 (wrk); HTTP/2 and HTTP/3 are not measured." % (env["nginx_image"], env["wrk"]),
]

# The short table used in README.md and website/*/reference/performance.md, as Markdown source.
npm_v = ".".join(env["npm_version"].split(".")[:2]) or "?"
tr_v = ".".join(env["traefik_version"].split(".")[:2]) or "?"
labels = {
    "nginx-baseline": "nginx 1.28 reverse proxy (baseline)",
    "corvus-default": "Corvus, default host",
    "corvus-browser-headers": "Corvus, default host, browser request headers and cookies",
    "corvus-block-exploits": "Corvus, exploit blocking on (no rules)",
    "corvus-protected": "Corvus, 30 rules + 1,000-CIDR list + exploit blocking + headers + rate limit",
    "corvus-https-keepalive": "Corvus, HTTPS (ECDSA P-256), keep-alive",
    "corvus-https-newconn": "Corvus, HTTPS, new TLS handshake per request",
    "corvus-queue": "Corvus, access queue (admitted visitors)",
    "corvus-challenge-pass": "Corvus, challenge rule (visitors with a pass)",
    "npm-default": "Nginx Proxy Manager %s, default host" % npm_v,
    "npm-block-exploits": "Nginx Proxy Manager %s, Block Common Exploits on" % npm_v,
    "traefik-default": "Traefik %s, default router" % tr_v,
    "traefik-middlewares": "Traefik %s, rate limit + headers middlewares (no WAF)" % tr_v,
    "traefik-https-keepalive": "Traefik %s, HTTPS (ECDSA P-256), keep-alive" % tr_v,
    "traefik-https-newconn": "Traefik %s, HTTPS, new TLS handshake per request" % tr_v,
    "nginx-modsec-crs-detect": "nginx + ModSecurity %s + OWASP CRS %s (PL1), detection only" % (env["modsecurity_version"] or "?", env["crs_version"] or "?"),
    "nginx-modsec-crs-block": "nginx + ModSecurity %s + OWASP CRS %s (PL1), blocking" % (env["modsecurity_version"] or "?", env["crs_version"] or "?"),
    "nginx-crowdsec-bouncer": "OpenResty + CrowdSec bouncer %s + local API, empty decision list" % (env["crowdsec_bouncer_version"] or "?"),
}
WAF_ROWS = ("nginx-modsec-crs-detect", "nginx-modsec-crs-block", "nginx-crowdsec-bouncer")
doc = ["| Scenario | req/s | p50 | p99 | Memory |", "|---|---:|---:|---:|---:|"]
for r in rows:
    label = labels.get(r["scenario"], r["scenario"])
    if r.get("skipped"):
        doc.append("| %s | not measured | | | |" % label)
        continue
    doc.append("| %s | %s%s | %s ms | %s ms | %s MB |" % (
        label, f(r["rps"]), " handshakes/s" if "handshakes_per_s" in r else "",
        f(r["p50_ms"], "{:.2f}"), f(r["p99_ms"], "{:.2f}"), f(r["mem_peak_mb"], "{:.0f}")))
if any(r["scenario"] in WAF_ROWS for r in rows):
    doc += ["", "WAF rows compare by role, not detection coverage: the OWASP CRS at PL1 evaluates far more rules than Corvus' exploit patterns and also inspects responses; the CrowdSec bouncer checks only the client address. The CrowdSec row counts the OpenResty and local API containers. See [docs/benchmark.md](https://github.com/corvus-gateway/corvus/blob/main/docs/benchmark.md#how-the-waf-scenarios-are-set-up)."]
skipped = [r["scenario"] for r in rows if r.get("skipped")]
if skipped:
    doc += ["", "Incomplete run, do not publish this table: not measured: %s." % ", ".join(skipped)]
doc += [
    "",
    "Measured %s: Corvus %s (commit \`%s\`), nginx 1.28, Nginx Proxy Manager %s, Traefik %s, nginx %s with ModSecurity %s and OWASP CRS %s, OpenResty %s with CrowdSec bouncer %s and CrowdSec %s; %d CPUs (%s), gateway on %d vCPU, %d connections, %d s per scenario." % (
        env["date"], env["corvus_version"] or "?", env["commit"], env["npm_version"] or "?", env["traefik_version"] or "?",
        env["modsec_nginx_version"] or "?", env["modsecurity_version"] or "?", env["crs_version"] or "?",
        env["crowdsec_openresty_version"] or "?", env["crowdsec_bouncer_version"] or "?", env["crowdsec_version"] or "?",
        env["nproc"], env["cpu_model"], gw_vcpus, env["connections"], env["duration_s"]),
]
open(out + "/docs-table.md", "w").write("\n".join(doc) + "\n")
fence = chr(96) * 3
lines += [
    "",
    "### Table for the README and the website",
    "",
    "Markdown source (also in the artifact as \`docs-table.md\`); see docs/benchmark.md, \"Publishing the results\".",
    "",
    fence + "markdown",
] + doc + [fence]
open(out + "/summary.md", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat "$OUT_DIR/summary.md" >> "$GITHUB_STEP_SUMMARY"; fi
# A skipped scenario does not fail the run (the other rows are still useful), but it is flagged:
# a table with a "not measured" row must not replace the published one.
SKIPPED=$(python3 -c 'import json,sys; print(" ".join(r["scenario"] for r in json.load(open(sys.argv[1]))["results"] if r.get("skipped")))' "$OUT_DIR/bench-results.json")
if [ -n "$SKIPPED" ]; then
  log "WARNING: not measured: $SKIPPED"
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::warning title=bench: incomplete run::not measured: $SKIPPED. Do not publish the table of this run."; fi
fi
log "results in $OUT_DIR"
