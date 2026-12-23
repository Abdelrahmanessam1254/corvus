#!/usr/bin/env bash
# Runs the integration checks (itest.sh) against a fresh dev stack, as CI does: fixtures,
# `docker compose up`, first-run setup with throwaway admin credentials, a first proxy host,
# then itest.sh. The image is not built here:
#   docker build -f deploy/Dockerfile -t corvus/gateway:ci .
#   CORVUS_IMAGE=corvus/gateway:ci deploy/dev/ci-itest.sh
# Requires docker (compose v2), curl, python3 and openssl. COMPOSE_PROJECT names the stack
# (default itestci); KEEP_STACK=1 leaves it running afterwards and keeps the
# throwaway admin credentials in deploy/dev/itest-admin.txt (mode 600), so the
# kept console can still be signed in to. Exit status is itest.sh's.
# The gateway also joins an IPv6 network when the Docker daemon can create one
# (docker-compose.ipv6.yml), for the HTTP/3 over IPv6 check; where it cannot, or with
# CORVUS_ITEST_IPV6=off, the stack is IPv4 only and itest.sh skips that check.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
export CORVUS_IMAGE=${CORVUS_IMAGE:-corvus/gateway:dev}
P=${COMPOSE_PROJECT:-itestci}
export CORVUS_HOST=${CORVUS_HOST:-localhost}
A=https://$CORVUS_HOST:9443
DCF=(-f docker-compose.yml)   # docker-compose.ipv6.yml is added below when IPv6 works
dc() { docker compose -p "$P" "${DCF[@]}" "$@"; }
logs() {
  local id; id=$(dc ps -q corvus)
  [ -n "$id" ] || return 0   # no container: nothing to show
  docker logs "$id" 2>&1 | grep -v setup_token | tail -${1:-60}
}
# Where the throwaway admin credentials are kept when KEEP_STACK=1, so the
# kept console can still be signed in to (repo-relative: deploy/dev/itest-admin.txt).
ADMIN_KEEP=itest-admin.txt
finish() {
  if [ -n "${KEEP_STACK:-}" ]; then
    if [ -s "$T/admin" ] && cp "$T/admin" "$ADMIN_KEEP" && chmod 600 "$ADMIN_KEEP"; then
      echo "kept stack: console $A"
      echo "  admin credentials: deploy/dev/itest-admin.txt"
      echo "  run the checks again: CORVUS_HOST=$CORVUS_HOST CORVUS_ADMIN_FILE=deploy/dev/itest-admin.txt deploy/dev/itest.sh"
      echo "  (run by hand, itest.sh skips the feed, backend TLS and pool failover checks)"
      echo "  stop the stack: docker compose -p $P down -v"
    fi
  else
    dc down -v --remove-orphans >/dev/null 2>&1
  fi
  rm -rf "$T"
}
die() { echo "ci-itest: $*"; logs; exit 1; }

# Check the requirements before anything is started (before the trap, so a stack left
# running by an earlier KEEP_STACK=1 run is not torn down by a failed check).
for t in curl python3 openssl; do
  command -v "$t" >/dev/null 2>&1 || { echo "ci-itest: $t is not installed"; exit 1; }
done
docker compose version >/dev/null 2>&1 || { echo "ci-itest: docker compose v2 is not available"; exit 1; }
docker info >/dev/null 2>&1 || { echo "ci-itest: the docker daemon is not running or not reachable"; exit 1; }
docker image inspect "$CORVUS_IMAGE" >/dev/null 2>&1 || {
  echo "ci-itest: image $CORVUS_IMAGE not found: build it from the repository root with"
  echo "  docker build -f deploy/Dockerfile -t corvus/gateway:ci ."
  echo "and run CORVUS_IMAGE=corvus/gateway:ci deploy/dev/ci-itest.sh"
  exit 1
}
# Created after the checks, so no early exit above leaves a temp directory behind.
T=$(mktemp -d)
trap finish EXIT

# An IPv6 network for the gateway, if this daemon can create one: a network created with
# --ipv6 and no subnet needs Docker 27 or an IPv6 address pool in the daemon's settings,
# and a kernel with IPv6. The probe network is removed again; one left by a run that was
# stopped in between is removed first, so its name cannot fail the probe.
CORVUS_H3_NET6=""
if [ "${CORVUS_ITEST_IPV6:-auto}" = off ]; then
  echo "ci-itest: no IPv6 network for the gateway (CORVUS_ITEST_IPV6=off)"
else
  docker network rm "$P-ipv6-probe" >/dev/null 2>&1
  if probe_err=$(docker network create --ipv6 --internal "$P-ipv6-probe" 2>&1 >/dev/null); then
    docker network rm "$P-ipv6-probe" >/dev/null 2>&1
    DCF+=(-f docker-compose.ipv6.yml)
    CORVUS_H3_NET6=${P}_ipv6
    echo "ci-itest: the gateway is also on an IPv6 network (${P}_ipv6)"
  else
    echo "ci-itest: this Docker daemon cannot create an IPv6 network: the stack is IPv4 only"
    echo "  docker network create --ipv6 answered: ${probe_err:-(nothing)}"
  fi
fi
export CORVUS_H3_NET6

[ -s pebble-ca.pem ] && [ -s import/npm/data/database.sqlite ] && [ -s fixtures/www/blocklist-in.txt ] && grep -q 'location /probe' fixtures/nginx.conf || sh setup-fixtures.sh || die "fixtures"
dc down -v --remove-orphans >/dev/null 2>&1
dc up -d --no-build --quiet-pull --wait --wait-timeout 180 || die "stack did not start"
TOK=""
for _ in $(seq 1 60); do
  TOK=$(docker logs "$(dc ps -q corvus)" 2>&1 | grep -o 'setup_token=[^ ]*' | tail -1 | cut -d= -f2)
  [ -n "$TOK" ] && break; sleep 1
done
[ -n "$TOK" ] || die "no setup token in the log"

# Throwaway administrator for this run only.
printf 'ci-admin@corvus.test\n%s\n' "$(openssl rand -hex 18)" > "$T/admin"
export CORVUS_ADMIN_FILE=$T/admin
TN=$T; command -v cygpath >/dev/null 2>&1 && TN=$(cygpath -m "$T")   # Git Bash: curl is a native program
c() { curl -sk -b "$TN/jar" -c "$TN/jar" -H 'X-Corvus-Request: 1' -H 'Content-Type: application/json' -o /dev/null -w '%{http_code}' "$@"; }
r=$(c -X POST "$A/api/setup" -d "{\"token\":\"$TOK\",\"email\":\"$(sed -n 1p "$T/admin")\",\"password\":\"$(sed -n 2p "$T/admin")\"}")
[ "$r" = 201 ] || die "first-run setup answered $r"
r=$(c -X POST "$A/api/proxy-hosts" -d "{\"domains\":[\"$CORVUS_HOST\"],\"forward_host\":\"demo\",\"forward_port\":80}")
[ "$r" = 201 ] || die "first proxy host answered $r"
sleep 3

# HTTP/3 checks: the client is curl built with ngtcp2, run by itest.sh in its own container on
# the host's network. Debian trixie's own curl (8.14) has HTTP/3 on OpenSSL's QUIC, and that
# one leaves about 1 request in 100 to 1000 unanswered against a server that announces a QPACK
# dynamic table, as nginx does (curl exit 28 after --max-time; found with #1122). The curl in
# trixie-backports is built with ngtcp2. Alpine's curl and the curlimages/curl image have no
# HTTP/3. The base image is pinned by the digest of its multi-arch index (amd64, arm64); the
# packages come from Debian's own archive only, and curl -V is checked below.
H3_BASE=debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
CORVUS_H3_IMAGE=corvus-itest-h3curl:local
# Error-Mode=any: an index that cannot be fetched fails the build (apt-get update only warns
# by default, and the install would then find no backports). The build is tried three times,
# for an archive mirror that does not answer for a moment.
h3_image() {
  printf '%s\n' "FROM $H3_BASE" \
    'RUN echo "deb http://deb.debian.org/debian trixie-backports main" > /etc/apt/sources.list.d/backports.list \' \
    ' && apt-get update -qq -o APT::Update::Error-Mode=any -o Acquire::Retries=3 \' \
    ' && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends -o Acquire::Retries=3 -t trixie-backports curl ca-certificates >/dev/null \' \
    ' && rm -rf /var/lib/apt/lists/*' \
    | docker build -q -t "$CORVUS_H3_IMAGE" - 2>&1
}
h3_ok=""
for h3_try in 1 2 3; do
  h3_out=$(h3_image) && { h3_ok=1; break; }
  echo "ci-itest: building the HTTP/3 client image failed (attempt $h3_try of 3)"
  printf '%s\n' "$h3_out" | tail -20
  [ "$h3_try" = 3 ] || sleep 10
done
[ -n "$h3_ok" ] || die "HTTP/3 client image"
H3_CURL=$(docker run --rm "$CORVUS_H3_IMAGE" curl -V 2>&1)
grep -q 'HTTP3' <<<"$H3_CURL" || die "the HTTP/3 client's curl has no HTTP3 feature: $(head -1 <<<"$H3_CURL")"
grep -q 'ngtcp2' <<<"$H3_CURL" || die "the HTTP/3 client's curl is not built with ngtcp2, so a failed HTTP/3 check could be the client's fault: $(head -1 <<<"$H3_CURL")"
echo "ci-itest: HTTP/3 client: $(head -1 <<<"$H3_CURL")"
export CORVUS_H3_IMAGE

# large IP list feed checks: served by the fixtures service, memory read with docker stats
CORVUS_CONTAINER=$(dc ps -q corvus)
export CORVUS_FIXTURE_FEEDS=https://fixtures:8443 CORVUS_CONTAINER
# backend certificate verification: the fixtures server as an HTTPS backend with a
# certificate from the test CA; its log shows which requests reached it
CORVUS_FIXTURES_CONTAINER=$(dc ps -q fixtures)
export CORVUS_FIXTURES_CONTAINER CORVUS_FIXTURE_CA=$PWD/fixtures/tls/ca.pem
# backend pool failover: the backend container stopped and started again by itest.sh
CORVUS_POOL_B_CONTAINER=$(dc ps -q pool-b)
export CORVUS_POOL_B_CONTAINER
# IP bans on streams: the socat backend logs each connection, so a refused client that
# reached it would show
CORVUS_SOCAT_CONTAINER=$(dc ps -q socat)
export CORVUS_SOCAT_CONTAINER
bash ./itest.sh; rc=$?
errs=$(docker logs "$(dc ps -q corvus)" 2>&1 | grep -cE 'level=ERROR|GATEWAY DOWN')
echo "gateway log: $errs error line(s)"
[ "$rc" = 0 ] || { echo "--- corvus log (last 80 lines) ---"; logs 80; }
exit "$rc"
