#!/usr/bin/env bash
# Regression tests for the pre-flight checks of ci-itest.sh: with the image not built, the
# script stops before the stack starts and names the missing image and the build command;
# a missing tool or a stopped daemon is named as such; no temp directory is left behind.
# Also the IPv6 network probe: what it calls, and what it prints when it fails.
# docker is faked, so no daemon is needed.
set -u
cd "$(dirname "$0")" || exit 1
FAKE_DAEMON=up FAKE_COMPOSE=yes FAKE_IMAGE=missing FAKE_IPV6=no FAKE_LOG=/dev/null FAKE_NO_TOOL=
docker() {
  case "$1" in
    info) [ "$FAKE_DAEMON" = up ] ;;
    compose) [ "$FAKE_COMPOSE" = yes ] && [ "$2" = version ] ;;
    image) [ "$FAKE_IMAGE" = present ] ;;
    network)
      echo "network $2 ${*:3}" >> "$FAKE_LOG"
      if [ "$2" = create ] && [ "$FAKE_IPV6" != yes ]; then
        echo "Error response from daemon: $FAKE_IPV6" >&2; return 1
      fi
      [ "$2" = create ] && echo 0123456789abcdef
      return 0 ;;
    *) return 1 ;;
  esac
}
# hide one tool from the pre-flight check: command -v NAME fails when NAME is FAKE_NO_TOOL
command() {
  if [ "$1" = -v ] && [ -n "$FAKE_NO_TOOL" ] && [ "$2" = "$FAKE_NO_TOOL" ]; then return 1; fi
  builtin command "$@"
}
export -f docker command
export FAKE_DAEMON FAKE_COMPOSE FAKE_IMAGE FAKE_NO_TOOL FAKE_IPV6 FAKE_LOG CORVUS_IMAGE=corvus/gateway:missing-test
TMPDIR_TEST=$(mktemp -d)
export TMPDIR=$TMPDIR_TEST

out=$(bash ./ci-itest.sh 2>&1); rc=$?
echo "$out"
[ "$rc" != 0 ] || { echo "expected ci-itest.sh to fail"; exit 1; }
case "$out" in
  *"image corvus/gateway:missing-test not found"*"docker build -f deploy/Dockerfile -t corvus/gateway:ci ."*) ;;
  *) echo "expected image-missing message"; exit 1 ;;
esac

# no temp directory left behind by the pre-flight exit
[ -z "$(ls -A "$TMPDIR_TEST")" ] || { echo "expected no temp directory left behind"; exit 1; }

# daemon not running: named as the daemon, not as a missing image
out=$(FAKE_DAEMON=down bash ./ci-itest.sh 2>&1); rc=$?
echo "$out"
[ "$rc" != 0 ] && case "$out" in
  *"docker daemon is not running"*) ;;
  *) false ;;
esac || { echo "expected daemon-down message"; exit 1; }

# a tool the checks need: named before anything starts
for t in curl python3 openssl; do
  out=$(FAKE_NO_TOOL=$t bash ./ci-itest.sh 2>&1); rc=$?
  echo "$out"
  [ "$rc" != 0 ] && case "$out" in
    *"ci-itest: $t is not installed"*) ;;
    *) false ;;
  esac || { echo "expected $t-missing message"; exit 1; }
done

# docker compose v2 missing: named before anything starts
out=$(FAKE_COMPOSE=no bash ./ci-itest.sh 2>&1); rc=$?
echo "$out"
[ "$rc" != 0 ] && case "$out" in
  *"docker compose v2 is not available"*) ;;
  *) false ;;
esac || { echo "expected compose-missing message"; exit 1; }

# The IPv6 network probe. With the image "present" the script goes on to the probe and
# then stops, because the faked docker starts nothing (the stack, or the fixtures before
# it: setup-fixtures.sh is run by sh, which does not see the function above, so a docker
# that only fails is first in PATH).
FAKEBIN=$(mktemp -d)
printf '#!/bin/sh\nexit 1\n' > "$FAKEBIN/docker"
chmod +x "$FAKEBIN/docker"
NETLOG=$FAKEBIN/network.log
probe() { : > "$NETLOG"; out=$(PATH="$FAKEBIN:$PATH" FAKE_IMAGE=present FAKE_LOG="$NETLOG" "$@" bash ./ci-itest.sh 2>&1); echo "$out"; netlog=$(cat "$NETLOG"); }
want() { case "$1" in *"$2"*) ;; *) echo "expected: $3"; exit 1 ;; esac; }

# the daemon can create one: a probe network left by a stopped run is removed first, the
# probe network is removed again, and the gateway gets the IPv6 network
probe env FAKE_IPV6=yes
want "$out" "ci-itest: the gateway is also on an IPv6 network (itestci_ipv6)" "IPv6 network announced"
[ "$netlog" = "network rm itestci-ipv6-probe
network create --ipv6 --internal itestci-ipv6-probe
network rm itestci-ipv6-probe" ] || { echo "expected rm, create, rm of the probe network, got: $netlog"; exit 1; }

# the daemon cannot: IPv4 only, and docker's own message says why
probe env FAKE_IPV6="could not find an available, non-overlapping IPv6 address pool"
want "$out" "cannot create an IPv6 network: the stack is IPv4 only" "IPv4-only message"
want "$out" "answered: Error response from daemon: could not find an available, non-overlapping IPv6 address pool" "docker's message in the output"
case "$out" in *"also on an IPv6 network"*) echo "expected no IPv6 network after a failed probe"; exit 1 ;; esac

# switched off: docker is not asked
probe env FAKE_IPV6=yes CORVUS_ITEST_IPV6=off
want "$out" "no IPv6 network for the gateway (CORVUS_ITEST_IPV6=off)" "switched-off message"
[ -z "$netlog" ] || { echo "expected no docker network call with CORVUS_ITEST_IPV6=off, got: $netlog"; exit 1; }

rm -rf "$FAKEBIN"
[ -z "$(ls -A "$TMPDIR_TEST")" ] || { echo "expected no temp directory left behind by the probe runs"; exit 1; }
rm -rf "$TMPDIR_TEST"
echo "ci-itest-test: ok"
