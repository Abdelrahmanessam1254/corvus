#!/usr/bin/env bash
# The access queue is one Lua script that the queue store runs (EVAL/EVALSHA), so the
# image's built-in store (Valkey) must have a Lua engine and corvus-control must start it
# with that engine. Alpine ships the engine as a separate module (package valkey-lua);
# images 1.10.12 to 1.12.0 lacked it and every access queue let everyone in.
#   deploy/dev/image-eval-test.sh corvus/gateway:ci
# Starts the image the way the hardened compose does (uid 10001, read-only root, no
# capabilities, no-new-privileges, /tmp noexec), publishes no port, and checks that
#   - corvus-control's startup check reports that the store runs scripts, and
#   - the gateway's own user gets the right answer to an EVAL through the ACL.
# Removes the container (and its anonymous /data volume) it creates. Requires docker.
set -uo pipefail
IMG=${1:?usage: image-eval-test.sh IMAGE}
N=${EVAL_TEST_NAME:-itestci-eval}
remove() { docker rm -f -v "$N" >/dev/null 2>&1; }
logs() { docker logs "$N" 2>&1 | grep -v setup_token; }
die() { echo "image eval test: $*"; logs | tail -40; exit 1; }
trap remove EXIT
remove

docker run -d --name "$N" --user 10001:10001 --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --sysctl net.ipv4.ip_unprivileged_port_start=0 \
  --tmpfs /tmp:size=64m,mode=1777,noexec,nosuid,nodev "$IMG" >/dev/null || die "cannot start $IMG"

seen=""
for _ in $(seq 1 90); do
  out=$(logs)
  case "$out" in
    *"ACCESS QUEUES DO NOT QUEUE"*) die "the built-in store cannot run Lua scripts" ;;
    *"access queue store runs Lua scripts"*) seen=1; break ;;
  esac
  [ "$(docker inspect -f '{{.State.Running}}' "$N" 2>/dev/null)" = true ] || die "the container stopped"
  sleep 1
done
[ -n "$seen" ] || die "no answer from the startup scripting check within 90 s"
echo "  PASS  startup check: the built-in store runs Lua scripts"

# The same question without corvus-control: EVAL as the gateway's user, over the wire.
# shellcheck disable=SC2016 # expanded by the shell in the container
reply=$(docker exec "$N" sh -c '
  port=${CORVUS_REDIS_PORT:-6379}
  { printf "AUTH corvus %s\r\nEVAL \"return 6*7\" 0\r\n" "$(cat /data/secrets/redis_password)"; sleep 1; } | nc 127.0.0.1 "$port"' | tr -d '\r' | tr '\n' ' ')
[ "$reply" = "+OK :42 " ] || die "EVAL as the gateway's user answered: $reply"
echo "  PASS  EVAL through the ACL answers 42"
echo "  $(logs | grep 'embedded redis started' | tail -1)"
exit 0
