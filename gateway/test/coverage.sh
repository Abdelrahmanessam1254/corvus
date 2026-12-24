#!/bin/sh
# Line coverage of the gateway Lua code (gateway/lua/corvus/*.lua, gateway/redis/*.lua) by the
# unit tests in gateway/test/, measured with LuaCov. Works from any folder:
#
#   gateway/test/coverage.sh [minimum-percent]
#
# Needs luajit and LuaCov (`luarocks install luacov 0.16.0`). The JIT compiler is switched off
# (-joff) because the line hooks LuaCov counts with do not fire in compiled traces.
# Prints the per-file table and fails when a test fails or the total is below the minimum
# (default 80). Shipped files that no test loads count as not covered.
set -eu

case "$0" in
  */*) script_dir=${0%/*} ;;
  *) script_dir=. ;;
esac
cd "$script_dir/../.." || exit 1

min="${1:-80}"
case "$min" in
  ''|*[!0-9]*|????*)
    echo "usage: $0 [minimum-percent]" >&2
    exit 2
    ;;
esac
if [ "$min" -gt 100 ]; then
  echo "usage: $0 [minimum-percent]" >&2
  exit 2
fi

if ! command -v luajit >/dev/null 2>&1; then
  echo "luajit is required to measure the gateway Lua coverage. Install it with:" >&2
  echo "  apt install luajit   # Debian / Ubuntu" >&2
  echo "  brew install luajit  # macOS" >&2
  echo "  apk add luajit       # Alpine" >&2
  exit 1
fi

if ! luajit -e "require('luacov.runner')" >/dev/null 2>&1; then
  echo "LuaCov is required to measure the gateway Lua coverage. Install it with:" >&2
  echo "  luarocks install luacov 0.16.0" >&2
  exit 1
fi

conf=gateway/test/.luacov
LUACOV_DIR=$(mktemp -d)
export LUACOV_DIR
trap 'rm -rf "$LUACOV_DIR"' EXIT
report="$LUACOV_DIR/luacov.report.out"

for f in gateway/test/*_test.lua; do
  luajit -joff -e "require('luacov.runner')('$conf')" "$f" >/dev/null || { echo "FAILED: $f" >&2; exit 1; }
done
luajit -e "require('luacov.runner').load_config('$conf'); require('luacov.reporter').report()" >/dev/null

summary() { awk '/^Summary$/ { s = 1 } s { print }' "$report"; }
summary

# A shipped file that is missing from the report was not loaded by any test: its lines
# with code (not blank, not comment-only; an upper bound) count as missed.
missed_extra=0
for f in gateway/lua/corvus/*.lua gateway/redis/*.lua; do
  if ! grep -q "^$f " "$report"; then
    n=$(grep -c -v -E '^[[:space:]]*(--.*)?$' "$f")
    echo "not loaded by any test: $f ($n lines counted as missed)"
    missed_extra=$((missed_extra + n))
  fi
done

total=$(awk -v extra="$missed_extra" '$1 == "Total" { printf "%.1f", 100 * $2 / ($2 + $3 + extra) }' "$report")
echo "gateway Lua line coverage: ${total}% (minimum ${min}%)"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Gateway Lua line coverage: ${total}% (minimum ${min}%)"
    echo
    echo '```'
    summary
    echo '```'
  } >> "$GITHUB_STEP_SUMMARY"
fi
awk -v t="$total" -v m="$min" 'BEGIN { exit !(t >= m) }' || { echo "below the minimum of ${min}%" >&2; exit 1; }
