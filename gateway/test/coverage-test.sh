#!/bin/sh
# Regression tests for coverage.sh without luajit or LuaCov: stubs first in PATH cover
# missing luajit, missing LuaCov, a failing test and the minimum argument checks.
set -u

script="$(cd "$(dirname "$0")" && pwd)/coverage.sh"
root="$(cd "$(dirname "$script")/../.." && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

mkdir -p "$work/bin" "$work/failbin" "$work/leakbin" "$work/empty"
stub() { # stub <dir> <name> <body>
  printf '#!/bin/sh\n%s\n' "$3" > "$1/$2"
  chmod +x "$1/$2"
}
stub "$work/bin" luajit 'exit 1'
stub "$work/failbin" luajit 'case "$1" in -e) exit 0 ;; *) exit 1 ;; esac'
stub "$work/leakbin" luajit 'if [ "$2" = "require('"'"'luacov'"'"')" ]; then : > luacov.stats.out; fi
exit 1'

# expect <status> <description> <path> <dir> <script> <arg> [+text|-text]...
# <arg> is the single script argument, or empty for no argument.
# +text must appear in the output, -text must not appear.
expect() {
  want=$1
  desc=$2
  path=$3
  dir=$4
  run_script=$5
  arg=$6
  shift 6
  if [ -n "$arg" ]; then
    out=$(cd "$dir" && PATH="$path" /bin/sh "$run_script" "$arg" 2>&1)
  else
    out=$(cd "$dir" && PATH="$path" /bin/sh "$run_script" 2>&1)
  fi
  rc=$?
  ok=1
  [ "$rc" -eq "$want" ] || ok=0
  for text in "$@"; do
    case "$text" in
      +*) case "$out" in *"${text#+}"*) ;; *) ok=0 ;; esac ;;
      -*) case "$out" in *"${text#-}"*) ok=0 ;; esac ;;
    esac
  done
  if [ "$ok" -eq 1 ]; then
    echo "ok: $desc"
  else
    echo "FAIL: $desc (exit $rc, want $want)"
    printf '%s\n' "$out" | sed 's/^/    /'
    failures=$((failures + 1))
  fi
}

expect 1 "missing luajit prints an install hint" "$work/empty" "$root" "$script" "" \
  "+luajit is required" "+apt install luajit" "-FAILED:"
expect 1 "missing LuaCov names LuaCov and the install command" "$work/bin:$PATH" "$root" "$script" "" \
  "+LuaCov is required" "+luarocks install luacov 0.16.0" "-FAILED:"
expect 1 "a failing test is still reported" "$work/failbin:$PATH" "$root" "$script" "" \
  "+FAILED: gateway/test/" "-LuaCov is required"

expect 1 "the LuaCov check does not start the runner" "$work/leakbin:$PATH" "$root" "$script" "" \
  "+LuaCov is required" "-FAILED:"
if [ -e "$root/luacov.stats.out" ]; then
  echo "FAIL: the LuaCov check wrote luacov.stats.out"
  failures=$((failures + 1))
  rm -f "$root/luacov.stats.out"
else
  echo "ok: the LuaCov check does not write luacov.stats.out"
fi

expect 2 "the minimum must be a number" "$work/empty" "$root" "$script" abc \
  "+usage:" "-luajit is required"
expect 2 "the minimum must not be above 100" "$work/empty" "$root" "$script" 101 \
  "+usage:" "-luajit is required"
expect 2 "the minimum must not overflow the shell's integer comparison" "$work/empty" "$root" "$script" 99999999999999999999 \
  "+usage:" "-luajit is required"
expect 2 "the minimum must not be negative" "$work/empty" "$root" "$script" -1 \
  "+usage:" "-luajit is required"

expect 2 "usage works from gateway/" "$work/empty" "$root/gateway" test/coverage.sh abc \
  "+usage:" "-luajit is required"
expect 2 "usage works from gateway/test/" "$work/empty" "$root/gateway/test" coverage.sh abc \
  "+usage:" "-luajit is required"

if [ "$failures" -gt 0 ]; then
  echo "$failures coverage test(s) failed"
  exit 1
fi
echo "all coverage tests passed"
