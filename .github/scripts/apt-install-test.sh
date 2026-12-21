#!/bin/sh
# Regression tests for apt-install.sh. apt-get, dpkg and sudo are faked (first in PATH), so
# nothing is installed and no network is used: the tests check which sources the update is
# limited to and that every failure ends with a non-zero status and a message.
set -u

script="$(cd "$(dirname "$0")" && pwd)/apt-install.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
mkdir "$tmp/bin"
printf 'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble\nComponents: main universe\n' > "$tmp/ubuntu.sources"
: > "$tmp/empty.list"

# The fake apt-get writes its arguments to $LOG and fails in the step named by FAKE_FAIL.
cat > "$tmp/bin/apt-get" <<'FAKE'
#!/bin/sh
echo "apt-get $*" >> "$LOG"
case "$1" in
  update) [ "${FAKE_FAIL:-}" != update ] ;;
  install) [ "${FAKE_FAIL:-}" != install ] ;;
esac
FAKE
# The fake dpkg -s knows every package except the one named by FAKE_MISSING.
printf '#!/bin/sh\n[ "$2" != "${FAKE_MISSING:-}" ]\n' > "$tmp/bin/dpkg"
printf '#!/bin/sh\nexec "$@"\n' > "$tmp/bin/sudo"
chmod +x "$tmp/bin/apt-get" "$tmp/bin/dpkg" "$tmp/bin/sudo"

# run [VAR=value...] -- PACKAGE...: sets $out and $rc, and $log to what apt-get was given
run() {
  : > "$tmp/log"
  out=$(env PATH="$tmp/bin:$PATH" LOG="$tmp/log" APT_INSTALL_SOURCE="$tmp/ubuntu.sources" "$@" 2>&1)
  rc=$?
  log=$(cat "$tmp/log")
}
ok() { echo "ok: $1"; }
fail() { failures=$((failures + 1)); echo "FAIL: $1"; echo "  status $rc, output: $out"; echo "  apt-get calls: $log"; }
# has <text> <description>: the apt-get calls contain the text
has() { case "$log" in *"$1"*) ok "$2" ;; *) fail "$2" ;; esac; }
# stops <text> <description>: non-zero status and the text in the output
stops() { if [ "$rc" -ne 0 ]; then case "$out" in *"$1"*) ok "$2" ;; *) fail "$2" ;; esac; else fail "$2"; fi; }

run sh "$script" luajit luarocks
if [ "$rc" -eq 0 ]; then ok "installs when apt-get succeeds"; else fail "installs when apt-get succeeds"; fi
has "Dir::Etc::sourcelist=$tmp/ubuntu.sources" "the update reads the distribution's source file"
has "Dir::Etc::sourceparts=-" "the update leaves out sources.list.d (third-party sources)"
has "APT::Update::Error-Mode=any" "a failed index download is an error"
has "install -y -qq -o Acquire::Retries=3 luajit luarocks" "all packages are passed to apt-get install"
case "$log" in
  *allow-unauthenticated* | *AllowUnauthenticated* | *AllowInsecureRepositories* | *trusted=yes* | *no-check*) fail "signature checks are not switched off" ;;
  *) ok "signature checks are not switched off" ;;
esac

run FAKE_FAIL=update sh "$script" luajit
stops "apt-get update failed" "a failed update stops the script"
case "$log" in *install*) fail "no install after a failed update" ;; *) ok "no install after a failed update" ;; esac

run FAKE_FAIL=install sh "$script" luajit no-such-package
stops "could not install: luajit no-such-package" "a failed install stops the script"

run FAKE_MISSING=luarocks sh "$script" luajit luarocks
stops "luarocks is not installed" "a package missing after the install stops the script"

run APT_INSTALL_SOURCE="$tmp/missing.sources" sh "$script" luajit
stops "no distribution package source found" "a missing source file stops the script"
if [ -z "$log" ]; then ok "apt-get is not run without a source file"; else fail "apt-get is not run without a source file"; fi

run sh "$script"
stops "usage:" "no package named: usage"

# only plain package names: the check after the install could not find anything else
for arg in wrk=4.1.0-4build2 luajit:arm64 luajit/noble --no-install-recommends Luajit ""; do
  run sh "$script" luajit "$arg"
  stops "is not a plain package name" "refused before apt-get runs: '$arg'"
  if [ -z "$log" ]; then ok "apt-get is not run for '$arg'"; else fail "apt-get is not run for '$arg'"; fi
done
run sh "$script" libstdc++6 python3.12 g++
if [ "$rc" -eq 0 ]; then ok "names with + . and digits are accepted"; else fail "names with + . and digits are accepted"; fi

[ "$failures" -eq 0 ] || { echo "$failures test(s) failed"; exit 1; }
echo "all apt-install.sh tests passed"
