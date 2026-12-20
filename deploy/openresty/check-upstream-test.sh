#!/bin/sh
# Regression tests for check-upstream.sh, offline: a stub `git` answers `git ls-remote` from
# fixture tag lists (or fails like a network error), and a fixture build.sh pins the versions.
# Checks the exit status (the result contract) and the output for current versions, newer
# supported releases, lookup failures and mixed results. The work directory is removed on exit.
set -u

script="$(cd "$(dirname "$0")" && pwd)/check-upstream.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

mkdir -p "$work/bin" "$work/fixtures"
# check-upstream.sh reads build.sh next to itself, so it runs from a copy in the work directory
cp "$script" "$work/check-upstream.sh"

cat > "$work/bin/git" <<'EOF'
#!/bin/sh
# stub for `git ls-remote --tags --refs <url>` and `git ls-remote <url> HEAD`: prints
# $FIXTURES/<owner>_<repo> (or <owner>_<repo>.HEAD), or fails like an unreachable host when
# $FIXTURES/<owner>_<repo>.fail exists
[ "$1" = ls-remote ] || { echo "unexpected git call: $*" >&2; exit 99; }
head=""
for url; do :; done
if [ "$url" = HEAD ]; then head=.HEAD; url=$2; fi
repo=$(printf '%s' "${url#https://github.com/}" | tr / _)
if [ -e "$FIXTURES/$repo.fail" ]; then
  echo "fatal: unable to access '$url': Could not resolve host: github.com" >&2
  exit 128
fi
[ -f "$FIXTURES/$repo$head" ] || { echo "no fixture for $url$head" >&2; exit 99; }
cat "$FIXTURES/$repo$head"
EOF
chmod +x "$work/bin/git"

pin() { # pin the fixture versions in build.sh, leaving out any variable named as an argument
  : > "$work/build.sh"
  for line in OPENRESTY_VERSION=1.31.9.1 OPENSSL_VERSION=3.5.10 PCRE2_VERSION=10.49 ZLIB_VERSION=1.4 \
    BROTLI_VERSION=1.2.1 ZSTD_VERSION=1.6.0 NGX_BROTLI_COMMIT=$C1 ZSTD_NGINX_COMMIT=$C2; do
    case " $* " in *" ${line%%=*} "*) continue ;; esac
    echo "$line" >> "$work/build.sh"
  done
}

tags() { # tags <owner_repo> <tag>...: the answer of `git ls-remote` for one repository
  file="$work/fixtures/$1"
  shift
  rm -f "$file.fail"
  : > "$file"
  for tag in "$@"; do
    printf '0123456789abcdef0123456789abcdef01234567\trefs/tags/%s\n' "$tag" >> "$file"
  done
}

headof() { # headof <owner_repo> <commit>: the answer of `git ls-remote <url> HEAD`
  rm -f "$work/fixtures/$1.fail"
  printf '%s\tHEAD\n' "$2" > "$work/fixtures/$1.HEAD"
}

unreachable() { : > "$work/fixtures/$1.fail"; }

C1=1111111111111111111111111111111111111111
C2=2222222222222222222222222222222222222222
C3=3333333333333333333333333333333333333333

current() { # every repository's newest supported release is the pinned version
  pin
  tags openresty_openresty v1.31.8.1 v1.31.9.1
  tags openssl_openssl openssl-3.5.9 openssl-3.5.10
  tags PCRE2Project_pcre2 pcre2-10.48 pcre2-10.49
  tags madler_zlib v1.3.1 v1.4
  tags google_brotli v1.1.0 v1.2.0rc2 v1.2.1
  tags facebook_zstd v1.5.7 v1.5.7-kernel v1.6.0 zstd-0.4.2
  headof google_ngx_brotli "$C1"
  headof tokers_zstd-nginx-module "$C2"
}

# expect <status> <description> [+text the output must contain | -text it must not contain]...
expect() {
  want=$1
  desc=$2
  shift 2
  out=$(PATH="$work/bin:$PATH" FIXTURES="$work/fixtures" sh "$work/check-upstream.sh" 2>&1)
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
    failures=$((failures + 1))
    printf 'FAIL: %s (exit %s, want %s)\n%s\n' "$desc" "$rc" "$want" "$out"
  fi
}

current
expect 0 "current versions are up to date" \
  "+ok openresty 1.31.9.1" "+ok openssl 3.5.10" "+ok pcre2 10.49" "+ok zlib 1.4" \
  "+ok brotli 1.2.1" "+ok zstd 1.6.0" "+ok ngx_brotli $C1" "+ok zstd-nginx-module $C2" "-!!" "-?  "

current
tags facebook_zstd v1.6.0 v1.6.1 v1.7.0-kernel
tags google_brotli v1.2.1 v1.3.0
expect 1 "newer brotli and zstd releases are updates" "+!! zstd 1.6.0 -> 1.6.1" "+!! brotli 1.2.1 -> 1.3.0"

current
headof google_ngx_brotli "$C3"
expect 1 "a new commit on a module pinned by commit is an update" "+!! ngx_brotli $C1 -> $C3" "+ok zstd-nginx-module $C2"

current
unreachable tokers_zstd-nginx-module
expect 2 "a module whose head cannot be read is a lookup failure" "+?  zstd-nginx-module $C2 (lookup failed)" "-!!"

current
printf 'garbage\n' > "$work/fixtures/google_ngx_brotli.HEAD"
expect 2 "an answer without a HEAD commit is a lookup failure" "+?  ngx_brotli $C1 (no HEAD commit)" "-!!"

current
pin NGX_BROTLI_COMMIT
expect 2 "a commit missing from build.sh is a lookup failure" "+?  ngx_brotli (NGX_BROTLI_COMMIT not found in build.sh)"

current
tags openresty_openresty v1.31.9.1 v1.31.10.1
expect 1 "a newer OpenResty release is an update (versions compare numerically)" \
  "+!! openresty 1.31.9.1 -> 1.31.10.1" "+ok openssl 3.5.10" "-?  "

current
tags openssl_openssl openssl-3.5.10 openssl-3.5.11 openssl-3.6.0
expect 1 "a newer OpenSSL 3.5 release is an update" "+!! openssl 3.5.10 -> 3.5.11"

current
tags openssl_openssl openssl-3.5.10 openssl-3.6.0 openssl-4.0.0
expect 0 "OpenSSL releases outside the 3.5 line are ignored" "+ok openssl 3.5.10" "-!!"

current
tags openresty_openresty v1.31.9.1 v1.31.10.1rc1
tags PCRE2Project_pcre2 pcre2-10.49 pcre2-10.50-RC1
expect 0 "release candidates are not updates" "+ok openresty 1.31.9.1" "+ok pcre2 10.49" "-!!"

current
unreachable PCRE2Project_pcre2
expect 2 "a network failure is a lookup failure, not an update" \
  "+?  pcre2 10.49 (lookup failed)" "+ok openresty 1.31.9.1" "-!!"

current
tags madler_zlib
expect 2 "an empty tag list is a lookup failure" "+?  zlib 1.4 (no matching tags)" "-!!"

current
tags madler_zlib v2.0.0 latest-snapshot
expect 2 "tags that match no supported release are a lookup failure" \
  "+?  zlib 1.4 (no matching tags)" "-!!"

current
tags openresty_openresty v1.31.9.1 v1.31.10.1
unreachable PCRE2Project_pcre2
expect 1 "a confirmed update is still reported when another lookup fails" \
  "+!! openresty 1.31.9.1 -> 1.31.10.1" "+?  pcre2 10.49 (lookup failed)"

current
for repo in openresty_openresty openssl_openssl PCRE2Project_pcre2 madler_zlib google_brotli facebook_zstd google_ngx_brotli tokers_zstd-nginx-module; do unreachable "$repo"; done
expect 2 "every lookup failing is a lookup failure" \
  "+?  openresty 1.31.9.1 (lookup failed)" "+?  zlib 1.4 (lookup failed)" "-!!"

current
pin ZLIB_VERSION
expect 2 "a version missing from build.sh is a lookup failure" \
  "+?  zlib (ZLIB_VERSION not found in build.sh)" "+ok openresty 1.31.9.1"

current
rm -f "$work/build.sh"
expect 3 "a missing build.sh is a script error, not a lookup failure" \
  "+cannot read" "+build.sh" "-?  " "-ok "

if [ "$failures" -gt 0 ]; then
  echo "$failures check-upstream test(s) failed"
  exit 1
fi
echo "all check-upstream tests passed"
