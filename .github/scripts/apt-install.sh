#!/bin/sh
# Installs distribution packages on a CI runner: apt-install.sh PACKAGE...
# PACKAGE is a plain package name (luajit). A version (wrk=4.1.0), an architecture
# (luajit:arm64), a release (luajit/noble) or an option is refused before anything is
# installed: the check after the install asks dpkg for each name as it was given.
#
# `apt-get update` reads every configured source, and the hosted runner images come with
# third-party ones (packages.microsoft.com and others) that the workflows here do not use.
# When one of those answers with an error, the update fails and the job with it (#984).
# This script refreshes only the distribution's own source file, so an outage of an
# unrelated source cannot fail the job. Nothing else is relaxed: signatures are verified as
# usual, and a failed refresh of the distribution's source or a package that cannot be
# installed stops the script with a non-zero status.
set -eu

[ "$#" -gt 0 ] || { echo "usage: apt-install.sh PACKAGE..." >&2; exit 2; }
for p in "$@"; do
  case "$p" in
    "" | [!a-z0-9]* | *[!a-z0-9+.-]*)
      echo "apt-install: '$p' is not a plain package name (no version, architecture, release or option)" >&2
      exit 2 ;;
  esac
done

# Ubuntu 24.04 and later keep the distribution's sources in ubuntu.sources (deb822);
# earlier releases in sources.list. APT_INSTALL_SOURCE names another file.
src=${APT_INSTALL_SOURCE:-}
if [ -z "$src" ]; then
  for f in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list; do
    if [ -f "$f" ] && grep -Eq '^(deb|Types:)' "$f"; then src=$f; break; fi
  done
fi
[ -n "$src" ] && [ -f "$src" ] || {
  echo "apt-install: no distribution package source found (looked for /etc/apt/sources.list.d/ubuntu.sources and /etc/apt/sources.list)" >&2
  exit 1
}

if [ "$(id -u)" = 0 ]; then sudo=""; else sudo=sudo; fi

# sourceparts=- leaves out /etc/apt/sources.list.d; List-Cleanup=0 keeps the lists of the
# sources left out; Error-Mode=any turns a failed download of an index into an error
# (by default apt-get update only warns and goes on with the old lists).
$sudo apt-get update -qq \
  -o Dir::Etc::sourcelist="$src" -o Dir::Etc::sourceparts=- \
  -o APT::Get::List-Cleanup=0 -o APT::Update::Error-Mode=any -o Acquire::Retries=3 || {
  echo "apt-install: apt-get update failed for $src" >&2
  exit 1
}
$sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o Acquire::Retries=3 "$@" || {
  echo "apt-install: could not install: $*" >&2
  exit 1
}
for p in "$@"; do
  dpkg -s "$p" >/dev/null 2>&1 || { echo "apt-install: $p is not installed after apt-get install" >&2; exit 1; }
done
