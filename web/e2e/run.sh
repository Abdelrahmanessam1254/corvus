#!/bin/sh
# End-to-end, accessibility and coverage run of the admin console.
#
#   web/e2e/run.sh [arguments for `playwright test`]
#
# Builds the console with Istanbul counters, builds corvus-control with that console embedded,
# starts it (console only, no gateway, a throw-away data folder under web/e2e/.tmp), runs the
# Playwright specs and prints statement coverage of web/src.
#
# Needs: Node.js 22.18+ (the engines field of web/package.json), Go (the version in go.mod),
# and the Playwright browser (`npx playwright install --with-deps chromium` in this directory, once).
#
# COVERAGE_MIN=<percent> fails the run when statement coverage is lower.
#
# Note: this leaves an instrumented console in control/internal/webui/dist. Run
# `npm --prefix web run build` from the repository root before building a binary for real use.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
web=$(dirname "$here")
root=$(dirname "$web")

[ -d "$web/node_modules" ] || (cd "$web" && npm ci --no-audit --no-fund)
[ -d "$here/node_modules" ] || (cd "$here" && npm ci --no-audit --no-fund)

echo "== console build with coverage counters"
(cd "$web" && npx tsc -b && npx vite build --config e2e/vite.coverage.config.ts)
touch "$root/control/internal/webui/dist/.gitkeep"

echo "== corvus-control"
mkdir -p "$here/.tmp"
(cd "$root" && CGO_ENABLED=0 go build -o "$here/.tmp/corvus-control" ./control/cmd/corvus-control)

echo "== end-to-end and accessibility checks"
cd "$here"
rm -rf .tmp/coverage .tmp/axe
status=0
npx playwright test "$@" || status=$?

echo "== statement coverage of web/src"
node coverage-report.mjs ${COVERAGE_MIN:+--min "$COVERAGE_MIN"} || status=$?
exit $status
