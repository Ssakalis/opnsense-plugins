#!/usr/bin/env bash
# Required offline gates. Build/fetch trusted dependencies before this step.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPNSENSE_CORE:?set OPNSENSE_CORE to a reviewed core checkout}"
export PYTHONDONTWRITEBYTECODE=1
export NODE_PATH="${NODE_PATH:-$PWD/ci/node_modules}"
export PYTHON="${PYTHON:-python3}"
unset MULLVAD_ONLINE
for tool in php node pwsh openssl curl git; do command -v "$tool" >/dev/null; done
php -r 'foreach (["phalcon","dom","simplexml","gettext","ctype","posix","pdo"] as $e) if (!extension_loaded($e)) exit(1);'
node -e 'require("jsdom")'
"$PYTHON" ci/compatibility.py check "$OPNSENSE_CORE"
"$PYTHON" -B -m unittest discover -s ci -v
"$PYTHON" -B -m unittest discover -s distribution/tests -v
"$PYTHON" -B -m unittest discover -s site -v
node --test site/search.test.cjs
log=$(mktemp)
trap 'rm -f "$log"' EXIT
sh security/mullvad-rotator/tools/check.sh 2>&1 | tee "$log"
# Only the two external API tests are intentionally omitted by the plugin.
grep -Fxq 'OK (skipped=2)' "$log"
grep -Eq '(ℹ|#) skipped 0$' "$log"
