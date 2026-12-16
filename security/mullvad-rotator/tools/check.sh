#!/bin/sh
# No network or appliance changes. Optional native tests need a separate source tree.
set -eu
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
unset MULLVAD_ONLINE
python_bin="${PYTHON:-python3}"
"$python_bin" -B - <<'PY'
from pathlib import Path
from xml.etree import ElementTree
for folder in ('src', 'tests'):
    for path in Path(folder).rglob('*.py'):
        compile(path.read_text(encoding='utf-8'), str(path), 'exec')
for path in Path('src').rglob('*.xml'):
    ElementTree.parse(path)
print('Python and XML syntax OK')
PY
if command -v php >/dev/null; then
    for script in $(find src tests \( -name '*.php' -o -name '*.inc' \)); do php -l "$script"; done
else
    echo 'Skipped PHP checks. PHP CLI unavailable.'
fi
if command -v node >/dev/null; then
    for script in src/opnsense/www/js/mullvadrotator/*.js; do node --check "$script"; done
fi
"$python_bin" -B -m unittest discover -s tests -v
if command -v node >/dev/null && node -e "require.resolve('jsdom')" 2>/dev/null; then
    if [ -n "${OPNSENSE_CORE:-}" ] && command -v php >/dev/null; then
        fixture=$(mktemp)
        trap 'rm "$fixture"' EXIT
        php tests/test_ui_native.php --html > "$fixture"
        export MV_PAGE_FIXTURE="$fixture"
    fi
    node --test tests/*.test.cjs
else
    echo 'Skipped DOM tests. See docs/GUI.md for jsdom setup.'
fi
