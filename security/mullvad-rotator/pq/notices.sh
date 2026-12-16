#!/bin/sh
# Ship the license and notice files for the exact target dependency graph.
set -eu
cat ../LICENSE
printf '\nPQClean HQC-256 (pqcrypto-hqc 0.2.2, clean)\n\n'
cat internal/hqc/LICENSE
head -n 6 internal/hqc/fips202.c
printf '\nGo standard library\n\n'
root=$(go env GOROOT)
if [ -f "$root/LICENSE" ]; then
    cat "$root/LICENSE"
else
    cat "$root/../LICENSE"
fi
printf '\nWireGuard Go · Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.\n'
modules=$(go list -mod=readonly -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Dir}}{{end}}{{end}}' .)
printf '%s\n' "$modules" | sort -u | while IFS= read -r dir; do
    [ -n "$dir" ] || continue
    printf '\n%s\n\n' "${dir#*/pkg/mod/}"
    if [ -f "$dir/LICENSE.md" ]; then
        cat "$dir/LICENSE.md"
    else
        cat "$dir/LICENSE"
    fi
    if [ -f "$dir/NOTICE.txt" ]; then
        cat "$dir/NOTICE.txt"
    fi
done
