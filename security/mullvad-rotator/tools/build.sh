#!/bin/sh
# Build on an OPNsense 26.7 builder with an existing opnsense/plugins tree.
set -eu
umask 022
plugins=$(realpath "${1:-/usr/plugins}")
cd "$(dirname "$0")/.."
if [ ! -f "$plugins/Mk/plugins.mk" ] || [ ! -d "$plugins/security" ]; then
    echo "Expected an opnsense/plugins checkout at $plugins" >&2
    exit 1
fi
if [ "$(uname -s)" != FreeBSD ] || [ "$(/usr/local/sbin/opnsense-version -a)" != 26.7 ]; then
    echo "Build on OPNsense 26.7 with its native make and pkg." >&2
    exit 1
fi

# Mk/plugins.mk installs every regular file in src. Exclude local test
# artifacts in a disposable copy, leaving both checkouts untouched.
if [ -n "$(find src ! -type f ! -type d -print)" ]; then
    echo "Only regular files and directories are allowed in src." >&2
    exit 1
fi
stage=$(mktemp -d "$plugins/security/mullvad-rotator.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
cp -R Makefile pkg-descr +PRE_* +POST_* src "$stage/"
find "$stage/src" -type f \( -name '*.py[co]' -o -name '.DS_Store' \) -delete
chmod -R u+rwX,go+rX,go-w "$stage/src"
chmod 0755 "$stage/src/etc/rc.syshook.d/start/70-mullvadrotator"
make -C "$stage" package
set -- "$stage"/work/pkg/os-mullvad-rotator-*.pkg
[ "$#" -eq 1 ] && [ -f "$1" ] || exit 1
/usr/local/sbin/pkg info -F "$1"
mkdir -p work/pkg
cp "$1" work/pkg/
sha256 "work/pkg/${1##*/}"
