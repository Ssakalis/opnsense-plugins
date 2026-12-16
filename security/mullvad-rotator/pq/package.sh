#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Release builds compile the archived sources. A fifth argument lets the
# disposable FreeBSD workflow package its already tested native build.
set -eu
umask 022
export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin LC_ALL=C
test "$#" -eq 4 || test "$#" -eq 5
test "$(uname -s):$(uname -m):$(id -u)" = FreeBSD:amd64:0
case "$(uname -r)" in 15.*) ;; *) exit 1 ;; esac
out=$(realpath "$1")
version=$2
commit=$3
tree=$4
name=mullvad-rotator-pq
pkg=/usr/local/sbin/pkg
test -d "$out" && test -x "$pkg" || exit 1
case "$version" in *[!0-9.a]*) exit 1 ;; esac
printf '%s\n' "$version" | grep -Eq '^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(\.a[1-9][0-9]{8,9})?$'
for id in "$commit" "$tree"; do
    test "${#id}" -eq 40
    case "$id" in *[!a-f0-9]*) exit 1 ;; esac
done
stage=$(mktemp -d /tmp/mvr-pq.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
if [ "$#" -eq 5 ]; then
    inputs=$(realpath "$5")
else
    inputs=$stage
    (
        cd "$(dirname "$0")"
        export CGO_ENABLED=1 CC=/usr/bin/cc GOOS=freebsd GOARCH=amd64 GOTOOLCHAIN=local GOWORK=off GOENV=off
        export HOME="$stage" GOCACHE="$stage/cache" GOPATH="$stage/go"
        test "$(go version)" = 'go version go1.27.5 freebsd/amd64'
        go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$inputs/$name" .
        go mod verify
        sh notices.sh > "$inputs/NOTICES.txt"
    )
fi
for f in "$inputs/$name" "$inputs/NOTICES.txt"; do
    test -f "$f" && test ! -L "$f" && test -s "$f" || exit 1
done
# Inspect the binary without running it as root. No ports, search paths or loader hooks.
/usr/bin/readelf -d "$inputs/$name" > "$stage/dynamic"
awk '
    /NEEDED/ {
        if ($NF == "[libc.so.7]") libc++
        else if ($NF == "[libthr.so.3]") thr++
        else bad = 1
    }
    /RPATH|RUNPATH|AUXILIARY|FILTER|AUDIT/ { bad = 1 }
    END { exit (bad || libc != 1 || thr > 1) }
' "$stage/dynamic"
binary=/usr/local/libexec/$name
notices=/usr/local/share/doc/$name/NOTICES.txt
mkdir -p "$stage/root/usr/local/libexec" "$stage/root/usr/local/share/doc/$name"
install -o root -g wheel -m 0755 "$inputs/$name" "$stage/root$binary"
install -o root -g wheel -m 0644 "$inputs/NOTICES.txt" "$stage/root$notices"
cat > "$stage/manifest" <<EOF
{
  "name": "$name", "origin": "security/$name", "version": "$version",
  "prefix": "/usr/local", "maintainer": "N/A",
  "comment": "Optional Mullvad Rotator post-quantum WireGuard transport",
  "www": "https://github.com/Ssakalis/opnsense-plugins",
  "desc": "Negotiates ephemeral WireGuard sessions for Mullvad Rotator.",
  "annotations": {
    "product_id": "$name", "product_abi": "26.7", "product_arch": "amd64",
    "product_version": "$version", "product_hash": "$commit", "product_tree": "$tree"
  },
  "files": {
    "$binary": {"uname":"root","gname":"wheel","perm":"0755"},
    "$notices": {"uname":"root","gname":"wheel","perm":"0644"}
  }
}
EOF
# gzip lets the independent signer inspect a bounded archive with Python 3.13.
"$pkg" create -n -f tgz -r "$stage/root" -M "$stage/manifest" -o "$stage"
file=$stage/$name-$version.pkg
test "$(stat -f %z "$file")" -le 16777216
test "$("$pkg" query -F "$file" '%n|%v|%q|%o|%?d')" = "$name|$version|FreeBSD:15:amd64|security/$name|0"
"$pkg" query -F "$file" '%Fp' > "$stage/payload"
test "$(sort "$stage/payload")" = "$(printf '%s\n%s\n' "$binary" "$notices")"
test ! -e "$out/${file##*/}" && test ! -L "$out/${file##*/}" || exit 1
install -m 0644 "$file" "$out/"
