#!/bin/sh
# Run as root inside the disposable GitHub Actions FreeBSD guest only.
set -eu
umask 022
export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export LC_ALL=C
test "$(uname -s)" = FreeBSD
test "$(uname -m)" = amd64
test "$(id -u)" = 0
case "$(freebsd-version -u)" in
    15.1-*) freebsd-version -ku ;;
    *) echo "Expected FreeBSD 15.1" >&2; exit 1 ;;
esac
pkg=/usr/local/sbin/pkg
if [ ! -x "$pkg" ]; then
    env ASSUME_ALWAYS_YES=yes /usr/sbin/pkg bootstrap -y
fi
"$pkg" -v

read -r commit < source.commit
read -r tree < source.tree
for id in "$commit" "$tree"; do
    printf '%s\n' "$id" | grep -Eq '^[0-9a-f]{40}$'
done
stage=$(mktemp -d /tmp/rotator.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
plugin=$stage/plugins/security/mullvad-rotator
mkdir -p "$plugin"
tar --no-same-owner -xf framework.tar -C "$stage/plugins"
tar --no-same-owner -xf plugin.tar -C "$plugin"
test -z "$(find "$plugin/src" ! -type d ! -type f -print)"
chown -R root:wheel "$plugin"
chmod -R u+rwX,go+rX,go-w "$plugin"
base=$(awk '$1 == "PLUGIN_VERSION=" {print $2}' "$plugin/Makefile")
printf '%s\n' "$base" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
# No argument for the standalone manual package. Only development may add a timestamp.
version=${1-"$base"}
case "$version" in
    *[!0-9.a]*) exit 1 ;;
    "$base") ordering='=' ;;
    "$base".a*)
        printf '%s\n' "${version#"$base".a}" | grep -Eq '^[1-9][0-9]{8,9}$'
        ordering='<' ;;
    *) exit 1 ;;
esac
/usr/bin/make -C "$plugin" PLUGIN_ABI=26.7 PLUGIN_ARCH=amd64 \
    PLUGIN_PHP=85 PLUGIN_PYTHON=313 PLUGIN_DEVEL= GITVERSION=true \
    PLUGIN_VERSION="$version" PLUGIN_HASH="$commit" PLUGIN_TREE="$tree" package

# Fail closed even if the framework silently skipped pkg create.
set -- "$plugin"/work/pkg/*.pkg
test "$#" -eq 1
file=$1
test "${file##*/}" = "os-mullvad-rotator-$version.pkg"
identity=$("$pkg" query -F "$file" '%n|%v|%q|%o')
echo "$identity"
test "$identity" = "os-mullvad-rotator|$version|FreeBSD:15:amd64|opnsense/os-mullvad-rotator"
"$pkg" query -F "$file" '%At=%Av' > "$stage/annotations"
for field in product_abi=26.7 product_arch=amd64 "product_version=$version" \
    "product_hash=$commit" "product_tree=$tree"; do
    grep -Fx "$field" "$stage/annotations"
done
for hook in PRE_INSTALL POST_INSTALL PRE_DEINSTALL POST_DEINSTALL; do
    sh -n "$plugin/work/src/+$hook"
done

# Inspect the archive in isolation. Never run the OPNsense lifecycle hooks here.
mkdir "$stage/unpacked"
tar -xpf "$file" -C "$stage/unpacked"
prefix=$stage/unpacked/usr/local
# Firmware reads the installed version file. Check it independently of pkg's
# annotations so an upgrade cannot advertise a different release or commit.
manifest="$prefix/opnsense/version/mullvad-rotator"
grep -F "\"product_version\": \"$version\"" "$manifest"
grep -F "\"product_fingerprint\": \"$commit:$tree\"" "$manifest"
test "$("$pkg" version -t "$version" "$base")" = "$ordering"
test -x "$prefix/etc/rc.syshook.d/start/70-mullvadrotator"
test -z "$(find "$prefix" \( ! -user root -o ! -group wheel -o -perm -0020 -o -perm -0002 \) -print)"
(cd "$plugin/src" && find . -type f) > "$stage/sources"
while IFS= read -r path; do
    cmp "$plugin/src/$path" "$prefix/$path"
done < "$stage/sources"
sed 's,^\.,/usr/local,' "$stage/sources" > "$stage/expected"
echo /usr/local/opnsense/version/mullvad-rotator >> "$stage/expected"
"$pkg" query -F "$file" '%Fp' > "$stage/actual"
sort -o "$stage/expected" "$stage/expected"
sort -o "$stage/actual" "$stage/actual"
diff -u "$stage/expected" "$stage/actual"
wc -l "$stage/actual"

mkdir out
install -m 0644 "$file" out/
sha256 -q "$file" > out/SHA256
