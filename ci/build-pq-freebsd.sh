#!/bin/sh
# Native cgo build in the disposable FreeBSD guest, without a network module proxy.
set -eu
umask 022
test "$(uname -s):$(uname -m)" = FreeBSD:amd64
case "$(freebsd-version -u)" in 15.1-*) ;; *) exit 1 ;; esac
test "$(id -u)" -ne 0

# SHA-256 published at https://go.dev/dl/ for go1.27.5.freebsd-amd64.tar.gz
test "$(sha256 -q go-freebsd.tgz)" = b1df1ca97048c895fd50b3948847fc48a291f7dad477067d2f2ef612411ae368
test "$(sha256 -q go-proxy.tar)" = "$(cat go-proxy.sha256)"
work=$(mktemp -d /tmp/mvr-build.XXXXXXXX)
trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT
mkdir "$work/proxy"
tar -C "$work" -xzf go-freebsd.tgz
tar -C "$work/proxy" -xf go-proxy.tar
rm go-freebsd.tgz go-proxy.tar go-proxy.sha256

out=$PWD
export PATH="$work/go/bin:/sbin:/bin:/usr/sbin:/usr/bin"
export GOROOT="$work/go" GOPATH="$work" GOCACHE="$work/cache" GOPROXY="file://$work/proxy"
export GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=1 CC=/usr/bin/cc
test "$(go version)" = 'go version go1.27.5 freebsd/amd64'
cd security/mullvad-rotator/pq
go mod download
go mod verify
go vet -mod=readonly ./...
go test -mod=readonly -count=1 -timeout=180s ./internal/...
go test -mod=readonly -c -o "$out/pq.test" .
go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/mullvad-rotator-pq" .
sh notices.sh > "$out/NOTICES.txt"
cd "$out"
go version -m mullvad-rotator-pq | grep -Eq 'build[[:space:]]+CGO_ENABLED=1$'
test "$(./mullvad-rotator-pq version)" = mvr-pq-2
sha256 -q mullvad-rotator-pq > SHA256
./pq.test -test.v -test.skip '^TestFreeBSDKernelHandoff$' -test.timeout=180s
