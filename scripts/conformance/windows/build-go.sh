#!/bin/bash
# Builds the tests of some of Go's standard packages (GO_PACKAGES) for windows/amd64 into OUT, cross-compiled by
# Go itself on Linux. OUT/go/src has each package's directory (the tests read their own sources and testdata, and
# run in it) with its test program there, PACKAGE.test.exe (os_exec.test.exe for os/exec).
#
#   scripts/conformance/windows/build-go.sh OUT
#
# WORK: where Go is unpacked. A test program has its sources' paths in it, and some tests open them: under /c they
# are where the suite is in the container (C:\c, the current drive's \c).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/versions.sh"
mkdir -p "$1" && out=$(cd "$1" && pwd)

work=${WORK:-/c}
[ -w "$work" ] || { sudo mkdir -p "$work" && sudo chown "$(id -u)" "$work"; }
cd "$work"
curl -fsSL -o go.tar.gz "https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz"
echo "$GO_SHA256  go.tar.gz" | sha256sum -c -
tar -xzf go.tar.gz
rm go.tar.gz
export GOROOT=$work/go GOTOOLCHAIN=local GOOS=windows GOARCH=amd64 CGO_ENABLED=0
mkdir -p "$out/go/src"
cp -a go/src/testdata "$out/go/src/"
for package in $GO_PACKAGES; do
  to=$out/go/src/$package
  mkdir -p "$to"
  find "go/src/$package" -maxdepth 1 -type f -exec cp {} "$to/" \;
  [ ! -d "go/src/$package/testdata" ] || cp -a "go/src/$package/testdata" "$to/"
  (cd "go/src/$package" && "$GOROOT/bin/go" test -c -o "$to/${package//\//_}.test.exe" .)
done
find "$out" -name '*.test.exe' -exec ls -l {} +
