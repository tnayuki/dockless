#!/bin/bash
# Builds libuv's test suite for windows/amd64 into OUT with mingw-w64, as libuv's CI does (its CI-win.yml,
# build-mingw), on a Linux runner with mingw-w64, cmake and ninja installed.
# OUT/bin holds uv_run_tests_a.exe and the mingw runtime's DLLs, OUT/test/fixtures the files the tests read
# (they run with OUT as the working directory).
#
#   scripts/conformance/windows/build-libuv.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/versions.sh"
mkdir -p "$1" && out=$(cd "$1" && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -fsSL -o libuv.tar.gz "https://github.com/libuv/libuv/archive/refs/tags/v$LIBUV_VERSION.tar.gz"
echo "$LIBUV_SHA256  libuv.tar.gz" | sha256sum -c -
tar -xzf libuv.tar.gz
cd "libuv-$LIBUV_VERSION"
# the runner reads UV_TEST_TIMEOUT_MULTIPLIER everywhere but on Windows: there too
sed -i '/timeout_multiplier = 1;$/,/^#endif/{/^#ifndef _WIN32$/d;/^#endif$/d;}' test/runner.c
if grep -A3 '^  timeout_multiplier = 1;' test/runner.c | grep _WIN32; then exit 1; fi
cmake -B build -G Ninja -DHOST_ARCH=x86_64 -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_TOOLCHAIN_FILE=cmake-toolchains/cross-mingw32.cmake >/dev/null
cmake --build build --target uv_run_tests_a
mkdir -p "$out/bin" "$out/test"
cp -a test/fixtures "$out/test/"
cp build/uv_run_tests_a.exe "$out/bin/"
for dll in libgcc_s_seh-1.dll libwinpthread-1.dll libatomic-1.dll; do
  f=$(x86_64-w64-mingw32-gcc -print-file-name="$dll")
  [ -f "$f" ] && cp "$f" "$out/bin/"
done
ls -l "$out/bin"
