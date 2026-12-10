#!/bin/sh
# Build the x86-64 runner for linux/amd64 images, on the Mac: scripts/build-fex.sh [DIR] (default: bin, beside
# bin/dockless, which finds it there; make fex). dkl-amd64 (scripts/fex/runner): FEX's JIT (FEXCore) and a
# loader, the engine the x86-64 programs' kernel; static (zig's musl and libc++), with dockless's
# changes for that (scripts/fex/musl-libcxx.patch) and for its safe points (safepoints.patch). The engine
# loads it from the Mac (--amd64): a container never sees it.
# Needs zig, cmake, ninja, python3 and git; the sources (some 600 MB) are kept in .build/fex.
set -eu
TAG=FEX-2612
COMMIT=76adaa0f69d5534cd4d6978983d3a165ae39242c
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
DIR=${1:-$ROOT/bin}
WORK=$ROOT/.build/fex
SRC=$WORK/src
OUT=$WORK/build-$TAG
for t in zig cmake ninja python3 git; do command -v $t >/dev/null || { echo "build-fex: $t is needed" >&2; exit 1; }; done

if [ ! -d "$SRC/.git" ] || [ "$(git -C "$SRC" rev-parse HEAD)" != "$COMMIT" ]; then
  rm -rf "$SRC"
  git clone -q --depth 1 --branch "$TAG" https://github.com/FEX-Emu/FEX.git "$SRC"
  [ "$(git -C "$SRC" rev-parse HEAD)" = "$COMMIT" ] || { echo "build-fex: $TAG is not $COMMIT" >&2; exit 1; }
fi
# what the build needs (not the test suites' binaries), at the commits FEX names
git -C "$SRC" submodule update -q --init --depth 1 External/vixl Source/Common/cpp-optparse External/fmt External/drm-headers \
  External/xxhash External/range-v3 External/unordered_dense External/rpmalloc External/jemalloc_glibc External/tracy \
  External/Vulkan-Headers
git -C "$SRC" checkout -q -- . && git -C "$SRC" apply "$HERE/fex/musl-libcxx.patch" "$HERE/fex/safepoints.patch"

mkdir -p "$WORK/bin"
printf '#!/bin/sh\nexec zig ar "$@"\n' > "$WORK/bin/zig-ar"
printf '#!/bin/sh\nexec zig ranlib "$@"\n' > "$WORK/bin/zig-ranlib"
chmod +x "$WORK/bin/zig-ar" "$WORK/bin/zig-ranlib"
# no FEXConfig (Qt), thunks (host libraries: none in a container), tests or LTO; tuned for Apple's
# cores; the date in the version is FEX's, which zig's -Werror=date-time would refuse. Threads get
# glibc's 8 MB of stack (musl takes its default from PT_GNU_STACK; its own 128 KB is too little for
# FEX's JIT, and a guest thread crashed)
cmake -S "$SRC" -B "$OUT" -G Ninja -Wno-dev \
  -DCMAKE_TOOLCHAIN_FILE="$HERE/fex/zig-musl.cmake" -DZIG_WRAPPERS="$WORK/bin" \
  -DCMAKE_BUILD_TYPE=Release "-DCMAKE_EXE_LINKER_FLAGS=-static -Wl,-z,stack-size=8388608" -DCMAKE_CXX_SCAN_FOR_MODULES=OFF \
  -DCMAKE_C_FLAGS=-Wno-error=date-time -DCMAKE_CXX_FLAGS=-Wno-error=date-time \
  -DBUILD_TESTING=OFF -DBUILD_FEXCONFIG=OFF -DBUILD_THUNKS=OFF -DENABLE_LTO=OFF -DENABLE_CCACHE=OFF \
  -DENABLE_JEMALLOC_GLIBC_ALLOC=OFF -DENABLE_OFFLINE_TELEMETRY=OFF -DENABLE_LIBCXX=ON -DTUNE_CPU=apple_m1 >/dev/null
# FEX's libraries (FEX, the program, links them all), then the runner with them (its compile flags FEX's)
ninja -C "$OUT" FEX
python3 "$HERE/fex/runner/build.py" "$OUT" >/dev/null

# dkl-amd64 replaced whole (an engine running the old one keeps it): copied first, then put in place
mkdir -p "$DIR"
trap 'rm -f "$DIR"/.dkl-amd64.new.$$' EXIT
cp "$OUT/Bin/dkl-amd64" "$DIR/.dkl-amd64.new.$$"
mv -f "$DIR/.dkl-amd64.new.$$" "$DIR/dkl-amd64"
echo "the x86-64 runner (FEX $TAG) in $DIR/dkl-amd64"
