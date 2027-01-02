#!/bin/bash
# Regenerate Sources/FEXCore/vendor offline. Never apply patches to the input checkout.
set -euo pipefail
cd "$(dirname "$0")/../.."
tag=FEX-2612
commit=76adaa0f69d5534cd4d6978983d3a165ae39242c
input=${FEX_SRC:-"$PWD/.build/fex/src"}
mkdir -p .build
work=$(mktemp -d "$PWD/.build/vendor-fex.XXXXXX")
trap 'rm -rf "$work"' EXIT
src="$work/src"
out="$work/build"
mkdir -p "$src" "$work/tmp"
export TMPDIR="$work/tmp" CLANG_MODULE_CACHE_PATH="$work/modules" PYTHONDONTWRITEBYTECODE=1

# Export the exact trees even if the working copy already has patches applied.
git -C "$input" archive "$commit" | tar -xf - -C "$src"
for dep in External/{fmt,xxhash,unordered_dense,range-v3}; do
  rev=$(git -C "$input" rev-parse "$commit:$dep")
  git -C "$input/$dep" archive "$rev" | tar -xf - -C "$src/$dep"
done
for patch in musl-libcxx safepoints fex-darwin tsc movable exit-stubs; do
  git apply --directory="${src#"$PWD"/}" "scripts/fex/$patch.patch"
done

python3 scripts/fex/host-features.py "$src/Source/Common" "$src/FEXCore/Source"
cmake -S "$src" -B "$out" -G Ninja -Wno-dev \
  -DOVERRIDE_HASH=$commit -DOVERRIDE_VERSION=$tag \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=26.0 -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS_RELEASE="-O1 -DNDEBUG" \
  -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_C_COMPILER=clang -DTUNE_CPU=none \
  -DBUILD_TESTING=OFF -DBUILD_FEXCONFIG=OFF -DENABLE_LTO=OFF -DENABLE_CCACHE=OFF \
  -DENABLE_JEMALLOC_GLIBC_ALLOC=OFF -DENABLE_FEX_ALLOCATOR=OFF -DENABLE_OFFLINE_TELEMETRY=OFF \
  -DCMAKE_DISABLE_FIND_PACKAGE_fmt=ON -DCMAKE_DISABLE_FIND_PACKAGE_xxhash=ON \
  -DCMAKE_DISABLE_FIND_PACKAGE_unordered_dense=ON -DCMAKE_DISABLE_FIND_PACKAGE_range-v3=ON \
  -DDARWIN_HARNESS="$PWD/scripts/fex/host"
ninja -C "$out" -j8 dklhost

# SwiftPM links every object in debug builds. Let ld select the archive members
# reachable from the bridge first (some unused SoftFloat ops lack their helpers).
(
  cd "$out"
  ld -r -arch arm64 -platform_version macos 26.0 26.0 -u _fex_create -map "$work/load.map" -o "$work/link.o" \
    darwin-harness/libdklhost.a FEXCore/Source/libFEXCore.a FEXCore/Source/libFEXCore_Base.a \
    FEXCore/Source/libJemallocDummy.a External/fmt/libfmt.a External/xxhash/cmake_unofficial/libxxhash.a \
    External/cephes/libcephes_128bit.a External/SoftFloat-3e/libsoftfloat_3e.a
)
# Copy the compiler inputs for exactly those members from a fresh dependency database.
ninja -C "$out" -t deps > "$work/deps"
python3 - "$work" <<'PYTHON'
from pathlib import Path
import re
import sys

work = Path(sys.argv[1])
src = work / "src"
build = work / "build"
vendor = work / "vendor"
members = set(re.findall(r"^\[.*?\] .*?\.a\((.+?\.o)\)$", (work / "load.map").read_text(), re.M))
selected = set()
obj = None
for line in (work / "deps").read_text().splitlines():
    if ": #deps " in line:
        obj = Path(line.split(": #deps ")[0]).name
        if obj in members:
            if obj in selected:
                raise ValueError(f"Ambiguous archive member: {obj}")
            selected.add(obj)
    if not line.startswith("    ") or obj not in members:
        continue
    path = Path(line.strip())
    if not path.is_absolute():
        path = (build / path).resolve()
    if src in path.parents:
        relative = path.relative_to(src)
    elif build in path.parents:
        base, *name = path.relative_to(build).parts
        if base not in ("include", "generated"):
            raise ValueError(f"Unexpected generated dependency: {path}")
        relative = Path("Generated", *name)
    else:
        continue  # SDK or dockless itself
    dest = vendor / relative
    if dest.exists():
        continue
    # Keep one line-ending convention, including in SoftFloat and generated code.
    data = b"\n".join(line.rstrip() for line in path.read_bytes().splitlines()).rstrip() + b"\n"
    if (relative.parts[0] == "FEXCore" and path.suffix == ".cpp") or path.name == "platform.h":
        data = b'#include "SwiftPM.h"\n' + data
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
if selected != members:
    raise ValueError(f"Missing dependencies for {members - selected}")
print(f"Selected {len(selected)} objects for SwiftPM")
PYTHON

test -f "$work/vendor/Generated/FEXCore/IR/IRDefines.inc"
test -f "$work/vendor/FEXCore/Source/Interface/Core/Core.cpp"
dest=Sources/FEXCore/vendor
if [ -d "$dest" ]; then mv "$dest" "$work/previous"; fi
mv "$work/vendor" "$dest"
