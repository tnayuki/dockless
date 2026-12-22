#!/bin/bash
# Builds gVisor's syscall tests for this machine's architecture (an Ubuntu 24.04 runner, arm64 or
# amd64) into OUT: OUT/tests.txt names the tests, OUT/runfiles/_main holds each test with the helper
# programs and data it finds through Bazel's runfiles (TEST_SRCDIR=OUT/runfiles when it runs).
#
#   scripts/conformance/build-gvisor.sh OUT [ARCH]   (ARCH, if given, must be this machine's)
#
# Tests that need the host side of gVisor's runner (a UDS, FIFO, TTY or connector tree it makes) are
# left out: run alone they would fail on Linux too.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/versions.sh"
out=$(realpath -m "$1")
work=${WORK:-${RUNNER_TEMP:-/tmp}/gvisor-build}
mkdir -p "$work" "$out"

case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "build-gvisor: $(uname -m) is not one gVisor's tests build for" >&2; exit 1 ;;
esac
if [ -n "${2:-}" ] && [ "$2" != "$arch" ]; then
  echo "build-gvisor: this is an $arch machine, not $2" >&2; exit 1
fi

if ! command -v bazelisk >/dev/null && ! command -v bazel >/dev/null; then
  sha_var=BAZELISK_SHA256_$arch
  curl -fsSL -o "$work/bazel" \
    "https://github.com/bazelbuild/bazelisk/releases/download/v$BAZELISK_VERSION/bazelisk-linux-$arch"
  echo "${!sha_var}  $work/bazel" | sha256sum -c -
  chmod +x "$work/bazel"
  export PATH=$work:$PATH
fi
bazel=$(command -v bazelisk || command -v bazel)

src=$work/gvisor
if [ ! -d "$src/.git" ]; then
  git init -q "$src"
  git -C "$src" remote add origin https://github.com/google/gvisor.git
fi
git -C "$src" fetch -q --depth 1 origin "$GVISOR_COMMIT"
git -C "$src" checkout -q --force FETCH_HEAD

# the tests test/syscalls/BUILD runs, less those needing the runner's host side
python3 - "$src/test/syscalls/BUILD" > "$work/tests.txt" <<'EOF'
import re, sys
text = open(sys.argv[1]).read()
skip = re.compile(r"add_host_(uds|connector|fifo|tty)\s*=\s*True")
seen = []
for block in re.findall(r"^syscall_test\((.*?)^\)", text, re.S | re.M):
    m = re.search(r'test\s*=\s*"//test/syscalls/linux:(\w+)"', block)
    if m and not skip.search(block) and m.group(1) not in seen:
        seen.append(m.group(1))
print("\n".join(seen))
EOF
echo "build-gvisor: $(wc -l < "$work/tests.txt") tests"

# No _FORTIFY_SOURCE: Bazel's opt mode defines it, and sticky_test does not build under it (-U after Bazel's
# -D; a -D of our own would be a redefinition, an error where -Werror is on). Static libstdc++ and libgcc:
# the image the tests run in needs only glibc. --keep_going: a test that does
# not build on this architecture is left out, not the run.
cd "$src"
mapfile -t targets < <(sed 's|^|//test/syscalls/linux:|' "$work/tests.txt")
"$bazel" --output_user_root="$work/bazel-root" build -c opt --nostamp --keep_going \
  --copt=-U_FORTIFY_SOURCE --linkopt=-static-libstdc++ --linkopt=-static-libgcc "${targets[@]}" || true
bin=$(cd "$src" && "$bazel" --output_user_root="$work/bazel-root" info -c opt bazel-bin 2>/dev/null)

rm -rf "$out/runfiles" && mkdir -p "$out/runfiles/_main"
: > "$out/tests.txt"
missing=()
while read -r t; do
  rf=$bin/test/syscalls/linux/$t.runfiles/_main
  if [ -x "$bin/test/syscalls/linux/$t" ] && [ -d "$rf" ]; then
    # (modes kept: a helper script a test runs needs its exec bit. A file another test's runfiles share
    # may have come read-only, in a directory that did too: -f, and once more after making them writable)
    cp -RLf --preserve=mode --no-preserve=ownership "$rf/." "$out/runfiles/_main/" 2>/dev/null ||
      { chmod -R u+w "$out/runfiles"; cp -RLf --preserve=mode --no-preserve=ownership "$rf/." "$out/runfiles/_main/"; }
    echo "$t" >> "$out/tests.txt"
  else
    missing+=("$t")
  fi
done < "$work/tests.txt"
chmod -R u+w,a+rX "$out/runfiles"
find "$out/runfiles" -type f -exec sh -c 'for f; do
  if head -c 4 "$f" | grep -q "ELF"; then chmod a+x "$f"; strip --strip-unneeded "$f" 2>/dev/null || true; fi
done' sh {} +
built=$(wc -l < "$out/tests.txt") total=$(wc -l < "$work/tests.txt")
echo "build-gvisor: $built built, ${#missing[@]} not: ${missing[*]:-none}"
# (most of them missing is the build broken, not tests this architecture lacks: not a suite to cache)
if [ $((built * 10)) -lt $((total * 9)) ]; then echo "build-gvisor: too few built" >&2; exit 1; fi
echo "$GVISOR_COMMIT" > "$out/version"
du -sh "$out"
