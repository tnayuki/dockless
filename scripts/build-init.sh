#!/bin/sh
# Build docker-init, the init docker run --init puts in front of a container's command, on the Mac:
# scripts/build-init.sh [DIR] (default: bin, beside bin/dockless, which finds it there; make init). It is
# tini, the version and commit Docker's docker-init is (tini version 0.19.0 - git.de40ad0), static (zig's
# musl) for linux/arm64; the container sees it as Docker's, read-only at /sbin/docker-init.
# Needs zig and git; the sources are kept in .build/tini.
set -eu
TAG=v0.19.0
COMMIT=de40ad007797e0dcd8b7126f27bb87401d224240
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
DIR=${1:-$ROOT/bin}
SRC=$ROOT/.build/tini
for t in zig git; do command -v $t >/dev/null || { echo "build-init: $t is needed" >&2; exit 1; }; done

if [ ! -d "$SRC/.git" ] || [ "$(git -C "$SRC" rev-parse HEAD)" != "$COMMIT" ]; then
  rm -rf "$SRC"
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$TAG" https://github.com/krallin/tini.git "$SRC"
  [ "$(git -C "$SRC" rev-parse HEAD)" = "$COMMIT" ] || { echo "build-init: $TAG is not $COMMIT" >&2; exit 1; }
fi
# what tini's CMakeLists.txt writes from src/tiniConfig.h.in, for that commit; its flags, but for two of
# its warnings zig's clang makes errors (tini leaves basename to glibc's string.h, musl's is libgen.h's)
printf '#define TINI_VERSION "0.19.0"\n#define TINI_GIT     " - git.%s"\n' "$(echo $COMMIT | cut -c1-7)" > "$SRC/src/tiniConfig.h"
mkdir -p "$DIR"
trap 'rm -f "$DIR"/.docker-init.new.$$' EXIT
zig cc -target aarch64-linux-musl -static -std=gnu99 -include libgen.h -Wall -Wextra -Wno-strict-prototypes \
  -O2 -D_FORTIFY_SOURCE=2 -fstack-protector -Wl,-z,relro -s -o "$DIR/.docker-init.new.$$" "$SRC/src/tini.c"
# replaced whole (a container running the old one keeps it)
mv -f "$DIR/.docker-init.new.$$" "$DIR/docker-init"
echo "docker-init (tini $TAG) in $DIR/docker-init"
