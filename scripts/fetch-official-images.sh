#!/bin/sh
# Fetch docker-library/official-images's tests (test/: run.sh, config.sh and the tests, as Docker Hub's
# official images are checked with them) at one commit: scripts/fetch-official-images.sh DIR
set -eu
DIR=${1:?usage: fetch-official-images.sh DIR}
COMMIT=8240b7f8445b72ace7ca839a77a59f1db1daaa32  # (2026-12-10)
SHA256=389f99189f84cb02f9a78cb9f7bb5fdfa4b28d84c87930ece8502ac76e768baf
TARBALL=official-images-$COMMIT.tar.gz
CACHE=${XDG_CACHE_HOME:-$HOME/Library/Caches}/dockless
[ "$(cat "$DIR/.commit" 2>/dev/null)" = $COMMIT ] && exit 0
mkdir -p "$CACHE"
if [ ! -f "$CACHE/$TARBALL" ]; then
  curl -fsSL --connect-timeout 30 --max-time 600 -o "$CACHE/$TARBALL.part" \
    "https://github.com/docker-library/official-images/archive/$COMMIT.tar.gz"
  mv "$CACHE/$TARBALL.part" "$CACHE/$TARBALL"
fi
echo "$SHA256  $CACHE/$TARBALL" | shasum -a 256 -c - >/dev/null
rm -rf "$DIR"
mkdir -p "$DIR"
tar -xzf "$CACHE/$TARBALL" -C "$DIR" --strip-components 1 "official-images-$COMMIT/test"
echo $COMMIT > "$DIR/.commit"
