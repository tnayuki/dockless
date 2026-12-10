#!/bin/bash
# Compatibility run over widely used images, through Docker's own CLI and dockless serve: each image is
# pulled (once: kept in a store for the next run, ~/.cache/dockless/compat-<its format's hash>, every checkout's
# whose store has that format) and checked with docker-library/official-images's tests for it (test/run.sh, as
# Docker Hub's official images are checked; scripts/fetch-official-images.sh, at one commit), a row each with
# its tests' results. Each row lists what its tests' containers asked for that dockless lacks or only
# approximates (their Dockless.Unsupported, as the server logs it when each goes): what to work on next.
#
#   make compat                 all of them (a release build)
#   make compat IMAGES="redis php"  the ones whose name matches; scripts/compat.sh runs it directly
#   COMPAT_PULL=1               pull again what the store has (a tag moved since)
#   COMPAT_RM=1                 remove each image once checked (one on disk at a time)
#   TIMEOUT=900                 seconds an image's tests may take, all of them
#   make compat-clean           the store gone (scripts/compat.sh --clean)
#
# The server is one of its own, on a socket of its own and that store (DOCKLESS_HOME), never another
# dockless's (dockless service install's would be checked in its place); a run of another checkout on
# the store is waited for (WAIT seconds, 7200). Official images come from ECR
# Public's mirror of Docker Hub's library, which allows far more anonymous pulls than Docker Hub does.
# test/run.sh is bash 4's and GNU getopt's (brew install bash gnu-getopt).
#
# Not run: images official-images has no tests of their own for (none but the three every image has: utc,
# no-hard-coded-passwords, override-cmd): alpine, busybox, nginx, httpd, caddy, traefik, nats, wordpress,
# influxdb, grafana/grafana, prom/prometheus, apache/kafka. Their checks are in this file as it was before
# the commit that brought official-images's tests in, to take them back from.
set -u
cd "$(dirname "$0")/.."
DOCKLESS=${DOCKLESS:-$PWD/bin/dockless}
L=public.ecr.aws/docker/library
OUT=.test-data/compat.md
TIMEOUT=${TIMEOUT:-900}
mkdir -p .test-data
# the images' store: one for every checkout whose store has this format (the source's markers of it),
# shared by their runs one at a time, so an image is pulled once whichever checkout runs
FORMAT=$(grep -rhoE '"(DK|DL)[A-Z]+[0-9]+"' Sources/CDockless Sources/DklCore | tr -d '"' | sort -u | tr '\n' '-' | sed 's/-$//')
# (named by a short hash of it: a container's unix sockets are host paths under the store, which macOS caps at
# 104 bytes, and postgres's under a store named DKXDIX4-DLDDATA4 in full went past them)
TAG=$(printf %s "${FORMAT:-unknown}" | shasum | cut -c1-8)
export DOCKLESS_HOME=${DOCKLESS_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/dockless/compat-$TAG}
if [ "${1:-}" = --clean ]; then  # (make compat-clean: that store, and only a store of these runs')
  case "$DOCKLESS_HOME" in
    */dockless/compat-?*) echo "removing $DOCKLESS_HOME"; rm -rf -- "$DOCKLESS_HOME"; exit 0 ;;
    *) echo "compat: $DOCKLESS_HOME is not a compatibility run's store; not removing it" >&2; exit 1 ;;
  esac
fi
OI=.test-data/official-images
sh scripts/fetch-official-images.sh $OI || exit 1
BASH4=
for b in /opt/homebrew/bin/bash /usr/local/bin/bash bash; do
  if command -v $b >/dev/null && $b -c '[ "${BASH_VERSINFO[0]}" -ge 4 ]' 2>/dev/null; then BASH4=$b; break; fi
done
GETOPT=
for g in /opt/homebrew/opt/gnu-getopt/bin /usr/local/opt/gnu-getopt/bin; do [ -x $g/getopt ] && GETOPT=$g && break; done
if [ -z "$BASH4" ] || [ -z "$GETOPT" ]; then
  echo "compat: official-images's tests need bash 4 or later and GNU getopt: brew install bash gnu-getopt" >&2
  exit 1
fi
mkdir -p "$DOCKLESS_HOME"
TMPD=$(mktemp -d)
sh scripts/fetch-docker-tools.sh .test-data/tools
export DOCKER_CONFIG=$PWD/.test-data/tools/config
LACKS=$TMPD/unsupported.log  # (the server's: a line per thing each container that went had asked for)
SERVER=
trap 'kill $SERVER 2>/dev/null; rm -rf "$TMPD"' EXIT
# (another checkout's run on the store: its turn first; waited for, up to WAIT seconds)
waited=0
while :; do
  "$DOCKLESS" serve --socket "$TMPD/d.sock" --idle 3600 --unsupported-log "$LACKS" 2>"$TMPD/serve.log" &
  SERVER=$!
  disown $SERVER
  for _ in $(seq 50); do [ -S "$TMPD/d.sock" ] && break; kill -0 $SERVER 2>/dev/null || break; sleep 0.1; done
  [ -S "$TMPD/d.sock" ] && break
  if grep -q "another dockless serve is using" "$TMPD/serve.log" && [ $waited -lt "${WAIT:-7200}" ]; then
    [ $waited = 0 ] && echo "compat: $DOCKLESS_HOME is another run's; waiting for it" >&2
    sleep 15; waited=$((waited + 15)); continue
  fi
  echo "compat: dockless serve did not start on $DOCKLESS_HOME:" >&2; cat "$TMPD/serve.log" >&2; exit 1
done
export DOCKER_HOST=unix://$TMPD/d.sock
# (the tests' docker too: Docker's own CLI, with the legacy builder, BuildKit's builder container mounting
# what dockless does not; retry.sh's tries and sleep for its calls that give none, POSTGRES_TEST_* for
# postgres's: longer waits than Docker's, on a Mac busy with other things. mysql's and mariadb's 30 tries are
# their tests' own: the images run one at a time.)
# (and wc as GNU's counts: macOS's pads them, memcached-basics's expected answer with them)
mkdir -p $TMPD/gnu
printf '#!/bin/sh\n/usr/bin/wc "$@" | sed -E "s/^ +//; s/ +/ /g"\n' > $TMPD/gnu/wc
chmod +x $TMPD/gnu/wc
export PATH=$PWD/.test-data/tools:$TMPD/gnu:$GETOPT:$PATH DOCKER_BUILDKIT=0
export tries=${TRIES:-30} sleep=2 POSTGRES_TEST_TRIES=${TRIES:-30} POSTGRES_TEST_SLEEP=2

# the images, each with official-images's tests for it (test/config.sh's: run.sh picks them by the
# repository's name, the registry's path aside)
IMAGES_LIST="
$L/debian:bookworm-slim
$L/ubuntu:24.04
$L/postgres:17-alpine
$L/redis:7-alpine
$L/memcached:alpine
$L/mariadb:11
$L/mysql:8.4
$L/haproxy:alpine
$L/python:3-alpine
$L/ruby:3-alpine
$L/php:cli-alpine
$L/perl:slim
$L/golang:alpine
$L/node:22-alpine
$L/eclipse-temurin:21-jre-alpine
$L/rabbitmq:4-alpine
$L/mongo:8
$L/registry:3
$L/eclipse-mosquitto:2
$L/rust:alpine
$L/tomcat:jre21
"
# images the tests run or build from themselves, by Docker Hub's names: from ECR's mirror, named so
HELPERS="alpine:3.22 busybox:latest debian:trixie-slim python:3.14-alpine buildpack-deps:trixie-curl docker:dind"

pull() {  # the image $1 in the store: pulled unless it is there (COMPAT_PULL=1: pulled again)
  { [ "${COMPAT_PULL:-}" = 1 ] || ! docker image inspect "$1" >/dev/null 2>&1; } || return 0
  docker pull -q "$1" > $TMPD/pull.log 2>&1
}
for h in $HELPERS; do
  docker image inspect "$h" >/dev/null 2>&1 && [ "${COMPAT_PULL:-}" != 1 ] && continue
  { pull "$L/$h" && docker tag "$L/$h" "$h"; } || echo "compat: $h: $(tail -1 $TMPD/pull.log)" >&2
done

# what the containers that went since byte $1 of the server's log asked for that dockless lacks (its lines:
# image, container, kind, code, name, process): each kind and name (or number) once, with the processes
lacks_since() {
  tail -c +$(($1 + 1)) "$LACKS" 2>/dev/null | awk -F '\t' 'NF >= 6 {
    k = $3 FS $4; if (!(k in at)) { at[k] = ++n; label[n] = $3 " " ($5 != "" ? $5 : $4) }
    i = at[k]; if (index("," procs[i] ",", "," $6 ",") == 0) procs[i] = procs[i] (procs[i] != "" ? "," : "") $6
  } END { for (i = 1; i <= n; i++) printf "%s (%s)%s", label[i], procs[i], (i < n ? "; " : "") }' | tr '|' '/'
}

pass=0 fail=0
printf '| image | result | pull | tests | passed | unsupported | failed |\n| --- | --- | --- | --- | --- | --- | --- |\n' > "$OUT"
for image in $IMAGES_LIST; do
  name=${image##*/}; name=${name%%:*}
  if [ $# -gt 0 ]; then hit=0; for w in "$@"; do [[ $name == *$w* ]] && hit=1; done; [ $hit = 1 ] || continue; fi
  t0=$(date +%s)
  if ! pull "$image"; then
    fail=$((fail + 1)); echo "FAIL $name (pull)"
    printf '| %s | fail | - | - | - | - | pull: %s |\n' "$name" "$(tail -1 $TMPD/pull.log | tr '|' '/')" >> "$OUT"
    continue
  fi
  t1=$(date +%s)
  at=0; [ -f "$LACKS" ] && at=$(wc -c < "$LACKS" | tr -d ' ')
  timeout "$TIMEOUT" $BASH4 $OI/test/run.sh "$image" > $TMPD/run.log 2> $TMPD/err.log
  t2=$(date +%s)
  # (run.sh's line for each test: its name, its place, then passed, failed or skipping; none after it, the
  # test cut short by TIMEOUT, and the tests after it not run)
  results=$(grep -E "^	'[^']+' \[[0-9]+/[0-9]+\]\.\.\." $TMPD/run.log | sed -E "s/^	'([^']+)' \[[0-9]+\/[0-9]+\]\.\.\.([a-z]*).*/\1 \2/")
  total=$(grep -oE "^	'[^']+' \[[0-9]+/[0-9]+\]" $TMPD/run.log | head -1 | sed -E 's/.*\/([0-9]+)\]/\1/')
  ok=$(echo "$results" | grep -c ' passed$')
  ran=$(echo "$results" | grep -c .)
  failed=$(echo "$results" | awk 'NF && $2 != "passed" { printf "%s%s", s, $1 ($2 == "" ? " (timed out)" : $2 == "skipping" ? " (skipped)" : ""); s = ", " }')
  [ -n "$total" ] && [ "$ran" -lt "$total" ] && failed="$failed${failed:+, }$((total - ran)) not run (timed out)"
  if [ -z "$total" ]; then
    failed="run.sh: $(grep -v '^testing' $TMPD/run.log | head -1 | cut -c1-80)"
    [ $((t2 - t1)) -ge "$TIMEOUT" ] && failed="timed out"
  fi
  if [ -n "$total" ] && [ "$ok" = "$total" ]; then
    pass=$((pass + 1)); res=pass; echo "ok   $name ($ok/$total)"
  else
    fail=$((fail + 1)); res=fail; echo "FAIL $name ($ok/${total:-?}): $failed"
    cat $TMPD/run.log $TMPD/err.log > .test-data/compat-$name.log
  fi
  # (what a run cut short left: its containers, and the server's log of them with them)
  docker ps -aq --filter "ancestor=$image" | xargs docker rm -f >/dev/null 2>&1
  # (and the images its tests built, librarytest/*: made again by each run)
  # (by name: dockless's reference filter takes no wildcards)
  docker images --format '{{.Repository}}:{{.Tag}}' | grep '^librarytest/' | xargs docker rmi -f >/dev/null 2>&1
  lacks=$(lacks_since "$at")
  [ -n "$lacks" ] && echo "     unsupported: $lacks"
  printf '| %s | %s | %ss | %ss | %s/%s | %s | %s |\n' "$name" "$res" $((t1 - t0)) $((t2 - t1)) "$ok" "${total:-?}" \
    "$lacks" "$(echo "$failed" | tr '|' '/')" >> "$OUT"
  [ "${COMPAT_RM:-}" = 1 ] && docker rmi "$image" >/dev/null 2>&1
done
# permissions: scripts/perms.sh's probe as several users and capabilities, against Docker's own answers
# (scripts/perms/docker.txt, from Docker Engine on Linux)
hit=1; if [ $# -gt 0 ]; then hit=0; for w in "$@"; do [[ perms == *$w* ]] && hit=1; done; fi
if [ $hit = 1 ]; then
  t0=$(date +%s)
  DOCKER=$PWD/.test-data/tools/docker sh scripts/perms.sh > $TMPD/perms.txt 2>$TMPD/err.log
  t1=$(date +%s)
  if diff scripts/perms/docker.txt $TMPD/perms.txt > $TMPD/perms.diff; then
    pass=$((pass + 1)); res=pass; note=""; echo "ok   perms"
  else
    fail=$((fail + 1)); res=fail; note="$(grep -c '^[<>]' $TMPD/perms.diff) lines differ from Docker's"; echo "FAIL perms: $note"
    cp $TMPD/perms.diff .test-data/perms.diff
  fi
  printf '| perms | %s | - | %ss | - | - | %s |\n' "$res" $((t1 - t0)) "$note" >> "$OUT"
  docker rmi dockless-perms >/dev/null 2>&1
fi
echo "$pass passed, $fail failed (table in $OUT)"
