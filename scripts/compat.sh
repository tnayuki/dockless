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
#   make compat-amd64           their linux/amd64 images (scripts/compat.sh --amd64)
#   COMPAT_PULL=1               pull again what the store has (a tag moved since)
#   COMPAT_RM=1                 remove each image once checked (one on disk at a time)
#   TIMEOUT=600, TRIES=30       seconds a test may take; retry.sh's tries (amd64: 1800 and 90)
#   SLEEP=2                     seconds between tries, mysql's and mariadb's own too (amd64: 5)
#   SHARD=0/5                   every fifth image from the first, perms with the first shard (compat.yml's jobs)
#   TESTS="postgres-basics"     only those of the images' tests (their rows then of those alone)
#   make compat-clean           the store gone (scripts/compat.sh --clean)
#
# The server is one of its own, on a socket of its own and that store (DOCKLESS_HOME), never another
# dockless's (dockless service install's would be checked in its place); a run of another checkout on
# the store is waited for (WAIT seconds, 7200). Official images come from ECR
# Public's mirror of Docker Hub's library, which allows far more anonymous pulls than Docker Hub does.
# test/run.sh is bash 4's and GNU getopt's (brew install bash gnu-getopt). This script exits with
# 1 when an image failed or nothing ran.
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
# --amd64 (make compat-amd64): the same images' linux/amd64 ones, their x86-64 programs on FEX's JIT; slower, so longer waits. Each run keeps its rows
# (.test-data/compat-ARCH.tsv) and the table shows both.
ARCH=arm64
[ "${1:-}" = --amd64 ] && { ARCH=amd64; shift; }
if [ $ARCH = amd64 ]; then TIMEOUT=${TIMEOUT:-1800}; TRIES=${TRIES:-90}; SLEEP=${SLEEP:-5}
else TIMEOUT=${TIMEOUT:-600}; TRIES=${TRIES:-30}; SLEEP=${SLEEP:-2}; fi
ROWS=.test-data/compat-$ARCH.tsv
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
# (haproxy-basics connects as soon as docker run returns, its wait commented out: haproxy takes longer to
# listen on FEX and under the translator, half a second. Its own line for the wait, put back)
sed -i '' 's|^#\(\. "$dir/../../retry.sh" \)|\1|' $OI/test/tests/haproxy-basics/run.sh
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
# (the tests' docker too: Docker's own CLI, with Buildx on the dockless socket;
# retry.sh's tries and sleep for its calls that give none, POSTGRES_TEST_* for
# postgres's: longer waits than Docker's, on a Mac busy with other things. mysql's and mariadb's 30 tries are
# their tests' own, their sleep this run's: 5 seconds on amd64, mysql's start on FEX taking past 30 x 2.)
# (and wc as GNU's counts: macOS's pads them, memcached-basics's expected answer with them)
mkdir -p $TMPD/gnu
printf '#!/bin/sh\n/usr/bin/wc "$@" | sed -E "s/^ +//; s/ +/ /g"\n' > $TMPD/gnu/wc
chmod +x $TMPD/gnu/wc
export PATH=$PWD/.test-data/tools:$TMPD/gnu:$GETOPT:$PATH DOCKER_BUILDKIT=1
export tries=$TRIES sleep=$SLEEP POSTGRES_TEST_TRIES=$TRIES POSTGRES_TEST_SLEEP=$SLEEP
# Use the same platform for pulls, builds and runs.
if [ $ARCH = amd64 ]; then export DOCKER_DEFAULT_PLATFORM=linux/amd64; fi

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
HELPERS="alpine:3.22 busybox:latest debian:trixie-slim python:3.14-alpine buildpack-deps:trixie-curl"
# tests outside what dockless takes on, not run: listed in the row as out of scope, neither passed nor failed
# (docker-registry-push-pull: Docker itself in a --privileged docker:dind, pushing to the registry)
OUT_OF_SCOPE="docker-registry-push-pull"

pull() {  # the image $1 (this run's platform's) in the store: pulled unless it is there (COMPAT_PULL=1: again)
  { [ "${COMPAT_PULL:-}" = 1 ] || ! docker image inspect --platform linux/$ARCH "$1" >/dev/null 2>&1; } || return 0
  docker pull -q --platform linux/$ARCH "$1" > $TMPD/pull.log 2>&1
}
for h in $HELPERS; do
  docker image inspect --platform linux/$ARCH "$h" >/dev/null 2>&1 && [ "${COMPAT_PULL:-}" != 1 ] && continue
  { pull "$L/$h" && docker tag "$L/$h" "$h"; } || echo "compat: $h: $(tail -1 $TMPD/pull.log)" >&2
done
# an image's tests, as run.sh picks them (run.sh itself up to its choice, then the names)
sed -n '1,/check for zero tests/p' $OI/test/run.sh > $TMPD/tests.sh
printf '\techo "${tests[*]}"\ndone\n' >> $TMPD/tests.sh

# what the containers that went since byte $1 of the server's log asked for that dockless lacks (its lines:
# image, container, kind, code, name, process): each kind and name (or number) once, with the processes
lacks_since() {
  tail -c +$(($1 + 1)) "$LACKS" 2>/dev/null | awk -F '\t' 'NF >= 6 {
    k = $3 FS $4; if (!(k in at)) { at[k] = ++n; label[n] = $3 " " ($5 != "" ? $5 : $4) }
    i = at[k]; if (index("," procs[i] ",", "," $6 ",") == 0) procs[i] = procs[i] (procs[i] != "" ? "," : "") $6
  } END { for (i = 1; i <= n; i++) printf "%s (%s)%s", label[i], procs[i], (i < n ? "; " : "") }' | tr '|' '/'
}

# a row each (ROWS, tab-separated): name, result (pass, fail; pull: its failure), passed/run, not run (not
# applicable; out of scope), unsupported, failed; written as each image is done, in place of its last
row() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$@" | tr '|' '/' > $TMPD/row
  if [ -f $ROWS ]; then awk -F '\t' -v n="$1" '$1 != n' $ROWS >> $TMPD/row; fi
  mv $TMPD/row $ROWS
}
pass=0 fail=0 n=-1
for image in $IMAGES_LIST; do
  name=${image##*/}; name=${name%%:*}
  n=$((n + 1)); [ -z "${SHARD:-}" ] || [ $((n % ${SHARD#*/})) = "${SHARD%/*}" ] || continue
  if [ $# -gt 0 ]; then hit=0; for w in "$@"; do [[ $name == *$w* ]] && hit=1; done; [ $hit = 1 ] || continue; fi
  # its tests, chosen before the pull: an image that has none of TESTS is not touched, its row and log as they were
  tests= torun=0 nas=
  for t in $($BASH4 $TMPD/tests.sh -c "$PWD/$OI/test/config.sh" "$image" 2>/dev/null | tail -1); do
    if [ -n "${TESTS:-}" ] && [[ " $TESTS " != *" $t "* ]]; then continue; fi
    if [[ " $OUT_OF_SCOPE " == *" $t "* ]]; then nas="$nas${nas:+, }$t (out of scope)"; continue; fi
    tests="$tests $t"; torun=$((torun + 1))
  done
  [ -n "${TESTS:-}" ] && [ $torun = 0 ] && continue
  if ! pull "$image"; then
    fail=$((fail + 1)); echo "FAIL $name (pull)"
    row "$name" "pull: $(tail -1 $TMPD/pull.log)" - - - -
    continue
  fi
  at=0; [ -f "$LACKS" ] && at=$(wc -c < "$LACKS" | tr -d ' ')
  # each test by itself (run.sh -t), TIMEOUT seconds each: passed, failed or timed out
  : > .test-data/compat-$name-$ARCH.log
  ok=0 ran=0 failed=
  for t in $tests; do
    # (run.sh's line for the test on stdout, the test's own stderr apart: it would come between)
    timeout "$TIMEOUT" $BASH4 $OI/test/run.sh -t "$t" "$image" > $TMPD/run.log 2> $TMPD/err.log
    r=$(grep -oE "^	'[^']+' \[[0-9]+/[0-9]+\]\.\.\.[a-z]*" $TMPD/run.log | sed -E 's/.*\.\.\.//')
    cat $TMPD/run.log $TMPD/err.log >> .test-data/compat-$name-$ARCH.log
    # (what a test cut short left: its containers, any image's, the server being this run's own)
    docker ps -aq | xargs docker rm -f >/dev/null 2>&1
    ran=$((ran + 1))
    case "$r" in
      passed) ok=$((ok + 1)) ;;
      '') failed="$failed${failed:+, }$t (timed out)" ;;
      *) failed="$failed${failed:+, }$t" ;;
    esac
  done
  # (the images its tests built, librarytest/*: made again by each run; by name, dockless's reference
  # filter taking no wildcards)
  docker images --format '{{.Repository}}:{{.Tag}}' | grep '^librarytest/' | xargs docker rmi -f >/dev/null 2>&1
  lacks=$(lacks_since "$at")
  notrun=${nas:+, not run: $nas}
  if [ $ran -gt 0 ] && [ $ok = $ran ]; then
    pass=$((pass + 1)); res=pass; echo "ok   $name ($ok/$ran$notrun)"
  else
    fail=$((fail + 1)); res=fail; echo "FAIL $name ($ok/$ran$notrun): $failed"
  fi
  [ -n "$lacks" ] && echo "     unsupported: $lacks"
  row "$name" $res "$ok/$ran" "$nas" "$lacks" "$failed"
  [ "${COMPAT_RM:-}" = 1 ] && docker rmi "$image" >/dev/null 2>&1
done
# permissions: scripts/perms.sh's probe as several users and capabilities, against Docker's own answers
# (scripts/perms/docker.txt, from Docker Engine on Linux); arm64's (it builds its image)
hit=1; if [ $# -gt 0 ]; then hit=0; for w in "$@"; do [[ perms == *$w* ]] && hit=1; done; fi
[[ ${SHARD:-0/1} == 0/* && -z "${TESTS:-}" ]] || hit=0
if [ $hit = 1 ] && [ $ARCH = arm64 ]; then
  DOCKER=$PWD/.test-data/tools/docker sh scripts/perms.sh > $TMPD/perms.txt 2>$TMPD/err.log
  if diff scripts/perms/docker.txt $TMPD/perms.txt > $TMPD/perms.diff; then
    pass=$((pass + 1)); res=pass; note=""; echo "ok   perms"
  else
    fail=$((fail + 1)); res=fail; note="$(grep -c '^[<>]' $TMPD/perms.diff) lines differ from Docker's"; echo "FAIL perms: $note"
    cp $TMPD/perms.diff .test-data/perms.diff
  fi
  row perms $res - - - "$note"
  docker rmi dockless-perms >/dev/null 2>&1
fi

# the table: arm64's and amd64's side by side, as their last runs left them (passed of those run; not run:
# out of scope on either platform), the images in the list's order, perms last
{
  echo '| image | arm64 | amd64 | not run | arm64 failed | amd64 failed | arm64 unsupported | amd64 unsupported |'
  echo '| --- | --- | --- | --- | --- | --- | --- | --- |'
  for n in $(for i in $IMAGES_LIST; do n=${i##*/}; echo ${n%%:*}; done) perms; do
    a=$(awk -F '\t' -v n=$n '$1 == n' .test-data/compat-arm64.tsv 2>/dev/null)
    b=$(awk -F '\t' -v n=$n '$1 == n' .test-data/compat-amd64.tsv 2>/dev/null)
    [ -z "$a$b" ] && continue
    f() { echo "$1" | awk -F '\t' -v k=$2 '{ v = $k } k == 3 && $2 ~ /^pull/ { v = $2 } k == 3 && $1 == "perms" { v = $2 } END { print (v == "" ? "-" : v) }'; }
    nr=$(f "$b" 4); [ "$nr" = - ] && nr=$(f "$a" 4)
    printf '| %s | %s | %s | %s | %s | %s | %s | %s |\n' $n "$(f "$a" 3)" "$(f "$b" 3)" "$nr" \
      "$(f "$a" 6)" "$(f "$b" 6)" "$(f "$a" 5)" "$(f "$b" 5)"
  done
} > "$OUT"
echo "$pass passed, $fail failed ($ARCH; table in $OUT)"
[ $fail = 0 ] && [ $pass -gt 0 ]
