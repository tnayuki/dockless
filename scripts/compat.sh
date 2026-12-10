#!/bin/bash
# Compatibility run over widely used images, through Docker's own CLI and dockless serve: each image is
# pulled (once: kept in a store for the next run, ~/.cache/dockless/compat-<its format's hash>, every checkout's
# whose store has that format) and checked with a command that does real work. Each row lists what the
# check asked for that dockless lacks or only approximates (docker inspect's Dockless.Unsupported): what
# to work on next.
#
#   make compat                 all of them (a release build)
#   make compat IMAGES="redis php"  the ones whose name matches; scripts/compat.sh runs it directly
#   COMPAT_PULL=1               pull again what the store has (a tag moved since)
#   COMPAT_RM=1                 remove each image once checked (one on disk at a time)
#   make compat-clean           the store gone (scripts/compat.sh --clean)
#
# The server is one of its own, on a socket of its own and that store (DOCKLESS_HOME), never another
# dockless's (dockless service install's would be checked in its place); a run of another checkout on
# the store is waited for (WAIT seconds, 7200). Official images come from ECR
# Public's mirror of Docker Hub's library, which allows far more anonymous pulls than Docker Hub does.
set -u
cd "$(dirname "$0")/.."
DOCKLESS=${DOCKLESS:-$PWD/bin/dockless}
L=public.ecr.aws/docker/library
OUT=.test-data/compat.md
TIMEOUT=${TIMEOUT:-300}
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
mkdir -p "$DOCKLESS_HOME"
TMPD=$(mktemp -d)
sh scripts/fetch-docker-tools.sh .test-data/tools
export DOCKER_CONFIG=$PWD/.test-data/tools/config
SERVER=
trap 'kill $SERVER 2>/dev/null; rm -rf "$TMPD"' EXIT
# (another checkout's run on the store: its turn first; waited for, up to WAIT seconds)
waited=0
while :; do
  "$DOCKLESS" serve --socket "$TMPD/d.sock" --idle 3600 2>"$TMPD/serve.log" &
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
docker() { .test-data/tools/docker "$@"; }

# name | image | docker run options | check (run by sh in the container) | expected output (grep -E)
CASES=$(cat <<EOF
alpine|$L/alpine:3.22||cat /etc/alpine-release|^3\\.22
debian|$L/debian:bookworm-slim||cat /etc/debian_version|^12\\.
ubuntu|$L/ubuntu:24.04||. /etc/os-release; echo \$VERSION_ID|^24\\.04
busybox|$L/busybox:latest||busybox echo ok|^ok
postgres|$L/postgres:17-alpine|-e POSTGRES_PASSWORD=x -e PGPASSWORD=x|docker-entrypoint.sh postgres >/tmp/s.log 2>&1 & for i in \$(seq 90); do pg_isready -q -h 127.0.0.1 && break; sleep 1; done; psql -h 127.0.0.1 -U postgres -tAc 'select 40+2'|^42
redis|$L/redis:7-alpine||redis-server --daemonize yes >/dev/null; sleep 1; redis-cli set k 42 >/dev/null; redis-cli get k|^42
memcached|$L/memcached:alpine||memcached -u root -d; sleep 1; printf 'set k 0 0 2\\r\\n42\\r\\nget k\\r\\nquit\\r\\n' >/tmp/q; nc 127.0.0.1 11211 </tmp/q >/tmp/o; grep -A1 VALUE /tmp/o|^42
mariadb|$L/mariadb:11|-e MARIADB_ROOT_PASSWORD=x|docker-entrypoint.sh mariadbd >/tmp/s.log 2>&1 & for i in \$(seq 120); do mariadb -h127.0.0.1 -uroot -px -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done; mariadb -h127.0.0.1 -uroot -px -Ne 'select 40+2'|^42
mysql|$L/mysql:8.4|-e MYSQL_ROOT_PASSWORD=x|docker-entrypoint.sh mysqld >/tmp/s.log 2>&1 & for i in \$(seq 180); do mysql -h127.0.0.1 -uroot -px -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done; mysql -h127.0.0.1 -uroot -px -Ne 'select 40+2' 2>/dev/null|^42
nginx|$L/nginx:alpine||nginx; sleep 1; wget -qO- http://127.0.0.1/|Welcome to nginx
httpd|$L/httpd:alpine||httpd -k start; sleep 1; wget -qO- http://127.0.0.1/|It works
haproxy|$L/haproxy:alpine||haproxy -v|HAProxy version
caddy|$L/caddy:alpine||(caddy file-server --listen :8080 --root /usr/share/caddy >/dev/null 2>&1 &); sleep 3; wget -qO- http://127.0.0.1:8080/|Caddy
traefik|$L/traefik:latest||traefik version|^Version:
nats|$L/nats:alpine||nats-server --version|nats-server: v
python|$L/python:3-alpine||python3 -c 'import json, sqlite3, ssl, hashlib, threading; print(sum(range(10)) - 3)'|^42
ruby|$L/ruby:3-alpine||ruby -rjson -ropenssl -e 'puts JSON.dump(6 * 7)'|^42
php|$L/php:cli-alpine||php -r 'echo 6 * 7, PHP_EOL;'|^42
perl|$L/perl:slim||perl -e 'print 6 * 7, "\\n"'|^42
golang|$L/golang:alpine||cd /tmp && printf 'package main\\nimport "fmt"\\nfunc main() { fmt.Println(6 * 7) }\\n' > m.go && go run m.go|^42
node|$L/node:22-alpine||node -e 'console.log(6 * 7)'|^42
java|$L/eclipse-temurin:21-jre-alpine||java -version 2>&1|Runtime Environment
rabbitmq|$L/rabbitmq:4-alpine||erl -noshell -eval 'io:format("~p~n", [6 * 7]), halt().'|^42
mongo|$L/mongo:8||mongod --version|db version
wordpress|$L/wordpress:latest||docker-entrypoint.sh apache2-foreground >/tmp/s.log 2>&1 & for i in \$(seq 60); do curl -sL http://127.0.0.1/ >/tmp/o 2>/dev/null && break; sleep 1; done; cat /tmp/o|Setup Configuration File
grafana|grafana/grafana:latest|--entrypoint=|grafana server --homepath /usr/share/grafana >/tmp/s.log 2>&1 & for i in \$(seq 90); do wget -qO- http://127.0.0.1:3000/api/health 2>/dev/null && break; sleep 1; done|"database": *"ok"
prometheus|prom/prometheus:latest|--entrypoint=|prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/tmp/p >/tmp/s.log 2>&1 & for i in \$(seq 60); do wget -qO- http://127.0.0.1:9090/-/ready 2>/dev/null && break; sleep 1; done|Ready
registry|$L/registry:3|--entrypoint=|registry serve /etc/distribution/config.yml >/tmp/s.log 2>&1 & for i in \$(seq 30); do wget -qO- http://127.0.0.1:5000/v2/ 2>/dev/null && break; sleep 1; done|^\\{\\}
influxdb|$L/influxdb:2-alpine||influxd >/tmp/s.log 2>&1 & for i in \$(seq 60); do wget -qO- http://127.0.0.1:8086/health 2>/dev/null && break; sleep 1; done|"pass"
mosquitto|$L/eclipse-mosquitto:2||mosquitto -d; for i in \$(seq 30); do mosquitto_pub -h 127.0.0.1 -t t -r -m 42 2>/dev/null && break; sleep 1; done; mosquitto_sub -h 127.0.0.1 -C 1 -W 10 -t t|^42
rust|$L/rust:alpine||cd /tmp && cargo new -q h && cd h && cargo run -q|Hello, world
tomcat|$L/tomcat:jre21||catalina.sh start >/dev/null 2>&1; for i in \$(seq 90); do curl -s http://127.0.0.1:8080/ >/tmp/o 2>/dev/null && break; sleep 1; done; cat /tmp/o|Apache Tomcat
kafka|apache/kafka:latest||/etc/kafka/docker/run >/tmp/s.log 2>&1 & for i in \$(seq 90); do /opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092 --create --topic t >/dev/null 2>&1 && break; sleep 1; done; /opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092 --list|^t\$
EOF
)

pass=0 fail=0
printf '| image | result | pull | check | unsupported | note |\n| --- | --- | --- | --- | --- | --- |\n' > "$OUT"
while IFS='|' read -r name image opts check expect; do
  [ -z "$name" ] && continue
  if [ $# -gt 0 ]; then hit=0; for w in "$@"; do [[ $name == *$w* ]] && hit=1; done; [ $hit = 1 ] || continue; fi
  t0=$(date +%s)
  if { [ "${COMPAT_PULL:-}" = 1 ] || ! docker image inspect "$image" >/dev/null 2>&1; } && ! docker pull -q "$image" > $TMPD/pull.log 2>&1; then
    fail=$((fail + 1)); echo "FAIL $name (pull)"
    printf '| %s | fail | - | - | - | pull: %s |\n' "$name" "$(tail -1 $TMPD/pull.log | tr '|' '/')" >> "$OUT"
    continue
  fi
  t1=$(date +%s)
  docker rm -f "compat-$name" >/dev/null 2>&1  # (one a stopped run left)
  # shellcheck disable=SC2086
  got=$(timeout "$TIMEOUT" .test-data/tools/docker run --name "compat-$name" $opts "$image" sh -c "$check" 2>$TMPD/err.log)
  t2=$(date +%s)
  if echo "$got" | grep -qE "$expect"; then
    pass=$((pass + 1)); res=pass; note=""; echo "ok   $name"
  else
    fail=$((fail + 1)); res=fail
    note=$(grep -E "fatal|host signal|cannot execute|rror" $TMPD/err.log | head -1 | cut -c1-90 | tr '|' '/')
    [ -z "$note" ] && note="got: $(echo "$got" | head -1 | cut -c1-60 | tr '|' '/')"
    echo "FAIL $name: $note"
  fi
  # (the container kept until here, not --rm, for what it lacked; the image only under COMPAT_RM=1)
  lacks=$(docker inspect -f '{{range .Dockless.Unsupported}}{{.Kind}} {{if .Name}}{{.Name}}{{else}}{{.Code}}{{end}} ({{join .Processes ","}}); {{end}}' "compat-$name" 2>/dev/null | sed 's/; $//' | tr '|' '/')
  [ -n "$lacks" ] && echo "     unsupported: $lacks"
  printf '| %s | %s | %ss | %ss | %s | %s |\n' "$name" "$res" $((t1 - t0)) $((t2 - t1)) "$lacks" "$note" >> "$OUT"
  docker rm -f "compat-$name" >/dev/null 2>&1  # (a timed-out one still running too)
  [ "${COMPAT_RM:-}" = 1 ] && docker rmi "$image" >/dev/null 2>&1
done <<< "$CASES"
# permissions: scripts/perms.sh's probe as several users and capabilities, against Docker's own answers
# (scripts/perms/docker.txt, from Docker Engine on Linux)
hit=1; if [ $# -gt 0 ]; then hit=0; for w in "$@"; do [[ perms == *$w* ]] && hit=1; done; fi
if [ $hit = 1 ]; then
  t0=$(date +%s)
  DOCKER=$PWD/.test-data/tools/docker DOCKER_BUILDKIT=0 sh scripts/perms.sh > $TMPD/perms.txt 2>$TMPD/err.log
  t1=$(date +%s)
  if diff scripts/perms/docker.txt $TMPD/perms.txt > $TMPD/perms.diff; then
    pass=$((pass + 1)); res=pass; note=""; echo "ok   perms"
  else
    fail=$((fail + 1)); res=fail; note="$(grep -c '^[<>]' $TMPD/perms.diff) lines differ from Docker's"; echo "FAIL perms: $note"
    cp $TMPD/perms.diff .test-data/perms.diff
  fi
  printf '| perms | %s | - | %ss | %s |\n' "$res" $((t1 - t0)) "$note" >> "$OUT"
  docker rmi dockless-perms >/dev/null 2>&1
fi
echo "$pass passed, $fail failed (table in $OUT)"
