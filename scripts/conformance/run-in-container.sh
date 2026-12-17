#!/bin/bash
# In the suite's container: runs this shard's tests of the suite at /c, results to /r.
#   /r/status.txt   a line per test: name, exit status (124: timed out or hung), seconds
#   /r/NAME.log     the test's output (gVisor's: googletest's lines, every run of it one after another)
#   /r/NAME.died    gVisor's: the cases that hung or killed the test, a line each: case, exit status
#
#   run-in-container.sh gvisor|ltp SHARD SHARDS
# TIMEOUT: the seconds a test may take (default 900). IDLE: the seconds a gVisor test may go without
# printing before it counts as hung (default 120). LTP_TIMEOUT_MUL is LTP's own, passed through.
set -u
suite=$1 shard=$2 shards=$3
tmo=${TIMEOUT:-900} idle_max=${IDLE:-120}
: > /r/status.txt

# COMMAND... in a directory of its own (as gVisor's runner and LTP's give each test), its output to LOG;
# killed when it goes IDLE seconds without printing (if IDLE is given): its exit status, 124 when it hung
supervised() {
  local log=$1 idle=$2; shift 2
  local tmp pid size last=-1 quiet=0
  tmp=$(mktemp -d /tmp/t.XXXXXX)
  (cd "$tmp" && TEST_TMPDIR=$tmp TMPDIR=$tmp exec timeout -k 10 "$tmo" "$@" </dev/null >"$log" 2>&1) &
  pid=$!
  if [ "$idle" -gt 0 ]; then
    while kill -0 "$pid" 2>/dev/null; do
      sleep 1
      size=$(stat -c %s "$log" 2>/dev/null || echo 0)
      if [ "$size" = "$last" ]; then quiet=$((quiet + 1)); else quiet=0; last=$size; fi
      if [ "$quiet" -ge "$idle" ]; then
        # ($pid is timeout itself: it passes the signal to the test's process group, and kills it 10 seconds on)
        kill -TERM "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        rm -rf "$tmp"
        return 124
      fi
    done
  fi
  wait "$pid"
  local rc=$?
  rm -rf "$tmp"
  return $rc
}

# a gVisor test: when a case hangs or kills it, that case is noted and the test runs again without it
# and without the cases done, up to 8 times, so one case does not hide the rest
gvisor_test() {
  local t=$1 bin=/c/runfiles/_main/test/syscalls/linux/$1
  local n=0 skip="" rc start=$(date +%s) part hung done
  : > "/r/$t.log"
  while :; do
    part=/tmp/part.log
    supervised "$part" "$idle_max" "$bin" ${skip:+"--gtest_filter=-$skip"}
    rc=$?
    cat "$part" >> "/r/$t.log"
    [ $rc -eq 0 ] || [ $rc -eq 1 ] && break  # ran to its end (1: a case failed)
    hung=$(grep -E '^\[ RUN      \] ' "$part" | tail -1 | sed 's/^\[ RUN      \] //')
    [ -n "$hung" ] || break  # died before its first case
    # (the case it was in had finished: it died after, at exit)
    grep -E '^\[ +(OK|FAILED|SKIPPED) +\] ' "$part" | grep -qF "] $hung (" && break
    echo "$hung $rc" >> "/r/$t.died"
    done=$(grep -E '^\[ +(OK|FAILED|SKIPPED) +\] [^ ]+ \(' "$part" | sed -E 's/^\[[^]]*\] ([^ ]+) .*/\1/' | tr '\n' ':')
    skip=$skip$done$hung:
    n=$((n + 1))
    [ $n -lt 8 ] || break
  done
  rm -f "$part"
  echo "$t $rc $(($(date +%s) - start))" >> /r/status.txt
  echo "$t $rc $(($(date +%s) - start))s, $n restarts"
}

ltp_test() {
  local name=$1 cmd=$2 rc start=$(date +%s)
  supervised "/r/$name.log" 0 sh -c "$cmd"
  rc=$?
  echo "$name $rc $(($(date +%s) - start))" >> /r/status.txt
  echo "$name $rc $(($(date +%s) - start))s"
}

i=0
case "$suite" in
  gvisor)
    export TEST_SRCDIR=/c/runfiles
    while read -r t; do
      [ $((i % shards)) -eq "$shard" ] && gvisor_test "$t"
      i=$((i + 1))
    done < /c/tests.txt
    ;;
  ltp)
    export LTPROOT=/c PATH=/c/testcases/bin:$PATH
    while read -r name cmd; do
      [ $((i % shards)) -eq "$shard" ] && ltp_test "$name" "$cmd"
      i=$((i + 1))
    done < /c/runtest/syscalls
    ;;
  *) echo "run-in-container: $suite is not a suite" >&2; exit 2 ;;
esac
# (a test may change its umask or its files' modes: the runner, not root, uploads the results)
chmod -R a+rX /r 2>/dev/null
exit 0
