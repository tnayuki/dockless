#!/bin/bash
# In the suite's container: runs this shard's tests of the suite at /c, results to /r.
#   /r/status.txt   a line per test: name, exit status (124: timed out or hung), seconds
#   /r/NAME.log     the test's output (gVisor's: googletest's lines, every run of it one after another)
#   /r/NAME.died    gVisor's: the cases that hung or killed the test, a line each: case, exit status
#
#   run-in-container.sh gvisor|ltp SHARD SHARDS     (/p/passing.txt, if there: only what passed on Linux)
# ONLY: test names, space-separated, to run those alone (any shard).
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
# and without the cases done, up to 20 times, so one case does not hide the rest. With /p/passing.txt (the
# cases that passed on Linux, a line per test: the test, then its cases joined by colons), only those.
gvisor_test() {
  local t=$1 bin=/c/runfiles/_main/test/syscalls/linux/$1
  local n=0 streak=0 rc start=$(date +%s) part=/tmp/part.log hung base done filter todo=""
  if [ -f /p/passing.txt ]; then
    todo=$(awk -v t="$t" '$1 == t { print $2 }' /p/passing.txt | tr ':' '\n' | grep -v '^$')
    [ -n "$todo" ] || return 0  # nothing of it passed on Linux
    filter=--gtest_filter=$(printf '%s\n' "$todo" | paste -sd:)
  else
    filter=""
  fi
  : > "/r/$t.log"
  while :; do
    supervised "$part" "$idle_max" "$bin" ${filter:+"$filter"}
    rc=$?
    cat "$part" >> "/r/$t.log"
    [ $rc -eq 0 ] || [ $rc -eq 1 ] && break  # ran to its end (1: a case failed)
    grep -aq '^\[==========\] .* ran\.' "$part" && break  # it died at its exit, every case done
    hung=$(grep -aE '^\[ RUN      \] ' "$part" | tail -1 | sed 's/^\[ RUN      \] //')
    [ -n "$hung" ] || break  # died before its first case
    # (a case that had finished hung or died after its result: between cases; the run goes on past it)
    grep -aE '^\[ +(OK|FAILED|SKIPPED) +\] ' "$part" | grep -aqE "\] ${hung//./\\.}(,| \()" ||
      echo "$hung $rc" >> "/r/$t.died"
    # (a parameterized case's line has ", where GetParam() = ..." between its name and its time)
    done=$( (grep -aE '^\[ +(OK|FAILED|SKIPPED) +\] [^ ,]+(, where .*)? \([0-9]+ ms\)$' "$part" | sed -E 's/^\[[^]]*\] ([^ ,]+).*/\1/'; echo "$hung"))
    # (a parameterized case that hung: its other parameters are taken to hang alike, and not run; the
    # report counts them with it)
    base=$hung
    case "$hung" in */[0-9]*) [ "${hung##*/}" -eq "${hung##*/}" ] 2>/dev/null && base=${hung%/*} ;; esac
    if [ -n "$todo" ]; then
      printf '%s\n' "$done" > /tmp/done.txt
      todo=$(printf '%s\n' "$todo" | grep -avxF -f /tmp/done.txt | { [ "$base" = "$hung" ] && cat || grep -avF "$base/"; } || true)
      [ -n "$todo" ] || break
      filter=--gtest_filter=$(printf '%s\n' "$todo" | paste -sd:)
    else
      filter=${filter:---gtest_filter=-}$(printf '%s\n' "$done" | paste -sd:):
      [ "$base" = "$hung" ] || filter=$filter$base/*:
    fi
    n=$((n + 1))
    [ $n -lt 20 ] || break
    # (three runs in a row that hung without finishing a case: the rest of it is taken to hang alike, and
    # is given up; each such run costs the idle wait, and one test could take a shard's whole time. The
    # report counts what is left as not reached)
    if [ $rc -eq 124 ] && [ "$(printf '%s\n' "$done" | wc -l)" -eq 1 ]; then
      streak=$((streak + 1))
      [ $streak -lt 3 ] || { echo "$t: gave up after $streak hangs in a row"; break; }
    else
      streak=0
    fi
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

# whether the test at $i is this shard's; with ONLY (test names, space-separated): whether it is one of them,
# whatever the shard
picked() {
  if [ -n "${ONLY:-}" ]; then
    case " $ONLY " in *" $1 "*) return 0 ;; *) return 1 ;; esac
  fi
  [ $((i % shards)) -eq "$shard" ]
}

i=0
case "$suite" in
  gvisor)
    export TEST_SRCDIR=/c/runfiles
    while read -r t; do
      picked "$t" && gvisor_test "$t"
      i=$((i + 1))
    done < /c/tests.txt
    ;;
  ltp)
    export LTPROOT=/c PATH=/c/testcases/bin:$PATH
    while read -r name cmd; do
      # (with /p/passing.txt: those that passed on Linux, a name a line)
      if picked "$name" && { [ ! -f /p/passing.txt ] || grep -qxF "$name" /p/passing.txt; }; then
        ltp_test "$name" "$cmd"
      fi
      i=$((i + 1))
    done < /c/runtest/syscalls
    ;;
  *) echo "run-in-container: $suite is not a suite" >&2; exit 2 ;;
esac
# (a test may change its umask or its files' modes: the runner, not root, uploads the results)
chmod -R a+rX /r 2>/dev/null
: > /r/.done
exit 0
