#!/bin/bash
# In the suite's container: runs this shard's tests of the suite at /c, results to /r.
#   /r/status.txt   a line per test: name, exit status (124: timed out or hung), seconds
#   /r/NAME.log     the test's output (gVisor's: googletest's lines, every run of it one after another)
#   /r/NAME.died    gVisor's: the cases that hung or killed the test, a line each: case, exit status
#   /r/complete     written last, when every test of the shard has run (the report counts a shard
#                   without it as incomplete; /r/.done, the same, is what run.sh waits for)
#
#   run-in-container.sh gvisor|ltp SHARD SHARDS     (/p/passing.txt, if there: only what passed on Linux)
# ONLY: test names or shell patterns of them (inotify*), space-separated, to run those alone (any shard).
# TIMEOUT: the seconds a test may take (default 900). IDLE: the seconds a gVisor test may go without
# printing before it counts as hung (default 120). LTP_TIMEOUT_MUL is LTP's own, passed through.
set -u
suite=$1 shard=$2 shards=$3
tmo=${TIMEOUT:-900} idle_max=${IDLE:-120}
rm -f /r/complete /r/.done  # (a results directory used before: its markers are not this run's)
: > /r/status.txt

# COMMAND... in a directory of its own (as gVisor's runner and LTP's give each test), its output to LOG;
# killed when it goes IDLE seconds without printing (if IDLE is given): its exit status, 124 when it hung
supervised() {
  local log=$1 idle=$2; shift 2
  local tmp pid size last=-1 quiet=0
  tmp=$(mktemp -d /tmp/t.XXXXXX)
  # (open to every user, as /tmp is: a test that drops to nobody still writes in its TMPDIR)
  chmod 1777 "$tmp"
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
  local n=0 hangs=0 rc itself start=$(date +%s) part=/tmp/part.log hung base done filter todo=""
  if [ -f /p/passing.txt ]; then
    todo=$(awk -v t="$t" '$1 == t { print $2 }' /p/passing.txt | tr ':' '\n' | grep -v '^$')
    [ -n "$todo" ] || return 0  # nothing of it passed on Linux
    filter=--gtest_filter=$(printf '%s\n' "$todo" | paste -sd:)
  else
    filter=""
  fi
  : > "/r/$t.log"
  rm -f "/r/$t.died"
  while :; do
    supervised "$part" "$idle_max" "$bin" ${filter:+"$filter"}
    rc=$?
    cat "$part" >> "/r/$t.log"
    [ $rc -eq 0 ] || [ $rc -eq 1 ] && break  # ran to its end (1: a case failed)
    grep -aq '^\[==========\] .* ran\.' "$part" && break  # it died at its exit, every case done
    hung=$(grep -aE '^\[ RUN      \] ' "$part" | tail -1 | sed 's/^\[ RUN      \] //')
    [ -n "$hung" ] || break  # died before its first case
    # (a case that had finished hung or died after its result: between cases; the run goes on past it)
    if grep -aE '^\[ +(OK|FAILED|SKIPPED) +\] ' "$part" | grep -aqE "\] ${hung//./\\.}(,| \()"; then
      itself=""
    else
      itself=1
      echo "$hung $rc" >> "/r/$t.died"
    fi
    # (a parameterized case's line has ", where GetParam() = ..." between its name and its time)
    done=$( (grep -aE '^\[ +(OK|FAILED|SKIPPED) +\] [^ ,]+(, where .*)? \([0-9]+ ms\)$' "$part" | sed -E 's/^\[[^]]*\] ([^ ,]+).*/\1/'; echo "$hung"))
    # (a parameterized case that itself hung or died: its other parameters are taken to do alike, and not
    # run; the report counts them with it. Its name has its parameter's after a slash past the test's name,
    # a number or a name: Prefix/Suite.Test/3, Prefix/Suite.Test/ListenV4Any_ConnectV4Any)
    base=$hung
    if [ -n "$itself" ]; then
      case "$hung" in *.*/*) case "${hung#*.}" in */*) base=${hung%/*} ;; esac ;; esac
    fi
    if [ -n "$todo" ]; then
      printf '%s\n' "$done" > /tmp/done.txt
      # (its siblings: the cases that start with its name and a slash, not those that merely contain it)
      todo=$(printf '%s\n' "$todo" | grep -avxF -f /tmp/done.txt |
        { [ "$base" = "$hung" ] && cat || awk -v b="$base/" 'index($0, b) != 1'; } || true)
      [ -n "$todo" ] || break
      filter=--gtest_filter=$(printf '%s\n' "$todo" | paste -sd:)
    else
      filter=${filter:---gtest_filter=-}$(printf '%s\n' "$done" | paste -sd:):
      [ "$base" = "$hung" ] || filter=$filter$base/*:
    fi
    n=$((n + 1))
    [ $n -lt 20 ] || break
    # (five hangs: the rest of it is taken to hang alike, and is given up; each hang costs the idle wait,
    # and one test could take a shard's whole time. The report counts what is left as not reached)
    if [ $rc -eq 124 ]; then
      hangs=$((hangs + 1))
      [ $hangs -lt 5 ] || { echo "$t: gave up after $hangs hangs"; break; }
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

# whether the test at $i is this shard's; with ONLY (test names or patterns, space-separated): whether it is
# one of them, whatever the shard
picked() {
  local p found=1
  if [ -n "${ONLY:-}" ]; then
    set -f  # (the patterns are of tests, not of files here)
    for p in $ONLY; do
      # shellcheck disable=SC2254
      case "$1" in $p) found=0; break ;; esac
    done
    set +f
    return $found
  fi
  [ $((i % shards)) -eq "$shard" ]
}

# (the suite's list of tests missing is a broken suite, not a shard without tests: no results, no
# complete, and the job fails rather than keep an empty baseline)
case "$suite" in
  gvisor) list=/c/tests.txt ;;
  ltp) list=/c/runtest/syscalls ;;
  *) echo "run-in-container: $suite is not a suite" >&2; exit 2 ;;
esac
[ -s "$list" ] || { echo "run-in-container: no $list" >&2; exit 2; }

i=0
case "$suite" in
  gvisor)
    export TEST_SRCDIR=/c/runfiles
    # what the platform offers, as gVisor's runner tells its tests (test/util/platform_util.cc, which
    # aborts a test that asks without it): on Linux, everything, as gVisor's "native" platform says
    export GVISOR_PLATFORM_SUPPORT=32BIT:TRUE,ALIGNMENT_CHECK:TRUE,INT3:TRUE,MULTIPROCESS:TRUE,POINTER_AUTH:TRUE,VSYSCALL:TRUE
    while read -r t; do
      picked "$t" && gvisor_test "$t"
      i=$((i + 1))
    done < "$list"
    ;;
  ltp)
    export LTPROOT=/c PATH=/c/testcases/bin:$PATH
    while read -r name cmd; do
      # (with /p/passing.txt: those that passed on Linux, a name a line)
      if picked "$name" && { [ ! -f /p/passing.txt ] || grep -qxF "$name" /p/passing.txt; }; then
        ltp_test "$name" "$cmd"
      fi
      i=$((i + 1))
    done < "$list"
    ;;
esac
# (a test may change its umask or its files' modes: the runner, not root, uploads the results)
chmod -R a+rX /r 2>/dev/null
: > /r/complete
: > /r/.done
exit 0
