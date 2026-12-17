#!/bin/bash
# In the suite's container: runs this shard's tests of the suite at /c, results to /r.
#   /r/status.txt   a line per test: name, exit status (124: timed out), seconds
#   /r/NAME.json    gVisor's tests: googletest's report of each case
#   /r/NAME.log     the test's output
#
#   run-in-container.sh gvisor|ltp SHARD SHARDS
# TIMEOUT: the seconds a test may take (default 900). LTP_TIMEOUT_MUL is LTP's own, passed through.
set -u
suite=$1 shard=$2 shards=$3
tmo=${TIMEOUT:-900}
: > /r/status.txt

run() {  # NAME COMMAND...: in a directory of its own, as gVisor's runner and LTP's give each test
  local name=$1; shift
  local tmp start rc
  tmp=$(mktemp -d /tmp/t.XXXXXX)
  start=$(date +%s)
  (cd "$tmp" && TEST_TMPDIR=$tmp TMPDIR=$tmp timeout -k 10 "$tmo" "$@" </dev/null >"/r/$name.log" 2>&1)
  rc=$?
  echo "$name $rc $(($(date +%s) - start))" >> /r/status.txt
  echo "$name $rc $(($(date +%s) - start))s"
  rm -rf "$tmp"
  # (a test may change its umask or its files' modes: the runner, not root, uploads the results)
  chmod a+r "/r/$name".* 2>/dev/null
}

i=0
case "$suite" in
  gvisor)
    export TEST_SRCDIR=/c/runfiles
    while read -r t; do
      [ $((i % shards)) -eq "$shard" ] && run "$t" "/c/runfiles/_main/test/syscalls/linux/$t" "--gtest_output=json:/r/$t.json"
      i=$((i + 1))
    done < /c/tests.txt
    ;;
  ltp)
    export LTPROOT=/c PATH=/c/testcases/bin:$PATH
    while read -r name cmd; do
      [ $((i % shards)) -eq "$shard" ] && run "$name" sh -c "$cmd"
      i=$((i + 1))
    done < /c/runtest/syscalls
    ;;
  *) echo "run-in-container: $suite is not a suite" >&2; exit 2 ;;
esac
