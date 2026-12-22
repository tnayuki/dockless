#!/bin/bash
# Runs a shard of a built suite through `docker run`, on whatever DOCKER_HOST is: Docker on a Linux
# runner (the baseline) or dockless serve on a Mac. The container is the same image either way.
#
#   scripts/conformance/run.sh SUITE ARCH SUITE_DIR RESULTS_DIR [SHARD SHARDS]
#     SUITE gvisor|ltp, ARCH arm64|amd64|386
# PASSING: a passing.txt of report.py --passing, to run only what passed on Linux
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/versions.sh"
suite=$1 arch=$2 shard=${5:-0} shards=${6:-1}
dir=$(cd "$3" && pwd)
mkdir -p "$4" && results=$(cd "$4" && pwd)
case "$suite" in
  gvisor) image=$GVISOR_IMAGE ;;
  ltp) image=$LTP_IMAGE ;;
  *) echo "run: $suite is not a suite" >&2; exit 2 ;;
esac
# KCONFIG_SKIP_CHECK: LTP's tests otherwise stop at a kernel .config neither side has in the container.
# (the shards start together and pull together: the registry's rate limit is waited out)
for try in 1 2 3 4 5 6 7 8; do
  docker pull -q --platform "linux/$arch" "$image" >/dev/null && break
  [ "$try" = 8 ] && exit 1
  sleep $((try * 15 + RANDOM % 15))
done
# LIMITS: docker run's resource options (the Linux runs: a test that takes all the memory or processes
# would take the runner's agent with it, and the job's log with it).
# The container's end is not waited for: once its script has written /r/.done, what a test left behind
# (a process stuck in the kernel keeps a container from going) is left to the runner's end.
name=conformance-$suite-$arch-$shard-$$
rm -f "$results/.done" "$results/complete"
# shellcheck disable=SC2086
# /tmp, where each test makes its directory, a tmpfs of 2 GB: a test that writes without end fills that, not
# the runner's disk. No network but loopback: the packet and raw socket tests' packets otherwise reach the
# runner's network, and its agent stops answering. Both sides alike.
docker run --rm --name "$name" --platform "linux/$arch" ${LIMITS:-} --tmpfs /tmp:rw,exec,size=2g --network none \
  -v "$dir:/c:ro" -v "$results:/r" -v "$here:/s:ro" ${PASSING:+-v "$(cd "$(dirname "$PASSING")" && pwd):/p:ro"} \
  -e TIMEOUT="${TIMEOUT:-900}" -e IDLE="${IDLE:-120}" -e LTP_TIMEOUT_MUL="${LTP_TIMEOUT_MUL:-1}" -e KCONFIG_SKIP_CHECK=1 -e ONLY="${ONLY:-}" \
  "$image" bash /s/run-in-container.sh "$suite" "$shard" "$shards" &
pid=$!
# WATCH: the host's disk and memory in the job's log every 30 seconds (what a runner that stops answering
# last had)
if [ -n "${WATCH:-}" ]; then
  (while kill -0 "$pid" 2>/dev/null; do echo "watch: $(df -h / | awk 'NR==2 {print $3 " of " $2 " used"}'), $(free -m | awk 'NR==2 {print $3 " MB used, " $7 " MB available"}')"; sleep 30; done) &
fi
while kill -0 "$pid" 2>/dev/null && [ ! -e "$results/.done" ]; do sleep 2; done
if [ -e "$results/.done" ]; then
  # (a moment for the container to go by itself, then on without it)
  for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  if kill -0 "$pid" 2>/dev/null; then
    echo "run: the container has not gone; left behind"
    (docker rm -f "$name" >/dev/null 2>&1 &)
    kill "$pid" 2>/dev/null
  fi
  exit 0
fi
wait "$pid"
