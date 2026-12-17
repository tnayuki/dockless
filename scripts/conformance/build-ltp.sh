#!/bin/bash
# Builds the Linux Test Project's syscalls tests for ARCH (arm64, amd64 or 386) into OUT, in a Debian
# container of that platform; the runner should run it natively (386 on an x86-64 runner).
# OUT/testcases/bin holds the tests and their helpers, OUT/runtest/syscalls lists them as LTP's runner
# would run them.
#
#   scripts/conformance/build-ltp.sh OUT ARCH
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/versions.sh"

if [ "${1:-}" = --inside ]; then
  # in the container: /s is this directory, /o the output
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends build-essential pkg-config autoconf automake m4 bison flex \
    xz-utils curl ca-certificates linux-libc-dev libc6-dev >/dev/null
  cd /tmp
  curl -fsSL -o ltp.tar.xz \
    "https://github.com/linux-test-project/ltp/releases/download/$LTP_VERSION/ltp-full-$LTP_VERSION.tar.xz"
  echo "$LTP_SHA256  ltp.tar.xz" | sha256sum -c -
  tar -xJf ltp.tar.xz
  cd "ltp-full-$LTP_VERSION"
  ./configure --prefix=/opt/ltp >/dev/null
  jobs=$(nproc)
  make -s -j"$jobs" -C lib
  [ -d libs ] && make -s -j"$jobs" -C libs
  # runtest/syscalls's programs: the syscalls directory's, and a few that live in security's and ipc's
  # (a test that does not build here is left out: make -k, and runtest's lines without their program are dropped below)
  for d in testcases/kernel/syscalls testcases/kernel/security/{dirtyc0w,dirtyc0w_shmem,dirtypipe,prot_hsymlinks} \
    testcases/kernel/ipc/{pipeio,msgstress}; do
    make -s -k -j"$jobs" -C "$d" || true
    make -s -k -C "$d" install || true
  done
  mkdir -p /o/testcases/bin /o/runtest
  cp -a /opt/ltp/testcases/bin/. /o/testcases/bin/
  while read -r name cmd; do
    case "$name" in ''|'#'*) continue ;; esac
    prog=${cmd%% *}
    [ -x "/o/testcases/bin/$prog" ] && printf '%s %s\n' "$name" "$cmd"
  done < runtest/syscalls > /o/runtest/syscalls
  echo "$LTP_VERSION" > /o/version
  total=$(grep -cvE '^(#|$)' runtest/syscalls) built=$(wc -l < /o/runtest/syscalls)
  if [ $((built * 10)) -lt $((total * 9)) ]; then echo "build-ltp: too few built" >&2; exit 1; fi
  echo "build-ltp: $(wc -l < /o/runtest/syscalls) of $(grep -cvE '^(#|$)' runtest/syscalls) runtest lines have their program; not built:"
  grep -vE '^(#|$)' runtest/syscalls | awk '{print $1}' | sort > /tmp/all
  awk '{print $1}' /o/runtest/syscalls | sort | comm -23 /tmp/all - | sed 's/^/  /'
  exit 0
fi

out=$(realpath -m "$1") arch=$2
mkdir -p "$out"
docker run --rm --platform "linux/$arch" -v "$here:/s:ro" -v "$out:/o" "$LTP_BUILD_IMAGE" bash /s/build-ltp.sh --inside
sudo chown -R "$(id -u):$(id -g)" "$out" 2>/dev/null || true
du -sh "$out"
