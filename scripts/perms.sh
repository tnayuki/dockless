#!/bin/sh
# The permission probe (scripts/perms/) as several users and with capabilities dropped, through the
# docker CLI: run against Docker and against dockless serve, the two outputs should be the same.
# scripts/perms/docker.txt is Docker Engine's (29, on Linux); make compat compares dockless's with it.
#
#   DOCKER_HOST=... scripts/perms.sh > out.txt
set -u
cd "$(dirname "$0")/perms"
DOCKER=${DOCKER:-docker}
$DOCKER build -q -t dockless-perms . >/dev/null || exit 1
run() {
  echo "#### $*"
  $DOCKER run --rm "$@" dockless-perms sh /probe.sh
}
run
run --cap-drop DAC_OVERRIDE
run --cap-drop DAC_OVERRIDE --cap-drop FOWNER --cap-drop CHOWN --cap-drop FSETID
run --cap-drop ALL
run --user 1000
run --user alice
run --user 1000:1000
run --user alice:grp
run --user 1001 --group-add 2000
run --user bob --group-add grp
run --user 1000 --cap-add DAC_OVERRIDE
run --user 0:2000 --cap-drop ALL --cap-add DAC_READ_SEARCH
