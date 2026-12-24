# The upstream suites the Windows conformance run builds, pinned, and the image they run in: the built
# suites are cached under a key made of this file and their build script. (Apart from ../versions.sh, whose
# change rebuilds the Linux suites.)

# libuv's test suite (uv_run_tests_a.exe), cross-built with mingw-w64 as libuv's own CI builds it
LIBUV_VERSION=1.53.0
LIBUV_SHA256=279f3f67a24bb9921fe999ca6cd5e332fade8d515873ef9ba054b70e70a31d9e

# servercore ltsc2025's windows/amd64 manifest (10.0.26100.34034), by digest: Windows runs a container in
# process isolation only when its own build is at least the image's, so the image moves when the
# windows-2025 runner's build does, not before (actions/runner-images#11582)
WINDOWS_IMAGE=mcr.microsoft.com/windows/servercore@sha256:cc15688f7b59064f06dbeeb79b065a5901bd995842606fd12c9ddf0a029f80ee
