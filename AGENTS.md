# Notes for coding agents

dockless runs Linux containers on macOS: a macOS process, the engine (`Sources/CDockless`, C), answers
the Linux programs' system calls, so there is no Linux kernel to lean on. [How it works](docs/architecture.md);
[building](BUILDING.md).

## Rules of the repository

- Code comments, docs and commit messages are in English.
- `make check` (swift-format lint, line length) passes before a push; the release CI stops on it.
- Warnings fail the build.
- `Sources/FEXCore` is FEX's code with our patches. FEX does not accept AI-written code: patches there stay
  in this repository and are never proposed upstream.
- A design change goes into the matching `docs/*.md` in the same commit; the docs describe the current
  design, not its history.

## Fixing a Linux conformance failure

The nightly workflow (`.github/workflows/conformance.yml`) runs gVisor's syscall tests and LTP's syscalls
tests on Linux and on dockless, and lists every case that passes on Linux and not on dockless. Its report
is the description of the open issue labelled `conformance-report`, refreshed each night (the whole of it,
`report.json`, in the run's `report` artifact).

1. Pick one row of the report: a test, or a group of its cases with one cause (the cases that hang or
   fail alike, as every `AllUDPSockets/...BasicReadWrite/N` of `socket_ip_udp_loopback_test`). One cause a
   pull request.
2. Read the test. gVisor's: the sources its rule in `test/syscalls/linux/BUILD` names (often
   `<test without _test>.cc`, and shared ones as `socket_generic_test_cases.cc`) of google/gvisor at the
   commit in `scripts/conformance/versions.sh`. LTP's: `testcases/kernel/syscalls/` of the LTP release there,
   the program named in `runtest/syscalls`. Find what Linux does from the man pages and the kernel, not
   from the test alone.
3. Find the system call in the engine: `Sources/CDockless/sys` (`dispatch.c` routes them; `socket.c`,
   `file.c`, `procfs.c` ...). Fix the behavior, not the test's view of it: no special case for a test's
   name, path or values.
4. Open a pull request whose description claims what now passes, a line each:

       Conformance: gvisor amd64 socket_ip_udp_loopback_test AllUDPSockets/AllSocketPairTest.BasicReadWrite/*
       Conformance: ltp arm64 accept01

   `SUITE ARCH TEST [CASES]`: suite `gvisor` (arm64, amd64) or `ltp` (arm64, amd64, 386); CASES,
   gVisor's only, googletest patterns joined by colons, none for every case of the test. Claim on each
   architecture the fix is for (an engine fix is usually for all of them).

The pull request's check (`.github/workflows/conformance-pr.yml`) runs the claimed tests on Linux, then
the claimed cases that pass there on dockless built from the pull request, and fails unless every one
passes; its result is a comment on the pull request. dockless needs a Mac, so this check is where a fix is
tested when there is none at hand: when it fails, read its comment and the run's `results-*` artifacts
(each test's output, `serve.log`), fix, push again.

Do not change `scripts/conformance/` or the workflows in a pull request that fixes a failure, and do not
claim cases the change was not for.
