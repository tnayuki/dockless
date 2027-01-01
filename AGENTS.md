# Notes for coding agents

dockless runs Linux containers on macOS: a macOS process, the engine (`Sources/CDockless`, C), answers
the Linux programs' system calls, so there is no Linux kernel to lean on. [How it works](docs/architecture.md);
[building](BUILDING.md).

## Rules of the repository

- Always implement missing functionality directly in the dockless engine. Never use an additional VM
  to implement a feature, including a Linux VM, a helper VM or a VM fallback. Keep the existing
  execution model for guest programs.
- Code comments, docs and commit messages are in English.
- `make check` (swift-format lint, line length) passes before a push; the release CI stops on it.
- Warnings fail the build.
- `Sources/FEXCore` is FEX's code with our patches. FEX does not accept AI-written code: patches there stay
  in this repository and are never proposed upstream.
- A design change goes into the matching `docs/*.md` in the same commit; the docs describe the current
  design, not its history.

## Fixing a Linux conformance failure

`.github/workflows/conformance.yml` runs LTP's syscalls tests on Linux and on dockless at each push to main
that changes the engine, and lists every test that passes on Linux and not on dockless. Its last report is
the description of the open issue labelled `conformance-report` (the whole of it, `report.json`, in the
run's `report` artifact). The failures known so far are in `scripts/conformance/known-failures.txt`; any
other fails the run. gVisor's syscall tests run by hand only (`-f suites=gvisor`).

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
4. Run the tests the fix is for, on each architecture, from the pushed branch (names or patterns; some ten
   minutes, and the way to test a fix with no Mac at hand):

       gh workflow run conformance.yml --ref BRANCH -f suites=ltp -f tests='inotify* fcntl38'

   The run's summary has a table of them on both sides. When one fails, read its output and `serve.log` in the
   run's `results-*` artifacts, fix, push, run again.
5. Take the tests that pass now off `known-failures.txt`, in the same commit, and name them in the pull
   request with the run's address.

Do not add to `known-failures.txt` to get a run through, and do not change the rest of
`scripts/conformance/` or the workflow in a pull request that fixes a failure.
