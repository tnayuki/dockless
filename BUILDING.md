# Building dockless

dockless builds on Apple Silicon Macs with macOS 26 or later and Xcode's Swift 6 toolchain. SwiftPM
builds it (`Package.swift`: the engine `CDockless` in C, the server, its monitors, pulls and builds
`DklCore` in Swift, a thin `dockless`); the Makefile signs the result and stages it in `bin/`. The
integration tests also need [zig](https://ziglang.org) (`brew install zig`), which builds their
Linux programs.

## Build

```sh
make                          # bin/dockless, a debug build
make release                  # bin/dockless, optimized: what to run containers and measure with
make BUILD_CONFIGURATION=release
```

`bin/dockless` is signed ad hoc with `signing/dockless.entitlements`, which grants the hypervisor; nothing
else can create VMs. Warnings fail the build (`WARNINGS_AS_ERRORS=false` to see them only); there
are no dependencies beyond the SDK.

## docker-init

```sh
make init           # docker run --init's init into bin/docker-init, beside bin/dockless
```

`scripts/build-init.sh` builds [tini](https://github.com/krallin/tini) at the tag and commit Docker's
`docker-init` is (`tini version 0.19.0 - git.de40ad0`), with zig for aarch64-linux-musl, static; its
sources go to `.build/tini`. As with the x86-64 runner, dockless looks for it beside itself only, and
`make install` installs it with dockless. `make integration` builds it, for its `--init` test.

## FEX

```sh
make fex            # the x86-64 runner into bin/dkl-amd64, beside bin/dockless: what linux/amd64 images run with
```

`scripts/build-fex.sh` builds [FEX](https://github.com/FEX-Emu/FEX) at a pinned tag on the Mac, with
zig as the cross compiler (musl and libc++, static: nothing needed of an image), cmake and ninja; its
sources go to `.build/fex`. With FEX's libraries it builds `dkl-amd64` (`scripts/fex/runner`): FEXCore's
JIT and a loader, whose system calls go to the engine as x86-64 ones (`vm/x86.c`). dockless looks for it
beside itself only (a release has it there too), so a runner is always the one built with its dockless;
`make install` installs it with dockless.
`scripts/fex/musl-libcxx.patch` is what dockless changes in FEX to build that way (FEX is usually
built with glibc and libstdc++), and one fix; the patch says why, hunk by hunk. `safepoints.patch` makes
a backward conditional branch a safe point too, so a signal reaches a loop with no system call in it.
The integration tests run x86-64 programs with it when it is there (`$DOCKLESS_AMD64` for another one).

## Test

```sh
make test           # unit tests, no VM: the server and builds (Tests/DklCoreTests), the engine (Tests/CDocklessTests)
make integration    # Tests/IntegrationTests: bin/dockless on Linux programs
make verify         # all of the above
make coverage       # the unit tests' coverage, per file
```

Unit tests run the API server, its monitors (in threads) and builds in process, on a store of their
own (a temporary directory) and a stand-in for the engine (`Tests/DklCoreTests/TestSupport.swift`):
a script that runs a container's command on the Mac in its root, so no VM is needed. Coverage is the
unit tests' alone.

The integration tests run `bin/dockless` (or `$DOCKLESS`) on an Alpine root filesystem fetched once into
`.test-data/` (network access the first time), and on the programs in
`Tests/IntegrationTests/Guest`, built with zig: processes and signals, a non-PIE binary, the virtual
network, bind mounts, shared unix sockets, the guest boundary, an interactive shell on a pseudo-terminal (job control,
`^C`, a resize), and system calls with tests of their own. The API's tests start `dockless serve` on a
store of their own (`.test-data/api-home`) and use Docker's own CLI and compose plugin, which
`scripts/fetch-docker-tools.sh` fetches into `.test-data/tools` (checksums pinned).

## Compatibility and benchmarks

```sh
make compat                    # widely used official images, each with Docker Hub's own tests for it
make compat IMAGES="redis php" # the ones whose name matches
make compat-amd64              # their linux/amd64 images, on FEX (make fex first)
make bench                     # where time goes: scripts/bench
```

Both build release first. `make compat` runs docker-library/official-images's tests (`test/run.sh`, as
Docker Hub's official images are checked; `scripts/fetch-official-images.sh` fetches them at one commit)
through Docker's own CLI and a `dockless serve` of its own, and the permission probe against Docker's
answers (`scripts/perms.sh`). `test/run.sh` needs bash 4 and GNU getopt (`brew install bash gnu-getopt`).
It writes `.test-data/compat.md`: each image's tests passed and failed, and what its tests' containers
asked for that dockless lacks (their `Dockless.Unsupported`, which `dockless serve --unsupported-log FILE`
collects as each container goes): what to work on next.
`make compat-amd64` runs the same tests on the images' linux/amd64 builds, their x86-64 programs on
`make fex`'s runner, with longer waits; a test that builds an image is not run there (dockless builds
arm64 images alone), and the table shows both runs side by side.
`DOCKLESS_UNIMPL=1` in an engine's environment puts the same record on its stderr, each thing once.
`make bench` runs
`scripts/bench/bench.c` (computation, system calls, files, threads, fork) and `fsbench.c` (the file
calls Ruby's require makes) in a container, and `fsbench.c` natively on the same files.

## Install, format, clean

```sh
make install                   # bin/dockless (release) into /usr/local/bin; DEST_DIR=... elsewhere
dockless service install            # launchd starts dockless serve on demand (uninstall, status)
make fmt                       # swift format, .swift-format
make check                     # swift format lint, .swift-format-nolint
make clean                     # bin, .build and .test-data
```

## Debugging

- `DOCKLESS_DEBUG=1` traces every system call; `DOCKLESS_VMLOG=1` the VM's exits.
- `DOCKLESS_STATS=1` says where a container's time went: guest time, system calls by number, faults,
  parks, forks.
- `kill -INFO` on dockless lists the container's processes and threads and what each is waiting in.
- `DOCKLESS_API_LOG=1` (or a file's path) logs every API request; a launchd-started server writes to
  `~/.dockless/serve.log`. A container's monitor keeps its state in `~/.dockless/c/ID/state.json`.
- `DOCKLESS_NO_SANDBOX=1` runs without the Seatbelt profile; `DOCKLESS_SANDBOX_SELFTEST=1` shows what host
  code is refused (a connect to dockless serve's socket among it; `=PATH` names another unix socket); `DOCKLESS_SANDBOX_EXTRA` appends rules while working them out.
