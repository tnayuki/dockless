# Building dockless

dockless builds on Apple Silicon Macs with macOS 26 or later and Xcode's Swift 6 toolchain. SwiftPM
builds it (`Package.swift`: the engine `CDockless` in C, the server, its monitors, pulls and builds
`DklCore` in Swift, a thin `dockless`); the Makefile signs the result and stages it in `bin/`. The
integration tests also need [zig](https://ziglang.org) (`brew install zig`), which builds their
Linux programs.

## Build

```sh
swift package resolve         # fetch the dependencies pinned in Package.resolved
make                          # bin/dockless, a debug build
make release                  # bin/dockless, optimized: what to run containers and measure with
make BUILD_CONFIGURATION=release
```

`bin/dockless` is signed ad hoc with `signing/dockless.entitlements`, which grants the hypervisor entitlement
to the main executable. Warnings fail the build (`WARNINGS_AS_ERRORS=false` to see them only); SwiftPM
builds [FEXCore](#fex) from source and fetches SwiftNIO, NIO HTTP/2 and SwiftProtobuf. Generated Swift bindings are checked in.

`make test-buildkit` signs the server and runs dockless's integration tests for the built-in
builder. The tests use pinned Docker clients and a temporary dockless socket.
The first run needs network access for the clients, Alpine, Dockerfile frontend
and Syft scanner.

`make test-buildx` exercises the embedded `docker` and `remote` drivers with an isolated Docker configuration
and a separate store in `.test-data/buildx-home`. It serves Git and registry fixtures
on loopback and checks authenticated pulls, upload redirects, source policies,
custom syntax, image loads, history, cache filters and linked Bake targets.
The first run needs the clients, Dockerfile frontend and BusyBox image. The test
suite includes real Buildx Rego policies for source metadata and HTTP/HTTPS proxy access.

## Testing the Buildx container driver

`make test-buildkit-native` runs the Buildx suite and exercises the
[container driver](docs/buildkit-native.md) with the stock BuildKit image.
It checks OverlayFS snapshot selection and layer changes across image export
and import. Guest probes on ARM64 and x86-64 cover nested overlays, metadata
copy-up, mount propagation, ID maps and the mount descriptor API.
It needs Zig for static Linux test binaries and Docker Hub access for images
that are missing from the test store. The daemon runs in the regular engine.

## docker-init

```sh
make init           # docker run --init's init into bin/docker-init, beside bin/dockless
```

`scripts/build-init.sh` builds [tini](https://github.com/krallin/tini) at the tag and commit Docker's
`docker-init` is (`tini version 0.19.0 - git.de40ad0`), with zig for aarch64-linux-musl, static; its
sources go to `.build/tini`. dockless looks for it beside itself only, and
`make install` installs it with dockless. `make integration` builds it, for its `--init` test.

## FEX

SwiftPM compiles [FEXCore](Sources/FEXCore/README.md), its dependencies and the host bridge
as one C/C++ target for Apple Silicon. Both the CLI and apps using `DocklessKit` link it
through `CDockless`. A normal build works offline with Xcode alone, including the first build.
See [x86 execution](docs/x86.md). The integration suite builds static Linux guests for
`x86_64-linux-musl` and `x86-linux-musl` with Zig. The BuildKit tests run both guests in
scratch images and check output for `linux/arm64`, `linux/amd64` and `linux/386`.

### Updating FEXCore

Edit the bridge in `Sources/FEXCore/host` directly. Keep changes to upstream sources in
`scripts/fex/*.patch` and regenerate `Sources/FEXCore/vendor`. The script replaces that
whole directory, including the generated IR, configuration and version headers.

1. Prepare a local [FEX](https://github.com/FEX-Emu/FEX) checkout with the pinned objects
   for `External/fmt`, `External/xxhash`, `External/unordered_dense` and `External/range-v3`.
   CMake requires range-v3 at configure time. Regeneration needs Git, CMake, Ninja, Python 3
   and Xcode on Apple Silicon.
2. For a new version, update `tag` and `commit` in `scripts/fex/vendor.sh`, rebase the patches
   in the order listed there and check the compiler definitions against `Package.swift`.
   The script uses local Git objects and ignores working-copy changes.
3. From the dockless root, run

   ```sh
   FEX_SRC=/path/to/FEX scripts/fex/vendor.sh   # defaults to .build/fex/src
   git status --short --untracked-files=all Sources/FEXCore
   make check
   make release
   make test
   ```

4. Review the changes to the linked objects, their header dependencies and
   [SwiftPM.h](Sources/FEXCore/SwiftPM.h). Update the [source record](Sources/FEXCore/README.md),
   `NOTICE` and `LICENSES/` with the revision. Include the regenerated files in the same change.
   Run `make compat-amd64` on a Mac with the test images to exercise guest execution.

## GPU

```sh
make gpu            # libgfxstream_backend.dylib and libvulkan_kosmickrisp.dylib beside bin/dockless
```

`scripts/build-gpu.sh` builds gfxstream and Mesa's KosmicKrisp on the Mac.
The first build needs network access and the tools below. Only Mesa's build-time
compilers use LLVM.

```sh
brew install cmake meson ninja pkgconf python llvm spirv-llvm-translator libclc spirv-tools glslang bison
```

The script needs Python 3.10 or later and checks Homebrew's Python if the one on
`PATH` is too old. It installs Mako, PyYAML and packaging in its own environment. It keeps the sources,
build and signed libraries in `.build/gpu` and copies the libraries from there on subsequent runs
until the script or a patch in `scripts/gpu/` changes. It refreshes the four license texts in
`LICENSES/` from the same sources on every run. dockless looks for the libraries beside itself, and
`make install` installs them with dockless.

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
make compat-amd64              # their linux/amd64 images, on FEX
make bench                     # where time goes: scripts/bench
```

All build release first, the `compat` ones `docker-init` too (`make init`, which needs zig).
`make compat` runs docker-library/official-images's tests (`test/run.sh`, as
Docker Hub's official images are checked; `scripts/fetch-official-images.sh` fetches them at one commit)
through Docker's own CLI and a `dockless serve` of its own, and the permission probe against Docker's
answers (`scripts/perms.sh`). `test/run.sh` needs bash 4 and GNU's tools
(`brew install bash gnu-getopt coreutils`).
It writes `.test-data/compat.md`: each image's tests passed and failed, and what its tests' containers
asked for that dockless lacks (their `Dockless.Unsupported`, which `dockless serve --unsupported-log FILE`
collects as each container goes): what to work on next.
`make compat-amd64` runs the same tests on the images' linux/amd64 builds, their x86-64 programs on
FEXCore, with longer waits. The table shows both runs side by side. Either fails when an image does.
`DOCKLESS_UNIMPL=1` in an engine's environment puts the same record on its stderr, each thing once.
`make bench` runs
`scripts/bench/bench.c` (computation, system calls, files, threads, fork) and `fsbench.c` (the file
calls Ruby's require makes) in a container, and `fsbench.c` natively on the same files.

Run `make compat` and `make compat-amd64` before a release: CI has no Hypervisor.framework, so only a run
on a Mac checks these programs under it. `.github/workflows/compat.yml`, started by hand, runs both
architectures' images under the translator:

```sh
gh workflow run compat.yml --ref BRANCH                          # all of them, in two jobs an architecture
gh workflow run compat.yml --ref BRANCH -f arch=amd64            # the amd64 ones alone
gh workflow run compat.yml --ref BRANCH -f images='redis php'    # the ones whose name matches
```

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
- `kill -INFO` on dockless lists the container's processes and threads and what each is waiting in,
  with a waiting thread's pc, lr and the return addresses its frame records (x29) lead to.
- `DOCKLESS_API_LOG=1` (or a file's path) logs every API request; a launchd-started server writes to
  `~/.dockless/serve.log`. A container's monitor keeps its state in `~/.dockless/c/ID/state.json`.
- `DOCKLESS_NO_SANDBOX=1` runs without the Seatbelt profile; `DOCKLESS_SANDBOX_SELFTEST=1` shows what host
  code is refused (a connect to dockless serve's socket among it; `=PATH` names another unix socket); `DOCKLESS_SANDBOX_EXTRA` appends rules while working them out.
