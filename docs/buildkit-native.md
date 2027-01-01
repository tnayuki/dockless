# Buildx with the docker-container driver

The experimental `docker-container` driver runs the BuildKit image selected by Buildx as
a regular privileged dockless container. Its own `buildkitd`, `buildkit-runc` and the
commands in a Dockerfile all use the [dockless syscall engine](architecture.md).
There is no Linux kernel, helper VM or fallback to another Docker daemon.
The [default and remote drivers](builds.md) use the embedded worker and keep a separate cache.

## Start a builder

Use a dockless installation with `docker-init` beside `dockless` and the Docker CLI
with the [Buildx plugin](usage.md#docker-plugins). For a source build, run
`make release init`. Use a trusted builder image and trusted Dockerfiles.
The builder has administrative capabilities inside the container.

```sh
docker --context dockless buildx create --name dedicated --driver docker-container
docker --context dockless buildx inspect --bootstrap dedicated
docker --context dockless buildx build --builder dedicated --platform linux/arm64,linux/amd64 --load -t app:local .
docker --context dockless buildx stop dedicated
```

The first bootstrap needs the BuildKit image. With the stock image and a new builder,
check that the worker reports `org.mobyproject.buildkit.worker.snapshotter: overlayfs`.
A named volume under `/var/lib/buildkit` holds its state across
stops. A later build using the same builder starts the daemon again. Use
`docker --context dockless buildx rm dedicated` to remove the builder and discard its state.
To keep that state for reuse, add `--keep-state` to the removal command.

## What the engine provides

* [Guest mounts](../Sources/CDockless/sys/guestmount.c) support bind and recursive bind,
  remount, move, detach and `pivot_root`. A mount namespace has its own view of the
  container's image, volumes and temporary directories. The guest cannot name a new
  host directory to mount. Read-only and execution restrictions follow open files.
* The [mount API](architecture.md#guest-mount-descriptors) creates and configures
  filesystems through descriptors, clones and attaches mount trees and changes
  attributes on guest mounts.
* [Guest OverlayFS](storage.md#guest-overlayfs) merges snapshot directories and
  copies files into the writable layer on demand. BuildKit can use its own
  overlay snapshotter for Dockerfile instructions and cached snapshots.
* [Namespace handles](../Sources/CDockless/vm/namespace.c) retain mount, UTS, IPC,
  PID and cgroup views across `clone`, `unshare` and `setns`. A new proc mount shows
  processes in its PID namespace. The engine also implements the session keyring
  operations used during process setup.
* A privileged builder can create [cgroup v2](architecture.md) children, move its
  processes and delegate the pids controller. CPU and memory limits set with
  `--driver-opt memory=2g,cpu-quota=150000,cpu-period=100000` cover the entire
  builder container. Nested CPU and memory limits are unavailable.

## Scope and tests

[Guest OverlayFS](storage.md#guest-overlayfs) accepts nested lower layers,
metadata-only copies, directory redirects and indexed hard links. Keep the
backing directories in place. [Mount propagation](architecture.md#guest-mount-descriptors)
works across guest mount namespaces. [ID-mapped mounts](idmapped-mounts.md)
translate ownership on bind clones of ordinary guest filesystems and tmpfs.
User namespaces support ID maps with restricted capabilities. Network and time
namespaces, FUSE and general-purpose kernel key storage remain unsupported.

A guest tmpfs uses a private directory with file-size accounting.
Backing storage and accounting slots survive
detach until engine exit, with a limit of 4096 guest tmpfs allocations per engine.
Use an explicit platform list for cross-platform builds. The list from automatic
platform discovery can be shorter than the set the engine executes.

Mount references can be passed over connected Unix sockets within one engine.
Cross-engine transfer of those references is unsupported. In multithreaded
processes, IPC and cgroup namespace changes and file-table unsharing have
additional restrictions. The engine provides last-writer notifications for
existing epoll readers on private named FIFOs. Host-shared FIFOs, poll and
readers registered after the writer closed may still behave differently.

`make test-buildkit-native` starts a disposable dockless service and runs the CLI suite.
It boots a builder with `moby/buildkit:buildx-stable-1`, checks resource limits and
runs the [guest probes](../scripts/buildkit-native) on ARM64 and x86-64.
A two-platform build executes a binary for each target, loads the images, runs both
variants and verifies a cached local export after the builder restarts.
Separate instructions check cache reuse, fresh tmpfs contents and secret isolation.
A multi-layer build verifies that file edits, renames, deletions and replacement
directories survive the next instruction and image export and import.
