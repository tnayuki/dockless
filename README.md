# dockless

**Run Linux containers on your Apple Silicon Mac without a Linux kernel.**
dockless answers Linux system calls itself, using macOS. The Docker CLI and Compose
work as usual, with no guest OS to boot and no VM disk to manage.

![Terminal sessions with dockless: an Alpine container that starts and exits in 0.24 seconds, an x86-64 image, and vkcube drawn by the Mac's GPU](docs/images/demo.gif)

- **Leaves nothing running.** The server starts on demand and exits after 10 idle seconds.
  A container's memory goes back to the Mac when it exits.
- **Stays small.** `docker compose up -d` started nginx, Redis and Alpine containers in 0.16
  seconds. Together with the server they used 112 MB of memory.
- **Has nothing to boot.** `docker run --rm alpine true` took 0.09 seconds from start to exit.
- **Uses your files directly.** Containers see edits to mounted files as you make them.
- **Runs x86 images** through [FEXCore](docs/x86.md), and can use the Mac's
  [GPU](docs/gpu.md) (experimental).
- **Is tested against Linux.** dockless 0.6.1 passes over 96% of the Linux Test Project
  system call tests that pass on Linux. See the [latest report](https://github.com/tnayuki/dockless/issues/14).

Times are medians with dockless 0.6.1 on a MacBook Air (M4), with the images already pulled.
The recording above is of 0.4.0.

> [!IMPORTANT]
> Use dockless for local development with trusted images and Dockerfiles.
> It runs with your macOS account's permissions. [Security details](docs/architecture.md#security)

## How it differs

| | What runs your containers |
|---|---|
| Docker Desktop, OrbStack, Colima | A Linux kernel in a VM that containers share |
| Apple's `container` | A Linux kernel in a small VM for each container |
| dockless | No Linux kernel. Each container's VM holds only its programs, and a macOS process handles their system calls |

The idea isn't new. [Noah](https://github.com/linux-noah/noah) ran Linux programs on Intel
Macs this way, in a VM without a Linux kernel. WSL 1 and gVisor also implement Linux system
calls themselves, on Windows and Linux. See [related work](docs/architecture.md#related-work).

Choose one of the others if you need Kubernetes, full privileged mode, iptables or FUSE,
or if you run images you don't trust.

## Install

You need macOS 26 or later and an APFS volume for `~/.dockless`.
Homebrew installs the Docker CLI and Compose with dockless.

```sh
brew install --cask tnayuki/dockless/dockless
dockless service install
docker context create dockless --docker host=unix://$HOME/.dockless/docker.sock
docker context use dockless
docker run --rm alpine:3.22 uname -m
```

The last command should print `aarch64`. The server exits when idle,
leaving running containers alone.

## Use

```sh
docker run --rm -it -v "$PWD:/app" -w /app alpine:3.22 sh
docker compose up -d  # in a project with a compose.yaml
```

- **Ports** published with `-p 8080:80` are available at `127.0.0.1:8080`. Use `-p 0.0.0.0:8080:80` to reach them from other machines.
  Use `host.docker.internal` to reach the Mac from a container.
- **Arm64 images** run natively. Use `--platform linux/amd64` or
  `--platform linux/386` for [x86 images](docs/x86.md).
- **Windows images** (experimental) run with `--platform windows/amd64`, with no
  Windows installation: their x64 user mode is translated and its NT system calls
  answered by the engine. See [docs/windows.md](docs/windows.md).

### Building images

dockless uses Buildx with the default `docker` driver.
The `docker-container` driver is unsupported. Install the plugin if needed,
then build from a directory with a Dockerfile.

```sh
brew install docker-buildx
docker build -t app .
```

If Docker can't find Compose or Buildx, [configure the plugin directory](docs/usage.md#docker-plugins).
See [BuildKit support](docs/builds.md) for multi-platform builds, caching and limits.

### From other tools and libraries

Dev Containers, Testcontainers, IDEs and Docker SDKs can use dockless too.
Select the `dockless` context in tools that support it. For clients that read
`DOCKER_HOST`, set it before starting the client.

```sh
export DOCKER_HOST=unix://$HOME/.dockless/docker.sock
```

With `dockless service install`, the first connection starts the server.
You can also [run it manually](docs/usage.md#connecting-clients) with `dockless serve`.

## Compatibility

dockless lacks full privileged mode, resource limits (cgroups), iptables and FUSE.
`strace` and `gdb` work, though ptrace is not complete.
See [known limitations](docs/usage.md#known-limitations).

If a program behaves differently, run `dockless unsupported CONTAINER` before
removing the container. It lists requests that dockless approximated or rejected.

Please [report problems here first](https://github.com/tnayuki/dockless/issues).
Contact the program's maintainers only if the problem also occurs on Linux without dockless.

## Learn more

- [Using dockless](docs/usage.md) · [Building images](docs/builds.md) · [Storage and backups](docs/storage.md#the-home-directory)
- [Experimental GPU support](docs/gpu.md) · [Experimental audio support](docs/audio.md) · [Experimental Windows containers](docs/windows.md)
- [How it works](docs/architecture.md) · [Compatibility tests and benchmarks](BUILDING.md#compatibility-and-benchmarks)
- [Build from source](BUILDING.md) · [Use DocklessKit in a Swift app](docs/docklesskit.md)

## License

[MIT](LICENSE). See [NOTICE](NOTICE) and [third-party licenses](LICENSES).

Images keep their own licenses, which dockless does not change. Windows container images are
Microsoft's: their license terms tie their use to a licensed Windows host, and dockless runs them
on its own engine without one. dockless includes no Windows files and neither activates nor
licenses Windows; whether your use of an image is covered by its terms is yours to check.
