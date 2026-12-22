# dockless

**Run Linux containers on your Apple Silicon Mac with the Docker CLI and Compose.**
dockless starts on demand. There's no Linux kernel to boot or VM disk to manage.
Your containers see edits to mounted files as you make them on the Mac.

> [!IMPORTANT]
> Use dockless for local development with trusted images and Dockerfiles.
> It runs with your macOS account's permissions. [Security details](docs/architecture.md#security)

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

- **Ports** published with `-p 8080:80` are available at `127.0.0.1:8080`.
  Use `host.docker.internal` to reach the Mac from a container.
- **Arm64 images** run natively. Use `--platform linux/amd64` or
  `--platform linux/386` for [x86 images](docs/x86.md).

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

dockless lacks full privileged mode, cgroups, iptables and FUSE, and has only part of ptrace.
See [known limitations](docs/usage.md#known-limitations).

If a program behaves differently, run `dockless unsupported CONTAINER` before
removing the container. It lists requests that dockless approximated or rejected.

Please [report problems here first](https://github.com/tnayuki/dockless/issues).
Contact the program's maintainers only if the problem also occurs on Linux without dockless.

## Learn more

- [Using dockless](docs/usage.md) · [Building images](docs/builds.md) · [Storage and backups](docs/storage.md#the-home-directory)
- [Experimental GPU support](docs/gpu.md) · [Experimental audio support](docs/audio.md)
- [How it works](docs/architecture.md) · [Compatibility tests and benchmarks](BUILDING.md#compatibility-and-benchmarks)
- [Build from source](BUILDING.md) · [Use DocklessKit in a Swift app](docs/docklesskit.md)

## License

[MIT](LICENSE). See [NOTICE](NOTICE) and [third-party licenses](LICENSES).
