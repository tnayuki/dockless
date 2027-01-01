# Buildx remote driver

With the `remote` driver, Buildx can connect directly to dockless's embedded
BuildKit service over a second local Unix socket. It uses the same builder,
worker, image store, build history and cache as the built-in `docker` driver.

## Start a foreground server

First stop any existing dockless server for the same store. If you have
installed the launchd service, `dockless service uninstall` stops that service
and prevents launchd from starting another instance. The container monitors
remain independent of the server.

```sh
mkdir -p -m 700 ~/.dockless-buildkit
dockless serve --buildkit-socket "$HOME/.dockless-buildkit/buildkit.sock"
```

The directory must already exist, be owned by your account and accessible only
by your account. Choose a short absolute socket path (Unix socket paths are
limited to 103 bytes). The socket has mode `0600`, and dockless also checks each
client's Unix peer credentials. It listens for unencrypted HTTP/2 gRPC over that
socket. The default Docker Engine socket is still available at
`~/.dockless/docker.sock`.

In another terminal, with the dockless Docker context selected or Docker's host
set to dockless, create and inspect the builder.

```sh
export DOCKER_HOST=unix://$HOME/.dockless/docker.sock
docker buildx create --name dockless-remote --driver remote \
  "unix://$HOME/.dockless-buildkit/buildkit.sock"
docker buildx inspect --bootstrap dockless-remote
docker buildx build --builder dockless-remote --load -t app:dev .
docker buildx du --builder dockless-remote
```

Use [`--load`](buildkit-multiload.md) for a single or multi-platform image,
`--push` to publish an image, or `--output type=local,dest=out` for a local
filesystem output. Buildx streams the archive to the target Docker Engine.
Dockless accepts uncompressed Docker and OCI archives over `/images/load`.
It stages each archive to disk, validates the manifests,
blob digests and layer diff IDs, and then publishes the image tags in its local
store. The maximum HTTP archive body size is 8 GiB. Direct `docker load` also
accepts plain Docker archives using OCI blob paths or legacy digest-named
config and layer paths. Build stages, supported outputs and limitations are
described in [Building images](builds.md).

Remove the local Buildx builder definition with `docker buildx rm dockless-remote`.
Stop the foreground server when you are finished. An owned, stale socket with
no listener is reclaimed on restart. The `--idle` timeout also accounts for
connections to the BuildKit socket. The extra socket is only enabled when
explicitly requested on a foreground server.

## Driver compatibility

The remote builder uses the configuration and cache of the running dockless server.
For a dedicated daemon and a separate cache, see the experimental
[`docker-container` driver](buildkit-native.md).
