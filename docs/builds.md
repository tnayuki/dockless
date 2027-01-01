# Building images

Use Docker's [Buildx plugin](usage.md#docker-plugins) with the `dockless` context and its
default `docker` driver. The [remote driver](buildkit-remote.md) can also connect
directly to the same worker over a private Unix socket. Both drivers use the
embedded BuildKit implementation described below. The experimental
[`docker-container` driver](buildkit-native.md) runs the BuildKit image selected by
Buildx in the regular engine. Its features and cache belong to that daemon.

If you disabled BuildKit or Bake for an earlier version of dockless, run
`unset DOCKER_BUILDKIT COMPOSE_BAKE` and remove those settings from your shell configuration.

```sh
docker build -t app .
docker buildx build --platform linux/arm64,linux/amd64,linux/386 -t app .
docker buildx bake
docker compose build
```

Builds default to `linux/arm64`. On the first build, dockless pulls a digest-pinned
version of Docker's official `docker/dockerfile:1` frontend. It runs on arm64 and
translates the Dockerfile into a BuildKit LLB graph. An explicit `# syntax=IMAGE[:TAG][@sha256:DIGEST]`
or `gateway.v0` frontend source can select another compatible arm64 image. The stable
`docker/dockerfile:1` alias continues to use the built-in pin. The frontend image is
selected once per build and runs as an isolated guest with its private BuildKit connection.
Use trusted frontend images because they can direct build operations on the supplied inputs.
The solver builds each platform
separately and updates the local tag once all platforms succeed. [FEXCore](x86.md)
runs amd64 and 386 commands.

The default driver connects over `POST /grpc` and `POST /session`. Since dockless 0.5.0, use
`docker build` or `docker buildx build` in place of `dockless build` and the
classic `POST /build` endpoint. `POST /build/prune` remains available.

## Dockerfiles

You can use local and named contexts, multi-stage builds, build arguments, cache mounts,
file secrets, extra hosts and `--ulimit`.
`COPY` supports wildcards, `--chown`, `--chmod`, `--exclude` and `--parents`. Named owners
are resolved from the build stage's user and group files.
`COPY --from` reads selected entries from the [source layer index](storage.md#containers-and-build-stages).
`COPY` resolves symbolic links as BuildKit does. It follows links in the source and destination
paths within each root, so an absolute target starts at that root. It also follows a source path
that is itself a link, while links inside a copied directory stay links.

Predefined proxy arguments such as `HTTP_PROXY` and `NO_PROXY` are passed to `RUN` in
both upper and lower case. Changing these arguments alone preserves the build cache.

Buildx `--shm-size` and Dockerfile `RUN --mount=type=tmpfs,target=/work,size=64m`
use a temporary host directory for each `RUN`. The limit counts the logical sizes of named
regular files across the mount. Deleted files still open and sparse files can therefore
differ from Linux tmpfs accounting. The host filesystem may store data on disk.

## Build contexts and SSH

Git contexts use the Mac's `/usr/bin/git`. Tags, branches and subdirectories work.
HTTPS contexts can use session authentication. SSH contexts require a client-provided
agent and known host keys. Smart HTTP repository discovery follows up to five
same-origin redirects. Recursive submodules use HTTPS and the commits pinned by
the parent repository. To authenticate submodules on the same host as the HTTPS
parent, scope the secret to its host (including the port when specified).

```sh
docker buildx build --secret id=GIT_AUTH_TOKEN.git.example.org,env=GIT_TOKEN https://git.example.org/team/app.git
```

`GIT_AUTH_HEADER.<host>` supplies an Authorization value directly. Unscoped secrets
are used only for the parent repository. Submodules on other hosts must be public.

Use `docker buildx build --ssh default .` with `RUN --mount=type=ssh,required=true …`
to expose an SSH agent for one step. Only forward an agent to a build you trust.
The socket and its connections close at the end of the step. No host key files are copied
into the image.

For OCI layout contexts, use `--build-context base=oci-layout://layout@sha256:…`
with a manifest or image index digest. Buildx serves the blobs over the build session.

## Checks and source policies

Use `docker buildx build --check .` or `--call=outline` for Dockerfile checks and inspection.
Buildx can evaluate source policies over the session, including HTTP sources and
registry image configuration. To apply an inline BuildKit policy file, set
`EXPERIMENTAL_BUILDKIT_SOURCE_POLICY=policy.json` for the Buildx command.
The worker evaluates `ALLOW`, `DENY` and `CONVERT` rules with exact, wildcard or
regular expression selectors and attribute constraints. Converted sources are
checked again. Supported changes include image references, HTTP(S) downloads
without an HTTPS downgrade, and Git checksums. Local input rewrites are unsupported.

For Buildx Rego policies, the worker supplies [source signature metadata](buildkit-signatures.md)
for image attestations, raw Git objects and HTTP digests. Buildx verifies these
using the client's trust configuration. The [exec network proxy](buildkit-network.md)
mediates HTTP and HTTPS when a policy requests `exec.proxy`. Each request, including
a redirect target, needs authorization. `RUN --network=none` stays offline.

## Exporting files and images

To export the final filesystem to the client,
use `docker buildx build -o type=local,dest=out .` or
`docker buildx build -o type=tar,dest=out.tar .`. The tar contains the files of the final stage.
Multi-platform outputs have one directory per target, such as `linux_arm64/`, `linux_amd64/` and `linux_386/`.
For a shared output tree, use `-o type=local,platform-split=false,dest=out` or
`-o type=tar,platform-split=false,dest=out.tar`. Directories can overlap.
Name files per architecture (for example with `ARG TARGETARCH`) because conflicting
file paths fail the export before any files are sent.

Use `docker buildx build -o type=oci,dest=image.tar .` for an OCI image archive or
`docker buildx build --push -t localhost:5000/app:dev .` to publish an image.
Use `-o type=oci,tar=false,dest=layout` for an OCI layout directory.
For a single-platform Docker image archive, use
`docker buildx build -t app:dev -o type=docker,dest=image.tar .`.
The tag goes into the archive. Use [`--load`](buildkit-multiload.md) to import
one or several platforms directly into dockless, for example
`docker buildx build --platform linux/arm64,linux/amd64 --load -t app:dev .`.
Inspect individual variants with `docker image inspect --platform linux/amd64 app:dev`.
The default driver also stores all requested platforms locally without `--load`.
Image exports preserve layer boundaries and diff IDs for newly pulled and built layers.
A base stored before tar metadata was recorded may be combined into a single layer.
Recompression can change registry blob digests. See [storage](storage.md).

Buildx can supply Basic credentials or fetch a Bearer token through the build
session for registry pulls and pushes. Use `--pull` to resolve base images from
the registry even when a tag is available locally. Token endpoints must share
the registry origin, with an exception for Docker Hub's authentication service.
For a separate trusted token service, set
`DOCKLESS_REGISTRY_TOKEN_ORIGINS=registry.example=https://tokens.example` on
the dockless server. Use comma-separated registry and HTTPS origin pairs.
Only list services trusted to receive that registry's credentials.
Uploads use HTTP on loopback and HTTPS elsewhere. They follow up to five
same-origin HTTP 307 or 308 redirects, preserving the method and request body.

## Image times

As with Docker Engine, a built image records when it was built. The config's `created`
and each history entry's time come from the build, and `docker image ls`,
`docker image inspect` and `docker image history` show them. Each layer keeps the time
it was made: a step served from the local build cache keeps its cached layer's time, so a
rebuild served entirely from the cache produces the same image with the same time.
`--no-cache` or a changed step gives the steps it reruns new times. A layer restored from
a registry, local or inline cache keeps the time the cache records for it, and an exported
cache records each layer's time, as BuildKit's does.
A step that changes no files adds an empty layer, as BuildKit does. A build that only changes metadata,
such as `ENV` or `LABEL`, takes the base image's last history time, as BuildKit does.
A raw LLB build, with no frontend, gets BuildKit's default image config with a history
entry for each layer.

A local source takes only the paths the frontend lists for it (a Dockerfile's `COPY` and
`ADD` sources), and a `COPY` step's cache key is the content of what it copies. A change
elsewhere in the context, or to another copied file, keeps the step in the cache.
`COPY` keeps the modification times the client sends for the context's files, to the second
(a layer's tar headers carry whole seconds).

Set `SOURCE_DATE_EPOCH` with `--build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)`,
or `source-date-epoch` on an image output, to clamp the image time and the times of new
history entries. History entries from the base image keep their times. With
`rewrite-timestamp=true` on the output, the files in the build's own layers that are newer
than the epoch get it as their time. The base image's layers are left as they are,
and an unchanged build gives the same image again. Each output uses its own
`source-date-epoch` if it sets one; an empty value turns off the epoch the Dockerfile set.

## Provenance and software bills of materials

Registry pushes and OCI archives support `--annotation` on the index, manifests and
per-platform manifest descriptors. Buildx requests minimal provenance by default.
The exporter attaches an unsigned in-toto statement to each platform manifest.
Use `--provenance=false` to omit these statements or
`BUILDX_NO_DEFAULT_OCI_ARTIFACT=true` for the older attestation manifest format.
The local image store retains the image filesystem and configuration only.

Use `--provenance=mode=max` with a registry or OCI exporter to include SLSA v1
provenance for a Dockerfile build. The statement includes the LLB operations,
build arguments, labels, source URLs, resolved materials and secret or SSH IDs.
Treat it as public when pushing. Keep credentials out of build arguments,
Dockerfile commands and URLs. Pass secret values through `--secret`.
Build history continues to store minimal provenance.
Max mode requires registry-resolvable base images.

Use `--sbom=true` with a registry or OCI output to scan the final filesystem
of each image with `docker/buildkit-syft-scanner:stable-1`. To select a different
BuildKit-compatible scanner, pass `--sbom=generator=IMAGE`. The scanner runs
in a Linux guest with read-only copies of the filesystems selected by the
built-in Dockerfile frontend. Only use a scanner you trust with those contents.
The exporter attaches SPDX statements to the image alongside any provenance.
Declare `ARG BUILDKIT_SBOM_SCAN_CONTEXT=true` or `ARG BUILDKIT_SBOM_SCAN_STAGE=true`
in the Dockerfile (and override with the corresponding `--build-arg` options)
to include the build context or reachable build stages selected by BuildKit.
The scan uses the filtered context and committed stage snapshots. Secret, SSH
and cache mounts are outside those snapshots. Extra targets require a scanner
that emits `sbom.spdx.json` and one `sbom-<name>.spdx.json` for each selected extra.
Custom Dockerfile syntax frontends and contexts requiring an unevaluated build
step for an extra scan are unsupported.

## Sharing the build cache

Use `--cache-to=type=inline` or `--build-arg BUILDKIT_INLINE_CACHE=1` to embed cache
records in the image config. Inline cache covers only layers in the final image.
To reuse it on another dockless worker, push the image and import its registry tag.

```sh
docker buildx build --cache-to=type=inline --push -t localhost:5000/app:latest .
docker buildx build --cache-from=type=registry,ref=localhost:5000/app:latest .
```

For a separate cache, use a local directory outside the context or an OCI registry tag.

```sh
docker buildx build --cache-to=type=local,dest=../app-cache .
docker buildx build --cache-from=type=local,src=../app-cache .
docker buildx build --cache-to=type=registry,ref=localhost:5000/app:cache,mode=max .
docker buildx build --cache-from=type=registry,ref=localhost:5000/app:cache .
```

The cache uses gzip layers and the BuildKit cache configuration format with dockless
operation keys. Reuse is tested between dockless workers. Import only trusted caches.
The default mode exports layers in the final image. For separate caches, `mode=max`
also publishes intermediate steps, which can include files omitted from the final image.
Cache mounts are excluded.
Re-pull older base images missing tar metadata before exporting. Registry cache imports
can use the Buildx session for authentication. If a cache index is unavailable, for
example on the first build, Buildx shows a warning and the build continues.

## Inspecting and pruning the cache

`docker buildx du` counts stored layer data and tar metadata once per diff ID, and
allocated space in cache mounts. It reports dependencies, last access, use counts and
active references. Layer timestamps are independent of cache access times. Existing
cache entries without access records use their snapshot modification times.
Step descriptions can include Dockerfile commands. Pass credentials through
secret mounts to keep values out of commands and cache descriptions.

`docker buildx prune -f` keeps snapshots shared with stored images or containers and
cache entries in use by builds. Add `--all` to remove eligible shared lookup keys.
Images and containers keep their layers. Cache mounts in use by even one shared
user remain available. Deleting a snapshot cannot release data still referenced
by another snapshot.

Both commands support filters for `id`, `parents`, `description`, `type`, `inuse`,
`mutable`, `immutable`, `shared` and `private`, for example `--filter type=exec.cachemount`.
The persisted record types are `regular` (layers) and `exec.cachemount` (cache mounts).
Use `docker buildx prune --filter until=24h -f` for cache last used more than 24
hours ago, or the storage limits `--reserved-space`, `--max-used-space` and
`--min-free-space` to reclaim older eligible records first. Reclamation depends on
retained snapshots and references, so a storage target may not be reachable.
Buildx v0.39.0 sends an age limit for `prune` only. Its `du` command omits the
`until` duration from the DiskUsage request.

## History and logs

Use `docker buildx history ls`, `inspect`, `export` and `rm` to manage build records.
History includes naming fields, timing, status, step counts and output digests.
For successful image builds, Buildx can read an unsigned SLSA v0.2 predicate per platform
with `--metadata-file`. It records the frontend, platform and build times. The materials list
and build arguments are omitted. Traces are unavailable.

To retain progress and console output, start the server with
`DOCKLESS_BUILDKIT_HISTORY_LOGS=1`. Then use `docker buildx history logs BUILD_REF`
to replay a completed build. The server stores up to 4 MiB of complete status
messages per build. Removing a history record also removes its saved log.
Recording is off by default because commands and console output can contain
sensitive data. Treat exported build records with the same care.

Use `--progress=plain` to see Dockerfile loading, named LLB operations, stdout and stderr
from RUN commands, and export progress. A stalled client can lose log output once the
pending log buffer reaches 4 MiB.
