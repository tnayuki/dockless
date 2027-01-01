# Loading multi-platform images

The default Docker driver stores every built platform under the requested name.
The remote BuildKit driver can load those platforms into the Docker API it is
connected to, without pushing to a registry:

```sh
docker buildx create --driver remote --name dockless-remote unix:///path/to/buildkit.sock
docker buildx build --builder dockless-remote --platform linux/arm64,linux/amd64 --load -t app:dev .
docker image inspect --platform linux/arm64 app:dev
docker image inspect --platform linux/amd64 app:dev
```

The `docker` exporter still supports a single-platform Docker archive when it
has an explicit archive destination. Buildx 0.39's remote driver uses the OCI
exporter instead when loading into an engine with an OCI importer. The default
Docker driver loads directly through its `moby` exporter. There is no separate API
feature bit for that capability in Buildx 0.39; the `HasOCIImporter` probe in its
`util/dockerutil/features.go` checks for the `DriverStatus` pair
`driver-type`, `io.containerd.snapshotter.v1` in `/info`. Dockless exposes this
specific compatibility signal because its `/images/load` API accepts OCI
archives and loads every supported platform. The storage driver itself is
`dockless`.

The OCI exporter writes the layout index according to containerd's archive
format. A named outer descriptor carries `io.containerd.image.name` (the full
image reference) and `org.opencontainers.image.ref.name` (the tag). Each
descriptor points to the image manifest or multi-platform index by its digest.
Multiple names have separate outer descriptors pointing to the same content.

The loader accepts uncompressed Docker and OCI tar archives (including
content-length and chunked HTTP uploads, up to 8 GiB). It stages archive
members by generated local paths, checks every blob's SHA-256 digest and
validates the OCI descriptor sizes, media types, layout metadata, nested
indexes, platform/config agreement and the imported layers' diff IDs. It rejects conflicting
platform entries for the same tag and incomplete or corrupt descriptors. A
full load also rejects unsupported platforms. OCI names are taken from the
outer index descriptors' full image-name annotation, or the OCI reference-name
annotation when the former is absent. A loaded reference names all its images
and records the imported manifest/index digest for each platform. With no
name, each runnable image is retained by its config ID. The native arm64 image
is preferred for a reference that also names an amd64 or 386 image.

The loader recognizes BuildKit's attestation manifests and checks their
content descriptors and association to an image manifest in the archive.
The local image store retains the runnable images and their reference digests;
it does not retain or expose the attestation documents or arbitrary OCI
artifacts. Use an OCI archive or registry output to keep those artifacts.
`docker load --platform linux/arm64 -i app.tar` imports only that runnable
platform (multiple platforms can be selected). Every requested platform must
be present. Unselected images are not unpacked, and existing unselected
platforms of a named reference are kept. The archive loader accepts compressed
image layers (gzip and zstd) within a plain tar archive; compressed outer tar
archives are unsupported.
