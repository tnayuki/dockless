# BuildKit source signatures

Buildx 0.39's `--policy filename=...` evaluates Rego on the client. The daemon
participates through BuildKit's `PolicyVerifier.CheckPolicy` session protocol
and the gateway `ResolveSourceMeta` RPC. Dockless sends source metadata in the
same format as BuildKit 0.35. The Buildx policy engine performs cryptographic
verification, uses its own trust configuration and makes the ALLOW, DENY or
CONVERT decision. A policy which requires a verified signature must explicitly
require it. `Solve.policySession` names the session providing the verifier,
which may differ from `Solve.session`. Dockless resolves that session by ID;
registry credentials, source uploads and Git access continue to use the build
session. If the named verifier session is unavailable or disconnected, policy
resolution fails.

## Image attestations

For an OCI image index, Dockless supplies the index, the selected platform
manifest's digest, its attestation manifest and any signature manifest and
signature layers. The attestation manifest may be linked from the image index
or, for Docker Hardened Image indexes, discovered using OCI referrers. Signature
lookup follows the OCI referrers API, falling back to the corresponding digest
tag when the endpoint returns 404. Following BuildKit, one signature manifest
is selected, preferring Sigstore bundles over legacy cosign signatures. When
requested by the client, matching in-toto attestation layers are included.

A gateway config-only lookup (the source metadata request without an Image
message) can also use images already present in the local store. It need not
return a registry digest when one is unavailable. Explicit policy metadata
requests, attestation requests, forced pulls and maximum provenance capture
still require the verified registry resolution.

All descriptor bytes are checked against SHA-256 and declared sizes before
being sent. The index is fetched by the exact digest already resolved for the
build. The selected platform must be unambiguous. The returned config and image
ID are from the same resolution used by solve. No local image tag is modified
by the metadata request. Registry requests reuse the build session's
repository-scoped credentials; pagination must stay on the registry origin and
repository path. Responses and the total chain have bounded sizes.

This supports the attestation-chain formats verified by Buildx's upstream
policy helper. Images without a chain or signature can be evaluated as unsigned.
An unavailable or corrupt requested object, ambiguous platform, invalid
referrers response or unsupported metadata request fails the operation. The
availability of valid signatures and trust roots depends on the client and the
registry. Dockless does not introduce a second signature format or trust store.

## Git and HTTP sources

For a Git source, Dockless can provide the exact fetched commit and, for an
annotated tag, the raw tag object. Git object IDs are checked using Git's object
header and object hash algorithm. Metadata lookup prepares the Git repository
without checking out its tree or fetching submodules. A subsequent checkout
reuses that preparation or checks both the fetched object and commit IDs against
the build-scoped records before checking out the tree. Buildx verifies the
object's SSH or OpenPGP signature using the policy's configured public key.

For HTTP sources, Dockless supplies the downloaded content's SHA-256 checksum.
If requested, it additionally streams that same cached file through SHA-256,
SHA-384 or SHA-512 followed by the supplied binary suffix (up to 4096 bytes),
which is required for Buildx's detached OpenPGP verification. The HTTP source
used by the solver comes from the same cached download. The detached signature
and public key remain with Buildx. For HTTP payloads checked by an artifact
attestation policy, Buildx also uses the supplied SHA-256 checksum.

These capabilities apply to source policy metadata during builds and to the
gateway metadata requests used by Buildx policy evaluation. The source policy
check must complete successfully before the source can supply a build result.

## Regression coverage

`Tests/DklCoreTests/PolicyMetadataTests.swift` exercises OCI
chain selection, digest and platform validation, successive metadata replies,
Git raw object IDs and the HTTP checksum algorithms. The loopback Buildx
integration in `scripts/buildx_policy.py` allows a real image based on config
metadata, rejects an unsigned image and corrupt attestation content, exercises
the gateway metadata API and checks downloaded HTTP bytes and Git commit/tag
objects through real Rego policy callbacks. It verifies a deterministic
annotated tag with Buildx's SSH verifier and a fixture public key. No
private signing material or machine trust configuration is needed.

## References

- [BuildKit v0.35.2 policy session protocol](https://github.com/moby/buildkit/blob/v0.35.2/sourcepolicy/policysession/policysession.proto)
- [BuildKit v0.35.2 gateway metadata protocol](https://github.com/moby/buildkit/blob/v0.35.2/frontend/gateway/pb/gateway.proto)
- [Buildx v0.39.0 image signature verifier](https://github.com/docker/buildx/blob/v0.39.0/policy/signatures.go)
- [Buildx v0.39.0 policy verification functions](https://github.com/docker/buildx/blob/v0.39.0/policy/funcs.go)
