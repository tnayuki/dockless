import Foundation
import SwiftProtobuf

extension BuildSources {
    // The same lookup serves Buildx's session callbacks and the gateway's
    // ResolveSourceMeta API used to evaluate dependent provenance materials.
    func policyMeta(
        _ request: Bk_PolicyMetaRequest, arch defaultArch: String, session: BuildStream?, checkedImage: String? = nil,
        allowLocalConfig: Bool = false, capture: Bool = false
    ) throws -> Bk_PolicySource {
        guard request.hasSource, request.unknownFields.data.isEmpty, request.platform.unknownFields.data.isEmpty,
            request.source.unknownFields.data.isEmpty, request.image.unknownFields.data.isEmpty,
            request.git.unknownFields.data.isEmpty, request.http.unknownFields.data.isEmpty,
            ["", "default", "pull", "local"].contains(request.resolveMode)
        else { throw Failure("unsupported source metadata request") }
        let arch = request.platform.arch.isEmpty ? defaultArch : request.platform.arch
        let os = request.platform.os.isEmpty ? "linux" : request.platform.os
        let variant = request.platform.variant
        let platform = os + "/" + arch + (variant.isEmpty ? "" : "/" + variant)
        guard Registry.arch(platform: platform) == arch, request.platform.osVersion.isEmpty, request.platform.osFeatures.isEmpty else {
            throw Failure("unsupported source metadata platform")
        }
        let op = try SourceRules.apply(request.policies.map(SourceRules.init), to: request.source)
        var response = try Bk_PolicySource.with { $0.op = try op.serializedData() }
        if op.identifier.hasPrefix("docker-image://"), !request.hasHTTP, !request.hasGit {
            let ref = String(op.identifier.dropFirst("docker-image://".count))
            try RegistrySessionAuth.validateReference(ref)
            // ResolveImageConfigViaSourceMetadata omits the Image message.
            // Legacy config lookups can use local tags, including builds
            // loaded without any registry manifest digest. Explicit metadata
            // requests and session policy checks still require registry data.
            let configOnly = allowLocalConfig && !request.hasImage && op.attrs["image.checksum"] == nil
            if configOnly {
                let mode = request.resolveMode.isEmpty ? op.attrs["image.resolvemode"] ?? "" : request.resolveMode
                let dir = try imageDirectory(ref, arch: arch, mode: mode, session: session, checked: checkedImage)
                if capture {
                    let resolved = try policyImage(ref, arch: arch, session: session)
                    guard resolved.dir == dir else { throw Failure("local image differs from registry material") }
                }
                response.image.config = try Self.policyConfig(dir: dir, id: (dir as NSString).lastPathComponent)
            } else {
                let resolved = try policyImage(ref, arch: arch, session: session)
                guard checkedImage == nil || checkedImage == resolved.id else { throw Failure("policy image changed during verification") }
                if let checksum = op.attrs["image.checksum"], checksum != resolved.digest { throw Failure("source image digest mismatch") }
                var image = Bk_PolicyImage.with { $0.digest = resolved.digest }
                if !request.image.noConfig {
                    image.config = try Self.policyConfig(dir: resolved.dir, id: resolved.id)
                }
                if request.image.attestationChain || !request.image.resolveAttestations.isEmpty {
                    if let chain = try PolicyAttestations.fetch(
                        ref: ref, digest: resolved.digest, manifest: resolved.manifest, arch: arch, predicates: request.image.resolveAttestations, session: session)
                    {
                        image.attestationChain = chain
                    }
                }
                response.image = image
            }
        } else if op.identifier.hasPrefix("oci-layout://"), allowLocalConfig, !request.hasImage, !request.hasHTTP, !request.hasGit, let session {
            // The newer gateway client sends existing OCI config lookups on
            // this RPC too. Keep the client's content store as their source.
            guard op.attrs.keys.allSatisfy({ ["oci.session", "oci.store"].contains($0) }), let store = op.attrs["oci.store"] else {
                throw Failure("invalid OCI layout attributes")
            }
            let ref = String(op.identifier.dropFirst("oci-layout://".count))
            let image = try OCIInput.load(ref, store: store, platform: arch, session: session)
            response.image = Bk_PolicyImage.with {
                $0.digest = image.digest
                $0.config = image.config
            }
        } else if op.identifier.hasPrefix("git://"), !request.hasHTTP, !request.hasImage, let session {
            response.git = try policyGit(op, request: request.git, session: session)
        } else if op.identifier.hasPrefix("http://") || op.identifier.hasPrefix("https://"), !request.hasGit, !request.hasImage {
            response.http = try policyHTTP(op, request: request.http, session: session)
        } else if op.identifier.hasPrefix("local://"), !request.hasImage, !request.hasGit, !request.hasHTTP {
            // There is no remote metadata for a local session source.
        } else {
            throw Failure("unsupported source metadata request")
        }
        return response
    }

    private static func policyConfig(dir: String, id: String) throws -> Data {
        let config = try Data(contentsOf: URL(fileURLWithPath: dir + "/config.json"))
        guard config.count <= Registry.maxDoc, Store.sha256(config) == id else { throw Failure("invalid policy image config") }
        return config
    }
}

extension Bk_PolicySource {
    // Policies can ask for more metadata in successive rounds. A new request
    // must not discard bytes already checked or silently change their identity.
    func adding(_ next: Self) throws -> Self {
        guard try Bk_SourceOp(serializedBytes: op) == Bk_SourceOp(serializedBytes: next.op) else { throw Failure("source metadata changed identifier") }
        var result = next
        if hasImage, next.hasImage {
            guard image.digest == next.image.digest, image.config.isEmpty || next.image.config.isEmpty || image.config == next.image.config else {
                throw Failure("policy image changed during verification")
            }
            if next.image.config.isEmpty { result.image.config = image.config }
            if image.hasAttestationChain {
                if next.image.hasAttestationChain {
                    var chain = next.image.attestationChain
                    let old = image.attestationChain
                    guard old.root == chain.root, old.imageManifest == chain.imageManifest, old.attestationManifest == chain.attestationManifest,
                        old.signatureManifests == chain.signatureManifests
                    else { throw Failure("policy attestation chain changed during verification") }
                    for (digest, blob) in old.blobs {
                        guard chain.blobs[digest] == nil || chain.blobs[digest] == blob else { throw Failure("inconsistent OCI attestation blob") }
                        chain.blobs[digest] = blob
                    }
                    guard chain.blobs.count <= 4096, chain.blobs.values.reduce(0, { $0 + $1.data.count }) <= PolicyAttestations.maxChainBytes else {
                        throw Failure("OCI attestation chain too large")
                    }
                    result.image.attestationChain = chain
                } else {
                    result.image.attestationChain = image.attestationChain
                }
            }
        } else if hasGit, next.hasGit {
            guard git.checksum == next.git.checksum, git.commitChecksum == next.git.commitChecksum, git.ref == next.git.ref else {
                throw Failure("policy Git source changed during verification")
            }
            if next.git.commitObject.isEmpty { result.git.commitObject = git.commitObject }
            if next.git.tagObject.isEmpty { result.git.tagObject = git.tagObject }
        } else if hasHTTP, next.hasHTTP {
            guard http.checksum == next.http.checksum else { throw Failure("policy HTTP source changed during verification") }
            if http.hasChecksumResponse, !next.http.hasChecksumResponse { result.http.checksumResponse = http.checksumResponse }
        }
        return result
    }
}
