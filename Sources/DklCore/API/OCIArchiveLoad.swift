import Foundation

extension ImageLoad {
    private static let imageConfigTypes: Set<String> = ["application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json"]
    private static let imageManifestTypes: Set<String> = [OCIOutput.manifestType, "application/vnd.docker.distribution.manifest.v2+json"]
    private static let imageIndexTypes: Set<String> = [OCIOutput.indexType, "application/vnd.docker.distribution.manifest.list.v2+json"]
    private static let imageLayerTypes: Set<String> = [
        "application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.v1.tar+zstd",
        "application/vnd.oci.image.layer.nondistributable.v1.tar", "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd", "application/vnd.docker.image.rootfs.diff.tar",
        "application/vnd.docker.image.rootfs.diff.tar.gzip", "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
    ]

    private struct OCILayout: Decodable { let imageLayoutVersion: String }
    private struct Descriptor: Decodable {
        struct Platform: Decodable {
            let os: String
            let architecture: String
            let variant: String?
            var name: String { os + "/" + architecture + (variant.map { "/" + $0 } ?? "") }
        }
        let digest: String
        let mediaType: String
        let size: UInt64
        let platform: Platform?
        let annotations: [String: String]?
    }
    private struct Document: Decodable {
        let schemaVersion: Int
        let mediaType: String?
        let manifests: [Descriptor]?
        let config: Descriptor?
        let layers: [Descriptor]?
        let subject: Descriptor?
        let artifactType: String?
    }

    // Containerd's OCI archive wraps each named image or index in a layout
    // index, using the full io.containerd.image.name on the wrapper descriptor.
    // The ref.name annotation by itself can carry a Docker reference too.
    static func ociImages(_ members: [String: Member], selection: Set<String>?) throws -> [Image] {
        func document(_ member: Member) throws -> Document {
            guard member.size <= Registry.maxDoc else { throw Failure("oversized OCI archive document") }
            let decoded = try JSONDecoder().decode(Document.self, from: Data(contentsOf: member.file))
            guard decoded.schemaVersion == 2 else { throw Failure("unsupported OCI archive manifest version") }
            return decoded
        }
        func blob(_ descriptor: Descriptor, types: Set<String>, limit: UInt64) throws -> Member {
            guard types.contains(descriptor.mediaType), Store.validDigest(descriptor.digest), descriptor.size <= limit,
                let member = members["blobs/sha256/" + descriptor.digest.dropFirst(7)], UInt64(member.size) == descriptor.size,
                "sha256:" + member.digest == descriptor.digest
            else { throw Failure("missing or invalid OCI archive descriptor: " + descriptor.digest) }
            return member
        }
        guard let layout = members["oci-layout"], layout.size <= Registry.maxDoc,
            try JSONDecoder().decode(OCILayout.self, from: Data(contentsOf: layout.file)).imageLayoutVersion == "1.0.0",
            let index = members["index.json"]
        else { throw Failure("invalid OCI archive layout") }
        let top = try document(index)
        guard top.mediaType.map(imageIndexTypes.contains) ?? true, let roots = top.manifests, top.config == nil, top.layers == nil,
            !roots.isEmpty, roots.count <= 4096
        else { throw Failure("invalid OCI archive index") }
        let maxDoc = UInt64(Registry.maxDoc)
        var visits = 0
        var images = [Image]()
        var manifests = Set<String>()
        var subjects = Set<String>()

        func visit(_ entry: Descriptor, tags: [String], target: String, depth: Int, platform: String? = nil) throws {
            visits += 1
            guard visits <= 16384, depth <= 16 else { throw Failure("OCI archive index is too large or deeply nested") }
            let doc = try document(blob(entry, types: imageManifestTypes.union(imageIndexTypes), limit: maxDoc))
            guard doc.mediaType.map({ $0 == entry.mediaType }) ?? true else { throw Failure("OCI archive media type mismatch") }
            if imageIndexTypes.contains(entry.mediaType) {
                guard let children = doc.manifests, !children.isEmpty, children.count <= 4096, doc.config == nil, doc.layers == nil,
                    platform == nil || entry.platform == nil || entry.platform?.name == platform
                else { throw Failure("invalid nested OCI archive index") }
                for child in children {
                    try visit(child, tags: tags, target: target, depth: depth + 1, platform: entry.platform?.name ?? platform)
                }
                return
            }
            guard doc.manifests == nil, let config = doc.config, let layers = doc.layers, layers.count <= 4096 else {
                throw Failure("invalid OCI archive manifest")
            }
            // BuildKit places attestations on unknown/unknown descriptors with
            // an explicit subject. Verify their graph but never unpack their
            // in-toto JSON as a filesystem or mistake it for a runtime image.
            if entry.annotations?["vnd.docker.reference.type"] == "attestation-manifest" || doc.artifactType == "application/vnd.docker.attestation.manifest.v1+json" {
                guard entry.platform == nil || (entry.platform?.os == "unknown" && entry.platform?.architecture == "unknown"),
                    doc.artifactType == nil || doc.artifactType == "application/vnd.docker.attestation.manifest.v1+json",
                    let subject = entry.annotations?["vnd.docker.reference.digest"] ?? doc.subject?.digest, Store.validDigest(subject),
                    doc.subject == nil || doc.subject?.digest == subject
                else { throw Failure("invalid OCI attestation manifest") }
                if let subject = doc.subject { _ = try blob(subject, types: imageManifestTypes, limit: maxDoc) }
                _ = try blob(config, types: imageConfigTypes.union(["application/vnd.oci.empty.v1+json"]), limit: maxDoc)
                for layer in layers { _ = try blob(layer, types: ["application/vnd.in-toto+json"], limit: Registry.maxBlob) }
                subjects.insert(subject)
                return
            }
            guard doc.artifactType == nil, doc.subject == nil,
                platform == nil || entry.platform == nil || entry.platform?.name == platform
            else { throw Failure("unsupported OCI archive image platform or artifact") }
            let cfg = try blob(config, types: imageConfigTypes, limit: maxDoc)
            let payloads = try layers.map { try blob($0, types: imageLayerTypes, limit: Registry.maxBlob) }
            if let image = try checkedImage(cfg, layers: payloads, tags: tags, digest: target, platform: entry.platform?.name ?? platform, selection: selection) {
                images.append(image)
            }
            manifests.insert(entry.digest)
        }
        for entry in roots {
            let name = entry.annotations?["io.containerd.image.name"] ?? entry.annotations?["org.opencontainers.image.ref.name"]
            let tags = try name.map { [try tag($0)] } ?? []
            try visit(entry, tags: tags, target: entry.digest, depth: 0)
        }
        guard subjects.isSubset(of: manifests) else { throw Failure("OCI archive attestation has no image subject") }
        return images
    }
}
