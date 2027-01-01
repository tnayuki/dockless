import Foundation
import SwiftProtobuf

// Buildx verifies the signatures. The daemon provides the same OCI chain and
// content bytes as BuildKit's ResolveSourceMeta. The root is the already
// resolved image digest, so a moving tag cannot substitute another image.
struct PolicyAttestations {
    static let indexType = "application/vnd.oci.image.index.v1+json"
    static let manifestType = "application/vnd.oci.image.manifest.v1+json"
    static let dockerManifestType = "application/vnd.docker.distribution.manifest.v2+json"
    static let bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
    static let cosignType = "application/vnd.dev.cosign.artifact.sig.v1+json"
    static let provenanceTypes = ["https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"]
    static let inTotoType = "application/vnd.in-toto+json"
    static let predicateKey = "in-toto.io/predicate-type"
    static let maxChainBytes = 32 << 20

    struct Platform: Decodable {
        var os: String?
        var architecture: String?
        var variant: String?
    }

    struct Descriptor: Decodable {
        var mediaType: String
        var digest: String
        var size: Int64
        var annotations: [String: String]?
        var artifactType: String?
        var platform: Platform?

        init(mediaType: String, digest: String, size: Int64) {
            self.mediaType = mediaType
            self.digest = digest
            self.size = size
        }

        func verify(_ data: Data) throws {
            guard Store.validDigest(digest), size == data.count, size <= Registry.maxDoc, "sha256:" + Store.sha256(data) == digest else {
                throw Failure("invalid OCI attestation content digest or size")
            }
        }
    }

    struct Document: Decodable {
        var mediaType: String?
        var schemaVersion: Int
        var manifests: [Descriptor]?
        var layers: [Descriptor]?
        var annotations: [String: String]?
    }

    struct RegistryReader {
        let client: Registry.Client
        let base: String

        func fetch(_ descriptor: Descriptor) throws -> Data {
            guard Store.validDigest(descriptor.digest), (0...Int64(Registry.maxDoc)).contains(descriptor.size) else {
                throw Failure("invalid OCI attestation descriptor")
            }
            let manifest = [manifestType, dockerManifestType, indexType].contains(descriptor.mediaType)
            let path = manifest ? "/manifests/" : "/blobs/"
            let get = try client.get(base + path + descriptor.digest, accept: manifest ? Registry.acceptAny : nil, limit: UInt64(descriptor.size))
            guard get.status == 200 else { throw Failure("OCI attestation content unavailable (HTTP \(get.status))") }
            return get.body
        }

        func referrers(_ digest: String, dhi: Bool) throws -> [Descriptor] {
            guard Store.validDigest(digest), var components = URLComponents(string: base + "/referrers/" + digest) else {
                throw Failure("invalid OCI referrers digest")
            }
            if dhi {
                components.queryItems =
                    [URLQueryItem(name: "artifactType", value: inTotoType)]
                    + provenanceTypes.map { URLQueryItem(name: "predicateType", value: $0) }
            }
            guard let initial = components.url else { throw Failure("invalid OCI referrers URL") }
            var next = initial
            var results = [Descriptor]()
            var visited = Set<URL>()
            for page in 0..<32 {
                guard visited.insert(next).inserted else { throw Failure("cyclic OCI referrers pagination") }
                let get = try client.get(next.absoluteString, accept: indexType)
                // Older registries expose the same OCI index via the digest tag.
                if page == 0 && get.status == 404 {
                    let tag = digest.replacingOccurrences(of: ":", with: "-")
                    let fallback = try client.get(base + "/manifests/" + tag, accept: indexType)
                    if fallback.status == 404 { return [] }
                    guard fallback.status == 200 else { throw Failure("OCI referrers unavailable (HTTP \(fallback.status))") }
                    return try Self.descriptors(fallback.body)
                }
                guard get.status == 200 else { throw Failure("OCI referrers unavailable (HTTP \(get.status))") }
                results += try Self.descriptors(get.body)
                guard results.count <= 4096 else { throw Failure("too many OCI referrers") }
                guard let link = get.link, !link.isEmpty else { return results }
                // Follow only a pagination link for the same repository and
                // subject. Registry authentication never follows another origin.
                let expression = try NSRegularExpression(pattern: #"^\s*<([^>]+)>\s*;\s*rel\s*=\s*(?:"next"|next)\s*$"#)
                guard let match = expression.firstMatch(in: link, range: NSRange(link.startIndex..., in: link)),
                    let target = Range(match.range(at: 1), in: link), let origin = get.responseURL,
                    let url = URL(string: String(link[target]), relativeTo: origin)?.absoluteURL,
                    BuildHTTP.sameOrigin(url, origin), origin.path == initial.path, url.path == initial.path
                else { throw Failure("invalid OCI referrers pagination") }
                next = url
            }
            throw Failure("too many OCI referrers pages")
        }

        static func descriptors(_ data: Data) throws -> [Descriptor] {
            let doc = try JSONDecoder().decode(Document.self, from: data)
            guard doc.schemaVersion == 2, doc.mediaType == nil || doc.mediaType == indexType, let descriptors = doc.manifests,
                descriptors.count <= 4096
            else { throw Failure("invalid OCI referrers index") }
            return descriptors
        }
    }

    static func fetch(ref: String, digest: String, manifest: String, arch: String, predicates: [String], session: BuildStream?) throws -> Bk_AttestationChain? {
        try RegistrySessionAuth.validateReference(ref)
        guard Store.validDigest(digest), Store.validDigest(manifest) else { throw Failure("invalid policy image digest") }
        let reference = Store.Ref(ref)
        let client = session.map { Registry.Client(reference, session: $0) } ?? Registry.Client(reference)
        let reader = RegistryReader(client: client, base: reference.base + "/v2/" + reference.repo)
        let root = try client.get(reader.base + "/manifests/" + digest, accept: Registry.acceptAny)
        guard root.status == 200, "sha256:" + Store.sha256(root.body) == digest else { throw Failure("OCI policy root unavailable or changed") }
        let doc = try JSONDecoder().decode(Document.self, from: root.body)
        let mediaType = doc.mediaType ?? root.contentType?.components(separatedBy: ";").first ?? ""
        guard mediaType == indexType else { return nil }
        return try resolve(
            root: Descriptor(mediaType: mediaType, digest: digest, size: Int64(root.body.count)), rootBytes: root.body,
            manifest: manifest, arch: arch, predicates: predicates, fetch: reader.fetch, referrers: reader.referrers)
    }

    static func resolve(
        root: Descriptor, rootBytes: Data, manifest: String, arch: String, predicates: [String], fetch: (Descriptor) throws -> Data,
        referrers: (String, Bool) throws -> [Descriptor]
    ) throws -> Bk_AttestationChain {
        var chain = Bk_AttestationChain()
        var bytes = 0
        func add(_ descriptor: Descriptor, data: Data) throws {
            try descriptor.verify(data)
            if chain.blobs[descriptor.digest] != nil { return }
            bytes += data.count
            guard bytes <= maxChainBytes, chain.blobs.count < 4096 else { throw Failure("OCI attestation chain too large") }
            chain.blobs[descriptor.digest] = Bk_PolicyBlob.with {
                $0.descriptor = Bk_Descriptor.with {
                    $0.mediaType = descriptor.mediaType
                    $0.digest = descriptor.digest
                    $0.size = descriptor.size
                    $0.annotations = descriptor.annotations ?? [:]
                }
                $0.data = data
            }
        }
        try add(root, data: rootBytes)
        let doc = try JSONDecoder().decode(Document.self, from: rootBytes)
        guard doc.schemaVersion == 2, let entries = doc.manifests else { throw Failure("invalid OCI image index") }
        // Buildx's platform matcher may prefer a different entry if the index
        // has multiple manifests for the same OS/architecture. Refuse ambiguous
        // chains, so a signature for a sibling image cannot authorize this one.
        let matching = entries.filter {
            $0.mediaType == manifestType || $0.mediaType == dockerManifestType
        }.filter { $0.platform?.os == "linux" && $0.platform?.architecture == arch }
        guard matching.count == 1, matching[0].digest == manifest else { throw Failure("ambiguous policy image platform") }
        chain.root = root.digest
        chain.imageManifest = manifest
        let dhi =
            doc.annotations?["org.opencontainers.image.title"]?.hasPrefix("dhi/") == true
            && entries.allSatisfy { !($0.annotations?["com.docker.dhi.build.id"] ?? "").isEmpty }
        let attestation: Descriptor?
        if dhi {
            attestation = try referrers(manifest, true).first {
                $0.artifactType == inTotoType && provenanceTypes.contains($0.annotations?[predicateKey] ?? "")
            }
            guard attestation != nil else { throw Failure("DHI provenance referrers unavailable") }
        } else {
            attestation = entries.first {
                $0.annotations?["vnd.docker.reference.type"] == "attestation-manifest" && $0.annotations?["vnd.docker.reference.digest"] == manifest
            }
        }
        guard let attestation else { return chain }
        let attestationBytes = try fetch(attestation)
        try add(attestation, data: attestationBytes)
        chain.attestationManifest = attestation.digest
        let references = try referrers(attestation.digest, false)
        // Match upstream's preference for Sigstore bundles over legacy cosign.
        if let signature = references.first(where: { $0.artifactType == bundleType }) ?? references.first(where: { $0.artifactType == cosignType }) {
            let signatureBytes = try fetch(signature)
            try add(signature, data: signatureBytes)
            chain.signatureManifests = [signature.digest]
            let signatureDoc = try JSONDecoder().decode(Document.self, from: signatureBytes)
            guard signatureDoc.schemaVersion == 2, let layers = signatureDoc.layers else { throw Failure("invalid OCI signature manifest") }
            for layer in layers { try add(layer, data: fetch(layer)) }
        }
        if !predicates.isEmpty {
            let attestationDoc = try JSONDecoder().decode(Document.self, from: attestationBytes)
            guard attestationDoc.schemaVersion == 2, let layers = attestationDoc.layers else { throw Failure("invalid OCI attestation manifest") }
            for layer in layers where predicates.contains(layer.annotations?[predicateKey] ?? "") && chain.blobs[layer.digest] == nil {
                try add(layer, data: fetch(layer))
            }
        }
        return chain
    }
}
