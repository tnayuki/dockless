import Foundation
import SwiftProtobuf

// An OCI layout is a client content store. Never interpret its name as a host
// path or use its synthetic Dockerfile context name for a registry lookup.
enum OCIInput {
    private struct Descriptor: Decodable {
        struct Platform: Decodable {
            let os: String
            let architecture: String
        }
        let digest: String
        let size: UInt64
        let platform: Platform?
    }

    private struct Document: Decodable {
        let schemaVersion: Int
        let config: Descriptor?
        let layers: [Descriptor]?
        let manifests: [Descriptor]?
    }

    static func resolve(_ request: Bk_Resolve, platform: String, session: BuildStream, policy: SourcePolicy?) throws -> Bk_Image {
        guard request.resolver == 1 else { throw Failure("unsupported image resolver") }
        if let policy {
            let source = Bk_SourceOp.with {
                $0.identifier = "oci-layout://" + request.ref
                $0.attrs = ["oci.store": request.store, "oci.session": request.session]
            }
            _ = try policy.resolve(source, arch: platform)
        }
        return try load(request.ref, store: request.store, platform: platform, session: session)
    }

    static func load(_ ref: String, store: String, platform: String, session: BuildStream) throws -> Bk_Image {
        guard let at = ref.lastIndex(of: "@"), !store.isEmpty else { throw Failure("OCI layout requires a store and digest") }
        let root = String(ref[ref.index(after: at)...])
        let temp = try OCIOutput()
        let maxDoc = UInt64(Registry.maxDoc)
        func blob(_ digest: String, size: UInt64?, limit: UInt64) throws -> URL {
            guard Store.validDigest(digest), (size ?? 0) <= limit else { throw Failure("invalid OCI layout descriptor") }
            let file = temp.directory.appendingPathComponent(UUID().uuidString)
            try CacheStream.transfer(session, store: store, digest: digest, file: file, size: Int64(size ?? limit), upload: false, oci: true)
            let (hash, count) = try temp.hash(file)
            guard "sha256:" + hash == digest, size == nil || count == size else { throw Failure("OCI layout content mismatch") }
            return file
        }
        func document(_ digest: String, size: UInt64?) throws -> Document {
            let data = try Data(contentsOf: blob(digest, size: size, limit: maxDoc))
            let doc = try JSONDecoder().decode(Document.self, from: data)
            guard doc.schemaVersion == 2 else { throw Failure("unsupported OCI layout version") }
            return doc
        }
        var manifest = try document(root, size: nil)
        var allowed = Registry.arches
        if let entries = manifest.manifests {
            guard let match = entries.first(where: { $0.platform?.os == "linux" && $0.platform?.architecture == platform }) else {
                throw Failure("OCI layout has no linux/" + platform + " manifest")
            }
            manifest = try document(match.digest, size: match.size)
            allowed = [platform]
        }
        guard let cfg = manifest.config, let layers = manifest.layers, layers.count <= 4096,
            layers.allSatisfy({ Store.validDigest($0.digest) && $0.size <= Registry.maxBlob })
        else { throw Failure("invalid OCI layout manifest") }
        let file = try blob(cfg.digest, size: cfg.size, limit: maxDoc)
        let data = try Data(contentsOf: file)
        try Registry.checkArch(data, allowed)
        let id = Store.sha256(data)
        let dir = Store.home + "/i/" + id
        try Store.withLock(id) {
            if Store.isImage(dir) { return }
            try Registry.importBlobs(dir: dir, cfg: cfg.digest, cfgBlob: file.path, digests: layers.map { $0.digest }, sizes: layers.map { $0.size }, arches: allowed) {
                digest, size in
                try blob(digest, size: size, limit: Registry.maxBlob).path
            }
        }
        return Bk_Image.with {
            $0.ref = ref
            $0.digest = root
            $0.config = data
        }
    }
}
