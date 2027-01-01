import CDockless
import DocklessKit
import Foundation

// BuildKit cacheconfig.v0 or inline records in an image config. Both use the
// worker's own operation keys. An imported index is scoped to one solve.
final class ExternalCache: @unchecked Sendable {
    static let type = "application/vnd.buildkit.cacheconfig.v0"
    static let layerType = "application/vnd.oci.image.layer.v1.tar+gzip"
    static let inlineKey = "moby.buildkit.cache.v0"
    struct Descriptor: Codable {
        let mediaType: String
        let digest: String
        let size: Int64
    }
    struct Manifest: Decodable {
        let config: Descriptor
        let layers: [Descriptor]
    }
    struct Layer: Codable {
        let blob: String
        let parent: Int
        let annotations: Annotations
        struct Annotations: Codable {
            let mediaType: String
            let diffID: String
            let size: Int64
            var createdAt: String? = nil  // when the layer was made (BuildKit writes Go's zero time for none)
        }
    }
    struct Record: Codable {
        let digest: String
        let layers: [Result]?
        struct Result: Codable { let layer: Int }
    }
    struct Index: Codable {
        var layers: [Layer] = []
        var records: [Record] = []

        static func decode(_ data: Data, manifest: Manifest) throws -> Index {
            let decoder = JSONDecoder()
            if manifest.config.mediaType == ExternalCache.type {
                let index = try decoder.decode(Index.self, from: data)
                let descriptors = Dictionary(manifest.layers.map { ($0.digest, $0) }, uniquingKeysWith: { first, _ in first })
                for layer in index.layers {
                    guard Store.validDigest(layer.blob), Store.validDigest(layer.annotations.diffID),
                        let desc = descriptors[layer.blob], desc.mediaType == ExternalCache.layerType, desc.size == layer.annotations.size
                    else { throw Failure("invalid cache layer") }
                }
                return index
            }
            // Inline caches contain only records. Reconstruct their layer table
            // from the manifest and config in matching rootfs order.
            guard ["application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json"].contains(manifest.config.mediaType),
                let image = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { throw Failure("invalid cache config") }
            guard let cache = image[ExternalCache.inlineKey] else { return Index() }
            guard let encoded = cache as? String, let bytes = Data(base64Encoded: encoded),
                let root = image["rootfs"] as? [String: Any], let diffs = root["diff_ids"] as? [String],
                diffs.count == manifest.layers.count, diffs.count <= 4096
            else { throw Failure("invalid inline cache") }
            var index = Index()
            // the layers' times: the config's history items with layers, in order (as BuildKit's import)
            let times = ((image["history"] as? [[String: Any]]) ?? []).filter { $0["empty_layer"] as? Bool != true }.map { $0["created"] as? String }
            for (i, layer) in manifest.layers.enumerated() {
                guard Store.validDigest(layer.digest), Store.validDigest(diffs[i]), layer.size > 0, layer.size <= Registry.maxBlob,
                    [ExternalCache.layerType, "application/vnd.docker.image.rootfs.diff.tar.gzip"].contains(layer.mediaType)
                else { throw Failure("invalid inline cache layer") }
                let created = i < times.count ? times[i] : nil
                index.layers.append(
                    .init(blob: layer.digest, parent: i - 1, annotations: .init(mediaType: layer.mediaType, diffID: diffs[i], size: layer.size, createdAt: created)))
            }
            index.records = try decoder.decode([Record].self, from: bytes)
            return index
        }
    }
    private let lock = NSLock()
    private var snapshots: [String: (arch: String, diffs: [String])] = [:]
    private var times: [String: String] = [:]  // the layers' times, by their chain (the diff IDs up to them, joined)
    private var sources: [Source] = []
    private var loaded = Set<String>()
    private let pin = "cache-" + UUID().uuidString
    private let inline: Bool
    private let separate: Bool
    init(exports: [Bk_Exporter] = []) {
        inline = exports.contains { $0.kind == "inline" }
        separate = exports.contains { $0.kind != "inline" }
    }
    deinit { Store.unpin(pin) }

    static func validate(_ entry: Bk_Exporter, export: Bool) throws {
        if export, entry.kind == "inline", (entry.attrs["mode"] ?? "min") == "min" { return }
        let name = entry.kind == "local" ? (export ? "dest" : "src") : "ref"
        guard ["local", "registry"].contains(entry.kind), let value = entry.attrs[name], !value.isEmpty,
            ["min", "max"].contains(entry.attrs["mode"] ?? "min"), (entry.attrs["compression"] ?? "gzip") == "gzip",
            entry.attrs["oci-mediatypes"] != "false", entry.attrs["image-manifest"] != "false"
        else { throw Failure("unsupported cache options for " + entry.kind) }
    }

    func load(_ entries: [Bk_Exporter], session: BuildStream, warning: ((Data) -> Void)?) throws {
        try lock.withLock {
            for entry in entries {
                try Self.validate(entry, export: false)
                let key = Store.sha256(try entry.serializedData())
                if loaded.contains(key) { continue }
                let source = try Source(entry, session)
                // A cache may be absent on the first build. Reject invalid
                // options, but never use a partially loaded index or fail the
                // solve just because an optional import was unavailable.
                do {
                    try source.load()
                    sources.append(source)
                } catch {
                    let reason = (error as? Failure)?.message ?? "cannot read cache index"
                    let message = "Skipping \(entry.kind) cache import: \(reason.prefix(256))"
                    try warning?(
                        Bk_VertexWarning.with {
                            $0.vertex = "sha256:" + key
                            $0.level = 1
                            $0.short = Data(message.utf8)
                        }.serializedData())
                }
                loaded.insert(key)
            }
        }
    }

    func collect(_ stage: Build.Stage) {
        guard inline || separate, !stage.diffs.isEmpty else { return }
        lock.withLock {
            snapshots[stage.key] = (stage.arch, stage.diffs)
            // the steps' layers are the last ones, in order (for a separate cache's records; from the
            // top down to one already known, as an earlier step's collection gave the rest)
            if separate {
                let made = stage.steps.compactMap { $0 }
                let first = max(0, stage.diffs.count - made.count)
                let joined = stage.diffs.joined(separator: ",")
                var end = joined.endIndex
                for (j, t) in zip(first..<stage.diffs.count, made.suffix(stage.diffs.count - first)).reversed() {
                    let key = String(joined[..<end])
                    if times[key] == t { break }
                    times[key] = t
                    if j > 0 { end = joined.index(end, offsetBy: -(stage.diffs[j].utf8.count + 1)) }
                }
            }
            if separate { Store.withLayersLock(exclusive: false) { Store.pin(pin, [], layers: stage.diffs) } }
        }
    }

    // Inline records refer to the last layer of a prefix of this platform's
    // image. The image already carries the blobs and their uncompressed IDs.
    func inlineCache(for diffs: [String], arch: String, mergingThrough last: Int = 0) throws -> String? {
        guard inline, !diffs.isEmpty else { return nil }
        let records = lock.withLock { snapshots }.compactMap { key, snapshot -> Record? in
            guard snapshot.arch == arch, snapshot.diffs.count > last, diffs.starts(with: snapshot.diffs) else { return nil }
            return Record(digest: "sha256:" + key, layers: [.init(layer: snapshot.diffs.count - 1 - last)])
        }.sorted { $0.digest < $1.digest }
        guard !records.isEmpty else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(records).base64EncodedString()
    }

    func restore(_ stage: inout Build.Stage) throws -> Bool {
        for source in lock.withLock({ sources }) {
            guard let layers = try source.chain(stage.key) else { continue }
            let diffs = layers.map { $0.annotations.diffID }
            let chains = Store.chainIDs(diffs).map { Store.home + "/chains/" + $0.dropFirst(7) }
            Store.withLayersLock(exclusive: false) { Store.pin(stage.pin, chains, layers: diffs) }
            Store.mkdirs(Store.home + "/chains")
            Store.mkdirs(Store.home + "/layers")
            var parent: String?
            for (i, layer) in layers.enumerated() {
                let chain = chains[i]
                try Store.withLock(String(layer.blob.dropFirst(7))) {
                    if Layers.chainOK(chain), Store.exists(Store.home + "/tar-metadata/" + diffs[i].dropFirst(7)) { return }
                    let blob = try source.blob(layer.blob, layer.annotations.size)
                    defer { Store.rmrf(blob.path) }
                    try Layers.importLayer(parent: parent, blob: blob.path, diffID: diffs[i], out: chain)
                }
                parent = chain
            }
            stage.chain = parent
            stage.diffs = diffs
            stage.madeAt = ImageTimes.given(layers.last?.annotations.createdAt)
            // (the steps before: the times of the restored chain's layers under its top)
            stage.steps = ImageTimes.realign(stage.steps, layerTimes: layers.dropLast().map { ImageTimes.given($0.annotations.createdAt) })
            try Build.Builder.resetRoot(&stage)
            stage.snap = stage.key
            return true
        }
        return false
    }

    func export(_ entry: Bk_Exporter, images: [String: String], session: BuildStream) throws -> String? {
        let finals = images.values.map { Store.diffIDs(ofImage: Store.home + "/i/" + $0) }
        let records = lock.withLock { snapshots }.mapValues { $0.diffs }.filter { _, diffs in
            entry.attrs["mode"] == "max" || finals.contains { $0.starts(with: diffs) }
        }
        let output = try OCIOutput()
        try output.prepareCache(records, times: lock.withLock { times })
        if entry.kind == "registry" {
            try RegistryPush(entry.attrs["ref"]!).push(output, using: session)
            return nil
        }
        for blob in output.blobs.values {
            try CacheStream.transfer(session, store: entry.attrs["dest"]!, digest: blob.digest, file: blob.file, size: Int64(blob.size), upload: true)
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: output.root.descriptor), as: UTF8.self)
    }

    private final class Source {
        let entry: Bk_Exporter
        let session: BuildStream
        let registry: Registry.Client?
        let temp: OCIOutput
        var keys: [String: (layers: [Layer], top: Int)] = [:]
        init(_ entry: Bk_Exporter, _ session: BuildStream) throws {
            self.entry = entry
            self.session = session
            temp = try OCIOutput()
            if entry.kind == "registry" {
                let ref = entry.attrs["ref"]!
                _ = try RegistryPush(ref)
                registry = Registry.Client(Store.Ref(ref), session: session)
            } else {
                registry = nil
            }
        }

        func blob(_ digest: String, _ size: Int64) throws -> URL {
            guard Store.validDigest(digest), size > 0, size <= Registry.maxBlob else { throw Failure("invalid cache descriptor") }
            if let registry {
                return URL(fileURLWithPath: try registry.blob(digest, size: UInt64(size)))
            }
            let file = temp.directory.appendingPathComponent(UUID().uuidString)
            try CacheStream.transfer(session, store: entry.attrs["src"]!, digest: digest, file: file, size: size, upload: false)
            let got = try temp.hash(file)
            guard "sha256:" + got.0 == digest, got.1 == size else { throw Failure("cache blob digest or size mismatch") }
            return file
        }

        func load() throws {
            let data: Data
            if let registry {
                let ref = registry.ref
                let base = ref.base + "/v2/" + ref.repo + "/manifests/"
                let result = try registry.get(base + ref.tag, accept: Registry.acceptAny)
                guard result.status == 200 else { throw Failure("cache manifest: HTTP " + String(result.status)) }
                data = result.body
                // An image pushed with provenance can have an index even for
                // one platform. Skip the attestation and fetch each image once.
                if let root = try JSONSerialization.jsonObject(with: data) as? [String: Any], let entries = root["manifests"] as? [[String: Any]] {
                    for arch in Registry.arches {
                        guard
                            let desc = entries.first(where: {
                                let platform = $0["platform"] as? [String: Any]
                                return platform?["os"] as? String == "linux" && platform?["architecture"] as? String == arch
                            })
                        else { continue }
                        guard let digest = desc["digest"] as? String, Store.validDigest(digest), let size = Registry.size(desc), size <= Registry.maxDoc
                        else { throw Failure("invalid cache manifest descriptor") }
                        let child = try registry.get(base + digest, accept: Registry.acceptAny, limit: size)
                        guard child.status == 200, child.body.count == size, "sha256:" + Store.sha256(child.body) == digest else { throw Failure("cache manifest mismatch") }
                        try loadManifest(child.body)
                    }
                    return
                }
            } else {
                guard let digest = entry.attrs["digest"], Store.validDigest(digest) else { throw Failure("missing local cache digest") }
                let file = temp.directory.appendingPathComponent("manifest")
                try CacheStream.transfer(session, store: entry.attrs["src"]!, digest: digest, file: file, size: Int64(Registry.maxDoc), upload: false)
                data = try Data(contentsOf: file)
                guard "sha256:" + Store.sha256(data) == digest else { throw Failure("cache manifest digest mismatch") }
            }
            try loadManifest(data)
        }

        private func loadManifest(_ data: Data) throws {
            let manifest = try JSONDecoder().decode(Manifest.self, from: data)
            let config = manifest.config
            guard config.size > 0, config.size <= Registry.maxDoc, Store.validDigest(config.digest) else { throw Failure("invalid cache config") }
            let index = try Store.withLock(String(config.digest.dropFirst(7))) {
                let file = try blob(config.digest, config.size)
                defer { Store.rmrf(file.path) }
                let data = try Data(contentsOf: file)
                guard data.count == config.size else { throw Failure("cache config size mismatch") }
                return try Index.decode(data, manifest: manifest)
            }
            for record in index.records where Store.validDigest(record.digest) {
                guard let top = record.layers?.first?.layer else { continue }
                guard index.layers.indices.contains(top) else { throw Failure("invalid cache result layer") }
                keys[String(record.digest.dropFirst(7))] = (index.layers, top)
            }
        }

        func chain(_ key: String) throws -> [Layer]? {
            guard let (layers, top) = keys[key] else { return nil }
            var idx = top
            var result: [Layer] = []
            var seen = Set<Int>()
            while idx != -1 {
                guard layers.indices.contains(idx), seen.insert(idx).inserted, seen.count <= 4096 else { throw Failure("invalid cache layer chain") }
                let layer = layers[idx]
                result.append(layer)
                idx = layer.parent
            }
            guard !result.isEmpty else { throw Failure("empty cache chain") }
            return result.reversed()
        }
    }
}
