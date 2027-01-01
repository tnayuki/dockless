import CDockless
import CryptoKit
import Darwin
import DocklessKit
import Foundation

// A layer's descriptor hashes the compressed blob. The config's diff ID
// hashes the original tar stream, including whiteouts and padding.
final class OCIOutput {
    typealias JSON = [String: Any]
    static let manifestType = "application/vnd.oci.image.manifest.v1+json"
    static let indexType = "application/vnd.oci.image.index.v1+json"
    struct Blob {
        let file: URL
        let size: UInt64
        let digest: String
        let type: String
        var descriptor: JSON { ["mediaType": type, "size": size, "digest": digest] }
    }

    let directory: URL
    private(set) var blobs: [String: Blob] = [:]
    private(set) var manifests: [Blob] = []
    private(set) var index: Blob?
    private var useIndex = false
    private var dockerManifest = false
    private(set) var imageConfig: Blob?
    var root: Blob { !useIndex && manifests.count == 1 ? manifests[0] : index! }

    init() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("dockless-oci-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }
    deinit { Store.rmrf(directory.path) }

    func hash(_ file: URL) throws -> (String, UInt64) { try Self.hash(file) }
    static func fileDigest(_ path: String) throws -> String { try hash(URL(fileURLWithPath: path)).0 }
    static func hash(_ file: URL) throws -> (String, UInt64) {
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        var sha = SHA256()
        var size: UInt64 = 0
        while let data = try handle.read(upToCount: 1 << 20), !data.isEmpty {
            size += UInt64(data.count)
            sha.update(data: data)
        }
        return (Store.hex(sha.finalize()), size)
    }

    private func record(_ file: URL, type: String) throws -> Blob {
        let (hex, size) = try hash(file)
        let digest = "sha256:" + hex
        let target = directory.appendingPathComponent("blobs/sha256/" + hex)
        if blobs[digest] == nil {
            try FileManager.default.moveItem(at: file, to: target)
        } else {
            try FileManager.default.removeItem(at: file)
        }
        let blob = Blob(file: target, size: size, digest: digest, type: type)
        blobs[digest] = blob
        return blob
    }

    private func document(_ json: JSON, type: String) throws -> Blob {
        let file = directory.appendingPathComponent("document")
        try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys, .withoutEscapingSlashes]).write(to: file)
        return try record(file, type: type)
    }

    // Unqualified annotations apply to each image manifest. More specific
    // keys take precedence independently of dictionary iteration order.
    private static func annotations(_ attrs: [String: String], _ kind: String, _ arch: String? = nil) -> [String: String] {
        var prefixes = kind == "manifest" ? ["annotation."] : []
        prefixes.append("annotation-" + kind + ".")
        if let arch { prefixes.append("annotation-" + kind + "[linux/" + arch + "].") }
        var result: [String: String] = [:]
        for prefix in prefixes {
            for (key, value) in attrs where key.hasPrefix(prefix) && key.count > prefix.count {
                result[String(key.dropFirst(prefix.count))] = value
            }
        }
        return result
    }

    private func attest(_ target: Blob, attrs: [String: String], predicates: [(String, JSON)]) throws -> JSON {
        let names = (attrs["name"] ?? "").split(separator: ",").map(String.init)
        let subjects: [JSON] = (names.isEmpty ? ["_"] : names).map {
            ["name": $0, "digest": ["sha256": String(target.digest.dropFirst(7))]]
        }
        var layers = [JSON]()
        var diffs = [String]()
        for (predicateType, predicate) in predicates {
            let statement = try document(
                [
                    "_type": "https://in-toto.io/Statement/v0.1", "predicateType": predicateType, "subject": subjects,
                    "predicate": predicate,
                ], type: "application/vnd.in-toto+json")
            var layer = statement.descriptor
            layer["annotations"] = ["in-toto.io/predicate-type": predicateType]
            layers.append(layer)
            diffs.append(statement.digest)
        }
        var body: JSON = ["schemaVersion": 2, "mediaType": Self.manifestType, "layers": layers]
        if attrs["oci-artifact"] == "false" {
            let config: JSON = [
                "architecture": "unknown", "os": "unknown", "config": JSON(),
                "rootfs": ["type": "layers", "diff_ids": diffs] as JSON,
            ]
            body["config"] = try document(config, type: "application/vnd.oci.image.config.v1+json").descriptor
        } else {
            body["config"] = try document([:], type: "application/vnd.oci.empty.v1+json").descriptor
            body["subject"] = target.descriptor
            body["artifactType"] = "application/vnd.docker.attestation.manifest.v1+json"
        }
        let manifest = try document(body, type: Self.manifestType)
        manifests.append(manifest)
        var desc = manifest.descriptor
        desc["platform"] = ["os": "unknown", "architecture": "unknown"]
        desc["annotations"] = ["vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": target.digest]
        return desc
    }

    func prepare(
        _ images: [String: String], attrs: [String: String] = [:], provenance: Bk_HistoryRecord? = nil, captures: [String: BuildProvenance] = [:], sources: BuildSources? = nil,
        sboms: [String: [JSON]] = [:], cache: ExternalCache? = nil, docker: Bool = false
    ) throws {
        if docker && images.count != 1 { throw Failure("docker exporter does not support manifest lists") }
        try FileManager.default.createDirectory(at: directory.appendingPathComponent("blobs/sha256"), withIntermediateDirectories: true)
        var descriptors: [JSON] = []
        var attestations: [JSON] = []
        let indexAnnotations = Self.annotations(attrs, "index")
        let indexDescriptor = Self.annotations(attrs, "index-descriptor")
        useIndex = !indexAnnotations.isEmpty || !indexDescriptor.isEmpty
        for arch in images.keys.sorted() {
            guard let id = images[arch], Store.isID(id) else { throw Failure("missing image for OCI output") }
            let dir = Store.home + "/i/" + id
            let data = try Data(contentsOf: URL(fileURLWithPath: dir + "/config.json"))
            guard var config = try JSONSerialization.jsonObject(with: data) as? JSON else { throw Failure("invalid OCI config") }
            let diffs = Store.diffIDs(ofImage: dir)
            guard diffs.allSatisfy(Store.validDigest) else { throw Failure("invalid layer diff ID") }
            let chains = Store.chainIDs(diffs).map { Store.home + "/chains/" + $0.dropFirst(7) }
            let pin = UUID().uuidString
            Store.withLayersLock(exclusive: false) { Store.pin(pin, chains, layers: diffs) }
            defer { Store.unpin(pin) }
            var layers: [Blob] = []
            var exported: [String] = []
            let archives = diffs.map { Store.home + "/tar-metadata/" + $0.dropFirst(7) }
            // Pre-archive stores can only reproduce the filesystem at the last
            // missing layer. Preserve all later diffs, including new RUN steps.
            let lastMissing = archives.lastIndex { !Store.exists($0) }
            if let lastMissing {
                // The merged base replaces layers 0...lastMissing with layer 0.
                config[ExternalCache.inlineKey] = try cache?.inlineCache(for: diffs, arch: arch, mergingThrough: lastMissing)
                let lower = chains[lastMissing]
                guard Layers.chainOK(lower) else { throw Failure("missing legacy image chain; pull the base image again") }
                let layerFile = directory.appendingPathComponent("layer")
                let fd = open(layerFile.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
                guard fd >= 0 else { throw Failure("cannot create OCI layer") }
                let ok = Layers.tar(lower: lower, upper: nil, "/", top: "", to: fd)
                guard close(fd) == 0 && ok else { throw Failure("cannot archive OCI layer") }
                let diff = "sha256:" + (try hash(layerFile).0)
                let gzip = Process()
                gzip.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
                gzip.arguments = ["-n", layerFile.path]
                gzip.environment = [:]
                gzip.standardInput = FileHandle.nullDevice
                try gzip.run()
                gzip.waitUntilExit()
                guard gzip.terminationStatus == 0 else { throw Failure("cannot compress OCI layer") }
                let layer = try record(layerFile.appendingPathExtension("gz"), type: "application/vnd.oci.image.layer.v1.tar+gzip")
                layers.append(layer)
                exported.append(diff)
                config["rootfs"] = ["type": "layers", "diff_ids": exported + diffs.dropFirst(lastMissing + 1)] as JSON
                if let history = config["history"] as? [JSON] {
                    var left = lastMissing + 1
                    let rest = history.drop { item in
                        guard left > 0 else { return false }
                        if item["empty_layer"] as? Bool != true { left -= 1 }
                        return true
                    }
                    config["history"] = [["created_by": "dockless legacy base"]] + Array(rest)
                }
            }
            for path in archives.dropFirst((lastMissing ?? -1) + 1) {
                let file = directory.appendingPathComponent("layer.gz")
                let diff = (path as NSString).lastPathComponent
                guard dkl_export_gzip(path, Store.home + "/layers/" + diff, diff, file.path) == 0 else {
                    throw Failure("cannot reconstruct layer " + diff)
                }
                layers.append(try record(file, type: "application/vnd.oci.image.layer.v1.tar+gzip"))
            }
            let cfg = try document(config, type: "application/vnd.oci.image.config.v1+json")
            imageConfig = cfg
            var body: JSON = ["schemaVersion": 2, "mediaType": Self.manifestType, "config": cfg.descriptor, "layers": layers.map(\.descriptor)]
            let annotations = Self.annotations(attrs, "manifest", arch)
            if !annotations.isEmpty { body["annotations"] = annotations }
            let manifest = try document(body, type: Self.manifestType)
            manifests.append(manifest)
            var desc = manifest.descriptor
            desc["platform"] = ["os": "linux", "architecture": arch]
            let descriptor = Self.annotations(attrs, "manifest-descriptor", arch)
            if !descriptor.isEmpty {
                desc["annotations"] = descriptor
                useIndex = true
            }
            if docker {
                // Like containerd's docker archive, both manifests reference
                // the same compressed layers. Each tag gets an index entry.
                let names = (attrs["name"] ?? "").split(separator: ",").map(String.init)
                func path(_ blob: Blob) -> String { "blobs/sha256/" + blob.file.lastPathComponent }
                let entry: JSON = ["Config": path(cfg), "RepoTags": names.map(API.familiar), "Layers": layers.map(path)]
                try JSONSerialization.data(withJSONObject: [entry], options: [.sortedKeys, .withoutEscapingSlashes])
                    .write(to: directory.appendingPathComponent("manifest.json"))
                dockerManifest = true
                for name in names {
                    let ref = Store.Ref(name)
                    let host = ref.registry == "registry-1.docker.io" ? "docker.io" : ref.registry
                    var labels = descriptor
                    labels["io.containerd.image.name"] = "\(host)/\(ref.repo):\(ref.tag)"
                    labels["org.opencontainers.image.ref.name"] = ref.tag
                    desc["annotations"] = labels
                    descriptors.append(desc)
                }
                if names.isEmpty { descriptors.append(desc) }
            } else {
                descriptors.append(desc)
            }
            var predicates = [(String, JSON)]()
            if let provenance {
                if let capture = captures[arch], let sources {
                    predicates.append(("https://slsa.dev/provenance/v1", try capture.predicate(record: provenance, arch: arch, sources: sources)))
                } else {
                    predicates.append(("https://slsa.dev/provenance/v0.2", BuildHistory.predicate(provenance, platform: "linux/" + arch)))
                }
            }
            for sbom in sboms[arch] ?? [] { predicates.append(("https://spdx.dev/Document", sbom)) }
            if !predicates.isEmpty { attestations.append(try attest(manifest, attrs: attrs, predicates: predicates)) }
        }
        var body: JSON = ["schemaVersion": 2, "mediaType": Self.indexType, "manifests": descriptors + attestations]
        if !indexAnnotations.isEmpty { body["annotations"] = indexAnnotations }
        let index = try document(body, type: Self.indexType)
        self.index = index
        let layout = directory.appendingPathComponent("index.json")
        let names = (attrs["name"] ?? "").split(separator: ",").map(String.init)
        if docker && indexDescriptor.isEmpty {
            try FileManager.default.copyItem(at: index.file, to: layout)
        } else {
            // Containerd's archive layout uses a separate outer index, whose
            // named descriptors point to the exported image or image index.
            // Do not put tag annotations in the image index being identified
            // by the root digest: its contents are independent of tag names.
            let root = self.root
            var desc = root.type == Self.manifestType ? descriptors[0] : root.descriptor
            var labels = root.type == Self.manifestType ? (desc["annotations"] as? [String: String] ?? [:]) : indexDescriptor
            if !labels.isEmpty { desc["annotations"] = labels }
            var entries = [JSON]()
            for name in names {
                let ref = Store.Ref(name)
                let host = ref.registry == "registry-1.docker.io" ? "docker.io" : ref.registry
                labels["io.containerd.image.name"] = "\(host)/\(ref.repo):\(ref.tag)"
                labels["org.opencontainers.image.ref.name"] = ref.tag
                desc["annotations"] = labels
                entries.append(desc)
            }
            let outer: JSON = ["schemaVersion": 2, "mediaType": Self.indexType, "manifests": entries.isEmpty ? [desc] : entries]
            try JSONSerialization.data(withJSONObject: outer, options: [.sortedKeys, .withoutEscapingSlashes]).write(to: layout)
        }
        try Data(#"{"imageLayoutVersion":"1.0.0"}"#.utf8).write(to: directory.appendingPathComponent("oci-layout"))
    }

    func archive(_ send: (Data) throws -> Void) throws {
        let tar = Process()
        tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        tar.environment = ["COPYFILE_DISABLE": "1"]
        tar.arguments = ["-cf", "-", "-C", directory.path, "oci-layout", "index.json", "blobs"] + (dockerManifest ? ["manifest.json"] : [])
        let pipe = Pipe()
        tar.standardOutput = pipe
        tar.standardInput = FileHandle.nullDevice
        try tar.run()
        let reader = pipe.fileHandleForReading
        defer {
            try? reader.close()
            if tar.isRunning { tar.terminate() }
            tar.waitUntilExit()
        }
        while let data = try reader.read(upToCount: 65536), !data.isEmpty { try send(data) }
        tar.waitUntilExit()
        guard tar.terminationStatus == 0 else { throw Failure("cannot create OCI archive") }
    }
}

extension OCIOutput {
    // times: the layers' times, by their chain (the diff IDs up to them, joined with commas)
    func prepareCache(_ records: [String: [String]], times: [String: String] = [:]) throws {
        try FileManager.default.createDirectory(at: directory.appendingPathComponent("blobs/sha256"), withIntermediateDirectories: true)
        var index = ExternalCache.Index()
        var compressed: [String: Blob] = [:]
        var chains: [String: Int] = [:]
        var descriptors: [JSON] = []
        for key in records.keys.sorted() {
            var parent = -1
            var chain: [String] = []
            for diff in records[key]! {
                chain.append(diff)
                guard Store.validDigest(diff) else { throw Failure("invalid cache diff ID") }
                let link = String(parent) + ":" + diff
                if let n = chains[link] {
                    parent = n
                    continue
                }
                let blob: Blob
                if let existing = compressed[diff] {
                    blob = existing
                } else {
                    let file = directory.appendingPathComponent("layer.gz")
                    let hex = String(diff.dropFirst(7))
                    guard dkl_export_gzip(Store.home + "/tar-metadata/" + hex, Store.home + "/layers/" + hex, hex, file.path) == 0 else {
                        throw Failure("missing cache layer metadata, pull the base image again")
                    }
                    blob = try record(file, type: ExternalCache.layerType)
                    compressed[diff] = blob
                    descriptors.append(blob.descriptor)
                }
                let created = times[chain.joined(separator: ",")]
                index.layers.append(
                    .init(blob: blob.digest, parent: parent, annotations: .init(mediaType: blob.type, diffID: diff, size: Int64(blob.size), createdAt: created)))
                parent = index.layers.count - 1
                chains[link] = parent
            }
            if parent >= 0 { index.records.append(.init(digest: "sha256:" + key, layers: [.init(layer: parent)])) }
        }
        let cfg = directory.appendingPathComponent("cache.json")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        try encoder.encode(index).write(to: cfg)
        let config = try record(cfg, type: ExternalCache.type)
        let manifest = try document(["schemaVersion": 2, "mediaType": Self.manifestType, "config": config.descriptor, "layers": descriptors], type: Self.manifestType)
        manifests.append(manifest)
    }
}
