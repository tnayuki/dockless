import CryptoKit
import Darwin
import DocklessKit
import Foundation

// Docker archive entries are data, not host paths. Even a name containing
// symlinks or traversal must never be passed to a filesystem extraction API.
enum ImageLoad {
    struct Member {
        let file: URL
        let digest: String
        let size: Int
    }
    private struct Manifest: Decodable {
        let Config: String
        let RepoTags: [String]?
        let Layers: [String]
    }
    struct Image {
        let config: Data
        let id: String
        let arch: String
        let diffs: [String]
        let layers: [Member]
        let chains: [String]
        let tags: [String]
        let digest: String?
    }

    static func serve(_ r: Request, _ conn: Conn) -> Bool {
        do {
            let requested = (r.query["platform"] ?? []) + (r.query["platforms"] ?? [])
            let selection = requested.isEmpty ? nil : Set(try requested.map(API.platformArch))
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("dockless-load-" + UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            defer { Store.rmrf(directory.path) }
            let archive = directory.appendingPathComponent("archive")
            guard FileManager.default.createFile(atPath: archive.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw Failure("cannot create image archive")
            }
            do {
                let file = try FileHandle(forWritingTo: archive)
                defer { try? file.close() }
                try conn.receiveArchive(r, to: file)
                try file.close()
            }
            let names = try load(archive, in: directory, selection: selection)
            conn.startChunked()
            for name in names { conn.chunkJSON(["stream": name + "\n"]) }
            conn.endChunked()
            return true
        } catch let error as APIError {
            conn.error(error)
        } catch {
            conn.error(APIError(400, "cannot load image: \(error)"))
        }
        return false
    }

    // The complete outer archive and every image manifest are checked before
    // any tag can change. Layer import verifies the uncompressed diff ID too.
    static func load(_ archive: URL, in directory: URL, selection: Set<String>? = nil) throws -> [String] {
        let members = try readArchive(archive, in: directory)
        let images = try members["oci-layout"] != nil ? ociImages(members, selection: selection) : dockerImages(members, selection: selection)
        if let selection {
            let missing = selection.subtracting(images.map(\.arch))
            guard missing.isEmpty else { throw Failure("archive has no image for " + missing.sorted().map { "linux/" + $0 }.joined(separator: ", ")) }
        }
        guard !images.isEmpty else { throw Failure("archive contains no supported images") }
        var refs = [String: (name: String, images: [String: String], digests: [String: String])]()
        for image in images {
            for name in image.tags {
                let key = Store.Ref(name).storageKey
                if let before = refs[key] {
                    guard before.name == name, before.images[image.arch].map({ $0 == image.id }) ?? true,
                        before.digests[image.arch].map({ $0 == image.digest }) ?? true
                    else { throw Failure("conflicting archive image tags") }
                }
                refs[key, default: (name, [:], [:])].images[image.arch] = image.id
                refs[key]?.digests[image.arch] = image.digest
            }
        }
        let hold = "load-" + UUID().uuidString
        Store.withLayersLock(exclusive: false) {
            Store.pin(hold, images.flatMap(\.chains), layers: images.flatMap(\.diffs))
        }
        defer { Store.unpin(hold) }
        Store.mkdirs("\(Store.home)/chains")
        Store.mkdirs("\(Store.home)/layers")
        for image in images {
            for i in image.layers.indices {
                let layer = image.layers[i]
                try Store.withLock(layer.digest) {
                    try Layers.importLayer(parent: i == 0 ? nil : image.chains[i - 1], blob: layer.file.path, diffID: image.diffs[i], out: image.chains[i])
                }
            }
        }
        // Only now is there an image to register. All supplied layers were
        // checked, including those that the target store already contained.
        API.lock.lock()
        defer { API.lock.unlock() }
        for image in images { _ = try Store.registerLayers(chain: image.chains.last, config: image.config, tag: nil) }
        try Store.withLock("refs") {
            for key in refs.keys {
                let ref = refs[key]!
                if let old = Store.refName(Store.refPath(ref.name)), API.familiar(old) != ref.name { throw Failure("conflicting local image tag") }
            }
            for key in refs.keys.sorted() {
                var ref = refs[key]!
                if selection != nil {
                    let old = Store.readRef(Store.refPath(ref.name))
                    for (arch, id) in old.images where ref.images[arch] == nil {
                        ref.images[arch] = id
                        ref.digests[arch] = old.digests[arch]
                    }
                }
                Store.writeRef(ref.name, ref.images, digests: ref.digests)
                let stored = Store.readRef(Store.refPath(ref.name))
                guard stored.images == ref.images, stored.digests == ref.digests else { throw Failure("cannot publish loaded image tag") }
            }
        }
        for image in images { API.event("image", "load", id: "sha256:" + image.id, attrs: ["name": image.tags.first ?? "sha256:" + image.id]) }
        let tagged = Set(refs.values.flatMap { $0.images.values })
        let untagged = Set(images.map(\.id)).subtracting(tagged)
        return refs.values.map { "Loaded image: " + $0.name }.sorted() + untagged.sorted().map { "Loaded image ID: sha256:" + $0 }
    }

    private static func dockerImages(_ members: [String: Member], selection: Set<String>?) throws -> [Image] {
        guard let manifest = members["manifest.json"], manifest.size <= Registry.maxDoc else { throw Failure("missing Docker archive manifest") }
        let entries = try JSONDecoder().decode([Manifest].self, from: Data(contentsOf: manifest.file))
        guard !entries.isEmpty, entries.count <= 4096 else { throw Failure("invalid Docker archive manifest") }
        return try entries.compactMap { entry in
            let configName = try path(entry.Config)
            guard let config = members[configName], config.size <= Registry.maxDoc,
                blobName(configName) == config.digest || configName == config.digest + ".json"
            else { throw Failure("missing or invalid archive image config") }
            guard entry.Layers.count <= 4096 else { throw Failure("too many archive layers") }
            let layers = try entry.Layers.map { name -> Member in
                let name = try path(name)
                guard let layer = members[name], UInt64(layer.size) <= Registry.maxBlob else { throw Failure("missing archive image layer") }
                let parts = name.split(separator: "/")
                guard blobName(name) == layer.digest || (parts.count == 2 && Store.isID(String(parts[0])) && parts[1] == "layer.tar") else {
                    throw Failure("invalid archive layer path")
                }
                return layer
            }
            return try checkedImage(config, layers: layers, tags: (entry.RepoTags ?? []).map(tag), digest: nil, selection: selection)
        }
    }

    static func checkedImage(
        _ config: Member, layers: [Member], tags: [String], digest: String?, platform: String? = nil, selection: Set<String>?
    ) throws -> Image? {
        let data = try Data(contentsOf: config.file)
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any], let arch = json["architecture"] as? String,
            let root = json["rootfs"] as? [String: Any], root["type"] as? String == "layers", let diffs = root["diff_ids"] as? [String],
            diffs.count == layers.count, diffs.count <= 4096, diffs.allSatisfy(Store.validDigest)
        else { throw Failure("invalid image rootfs in archive config") }
        let os = json["os"] as? String ?? "linux"
        let actual = os + "/" + arch
        let actualArch = Registry.arch(platform: actual)
        if let platform {
            let declared = platform.split(separator: "/").prefix(2).joined(separator: "/")
            guard declared == actual || (Registry.arch(platform: declared) != nil && Registry.arch(platform: declared) == actualArch) else {
                throw Failure("OCI archive platform does not match image config")
            }
        }
        // A selected subset may come from an archive containing other
        // architectures. Validate their descriptors, but do not unpack them.
        if let selection {
            guard let actualArch, selection.contains(actualArch), platform.map({ Registry.arch(platform: $0) != nil }) ?? true else { return nil }
            if let variant = json["variant"] as? String, !variant.isEmpty, Registry.arch(platform: actual + "/" + variant) == nil { return nil }
        }
        if let platform, Registry.arch(platform: platform) == nil { throw Failure("unsupported OCI archive image platform") }
        try Registry.checkArch(data, Registry.arches)
        let chains = Store.chainIDs(diffs).map { "\(Store.home)/chains/\($0.dropFirst(7))" }
        return Image(config: data, id: config.digest, arch: arch, diffs: diffs, layers: layers, chains: chains, tags: tags, digest: digest)
    }

    // Docker's reference syntax, restricted to names that can safely be
    // represented in the existing store's reference files.
    static func tag(_ name: String) throws -> String {
        let ref = Store.Ref(name)
        let repo = #"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$"#
        let registry = #"^(?:[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*|\[[0-9a-fA-F:]+\])(?::[0-9]+)?$"#
        let version = #"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$"#
        guard name.utf8.count <= 255, !name.contains("@"), !name.hasPrefix("/"), !name.hasSuffix("/"), !name.contains("//"),
            ref.repo.range(of: repo, options: .regularExpression) != nil, ref.registry.range(of: registry, options: .regularExpression) != nil,
            ref.tag.range(of: version, options: .regularExpression) != nil, ref.key.utf8.count <= 255,
            name.utf8.allSatisfy({ (33...126).contains($0) && !"\\?#%".utf8.contains($0) })
        else { throw Failure("invalid archive tag") }
        return API.familiar(name)
    }

    private static func blobName(_ name: String) -> String? {
        let prefix = "blobs/sha256/"
        guard name.hasPrefix(prefix) else { return nil }
        let digest = String(name.dropFirst(prefix.count))
        return Store.isID(digest) ? digest : nil
    }

    private static func path(_ name: String, directory: Bool = false) throws -> String {
        var value = name
        while value.hasPrefix("./") { value.removeFirst(2) }
        if directory && value.hasSuffix("/") { value.removeLast() }
        guard !value.isEmpty, value.utf8.count <= 4096, !value.hasPrefix("/"),
            value.utf8.allSatisfy({ $0 >= 32 && $0 != 127 && $0 != 92 }),
            value.split(separator: "/", omittingEmptySubsequences: false).allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." })
        else { throw Failure("unsafe Docker archive path") }
        return value
    }

    // Read an uncompressed Docker tar. Support POSIX ustar and local PAX
    // metadata (including path and size); no links, devices or sparse files.
    private static func readArchive(_ archive: URL, in directory: URL) throws -> [String: Member] {
        let input = try FileHandle(forReadingFrom: archive)
        defer { try? input.close() }
        func exact(_ size: Int) throws -> Data {
            var data = Data()
            while data.count < size {
                guard let bytes = try input.read(upToCount: size - data.count), !bytes.isEmpty else { throw Failure("truncated Docker archive") }
                data.append(bytes)
            }
            return data
        }
        func field(_ header: [UInt8], _ range: Range<Int>) throws -> String {
            guard let text = String(bytes: header[range].prefix { $0 != 0 }, encoding: .utf8) else { throw Failure("invalid tar header text") }
            return text
        }
        func number(_ bytes: ArraySlice<UInt8>) throws -> Int {
            let trimmed = bytes.drop(while: { $0 == 32 })
            let digits = trimmed.prefix { (48...55).contains($0) }
            guard !digits.isEmpty, trimmed.dropFirst(digits.count).allSatisfy({ $0 == 0 || $0 == 32 }),
                let n = Int(String(decoding: digits, as: UTF8.self), radix: 8)
            else {
                throw Failure("invalid tar header number")
            }
            return n
        }
        var members = [String: Member]()
        var seen = Set<String>()
        var pax = [String: String]()
        var paxPending = false
        var memberCount = 0
        while true {
            let header = [UInt8](try exact(512))
            if header.allSatisfy({ $0 == 0 }) {
                guard !paxPending, try exact(512).allSatisfy({ $0 == 0 }) else { throw Failure("invalid Docker archive terminator") }
                while let rest = try input.read(upToCount: 1 << 16), !rest.isEmpty {
                    guard rest.allSatisfy({ $0 == 0 }) else { throw Failure("unexpected data after Docker archive") }
                }
                return members
            }
            memberCount += 1
            guard memberCount <= 32768 else { throw Failure("too many Docker archive members") }
            let checksum = header.indices.reduce(0) { $0 + ((148..<156).contains($1) ? 32 : Int(header[$1])) }
            guard checksum == (try number(header[148..<156])) else { throw Failure("invalid tar header checksum") }
            let type = header[156]
            let headerSize = try number(header[124..<136])
            var name = try field(header, 0..<100)
            if header[257..<263].elementsEqual([117, 115, 116, 97, 114, 0]) {
                let prefix = try field(header, 345..<500)
                if !prefix.isEmpty { name = prefix + "/" + name }
            }
            if type == 120 || type == 103 {  // x: per-file PAX, g: global PAX metadata
                guard headerSize <= 1 << 20 else { throw Failure("oversized PAX metadata") }
                _ = try path(name)
                let attributes = try paxAttributes(try exact(headerSize))
                _ = try exact((512 - headerSize % 512) % 512)
                if type == 103 {
                    guard attributes["path"] == nil, attributes["size"] == nil else { throw Failure("unsupported global PAX paths or sizes") }
                } else {
                    guard !paxPending else { throw Failure("duplicate PAX header") }
                    paxPending = true
                    pax = attributes
                }
                continue
            }
            if let override = pax["path"] { name = override }
            let size: Int
            if let override = pax["size"] {
                guard let n = Int(override), n >= 0 else { throw Failure("invalid PAX size") }
                size = n
            } else {
                size = headerSize
            }
            pax.removeAll()
            paxPending = false
            if type == 53, name == "." || name == "./" {
                guard size == 0 else { throw Failure("invalid root directory member") }
                continue
            }
            let key = try path(name, directory: type == 53)
            guard seen.insert(key).inserted, size <= Conn.maxBody else { throw Failure("duplicate or oversized Docker archive member") }
            if type == 53 {
                guard size == 0 else { throw Failure("invalid directory in Docker archive") }
                continue
            }
            guard type == 0 || type == 48 else { throw Failure("unsupported Docker archive member type") }
            let target = directory.appendingPathComponent(UUID().uuidString)
            guard FileManager.default.createFile(atPath: target.path, contents: nil, attributes: [.posixPermissions: 0o600]) else { throw Failure("cannot stage archive member") }
            let output = try FileHandle(forWritingTo: target)
            defer { try? output.close() }
            var sha = SHA256()
            var remaining = size
            while remaining > 0 {
                let bytes = try exact(min(remaining, 1 << 20))
                try output.write(contentsOf: bytes)
                sha.update(data: bytes)
                remaining -= bytes.count
            }
            try output.close()
            _ = try exact((512 - size % 512) % 512)
            let digest = Store.hex(sha.finalize())
            if key.hasPrefix("blobs/sha256/") {
                guard blobName(key) == digest else { throw Failure("archive blob digest mismatch") }
            }
            members[key] = Member(file: target, digest: digest, size: size)
        }
    }

    private static func paxAttributes(_ data: Data) throws -> [String: String] {
        let bytes = [UInt8](data)
        var start = 0
        var attributes = [String: String]()
        while start < bytes.count {
            guard let separator = bytes[start...].firstIndex(of: 32), separator > start,
                let length = Int(String(decoding: bytes[start..<separator], as: UTF8.self)), length <= bytes.count - start,
                length > separator - start + 2, bytes[start + length - 1] == 10,
                let equal = bytes[(separator + 1)..<(start + length - 1)].firstIndex(of: 61), equal > separator + 1,
                let key = String(bytes: bytes[(separator + 1)..<equal], encoding: .utf8),
                !key.hasPrefix("GNU.sparse"), key != "linkpath"
            else { throw Failure("invalid or unsupported PAX metadata") }
            // Outer PAX xattrs can include opaque binary values (for example
            // macOS provenance). We do not restore metadata on staged files.
            if key == "path" || key == "size" {
                guard let value = String(bytes: bytes[(equal + 1)..<(start + length - 1)], encoding: .utf8),
                    attributes.updateValue(value, forKey: key) == nil
                else { throw Failure("invalid PAX path or size") }
            }
            start += length
        }
        return attributes
    }
}
