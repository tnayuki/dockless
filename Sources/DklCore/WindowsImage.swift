// windows/amd64 images. Their layers go into the store Linux images use (layers/ and chains/, docs/storage.md),
// read in as they are pulled, the compressed blobs not kept: a Windows layer's Files/ is the tree (C:), its
// Hives/ (the registry deltas a Windows docker build writes) kept beside, under windows/images/amd64/hives,
// UtilityVM/ (Hyper-V isolation's) left out. The image's record (its config, manifest digest and top chain) is
// under windows/images/amd64/refs, apart from Linux images: Linux's listing, run and build do not see it. A
// reference becomes visible only once every layer is in.
import CDockless
import CryptoKit
import DocklessKit
import Foundation

enum WindowsImage {
    static var root: String { "\(Store.home)/windows/images/amd64" }
    static func refPath(_ name: String) -> String {
        let r = Store.Ref(name)
        return root + "/refs/" + Store.sha256(Data("\(r.registry)/\(r.repo):\(r.tag)".utf8))
    }
    // a chain's Hives/ (its top layer's)
    static func hivesDir(_ chain: String) -> String { root + "/hives/" + chain.dropFirst(chain.hasPrefix("sha256:") ? 7 : 0) }

    static func importLayer(parent: String?, blob: String, diffID: String, out: String, hives: String) throws {
        var err = [CChar](repeating: 0, count: 512)
        guard dkl_windows_layer_import(parent, blob, String(diffID.dropFirst(7)), out, hives, &err, err.count) == 0 else {
            throw Failure(String(decoding: err.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
        }
    }

    static func pull(_ name: String, progress: (String, String) -> Void) throws -> String {
        let image = try Registry.metadata(name, os: "windows", arch: "amd64")
        guard let layers = image.manifest["layers"] as? [[String: Any]],
            let cfg = try JSONSerialization.jsonObject(with: image.config) as? [String: Any],
            let fs = cfg["rootfs"] as? [String: Any], let ids = fs["diff_ids"] as? [String],
            ids.count == layers.count, ids.allSatisfy(Store.validDigest)
        else { throw Failure("invalid Windows rootfs") }
        let chains = Store.chainIDs(ids).map { String($0.dropFirst(7)) }
        let op = "wpull.\(Store.sha256(image.config).prefix(16))"
        Store.withLayersLock(exclusive: false) { Store.pin(op, chains, layers: ids) }  // (no sweep takes them meanwhile)
        defer { Store.unpin(op) }
        Store.mkdirs("\(Store.home)/chains")
        Store.mkdirs("\(Store.home)/layers")
        Store.mkdirs(root + "/refs")
        Store.mkdirs(root + "/hives")
        let blobs = root + "/blobs"
        Store.mkdirs(blobs)
        var total: UInt64 = 0
        var parent: String? = nil
        for (i, layer) in layers.enumerated() {
            guard let digest = layer["digest"] as? String, Store.validDigest(digest),
                let size = Registry.size(layer), size <= Registry.maxBlob
            else { throw Failure("invalid Windows layer descriptor") }
            total += size
            let chain = "\(Store.home)/chains/\(chains[i])"
            try Store.withLock(String(digest.dropFirst(7))) {
                if Layers.chainOK(chain) && Store.exists(Store.home + "/tar-metadata/" + ids[i].dropFirst(7)) {
                    progress(digest, "Already exists")
                    return
                }
                progress(digest, "Pulling fs layer")
                let blob = try image.client.blob(digest, size: size, directory: blobs)
                defer { unlink(blob) }  // (read in: the compressed layer is not kept)
                progress(digest, "Download complete")
                do {
                    try importLayer(parent: parent, blob: blob, diffID: ids[i], out: chain, hives: hivesDir(chains[i]))
                } catch { throw Failure("Windows layer \(i + 1): \(error)") }
                progress(digest, "Pull complete")
            }
            parent = chain
        }
        let manifest = Store.sha256(image.raw)
        let config = Store.sha256(image.config)
        let record: [String: Any] = [
            "Id": "sha256:" + config, "RepoTags": [name], "Os": "windows", "Architecture": "amd64",
            "OsVersion": image.platform["os.version"] ?? "", "Size": total, "Config": cfg["config"] ?? [:],
            "RootFS": ["Type": "layers", "Layers": ids] as [String: Any],
            "RepoDigests": ["\(image.client.ref.registry)/\(image.client.ref.repo)@sha256:\(manifest)"],
        ]
        try JSONSerialization.data(withJSONObject: record).write(to: URL(fileURLWithPath: refPath(name)), options: .atomic)
        return manifest
    }

    static func inspect(_ name: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: refPath(name)) else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    // every chain a Windows image's record names (the layer sweep keeps them)
    static func liveChains() -> (chains: [String], layers: [String]) {
        var chains: [String] = []
        var layers: [String] = []
        for f in (try? FileManager.default.contentsOfDirectory(atPath: root + "/refs")) ?? [] {
            guard let data = FileManager.default.contents(atPath: root + "/refs/" + f),
                let r = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                let ids = (r["RootFS"] as? [String: Any])?["Layers"] as? [String], ids.allSatisfy(Store.validDigest)
            else { continue }
            chains += Store.chainIDs(ids).map { String($0.dropFirst(7)) }
            layers += ids.map { String($0.dropFirst(7)) }
        }
        return (chains, layers)
    }

    // the image's top chain, its every layer in: nil when it is not (pulled by an older dockless, or swept)
    static func topChain(_ ids: [String]) -> String? {
        guard !ids.isEmpty, ids.allSatisfy(Store.validDigest) else { return nil }
        let chain = "\(Store.home)/chains/\(Store.chainIDs(ids).last!.dropFirst(7))"
        return Layers.chainOK(chain) ? chain : nil
    }

    // the registry deltas of an image's layers (their Hives/), the lowest first: the directories that have any
    static func deltaDirs(_ ids: [String]) -> [String] {
        Store.chainIDs(ids).map { hivesDir($0) }.filter { !((try? FileManager.default.contentsOfDirectory(atPath: $0)) ?? []).isEmpty }
    }
    // a container's, as its image's were when it was made (c/<id>/hives)
    static func deltaDirs(container id: String) -> [String] {
        ((try? String(contentsOfFile: "\(Store.containerDir(id))/hives", encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
    }

    // A container's root: a name store over the image's top chain, as a Linux container's (Store.createContainer).
    // The image is its record as the create read it: a pull may have given the name another since.
    static func createContainer(_ name: String, record: [String: Any], id: String) throws {
        let cdir = Store.containerDir(id)
        Store.mkdirs(cdir)
        try "windows \(name)\n".write(toFile: "\(cdir)/image", atomically: true, encoding: .utf8)  // first: one cut short is still a container to remove
        try Store.withLayersLock(exclusive: false) {
            guard let ids = (record["RootFS"] as? [String: Any])?["Layers"] as? [String], let chain = topChain(ids) else {
                throw Failure("Windows image \(name) has no layers here: pull it again")
            }
            try deltaDirs(ids).map { $0 + "\n" }.joined().write(toFile: "\(cdir)/hives", atomically: true, encoding: .utf8)
            try "\(chain)\n".write(toFile: "\(cdir)/lower", atomically: true, encoding: .utf8)
        }
        let root = Store.storeRoot(id)
        let tmp = "\(root).tmp"
        Store.mkdirs("\(Store.home)/store.noindex/c")
        Store.removeRoot(tmp)
        Store.mkdirs(tmp)
        chmod(tmp, 0o755)
        guard Layers.createStore(tmp, dev: false) else { throw Failure("\(tmp): cannot make a name store") }
        if rename(tmp, root) != 0 { throw Failure("\(root): \(String(cString: strerror(errno)))") }
    }
}
