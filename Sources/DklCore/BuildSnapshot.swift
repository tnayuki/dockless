import Darwin
import DocklessKit
import Foundation

extension Build.Builder {
    // an empty tree (the source an image with no layers gives)
    static func emptyRoot(in dir: String) throws -> String {
        let root = "\(dir)/empty"
        Store.mkdirs(root)
        guard chmod(root, 0o755) == 0 else { throw Failure("cannot set stage root mode at \(root)") }
        return root
    }
    // Retain one immutable host copy per selection. The selector can name a
    // file, so only create its parent and let the layer reader create the root.
    static func chainRoot(_ lower: String, in dir: String, path: String = "/") throws -> String {
        let key = Store.sha256(Data((lower + "\0" + path).utf8))
        let out = "\(dir)/chain-\(key)"
        let root = out + "/root"
        if Store.exists(out + "/.done") { return root }
        Store.rmrf(out)
        Store.mkdirs(out)
        guard Layers.export(lower: lower, upper: nil, path, to: root), Store.exists(root) else {
            throw Failure("\(path): could not be read from its stage")
        }
        try Data().write(to: URL(fileURLWithPath: out + "/.done"))
        return root
    }
    // a step's result, by its key: the stage's chain and diff IDs (lines: the chain's ID or "-", then the diff IDs)
    static func cachePath(_ key: String) -> String { "\(Store.home)/b/lcache/\(key)" }
    // beside a cache entry: the layer times of its steps before it (ImageTimes), as the build that made
    // it had them, so a hit gives its chain the times that go with it
    // (an entry, its steps' times and its own time read and written in one hold of locks/lcache: a
    // rebuild of the key meanwhile does not give one build's chain another's times)
    static func cacheStepsPath(_ key: String) -> String { cachePath(key) + ".steps" }
    static func cacheUsagePath(_ key: String) -> String { cachePath(key) + ".usage" }
    static func cacheHit(_ st: inout Stage, detail: String = "") throws -> Bool {
        let key = st.key
        let pin = st.pin
        let hit = try Store.withLock("lcache") { () -> (String?, [String], [String?]?, String?)? in
            let text = (try? String(contentsOfFile: cachePath(key), encoding: .utf8)) ?? ""
            let lines = text.split(separator: "\n").map(String.init)
            guard let top = lines.first, top == "-" || Store.isID(top) else { return nil }
            let lower = top == "-" ? nil : "\(Store.home)/chains/\(top)"
            let diffs = Array(lines.dropFirst())
            // Pin the cache key with its chain and layers before releasing the
            // lookup lock. Prune uses this same lock order.
            let here = Store.withLayersLock(exclusive: false) {
                guard lower.map(Layers.chainOK) ?? true,
                    diffs.allSatisfy({ Store.validDigest($0) && Store.exists("\(Store.home)/layers/\($0.dropFirst(7))") })
                else { return false }
                Store.pin(pin, lower.map { [$0] } ?? [], layers: diffs, cacheKeys: [key])
                return true
            }
            guard here else { return nil }
            try CacheMetadata.touch(cacheUsagePath(key), entry: cachePath(key), detail: detail)
            return (lower, diffs, ImageTimes.readSteps(file: cacheStepsPath(key)), ImageTimes.fileTime(cachePath(key)))
        }
        guard let (lower, diffs, steps, time) = hit else { return false }
        st.chain = lower
        try resetRoot(&st)
        st.diffs = diffs
        st.snap = key
        if let steps { st.steps = steps }
        st.cachedAt = time
        return true
    }
    // a new snapshot for the key: the image times kept for the old one go with it; a step that
    // changed nothing still makes a layer, an empty one, as BuildKit's snapshot of it does
    static func cacheStore(_ st: inout Stage, detail: String = "") throws {
        try commit(&st, empty: true)
        let top = st.chain.map { ($0 as NSString).lastPathComponent } ?? "-"
        let key = st.key
        st.cachedAt = try Store.withLock("lcache") { [st] in
            Store.mkdirs("\(Store.home)/b/lcache")
            Store.rmrf(createdDir(key))
            ImageTimes.writeSteps(st.steps, file: cacheStepsPath(key))
            try ([top] + st.diffs).joined(separator: "\n").appending("\n").write(toFile: cachePath(key), atomically: true, encoding: .utf8)
            Store.withLayersLock(exclusive: false) { Store.pin(st.pin, [], cacheKeys: [key]) }
            try CacheMetadata.touch(cacheUsagePath(key), entry: cachePath(key), detail: detail, reset: true)
            return ImageTimes.fileTime(cachePath(key))
        }
        st.snap = st.key
    }
    // The root holds only the changes since the last commit.
    static func resetRoot(_ st: inout Stage) throws {
        st.lower = try Store.effectiveLower(st.chain)
        Store.removeRoot(st.root)
        guard mkdir(st.root, 0o755) == 0, chmod(st.root, 0o755) == 0 else { throw Failure("cannot make stage root at \(st.root)") }
        if !Layers.createStore(st.root, dev: false) { throw Failure("cannot create stage store at \(st.root)") }
    }
    static func stageStore(_ st: Stage) throws -> Layers.Stage {
        guard !st.lower.isEmpty else { throw Failure("missing lower table for stage at \(st.root)") }
        return try Layers.Stage(lower: st.lower, upper: st.root)
    }
    // what a stage changed (its root) made a layer on its chain, the root then empty (empty: a layer
    // even for no change, the empty archive's)
    static func commit(_ st: inout Stage, empty: Bool = false) throws {
        let unchanged = try stageStore(st).isEmpty  // (a store that cannot be opened refused either way)
        if unchanged && !empty { return }
        let chains = "\(Store.home)/chains"
        Store.mkdirs(chains)
        Store.mkdirs("\(Store.home)/layers")
        // (made and pinned in one hold of the lock: a sweep never sees the chain unpinned)
        let w = try Store.withLayersLock(exclusive: false) { () throws -> (diff: String, chain: String) in
            let w = try Layers.commit(parent: st.chain, upper: st.root, chains: chains)
            Store.pin(st.pin, [w.chain], layers: [w.diff])  // (until the build is done)
            return w
        }
        st.diffs.append("sha256:\(w.diff)")
        st.chain = "\(chains)/\(w.chain)"
        try resetRoot(&st)
    }
    // a directory made in the stage, the image’s directories on the way copied up
    static func layerDir(_ st: Stage, _ guest: String) throws -> String? {
        _ = try stageStore(st)
        return Layers.up(lower: st.lower, upper: st.root, guest.isEmpty ? "/" : guest, mkdirs: true)
    }
    static func createdDir(_ snap: String) -> String { "\(Store.home)/b/created/\(snap)" }

    func scratch(_ prefix: String) -> String {
        serial += 1
        return "\(dir)/\(prefix)\(serial)"
    }

    // a path inside such a root, refusing ".." and links on the way and at the end (a stage's link must
    // not mount or copy the Mac's files)
    static func inside(_ root: String, _ path: String) throws -> String {
        let rel = String(cleanPath(path).dropFirst())
        guard let p = Store.beneath(root, rel) else { throw Failure("\(path): leaves its root") }
        var sb = stat()
        if !rel.isEmpty && lstat(p, &sb) == 0 && (sb.st_mode & S_IFMT) == S_IFLNK { throw Failure("\(path): is a symbolic link") }
        return p
    }
}
