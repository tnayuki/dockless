import Darwin
import DocklessKit
import Foundation

extension Build.Builder {
    // One lock per ID across both layouts. Shared users release it as soon as the cache is ready.
    func cacheMount(_ m: Mount, undo: inout [() -> Void]) throws -> String {
        let paths = Store.cachePaths(m.id)
        let failure = Failure("--mount id=\(m.id): cannot lock the cache")
        Store.mkdirs("\(Store.home)/b/mounts")
        guard let use = Store.cacheMountUseLock(paths.old, exclusive: false) else { throw failure }
        undo.append { close(use) }
        let fd = open(paths.old + ".lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw failure }
        var keep = false
        defer { if !keep { close(fd) } }
        while flock(fd, m.sharing == "private" ? LOCK_EX | LOCK_NB : LOCK_EX) != 0 {
            if errno == EINTR { continue }
            guard m.sharing == "private", errno == EWOULDBLOCK else { throw failure }
            let tmp = scratch("c")
            try makeCache(m, at: tmp)
            undo.append { Store.removeRoot(tmp) }
            return tmp
        }
        if m.sharing != "shared" {
            keep = true
            undo.append { close(fd) }
        }
        for path in [paths.old, paths.store] {
            var sb = stat()
            if lstat(path, &sb) != 0 {
                if errno == ENOENT { continue }
                throw Failure("--mount id=\(m.id): cannot inspect \(path)")
            }
            guard sb.st_mode & S_IFMT == S_IFDIR else { throw Failure("--mount id=\(m.id): \(path) is not a directory") }
            if path == paths.store {
                guard Layers.isStore(path) else { throw Failure("--mount id=\(m.id): cannot read cache store at \(path)") }
            }
            try CacheMetadata.touch(paths.old + ".usage", entry: path, detail: "cache mount " + m.id)
            return path
        }
        Store.mkdirs("\(Store.home)/store.noindex/m")
        try makeCache(m, at: paths.store)
        try CacheMetadata.touch(paths.old + ".usage", entry: paths.store, detail: "cache mount " + m.id, reset: true)
        return paths.store
    }

    // LLB inputs are committed snapshots. Check the selector in the index
    // before exporting a bind or seeding a cache directly from the layers.
    private func mountSource(_ index: Int, _ source: String) throws -> (chain: String?, path: String, directory: Bool) {
        guard stages.indices.contains(index) else { throw Failure("LLB: invalid mount input") }
        let stage = stages[index]
        let path = Self.cleanPath(source)
        let store = try Self.stageStore(stage)
        var prefix = ""
        for component in path.split(separator: "/") {
            prefix += "/" + component
            let type = store.mode(prefix) & UInt32(S_IFMT)
            guard type != UInt32(S_IFLNK), prefix == path || type == 0 || type == UInt32(S_IFDIR) else {
                throw Failure("\(source): invalid mount source")
            }
        }
        return (stage.chain, path, store.mode(path) & UInt32(S_IFMT) == UInt32(S_IFDIR))
    }

    // Publish the cache after its contents, mode and owner are in place.
    func makeCache(_ m: Mount, at path: String) throws {
        let tmp = path + "." + UUID().uuidString
        let failure = Failure("--mount id=\(m.id): cannot initialize the cache at \(path)")
        let mode = m.mode ?? 0o755
        let uid = m.uid ?? 0
        let gid = m.gid ?? 0
        var published = false
        defer { if !published { Store.removeRoot(tmp) } }
        var copied = false
        if let input = m.input {
            let src = try mountSource(input, m.source)
            try Layers.volume(lower: src.chain, upper: nil, src.path, at: tmp)
            copied = src.chain != nil && src.directory
        } else if !Layers.createStore(tmp, dev: false) {
            throw failure
        }
        if !copied && !Layers.setRoot(tmp, mode: mode, uid: uid, gid: gid) { throw failure }
        guard renamex_np(tmp, path, UInt32(RENAME_EXCL)) == 0 else { throw failure }
        published = true
    }

    // One request per lock, in the same order for every RUN.
    static func cacheOrder(_ mounts: [Mount]) -> [(String, Mount)] {
        var requests: [String: Mount] = [:]
        for m in mounts where m.type == "cache" {
            let key = Store.cachePaths(m.id).old
            if var first = requests[key] {
                if first.sharing == "shared" || m.sharing == "locked" { first.sharing = m.sharing }
                requests[key] = first
            } else {
                requests[key] = m
            }
        }
        return requests.sorted { $0.key < $1.key }
    }

    // the -v options and environment a RUN's mounts become, and what to undo after it
    func prepareMounts(_ st: Stage, _ mounts: [Mount]) throws -> (volumes: [String], env: [String], undo: [() -> Void]) {
        _ = try Self.stageStore(st)
        var heldCaches: [String: String] = [:]
        var vols: [String] = []
        var env: [String] = []
        var undo: [() -> Void] = []
        var ok = false
        defer { if !ok { undo.reversed().forEach { $0() } } }
        for m in mounts {
            guard !m.target.contains(":") else { throw Failure("--mount target=\(m.target): no colons") }
            if let o = mounts.first(where: { $0.target != m.target && m.target.hasPrefix($0.target + "/") }) {
                throw Failure("--mount target=\(m.target) is inside another mount (\(o.target)): not supported")
            }
        }
        for (key, m) in Self.cacheOrder(mounts) {
            heldCaches[key] = try cacheMount(m, undo: &undo)
        }
        for m in mounts {
            switch m.type {
            case "bind":
                guard let input = m.input else { throw Failure("LLB: empty bind mount") }
                let selection = try mountSource(input, m.source)
                let src: String
                if let chain = selection.chain {
                    src = try Self.chainRoot(chain, in: dir, path: selection.path)
                } else {
                    guard selection.path == "/" else { throw Failure("--mount source=\(m.source): not found") }
                    src = try Self.emptyRoot(in: dir)
                }
                if !m.readonly {
                    let c = scratch("m")
                    if clonefile(src, c, UInt32(CLONE_NOOWNERCOPY)) != 0 && Store.run("/bin/cp", ["-R", "-p", src, c], quiet: true) != 0 {
                        throw Failure("--mount source=\(m.source): cannot copy")
                    }
                    undo.append { Store.rmrf(c) }
                    vols.append("\(c):\(m.target)")
                } else {
                    vols.append("\(src):\(m.target):ro")
                }
            case "cache":
                let host = heldCaches[Store.cachePaths(m.id).old]!
                vols.append("\(host):\(m.target)\(m.readonly ? ":ro" : "")")
            case "tmpfs":
                let t = scratch("t")
                guard mkdir(t, 0o700) == 0 else { throw Failure("cannot create temporary mount") }
                undo.append { Store.rmrf(t) }
                guard chmod(t, 0o1777) == 0 else { throw Failure("cannot set temporary mount mode") }
                vols.append("\(t):\(m.target):tmpfs=\(m.tmpfsSize)")
            case "ssh":
                guard let buildSession else { throw Failure("SSH mount requires a build session") }
                if let socket = try SSHMount.open(m, session: buildSession) {
                    undo.append { socket.stop() }
                    vols.append("\(socket.path):\(m.target):ro")
                }
            case "secret":
                // a private copy (mode 0600 on the Mac, the mount's mode for the guest) mounted read-only and
                // removed after the step, or a variable for the step only: never in the root or the cache
                guard var value = try secretProvider?(m.id) else {
                    if m.required { throw Failure("secret \(m.id) is required") }
                    continue
                }
                if let e = m.env { env.append("\(e)=\(String(decoding: value, as: UTF8.self))") }
                if m.env != nil && !m.targetGiven { continue }
                mkdir("\(dir)/s", 0o700)
                serial += 1
                let f = "\(dir)/s/\(serial)"
                let fd = open(f, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
                guard fd >= 0 else { throw Failure("secret \(m.id): \(String(cString: strerror(errno)))") }
                undo.append { unlink(f) }
                let n = value.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
                close(fd)
                value.resetBytes(in: 0..<value.count)
                guard n == value.count else { throw Failure("secret \(m.id): write failed") }
                _ = GuestMetadata.setMode(f, m.mode ?? 0o400)
                if (m.uid ?? 0) != 0 || (m.gid ?? 0) != 0 {
                    _ = GuestMetadata.setOwner(f, uid: m.uid ?? 0, gid: m.gid ?? 0)
                }
                vols.append("\(f):\(m.target):ro")
            default: throw Failure("--mount type=\(m.type) is not supported")
            }
        }
        guard vols.count <= 32 else { throw Failure("RUN: more than 32 mounts") }
        ok = true
        return (vols, env, undo)
    }

    // the places dockless makes in the root for mounts that land where nothing is (deepest first), so that
    // those still empty after the step can go: the layer keeps no mount points, as BuildKit's
    static func stubs(_ st: Stage, _ guest: String) throws -> [String] {
        let s = try stageStore(st)
        var out: [String] = []
        var g = ""
        var missing = false
        for c in guest.split(separator: "/") {
            g += "/" + c
            if missing || s.mode(g) == 0 {
                missing = true
                out.append(g)
            }
        }
        return out.reversed()
    }
    static func removeStubs(_ st: Stage, _ paths: [String]) throws -> Bool {
        let s = try stageStore(st)
        var removed = false
        for p in paths.sorted(by: { $0.count > $1.count }) where s.removeEmpty(p) { removed = true }
        return removed
    }
}
