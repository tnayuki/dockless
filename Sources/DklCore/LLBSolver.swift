import Darwin
import DocklessKit
import Foundation

extension Build.Builder {
    static let proxyKeys = ["HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY"]

    // ProxyEnv is supplied only to RUN. Its value must not invalidate that
    // step or leak into the input digests of every subsequent operation.
    private static func execProxy(_ meta: LLBMessage) throws -> [String] {
        let proxy = try meta.message(5)
        try proxy.check([1, 2, 3, 4, 5])
        var env: [String] = []
        for (index, key) in proxyKeys.enumerated() where !proxy.all(index + 1).isEmpty {
            let value = try proxy.text(index + 1)
            if !value.isEmpty { env += [key + "=" + value, key.lowercased() + "=" + value] }
        }
        return env
    }

    // LLB inputs name immutable results. Each vertex gets a fresh upper, even
    // when two operations start from the same input.
    func solve(_ graph: LLBGraph, noCache: Bool) throws -> (String, String) {
        beginSolve()
        defer { endSolve() }
        var refs: [String: Int] = [:]
        var cacheDigests = graph.rewritten
        for vertex in graph.vertices {
            let done = graph.names[vertex.digest].flatMap { progress?($0) } ?? (vertex.kind == 2 ? progress?("RUN") : nil)
            var cached = false
            defer { done?(cached: cached) }
            let op = vertex.op
            let inputs = vertex.inputs.map { refs[$0]! }
            let payload = try op.message(vertex.kind)
            var arch = targetArch
            if !op.all(10).isEmpty {
                let platform = try op.message(10)
                try platform.check([1, 2, 3])
                let variant = platform.all(3).isEmpty ? "" : "/" + (try platform.text(3))
                arch = try Build.architecture(platform.text(2) + "/" + platform.text(1) + variant)
            }
            var st: Stage
            if vertex.kind == 3 {
                try payload.check([1, 2])
                guard inputs.isEmpty else { throw Failure("LLB: unexpected source input") }
                let source = try payload.text(1)
                if source.hasPrefix("dockless-ref://") {
                    try payload.check([1])
                    let reference = String(source.dropFirst("dockless-ref://".count))
                    guard let producer = links[reference] else { throw Failure("unknown linked build result") }
                    st = try fromStage(producer.value(), arch: arch, snapshot: true)
                } else if source.hasPrefix("dockless-image://") {
                    try payload.check([1])
                    let id = String(source.dropFirst("dockless-image://".count))
                    guard Store.isID(id) else { throw Failure("invalid build snapshot") }
                    st = try fromStage(id, arch: arch, snapshot: true)
                } else if source.hasPrefix("oci-layout://") {
                    guard let buildSession else { throw Failure("LLB: missing OCI layout session") }
                    let attrs = try Bk_SourceOp(serializedBytes: op.one(3)).attrs
                    guard attrs.keys.allSatisfy({ ["oci.session", "oci.store"].contains($0) }), let store = attrs["oci.store"] else {
                        throw Failure("LLB: invalid OCI layout attributes")
                    }
                    let ref = String(source.dropFirst("oci-layout://".count))
                    let image = try OCIInput.load(ref, store: store, platform: arch, session: buildSession)
                    let id = Store.sha256(image.config)
                    st = try fromStage(id, arch: Store.arch(ofImage: Store.home + "/i/" + id), snapshot: true)
                } else if source.hasPrefix("docker-image://") {
                    var mode = ""
                    for attr in payload.all(2) {
                        let pair = try LLBMessage(attr)
                        let key = try pair.text(1)
                        if key == "image.resolvemode" { mode = try pair.text(2) }
                        guard ["image.resolvemode", "image.recordtype", "image.checksum"].contains(key) else { throw Failure("LLB: unsupported image attribute \(key)") }
                    }
                    let image = String(source.dropFirst("docker-image://".count))
                    guard !image.isEmpty else { throw Failure("LLB: missing image reference") }
                    if let checksum = try Bk_SourceOp(serializedBytes: op.one(3)).attrs["image.checksum"],
                        !Store.validDigest(checksum) || Store.Ref(image).tag != checksum
                    {
                        throw Failure("LLB: unpinned policy image checksum")
                    }
                    if mode.isEmpty && checkedImages[vertex.digest] == nil {
                        st = try fromStage(image, arch: arch)
                    } else {
                        let dir = try sources.imageDirectory(image, arch: arch, mode: mode, session: buildSession, checked: checkedImages[vertex.digest])
                        st = try fromStage((dir as NSString).lastPathComponent, arch: arch, snapshot: true)
                    }
                } else if source.hasPrefix("http://") || source.hasPrefix("https://") {
                    var attrs: [String: String] = [:]
                    for entry in payload.all(2) {
                        let pair = try LLBMessage(entry)
                        let key = try pair.text(1)
                        guard ["http.filename", "http.perm", "http.uid", "http.gid", "http.checksum"].contains(key) else {
                            throw Failure("LLB: unsupported HTTP attribute \(key)")
                        }
                        attrs[key] = try pair.text(2)
                    }
                    guard let url = URL(string: source), url.host != nil, url.user == nil, url.password == nil else { throw Failure("LLB: invalid HTTP URL") }
                    let name = try Self.httpFileName(url, override: attrs["http.filename"])
                    guard
                        let mode = mode_t(attrs["http.perm"] ?? "0600", radix: 8), mode <= 0o7777,
                        let uid = UInt32(attrs["http.uid"] ?? "0"), let gid = UInt32(attrs["http.gid"] ?? "0")
                    else { throw Failure("LLB: invalid HTTP file attributes") }
                    let file = try sources.http(source, checksum: attrs["http.checksum"]) {
                        if url.host?.lowercased() == "buildkit-session" {
                            guard let buildSession else { throw Failure("missing upload session") }
                            return try SessionCall.upload(buildSession, path: url.path, to: scratch("upload"))
                        }
                        return try download(source, checksum: attrs["http.checksum"])
                    }
                    let fd = open(file, O_RDONLY | O_CLOEXEC)
                    guard fd >= 0 else { throw Failure("LLB: cannot read HTTP download") }
                    defer { close(fd) }
                    st = try fromStage("scratch", arch: arch)
                    guard try Self.stageStore(st).file("/" + name, from: fd, mode: mode, uid: Int(uid), gid: Int(gid)) == 0 else {
                        throw Failure("LLB: cannot store HTTP download")
                    }
                    try Self.commit(&st)
                    Self.keyNext(&st.key, st.diffs.joined(separator: ","))
                    st.snap = st.key
                    Self.sourceMade(&st)
                } else if source.hasPrefix("local://") || source.hasPrefix("git://") {
                    let root: String
                    if source == "local://context" && !ctx.isEmpty {
                        root = ctx
                    } else if let sourceRoot {
                        root = try sourceRoot(payload)
                    } else {
                        throw Failure("LLB: missing source provider")
                    }
                    // The frontend needs the real client session to read local
                    // inputs. Keep its transient ID out of downstream cache
                    // keys. The selected files and their content are keyed below.
                    if source.hasPrefix("local://") {
                        let stable = try payload.replacing(2) { bytes in
                            let entry = try LLBMessage(bytes)
                            switch try entry.text(1) {
                            case "local.session": return entry.replacing(2) { _ in Data("dockless".utf8) }
                            case "local.unique": return nil
                            default: return bytes
                            }
                        }
                        let normalized = op.replacing(3) { _ in stable }
                        cacheDigests[vertex.digest] = "sha256:" + Store.sha256(normalized)
                    }
                    var ignore: [Pattern] = []
                    var follow: [String]?
                    var include: [String]?
                    for attr in payload.all(2) where source.hasPrefix("local://") {
                        let entry = try LLBMessage(attr)
                        let key = try entry.text(1)
                        switch key {
                        case "local.differ", "local.unique", "local.sharedkeyhint", "local.session": break
                        case "local.followpaths": follow = try JSONDecoder().decode([String].self, from: entry.one(2))
                        case "local.includepattern": include = try JSONDecoder().decode([String].self, from: entry.one(2))
                        case "local.excludepatterns":
                            let patterns = try JSONDecoder().decode([String].self, from: entry.one(2))
                            ignore = patterns.compactMap(Self.pattern)
                        default: throw Failure("LLB: unsupported local attribute \(key)")
                        }
                    }
                    st = try fromStage("scratch", arch: arch)
                    // only what the build reads (the frontend's paths of COPY and ADD), as BuildKit's
                    // client sends: the key below, so a change elsewhere in the context keeps the cache
                    var including: [[String]]?
                    if follow != nil || include != nil {
                        let paths = (include ?? []).map { Self.cleanPath($0).split(separator: "/").map(String.init) } + Self.followPaths(root, follow ?? [])
                        including = paths.isEmpty || paths.contains { $0.isEmpty } ? nil : paths  // (none given: all, as fsutil)
                    }
                    try Self.importContext(root, into: Self.stageStore(st), excluding: ignore, including: including)
                    try Self.commit(&st)
                    // The staging tar includes the time of each copy. Use the
                    // COPY checksum of the filtered tree so later builds can
                    // reuse the result without changing the image's diff IDs.
                    let digest = try Layers.copySource(st.lower, "/", firstLayer: false, dry: true).digest
                    Self.keyNext(&st.key, "context-v1|" + Store.hex(digest))
                    st.snap = st.key
                    st.local = true
                    Self.sourceMade(&st)
                } else {
                    throw Failure("LLB: unsupported source \(source)")
                }
            } else {
                let base: Int
                if vertex.kind == 2 {
                    try payload.check([1, 2, 5], [3, 4])
                    guard let first = payload.all(2).first else { throw Failure("LLB: missing root") }
                    let root = try LLBMessage(first)
                    try root.check([2, 3], [1, 4, 5, 6])
                    guard try root.text(3) == "/", root.all(2).isEmpty, root.int(4) == 0, root.int(5) == 0, root.int(6) == 0,
                        [0, 2].contains(payload.int(3)), payload.int(4) == 0  // (NetMode UNSET, NONE)
                    else { throw Failure("LLB: unsupported mount, network or security mode") }
                    base = root.int(1)
                } else {
                    try payload.check([2])
                    guard let first = payload.all(2).first else { throw Failure("LLB: empty FileOp") }
                    base = try LLBMessage(first).int(1)
                }
                guard base == -1 || inputs.indices.contains(base) else { throw Failure("LLB: invalid base input") }
                st = Stage(arch: arch, pin: pin)
                st.root = "\(sdir)/\(stages.count)"
                if base >= 0 {
                    let parent = stages[inputs[base]]
                    st.chain = parent.chain
                    st.diffs = parent.diffs
                    st.steps = parent.steps
                    st.notes = parent.notes
                    st.baseLayers = parent.baseLayers
                }
                let layersBefore = st.diffs.count
                var proxy: [String] = []
                var normalized: Data?
                if vertex.kind == 2 {
                    let meta = try payload.message(1)
                    if !meta.all(5).isEmpty {
                        proxy = try Self.execProxy(meta)
                        let stripped = meta.replacing(5) { _ in nil }
                        normalized = op.replacing(2) { _ in payload.replacing(1) { _ in stripped } }
                    }
                }
                if vertex.inputs.contains(where: { cacheDigests[$0] != nil }) {
                    let current = try normalized.map { try LLBMessage($0) } ?? op
                    normalized = try current.replacing(1) { bytes in
                        let input = try LLBMessage(bytes)
                        guard let digest = cacheDigests[try input.text(1)] else { return bytes }
                        return input.replacing(1) { _ in Data(digest.utf8) }
                    }
                }
                if let normalized { cacheDigests[vertex.digest] = "sha256:" + Store.sha256(normalized) }
                st.key = cacheDigests[vertex.digest] ?? vertex.digest
                // A policy session may change per build. Re-run each proxied exec,
                // with separate keys for its results and downstream operations.
                if vertex.kind == 2 && proxyNetwork && payload.int(3) != 2 {
                    Self.keyNext(&st.key, "llb-proxy-v1|" + pin)
                    cacheDigests[vertex.digest] = "sha256:" + st.key
                }
                Self.keyNext(&st.key, "llb-v4|\(arch)|" + (try contentKeys(vertex.kind == 2 ? nil : payload, inputs)).joined(separator: "|"))
                try Self.resetRoot(&st)
                let skip = noCache || graph.uncached.contains(vertex.digest) || (vertex.kind == 2 && proxyNetwork && payload.int(3) != 2)
                let detail = graph.names[vertex.digest] ?? (vertex.kind == 2 ? "RUN" : "File operation")
                if try skip || !(Self.cacheHit(&st, detail: detail) || externalCache?.restore(&st) == true) {
                    if vertex.kind == 2 {
                        let meta = try payload.message(1)
                        try meta.check([1, 2, 3, 4, 5, 6, 9], [11])
                        let argv = try meta.all(1).map(LLBMessage.string)
                        guard !argv.isEmpty else { throw Failure("LLB: empty argv") }
                        var exec = st
                        exec.workdir = meta.all(3).isEmpty ? "/" : try meta.text(3)
                        exec.user = meta.all(4).isEmpty ? "" : try meta.text(4)
                        let mounts = try llbMounts(payload, inputs)
                        let (volumes, extra, undo) = try prepareMounts(exec, mounts)
                        defer { undo.reversed().forEach { $0() } }
                        let stubs = try mounts.filter { $0.targetGiven }.flatMap { try Self.stubs(exec, $0.target) }
                        let hosts = try meta.all(6).map { raw in
                            let entry = try LLBMessage(raw)
                            let name = try entry.text(1)
                            let ip = try entry.text(2)
                            var address = in6_addr()
                            guard !name.isEmpty, name.utf8.allSatisfy({ (33...126).contains($0) && $0 != 35 }),
                                inet_pton(AF_INET, ip, &address) == 1 || inet_pton(AF_INET6, ip, &address) == 1
                            else { throw Failure("invalid extra host") }
                            return ip + "\t" + name
                        }
                        let limits: [[String: Any]] = try meta.all(9).map { bytes in
                            let limit = try LLBMessage(bytes)
                            try limit.check([1], [2, 3])
                            guard limit.int(2) >= -1, limit.int(3) >= -1 else { throw Failure("LLB: invalid ulimit") }
                            return ["Name": try limit.text(1), "Soft": limit.int(2), "Hard": limit.int(3)]
                        }
                        var env = try meta.all(2).map(LLBMessage.string) + extra
                        let explicit = Set(env.map { $0.prefix { $0 != "=" } })
                        env += proxy.filter { !explicit.contains($0.prefix { $0 != "=" }) }
                        try run(exec, argv, volumes: volumes, hosts: hosts, limits: limits, env: env, offline: payload.int(3) == 2, step: done)
                        if try Self.removeStubs(exec, stubs) { Layers.touch(exec.root) }
                    } else {
                        try applyFiles(payload.all(2), inputs: inputs, to: st)
                    }
                    try Self.cacheStore(&st, detail: detail)
                } else {
                    cached = true
                }
                // (a step from a cache entry of an older dockless may have no layer); its layer's time: when the snapshot was
                // first made, as the cache entry for its key was written (or the external cache's record)
                st.steps.append(st.diffs.count > layersBefore ? st.madeAt ?? st.cachedAt ?? ImageTimes.now() : nil)
                externalCache?.collect(st)
                st.notes.append(
                    vertex.kind == 2
                        ? (try? payload.message(1).all(1).map(LLBMessage.string)).map { "mount / from exec " + $0.joined(separator: " ") } : nil)
            }
            refs[vertex.digest] = stages.count
            stages.append(st)
        }
        guard let result = stages.last else { throw Failure("LLB: no result") }
        self.result = result
        let inline = try externalCache?.inlineCache(for: result.diffs, arch: result.arch)
        let config = try resultConfig?(result, inline) ?? Self.config(result, created: Self.created(result, noCache: noCache), inlineCache: inline)
        if let hold = holdResult {
            Store.withLayersLock(exclusive: false) {
                if retainScanVertices {
                    Store.pin(hold, Array(Set(stages.compactMap(\.chain))), layers: Array(Set(stages.flatMap(\.diffs))))
                } else {
                    Store.pin(hold, result.chain.map { [$0] } ?? [], layers: result.diffs)
                }
            }
            held = Build.Held(config: config, chain: result.chain, steps: result.steps)
            return (result.arch, Store.sha256(config))
        }
        let id = try Store.registerLayers(chain: result.chain, config: config, tag: nil, hold: holdImage)
        // which steps made layers, for the history of a frontend's image of this result (ImageTimes)
        ImageTimes.writeSteps(result.steps, to: "\(Store.home)/i/\(id)")
        return (result.arch, id)
    }

    // a source's layer (a download's, a local or Git source's files), made now: its step's time
    private static func sourceMade(_ st: inout Stage) {
        st.steps = st.diffs.isEmpty ? [nil] : [ImageTimes.now()]
        st.notes = [nil]
    }

    // The inputs' keys. A local source a FileOp only copies from is keyed by the contents of what it
    // copies (as BuildKit's content checksum of a COPY's sources), not by all its files: a change
    // elsewhere in the context keeps the step's cache. A copy with include or exclude patterns, an
    // owner looked up in the source, a path through a symbolic link or one not found keeps the
    // source's own key.
    private func contentKeys(_ fileOp: LLBMessage?, _ inputs: [Int]) throws -> [String] {
        var keys = inputs.map { stages[$0].key }
        guard let fileOp else { return keys }
        let actions = try fileOp.all(2).map(LLBMessage.init)
        // the inputs a named owner is looked up in (a copy's owner, field 3; a mkfile's or mkdir's, 4)
        var owners = Set<Int>()
        for action in actions {
            for (kind, field) in [(4, 3), (5, 4), (6, 4)] where !action.all(kind).isEmpty {
                let item = try action.message(kind)
                guard !item.all(field).isEmpty else { continue }
                let owner = try item.message(field)
                for n in [1, 2] where !owner.all(n).isEmpty {
                    let option = try owner.message(n)
                    if !option.all(1).isEmpty { owners.insert(try option.message(1).int(2)) }
                }
            }
        }
        for (k, index) in inputs.enumerated() where stages[index].local && !owners.contains(k) {
            var copies: [LLBMessage] = []
            var onlyCopied = true
            for action in actions {
                if action.int(1) == k { onlyCopied = false }
                if action.int(2) == k {
                    if action.all(4).isEmpty { onlyCopied = false } else { copies.append(try action.message(4)) }
                }
            }
            guard onlyCopied, !copies.isEmpty, (try? Self.stageStore(stages[index])) != nil else { continue }
            let lower = stages[index].lower
            let upper = stages[index].root
            var digests: [String] = []
            var keyed = true
            for copy in copies {
                // (patterns select within what is copied: the whole source's key)
                guard copy.all(12).isEmpty, copy.all(13).isEmpty, copy.all(16).isEmpty else {
                    keyed = false
                    break
                }
                let source = Self.cleanPath(try copy.text(1))
                // what the copy takes: a wildcard's matches, as it expands them
                guard let paths = try? (copy.int(9) == 0 ? [source] : Self.copyPaths(source, chain: lower, upper: upper, first: false, allowEmpty: true))
                else {
                    keyed = false
                    break
                }
                digests.append(source + ":")
                for path in paths {
                    // (where its links lead, as the copy follows them)
                    guard let real = try? Layers.resolve(lower: lower, upper: upper, path, last: copy.int(5) != 0),
                        let d = try? Layers.copySource(lower, real, firstLayer: false, dry: true).digest
                    else {
                        keyed = false
                        break
                    }
                    digests.append(path + (real == path ? "" : ">" + real) + "=" + Store.hex(d))
                }
                if !keyed { break }
            }
            if keyed { keys[k] = "copy-content-v2|" + digests.joined(separator: ",") }
        }
        return keys
    }

    private func llbMounts(_ payload: LLBMessage, _ inputs: [Int]) throws -> [Mount] {
        var mounts: [Mount] = []
        for raw in payload.all(2).dropFirst() {
            let item = try LLBMessage(raw)
            try item.check([2, 3, 19, 20, 21, 22], [1, 4, 5, 6, 24])
            let dest = try item.text(3)
            // BuildKit omits Output on secret mounts, which decode as zero.
            let noOutput = item.int(4) == -1 || ([1, 2].contains(item.int(6)) && item.int(4) == 0)
            guard dest.hasPrefix("/"), Self.cleanPath(dest) == dest, dest != "/", noOutput else {
                throw Failure("LLB: unsupported mount destination or output")
            }
            var mount = Mount(target: dest, readonly: item.int(5) != 0, targetGiven: true)
            if !item.all(2).isEmpty { mount.source = try item.text(2) }
            let source = item.int(1)
            if source != -1 {
                guard inputs.indices.contains(source) else { throw Failure("LLB: invalid mount input") }
                mount.input = inputs[source]
            }
            switch item.int(6) {
            case 0:
                guard mount.input != nil else { throw Failure("LLB: empty bind mount") }
            case 1:
                let secret = try item.message(21)
                mount.type = "secret"
                mount.id = try secret.text(1)
                guard let mode = mode_t(exactly: secret.int(4)), UInt32(exactly: secret.int(2)) != nil, UInt32(exactly: secret.int(3)) != nil else {
                    throw Failure("LLB: invalid secret attributes")
                }
                mount.mode = mode
                mount.uid = secret.int(2)
                mount.gid = secret.int(3)
                mount.required = secret.int(5) == 0
            case 2:
                guard source == -1, mount.input == nil else { throw Failure("LLB: invalid SSH source") }
                let ssh = try item.message(22)
                try ssh.check([1], [2, 3, 4, 5])
                guard let mode = mode_t(exactly: ssh.int(4)), mode <= 0o777, UInt32(exactly: ssh.int(2)) != nil, UInt32(exactly: ssh.int(3)) != nil else {
                    throw Failure("LLB: invalid SSH attributes")
                }
                mount.type = "ssh"
                mount.id = ssh.all(1).isEmpty ? "default" : try ssh.text(1)
                mount.uid = ssh.int(2)
                mount.gid = ssh.int(3)
                mount.mode = mode
                mount.required = ssh.int(5) == 0
            case 3:
                let cache = try item.message(20)
                mount.type = "cache"
                mount.id = cache.all(1).isEmpty ? dest : try cache.text(1)
                let sharing = ["shared", "private", "locked"]
                guard sharing.indices.contains(cache.int(2)) else { throw Failure("LLB: invalid cache sharing") }
                mount.sharing = sharing[cache.int(2)]
            case 4:
                mount.type = "tmpfs"
                guard mount.input == nil, !mount.readonly else { throw Failure("LLB: unsupported tmpfs input") }
                if !item.all(19).isEmpty {
                    let options = try item.message(19)
                    try options.check([], [1])
                    mount.tmpfsSize = options.int(1)
                    guard mount.tmpfsSize >= 0 else { throw Failure("LLB: negative tmpfs size") }
                }
            default: throw Failure("LLB: unsupported mount type")
            }
            mounts.append(mount)
        }
        for raw in payload.all(5) {
            let secret = try LLBMessage(raw)
            mounts.append(try Mount(type: "secret", id: secret.text(1), required: secret.int(3) == 0, env: secret.text(2)))
        }
        return mounts
    }
}
