// The API's networks, volumes, images, builds (the classic /build: a tar of the context, built by
// `dockless build`) and archives (docker cp, Testcontainers' copies into a container).
import Darwin
import Foundation

extension API {
    // ---- networks
    static func networkRoute(_ r: Request, _ conn: Conn, _ p: [String]) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        switch (r.method, p.count, p.count > 1 ? p[1] : "") {
        case ("GET", 1, _):
            let f = r.filters
            let ns = networks.values.filter { n in
                if let names = f["name"], !names.contains(where: { n.name.contains($0) }) { return false }
                if let ids = f["id"], !ids.contains(where: { n.id.hasPrefix($0) }) { return false }
                if let d = f["driver"], !d.contains(n.driver) { return false }
                return matchesLabels(n.labels, f["label"])
            }
            conn.json(200, ns.sorted { $0.name < $1.name }.map { $0.inspect })
        case ("POST", 2, "create"):
            let b = r.json
            guard let name = b["Name"] as? String, !name.isEmpty else { throw APIError(400, "network name is required") }
            if network(name)?.name == name { throw APIError(409, "network with name \(name) already exists") }
            let n = Network(id: newID(), name: name, driver: b["Driver"] as? String ?? "bridge", labels: b["Labels"] as? [String: String] ?? [:])
            n.options = b["Options"] as? [String: String] ?? [:]
            n.internal = b["Internal"] as? Bool ?? false
            networks[n.id] = n
            saveNetworks()
            event("network", "create", id: n.id, attrs: ["name": n.name, "type": n.driver])
            conn.json(201, ["Id": n.id, "Warning": ""])
        case ("POST", 2, "prune"):
            let gone = networks.values.filter { n in
                !builtinNetworks.contains(n.name) && !containers.values.contains { $0.networks[n.name] != nil } && matchesLabels(n.labels, r.filters["label"])
            }
            for n in gone { networks[n.id] = nil }
            saveNetworks()
            conn.json(200, ["NetworksDeleted": gone.map { $0.name }])
        case ("GET", 2, let ref):
            guard let n = network(ref) else { throw APIError(404, "network \(ref) not found") }
            conn.json(200, n.inspect)
        case ("DELETE", 2, let ref):
            guard let n = network(ref) else { throw APIError(404, "network \(ref) not found") }
            if builtinNetworks.contains(n.name) { throw APIError(403, "\(n.name) is a pre-defined network and cannot be removed") }
            if let c = containers.values.first(where: { $0.networks[n.name] != nil }) {
                throw APIError(403, "error while removing network: network \(n.name) id \(n.id) has active endpoints (\(c.name))")
            }
            networks[n.id] = nil
            saveNetworks()
            event("network", "destroy", id: n.id, attrs: ["name": n.name, "type": n.driver])
            conn.respond(204)
        case ("POST", 3, let ref) where p[2] == "connect" || p[2] == "disconnect":
            guard let n = network(ref) else { throw APIError(404, "network \(ref) not found") }
            let b = r.json
            let c = try mustContainer(b["Container"] as? String ?? "")
            if p[2] == "connect" {
                let ep = b["EndpointConfig"] as? [String: Any] ?? [:]
                var ls = c.hostConfig["DklLinks"] as? [[String: String]] ?? []
                // a connect again without links keeps the endpoint's (one with them replaces them)
                if c.networks[n.name] == nil || ep["Links"] is [String] { ls.removeAll { $0["Network"] == n.name } }
                for l in ep["Links"] as? [String] ?? [] {  // network connect --link (resolved before anything changes)
                    let (lid, alias) = try resolveLink(l)
                    ls.append(["Id": lid, "Alias": alias, "Network": n.name])
                }
                c.networks[n.name] = Endpoint(aliases: (ep["Aliases"] as? [String] ?? []).filter { $0 != c.name })
                c.hostConfig["DklLinks"] = ls
            } else {
                c.networks[n.name] = nil
                // the links asked on that endpoint went with it (a later connect does not bring them back)
                if let ls = c.hostConfig["DklLinks"] as? [[String: String]] { c.hostConfig["DklLinks"] = ls.filter { $0["Network"] != n.name } }
            }
            c.save()
            writeHosts()
            event("network", p[2], id: n.id, attrs: ["name": n.name, "container": c.id, "type": n.driver])
            conn.respond(200, Data(), type: "text/plain")
        default: throw APIError(404, "page not found: \(r.method) \(r.path)")
        }
        return true
    }

    // ---- volumes
    static func volumeRoute(_ r: Request, _ conn: Conn, _ p: [String]) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        switch (r.method, p.count, p.count > 1 ? p[1] : "") {
        case ("GET", 1, _):
            let f = r.filters
            let vs = volumeNames().compactMap { volume($0) }.filter { v in
                if let names = f["name"], !names.contains(where: { (v["Name"] as! String).contains($0) }) { return false }
                if f["dangling"]?.first == "true" && !volumeUsers(v["Name"] as! String).isEmpty { return false }
                return matchesLabels(v["Labels"] as? [String: String] ?? [:], f["label"])
            }
            conn.json(200, ["Volumes": vs, "Warnings": [String]()])
        case ("POST", 2, "create"):
            let b = r.json
            let name = (b["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? newID()
            try ensureVolume(name, labels: b["Labels"] as? [String: String] ?? [:])
            conn.json(201, volume(name) ?? [:])
        case ("POST", 2, "prune"):
            // as Docker's: unused anonymous volumes, named ones too with all=true
            let all = r.filters["all"]?.first == "true"
            let gone = volumeNames().filter { n in
                volumeUsers(n).isEmpty && matchesLabels(volume(n)?["Labels"] as? [String: String] ?? [:], r.filters["label"])
                    && (all || load(volumeMeta(n))?["Anonymous"] as? Bool == true)
            }
            for n in gone { removeVolume(n) }
            conn.json(200, ["VolumesDeleted": gone, "SpaceReclaimed": 0])
        case ("GET", 2, let name):
            guard let v = volume(name) else { throw APIError(404, "get \(name): no such volume") }
            conn.json(200, v)
        case ("DELETE", 2, let name):
            guard volume(name) != nil else { throw APIError(404, "get \(name): no such volume") }
            if let u = volumeUsers(name).first, !r.flag("force") { throw APIError(409, "remove \(name): volume is in use - [\(u.id)]") }
            removeVolume(name)
            conn.respond(204)
        default: throw APIError(404, "page not found: \(r.method) \(r.path)")
        }
        return true
    }

    // ---- images
    static func imageRoute(_ r: Request, _ conn: Conn, _ p: [String]) throws -> Bool {
        let m = r.method
        if m == "GET" && p.count == 2 && p[1] == "json" {
            let refs = imageRefs()
            var ids = imageIDs()
            if let refFilter = r.filters["reference"] { ids = ids.filter { id in (refs[id] ?? []).contains { t in refFilter.contains { t == $0 || t.hasPrefix($0 + ":") } } } }
            if let lf = r.filters["label"] { ids = ids.filter { matchesLabels((imageConfigJSON($0)["config"] as? [String: Any])?["Labels"] as? [String: String] ?? [:], lf) } }
            if r.filters["dangling"]?.first == "true" { ids = ids.filter { refs[$0] == nil } }
            conn.json(200, ids.map { imageSummary($0, refs[$0] ?? []) })
            return true
        }
        if m == "POST" && p.count == 2 && p[1] == "create" {
            guard var from = r.q("fromImage"), !from.isEmpty else { throw APIError(400, "importing images (fromSrc) is not supported") }
            if let t = r.q("tag"), !t.isEmpty { from += t.hasPrefix("sha256:") ? "@\(t)" : ":\(t)" }
            var arch: String? = nil
            if let pl = r.q("platform"), !pl.isEmpty {
                guard let a = Registry.arch(platform: pl) else { throw APIError(400, "dockless runs linux/arm64 and linux/amd64 images (asked for \(pl))") }
                arch = a
            }
            conn.startChunked()
            conn.chunkJSON(["status": "Pulling from \(familiar(from).split(separator: ":").first ?? "")", "id": Store.Ref(from).tag])
            pullLock.lock()
            defer { pullLock.unlock() }
            do {
                let id = try Registry.pull(from, arch: arch)
                conn.chunkJSON(["status": "Digest: sha256:\(id)"])
                conn.chunkJSON(["status": "Status: Downloaded newer image for \(familiar(from))"])
                lock.lock()
                event("image", "pull", id: familiar(from), attrs: ["name": familiar(from)])
                lock.unlock()
            } catch {
                conn.chunkJSON(["errorDetail": ["message": "\(error)"], "error": "\(error)"])
            }
            conn.endChunked()
            return true
        }
        if m == "POST" && p.count == 2 && p[1] == "prune" {
            conn.json(200, ["ImagesDeleted": [Any](), "SpaceReclaimed": 0])
            return true
        }
        guard p.count >= 2 else { throw APIError(404, "page not found") }
        // a name may hold slashes: images/ghcr.io/o/r:tag/json
        let action = ["json", "tag", "history", "push", "get"].contains(p.last!) && p.count > 2 ? p.last! : ""
        let name = (action.isEmpty ? p[1...] : p[1..<(p.count - 1)]).joined(separator: "/")
        switch (m, action) {
        case ("GET", "json"):
            guard var id = imageID(name) else { throw APIError(404, "No such image: \(name)") }
            if let pl = r.q("platform"), !pl.isEmpty {  // docker image inspect --platform: that platform's image under the name
                let a = try platformArch(pl)
                let ref = name.hasPrefix("sha256:") ? String(name.dropFirst(7)) : name
                guard let d = Store.imageDir(ref, arch: a) else { throw APIError(404, "No such image: \(name) (for linux/\(a))") }
                id = (d as NSString).lastPathComponent
            }
            conn.json(200, imageInspect(id, imageRefs()[id] ?? []))
        case ("GET", "history"):
            guard let id = imageID(name) else { throw APIError(404, "No such image: \(name)") }
            conn.json(200, [["Id": "sha256:\(id)", "Created": 0, "CreatedBy": "", "Tags": imageRefs()[id] ?? [], "Size": imageSize(id), "Comment": ""]])
        case ("POST", "tag"):
            guard let id = imageID(name) else { throw APIError(404, "No such image: \(name)") }
            guard let repo = r.q("repo"), !repo.isEmpty else { throw APIError(400, "repository name required") }
            let t = r.q("tag").flatMap { $0.isEmpty ? nil : $0 } ?? "latest"
            if !Store.copyRef(name, to: "\(repo):\(t)") { Store.setRef("\(repo):\(t)", id) }  // (a tag: its every platform)
            conn.respond(201)
        case ("DELETE", ""):
            guard let id = imageID(name) else { throw APIError(404, "No such image: \(name)") }
            // by a name: its images, every platform's (or those platforms= selects: docker image rm
            // --platform), which go once nothing else names them; by an id, that one
            let byName = !name.hasPrefix("sha256:") && !id.hasPrefix(name)
            let images = Store.refImages(Store.refPath(name))
            var archs: [String]? = nil
            if let ps = r.query["platforms"], !ps.isEmpty {
                archs = try ps.map(platformArch)
            }
            let ids: [String]
            if byName, let archs {
                ids = Array(Set(archs.compactMap { images[$0] })).sorted()
                if ids.isEmpty { throw APIError(404, "No such image: \(name) (for that platform)") }
            } else if let archs, !archs.contains(Store.arch(ofImage: "\(Store.home)/i/\(id)")) {
                throw APIError(404, "No such image: \(name) (for that platform)")
            } else {
                ids = byName ? Array(Set(images.values)).sorted() : [id]
            }
            let refs = imageRefs()
            let named = byName ? ids.filter { (refs[$0] ?? []).count <= 1 } : ids  // (those it is the only name of)
            lock.lock()
            let users = containers.values.filter { c in named.contains { c.imageID == "sha256:\($0)" } }
            lock.unlock()
            if let u = users.first, !r.flag("force") { throw APIError(409, "conflict: unable to delete \(name) - image is being used by container \(u.short)") }
            // the name goes (some platforms of it only: the rest stay under it)
            let whole = !byName || archs == nil || images.keys.allSatisfy { archs!.contains($0) }
            // (what it named when looked at: a platform a pull adds meanwhile stays under it)
            if byName { Store.untag(name, whole ? images : images.filter { archs!.contains($0.key) }) }
            if byName && named.isEmpty {  // one of its names: that goes, the images stay
                conn.json(200, whole ? [["Untagged": familiar(name)]] : [])
                return true
            }
            var out: [[String: Any]] = byName ? (whole ? [["Untagged": familiar(name)]] : []) : (refs[id] ?? []).map { ["Untagged": $0] }
            for i in named where Store.removeImage(i) { out.append(["Deleted": "sha256:\(i)"]) }
            conn.json(200, out)
        default: throw APIError(404, "page not found: \(m) \(r.path)")
        }
        return true
    }

    // a platform the API names (an OCI platform as JSON, {"os":"linux","architecture":"amd64"}, or
    // linux/amd64) as one of Registry.arches: 400 for one dockless has no images of
    static func platformArch(_ p: String) throws -> String {
        let j = (try? JSONSerialization.jsonObject(with: Data(p.utf8))) as? [String: Any]
        let s = j.map { ["\($0["os"] ?? "")", "\($0["architecture"] ?? "")", $0["variant"] as? String].compactMap { $0 }.joined(separator: "/") } ?? p
        guard let a = Registry.arch(platform: s) else { throw APIError(400, "dockless has no images of platform \(p)") }
        return a
    }

    // The zeros a tar lacks after its last entry, when only they are missing: the docker CLI, given a
    // Dockerfile from outside the context, adds it (and a .dockerignore) to the tar and ends the stream
    // with neither that entry's padding nor the end-of-archive blocks. Docker's reader takes that,
    // bsdtar does not. 0: the archive ends as it should; nil: it ends inside an entry's header or
    // data, or is no tar, or has sizes other than its headers' (a PAX size, a GNU sparse file), and
    // stays as it is for bsdtar to judge
    static func tarTail(_ d: Data) -> Int? {
        d.withUnsafeBytes { (b: UnsafeRawBufferPointer) -> Int? in
            var off = 0
            while off + 512 <= b.count {
                let h = b[off..<(off + 512)]
                if h.allSatisfy({ $0 == 0 }) { return 0 }  // the end-of-archive blocks begin
                let f = h.dropFirst(124).prefix(12)  // the size: octal, or base-256 when the first bit is set
                var size = 0
                if let c = f.first, c & 0x80 != 0 {
                    for (i, c) in f.enumerated() {
                        guard size < Int.max >> 8 else { return nil }
                        size = size << 8 | Int(i == 0 ? c & 0x7f : c)
                    }
                } else {
                    for c in f where c != 0 && c != 0x20 {
                        guard (0x30...0x37).contains(c), size < Int.max >> 3 else { return nil }
                        size = size << 3 | Int(c - 0x30)
                    }
                }
                let data = off + 512
                if size > b.count - data { return nil }  // cut inside its data (checked first: no overflow below)
                let type = h[h.startIndex + 156]
                if type == 0x53 { return nil }  // 'S': GNU sparse, whose data is not its size
                if type == 0x78 || type == 0x67 {  // 'x', 'g': PAX records ("LEN KEY=VALUE\n"), which may give the size of what follows
                    var p = data
                    let end = data + size
                    while p < end && b[p] != 0 {
                        var len = 0
                        var q = p
                        while q < end, (0x30...0x39).contains(b[q]), len < 1 << 40 {
                            len = len * 10 + Int(b[q] - 0x30)
                            q += 1
                        }
                        guard q < end, b[q] == 0x20, q > p, len <= end - p, q + 1 < p + len else { return nil }  // (malformed: left alone)
                        let key = b[(q + 1)..<(p + len)].prefix { $0 != 0x3d }
                        if key.elementsEqual("size".utf8) { return nil }
                        p += len
                    }
                }
                let next = data + (size + 511) / 512 * 512
                if next >= b.count { return next - b.count + 1024 }  // the last entry: its padding, then the end
                off = next
            }
            return off == b.count && off > 0 ? 1024 : nil
        }
    }

    // ---- POST /build: the context as a tar, built by `dockless build` (its output streamed as Docker's)
    static func build(_ r: Request, _ conn: Conn) throws -> Bool {
        let ctx = "\(Store.home)/tmp/build-\(newID().prefix(12))"
        Store.mkdirs(ctx)
        defer { Store.rmrf(ctx) }
        let tarFile = "\(ctx).tar"
        try r.body.write(to: URL(fileURLWithPath: tarFile))
        defer { unlink(tarFile) }
        // bsdtar refuses absolute names, .. and extracting through links: the context stays in ctx
        // (its success, and whether it found the input cut short)
        func extract() -> (ok: Bool, short: Bool) {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            p.arguments = ["-xf", tarFile, "-C", ctx]
            p.standardOutput = FileHandle.nullDevice
            let err = Pipe()
            p.standardError = err
            do { try p.run() } catch { return (false, false) }
            var said = Data()  // the last of what it said (the truncation is its last entry's error)
            while case let d = err.fileHandleForReading.availableData, !d.isEmpty { said = (said + d).suffix(4096) }
            p.waitUntilExit()
            return (p.terminationReason == .exit && p.terminationStatus == 0, said.range(of: Data("Truncated input file".utf8)) != nil)
        }
        func putTail(_ tar: Data) throws -> Bool {
            guard let n = tarTail(tar) else { return false }
            if n > 0, let fh = FileHandle(forWritingAtPath: tarFile) {
                defer { try? fh.close() }
                try fh.seekToEnd()
                try fh.write(contentsOf: Data(count: n))
            }
            return true
        }
        // the docker CLI's tar with a Dockerfile from outside the context lacks its tail (tarTail): put
        // on before extracting. compose's classic builder gzips that same tar: only one bsdtar finds
        // cut short (its entries written out already) is unpacked, given the tail and extracted again
        let gzipped = r.body.starts(with: [0x1f, 0x8b])
        if !gzipped { _ = try putTail(r.body) }
        let first = extract()
        if !first.ok {
            guard gzipped, first.short else { throw APIError(400, "the build context is not a tar archive") }
            Store.rmrf(ctx)  // (what the first try left: gone before the archive is unpacked beside it)
            Store.mkdirs(ctx)
            let gz = "\(tarFile).gz"
            defer { unlink(gz) }
            guard rename(tarFile, gz) == 0, Store.run("/usr/bin/gunzip", ["-f", gz], quiet: true) == 0,
                let tar = try? Data(contentsOf: URL(fileURLWithPath: tarFile), options: .alwaysMapped), try putTail(tar)
            else { throw APIError(400, "the build context is not a tar archive") }
            guard extract().ok else { throw APIError(400, "the build context is not a tar archive") }
        }
        unlink(tarFile)  // (extracted: not kept through the build)
        var args = ["build"]
        let tags = r.query["t"] ?? []
        for t in tags where !t.isEmpty { args += ["-t", t] }
        if let f = r.q("dockerfile"), !f.isEmpty { args += ["-f", "\(ctx)/\(f)"] }
        if let t = r.q("target"), !t.isEmpty { args += ["--target", t] }
        if r.flag("nocache") { args.append("--no-cache") }
        if let ba = r.q("buildargs"), let j = try? JSONSerialization.jsonObject(with: Data(ba.utf8)) as? [String: Any] {
            for (k, v) in j where !(v is NSNull) { args += ["--build-arg", "\(k)=\(v)"] }
        }
        if let pl = r.q("platform"), !pl.isEmpty { args += ["--platform", pl] }
        args.append(ctx)
        conn.startChunked()
        var p: [Int32] = [0, 0]
        pipe(&p)
        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_adddup2(&fa, p[1], 1)
        posix_spawn_file_actions_adddup2(&fa, p[1], 2)
        posix_spawn_file_actions_addclose(&fa, p[0])
        let path = Run.selfPath
        let argv = ([path] + args).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, path, &fa, nil, argv, environ)
        close(p[1])
        var last = ""
        if rc == 0 {
            var buf = [UInt8](repeating: 0, count: 8192)
            var pending = Data()
            while true {
                let n = read(p[0], &buf, buf.count)
                if n <= 0 { break }
                pending += buf[0..<n]
                while let nl = pending.firstIndex(of: 10) {
                    let line = String(decoding: pending[..<nl], as: UTF8.self)
                    pending = pending[(nl + 1)...]
                    if !line.isEmpty { last = line }
                    conn.chunkJSON(["stream": line + "\n"])
                }
            }
        }
        close(p[0])
        var st: Int32 = 0
        if rc == 0 { while waitpid(pid, &st, 0) < 0 && errno == EINTR {} }
        if rc != 0 || st != 0 {
            conn.chunkJSON(["errorDetail": ["message": last.isEmpty ? "build failed" : last], "error": last.isEmpty ? "build failed" : last])
        } else if let id = imageID(tags.first(where: { !$0.isEmpty }) ?? last.trimmingCharacters(in: .whitespaces)) {
            conn.chunkJSON(["aux": ["ID": "sha256:\(id)"]])
            conn.chunkJSON(["stream": "Successfully built \(id.prefix(12))\n"])
            for t in tags where !t.isEmpty { conn.chunkJSON(["stream": "Successfully tagged \(familiar(t))\n"]) }
        }
        conn.endChunked()
        return true
    }

    // ---- archives: a path in the container's root (not through its mounts)
    static func containerPath(_ c: Ctr, _ path: String) throws -> String {
        guard path.hasPrefix("/") else { throw APIError(400, "path must be absolute") }
        if let lw = c.lower {  // over an image of layers (to extract into): its directories copied up into the root first
            guard !path.split(separator: "/").contains(".."), let h = Layers.up(lower: lw, upper: c.rootfs, path) else {
                throw APIError(404, "Could not find the file \(path) in container \(c.name)")
            }
            Layers.touch(c.rootfs)  // (its engines see it)
            return h
        }
        let rel = String(path.drop(while: { $0 == "/" }))
        if rel.isEmpty { return c.rootfs }
        guard let h = Store.beneath(c.rootfs, rel) else { throw APIError(404, "Could not find the file \(path) in container \(c.name)") }
        return h
    }
    static func pathStat(_ host: String, _ path: String) -> String? {
        var st = stat()
        guard lstat(host, &st) == 0 else { return nil }
        var mode = Int(st.st_mode & 0o777)
        var b = [CChar](repeating: 0, count: 16)  // the guest's mode, where dockless recorded one (the Mac's file kept usable)
        let n = getxattr(host, "dev.tnayuki.dockless.mode", &b, b.count - 1, 0, XATTR_NOFOLLOW)
        if n > 0, let m = Int(String(decoding: b.prefix(n).map { UInt8(bitPattern: $0) }, as: UTF8.self), radix: 8) { mode = m & 0o777 }
        if (st.st_mode & S_IFMT) == S_IFDIR { mode |= 1 << 31 }
        if (st.st_mode & S_IFMT) == S_IFLNK { mode |= 1 << 27 }
        let link = (st.st_mode & S_IFMT) == S_IFLNK ? ((try? FileManager.default.destinationOfSymbolicLink(atPath: host)) ?? "") : ""
        let j: [String: Any] = [
            "name": (path as NSString).lastPathComponent, "size": Int(st.st_size), "mode": mode, "mtime": iso(Date(timeIntervalSince1970: Double(st.st_mtimespec.tv_sec))),
            "linkTarget": link,
        ]
        return (try? JSONSerialization.data(withJSONObject: j))?.base64EncodedString()
    }
    static func putArchive(_ r: Request, _ conn: Conn, _ ref: String) throws -> Bool {
        lock.lock()
        let c: Ctr
        do { c = try mustContainer(ref) } catch {
            lock.unlock()
            throw error
        }
        lock.unlock()
        let dst = try containerPath(c, r.q("path") ?? "/")
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dst, isDirectory: &isDir), isDir.boolValue else {
            throw APIError(404, "Could not find the file \(r.q("path") ?? "") in container \(c.name)")
        }
        let tarFile = "\(c.cdir)/put-\(newID().prefix(8)).tar"
        try r.body.write(to: URL(fileURLWithPath: tarFile))
        defer { unlink(tarFile) }
        guard Store.run("/usr/bin/tar", ["-xpf", tarFile, "-C", dst], quiet: true) == 0 else { throw APIError(400, "extracting the archive failed") }
        Store.dropPathCache(root: c.rootfs)
        if c.lower != nil { Layers.touch(c.rootfs) }
        conn.respond(200, Data(), type: "text/plain")
        return true
    }
    static func getArchive(_ r: Request, _ conn: Conn, _ ref: String) throws -> Bool {
        lock.lock()
        let c: Ctr
        do { c = try mustContainer(ref) } catch {
            lock.unlock()
            throw error
        }
        lock.unlock()
        let path = r.q("path") ?? "/"
        var host: String
        var out = ""  // over an image of layers: the tree there, both layers, written out to read from
        defer { if !out.isEmpty { Store.rmrf(out) } }
        if let lw = c.lower {
            guard path.hasPrefix("/"), !path.split(separator: "/").contains("..") else { throw APIError(400, "path must be absolute") }
            out = "\(c.cdir)/get-\(newID().prefix(8))"
            Store.mkdirs(out)
            let base = (path as NSString).lastPathComponent
            host = "\(out)/\(base.isEmpty || base == "/" ? "root" : base)"
            guard Layers.export(lower: lw, upper: c.rootfs, path, to: host, depth0: r.method == "HEAD") else {
                throw APIError(404, "Could not find the file \(path) in container \(c.name)")
            }
        } else {
            host = try containerPath(c, path)
        }
        guard let st = pathStat(host, path) else { throw APIError(404, "Could not find the file \(path) in container \(c.name)") }
        if r.method == "HEAD" {
            conn.respond(200, Data(), type: "application/x-tar", headers: ["X-Docker-Container-Path-Stat": st])
            return true
        }
        let parent = (host as NSString).deletingLastPathComponent
        let base = (host as NSString).lastPathComponent
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        p.arguments = ["--no-xattrs", "--no-mac-metadata", "-cf", "-", "-C", parent, base]  // (Docker's archives carry no Mac attributes: the client would try to set them)
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        try p.run()
        conn.startChunked(type: "application/x-tar", headers: ["X-Docker-Container-Path-Stat": st])
        while true {
            let d = pipe.fileHandleForReading.availableData
            if d.isEmpty { break }
            if !conn.chunk(d) {  // the client went: tar is not left blocked on a full pipe
                p.terminate()
                try? pipe.fileHandleForReading.close()
                break
            }
        }
        p.waitUntilExit()
        conn.endChunked()
        return true
    }
}
