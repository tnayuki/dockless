// Networks, volumes, images and archives.
import Darwin
import DocklessKit
import Foundation
import Synchronization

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
            try Egress.check(n.options)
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
        case ("POST", 3, let ref) where p[2] == "egress":  // (dockless's own: dockless egress allow, remove, list)
            guard let n = network(ref) else { throw APIError(404, "network \(ref) not found") }
            guard let list = n.options[Egress.option] else {
                throw APIError(409, "network \(n.name) has no list of allowed hosts: create one with docker network create -o \(Egress.option)=LIST")
            }
            let made = try Egress.change(list, allow: r.json["Allow"] as? [String] ?? [], remove: r.json["Remove"] as? [String] ?? [])
            if made != list, r.json["Allow"] != nil || r.json["Remove"] != nil {  // (a list only asked for: nothing written)
                n.options[Egress.option] = made
                do {
                    try saveNetworksOrThrow()
                    try writeReach()
                } catch {
                    n.options[Egress.option] = list
                    saveNetworks()
                    try? writeReach()
                    throw error
                }
            }
            conn.json(200, ["Allow": made.split(separator: ",").map(String.init)])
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
            if networkOwner(c) !== c {  // (its networks are that container's)
                throw APIError(403, "container sharing network namespace with another container or host cannot be connected to any other network")
            }
            let (networksBefore, configBefore) = (c.networks, c.hostConfig)
            if p[2] == "connect" {
                // (one that shares c's network too)
                if containers.values.contains(where: { $0.windows && networkOwner($0) === c }) { try windowsNetworks([n.name]) }
                if n.name == "none" ? !c.networks.isEmpty : c.networks["none"] != nil { throw APIError(403, noneAlone) }
                // (its engine's sandbox was closed to the outside as it started, and does not open again; nor is a helper
                // started later. One it has takes what the new network allows at once)
                if leadsOutside(n) || n.options[Egress.option] != nil, keptIn(c), launched(c),
                    let spec = (try? Data(contentsOf: URL(fileURLWithPath: c.specPath))).flatMap({ try? JSONDecoder().decode(MonitorSpec.self, from: $0) }),
                    case let options = spec.args.prefix(while: { $0 != c.rootfs }), options.contains("--no-outbound"), !options.contains("--egress")
                {
                    throw APIError(409, "Container \(c.id) was started without the access \(n.name) gives: stop it, connect it to \(n.name) and start it again")
                }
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
            do { try writeReach() } catch {
                (c.networks, c.hostConfig) = (networksBefore, configBefore)
                try? writeReach()
                throw error
            }
            c.save()
            shareNetworks(c)
            writeHosts()
            event("network", p[2], id: n.id, attrs: ["name": n.name, "container": c.id, "type": n.driver])
            conn.respond(200, Data(), type: "text/plain")
        default: throw APIError(404, "page not found: \(r.method) \(r.path)")
        }
        return true
    }

    static let noneAlone = "container cannot be connected to multiple networks with one of the networks in private (none) mode"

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
            // since= and before=: images made after or before the one named, by the configs' times (one
            // without a time is neither; a named one without, no bound)
            let configs = Dictionary(uniqueKeysWithValues: ids.map { ($0, imageConfigJSON($0)) })
            func created(_ cfg: [String: Any]) -> Time? { (cfg["created"] as? String).flatMap(time) }
            for (key, later) in [("since", true), ("before", false)] {
                for name in r.filters[key] ?? [] {
                    guard let other = imageID(name) else { throw APIError(404, "No such image: \(name)") }
                    guard let t = created(configs[other] ?? imageConfigJSON(other)) else { continue }
                    ids = ids.filter { id in created(configs[id]!).map { later ? $0 > t : $0 < t } ?? false }
                }
            }
            let seconds = configs.mapValues(imageCreated)
            ids.sort { seconds[$0]! != seconds[$1]! ? seconds[$0]! > seconds[$1]! : $0 < $1 }  // newest first, as Docker's
            let digests = imageDigests()
            conn.json(200, ids.map { imageSummary($0, refs[$0] ?? [], digests: digests[$0] ?? [], config: configs[$0]) })
            return true
        }
        if m == "POST" && p.count == 2 && p[1] == "create" {
            guard var from = r.q("fromImage"), !from.isEmpty else { throw APIError(400, "importing images (fromSrc) is not supported") }
            if let t = r.q("tag"), !t.isEmpty { from += t.hasPrefix("sha256:") ? "@\(t)" : ":\(t)" }
            // windows/amd64: its layers read into the store, its record apart from Linux images' (WindowsImage)
            let windows = r.q("platform").map(platformName) == "windows/amd64"
            var arch: String? = nil
            if let pl = r.q("platform"), !pl.isEmpty, !windows {
                guard let a = Registry.arch(platform: pl) else {
                    throw APIError(400, "dockless runs \(Registry.platforms) images and pulls windows/amd64 ones (asked for \(pl))")
                }
                arch = a
            }
            conn.startChunked()
            conn.chunkJSON(["status": "Pulling from \(familiar(from).split(separator: ":").first ?? "")", "id": Store.Ref(from).tag])
            pullLock.lock()
            defer { pullLock.unlock() }
            do {
                let id: String
                if windows {
                    id = try WindowsImage.pull(from) { digest, status in
                        conn.chunkJSON(["id": String(digest.dropFirst(7).prefix(12)), "status": status])
                    }
                } else {
                    id = try Registry.pull(from, arch: arch)
                }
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
        case ("GET", "json"), ("GET", "history"):
            if action == "json" && (r.q("platform").map(platformName) == "windows/amd64" || (r.q("platform") == nil && imageID(name) == nil)) {
                guard let image = WindowsImage.inspect(name) else { throw APIError(404, "No such image: \(name)") }
                conn.json(200, image)
                return true
            }
            guard var id = imageID(name) else { throw APIError(404, "No such image: \(name)") }
            if let pl = r.q("platform"), !pl.isEmpty {  // docker image inspect/history --platform: that platform's image under the name
                let a = try platformArch(pl)
                let ref = name.hasPrefix("sha256:") ? String(name.dropFirst(7)) : name
                guard let d = Store.imageDir(ref, arch: a) else { throw APIError(404, "No such image: \(name) (for linux/\(a))") }
                id = (d as NSString).lastPathComponent
            }
            conn.json(
                200,
                action == "json"
                    ? imageInspect(id, imageRefs()[id] ?? [], digests: imageDigests()[id] ?? []) : imageHistory(id, (imageRefs()[id] ?? []).filter { !$0.contains("@") }))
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
            let images = Store.namedImages(name).images
            // (a platform a digest names only as recorded under a tag: the digest goes from it, the image
            // stays with the tag; one its own reference file names goes once nothing else names it)
            let explicit = Set(Store.refImages(Store.refPath(name)).values)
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
            let named = byName ? ids.filter { explicit.contains($0) && (refs[$0] ?? []).count <= 1 } : ids  // (those it is the only name of)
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
    static func platformName(_ p: String) -> String {
        let j = (try? JSONSerialization.jsonObject(with: Data(p.utf8))) as? [String: Any]
        return j.map { ["\($0["os"] ?? "")", "\($0["architecture"] ?? "")", $0["variant"] as? String].compactMap { $0 }.joined(separator: "/") } ?? p
    }

    static func platformArch(_ p: String) throws -> String {
        let s = platformName(p)
        guard let a = Registry.arch(platform: s) else { throw APIError(400, "dockless has no images of platform \(p)") }
        return a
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
        var mode = Int(GuestMetadata.mode(host, st) & 0o777)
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
        if let lw = c.lower, Layers.isStore(c.rootfs) {  // a name store: extracted into it as Linux keeps names
            let path = r.q("path") ?? "/"
            guard path.hasPrefix("/"), !path.split(separator: "/").contains("..") else { throw APIError(400, "path must be absolute") }
            let tarFile = "\(c.cdir)/put-\(newID().prefix(8)).tar"
            try r.body.write(to: URL(fileURLWithPath: tarFile))
            defer { unlink(tarFile) }
            lock.lock()
            c.storeWriters += 1
            lock.unlock()
            defer {
                lock.lock()
                c.storeWriters -= 1
                lock.unlock()
            }
            do {
                defer { Layers.touch(c.rootfs) }  // earlier entries survive a later extraction error
                try Layers.put(lower: lw, upper: c.rootfs, path, tar: tarFile)
            } catch let f as Failure {
                if f.message == "no such directory" { throw APIError(404, "Could not find the file \(path) in container \(c.name)") }
                throw APIError(400, f.message)
            }
            conn.respond(200, Data(), type: "text/plain")
            return true
        }
        let dst = try containerPath(c, r.q("path") ?? "/")
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dst, isDirectory: &isDir), isDir.boolValue else {
            throw APIError(404, "Could not find the file \(r.q("path") ?? "") in container \(c.name)")
        }
        let tarFile = "\(c.cdir)/put-\(newID().prefix(8)).tar"
        try r.body.write(to: URL(fileURLWithPath: tarFile))
        defer { unlink(tarFile) }
        let status = Store.run("/usr/bin/tar", ["-xpf", tarFile, "-C", dst], quiet: true)
        Layers.touch(c.rootfs)  // (even a failed extraction may have written files)
        guard status == 0 else { throw APIError(400, "extracting the archive failed") }
        conn.respond(200, Data(), type: "text/plain")
        return true
    }
    // out of a name store: the tar written from its table (Linux's names, owners and modes), not from host files
    static func getStoreArchive(_ r: Request, _ conn: Conn, _ c: Ctr, _ lw: String, _ path: String) throws -> Bool {
        guard path.hasPrefix("/"), !path.split(separator: "/").contains("..") else { throw APIError(400, "path must be absolute") }
        guard let s = Layers.stat(lower: lw, upper: c.rootfs, path) else { throw APIError(404, "Could not find the file \(path) in container \(c.name)") }
        let fmt = s.mode & UInt32(S_IFMT)
        var mode = Int(s.mode & 0o777)
        if fmt == UInt32(S_IFDIR) { mode |= 1 << 31 }
        if fmt == UInt32(S_IFLNK) { mode |= 1 << 27 }
        let base = (path as NSString).lastPathComponent
        let top = base.isEmpty || base == "/" ? "root" : base
        let j: [String: Any] = [
            "name": base, "size": Int(s.size), "mode": mode,
            "mtime": iso(Date(timeIntervalSince1970: Double(s.mtime))), "linkTarget": s.link,
        ]
        let st = (try? JSONSerialization.data(withJSONObject: j))?.base64EncodedString() ?? ""
        if r.method == "HEAD" {
            conn.respond(200, Data(), type: "application/x-tar", headers: ["X-Docker-Container-Path-Stat": st])
            return true
        }
        let upper = c.rootfs
        return try streamArchive(conn, stat: st) { fd in Layers.tar(lower: lw, upper: upper, path, top: top, to: fd) }
    }

    static func streamArchive(_ conn: Conn, stat: String, write: @escaping @Sendable (Int32) -> Bool) throws -> Bool {
        var p: [Int32] = [0, 0]
        guard pipe(&p) == 0 else { throw APIError(500, "pipe: \(String(cString: strerror(errno)))") }
        for fd in p { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
        let wr = p[1]
        let success = Mutex(false)
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            let ok = write(wr)
            close(wr)
            success.withLock { $0 = ok }
            done.signal()
        }
        let complete = conn.archiveChunks(from: p[0], stat: stat)
        close(p[0])  // a disconnected client's writer gets EPIPE
        done.wait()
        guard complete, success.withLock({ $0 }) else { return false }
        conn.endChunked()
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
        if let lw = c.lower, Layers.isStore(c.rootfs) { return try getStoreArchive(r, conn, c, lw, path) }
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
        return try streamArchive(conn, stat: st, process: p)
    }

    static func streamArchive(_ conn: Conn, stat: String, process p: Process) throws -> Bool {
        let pipe = Pipe()
        for end in [pipe.fileHandleForReading, pipe.fileHandleForWriting] { _ = fcntl(end.fileDescriptor, F_SETFD, FD_CLOEXEC) }
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        try p.run()
        let complete = conn.archiveChunks(from: pipe.fileHandleForReading.fileDescriptor, stat: stat)
        try? pipe.fileHandleForReading.close()
        if !complete && p.isRunning { p.terminate() }
        p.waitUntilExit()
        guard complete, p.terminationReason == .exit, p.terminationStatus == 0 else { return false }
        conn.endChunked()
        return true
    }
}
