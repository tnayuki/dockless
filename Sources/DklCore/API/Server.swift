// `dockless serve`: the Docker Engine API on a unix socket, so Docker's own tools (the docker CLI, docker
// compose, Testcontainers, devcontainers) run their containers on dockless. A thread per connection.
import Darwin
import Foundation

public enum Serve {
    public static func monitor(_ spec: String) -> Int32 { Monitor.main(spec) }

    // `dockless serve [--socket PATH] [--idle SECONDS] [--launchd]`: --idle ends the server once no client
    // has been connected for that long (containers go on: their monitors keep them); --launchd takes
    // the listening socket launchd made (`dockless service install`) and is idle after 10 seconds unless told.
    // A launchd server whose program is replaced (brew upgrade, a new build) ends once no request is being
    // answered, clients connected or not (an idle keep-alive connection kept one going for days), for launchd
    // to start the new one on the next connection: it would go on with the old code, and with an upgrade's
    // staged directory gone, no dkl-amd64 beside it
    public static func main(_ argv: [String]) throws -> Int32 {
        var sock = "\(Store.home)/docker.sock"
        var idle: Double?
        var launchd = false
        var it = argv.makeIterator()
        while let a = it.next() {
            switch a {
            case "--socket", "-H":
                guard let v = it.next() else { throw Failure("\(a) needs a path") }
                sock = v.hasPrefix("unix://") ? String(v.dropFirst(7)) : v
            case "--idle":
                guard let v = it.next(), let n = Double(v), n > 0 else { throw Failure("--idle needs a number of seconds") }
                idle = n
            case "--launchd": launchd = true
            case "--unsupported-log":  // (make compat's: Unsupported.archive)
                guard let v = it.next(), !v.isEmpty else { throw Failure("--unsupported-log needs a path") }
                let p = v.hasPrefix("/") ? v : FileManager.default.currentDirectoryPath + "/" + v
                setenv(Unsupported.logVariable, p, 1)
            default: throw Failure("serve: unknown option \(a)")
            }
        }
        signal(SIGPIPE, SIG_IGN)
        Store.mkdirs(API.dir)
        // one server per store, whatever its socket: the state is its alone
        let lk = open("\(API.dir)/serve.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard lk >= 0, flock(lk, LOCK_EX | LOCK_NB) == 0 else { throw Failure("another dockless serve is using \(Store.home)") }
        Store.mkdirs(API.netDir)
        API.lock.lock()
        API.loadNetworks()
        API.loadContainers()
        API.writeHosts()
        for c in API.containers.values where c.state == "running" || c.state == "restarting" { API.watch(c) }  // their monitors' events, again
        API.lock.unlock()

        let fd: Int32
        if launchd {
            var fds = UnsafeMutablePointer<Int32>(bitPattern: 1)!  // (set by the call)
            var n = 0
            guard launch_activate_socket("Listeners", &fds, &n) == 0, n > 0 else { throw Failure("serve --launchd: no socket from launchd") }
            fd = fds[0]
            free(fds)
            idle = idle ?? 10
        } else {
            fd = try listen(sock)
            warn("dockless serve: listening on \(sock)\n  export DOCKER_HOST=unix://\(sock)")
        }
        let program = launchd ? programStamp() : nil
        if idle != nil || program != nil {
            Thread.detachNewThread {
                while true {
                    sleep(1)
                    let now = program != nil ? programStamp() : nil
                    let replaced = now != nil && now != program  // (none there: an upgrade halfway, not yet)
                    API.lock.lock()
                    let quiet = idle.map { API.clients == 0 && Date().timeIntervalSince(API.lastClient) >= $0 } ?? false
                    if replaced && API.busy == 0 { warn("dockless serve: \(Run.selfPath) is a new program; ending for launchd to start it") }
                    if quiet || (replaced && API.busy == 0) { exit(0) }  // launchd starts the next one on the next connection (held: no request begins meanwhile)
                    API.lock.unlock()
                }
            }
        }
        while true {
            let c = accept(fd, nil, nil)
            if c < 0 {
                if errno == EINTR { continue }
                throw Failure("accept: \(String(cString: strerror(errno)))")
            }
            let conn = Conn(c)
            API.lock.lock()
            API.clients += 1
            API.lock.unlock()
            Thread.detachNewThread {
                API.serveConnection(conn)
                API.lock.lock()
                API.clients -= 1
                API.lastClient = Date()
                API.lock.unlock()
            }
        }
    }

    // this program's file as it is now (the symlink it was run by followed again): device, inode, size,
    // modification time; nil when there is none
    static func programStamp() -> [Int]? {
        var st = stat()
        guard stat(Run.selfPath, &st) == 0 else { return nil }
        return [Int(st.st_dev), Int(st.st_ino), Int(st.st_size), st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec]
    }

    // a socket of the user's alone at path (it runs anything as them); a stale one taken over, a live
    // one or anything else refused
    static func listen(_ sock: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure("socket: \(String(cString: strerror(errno)))") }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        guard sock.utf8.count < MemoryLayout.size(ofValue: addr.sun_path) else { throw Failure("\(sock): path too long for a unix socket") }
        withUnsafeMutableBytes(of: &addr.sun_path) { b in
            for (i, c) in sock.utf8.enumerated() { b[i] = c }
        }
        if API.connect(sock).map({ close($0) }) != nil { throw Failure("\(sock): another server is listening") }
        var st = stat()
        if lstat(sock, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFSOCK else { throw Failure("\(sock) exists and is not a socket") }
            unlink(sock)
        }
        let old = umask(0o077)
        let b = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        umask(old)
        guard b == 0, Darwin.listen(fd, 128) == 0 else { throw Failure("\(sock): \(String(cString: strerror(errno)))") }
        return fd
    }
}

extension API {
    static func serveConnection(_ conn: Conn) {
        // busy from a request's first line (a build context's upload too) to its answer's end
        var counted = false
        func done() {
            guard counted else { return }
            lock.lock()
            busy -= 1
            lock.unlock()
            counted = false
        }
        while let req = conn.readRequest(begun: {
            lock.lock()
            busy += 1
            lock.unlock()
            counted = true
        }) {
            defer { done() }
            if let l = ProcessInfo.processInfo.environment["DOCKLESS_API_LOG"] {  // 1: to stderr; a path: to that file
                let line = "dockless serve: \(req.method) \(req.rawPath)"
                if l.hasPrefix("/"), let h = FileHandle(forWritingAtPath: l) ?? (FileManager.default.createFile(atPath: l, contents: nil) ? FileHandle(forWritingAtPath: l) : nil) {
                    h.seekToEndOfFile()
                    h.write(Data((line + "\n").utf8))
                    try? h.close()
                } else {
                    warn(line)
                }
            }
            do {
                if try !route(req, conn) { break }  // a stream or a hijack: the connection is done after it
            } catch let e as APIError {
                conn.error(e)
            } catch {
                conn.error(APIError(500, "\(error)"))
            }
        }
        done()  // (a request cut off halfway)
        conn.closed = true
    }

    // true when the connection can take another request
    static func route(_ r: Request, _ conn: Conn) throws -> Bool {
        let p = r.path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        let m = r.method
        func ok(_ obj: Any, _ status: Int = 200) -> Bool {
            conn.json(status, obj)
            return true
        }
        func noContent(_ status: Int = 204) -> Bool {
            conn.respond(status)
            return true
        }
        switch (m, p.first ?? "", p.count) {
        case ("GET", "_ping", 1), ("HEAD", "_ping", 1):
            conn.respond(
                200, m == "HEAD" ? Data() : Data("OK".utf8), type: "text/plain; charset=utf-8",
                headers: ["Builder-Version": "1", "Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"])
            return true
        case ("GET", "version", 1): return ok(versionInfo())
        case ("GET", "info", 1):
            lock.lock()
            defer { lock.unlock() }
            return ok(info())
        case ("GET", "events", 1): return events(r, conn)
        case ("GET", "system", 2) where p[1] == "df": return ok(["LayersSize": 0, "Images": [Any](), "Containers": [Any](), "Volumes": [Any](), "BuildCache": [Any]()])
        case (_, "containers", _): return try containerRoute(r, conn, p)
        case (_, "exec", _): return try execRoute(r, conn, p)
        case (_, "images", _): return try imageRoute(r, conn, p)
        case ("POST", "build", 1): return try build(r, conn)
        case ("POST", "build", 2) where p[1] == "prune": return ok(Store.pruneBuildCache())
        case (_, "networks", _): return try networkRoute(r, conn, p)
        case (_, "volumes", _): return try volumeRoute(r, conn, p)
        case ("GET", "distribution", _): throw APIError(404, "distribution inspection is not supported")
        default: throw APIError(404, "page not found: \(m) \(r.path)")
        }
    }

    // ---- containers
    static func containerRoute(_ r: Request, _ conn: Conn, _ p: [String]) throws -> Bool {
        let m = r.method
        if p.count == 2 && p[1] == "json" && m == "GET" {
            lock.lock()
            defer { lock.unlock() }
            conn.json(200, listContainers(r))
            return true
        }
        if p.count == 2 && p[1] == "create" && m == "POST" {
            let (id, warnings) = try create(r)
            conn.json(201, ["Id": id, "Warnings": warnings])
            return true
        }
        if p.count == 2 && p[1] == "prune" && m == "POST" {
            lock.lock()
            let gone = containers.values.filter { $0.state != "running" && $0.state != "restarting" && matchesLabels($0.labels, r.filters["label"]) }.map { $0.id }
            lock.unlock()
            for id in gone { try? remove(id, force: false, volumes: false) }
            conn.json(200, ["ContainersDeleted": gone, "SpaceReclaimed": 0])
            return true
        }
        guard p.count >= 2 else { throw APIError(404, "page not found") }
        let ref = p[1]
        let action = p.count > 2 ? p[2] : ""
        switch (m, action) {
        case ("GET", "json"):
            lock.lock()
            defer { lock.unlock() }
            conn.json(200, inspect(try mustContainer(ref)))
        case ("DELETE", ""):
            try remove(ref, force: r.flag("force"), volumes: r.flag("v"))
            conn.respond(204)
        case ("POST", "start"):
            lock.lock()
            let c: Ctr
            do { c = try mustContainer(ref) } catch {
                lock.unlock()
                throw error
            }
            if c.state == "running" {
                lock.unlock()
                conn.respond(304)
                return true
            }
            do { try start(c) } catch {
                // as Docker's: an AutoRemove container whose start failed goes (its anonymous volumes too), or a
                // client waiting for it to be removed (docker run --rm, after the error) waits for ever. Marked
                // as being removed before the lock is let go: no other start can run it meanwhile, to be
                // stopped and removed under it.
                let auto = c.hostConfig["AutoRemove"] as? Bool == true && !c.removing
                if auto { c.removing = true }
                lock.unlock()
                if auto { try? remove(c.id, force: true, volumes: true, marked: true) }
                throw error
            }
            lock.unlock()
            conn.respond(204)
        case ("POST", "stop"), ("POST", "restart"):
            lock.lock()
            let c = try { () throws -> Ctr in
                defer { lock.unlock() }
                return try mustContainer(ref)
            }()
            let wasRunning = c.state == "running"
            stop(c, timeout: r.int("t"), signal: r.q("signal"))
            if action == "restart" {
                lock.lock()
                defer { lock.unlock() }
                try start(c)
            } else if !wasRunning {
                conn.respond(304)
                return true
            }
            if action == "stop" {
                lock.lock()
                event("container", "stop", id: c.id, attrs: c.attrs)
                lock.unlock()
            }
            conn.respond(204)
        case ("POST", "kill"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard c.state == "running", c.pid > 0 else { throw APIError(409, "Container \(c.id) is not running") }
            let s = r.q("signal") ?? "KILL"
            guard let sig = linuxSignal(s) else { throw APIError(400, "Invalid signal: \(s)") }
            send(c, sig)  // (KILL: no restart policy brings it back)
            var a = c.attrs
            a["signal"] = s
            event("container", "kill", id: c.id, attrs: a)
            conn.respond(204)
        case ("POST", "wait"): return try wait(r, conn, ref)
        case ("GET", "logs"): return try logs(r, conn, ref)
        case ("POST", "attach"): return try attach(r, conn, ref)
        case ("POST", "resize"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            if c.tty, let h = r.int("h"), let w = r.int("w") { ask(c.socket, "resize \(h) \(w)") }
            conn.respond(200, Data(), type: "text/plain")
        case ("POST", "exec"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard c.state == "running" else { throw APIError(409, "container \(c.id) is not running") }
            if c.paused { throw APIError(409, "Container \(c.id) is paused, unpause the container before exec") }
            let e = Exec(id: newID(), ctr: c.id, body: r.json)
            guard !e.cmd.isEmpty else { throw APIError(400, "No exec command specified") }
            e.statePath = "\(c.cdir)/exec-\(e.id).json"
            e.save("\(c.cdir)/exec-\(e.id).meta")
            execs[e.id] = e
            var a = c.attrs
            a["execID"] = e.id
            event("container", "exec_create: \(e.cmd.joined(separator: " "))", id: c.id, attrs: a)
            conn.json(201, ["Id": e.id])
        case ("POST", "rename"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard let n = r.q("name"), validName(n) else { throw APIError(400, "invalid container name") }
            if let o = container(n), o.id != c.id { throw APIError(409, "Conflict. The container name \"/\(n)\" is already in use by container \"\(o.id)\"") }
            c.name = n
            c.save()
            rewriteHostsAround(c)
            event("container", "rename", id: c.id, attrs: c.attrs)
            conn.respond(204)
        case ("POST", "update"): conn.json(200, ["Warnings": [String]()])
        case ("GET", "top"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard c.state == "running" else { throw APIError(409, "Container \(c.id) is not running") }
            let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
            conn.json(200, ["Titles": ["PID", "CMD"], "Processes": [["1", argv.joined(separator: " ")]]])
        case ("GET", "stats"): return try stats(r, conn, ref)
        case ("PUT", "archive"): return try putArchive(r, conn, ref)
        case ("GET", "archive"), ("HEAD", "archive"): return try getArchive(r, conn, ref)
        case ("POST", "pause"), ("POST", "unpause"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard c.state == "running", c.pid > 0 else { throw APIError(409, "Container \(c.id) is not running") }
            let on = action == "pause"
            if c.paused == on { throw APIError(409, "Container \(c.id) is \(on ? "already paused" : "not paused")") }
            // (its run over meanwhile, or its monitor gone: not running, nothing paused)
            guard pause(c, on) else { throw APIError(409, "Container \(c.id) is not running") }
            event("container", action, id: c.id, attrs: c.attrs)
            conn.respond(204)
        default: throw APIError(404, "page not found: \(m) \(r.path)")
        }
        return true
    }

    static func validName(_ n: String) -> Bool {
        guard let f = n.utf8.first, (f >= 48 && f <= 57) || (f >= 65 && f <= 90) || (f >= 97 && f <= 122), n.utf8.count <= 128 else { return false }
        return n.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 95 || $0 == 46 || $0 == 45 }
    }
    static func randomName() -> String {
        let a = ["brave", "calm", "eager", "fond", "gentle", "keen", "lucid", "merry", "nifty", "quiet", "sharp", "witty"]
        let b = ["lovelace", "turing", "hopper", "knuth", "ritchie", "thompson", "liskov", "dijkstra", "hamilton", "noether", "curie", "shannon"]
        while true {
            let n = "\(a.randomElement()!)_\(b.randomElement()!)"
            if container(n) == nil { return n }
            let m = "\(n)_\(Int.random(in: 1...99))"
            if container(m) == nil { return m }
        }
    }
    static func freePort() throws -> Int {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { throw APIError(500, "no port to publish on: \(String(cString: strerror(errno)))") }
        defer { close(s) }
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        var l = socklen_t(MemoryLayout<sockaddr_in>.size)
        let b = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, l) } }
        let g = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &l) } }
        let port = Int(UInt16(bigEndian: a.sin_port))
        guard b == 0, g == 0, port > 0 else { throw APIError(500, "no port to publish on: \(String(cString: strerror(errno)))") }
        return port
    }
    static func matchesLabels(_ labels: [String: String], _ want: [String]?) -> Bool {
        for l in want ?? [] {
            let kv = l.split(separator: "=", maxSplits: 1).map(String.init)
            if kv.count == 2 ? labels[kv[0]] != kv[1] : labels[kv[0]] == nil { return false }
        }
        return true
    }

    // POST /containers/create: the image's config under the request's, a root cloned for it, an address
    static func create(_ r: Request) throws -> (String, [String]) {
        var b = r.json
        guard let image = b["Image"] as? String, !image.isEmpty else { throw APIError(400, "Config cannot be empty in order to create a container") }
        // the image, and its architecture: for a platform asked for, the tag's if it is of that one, else
        // the one a pull for it left (the tag moved to another's since); none means the client is to pull it
        let iid: String
        let arch: String
        if let pl = r.q("platform"), !pl.isEmpty {
            guard let want = Registry.arch(platform: pl) else { throw APIError(400, "dockless runs linux/arm64 and linux/amd64 images (asked for \(pl))") }
            let ref = image.hasPrefix("sha256:") ? String(image.dropFirst(7)) : image  // (an id, as imageID takes one)
            guard let d = Store.imageDir(ref, arch: want) else { throw APIError(404, "No such image: \(image) (for \(pl))") }
            (iid, arch) = ((d as NSString).lastPathComponent, want)
        } else {
            guard let id = imageID(image) else { throw APIError(404, "No such image: \(image)") }
            (iid, arch) = (id, Store.arch(ofImage: "\(Store.home)/i/\(id)"))
        }
        if arch == "amd64" && Store.amd64Runner == nil { throw APIError(500, Store.noRunner) }
        var hc = b.removeValue(forKey: "HostConfig") as? [String: Any] ?? [:]
        if let json = seccompJSON(hc) { _ = try seccompProgram(json, hc) }  // (a profile Docker refuses: refused at the create, as Docker's)
        let nc = b.removeValue(forKey: "NetworkingConfig") as? [String: Any] ?? [:]
        let ic = imageConfigJSON(iid)["config"] as? [String: Any] ?? [:]
        func list(_ v: Any?) -> [String]? { (v as? [String]).flatMap { $0.isEmpty ? nil : $0 } }
        func str(_ v: Any?) -> String? { (v as? String).flatMap { $0.isEmpty ? nil : $0 } }
        var cfg = b
        var env = ic["Env"] as? [String] ?? []
        for kv in b["Env"] as? [String] ?? [] {
            let k = kv.split(separator: "=", maxSplits: 1).first.map { $0 + "=" } ?? kv
            env.removeAll { $0.hasPrefix(k) || $0 == String(k.dropLast()) }
            env.append(kv)
        }
        cfg["Env"] = env
        if let ep = b["Entrypoint"] as? [String] {  // an entrypoint given drops the image's command too
            cfg["Entrypoint"] = ep.filter { !$0.isEmpty }
            cfg["Cmd"] = list(b["Cmd"]) ?? []
        } else {
            cfg["Entrypoint"] = ic["Entrypoint"] as? [String] ?? []
            cfg["Cmd"] = list(b["Cmd"]) ?? ic["Cmd"] as? [String] ?? []
        }
        cfg["WorkingDir"] = str(b["WorkingDir"]) ?? ic["WorkingDir"] as? String ?? ""
        cfg["User"] = str(b["User"]) ?? ic["User"] as? String ?? ""
        cfg["Labels"] = (ic["Labels"] as? [String: String] ?? [:]).merging(b["Labels"] as? [String: String] ?? [:]) { $1 }
        cfg["ExposedPorts"] = (ic["ExposedPorts"] as? [String: Any] ?? [:]).merging(b["ExposedPorts"] as? [String: Any] ?? [:]) { $1 }
        if healthTest(b["Healthcheck"] ?? [:]) == nil && ((b["Healthcheck"] as? [String: Any])?["Test"] as? [String])?.first != "NONE" { cfg["Healthcheck"] = ic["Healthcheck"] }
        cfg["StopSignal"] = str(b["StopSignal"]) ?? ic["StopSignal"] as? String
        cfg["Image"] = image

        lock.lock()
        defer { lock.unlock() }
        var name = r.q("name") ?? ""
        if name.hasPrefix("/") { name.removeFirst() }
        if name.isEmpty {
            name = randomName()
        } else {
            guard validName(name) else { throw APIError(400, "Invalid container name (\(name)), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed") }
            if let o = container(name), o.name == name {
                throw APIError(
                    409,
                    "Conflict. The container name \"/\(name)\" is already in use by container \"\(o.id)\". You have to remove (or rename) that container to be able to reuse that name."
                )
            }
        }
        let id = newID()
        if str(cfg["Hostname"]) == nil { cfg["Hostname"] = String(id.prefix(12)) }
        // anonymous volumes get their names now, so every start mounts the same ones
        var anon: [String] = []
        if var ms = hc["Mounts"] as? [[String: Any]] {
            for i in ms.indices where (ms[i]["Type"] as? String ?? "volume") == "volume" && (ms[i]["Source"] as? String ?? "").isEmpty {
                let v = newID()
                ms[i]["Source"] = v
                anon.append(v)
            }
            hc["Mounts"] = ms
        }
        hc["DklAnonymousVolumes"] = anon
        // --link: HostConfig's (the default bridge), and an endpoint's (a user-defined network, as the CLI
        // sends them there)
        var links: [[String: String]] = []
        for l in hc.removeValue(forKey: "Links") as? [String] ?? [] {
            let (lid, alias) = try resolveLink(l)
            links.append(["Id": lid, "Alias": alias])
        }
        for (k, v) in nc["EndpointsConfig"] as? [String: [String: Any]] ?? [:] {
            for l in v["Links"] as? [String] ?? [] {
                let (lid, alias) = try resolveLink(l)
                let n = k == "default" || k.isEmpty ? "bridge" : network(k)?.name ?? k  // as eps names it
                if links.contains(where: { $0["Id"] == lid && $0["Alias"] == alias && $0["Network"] == n }) { continue }
                // HostConfig's too (the CLI sends both): one link, the endpoint's
                if let i = links.firstIndex(where: { $0["Id"] == lid && $0["Alias"] == alias && $0["Network"] == nil }) {
                    links[i] = ["Id": lid, "Alias": alias, "Network": n, "Host": "1"]
                } else {
                    links.append(["Id": lid, "Alias": alias, "Network": n])
                }
            }
        }
        if !links.isEmpty { hc["DklLinks"] = links }
        hc["DklArch"] = arch
        let c = Ctr(id: id, name: name, image: image, imageID: "sha256:\(iid)", config: cfg, hostConfig: hc)

        // networks: the mode's, and every endpoint asked for; another container's (container:NAME) shares its address
        let mode = (hc["NetworkMode"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "default"
        var eps: [String: [String: Any]] = [:]  // "default" is the default bridge, as the CLI names it
        for (k, v) in nc["EndpointsConfig"] as? [String: [String: Any]] ?? [:] { eps[k == "default" || k.isEmpty ? "bridge" : k] = v }
        if mode.hasPrefix("container:") {
            guard let o = container(String(mode.dropFirst(10))) else { throw APIError(404, "No such container: \(mode.dropFirst(10))") }
            c.ip = o.ip
            c.networks = o.networks.mapValues { _ in Endpoint() }
        } else {
            let first = ["default", "host", "none"].contains(mode) ? "bridge" : mode
            for n in [first] + eps.keys.filter({ $0 != first }) {
                guard network(n) != nil else { throw APIError(404, "network \(n) not found") }
                c.networks[network(n)!.name] = Endpoint(aliases: (eps[n]?["Aliases"] as? [String] ?? []).filter { $0 != name })
            }
            c.ip = allocateIP()
        }
        // ports: the bindings, a free one where no host port is given; every exposed one with -P
        var binds = hc["PortBindings"] as? [String: [[String: Any]]] ?? [:]
        if hc["PublishAllPorts"] as? Bool == true { for k in (cfg["ExposedPorts"] as? [String: Any] ?? [:]).keys where binds[k] == nil { binds[k] = [["HostPort": ""]] } }
        var used = Set(containers.values.flatMap { $0.ports.map { $0.host } })
        for (k, bs) in binds {
            let pp = k.split(separator: "/")
            guard let g = Int(pp.first ?? "") else { continue }
            for bnd in bs {
                var h = Int(bnd["HostPort"] as? String ?? "") ?? 0
                if h == 0 {
                    repeat { h = try freePort() } while used.contains(h)
                }
                used.insert(h)
                c.ports.append((g, pp.count > 1 ? String(pp[1]) : "tcp", h))
            }
        }
        do {
            _ = try Store.createContainer(image: "\(Store.home)/i/\(iid)", id: c.short)
        } catch {
            throw APIError(500, "\(error)")
        }
        containers[id] = c
        c.save()
        writeHosts([id])
        event("container", "create", id: id, attrs: c.attrs)
        return (id, [])
    }

    // lock held
    static func portsList(_ c: Ctr) -> [[String: Any]] {
        var out: [[String: Any]] = []
        for p in c.ports { out.append(["IP": "0.0.0.0", "PrivatePort": p.guest, "PublicPort": p.host, "Type": p.proto]) }
        for k in (c.config["ExposedPorts"] as? [String: Any] ?? [:]).keys {
            let pp = k.split(separator: "/")
            if let g = Int(pp.first ?? ""), !c.ports.contains(where: { $0.guest == g }) { out.append(["PrivatePort": g, "Type": pp.count > 1 ? String(pp[1]) : "tcp"]) }
        }
        return out
    }
    static func status(_ c: Ctr) -> String {
        func ago(_ d: Date?) -> String {
            let s = Int(Date().timeIntervalSince(d ?? Date()))
            return s < 60 ? "\(max(1, s)) seconds" : s < 3600 ? "\(s / 60) minutes" : s < 86400 ? "\(s / 3600) hours" : "\(s / 86400) days"
        }
        switch c.state {
        case "running":
            let h = (c.health?["Status"] as? String).map { " (\($0 == "starting" ? "health: starting" : $0))" } ?? ""
            return "Up \(ago(c.startedAt))\(c.paused ? " (Paused)" : h)"
        case "restarting": return "Restarting (\(c.exitCode)) \(ago(c.finishedAt)) ago"
        case "exited": return "Exited (\(c.exitCode)) \(ago(c.finishedAt)) ago"
        default: return "Created"
        }
    }
    static func networkSettings(_ c: Ctr) -> [String: Any] {
        var ns: [String: Any] = [:]
        for (n, e) in c.networks {
            let links = linkStrings(c, network: n)
            ns[n] = [
                "IPAMConfig": NSNull(), "Links": links.isEmpty ? NSNull() as Any : links as Any,
                "Aliases": e.aliases.isEmpty ? NSNull() as Any : e.aliases as Any, "NetworkID": network(n)?.id ?? "",
                "EndpointID": e.endpoint,
                "Gateway": gateway, "IPAddress": c.ip, "IPPrefixLen": 16, "IPv6Gateway": "", "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0, "MacAddress": "",
                "DriverOpts": NSNull(), "DNSNames": [c.name, c.short] + e.aliases,
            ]
        }
        return ns
    }
    // lock held
    static func listContainers(_ r: Request) -> [[String: Any]] {
        let f = r.filters
        var cs = containers.values.filter { r.flag("all") || $0.state == "running" || $0.state == "restarting" }
        cs = cs.filter { c in
            if !matchesLabels(c.labels, f["label"]) { return false }
            if let ns = f["name"], !ns.contains(where: { c.name.contains($0.hasPrefix("/") ? String($0.dropFirst()) : $0) }) { return false }
            if let ids = f["id"], !ids.contains(where: { c.id.hasPrefix($0) }) { return false }
            if let st = f["status"], !st.contains(c.paused ? "paused" : c.state) { return false }
            if let nw = f["network"], !nw.contains(where: { n in c.networks[n] != nil || c.networks.keys.contains { network($0)?.id == n } }) { return false }
            if let a = f["ancestor"], !a.contains(where: { c.image == $0 || imageID($0).map { "sha256:\($0)" } == c.imageID }) { return false }
            return true
        }
        cs.sort { $0.created > $1.created }
        if let n = r.int("limit"), n > 0 { cs = Array(cs.prefix(n)) }
        return cs.map { c in
            [
                "Id": c.id, "Names": ["/\(c.name)"], "Image": c.image, "ImageID": c.imageID,
                "Command": ((c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])).joined(separator: " "),
                "Created": Int((ISO8601DateFormatter().date(from: String(c.created.prefix(19)) + "Z") ?? Date()).timeIntervalSince1970), "Ports": portsList(c),
                "Labels": c.labels, "State": c.paused ? "paused" : c.state, "Status": status(c), "HostConfig": ["NetworkMode": c.hostConfig["NetworkMode"] as? String ?? "default"],
                "NetworkSettings": ["Networks": networkSettings(c)], "Mounts": mountsInfo(c),
            ]
        }
    }
    static func mountsInfo(_ c: Ctr) -> [[String: Any]] {
        var out: [[String: Any]] = []
        for b in c.hostConfig["Binds"] as? [String] ?? [] {
            let p = b.split(separator: ":").map(String.init)
            guard p.count >= 2 else { continue }
            let rw = !(p.count > 2 && p[2].contains("ro"))
            let vol = !p[0].hasPrefix("/") && !p[0].hasPrefix(".")
            out.append([
                "Type": vol ? "volume" : "bind", "Name": vol ? p[0] : "", "Source": vol ? "\(volumesDir)/\(p[0])" : p[0], "Destination": p[1], "Mode": p.count > 2 ? p[2] : "",
                "RW": rw, "Propagation": vol ? "" : "rprivate",
            ])
        }
        for m in c.hostConfig["Mounts"] as? [[String: Any]] ?? [] {
            let t = m["Type"] as? String ?? "volume"
            let src = m["Source"] as? String ?? ""
            out.append([
                "Type": t, "Name": t == "volume" ? src : "", "Source": t == "volume" ? "\(volumesDir)/\(src)" : src, "Destination": m["Target"] as? String ?? "",
                "Mode": "", "RW": !(m["ReadOnly"] as? Bool ?? false), "Propagation": "",
            ])
        }
        return out
    }
    // lock held
    static func inspect(_ c: Ctr) -> [String: Any] {
        var ports: [String: Any] = [:]
        for p in c.ports {
            ports["\(p.guest)/\(p.proto)", default: [[String: String]]()] =
                ((ports["\(p.guest)/\(p.proto)"] as? [[String: String]]) ?? []) + [["HostIp": "0.0.0.0", "HostPort": "\(p.host)"]]
        }
        for k in (c.config["ExposedPorts"] as? [String: Any] ?? [:]).keys where ports[k] == nil { ports[k] = NSNull() }
        var state: [String: Any] = [
            "Status": c.paused ? "paused" : c.state, "Running": c.state == "running", "Paused": c.paused, "Restarting": c.state == "restarting", "OOMKilled": false, "Dead": false,
            "Pid": Int(c.pid), "ExitCode": c.exitCode, "Error": "", "StartedAt": iso(c.startedAt), "FinishedAt": iso(c.finishedAt),
        ]
        if let h = c.health { state["Health"] = h }
        let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
        var hc = c.hostConfig
        hc["DklAnonymousVolumes"] = nil
        hc["DklLinks"] = nil
        let links = linkStrings(c, network: nil)
        hc["Links"] = links.isEmpty ? hc["Links"] ?? NSNull() as Any : links as Any  // (a container of 0.2 kept them as sent)
        let firstNet = c.networks.keys.contains("bridge") ? "bridge" : c.networks.keys.sorted().first ?? ""
        return [
            "Id": c.id, "Created": c.created, "Path": argv.first ?? "", "Args": Array(argv.dropFirst()), "State": state, "Image": c.imageID,
            "ResolvConfPath": "", "HostnamePath": "", "HostsPath": "\(netDir)/hosts.\(c.short)", "LogPath": c.log, "Name": "/\(c.name)",
            "RestartCount": c.restartCount, "Driver": "dockless", "Platform": "linux", "MountLabel": "", "ProcessLabel": "", "AppArmorProfile": "",
            "ExecIDs": execs.values.filter { $0.ctr == c.id && $0.running }.map { $0.id }, "HostConfig": hc,
            "GraphDriver": ["Name": "dockless", "Data": ["MergedDir": c.rootfs]], "Mounts": mountsInfo(c), "Config": c.config,
            "NetworkSettings": [
                "Bridge": "", "SandboxID": c.id, "HairpinMode": false, "LinkLocalIPv6Address": "", "LinkLocalIPv6PrefixLen": 0, "Ports": ports,
                "SandboxKey": "", "SecondaryIPAddresses": NSNull(), "SecondaryIPv6Addresses": NSNull(), "EndpointID": c.networks[firstNet]?.endpoint ?? "",
                "Gateway": gateway, "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0, "IPAddress": c.ip, "IPPrefixLen": 16, "IPv6Gateway": "", "MacAddress": "",
                "Networks": networkSettings(c),
            ],
            "Dockless": Unsupported.inspect(Unsupported.file(c.cdir)),  // what it asked for that dockless lacks
        ]
    }

    // POST /containers/{id}/wait: the answer once the condition holds (the headers at once: clients
    // wait on the body)
    static func wait(_ r: Request, _ conn: Conn, _ ref: String) throws -> Bool {
        lock.lock()
        let c: Ctr
        do { c = try mustContainer(ref) } catch {
            lock.unlock()
            throw error
        }
        lock.unlock()
        let cond = r.q("condition") ?? "not-running"
        let before = c.ms
        var last = before.exitCode
        conn.startChunked()
        while !conn.closed {
            lock.lock()
            let gone = container(c.id) == nil
            lock.unlock()
            if gone { break }
            let m = c.ms
            if MonitorState.read(c.statePath) != nil { last = m.exitCode } else if let e = exitRecord(c.id) ?? c.lastExit { last = e }
            if cond == "next-exit" ? m.finishedAt > before.finishedAt : cond != "removed" && m.state != "running" && m.state != "restarting" { break }
            usleep(50_000)
        }
        if MonitorState.read(c.statePath) == nil, let e = exitRecord(c.id) ?? c.lastExit { last = e }  // (removed: what its monitor said)
        conn.chunkJSON(["StatusCode": last, "Error": NSNull()])
        conn.endChunked()
        return true
    }

    // where d's newlines are (its own indices)
    static func newlines(_ d: Data) -> [Data.Index] {
        var out: [Data.Index] = []
        d.withUnsafeBytes { (b: UnsafeRawBufferPointer) in
            guard let base = b.baseAddress else { return }
            var p = base
            let end = base + b.count
            while p < end, let q = memchr(p, 10, end - p) {
                out.append(d.startIndex + (UnsafeRawPointer(q) - base))
                p = UnsafeRawPointer(q) + 1
            }
        }
        return out
    }
    // GET /containers/{id}/logs: what the log holds (the last `tail` lines, those after `since`), and
    // with follow what comes until the container ends (the log is followed as it grows)
    static func logs(_ r: Request, _ conn: Conn, _ ref: String) throws -> Bool {
        lock.lock()
        let c: Ctr
        do { c = try mustContainer(ref) } catch {
            lock.unlock()
            throw error
        }
        lock.unlock()
        let wantOut = r.flag("stdout")
        let wantErr = r.flag("stderr")
        let ts = r.flag("timestamps")
        let mux = !c.tty
        let since = Double(r.q("since") ?? "") ?? 0
        let until = Double(r.q("until") ?? "") ?? 0
        // the log's lines (each with the time of the record it began in), read from the file a piece at a time:
        // nothing held but the lines not ended yet. Only a record's own bytes looked at, and a line not ended
        // yet grown in place: a long one (output with no newline, megabytes of it) costs its length, not its
        // length squared. Those not ended at the log's end come last, oldest first. The offset read to
        func eachLine(to: UInt64 = .max, _ visit: (UInt8, UInt64, Data) -> Bool) -> UInt64 {
            var partial: [UInt8: (UInt64, Data)] = [:]  // per stream: a line not ended yet (a pipe read is not a line)
            var going = true
            let end = eachLogRecord(c.log, to: to) { s, ns, d in
                guard s == 1 ? wantOut : wantErr else { return true }
                let t = Double(ns) / 1e9
                if (since > 0 && t < since) || (until > 0 && t > until) { return true }
                var start = d.startIndex
                for i in Self.newlines(d) {  // (memchr: a byte at a time is slow on a large log)
                    if let p = partial.removeValue(forKey: s) {
                        var line = p.1
                        line.append(d[start...i])
                        going = visit(s, p.0, line)
                    } else {
                        going = visit(s, ns, d[start...i])
                    }
                    if !going { return false }
                    start = i + 1
                }
                if start < d.endIndex {
                    if partial[s] == nil { partial[s] = (ns, Data()) }
                    partial[s]!.1.append(d[start...])
                }
                return true
            }
            for (s, p) in partial.sorted(by: { $0.value.0 < $1.value.0 }) where going { going = visit(s, p.0, p.1) }
            return end
        }
        // --tail: the lines counted first, then all but the last n skipped; the lines sent those counted
        // (what the log gained in between left to follow, as Docker's tail is the log's end when asked)
        var skip = 0
        var counted = UInt64.max
        if let t = r.q("tail"), t != "all", let n = Int(t) {
            var total = 0
            counted = eachLine { _, _, _ in
                total += 1
                return true
            }
            skip = max(0, total - max(0, n))
        }
        conn.startChunked(type: mux ? "application/vnd.docker.multiplexed-stream" : "application/vnd.docker.raw-stream")
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        func stamp(_ ns: UInt64) -> Data { Data((f.string(from: Date(timeIntervalSince1970: Double(ns) / 1e9)) + " ").utf8) }
        // frames gathered into a chunk of 1 MB or so: one send for many lines (a slow reader waited for, not dropped)
        var out = Data()
        func flush() -> Bool {
            defer { out.removeAll(keepingCapacity: true) }
            return out.isEmpty || conn.sendChunk(out, slow: .wait)
        }
        func send(_ s: UInt8, _ ns: UInt64, _ d: Data) -> Bool {
            let body = ts ? stamp(ns) + d : d
            out.append(mux ? Conn.frame(s, body) : body)
            return out.count < 1 << 20 || flush()
        }
        var n = 0
        var offset = eachLine(to: counted) { s, ns, d in
            n += 1
            return n <= skip || send(s, ns, d)
        }
        _ = flush()
        if r.flag("follow") {
            var ended = false
            while !conn.closed {
                let st = c.ms.state
                offset = eachLogRecord(c.log, from: offset) { s, ns, d in !(s == 1 ? wantOut : wantErr) || send(s, ns, d) }
                if !flush() { break }
                lock.lock()
                let gone = containers[c.id] == nil
                lock.unlock()
                if ended || gone { break }
                ended = st != "running" && st != "restarting"  // once more, for what came last
                if !ended { usleep(100_000) }
            }
        }
        conn.drain()
        conn.endChunked()
        return false
    }

    // A monitor's attach, relayed: its frames to the client (as they are, or their payload alone for a
    // terminal's raw stream), and the client's input to it (its end ending the input). It owns fd and
    // closes it; a client that cannot be written to ends it. (A client without input half-closes its
    // end, which a unix socket shows as it shows one that has gone: only a write tells them apart.)
    static func relay(_ conn: Conn, monitor fd: Int32, raw: Bool, input: Bool) {
        let m = Conn(fd)
        let g = DispatchGroup()
        if input {
            let first = conn.takeBuffered()
            g.enter()
            Thread.detachNewThread {
                if !first.isEmpty { m.write(Data(first)) }
                var b = [UInt8](repeating: 0, count: 32768)
                while true {
                    let n = read(conn.fd, &b, b.count)
                    if n < 0 && errno == EINTR { continue }
                    if n <= 0 || !m.write(Data(b[0..<n])) { break }
                }
                shutdown(fd, SHUT_WR)
                g.leave()
            }
        }
        var buf = [UInt8](repeating: 0, count: 32768)
        var pending = [UInt8]()
        loop: while true {
            let n = read(fd, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            if !raw {
                if !conn.write(Data(buf[0..<n])) { break }
                continue
            }
            pending += buf[0..<n]
            while pending.count >= 8 {
                let len = Int(pending[4..<8].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
                guard pending.count >= 8 + len else { break }
                if !conn.write(Data(pending[8..<(8 + len)])) { break loop }
                pending.removeFirst(8 + len)
            }
        }
        shutdown(conn.fd, SHUT_RDWR)  // the client's end: the input thread stops too
        shutdown(fd, SHUT_RDWR)
        if input { g.wait() }
    }
    // a monitor's socket, waited for (it is made just after the monitor starts)
    static func socketWait(_ socket: String, while cond: () -> Bool) -> Int32? {
        while cond() {
            if let fd = connect(socket) { return fd }
            usleep(20_000)
        }
        return nil
    }

    // POST /containers/{id}/attach: the connection becomes the container's stdio until the run ends
    // (a container not started yet: the next run, which waits for it)
    static func attach(_ r: Request, _ conn: Conn, _ ref: String) throws -> Bool {
        lock.lock()
        let c: Ctr
        do { c = try mustContainer(ref) } catch {
            lock.unlock()
            throw error
        }
        let live = c.state == "running"
        let counted = !live && r.flag("stream")
        if counted { c.pendingAttach += 1 }
        let epoch = c.startEpoch
        let failures = c.startFailures
        lock.unlock()
        conn.hijack(r, multiplexed: !c.tty)
        let cmd = "attach \(r.flag("stdout") ? 1 : 0) \(r.flag("stderr") ? 1 : 0) \(r.flag("stdin") ? 1 : 0) \(r.flag("logs") ? 1 : 0) \(r.flag("stream") ? 1 : 0)\n"
        var fd: Int32?
        if live || !r.flag("stream") {
            fd = connect(c.socket)
        } else {
            // until a monitor is there (the start's, which waits for this attach), as long as it takes
            // (or until a start fails)
            fd = socketWait(c.socket) {
                lock.lock()
                defer { lock.unlock() }
                return containers[c.id] != nil && !conn.closed && c.startFailures == failures
            }
            lock.lock()
            if counted && c.startEpoch == epoch && c.pendingAttach > 0 { c.pendingAttach -= 1 }  // no start took it: not the next one's
            lock.unlock()
        }
        if let fd {
            _ = cmd.withCString { write(fd, $0, strlen($0)) }
            relay(conn, monitor: fd, raw: c.tty, input: r.flag("stdin"))
        } else if r.flag("logs") {  // no monitor: what the log holds, a piece at a time
            eachLogRecord(c.log) { s, _, d in !(s == 1 ? r.flag("stdout") : r.flag("stderr")) || conn.write(c.tty ? d : Conn.frame(s, d)) }
        }
        shutdown(conn.fd, SHUT_RDWR)
        return false
    }

    // ---- execs: each a monitor of its own, for one run
    static func execRoute(_ r: Request, _ conn: Conn, _ p: [String]) throws -> Bool {
        guard p.count == 3 else { throw APIError(404, "page not found") }
        lock.lock()
        guard let e = execs[p[1]] else {
            lock.unlock()
            throw APIError(404, "No such exec instance: \(p[1])")
        }
        switch (r.method, p[2]) {
        case ("GET", "json"):
            defer { lock.unlock() }
            conn.json(
                200,
                [
                    "ID": e.id, "Running": e.running, "ExitCode": e.exitCode.map { $0 as Any } ?? NSNull(), "ContainerID": e.ctr, "Pid": Int(e.pid),
                    "OpenStdin": e.attachStdin, "OpenStdout": e.attachStdout, "OpenStderr": e.attachStderr, "CanRemove": false, "DetachKeys": "",
                    "ProcessConfig": ["entrypoint": e.cmd.first ?? "", "arguments": Array(e.cmd.dropFirst()), "tty": e.tty, "user": e.user ?? "", "privileged": false],
                ])
            return true
        case ("POST", "resize"):
            lock.unlock()
            if e.tty, let h = r.int("h"), let w = r.int("w") { ask(e.socket, "resize \(h) \(w)") }
            conn.respond(200, Data(), type: "text/plain")
            return true
        case ("POST", "start"):
            let b = r.json
            let detach = b["Detach"] as? Bool ?? false
            if let t = b["Tty"] as? Bool { e.tty = t }
            let attrs: [String: String]
            do {
                guard !e.started else { throw APIError(409, "exec \(e.id) has already run") }
                guard let c = containers[e.ctr], c.state == "running" else { throw APIError(409, "container \(e.ctr) is not running") }
                if c.paused { throw APIError(409, "Container \(c.id) is paused, unpause the container before exec") }
                let l = try launch(c, exec: e)
                var spec = MonitorSpec(args: l.args, env: l.env, cwd: l.cwd, log: "\(c.cdir)/exec-\(e.id).log", state: e.statePath, socket: e.socket)
                spec.exec = true
                spec.tty = e.tty
                spec.stdin = e.attachStdin && !detach
                spec.stdinOnce = true
                if let cs = b["ConsoleSize"] as? [Int], cs.count == 2 { (spec.rows, spec.cols) = (cs[0], cs[1]) }
                spec.waitAttach = detach ? 0 : 1
                let path = "\(c.cdir)/exec-\(e.id).spec"
                guard let d = try? JSONEncoder().encode(spec), (try? d.write(to: URL(fileURLWithPath: path), options: .atomic)) != nil else {
                    throw APIError(500, "\(path): cannot write")
                }
                e.started = true
                e.save("\(c.cdir)/exec-\(e.id).meta")
                monitorLauncher(path)
                var a = c.attrs
                a["execID"] = e.id
                event("container", "exec_start: \(e.cmd.joined(separator: " "))", id: c.id, attrs: a)
                attrs = a
            } catch {
                lock.unlock()
                throw error
            }
            lock.unlock()
            if detach {
                conn.respond(200, Data(), type: "text/plain")
                return true
            }
            conn.hijack(r, multiplexed: !e.tty)
            let deadline = Date().addingTimeInterval(15)
            if let fd = socketWait(e.socket, while: { Date() < deadline && !conn.closed }) {
                let cmd = "attach \(e.attachStdout ? 1 : 0) \(e.attachStderr ? 1 : 0) \(e.attachStdin ? 1 : 0) 0 1\n"
                _ = cmd.withCString { write(fd, $0, strlen($0)) }
                relay(conn, monitor: fd, raw: e.tty, input: e.attachStdin)
            }
            let end = Date().addingTimeInterval(5)  // its exit code, written as it ended
            while e.exitCode == nil && Date() < end { usleep(10_000) }
            lock.lock()
            var a = attrs
            a["exitCode"] = "\(e.exitCode ?? -1)"
            event("container", "exec_die", id: e.ctr, attrs: a)
            lock.unlock()
            shutdown(conn.fd, SHUT_RDWR)
            return false
        default:
            lock.unlock()
            throw APIError(404, "page not found")
        }
    }

    // GET /events: every event from now on (with the filters), until the client goes or `until` passes
    static func events(_ r: Request, _ conn: Conn) -> Bool {
        conn.startChunked()
        lock.lock()
        subscribers.append(Subscriber(conn, r.filters))
        lock.unlock()
        let until = Double(r.q("until") ?? "").map { Date(timeIntervalSince1970: $0) }
        var b = [UInt8](repeating: 0, count: 256)
        while true {
            var p = pollfd(fd: conn.fd, events: Int16(POLLIN), revents: 0)
            let n = poll(&p, 1, 1000)
            if let until, Date() >= until { break }
            if n > 0 && read(conn.fd, &b, b.count) <= 0 { break }  // the client went
        }
        lock.lock()
        subscribers.removeAll { $0.conn === conn }
        lock.unlock()
        conn.drain()
        conn.endChunked()
        return false
    }
}
