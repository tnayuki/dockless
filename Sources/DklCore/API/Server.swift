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
    // staged directory gone
    public static func main(_ argv: [String]) throws -> Int32 {
        var sock = "\(Store.home)/docker.sock"
        var buildKitSock: String?
        var idle: Double?
        var launchd = false
        var it = argv.makeIterator()
        while let a = it.next() {
            switch a {
            case "--socket", "-H":
                guard let v = it.next() else { throw Failure("\(a) needs a path") }
                sock = v.hasPrefix("unix://") ? String(v.dropFirst(7)) : v
            case "--buildkit-socket":
                guard let v = it.next(), !v.isEmpty else { throw Failure("--buildkit-socket needs a path") }
                buildKitSock = v.hasPrefix("unix://") ? String(v.dropFirst(7)) : v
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
        guard !launchd || buildKitSock == nil else { throw Failure("--buildkit-socket requires a foreground server") }
        guard buildKitSock != sock else { throw Failure("Docker and BuildKit sockets must have different paths") }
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
        for c in API.containers.values where c.state == "running" || c.state == "restarting" { API.watch(c) }  // what their monitors tell, again
        API.lock.unlock()

        let buildKit = try buildKitSock.map { try BuildKitSocket($0) }
        defer { buildKit?.removeSocket() }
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
        defer { close(fd) }
        if let buildKit { warn("dockless serve: BuildKit listening on unix://\(buildKit.path)") }
        let program = launchd ? programStamp() : nil
        if idle != nil || program != nil {
            Thread.detachNewThread { [idle] in
                while true {
                    sleep(1)
                    let now = program != nil ? programStamp() : nil
                    let replaced = now != nil && now != program  // (none there: an upgrade halfway, not yet)
                    API.lock.lock()
                    let quiet = idle.map { API.clients == 0 && Date().timeIntervalSince(API.lastClient) >= $0 } ?? false
                    if replaced && API.busy == 0 { warn("dockless serve: \(Run.selfPath) is a new program; ending for launchd to start it") }
                    if quiet || (replaced && API.busy == 0) {
                        buildKit?.removeSocket()
                        exit(0)  // launchd starts the next one on the next connection (held: no request begins meanwhile)
                    }
                    API.lock.unlock()
                }
            }
        }
        // The Docker connection begins with HTTP/1.1. The dedicated BuildKit
        // connection begins with the HTTP/2 prior-knowledge preface.
        var listeners = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0)]
        if let buildKit { listeners.append(pollfd(fd: buildKit.fd, events: Int16(POLLIN), revents: 0)) }
        while true {
            let ready: [pollfd]
            if buildKit != nil {
                let count = nfds_t(listeners.count)
                let result = poll(&listeners, count, -1)
                if result < 0 && errno == EINTR { continue }
                guard result > 0 else { throw Failure("poll: \(String(cString: strerror(errno)))") }
                ready = listeners.filter { $0.revents & Int16(POLLIN) != 0 }
                guard !ready.isEmpty else { throw Failure("dockless serve: listener poll failed") }
            } else {
                ready = listeners
            }
            for listener in ready {
                let remote = listener.fd != fd
                let c = accept(listener.fd, nil, nil)
                if c < 0 {
                    if errno == EINTR { continue }
                    throw Failure("accept: \(String(cString: strerror(errno)))")
                }
                if remote && !BuildRPC.authorizeRemote(c) {
                    close(c)
                    continue
                }
                let conn = remote ? nil : Conn(c)
                API.lock.lock()
                API.clients += 1
                API.lock.unlock()
                Thread.detachNewThread {
                    defer {
                        API.lock.lock()
                        API.clients -= 1
                        API.lastClient = Date()
                        API.lock.unlock()
                    }
                    if let conn {
                        API.serveConnection(conn)
                    } else {
                        BuildRPC.serveRemote(c)
                    }
                }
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
        switch (m, p.first ?? "", p.count) {
        case ("GET", "_ping", 1), ("HEAD", "_ping", 1):
            conn.respond(
                200, m == "HEAD" ? Data() : Data("OK".utf8), type: "text/plain; charset=utf-8",
                headers: ["Builder-Version": "2", "Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"])
            return true
        case ("GET", "version", 1): return ok(versionInfo())
        case ("GET", "info", 1):
            lock.lock()
            defer { lock.unlock() }
            return ok(info())
        case ("GET", "events", 1): return try events(r, conn)
        case ("GET", "system", 2) where p[1] == "df": return ok(diskUsage(r))
        case (_, "containers", _): return try containerRoute(r, conn, p)
        case (_, "exec", _): return try execRoute(r, conn, p)
        case (_, "images", _): return try imageRoute(r, conn, p)
        case ("POST", "grpc", 1), ("POST", "session", 1): return try BuildRPC.upgrade(r, conn)
        case ("POST", "build", 2) where p[1] == "prune": return ok(Store.pruneBuildCache())
        case (_, "networks", _): return try networkRoute(r, conn, p)
        case (_, "volumes", _): return try volumeRoute(r, conn, p)
        case ("GET", "distribution", _): throw APIError(404, "distribution inspection is not supported")
        default: throw APIError(404, "page not found: \(m) \(r.path)")
        }
    }
}
