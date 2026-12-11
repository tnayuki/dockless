// Running an API container: the engine (`dockless run [options] ROOTFS ARGV`) as a child of the server,
// its own session, its output read here into the container's log and to whoever is attached, its end
// waited for here (and the restart policy applied). An exec is the same engine on the container's
// files, network and mounts.
import Darwin
import Foundation

extension API {
    struct Launch {
        var args: [String] = []  // after "run"
        var env: [String] = []
        var cwd = "/"
    }

    // lock held: the engine's arguments for c's main process, or for an exec in it
    static func launch(_ c: Ctr, exec e: Exec? = nil) throws -> Launch {
        var l = Launch()
        Store.devModesOnce(c.rootfs)
        let user = e?.user ?? (c.config["User"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        var uid = 0
        var gid = 0
        var home = "/root"
        if let u = user {
            let r = try Run.lookupUser(c.rootfs, u, lower: c.lower)
            (uid, gid) = (r.uid, r.gid)
            if let h = r.home { home = h }
        }
        l.env = c.config["Env"] as? [String] ?? []
        for kv in e?.env ?? [] {
            let k = kv.split(separator: "=", maxSplits: 1).first.map { $0 + "=" } ?? kv
            l.env.removeAll { $0.hasPrefix(k) }
            l.env.append(kv)
        }
        if !l.env.contains(where: { $0.hasPrefix("HOME=") }) { l.env.append("HOME=\(home)") }
        if (e?.tty ?? c.tty) && !l.env.contains(where: { $0.hasPrefix("TERM=") }) { l.env.append("TERM=xterm") }
        if !l.env.contains(where: { $0.hasPrefix("HOSTNAME=") }) { l.env.append("HOSTNAME=\(c.config["Hostname"] as? String ?? c.short)") }
        l.cwd = try Run.workdir(c.rootfs, e?.workdir ?? (c.config["WorkingDir"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "/", lower: c.lower)

        // (as Docker resolves them for a container's processes, root's too: HostConfig.GroupAdd added)
        let groups = try Run.userGroups(c.rootfs, user ?? "root", gid: gid, extra: c.hostConfig["GroupAdd"] as? [String] ?? [], lower: c.lower)
            .map(String.init).joined(separator: ",")
        // its bounding set, as Docker's: HostConfig.CapAdd, CapDrop and Privileged (an exec's too)
        let caps = try Run.capabilities(
            add: c.hostConfig["CapAdd"] as? [String] ?? [], drop: c.hostConfig["CapDrop"] as? [String] ?? [],
            privileged: c.hostConfig["Privileged"] as? Bool ?? false)
        var a: [String] = (e?.tty ?? c.tty) ? ["-t"] : []
        // its pid namespace: the container's engine makes it, an exec joins it; a healthcheck (an Exec of no id,
        // made with the run it is for) too. Not a container whose engine did not make one: one started by a
        // dockless before the namespace, still running after the server's upgrade (its exec is on its own, as then).
        var runningOptions: ArraySlice<String>?
        if let e = e {
            let running = (try? Data(contentsOf: URL(fileURLWithPath: c.specPath))).flatMap { try? JSONDecoder().decode(MonitorSpec.self, from: $0) }
            let options = running?.args.prefix { $0 != c.rootfs }  // (the engine's: the guest's command comes after the root)
            runningOptions = options
            if e.id.isEmpty || options?.contains("--shared-pids") == true { a.append("--join-pids") }
        } else {
            a.append("--shared-pids")
        }
        a += [
            "--path-cache", "1", "--ids", "\(uid):\(uid):\(uid):\(gid):\(gid):\(gid)", "--groups", groups, "--caps", String(caps, radix: 16),
            "--net", netDir, "--ip", c.ip, "--hosts", "hosts.\(c.short)", "--hostname", c.config["Hostname"] as? String ?? c.short,
        ]
        a += ["--unsupported", Unsupported.file(c.cdir)]  // what it lacks, the container's and its execs' together
        a += try ulimits(c.hostConfig)  // (an exec's too, as runc gives an exec the container's)
        if e == nil { for p in c.ports where p.proto == "tcp" { a += ["-p", "\(p.guest):\(p.host)"] } }
        for m in try mounts(c) { a += ["-v", m] }
        // HostConfig.Init (--init): the container's first process docker-init (tini), read-only at /sbin/docker-init as
        // Docker puts it there (an exec's engine too, which sees the container's mounts), the command its child (not an
        // exec's: Docker's runs beside it, as here). A mount of the container's own there is the one seen, as on Docker.
        // An exec's only if the container's engine has it: not one a dockless before --init started, running on (a health
        // check's, made with the run it is for, as that run's); an exec's with none beside dockless now (one since removed)
        // has none, rather than no exec at all
        let initGiven =
            c.hostConfig["Init"] as? Bool == true
            && (e == nil || e?.id.isEmpty == true || runningOptions?.contains { $0.hasSuffix(":/sbin/docker-init:ro") } == true)
        if initGiven {
            if let x = Store.initBinary {
                a += ["-v", "\(x):/sbin/docker-init:ro"]
            } else if e == nil || e?.id.isEmpty == true {
                throw APIError(500, Store.noInit)
            }
        }
        // the x86-64 runner (make fex) for an amd64 container's engines only: an x86-64 program in an arm64
        // one is ENOEXEC, as on an arm64 Linux host with no emulation registered (Docker Desktop's runs it, as
        // binfmt_misc is its whole VM's, not a container's)
        if c.hostConfig["DklArch"] as? String == "amd64" {
            guard let x = Store.amd64Runner else { throw APIError(500, Store.noRunner) }
            a += ["--amd64", x]
        }
        if let lw = c.lower { a += ["--lower", lw] }  // an image of layers under the container's own root
        // its seccomp profile (--security-opt seccomp=FILE), as one BPF program on its first process, and on an
        // exec's, as runc's on each (none by default: dockless puts on no profile of its own, unlike Docker)
        if let json = seccompJSON(c.hostConfig) {
            let bpf = try seccompProgram(json, c.hostConfig)
            let path = "\(c.cdir)/seccomp.bpf"
            try bpf.write(to: URL(fileURLWithPath: path), options: .atomic)
            a += ["--seccomp", path]
        }
        a.append(c.rootfs)
        if let e {
            a += e.cmd
        } else {
            let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
            guard !argv.isEmpty else { throw APIError(400, "no command specified") }
            a += (initGiven ? ["/sbin/docker-init", "--"] : []) + argv  // (e nil here: the container's first process)
        }
        l.args = a
        return l
    }

    // HostConfig.SecurityOpt's seccomp profile, the JSON the Docker CLI read from FILE (seccomp=FILE, or the older
    // seccomp:FILE); nil for none, unconfined, or builtin (Docker's default profile, which dockless does not put on)
    static func seccompJSON(_ hc: [String: Any]) -> String? {
        for o in hc["SecurityOpt"] as? [String] ?? [] where o.hasPrefix("seccomp=") || o.hasPrefix("seccomp:") {
            let v = String(o.dropFirst(8))
            return v == "unconfined" || v == "builtin" ? nil : v
        }
        return nil
    }
    // HostConfig.Ulimits (--ulimit, compose's ulimits) as the engine's --ulimit NAME=SOFT:HARD, over the limits a
    // container starts with (vm/limits.c): -1 unlimited. A name there is none of, or a soft one above its hard
    // one, refused as the docker CLI refuses it (the daemon's runc fails the start for either)
    static let ulimitNames: Set<String> = [
        "core", "cpu", "data", "fsize", "locks", "memlock", "msgqueue", "nice", "nofile", "nproc", "rss", "rtprio", "rttime", "sigpending", "stack",
    ]
    static func ulimits(_ hc: [String: Any]) throws -> [String] {
        var out: [String] = []
        for u in hc["Ulimits"] as? [[String: Any]] ?? [] {
            let name = u["Name"] as? String ?? ""
            let soft = (u["Soft"] as? NSNumber)?.int64Value ?? 0
            let hard = (u["Hard"] as? NSNumber)?.int64Value ?? 0
            guard ulimitNames.contains(name) else { throw APIError(400, "invalid ulimit type: \(name)") }
            guard (soft < 0 ? UInt64.max : UInt64(soft)) <= (hard < 0 ? UInt64.max : UInt64(hard)) else {
                throw APIError(400, "ulimit soft limit must be less than or equal to hard limit: \(soft) > \(hard)")
            }
            out += ["--ulimit", "\(name)=\(max(soft, -1)):\(max(hard, -1))"]
        }
        return out
    }
    // that profile as a BPF program (APIError 400 for one Docker refuses too)
    static func seccompProgram(_ json: String, _ hc: [String: Any]) throws -> Data {
        do { return try SeccompProfile.compile(Data(json.utf8), caps: capabilities(hc)) } catch let e as SeccompProfile.Failure { throw APIError(400, e.description) }
    }
    // the container's capabilities ("CAP_*"), as a seccomp profile's includes and excludes test them: its bounding
    // set (HostConfig.CapAdd, CapDrop and Privileged, as the engine is given it), whoever its user is (as Docker's)
    static func capabilities(_ hc: [String: Any]) -> Set<String> {
        // (a name Docker knows not: none, the container refused for it anyway, as create refuses it)
        let caps =
            (try? Run.capabilities(
                add: hc["CapAdd"] as? [String] ?? [], drop: hc["CapDrop"] as? [String] ?? [], privileged: hc["Privileged"] as? Bool ?? false)) ?? 0
        return Set(Run.capNames.indices.filter { caps >> UInt64($0) & 1 == 1 }.map { "CAP_" + Run.capNames[$0] })
    }

    // HostConfig's Binds, Mounts and Tmpfs as the engine's HOST:GUEST[:ro]
    static func mounts(_ c: Ctr) throws -> [String] {
        var out: [String] = []
        func add(_ src: String, _ dst: String, ro: Bool) throws {
            let host = try Run.volumeSource(src, guest: dst, rootfs: c.rootfs, startwd: "/", lower: c.lower)
            out.append("\(host):\(dst)\(ro ? ":ro" : "")")
        }
        for b in c.hostConfig["Binds"] as? [String] ?? [] {
            let p = b.split(separator: ":").map(String.init)
            guard p.count >= 2 else { throw APIError(400, "invalid bind \(b)") }
            try add(p[0], p[1], ro: p.count > 2 && p[2].split(separator: ",").contains("ro"))
        }
        for m in c.hostConfig["Mounts"] as? [[String: Any]] ?? [] {
            guard let dst = m["Target"] as? String else { continue }
            let ro = m["ReadOnly"] as? Bool ?? false
            switch m["Type"] as? String ?? "volume" {
            case "bind": try add(m["Source"] as? String ?? "", dst, ro: ro)
            case "volume":
                let name = m["Source"] as? String ?? ""  // (an anonymous one was named at create)
                try ensureVolume(name, labels: [:], anonymous: (c.hostConfig["DklAnonymousVolumes"] as? [String] ?? []).contains(name))
                try add(name, dst, ro: ro)
            case "tmpfs": out.append("\(tmpfsDir(c, dst)):\(dst)")
            default: throw APIError(400, "mount type \(m["Type"] ?? "") is not supported")
            }
        }
        for (dst, _) in c.hostConfig["Tmpfs"] as? [String: String] ?? [:] { out.append("\(tmpfsDir(c, dst)):\(dst)") }
        return out
    }
    static func tmpfsDir(_ c: Ctr, _ dst: String) -> String { "\(c.cdir)/tmpfs/\(Store.sha256(Data(dst.utf8)).prefix(12))" }
    static func dim(_ n: Int) -> UInt16 { UInt16(clamping: max(1, n)) }

    struct Child {
        var pid: pid_t = 0
        var control: Int32 = -1  // the engine's --control-fd: Linux signal numbers for the guest's first process
        var stdin: Int32 = -1  // to write the process's input (the pty when a terminal)
        var out: [(fd: Int32, stream: UInt8)] = []
    }

    // the engine with l, in a session of its own; its stdio a terminal (tty) or pipes, stdin a pipe
    // only when it is to be given input
    static func spawn(_ l: Launch, tty: Bool, stdin: Bool, size: (Int, Int)? = nil, control: Bool = false) throws -> Child {
        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        var attr: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        // the engine starts with every signal at its default and none blocked: whatever this thread
        // blocks or the server ignores (SIGPIPE) is not the container's
        var none = sigset_t()
        var all = sigset_t()
        sigemptyset(&none)
        sigfillset(&all)
        posix_spawnattr_setsigmask(&attr, &none)
        posix_spawnattr_setsigdefault(&attr, &all)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))
        var close_after: [Int32] = []
        var ch = Child()
        if tty {
            var m: Int32 = 0
            var s: Int32 = 0
            var ws = winsize(ws_row: dim(size?.0 ?? 24), ws_col: dim(size?.1 ?? 80), ws_xpixel: 0, ws_ypixel: 0)
            guard openpty(&m, &s, nil, nil, &ws) == 0 else { throw APIError(500, "openpty: \(String(cString: strerror(errno)))") }
            _ = fcntl(m, F_SETFD, FD_CLOEXEC)
            posix_spawn_file_actions_addopen(&fa, 0, ttyname(s), O_RDWR, 0)  // the new session's controlling terminal
            posix_spawn_file_actions_adddup2(&fa, 0, 1)
            posix_spawn_file_actions_adddup2(&fa, 0, 2)
            close_after.append(s)
            ch.stdin = m
            ch.out = [(m, 1)]
        } else {
            if stdin {
                var p: [Int32] = [0, 0]
                pipe(&p)
                _ = fcntl(p[1], F_SETFD, FD_CLOEXEC)
                posix_spawn_file_actions_adddup2(&fa, p[0], 0)
                close_after.append(p[0])
                ch.stdin = p[1]
            } else {  // /dev/null: read and write for a container's first process, read for an exec's (as Docker's)
                posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", control ? O_RDWR : O_RDONLY, 0)
            }
            for (fd, stream) in [(Int32(1), UInt8(1)), (2, 2)] {
                var p: [Int32] = [0, 0]
                pipe(&p)
                _ = fcntl(p[0], F_SETFD, FD_CLOEXEC)
                posix_spawn_file_actions_adddup2(&fa, p[1], fd)
                close_after.append(p[1])
                ch.out.append((p[0], stream))
            }
        }
        // the environment through fd 3, never on a command line
        var ep: [Int32] = [0, 0]
        pipe(&ep)
        _ = fcntl(ep[1], F_SETFD, FD_CLOEXEC)
        posix_spawn_file_actions_adddup2(&fa, ep[0], 3)
        close_after.append(ep[0])
        var extra = ["--env-fd", "3"]
        if control {
            var cp: [Int32] = [0, 0]
            guard pipe(&cp) == 0 else {
                for fd in close_after { close(fd) }
                close(ep[1])
                if ch.stdin >= 0 { close(ch.stdin) }
                for o in ch.out where o.fd != ch.stdin { close(o.fd) }
                throw APIError(500, "pipe: \(String(cString: strerror(errno)))")
            }
            _ = fcntl(cp[1], F_SETFD, FD_CLOEXEC)
            _ = fcntl(cp[1], F_SETFL, O_NONBLOCK)  // a signal is a few bytes; a full pipe drops it rather than block
            posix_spawn_file_actions_adddup2(&fa, cp[0], 4)
            close_after.append(cp[0])
            ch.control = cp[1]
            extra += ["--control-fd", "4"]
        }
        posix_spawn_file_actions_addchdir(&fa, l.cwd)
        let path = Run.selfPath
        let argv = ([path, "run"] + extra + l.args).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        let r = posix_spawn(&ch.pid, path, &fa, &attr, argv, environ)
        for fd in close_after { close(fd) }
        if r != 0 {
            close(ep[1])
            if ch.control >= 0 { close(ch.control) }
            if ch.stdin >= 0 && !tty { close(ch.stdin) }
            for o in ch.out { close(o.fd) }
            throw APIError(500, "cannot start dockless: \(String(cString: strerror(r)))")
        }
        let env = Data(l.env.joined(separator: "\0").utf8)
        let w = ep[1]
        Thread.detachNewThread {
            env.withUnsafeBytes { b in
                var off = 0
                while off < b.count {
                    let n = write(w, b.baseAddress! + off, b.count - off)
                    if n <= 0 { break }
                    off += n
                }
            }
            close(w)
        }
        return ch
    }

    // ---- the log: records of [stream][8-byte time in ns][4-byte length][bytes], big-endian
    static func appendLog(_ path: String, _ stream: UInt8, _ d: Data) {
        var rec = Data([stream])
        withUnsafeBytes(of: UInt64(Date().timeIntervalSince1970 * 1e9).bigEndian) { rec += $0 }
        withUnsafeBytes(of: UInt32(d.count).bigEndian) { rec += $0 }
        rec += d
        let fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0o600)
        guard fd >= 0 else { return }
        rec.withUnsafeBytes { _ = write(fd, $0.baseAddress!, $0.count) }
        close(fd)
    }
    static func readLog(_ path: String) -> [(stream: UInt8, ns: UInt64, data: Data)] { parseLog(FileManager.default.contents(atPath: path) ?? Data()).records }
    // the log's whole records from offset on, read a piece at a time (4 MB, or a record's length if more),
    // each to visit (false: stop there), none at or past `to`; the offset past the last one visited
    @discardableResult
    static func eachLogRecord(_ path: String, from: UInt64 = 0, to: UInt64 = .max, visit: (UInt8, UInt64, Data) -> Bool) -> UInt64 {
        let fd = open(path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { return from }
        defer { close(fd) }
        var off = from
        var buf = [UInt8]()
        var want = 4 << 20
        while true {
            var piece = [UInt8](repeating: 0, count: want)
            let n = piece.withUnsafeMutableBytes { pread(fd, $0.baseAddress, want, off_t(off) + off_t(buf.count)) }
            if n <= 0 { return off }
            buf += piece[0..<n]
            var i = 0
            while i + 13 <= buf.count {
                if off + UInt64(i) >= to { return off + UInt64(i) }
                let ns = buf[(i + 1)..<(i + 9)].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
                let len = Int(buf[(i + 9)..<(i + 13)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
                guard i + 13 + len <= buf.count else {
                    want = max(4 << 20, 13 + len - (buf.count - i))  // (a record longer than a piece: read whole)
                    break
                }
                if !visit(buf[i], ns, Data(buf[(i + 13)..<(i + 13 + len)])) { return off + UInt64(i + 13 + len) }
                i += 13 + len
            }
            off += UInt64(i)
            buf.removeFirst(i)
            if n < piece.count && buf.isEmpty { return off }
        }
    }
    // the whole records in d, and the bytes they take (a record being written is left for later)
    static func parseLog(_ d: Data) -> (records: [(stream: UInt8, ns: UInt64, data: Data)], consumed: Int) {
        var out: [(UInt8, UInt64, Data)] = []
        var i = 0
        let b = [UInt8](d)
        while i + 13 <= b.count {
            let ns = b[(i + 1)..<(i + 9)].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
            let n = Int(b[(i + 9)..<(i + 13)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
            guard i + 13 + n <= b.count else { break }
            out.append((b[i], ns, Data(b[(i + 13)..<(i + 13 + n)])))
            i += 13 + n
        }
        return (out, i)
    }

    // ---- monitors: each container's (and exec's) own process, found by a short socket path (a unix
    // socket's is capped at 104 bytes; a store's path is not): /tmp/dockless-UID/STORE-NAME.sock
    static func socketPath(_ name: String) -> String {
        let dir = "/tmp/dockless-\(getuid())"
        mkdir(dir, 0o700)
        return "\(dir)/\(Store.sha256(Data(Store.home.utf8)).prefix(8))-\(name).sock"
    }
    // how a monitor starts: `dockless __monitor SPEC`, in a session of its own, outliving the server
    // (unit tests run it in a thread instead)
    nonisolated(unsafe) static var monitorLauncher: (String) -> Void = { spec in
        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_adddup2(&fa, 1, 2)
        var attr: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        var none = sigset_t()
        var all = sigset_t()
        sigemptyset(&none)
        sigfillset(&all)
        posix_spawnattr_setsigmask(&attr, &none)
        posix_spawnattr_setsigdefault(&attr, &all)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))
        let path = Run.selfPath
        let argv = [path, "__monitor", spec].map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var pid: pid_t = 0
        if posix_spawn(&pid, path, &fa, &attr, argv, environ) == 0 {
            let child = pid
            Thread.detachNewThread {  // the server reaps it if it is still around when the monitor ends
                var st: Int32 = 0
                while waitpid(child, &st, 0) < 0 && errno == EINTR {}
            }
        }
    }
    static func connect(_ path: String) -> Int32? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &a.sun_path) { b in for (i, c) in path.utf8.prefix(103).enumerated() { b[i] = c } }
        let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        if r != 0 {
            close(fd)
            return nil
        }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        return fd
    }
    // one command to a monitor, and its answer (nil: no monitor)
    @discardableResult
    static func ask(_ socket: String, _ line: String) -> String? {
        guard let fd = connect(socket) else { return nil }
        let c = Conn(fd)
        c.write(Data((line + "\n").utf8))
        return c.readLine()
    }

    // ---- start: a monitor with what the run needs, waited for until the engine runs
    // lock held
    static func start(_ c: Ctr) throws {
        if c.starting {  // another request is starting it: its result is this one's
            while c.starting { lock.wait() }
            if let e = c.startError { throw e }
            return
        }
        if c.state == "running" || c.state == "restarting" { return }
        if c.removing { throw APIError(409, "removal of container \(c.id) is in progress") }  // (a start that failed takes it away)
        c.starting = true
        c.startError = nil
        do { try launchMonitor(c) } catch {
            c.startError = error
            c.startFailures += 1
            c.starting = false
            lock.broadcast()
            throw error
        }
        c.starting = false
        lock.broadcast()
    }
    // lock held
    static func launchMonitor(_ c: Ctr) throws {
        let l = try launch(c)
        rewriteHostsAround(c)
        var spec = MonitorSpec(args: l.args, env: l.env, cwd: l.cwd, log: c.log, state: c.statePath, socket: c.socket)
        spec.rootfs = c.rootfs
        spec.tty = c.tty
        spec.stdin = c.config["OpenStdin"] as? Bool ?? false
        spec.stdinOnce = c.config["StdinOnce"] as? Bool ?? false
        if let s = consoleSize(c.hostConfig) { (spec.rows, spec.cols) = (s.0, s.1) }
        let rp = c.hostConfig["RestartPolicy"] as? [String: Any]
        spec.restart = rp?["Name"] as? String ?? "no"
        spec.maxRetry = rp?["MaximumRetryCount"] as? Int ?? 0
        spec.stopSignal = linuxSignal(c.config["StopSignal"] as? String ?? "SIGTERM") ?? 15
        spec.stopTimeout = c.config["StopTimeout"] as? Int ?? 10
        spec.tmpfs = tmpfsDirs(c)
        if let h = c.config["Healthcheck"] as? [String: Any], let test = healthTest(h) {
            let pl = try launch(c, exec: Exec(id: "", ctr: c.id, body: ["Cmd": test]))
            func secs(_ k: String, _ d: Double) -> Double { ((h[k] as? NSNumber)?.doubleValue).map { $0 > 0 ? $0 / 1e9 : d } ?? d }
            spec.probe = MonitorSpec.Probe(
                args: pl.args, env: pl.env, cwd: pl.cwd, interval: secs("Interval", 30), timeout: secs("Timeout", 30), startPeriod: secs("StartPeriod", 0),
                startInterval: secs("StartInterval", 5), retries: max(1, (h["Retries"] as? Int) ?? 3))
        }
        if c.hostConfig["AutoRemove"] as? Bool == true {
            spec.removeOnExit = [c.cdir, "\(dir)/containers/\(c.id).json", "\(netDir)/hosts.\(c.short)"]
            spec.unsupported = [Unsupported.file(c.cdir), c.image, c.name]
        }
        spec.waitAttach = c.pendingAttach
        c.pendingAttach = 0  // those attaches are this run's
        c.startEpoch += 1
        spec.exitFile = "\(dir)/exits/\(c.id)"
        Store.mkdirs("\(dir)/exits")
        let before = c.ms.generation
        guard let d = try? JSONEncoder().encode(spec), (try? d.write(to: URL(fileURLWithPath: c.specPath), options: .atomic)) != nil else {
            throw APIError(500, "\(c.specPath): cannot write")
        }
        monitorLauncher(c.specPath)
        let deadline = Date().addingTimeInterval(15)
        let record = "\(dir)/containers/\(c.id).json"
        func started() -> Bool { (MonitorState.read(c.statePath)?.generation ?? 0) > before || !Store.exists(record) }  // (an AutoRemove one may be gone already)
        while !started() && Date() < deadline { lock.wait(until: Date().addingTimeInterval(0.02)) }
        guard started() else { throw APIError(500, "container \(c.id) did not start") }
        event("container", "start", id: c.id, attrs: c.attrs)
        watch(c)
        lock.broadcast()
    }
    static func consoleSize(_ h: [String: Any]) -> (Int, Int)? {
        guard let s = h["ConsoleSize"] as? [Int], s.count == 2, s[0] > 0, s[1] > 0 else { return nil }
        return (s[0], s[1])
    }
    static func tmpfsDirs(_ c: Ctr) -> [String] {
        ((c.hostConfig["Mounts"] as? [[String: Any]] ?? []).filter { $0["Type"] as? String == "tmpfs" }.compactMap { $0["Target"] as? String }
            + Array((c.hostConfig["Tmpfs"] as? [String: String] ?? [:]).keys)).map { tmpfsDir(c, $0) }
    }

    // lock held: the server follows a running container's monitor, for Docker's events
    static func watch(_ c: Ctr) {
        guard !c.watching, let fd = connect(c.socket) else { return }
        c.watching = true
        let conn = Conn(fd)
        conn.write(Data("events\n".utf8))
        Thread.detachNewThread {
            while let line = conn.readLine() {
                let w = line.split(separator: " ").map(String.init)
                lock.lock()
                var a = c.attrs
                switch w.first ?? "" {
                case "start": event("container", "start", id: c.id, attrs: a)
                case "die":
                    a["exitCode"] = w.count > 1 ? w[1] : "0"
                    c.lastExit = Int(a["exitCode"]!)
                    event("container", "die", id: c.id, attrs: a)
                case "health": event("container", "health_status: \(w.count > 1 ? w[1] : "")", id: c.id, attrs: a)
                default: break
                }
                lock.broadcast()
                lock.unlock()
            }
            lock.lock()
            c.watching = false
            if containers[c.id] != nil && !Store.exists("\(dir)/containers/\(c.id).json") {  // AutoRemove: its monitor took it
                containers[c.id] = nil
                rewriteHostsAround(c)
                event("container", "destroy", id: c.id, attrs: c.attrs)
            }
            lock.broadcast()
            lock.unlock()
        }
    }

    // stop: the monitor sends the stop signal (or this one), SIGKILL after t, and lets no restart
    // policy bring it back
    static func stop(_ c: Ctr, timeout t: Int?, signal: String? = nil) {
        let sig = linuxSignal(signal ?? c.config["StopSignal"] as? String ?? "SIGTERM") ?? 15
        ask(c.socket, "stop \(sig) \(t ?? c.config["StopTimeout"] as? Int ?? 10)")
        let deadline = Date().addingTimeInterval(5)
        while c.ms.state == "running" && Date() < deadline { usleep(20_000) }
    }

    // A signal for a container: its monitor sends it, SIGKILL to the engine's group, any other to the
    // guest's first process through the engine's control fd (Linux's numbers: real-time ones too)
    static func send(_ c: Ctr, _ sig: Int) { ask(c.socket, "signal \(sig)") }
    // a Docker signal name (TERM, SIGTERM, SIGRTMIN+3) or number, as Linux numbers it
    static let linuxSignals: [String: Int] = [
        "HUP": 1, "INT": 2, "QUIT": 3, "ILL": 4, "TRAP": 5, "ABRT": 6, "IOT": 6, "BUS": 7, "FPE": 8, "KILL": 9, "USR1": 10, "SEGV": 11, "USR2": 12, "PIPE": 13,
        "ALRM": 14, "TERM": 15, "STKFLT": 16, "CHLD": 17, "CONT": 18, "STOP": 19, "TSTP": 20, "TTIN": 21, "TTOU": 22, "URG": 23, "XCPU": 24, "XFSZ": 25,
        "VTALRM": 26, "PROF": 27, "WINCH": 28, "IO": 29, "POLL": 29, "PWR": 30, "SYS": 31, "RTMIN": 34, "RTMAX": 64,
    ]
    static func linuxSignal(_ s: String) -> Int? {
        var n = s.uppercased()
        if n.hasPrefix("SIG") { n.removeFirst(3) }
        if let v = Int(n) { return (1...64).contains(v) ? v : nil }
        for (base, sign) in [("RTMIN+", 1), ("RTMAX-", -1)] where n.hasPrefix(base) {
            guard let k = Int(n.dropFirst(base.count)), (0...30).contains(k), let b = linuxSignals[String(base.dropLast())] else { return nil }
            let v = b + sign * k
            return (34...64).contains(v) ? v : nil
        }
        return linuxSignals[n]
    }

    // ---- pause: the engine stopped whole (every process of the container is a thread of it), and the
    // container's execs with it
    // whether its monitor did it (its execs' follow, as they can)
    @discardableResult
    static func pause(_ c: Ctr, _ on: Bool) -> Bool {
        guard ask(c.socket, "pause \(on ? 1 : 0)") == "ok" else { return false }
        for e in execs.values where e.ctr == c.id && e.running { ask(e.socket, "pause \(on ? 1 : 0)") }
        return true
    }

    // remove: stopped first when force, its rootfs, log and record gone; anonymous volumes too with v
    // marked: the caller set removing itself, under the lock (a start that failed: no other start runs it since)
    static func remove(_ ref: String, force: Bool, volumes: Bool, marked: Bool = false) throws {
        lock.lock()
        let c = try { () throws -> Ctr in
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            if c.state == "running" && !force { throw APIError(409, "You cannot remove a running container \(c.id). Stop the container before attempting removal or force remove") }
            if c.removing && !marked { throw APIError(409, "removal of container \(c.id) is already in progress") }
            c.removing = true
            return c
        }()
        if c.state == "running" || c.state == "restarting" {
            stop(c, timeout: 0, signal: "KILL")
            let deadline = Date().addingTimeInterval(10)  // the monitor gone: nothing writes into the container any more
            while let m = MonitorState.read(c.statePath), m.monitor > 0, m.monitor != getpid(), kill(m.monitor, 0) == 0, Date() < deadline { usleep(20_000) }
        }
        lock.lock()
        defer { lock.unlock() }
        containers[c.id] = nil
        unlink("\(dir)/containers/\(c.id).json")
        unlink("\(netDir)/hosts.\(c.short)")
        unlink(c.socket)
        Unsupported.archive(Unsupported.file(c.cdir), image: c.image, container: c.name)  // (serve --unsupported-log's)
        Store.removeContainer(c.short)
        if volumes { for v in c.hostConfig["DklAnonymousVolumes"] as? [String] ?? [] { removeVolume(v) } }  // named at create
        rewriteHostsAround(c)
        event("container", "destroy", id: c.id, attrs: c.attrs)
        lock.broadcast()
    }
}
