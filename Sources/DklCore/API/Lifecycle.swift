import Darwin
import DocklessKit
import Foundation

extension API {
    // ---- monitors: each container's (and exec's) own process, found by a short socket path (a unix
    // socket's is capped at 104 bytes; a store's path is not): /tmp/dockless-UID/STORE-NAME.sock
    static func socketPath(_ name: String) -> String {
        let dir = "/tmp/dockless-\(getuid())"
        mkdir(dir, 0o700)
        return "\(dir)/\(Store.sha256(Data(Store.home.utf8)).prefix(8))-\(name).sock"
    }
    // how a monitor starts: `dockless __monitor SPEC`, in a session of its own, outliving the server
    // (unit tests run it in a thread instead)
    nonisolated(unsafe) static var monitorLauncher: (String) throws -> Void = { spec in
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
        let result = posix_spawn(&pid, path, &fa, &attr, argv, environ)
        guard result == 0 else { throw APIError(500, "could not start monitor: \(String(cString: strerror(result)))") }
        let child = pid
        Thread.detachNewThread {  // the server reaps it if it is still around when the monitor ends
            do { _ = try Run.waitChild(child) } catch { warn("dockless: \(error)") }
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
    // The monitor replaces state.json atomically. Watch its directory before spawning so a fast
    // start between the state check and the wait leaves an event queued for this request.
    private final class StartWatch {
        let fd: Int32
        let queue: Int32

        init?(_ directory: String) {
            fd = open(directory, O_EVTONLY | O_CLOEXEC)
            queue = kqueue()
            guard fd >= 0, queue >= 0 else { return nil }
            var change = kevent64_s()
            change.ident = UInt64(fd)
            change.filter = Int16(EVFILT_VNODE)
            change.flags = UInt16(EV_ADD | EV_CLEAR)
            change.fflags = UInt32(NOTE_WRITE | NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE)
            if kevent64(queue, &change, 1, nil, 0, 0, nil) < 0 { return nil }
        }
        deinit {
            if queue >= 0 { close(queue) }
            if fd >= 0 { close(fd) }
        }

        // Fall back to the condition if the directory goes away before the AutoRemove record does.
        func wait(until deadline: Date) -> Bool {
            var event = kevent64_s()
            var timeout = timespec(tv_sec: 0, tv_nsec: Int(max(0, min(0.5, deadline.timeIntervalSinceNow)) * 1e9))
            let n = kevent64(queue, nil, 0, &event, 1, 0, &timeout)
            if n < 0 { return errno == EINTR }
            return event.flags & UInt16(EV_ERROR) == 0 && event.fflags & UInt32(NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE) == 0
        }
    }

    // lock held
    static func launchMonitor(_ c: Ctr) throws {
        if c.storeWriters == 0, Layers.isStore(c.rootfs) { Layers.gc(c.rootfs) }  // (no engine on it yet, nor docker cp's writes)
        c.helped = false  // (the last run's)
        let l = try launch(c)
        c.helped = l.args.prefix { $0 != c.rootfs }.contains("--egress")
        c.publishing = !portsToPublish(c).isEmpty
        try writeReach()  // (no start without it: an engine that finds no file is kept from nobody)
        c.save()
        rewriteHostsAround(c, reach: false)  // (written above)
        var spec = MonitorSpec(args: l.args, env: l.env, cwd: l.cwd, log: c.log, state: c.statePath, socket: c.socket)
        spec.rootfs = c.rootfs
        spec.gpuDirectory = l.gpuDirectory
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
            // (its store first: the record last)
            spec.removeOnExit = [Store.storeRoot(c.short), c.cdir, "\(dir)/containers/\(c.id).json", "\(netDir)/hosts.\(c.short)", egressFile(c)]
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
        var changes = StartWatch(c.cdir)
        try monitorLauncher(c.specPath)
        let deadline = Date().addingTimeInterval(l.gpuDirectory == nil ? 15 : 40)
        let record = "\(dir)/containers/\(c.id).json"
        // (an AutoRemove one may be gone already: its monitor takes its directory, the state with it, before its
        // record, so what was seen is kept, not looked at again)
        while true {
            if let state = MonitorState.read(c.statePath), state.generation > before {
                if let error = state.startError { throw APIError(500, error) }
                break
            }
            if !Store.exists(record) { break }
            guard Date() < deadline else { throw APIError(500, "container \(c.id) did not start") }
            if let watch = changes {
                lock.unlock()
                if !watch.wait(until: deadline) { changes = nil }
                lock.lock()
            } else {
                lock.wait(until: Date().addingTimeInterval(0.02))
            }
        }
        event("container", "start", id: c.id, attrs: c.attrs)
        watch(c)
        lock.broadcast()
    }
    static func consoleSize(_ h: [String: Any]) -> (Int, Int)? {
        guard let s = h["ConsoleSize"] as? [Int], s.count == 2, s[0] > 0, s[1] > 0 else { return nil }
        return (s[0], s[1])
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
                forget(c)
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

    // ---- pause: the engine stopped whole (every process of the container is a thread of it, its execs' too);
    // whether its monitor did it
    @discardableResult
    static func pause(_ c: Ctr, _ on: Bool) -> Bool { ask(c.socket, "pause \(on ? 1 : 0)") == "ok" }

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
        forget(c)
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
