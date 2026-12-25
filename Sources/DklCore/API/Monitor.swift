// A container's monitor (`dockless __monitor SPEC`): what keeps a container going without a server. It
// starts the engine, writes its output to the container's log and its state to a file, applies the
// restart policy, runs the healthcheck, and on a unix socket of its own takes what the server asks:
// attach (output out, input in), signals, stop, kill, pause, resize, and a stream of what happens. It
// writes its container's events to Docker's event log (Events.swift). The server reads the files and
// comes and goes; the monitor stays while the container runs, and ends with it. An exec has a monitor
// too, for one run.
import Darwin
import DocklessKit
import Foundation

struct MonitorSpec: Codable {
    var args: [String]  // the engine's, after `run`
    var env: [String]
    var cwd: String
    var gpuDirectory: String?
    var tty = false
    var stdin = false  // the container is given input (OpenStdin; an exec's AttachStdin)
    var stdinOnce = false  // its input ends with the first attached client's
    var rows: Int?
    var cols: Int?
    var log: String
    var state: String
    var socket: String
    var restart = "no"
    var maxRetry = 0
    var stopSignal = 15
    var stopTimeout = 10
    var tmpfs: [String] = []  // directories made empty before each run
    var probe: Probe?
    var removeOnExit: [String] = []  // AutoRemove: what goes when it has ended
    var unsupported: [String]?  // AutoRemove's too: its record of what it lacked, its image and name (serve --unsupported-log)
    var exec = false
    var execID = ""
    var record = ""  // the container's (its events name it by this; an AutoRemove one's goes last)
    var rootfs = ""  // the container's shared memory goes with its root on AutoRemove
    var waitAttach = 0  // clients that attached before the start: the engine waits for them
    var exitFile = ""  // the last exit code, kept where an AutoRemove does not take it

    struct Probe: Codable {
        var args: [String]
        var env: [String]
        var cwd: String
        var interval = 30.0, timeout = 30.0, startPeriod = 0.0, startInterval = 5.0
        var retries = 3
    }
}

struct MonitorState: Codable {
    var state = "created"  // running, restarting, exited
    var monitor: Int32 = 0
    var pid: Int32 = 0  // the engine's (an exec's: its client's)
    var probe: Int32 = 0  // a running health probe's client
    var exitCode = 0
    var startedAt = 0.0
    var finishedAt = 0.0
    var restartCount = 0
    var paused = false
    var generation = 0
    var startError: String?
    var health: Health?
    struct Health: Codable {
        var status = "starting"
        var failingStreak = 0
        var log: [Entry] = []
        struct Entry: Codable {
            var start: String, end: String, exitCode: Int, output: String
        }
    }

    static func read(_ path: String) -> MonitorState? {
        FileManager.default.contents(atPath: path).flatMap { try? JSONDecoder().decode(MonitorState.self, from: $0) }
    }
}

final class Monitor: @unchecked Sendable {
    let spec: MonitorSpec
    var st = MonitorState()
    let cond = NSCondition()
    var child: Engine.Process?
    var stopping = false
    var attached: [(conn: Conn, out: Bool, err: Bool)] = []
    var replaying: [Conn] = []  // attaching clients sent the log (cond)
    // before the monitor ends (under cond): the clients still being written to (the attached of runs
    // over, an attach to a run over), the connections taken whose command is not yet (an attach among
    // them is one of the first before it is settled), and whether connections are still taken
    var writing = 0
    var unsettled = 0
    var accepting = false
    var attaches = 0  // attach connections made, for waitAttach
    var watchers: [Conn] = []
    var stdinClosed = false
    var finished = false  // no run will come any more

    init(_ spec: MonitorSpec) { self.spec = spec }

    // ---- the entry: runs until the container has ended for good; its last exit code
    static func main(_ specPath: String) -> Int32 {
        guard let d = FileManager.default.contents(atPath: specPath), let spec = try? JSONDecoder().decode(MonitorSpec.self, from: d) else {
            warn("dockless: \(specPath): no monitor spec")
            return 125
        }
        signal(SIGPIPE, SIG_IGN)
        return Monitor(spec).run()
    }

    func save() {
        if let d = try? JSONEncoder().encode(st) { try? d.write(to: URL(fileURLWithPath: spec.state), options: .atomic) }
    }
    // The state saved, and with it Docker's event for what it says (none of a container whose record is gone).
    func save(_ action: String, _ extra: [String: String] = [:]) {
        API.eventLog.append {
            save()
            return event(action, extra)
        }
    }
    // the container as its record has it now (its name may have changed since it started)
    func event(_ action: String, _ extra: [String: String] = [:]) -> [String: Any]? {
        guard let r = API.load(spec.record), let id = r["Id"] as? String else { return nil }
        return API.message("container", action, id: id, attrs: Ctr.attrs(r).merging(extra) { $1 })
    }
    // cond held: the end of a run (of an exec: its process's)
    func saveEnd(_ code: Int32) {
        if spec.exec { save("exec_die", ["execID": spec.execID, "exitCode": "\(code)"]) } else { save("die", ["exitCode": "\(code)"]) }
    }
    // cond held
    func tell(_ line: String) { watchers.removeAll { !$0.send(Data((line + "\n").utf8)) } }

    func run() -> Int32 {
        st = MonitorState.read(spec.state) ?? MonitorState()
        st.monitor = getpid()
        st.startError = nil
        st.paused = false
        let listener = listen()
        var mine = stat()
        let bound = stat(spec.socket, &mine) == 0
        var listening = listener >= 0
        // no more connections: the listener shut and closed, and the socket file gone if it is still this
        // monitor's (a restart's next monitor may have one there)
        func stopListening() {
            if listening {
                shutdown(listener, SHUT_RDWR)  // (its accept returns)
                close(listener)
                listening = false
            }
            var now = stat()
            if bound && stat(spec.socket, &now) == 0 && now.st_ino == mine.st_ino && now.st_dev == mine.st_dev { unlink(spec.socket) }
        }
        defer { stopListening() }
        // attaches made before the start: their clients are waiting for the first output
        cond.lock()
        let until = Date().addingTimeInterval(10)
        while attaches < spec.waitAttach && cond.wait(until: until) {}
        cond.unlock()
        var code: Int32 = 0
        var ranFor = 0.0
        var started = false
        while true {
            cond.lock()
            if stopping {
                cond.unlock()
                break
            }
            for d in spec.tmpfs {
                Store.rmrf(d)
                Store.mkdirs(d)
                chmod(d, 0o1777)
            }
            let ch: Engine.Process
            do {
                ch = try API.spawn(
                    API.Launch(args: spec.args, env: spec.env, cwd: spec.cwd, gpuDirectory: spec.gpuDirectory),
                    tty: spec.tty, stdin: spec.stdin, size: spec.rows.map { ($0, spec.cols ?? 80) }, control: !spec.exec)
            } catch {
                appendErr("\(error)")
                st.startError = spec.gpuDirectory == nil ? (error as? APIError)?.message ?? "\(error)" : "could not start GPU engine"
                st.generation += 1
                st.state = "exited"
                st.exitCode = 127
                if spec.exec || started { saveEnd(127) } else { save() }  // (a start that failed: no event, as Docker's)
                tell("die 127")
                cond.broadcast()
                cond.unlock()
                code = 127
                break
            }
            child = ch
            stdinClosed = false
            let g = DispatchGroup()
            for o in ch.output {
                g.enter()
                Thread.detachNewThread {
                    self.pump(o.fd, o.stream, close: !self.spec.tty)
                    g.leave()
                }
            }
            // Drain stderr during renderer initialization. EOF before the acknowledgement is a failed start.
            if spec.gpuDirectory != nil {
                cond.unlock()
                let ready = Engine.rendererReady(ch.control)
                cond.lock()
                if !ready {
                    st.startError = "GPU renderer failed to start"
                    kill(ch.pid, SIGKILL)
                }
            }
            st.generation += 1
            let gen = st.generation
            if st.startError == nil {
                started = true
                st.state = "running"
                st.pid = ch.pid
                st.probe = 0
                st.startedAt = Date().timeIntervalSince1970
                st.exitCode = 0
                if spec.probe != nil { st.health = MonitorState.Health() }
                if spec.exec { save() } else { save("start") }
                tell("start")
                cond.broadcast()
                if spec.probe != nil { Thread.detachNewThread { self.healthLoop(gen) } }
            }
            cond.unlock()
            do {
                code = try Run.waitChild(ch.pid).code
            } catch {
                appendErr("\(error)")
                code = 125
            }
            // the engine gone (ended, or killed: docker stop): what is left in its pipes goes to the
            // attached without waiting for them, so that the run's end is not held up by a client that
            // does not read (a pipe's worth at most; while it runs, its output waits for them)
            cond.lock()
            for a in attached { a.conn.stopWaiting() }
            for c in replaying { c.stopWaiting() }  // (one still reading the log: its rest queued, not waited for)
            cond.unlock()
            if spec.exec {
                // as Docker's: the exec over when its process is (its exit code, not running), its output waited for
                // 2 s more, then ended (a process it left, the container's now, may hold its pipes or terminal)
                cond.lock()
                st.state = "exited"
                st.pid = 0
                st.exitCode = Int(code)
                st.finishedAt = Date().timeIntervalSince1970
                saveEnd(code)
                cond.unlock()
                _ = g.wait(timeout: .now() + 2)
            } else {
                g.wait()
            }
            cond.lock()
            if let s = child?.stdin, s >= 0 { close(s) }  // (StdinOnce may have closed it already)
            if ch.control >= 0 { close(ch.control) }
            child = nil
            ranFor = Date().timeIntervalSince1970 - st.startedAt
            st.state = "exited"
            st.pid = 0
            st.paused = false
            st.exitCode = Int(code)
            st.finishedAt = Date().timeIntervalSince1970
            let again =
                !stopping && st.startError == nil
                && (spec.restart == "always" || spec.restart == "unless-stopped"
                    || (spec.restart == "on-failure" && code != 0 && (spec.maxRetry == 0 || st.restartCount < spec.maxRetry)))
            if again {
                if ranFor >= 10 { st.restartCount = 0 }
                st.state = "restarting"
                st.restartCount += 1
            }
            if spec.exec || !started { save() } else { saveEnd(code) }  // (an exec's end is told already)
            tell("die \(code)")
            // attached clients end with the run (after the state: an exec's client reads its exit code next),
            // once what was sent to them is written: not under the lock (one that does not read holds up
            // only itself, not a stop waiting for the state), and waited for before the monitor ends
            // (a client that does not read: cut off after 30 s, so that the monitor ends)
            for a in attached {
                writing += 1
                DispatchQueue.global().async {
                    a.conn.drain(within: 30)
                    shutdown(a.conn.fd, SHUT_RDWR)
                    self.written()
                }
            }
            attached.removeAll()
            cond.broadcast()
            if !again {
                cond.unlock()
                break
            }
            let delay = min(60.0, 0.1 * pow(2.0, Double(st.restartCount - 1)))
            let wake = Date().addingTimeInterval(delay)
            while !stopping && cond.wait(until: wake) {}
            if stopping {
                st.state = "exited"
                save()
            }
            cond.unlock()
        }
        if !spec.exitFile.isEmpty { try? "\(code)\n".write(toFile: spec.exitFile, atomically: true, encoding: .utf8) }
        cond.lock()
        finished = true
        cond.broadcast()
        cond.unlock()
        // On a failed first start the server reads the error and removes the container.
        // A restart count from a previous monitor cannot tell us this one started.
        if !spec.removeOnExit.isEmpty && (st.startError == nil || started) {
            // what its engine left outside its directory too, as Store.removeContainer takes it
            if !spec.rootfs.isEmpty {
                Store.destroyShared(spec.rootfs)
            }
            if let u = spec.unsupported, u.count == 3 { Unsupported.archive(u[0], image: u[1], container: u[2]) }
            for p in spec.removeOnExit where p != spec.record { Store.rmrf(p) }
            // (its event told by whoever takes the record: docker rm -f may have)
            API.eventLog.append {
                let e = event("destroy")
                return unlink(spec.record) == 0 ? e : nil
            }
        }
        // its watchers told all, outside the lock (one that does not read holds up nobody: cut off past 30 s)
        cond.lock()
        let told = watchers
        watchers.removeAll()
        cond.unlock()
        for w in told {
            w.drain(within: 30)
            shutdown(w.fd, SHUT_RDWR)
        }
        // the last run over: no attach comes to this monitor any more (one waiting for the next start
        // goes to that one's); the connections already taken settled (an attach's log to write counted
        // then: a command not sent within 5 s is not waited for), and what was sent to its attached
        // written, before it ends
        stopListening()
        cond.lock()
        let limit = Date().addingTimeInterval(5)
        while writing > 0 || ((accepting || unsettled > 0) && Date() < limit) {
            if writing > 0 { cond.wait() } else { _ = cond.wait(until: limit) }
        }
        cond.unlock()
        return code
    }
    func written() {
        cond.lock()
        writing -= 1
        cond.broadcast()
        cond.unlock()
    }
    func settled() {
        cond.lock()
        unsettled -= 1
        cond.broadcast()
        cond.unlock()
    }

    func appendErr(_ s: String) { API.appendLog(spec.log, 2, Data("dockless: \(s)\n".utf8)) }

    // output: into the log, and to the attached
    func pump(_ fd: Int32, _ stream: UInt8, close owns: Bool) {
        var buf = [UInt8](repeating: 0, count: 32768)
        while true {
            let n = read(fd, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            let d = Data(buf[0..<n])
            cond.lock()
            API.appendLog(spec.log, stream, d)
            let to = attached.filter { stream == 1 ? $0.out : $0.err }.map(\.conn)
            cond.unlock()
            // the output waits for a client slower than it (not under the lock: the monitor's commands go
            // on meanwhile), as Docker's waits for its attached clients; one gone is let go
            let frame = Conn.frame(stream, d)
            for c in to { c.send(frame, slow: .wait) }
            cond.lock()
            attached.removeAll { $0.conn.closed }
            cond.unlock()
        }
        if owns { close(fd) }
    }

    // ---- the socket: one command a connection
    func listen() -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return -1 }
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        guard spec.socket.utf8.count < MemoryLayout.size(ofValue: a.sun_path) else { return -1 }
        withUnsafeMutableBytes(of: &a.sun_path) { b in for (i, c) in spec.socket.utf8.enumerated() { b[i] = c } }
        unlink(spec.socket)
        let old = umask(0o077)
        let ok = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } } == 0
        umask(old)
        guard ok, Darwin.listen(fd, 16) == 0 else {
            close(fd)
            return -1
        }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        accepting = true
        Thread.detachNewThread {
            while true {
                let c = accept(fd, nil, nil)
                if c < 0 {
                    if errno == EINTR { continue }
                    self.cond.lock()
                    self.accepting = false  // (the listener shut: what it took is counted by now)
                    self.cond.broadcast()
                    self.cond.unlock()
                    return
                }
                _ = fcntl(c, F_SETFD, FD_CLOEXEC)
                let conn = Conn(c)
                self.cond.lock()
                self.unsettled += 1
                self.cond.unlock()
                Thread.detachNewThread { self.serve(conn) }
            }
        }
        return fd
    }

    func reply(_ conn: Conn, _ s: String) {
        conn.write(Data((s + "\n").utf8))
    }

    func serve(_ conn: Conn) {
        let line = conn.readLine()
        let w = (line ?? "").split(separator: " ").map(String.init)
        if line == nil || w.first != "attach" { settled() }  // (an attach: once it is counted or attached)
        guard line != nil else { return }
        switch w.first ?? "" {
        case "attach":  // attach OUT ERR IN LOGS STREAM: the log first (LOGS), then frames until the run ends (STREAM); input in
            let out = w.count > 1 && w[1] == "1"
            let err = w.count > 2 && w[2] == "1"
            let input = w.count > 3 && w[3] == "1"
            let stream = w.count <= 5 || w[5] == "1"
            // the log first (LOGS): read a piece at a time and sent as the client takes it (waited for, not
            // dropped, whatever its size), outside the lock; again while more came meanwhile than a little;
            // the last of it under the lock, so that nothing comes between it and the frames that follow
            var off: UInt64 = 0
            var going = true
            func replay(_ slow: Conn.Slow) -> UInt64 {
                let from = off
                off = API.eachLogRecord(spec.log, from: off) { s, _, d in
                    going = !(s == 1 ? out : err) || conn.send(Conn.frame(s, d), slow: slow)
                    return going
                }
                return off - from
            }
            let logs = w.count > 4 && w[4] == "1"
            cond.lock()
            replaying.append(conn)  // (the run's end lets it go: stopWaiting)
            if child == nil && st.generation > 0 { conn.stopWaiting() }
            cond.unlock()
            if logs { while going && replay(.wait) > 1 << 20 {} }
            cond.lock()
            replaying.removeAll { $0 === conn }
            if logs && going { _ = replay(.queue) }
            let live = stream && (child != nil || st.generation == 0 || attaches < spec.waitAttach)
            if live { attached.append((conn, out, err)) } else { writing += 1 }  // (not live: its log written before the monitor ends)
            unsettled -= 1
            attaches += 1
            cond.broadcast()
            cond.unlock()
            if !live {
                conn.drain(within: 30)  // (one that does not read: cut off, the monitor not held up for ever)
                written()
                return
            }
            if input { feed(conn) }
            // the run's end shuts the connection; until then it is held open
            var b = [UInt8](repeating: 0, count: 64)
            while !input && read(conn.fd, &b, b.count) > 0 {}
            if input {
                cond.lock()
                while attached.contains(where: { $0.conn === conn }) && !conn.closed { cond.wait(until: Date().addingTimeInterval(1)) }
                cond.unlock()
            }
        case "signal":
            cond.lock()
            if let n = Int(w.count > 1 ? w[1] : ""), let ch = child {
                if n == 9 {
                    stopping = true
                    if st.paused { pause(false) }
                    kill(-ch.pid, SIGKILL)
                } else if ch.control >= 0 {
                    let s = "\(n)\n"
                    _ = s.withCString { write(ch.control, $0, strlen($0)) }
                }
            }
            cond.unlock()
            reply(conn, "ok")
        case "stop":  // stop SIGNAL TIMEOUT: no restart from here; SIGKILL after the timeout
            let sig = Int(w.count > 1 ? w[1] : "") ?? spec.stopSignal
            let t = Double(w.count > 2 ? w[2] : "") ?? Double(spec.stopTimeout)
            cond.lock()
            stopping = true
            cond.broadcast()
            if let ch = child {
                let gen = st.generation
                if st.paused { pause(false) }
                if sig == 9 || ch.control < 0 {
                    kill(-ch.pid, SIGKILL)
                } else {
                    let s = "\(sig)\n"
                    _ = s.withCString { write(ch.control, $0, strlen($0)) }
                }
                let deadline = Date().addingTimeInterval(t)
                while st.state == "running" && st.generation == gen && cond.wait(until: deadline) {}
                if st.state == "running" && st.generation == gen {
                    kill(-ch.pid, SIGKILL)
                    while st.state == "running" && st.generation == gen { cond.wait() }
                }
            }
            // and no run comes any more (a restart's backoff ended too): a start may follow at once
            let done = Date().addingTimeInterval(10)
            while !finished && cond.wait(until: done) {}
            cond.unlock()
            reply(conn, "ok")
        case "pause":  // ok, or "not running" (the run over meanwhile: nothing paused)
            cond.lock()
            let running = child != nil
            if running { pause(w.count > 1 && w[1] == "1") }
            cond.unlock()
            reply(conn, running ? "ok" : "not running")
        case "resize":
            cond.lock()
            if spec.tty, let ch = child, ch.stdin >= 0, w.count > 2, let h = Int(w[1]), let wd = Int(w[2]) {
                var ws = winsize(ws_row: API.dim(h), ws_col: API.dim(wd), ws_xpixel: 0, ws_ypixel: 0)
                _ = ioctl(ch.stdin, TIOCSWINSZ, &ws)
            }
            cond.unlock()
            reply(conn, "ok")
        case "events":
            cond.lock()
            watchers.append(conn)
            cond.unlock()
            var b = [UInt8](repeating: 0, count: 64)
            while read(conn.fd, &b, b.count) > 0 {}
            cond.lock()
            watchers.removeAll { $0 === conn }
            cond.unlock()
        default: reply(conn, "unknown")
        }
    }

    // cond held
    func pause(_ on: Bool) {
        guard let ch = child else { return }
        let sig = on ? SIGSTOP : SIGCONT
        kill(-ch.pid, sig)  // (a health check's process with it: the engine's)
        st.paused = on
        save()
        tell(on ? "pause" : "unpause")
    }

    // what the client writes, to the container's input; its end closes the input when stdinOnce
    func feed(_ conn: Conn) {
        // the engine's input once it runs (input may come before: an attach made before the start)
        func fd() -> Int32 {
            cond.lock()
            defer { cond.unlock() }
            while child == nil && !finished { cond.wait(until: Date().addingTimeInterval(1)) }
            return stdinClosed ? -1 : child?.stdin ?? -1
        }
        let first = conn.takeBuffered()
        var buf = first
        while true {
            if !buf.isEmpty {
                let f = fd()
                if f < 0 { break }
                let ok = buf.withUnsafeBytes { p -> Bool in
                    var off = 0
                    while off < p.count {
                        let n = Darwin.write(f, p.baseAddress! + off, p.count - off)
                        if n <= 0 { return false }
                        off += n
                    }
                    return true
                }
                if !ok { break }
            }
            var b = [UInt8](repeating: 0, count: 32768)
            let n = read(conn.fd, &b, b.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            buf = Array(b[0..<n])
        }
        _ = fd()  // (a client that sent nothing still waits for the engine before its end closes the input)
        cond.lock()
        if spec.stdinOnce && !spec.tty, let ch = child, ch.stdin >= 0, !stdinClosed {
            close(ch.stdin)
            stdinClosed = true
            child?.stdin = -1
        }
        cond.unlock()
    }

    // seconds as Go writes a duration (Docker's messages): 30s, 1m30s, 1h0m0s, 1.5s, 500ms
    static func goDuration(_ t: Double) -> String {
        let ms = Int64((t * 1000).rounded())
        if ms == 0 { return "0s" }
        if ms < 1000 { return "\(ms)ms" }
        let h = ms / 3_600_000
        let m = ms / 60000 % 60
        let sms = ms % 60000
        var sec = "\(sms / 1000)"
        if sms % 1000 != 0 {
            var f = String(String(sms % 1000 + 1000).dropFirst())
            while f.hasSuffix("0") { f.removeLast() }
            sec += "." + f
        }
        return h > 0 ? "\(h)h\(m)m\(sec)s" : m > 0 ? "\(m)m\(sec)s" : "\(sec)s"
    }

    // ---- the healthcheck: the probe as an exec in the container, its result in the state
    func healthLoop(_ gen: Int) {
        guard let p = spec.probe else { return }
        let began = Date()
        var first = true
        while true {
            cond.lock()
            let inStart = Date().timeIntervalSince(began) < p.startPeriod
            let pause = first ? min(1, p.startInterval) : (inStart ? p.startInterval : p.interval)
            first = false
            let deadline = Date().addingTimeInterval(pause)
            while st.generation == gen && st.state == "running" && cond.wait(until: deadline) {}
            guard st.generation == gen && st.state == "running" else {
                cond.unlock()
                return
            }
            if st.paused {
                cond.unlock()
                continue
            }
            // started under the lock: a pause either comes first or sees it
            let args = ["--engine-pid", String(st.pid)] + p.args
            let ch = try? API.spawn(API.Launch(args: args, env: p.env, cwd: p.cwd), tty: false, stdin: false)
            st.probe = ch?.pid ?? 0
            cond.unlock()
            let start = Date()
            var code = -1
            let out = OutBox()
            let olock = NSLock()  // (its readers may outlast the probe: out read under it)
            if let ch {
                let g = DispatchGroup()
                for o in ch.output {
                    g.enter()
                    Thread.detachNewThread {
                        var b = [UInt8](repeating: 0, count: 4096)
                        var pf = pollfd(fd: o.fd, events: Int16(POLLIN), revents: 0)
                        while true {
                            olock.lock()
                            let stop = out.stop
                            olock.unlock()
                            if stop { break }
                            if poll(&pf, 1, 100) == 0 { continue }  // (looked at again for stop)
                            let n = read(o.fd, &b, b.count)
                            if n < 0 && errno == EINTR { continue }
                            if n <= 0 { break }
                            olock.lock()
                            if out.d.count < 4096 { out.d += b[0..<n] }
                            olock.unlock()
                        }
                        close(o.fd)
                        g.leave()
                    }
                }
                // past its timeout, as Docker's: SIGTERM for the probe's process, SIGKILL 10 s later if it is still
                // there (its client passes on SIGTERM, and takes SIGUSR1 for the SIGKILL); the client itself last.
                // A failure from then on, whatever its process exits with
                let killers = [(p.timeout, SIGTERM), (p.timeout + 10, SIGUSR1), (p.timeout + 15, SIGKILL)].map { at, sig in
                    let w = DispatchWorkItem {
                        if sig == SIGTERM {
                            olock.lock()
                            out.timedOut = true
                            olock.unlock()
                        }
                        kill(ch.pid, sig)
                    }
                    DispatchQueue.global().asyncAfter(deadline: .now() + at, execute: w)
                    return w
                }
                let result = Result { try Run.waitChild(ch.pid) }
                for w in killers { w.cancel() }
                // its output once its process is over: what a process it left still writes is not waited for (its
                // readers stopped then, what they have kept)
                _ = g.wait(timeout: .now() + 2)
                olock.lock()
                out.stop = true
                let timedOut = out.timedOut
                if timedOut {
                    out.d = Data("Health check exceeded timeout (\(Monitor.goDuration(p.timeout)))".utf8)
                } else {
                    switch result {
                    case .success(let status): if !status.signaled { code = Int(status.code) }
                    case .failure(let error): out.d = Data("\(error)".utf8)
                    }
                }
                olock.unlock()
                cond.lock()
                if st.generation == gen { st.probe = 0 }
                cond.unlock()
            }
            cond.lock()
            guard st.generation == gen && st.state == "running", var h = st.health else {
                cond.unlock()
                return
            }
            if st.paused {
                cond.unlock()
                continue
            }
            olock.lock()
            let output = String(decoding: out.d, as: UTF8.self)
            olock.unlock()
            h.log.append(.init(start: API.iso(start), end: API.now(), exitCode: code, output: output))
            h.log = Array(h.log.suffix(5))
            let before = h.status
            if code == 0 {
                h.failingStreak = 0
                h.status = "healthy"
            } else if !inStart || before == "healthy" {
                h.failingStreak += 1
                if h.failingStreak >= p.retries { h.status = "unhealthy" }
            }
            st.health = h
            if h.status == before {
                save()
            } else {
                save("health_status: \(h.status)")
                tell("health \(h.status)")
            }
            cond.broadcast()
            cond.unlock()
        }
    }
}
