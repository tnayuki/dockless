// What the integration tests run on: a built dockless (bin/dockless, or $DOCKLESS), an Alpine root filesystem in
// .test-data (fetched once), and the guest programs in Guest/ built for arm64, amd64 and i386 with zig.
import CryptoKit
import Foundation
import Testing

enum Fixture {
    static let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().path
    static let data = "\(repo)/.test-data"
    // the Alpine root, as fetched and with the guest programs in its /tmp/dockless-tests
    static let base = "\(data)/rootfs"
    // what the tests run on: base, or in a suite with the root trait a clone of its own (an engine found
    // by its root, for an exec, is then one of that suite's tests' only)
    // (the clone made when a test first asks for it: none for a suite whose tests are each disabled; one that
    // could not be made is the test's failure, and a root that is never there)
    static var root: String {
        guard let name = suiteRoot else { return base }
        do { return try clone(name) } catch {
            Issue.record(error)
            return "\(data)/\(name): not cloned"
        }
    }
    @TaskLocal static var suiteRoot: String?
    // the root as it was once ready, before any test ran in it (a clone): for a test comparing a layer read
    // in from it with it unpacked, which the tests running meanwhile on root would make differ
    static let pristine = "\(data)/rootfs-pristine"
    static let binary = ProcessInfo.processInfo.environment["DOCKLESS"] ?? "\(repo)/bin/dockless"
    // Hypervisor.framework usable here: not on a hosted CI runner, itself a VM without nested virtualization
    static let hypervisor: Bool = {
        var on: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname("kern.hv_support", &on, &size, nil, 0) == 0 && on != 0
    }()
    // fetched and built once per test process; a failure here is every test's
    static let ready: Result<Void, Error> = {
        do {
            guard FileManager.default.isExecutableFile(atPath: binary) else { throw Failure("no dockless at \(binary): make (or set DOCKLESS)") }
            try FileManager.default.createDirectory(atPath: data, withIntermediateDirectories: true)
            try check(run("/bin/sh", ["\(repo)/scripts/fetch-rootfs.sh", base]), "fetching the rootfs")
            chmod("\(base)/tmp", 0o1777)  // (as the image has it: the Mac's tar left the sticky bit out; any user's files go there)
            let out = "\(base)/tmp/dockless-tests"
            try FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
            let guest = "\(repo)/Tests/IntegrationTests/Guest"
            let pie = ["cc", "-O2", "-fPIE", "-static-pie", "-target", "aarch64-linux-musl"]
            func x(_ target: String, _ name: String, _ source: String) -> (String, [String], String) {
                (name, ["cc", "-O2", "-target", target, "-static"], source)
            }
            var jobs: [(name: String, args: [String], source: String)] = [("hello", pie + ["-nostdlib"], "hello")]
            for p in [
                "signals", "boundary", "waitid", "calls", "vcpus", "wakeups", "mremap", "unixconnect", "sunpath", "truncro", "setuid", "pollfile", "seqpacket", "relpaths",
                "trailslash", "execat", "nonblock", "dirplace", "eaccess", "sigstatus", "peercred", "ifioctl", "dumpio", "renamedir", "replaced", "procat", "crossfds", "peertids",
                "keepcaps", "peerstate", "openatcwd",
                "pidcalls", "pidperms",
                "eintr", "nocontrol", "pdeath", "opts", "sockmsg", "rightsdrop", "waitmask", "bigio2", "bigread", "siginfo", "longsun", "fdreopen", "owners", "leader", "xkill",
                "xefd", "threaduid", "abstract", "seccomp", "secprof", "procowner", "rlimits", "v6only", "devpoll", "polldup", "stdflags",
                "reaped", "orphan", "watches", "macwatch", "manywatch", "inoclose", "storefd", "memfd", "gpudiscovery", "splice", "unaligned", "jitcode", "pagecross", "insnfuzz",
                "traps",
                "storerace",
                "pifutex", "vdso", "reclock", "sharedpriv", "getfattr", "setfattr", "stackperm", "cloneflags", "mmsg", "pipesz", "seekholes", "sysvipc", "mqueue", "argchecks",
                "sysvshm",
                "vmsplice", "leases", "sigcalls", "epollctl", "epollpipe", "eventfdcalls", "timercalls",
                "filecalls", "synccalls", "proccalls", "memcalls", "sockpath", "pathflags", "fsizelimit", "txtbusy",
                "newcalls", "tmpcalls", "memseals", "pipehup", "nodecalls", "fdcalls", "teecalls", "smallcalls", "anonsplice", "ptys", "procmem", "chroots", "residency",
                "procinfo",
                "ptrace", "ptraceset", "ptracedebug", "waitusage", "procdir", "retarget", "addrform", "egress", "netcount", "cgroups", "rightsclose",
            ] {
                jobs.append((p, pie, p))
            }
            jobs.append(("nopie", ["cc", "-O1", "-target", "aarch64-linux-musl", "-static", "-no-pie"], "nopie"))
            jobs += [
                x("x86_64-linux-musl", "x86", "x86"), x("x86-linux-musl", "i386", "i386"), x("x86_64-linux-musl", "pifutex-x86", "pifutex"),
                x("x86_64-linux-musl", "vdso-x86", "vdso"), x("x86_64-linux-musl", "getfattr-x86", "getfattr"), x("x86-linux-musl", "vdso-i386", "vdso"),
                x("x86-linux-musl", "ldt", "ldt"),
                x("x86_64-linux-musl", "addrform-amd64", "addrform"), x("x86-linux-musl", "addrform-i386", "addrform"),
                x("x86_64-linux-musl", "procinfo-amd64", "procinfo"), x("x86-linux-musl", "procinfo-i386", "procinfo"),
                x("x86_64-linux-musl", "tsc-amd64", "tsc"), x("x86-linux-musl", "tsc-i386", "tsc"),
                x("x86_64-linux-musl", "residency-amd64", "residency"), x("x86-linux-musl", "residency-i386", "residency"),
                // record locks the same on each ISA, i386's two struct flocks too (FEX)
                x("x86_64-linux-musl", "smallcalls-amd64", "smallcalls"), x("x86-linux-musl", "smallcalls-i386", "smallcalls"),
                x("x86_64-linux-musl", "procmem-amd64", "procmem"), x("x86-linux-musl", "procmem-i386", "procmem"),
                x("x86_64-linux-musl", "chroots-amd64", "chroots"), x("x86-linux-musl", "chroots-i386", "chroots"),
                x("x86_64-linux-musl", "waitusage-amd64", "waitusage"), x("x86-linux-musl", "waitusage-i386", "waitusage"),
                x("x86_64-linux-musl", "procdir-amd64", "procdir"), x("x86-linux-musl", "procdir-i386", "procdir"),
                x("x86_64-linux-musl", "cgroups-amd64", "cgroups"), x("x86-linux-musl", "cgroups-i386", "cgroups"),
                x("x86_64-linux-musl", "retarget-amd64", "retarget"), x("x86-linux-musl", "retarget-i386", "retarget"),
                x("x86_64-linux-musl", "ptys-amd64", "ptys"), x("x86-linux-musl", "ptys-i386", "ptys"),
                x("x86_64-linux-musl", "teecalls-amd64", "teecalls"), x("x86-linux-musl", "teecalls-i386", "teecalls"),
                x("x86_64-linux-musl", "ptrace-amd64", "ptrace"), x("x86-linux-musl", "ptrace-i386", "ptrace"),
                x("x86_64-linux-musl", "ptraceset-amd64", "ptraceset"), x("x86-linux-musl", "ptraceset-i386", "ptraceset"),
                x("x86_64-linux-musl", "ptracedebug-amd64", "ptracedebug"), x("x86-linux-musl", "ptracedebug-i386", "ptracedebug"),
                x("x86_64-linux-musl", "pipesz-amd64", "pipesz"), x("x86-linux-musl", "pipesz-i386", "pipesz"),
                x("x86_64-linux-musl", "seekholes-amd64", "seekholes"), x("x86-linux-musl", "seekholes-i386", "seekholes"),
                x("x86_64-linux-musl", "epollpipe-amd64", "epollpipe"), x("x86-linux-musl", "epollpipe-i386", "epollpipe"),
                x("x86_64-linux-musl", "sigcalls-amd64", "sigcalls"), x("x86-linux-musl", "sigcalls-i386", "sigcalls"),
                x("x86_64-linux-musl", "reclock-amd64", "reclock"), x("x86-linux-musl", "reclock-i386", "reclock"),
                x("x86_64-linux-musl", "mremap-x86", "mremap"), x("x86_64-linux-musl", "sysvipc-x86", "sysvipc"), x("x86-linux-musl", "mremap-i386", "mremap"),
                // LTP's fixes on each ISA (the x86 calls' own numbers and structures)
                x("x86_64-linux-musl", "timercalls-x86", "timercalls"), x("x86-linux-musl", "timercalls-i386", "timercalls"),
                x("x86-linux-musl", "tmpcalls-i386", "tmpcalls"),
                x("x86_64-linux-musl", "nodecalls-x86", "nodecalls"), x("x86-linux-musl", "nodecalls-i386", "nodecalls"),
                x("x86_64-linux-musl", "fdcalls-x86", "fdcalls"), x("x86-linux-musl", "fdcalls-i386", "fdcalls"),
                x("x86_64-linux-musl", "memcalls-x86", "memcalls"), x("x86_64-linux-musl", "proccalls-x86", "proccalls"),
                x("x86-linux-musl", "proccalls-i386", "proccalls"), x("x86-linux-musl", "memcalls-i386", "memcalls"),
                x("x86_64-linux-musl", "sockpath-x86", "sockpath"), x("x86-linux-musl", "sockpath-i386", "sockpath"),
                x("x86_64-linux-musl", "newcalls-x86", "newcalls"), x("x86-linux-musl", "newcalls-i386", "newcalls"),
            ]
            try buildGuests(jobs.map { ($0.name, $0.args + ["-o", "\(out)/\($0.name)", "\(guest)/\($0.source).c"]) }, into: out)
            // stackperm three ways: PT_GNU_STACK without X (as built), with X, none (its program header edited:
            // zig's linker takes neither -z execstack nor -z nognustack)
            for (name, x) in [("stackperm-x", true), ("stackperm-none", false)] {
                var elf = try Data(contentsOf: URL(fileURLWithPath: "\(out)/stackperm"))
                let phoff = Int(elf.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0x20, as: UInt64.self) })
                let phent = Int(elf.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0x36, as: UInt16.self) })
                let phnum = Int(elf.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0x38, as: UInt16.self) })
                for k in 0..<phnum where elf.withUnsafeBytes({ $0.loadUnaligned(fromByteOffset: phoff + k * phent, as: UInt32.self) }) == 0x6474_e551 {
                    elf.withUnsafeMutableBytes { b in
                        if x {
                            b.storeBytes(of: UInt32(7), toByteOffset: phoff + k * phent + 4, as: UInt32.self)
                        }  // p_flags RWX
                        else {
                            b.storeBytes(of: UInt32(0), toByteOffset: phoff + k * phent, as: UInt32.self)
                        }  // p_type PT_NULL
                    }
                }
                try elf.write(to: URL(fileURLWithPath: "\(out)/\(name)"))
                chmod("\(out)/\(name)", 0o755)
            }
            try? FileManager.default.removeItem(atPath: pristine)
            // (an old one not removed: cp would put the clone inside it, and the suites' clones would be of the old)
            if FileManager.default.fileExists(atPath: pristine) { throw Failure("cannot remove \(pristine)") }
            try check(run("/bin/cp", ["-c", "-R", "-p", base, pristine]), "cloning the root")
            return .success(())
        } catch {
            return .failure(error)
        }
    }()

    // a TCP listener of the Mac's own, on loopback (or a UDP socket): its descriptor and port
    static func listener(_ type: Int32 = SOCK_STREAM) -> (Int32, Int) {
        let s = socket(AF_INET, type, 0)
        var at = sockaddr_in()
        at.sin_len = 16
        at.sin_family = sa_family_t(AF_INET)
        at.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
        var len = socklen_t(16)
        withUnsafeMutablePointer(to: &at) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                _ = bind(s, $0, 16)
                _ = getsockname(s, $0, &len)
            }
        }
        if type == SOCK_STREAM { listen(s, 16) }
        return (s, Int(UInt16(bigEndian: at.sin_port)))
    }

    // a server of the Mac's own that reads each connection to its end, then answers how much and as much again
    static func echoServer() -> (Int32, Int) {
        let (fd, port) = listener()
        Thread.detachNewThread {
            while case let c = accept(fd, nil, nil), c >= 0 {
                var buf = [UInt8](repeating: 120, count: 65536)
                var total = 0
                while case let n = read(c, &buf, buf.count), n > 0 { total += n }
                var count = UInt32(total)
                _ = write(c, &count, 4)
                while total > 0 {
                    let n = write(c, buf, min(total, buf.count))
                    if n <= 0 { break }
                    total -= n
                }
                close(c)
            }
        }
        return (fd, port)
    }

    // zig, from PATH (or Homebrew's place, for a PATH without it)
    static var zig: String {
        let dirs = (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map(String.init) + ["/opt/homebrew/bin", "/usr/local/bin"]
        return dirs.map { "\($0)/zig" }.first { FileManager.default.isExecutableFile(atPath: $0) } ?? "zig"
    }

    // a clone of the root as it was ready, made once per test process for name (in data/name)
    static func clone(_ name: String) throws -> String {
        try ready.get()
        return try clones.made(name) {
            let path = "\(data)/\(name)"
            try? FileManager.default.removeItem(atPath: path)
            // (an old one not removed: cp would put the clone inside it)
            if FileManager.default.fileExists(atPath: path) { throw Failure("cannot remove \(path)") }
            try check(run("/bin/cp", ["-c", "-R", "-p", pristine, path]), "cloning the root for \(name)")
            chmod("\(path)/tmp", 0o1777)  // (as base's: the clones' cp left the sticky bit out)
            return path
        }
    }
    final class Clones: @unchecked Sendable {
        let lock = NSLock()
        var paths: [String: String] = [:]
        func made(_ name: String, _ make: () throws -> String) throws -> String {
            lock.lock()
            defer { lock.unlock() }
            if let p = paths[name] { return p }
            let p = try make()
            paths[name] = p
            return p
        }
    }
    static let clones = Clones()

    // zig run with each of jobs' arguments, several at once; a job whose output is there and whose
    // arguments, source and zig are as when it was last built is left alone (its stamp, in data/guest-stamps,
    // says so: the key and the output's status change time)
    static func buildGuests(_ jobs: [(name: String, args: [String])], into out: String) throws {
        let stamps = "\(data)/guest-stamps"
        try FileManager.default.createDirectory(atPath: stamps, withIntermediateDirectories: true)
        final class Queue: @unchecked Sendable {
            let lock = NSLock()
            let jobs: [(name: String, args: [String])]
            var next = 0
            var failures: [String] = []
            init(_ jobs: [(name: String, args: [String])]) { self.jobs = jobs }
            func take() -> (name: String, args: [String])? {
                lock.lock()
                defer { lock.unlock() }
                guard next < jobs.count else { return nil }
                next += 1
                return jobs[next - 1]
            }
            func fail(_ e: Error) {
                lock.lock()
                failures.append("\(e)")
                lock.unlock()
            }
        }
        let queue = Queue(jobs)
        let version = run(zig, ["version"]).stdout
        let done = DispatchGroup()
        for _ in 0..<max(1, ProcessInfo.processInfo.activeProcessorCount) {
            done.enter()
            Thread.detachNewThread {
                defer { done.leave() }
                while let job = queue.take() {
                    let file = "\(stamps)/\(job.name)"
                    do {
                        let key = try guestKey(job.args, zig: version)
                        if let c = ctime("\(out)/\(job.name)"), (try? String(contentsOfFile: file, encoding: .utf8)) == "\(key) \(c)" { continue }
                        try? FileManager.default.removeItem(atPath: file)
                        // (a long wait: with an empty cache each target builds musl first, several at once here)
                        try check(run(zig, job.args, timeout: 900), "building \(job.name)")
                        chmod("\(out)/\(job.name)", 0o755)  // (any user's to run, whatever the umask zig ran with)
                        // (stamped only if the source zig read is the one hashed: not changed meanwhile)
                        if try guestKey(job.args, zig: version) == key, let c = ctime("\(out)/\(job.name)") {
                            try "\(key) \(c)".write(toFile: file, atomically: true, encoding: .utf8)
                        }
                    } catch {
                        queue.fail(error)
                    }
                }
            }
        }
        done.wait()
        if !queue.failures.isEmpty { throw Failure(queue.failures.joined(separator: "\n")) }
    }

    // a guest build's arguments (its source last), the source's contents and zig's version, hashed
    static func guestKey(_ args: [String], zig version: String) throws -> String {
        var h = SHA256()
        h.update(data: Data((version + args.joined(separator: "\0")).utf8))
        h.update(data: try Data(contentsOf: URL(fileURLWithPath: args.last!)))
        return h.finalize().map { String(format: "%02x", $0) }.joined()
    }

    // a file's status change time: moved on by a write and by a chmod alike
    static func ctime(_ path: String) -> String? {
        var st = stat()
        return stat(path, &st) == 0 ? "\(st.st_ctimespec.tv_sec).\(st.st_ctimespec.tv_nsec)" : nil
    }

    struct Failure: Error, CustomStringConvertible {
        let description: String
        init(_ d: String) { description = d }
    }

    static func check(_ r: Output, _ what: String) throws {
        if r.status != 0 { throw Failure("\(what) failed (\(r.status)): \(r.stderr)") }
    }

    struct Output {
        var stdout: String
        var stderr: String
        var status: Int32
        var pid: pid_t = 0
    }

    // a program's output and status, killed after timeout seconds
    static func run(_ path: String, _ args: [String], timeout: TimeInterval = 120, stdin: String? = nil, env: [String: String] = [:]) -> Output {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        if !env.isEmpty { p.environment = ProcessInfo.processInfo.environment.merging(env) { $1 } }
        let out = Pipe()
        let err = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return Output(stdout: "", stderr: "\(error)", status: -1) }
        // The watchdog and the stderr reader are threads of their own, not GCD's global queues: the tests
        // block the cooperative threads (one waiting here, the others on Fixture.ready), and on a runner of
        // 3 CPUs that left no worker for a block queued on .global(), so drained.wait() waited for ever.
        let done = DispatchSemaphore(value: 0)
        Thread {
            if done.wait(timeout: .now() + timeout) == .timedOut {
                p.terminate()
                if done.wait(timeout: .now() + 5) == .timedOut, p.isRunning { kill(p.processIdentifier, SIGKILL) }
            }
        }.start()
        // both pipes at once: a child stuck writing one never closes the other
        final class Box: @unchecked Sendable { var d = Data() }
        let e = Box()
        let drained = DispatchSemaphore(value: 0)
        Thread {
            e.d = err.fileHandleForReading.readDataToEndOfFile()
            drained.signal()
        }.start()
        let o = out.fileHandleForReading.readDataToEndOfFile()
        drained.wait()
        p.waitUntilExit()
        done.signal()
        return Output(stdout: String(decoding: o, as: UTF8.self), stderr: String(decoding: e.d, as: UTF8.self), status: p.terminationStatus, pid: p.processIdentifier)
    }

    // dockless run [options] ROOTFS ARGV... (with env added to the test's environment)
    static func dockless(_ argv: [String], options: [String] = [], timeout: TimeInterval = 120, env: [String: String] = [:]) throws -> Output {
        try ready.get()
        return run(binary, ["run"] + options + [root] + argv, timeout: timeout, env: env)
    }

    // an address of the Mac's other than loopback, if it is on a network
    static func lanAddress() -> String? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        for i in sequence(first: list, next: { $0?.pointee.ifa_next }) {
            guard let i, let a = i.pointee.ifa_addr, a.pointee.sa_family == UInt8(AF_INET), i.pointee.ifa_flags & UInt32(IFF_LOOPBACK | IFF_POINTOPOINT) == 0 else { continue }
            let name = withUnsafeTemporaryAllocation(of: CChar.self, capacity: 64) { b in
                getnameinfo(a, 16, b.baseAddress, 64, nil, 0, NI_NUMERICHOST) == 0 ? String(cString: b.baseAddress!) : nil
            }
            if let name { return name }
        }
        return nil
    }

    // dockless run [options] ROOTFS ARGV... on a pseudo-terminal of its own, as a shell in a terminal window
    // is (the session leader, the terminal its controlling one), driven by steps: typing, waiting for
    // output (searched from where the last wait matched), resizing, pausing (a key typed while a shell
    // still has the terminal raw is input, not a signal). Fails on a wait that times out.
    enum Step {
        case send(String)
        case expect(String)
        case resize(rows: UInt16, cols: UInt16)
        case pause(TimeInterval)
    }
    static func docklessTerminal(_ argv: [String], options: [String] = [], _ steps: [Step], timeout: TimeInterval = 20) throws -> Output {
        try ready.get()
        var m: Int32 = 0
        var s: Int32 = 0
        var ws = winsize(ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0)
        guard openpty(&m, &s, nil, nil, &ws) == 0 else { throw Failure("openpty: \(errno)") }
        defer { close(m) }
        let name = String(cString: ttyname(s))
        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        posix_spawn_file_actions_addopen(&fa, 0, name, O_RDWR, 0)  // opened by the new session's leader: its controlling terminal
        posix_spawn_file_actions_adddup2(&fa, 0, 1)
        posix_spawn_file_actions_adddup2(&fa, 0, 2)
        var attr: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))
        let args = [binary, "run"] + options + [root] + argv
        let cargs = args.map { strdup($0) } + [nil]
        defer { cargs.forEach { free($0) } }
        var pid: pid_t = 0
        let r = posix_spawn(&pid, binary, &fa, &attr, cargs, environ)
        close(s)
        guard r == 0 else { throw Failure("spawn: \(r)") }
        var out = [UInt8]()
        var from = 0
        // what the terminal shows until cond holds or time runs out
        func pump(until cond: () -> Bool, for t: TimeInterval) -> Bool {
            let end = Date().addingTimeInterval(t)
            while !cond() {
                if Date() > end { return false }
                var p = pollfd(fd: m, events: Int16(POLLIN), revents: 0)
                guard poll(&p, 1, 50) > 0 else { continue }
                var buf = [UInt8](repeating: 0, count: 4096)
                let n = read(m, &buf, buf.count)
                if n <= 0 { return cond() }  // the other side closed
                out += buf[0..<n]
            }
            return true
        }
        func text() -> String { String(decoding: out, as: UTF8.self) }
        var failure: String?
        for step in steps where failure == nil {
            switch step {
            case .send(let t): _ = t.withCString { write(m, $0, strlen($0)) }
            case .pause(let t): _ = pump(until: { false }, for: t)
            case .resize(let rows, let cols):
                var w = winsize(ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0)
                _ = ioctl(m, TIOCSWINSZ, &w)
            case .expect(let want):
                let ok = pump(until: { String(decoding: out[from...], as: UTF8.self).contains(want) }, for: timeout)
                if ok, let at = String(decoding: out[from...], as: UTF8.self).range(of: want) {
                    from += String(decoding: out[from...], as: UTF8.self)[..<at.upperBound].utf8.count
                } else {
                    failure = "waited for \(want.debugDescription), got: \(text().debugDescription)"
                }
            }
        }
        if failure != nil { kill(pid, SIGKILL) }
        _ = pump(until: { false }, for: failure == nil ? 5 : 0.5)
        var st: Int32 = 0
        while waitpid(pid, &st, 0) < 0 && errno == EINTR {}
        if let failure { throw Failure(failure) }
        return Output(stdout: text(), stderr: "", status: (st & 0x7f) == 0 ? (st >> 8) & 0xff : 128 + (st & 0x7f))
    }

    // words joined by single spaces, as a shell's $(echo $x) gives them
    static func words(_ s: String) -> String { s.split(whereSeparator: { $0 == " " || $0 == "\n" || $0 == "\t" }).joined(separator: " ") }
}

// @Suite(.root("rootfs-2")): the suite's tests run on a clone of the root of their own (Fixture.root)
struct SuiteRoot: SuiteTrait, TestScoping {
    let name: String
    func provideScope(for test: Test, testCase: Test.Case?, performing function: @Sendable () async throws -> Void) async throws {
        try await Fixture.$suiteRoot.withValue(name) { try await function() }
    }
}

extension Trait where Self == SuiteRoot {
    static func root(_ name: String) -> Self { SuiteRoot(name: name) }
}
