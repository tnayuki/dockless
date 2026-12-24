// The engine (libdockless's dkl_main) as a process of its own: the process it runs in becomes its
// container's kernel (the whole process sandboxed to the container's files, its signals, its one
// Hypervisor.framework VM), so an app never runs it in its own process. It spawns an executable that
// hands `run ...` to the engine: dockless itself, or the app's own executable calling
// Engine.runIfInvoked() first thing in main.
import CDockless
import Darwin
import Foundation

public struct DocklessError: Error, CustomStringConvertible, Sendable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

public enum Engine {
    // The engine accepts real, effective and saved IDs for each of uid and gid.
    // nil leaves a setting at the entry point's default, [] clears the groups.
    package static func identityArguments(ids: (uid: Int, gid: Int)?, groups: [Int]?) -> [String] {
        var args: [String] = []
        if let (uid, gid) = ids { args += ["--ids", "\(uid):\(uid):\(uid):\(gid):\(gid):\(gid)"] }
        if let groups { args += ["--groups", groups.map(String.init).joined(separator: ",")] }
        return args
    }

    // this executable, links resolved: the engine an app that calls runIfInvoked() spawns
    public static var executablePath: String {
        var buf = [CChar](repeating: 0, count: 4096)
        var size = UInt32(buf.count)
        if _NSGetExecutablePath(&buf, &size) == 0, let r = realpath(buf, nil) {
            defer { free(r) }
            return String(cString: r)
        }
        return CommandLine.arguments[0]
    }

    // When this process was started as an engine (`EXECUTABLE run ...`), runs it and exits with the
    // container's status; otherwise returns. An app that is its own engine calls this before anything
    // else in main: before threads, before AppKit.
    public static func runIfInvoked(_ arguments: [String] = CommandLine.arguments) {
        if arguments.count == 2, arguments[1] == "__audio" { exit(dkl_audio_main()) }
        if arguments.count == 4, arguments[1] == "__gpu" {
            exit(dkl_gpu_renderer_main(arguments[2], arguments[3]))
        }
        guard arguments.count >= 2, arguments[1] == "run" else { return }
        var cargs = arguments.map { strdup($0) } + [nil]
        exit(dkl_main(Int32(arguments.count), &cargs))
    }

    // A name-store path is meaningful only inside the guest. Pass it as an
    // option and chdir to the store itself before launching the engine.
    package struct LaunchDirectory: Sendable {
        package let host: String
        package let guest: String?
        package var arguments: [String] { guest.map { ["--workdir", $0] } ?? [] }
    }

    package static func launchDirectory(_ wd: String, root: String, image: String? = nil) throws -> LaunchDirectory {
        let path = try workingDirectory(wd, root: root, image: image)
        guard image != nil, ns_is_store(root) == 1 else { return LaunchDirectory(host: path, guest: nil) }
        let components = wd.split(separator: "/").filter { $0 != "." }
        return LaunchDirectory(host: root, guest: "/" + components.joined(separator: "/"))
    }

    // the working directory wd, inside the container: made component by component, refusing ".." and any
    // symlink on the way, so an image cannot have it created outside the root; over an image of layers
    // (lower), its directories on the way copied up into root. Its host path: the engine's directory,
    // which the engine takes as the guest's.
    public static func workingDirectory(_ wd: String, root: String, image lower: String? = nil) throws -> String {
        if let lower {
            if wd.split(separator: "/").contains("..") { throw DocklessError("working directory \(wd) leaves the container") }
            guard let h = Layers.up(lower: lower, upper: root, wd.hasPrefix("/") ? wd : "/" + wd, mkdirs: true) else {
                throw DocklessError("working directory \(wd) is not a plain directory")
            }
            return h
        }
        var hostwd = root
        for comp in wd.split(separator: "/") where comp != "." {
            if comp == ".." { throw DocklessError("working directory \(wd) leaves the container") }
            hostwd += "/" + comp
            var st = stat()
            if lstat(hostwd, &st) != 0 {
                mkdir(hostwd, 0o755)
            } else if (st.st_mode & S_IFMT) != S_IFDIR {
                throw DocklessError("working directory \(wd) is not a plain directory")
            }
        }
        return hostwd
    }

    // A shell's exit code, and whether the child died by signal (a failed health probe).
    package static func waitForExit(_ pid: pid_t, wait: (pid_t, UnsafeMutablePointer<Int32>?, Int32) -> pid_t = waitpid) throws -> (code: Int32, signaled: Bool) {
        var status: Int32 = 0
        while true {
            let r = wait(pid, &status, 0)
            if r == pid { break }
            let e = errno
            if r < 0 && e == EINTR { continue }
            throw DocklessError("waitpid(\(pid)): \(String(cString: strerror(e)))")
        }
        let sig = status & 0x7f
        return sig == 0 ? ((status >> 8) & 0xff, false) : (128 + sig, true)
    }

    public struct Process: Sendable {
        public var pid: pid_t = 0
        public var control: Int32 = -1  // the engine's --control-fd: Linux signal numbers for the guest's first process
        public var stdin: Int32 = -1  // to write the process's input (the pty when a terminal)
        public var output: [Output] = []  // the pty, or stdout's and stderr's pipes
        public struct Output: Sendable {
            public var fd: Int32
            public var stream: UInt8  // 1 stdout, 2 stderr
        }
    }

    // The engine (`executable run [--env-fd 3] [--control-fd 4] ARGS`) in a session of its own, in the host
    // directory cwd (workingDirectory's); its stdio a terminal (tty, of size rows by columns) or pipes,
    // stdin a pipe only when it is to be given input (/dev/null otherwise: read and write with control,
    // as for a container's first process, read only without, or with exec, an exec's client). The environment goes through fd 3, never
    // on a command line, where every process listing would show it for the container's whole life.
    // The pipes this side writes give EPIPE, never SIGPIPE, once the engine has gone: an app need not
    // ignore SIGPIPE. Each descriptor is made close-on-exec just after it is made (Darwin has no pipe2):
    // another thread's spawn in that moment, without POSIX_SPAWN_CLOEXEC_DEFAULT, could inherit one, as
    // with Foundation's Process.
    public static func spawn(
        _ arguments: [String], environment: [String], directory cwd: String, tty: Bool, stdin: Bool,
        size: (rows: Int, columns: Int)? = nil, control: Bool = false, exec: Bool = false, executable path: String = executablePath,
        hostEnvironment: [String]? = nil, gpuDirectory: String? = nil
    ) throws -> Process {
        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        var attr: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        // the engine starts with every signal at its default and none blocked: whatever this thread
        // blocks or the caller ignores (SIGPIPE) is not the container's
        var none = sigset_t()
        var all = sigset_t()
        sigemptyset(&none)
        sigfillset(&all)
        posix_spawnattr_setsigmask(&attr, &none)
        posix_spawnattr_setsigdefault(&attr, &all)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))
        // every descriptor made here close-on-exec, the child's ends too: another thread's spawn meanwhile
        // inherits none (an output pipe's writer kept would hold back EOF). The engine gets its own through
        // the dup2 actions, which clear it.
        var close_after: [Int32] = []
        var ch = Process()
        func fail(_ what: String) -> DocklessError {
            let e = DocklessError("\(what): \(String(cString: strerror(errno)))")
            for fd in close_after { close(fd) }
            if ch.stdin >= 0 && !tty { close(ch.stdin) }
            for o in ch.output { close(o.fd) }
            return e
        }
        if tty {
            var m: Int32 = 0
            var s: Int32 = 0
            let dim = { (n: Int) in UInt16(clamping: max(1, n)) }
            var ws = winsize(ws_row: dim(size?.rows ?? 24), ws_col: dim(size?.columns ?? 80), ws_xpixel: 0, ws_ypixel: 0)
            guard openpty(&m, &s, nil, nil, &ws) == 0 else { throw fail("openpty") }
            _ = fcntl(m, F_SETFD, FD_CLOEXEC)
            _ = fcntl(s, F_SETFD, FD_CLOEXEC)
            posix_spawn_file_actions_addopen(&fa, 0, ttyname(s), O_RDWR, 0)  // the new session's controlling terminal
            posix_spawn_file_actions_adddup2(&fa, 0, 1)
            posix_spawn_file_actions_adddup2(&fa, 0, 2)
            close_after.append(s)
            ch.stdin = m
            ch.output = [.init(fd: m, stream: 1)]
        } else {
            if stdin {
                var p: [Int32] = [0, 0]
                guard pipe(&p) == 0 else { throw fail("pipe") }
                _ = fcntl(p[0], F_SETFD, FD_CLOEXEC)
                _ = fcntl(p[1], F_SETFD, FD_CLOEXEC)
                _ = fcntl(p[1], F_SETNOSIGPIPE, 1)  // a write once it has gone is EPIPE, not the caller's end
                posix_spawn_file_actions_adddup2(&fa, p[0], 0)
                close_after.append(p[0])
                ch.stdin = p[1]
            } else {  // /dev/null: read and write for a container's first process, read for an exec's (as Docker's)
                posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", control && !exec ? O_RDWR : O_RDONLY, 0)
            }
            for (fd, stream) in [(Int32(1), UInt8(1)), (2, 2)] {
                var p: [Int32] = [0, 0]
                guard pipe(&p) == 0 else { throw fail("pipe") }
                _ = fcntl(p[0], F_SETFD, FD_CLOEXEC)
                _ = fcntl(p[1], F_SETFD, FD_CLOEXEC)
                posix_spawn_file_actions_adddup2(&fa, p[1], fd)
                close_after.append(p[1])
                ch.output.append(.init(fd: p[0], stream: stream))
            }
        }
        var ep: [Int32] = [0, 0]
        guard pipe(&ep) == 0 else { throw fail("pipe") }
        _ = fcntl(ep[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(ep[1], F_SETFD, FD_CLOEXEC)
        _ = fcntl(ep[1], F_SETNOSIGPIPE, 1)
        posix_spawn_file_actions_adddup2(&fa, ep[0], 3)
        close_after.append(ep[0])
        var extra = ["--env-fd", "3"]
        if let gpuDirectory { extra += ["--gpu-dir", gpuDirectory] }
        if control {
            var cp: [Int32] = [0, 0]
            // GPU engines send a readiness byte back before the monitor reports a successful start.
            let result = gpuDirectory == nil ? pipe(&cp) : socketpair(AF_UNIX, SOCK_STREAM, 0, &cp)
            guard result == 0 else {
                close(ep[1])
                throw fail("pipe")
            }
            _ = fcntl(cp[0], F_SETFD, FD_CLOEXEC)
            _ = fcntl(cp[1], F_SETFD, FD_CLOEXEC)
            _ = fcntl(cp[1], F_SETFL, O_NONBLOCK)  // a signal is a few bytes; a full pipe drops it rather than block
            _ = fcntl(cp[1], F_SETNOSIGPIPE, 1)
            posix_spawn_file_actions_adddup2(&fa, cp[0], 4)
            close_after.append(cp[0])
            ch.control = cp[1]
            extra += ["--control-fd", "4"]
        }
        posix_spawn_file_actions_addchdir(&fa, cwd)
        let argv = ([path, "run"] + extra + arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        // the engine's own environment (not the guest's): this process's, or hostEnvironment
        var henv = hostEnvironment.map { $0.map { strdup($0) } + [nil] }
        defer { henv?.forEach { free($0) } }
        let r: Int32
        if henv != nil {
            r = posix_spawn(&ch.pid, path, &fa, &attr, argv, &henv!)
        } else {
            r = posix_spawn(&ch.pid, path, &fa, &attr, argv, environ)
        }
        for fd in close_after { close(fd) }
        if r != 0 {
            close(ep[1])
            if ch.control >= 0 { close(ch.control) }
            if ch.stdin >= 0 && !tty { close(ch.stdin) }
            for o in ch.output { close(o.fd) }
            throw DocklessError("cannot start dockless: \(String(cString: strerror(r)))")
        }
        let w = ep[1]
        Thread.detachNewThread { sendEnvironment(environment, to: w) }
        return ch
    }

    // Whether a GPU engine (spawn's gpuDirectory, with control) said that its renderer is up. Its end before that,
    // or 25 s without a word, is a failed start: the caller's to kill.
    package static func rendererReady(_ control: Int32, milliseconds: Int32 = 25000) -> Bool {
        var fd = pollfd(fd: control, events: Int16(POLLIN), revents: 0)
        var byte: UInt8 = 0
        var result: Int32
        let until = DispatchTime.now().uptimeNanoseconds + UInt64(milliseconds) * 1_000_000
        repeat {
            let now = DispatchTime.now().uptimeNanoseconds
            result = poll(&fd, 1, now < until ? Int32((until - now + 999_999) / 1_000_000) : 0)
        } while result < 0 && errno == EINTR
        return result > 0 && read(control, &byte, 1) == 1 && byte == UInt8(ascii: "1")
    }

    package static func sendEnvironment(_ environment: [String], to w: Int32) {
        defer { close(w) }
        Data(environment.joined(separator: "\0").utf8).withUnsafeBytes { b in
            var off = 0
            while off < b.count {
                let n = write(w, b.baseAddress! + off, b.count - off)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { break }
                off += n
            }
        }
    }
}
