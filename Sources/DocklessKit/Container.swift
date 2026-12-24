// A container for an app: its root (a directory, or a directory over an image of layers), its first
// process run by an engine process (Engine.spawn), its stdio, its signals and its end; and further
// processes run in it (Exec). Without a virtual network: what it listens on is the Mac's loopback, its
// outgoing connections the Mac's.
import CDockless
import Darwin
import Foundation

public struct Configuration: Sendable {
    public struct Mount: Sendable {
        public var host: String  // a directory or a file
        public var guest: String  // absolute
        public var readOnly: Bool
        public init(host: String, guest: String, readOnly: Bool = false) {
            (self.host, self.guest, self.readOnly) = (host, guest, readOnly)
        }
    }
    // (host paths here may be relative: to the caller's directory when the container starts)
    public var root: String  // the container's own files: the whole root, or what it changed over image
    public var image: String?  // an image's top chain (Layers.importLayer's out), under root
    public var command: [String]  // a path inside the root, or a name looked up in the guest's PATH
    public var environment: [String] = []  // K=V; PATH and HOME are given defaults when absent
    public var workingDirectory = "/"
    public var uid = 0  // 0 is root, the Mac user
    public var gid = 0
    public var groups: [Int] = []  // supplementary groups
    public var hostname: String?  // uname's; the Mac's otherwise
    public var mounts: [Mount] = []
    public var tty = false  // a terminal of its own (Container.input and output both the pty)
    public var terminalSize: (rows: Int, columns: Int)?
    public var input = false  // a pipe to its stdin (/dev/null otherwise); with tty, always
    public var engine: String?  // the executable that is the engine: Engine.executablePath when nil
    // a GPU (/dev/dri/renderD128): the directory of libgfxstream_backend.dylib and libvulkan_kosmickrisp.dylib
    // (docs/gpu.md). Container.start then waits for the renderer, 25 s at most
    public var gpu: String?
    public var extraArguments: [String] = []  // further engine options, before the root

    public init(root: String, image: String? = nil, command: [String]) {
        (self.root, self.image, self.command) = (root, image, command)
    }

    // the engine's arguments after `run` (and the --env-fd and --control-fd spawn adds)
    public var engineArguments: [String] {
        // (its pids its own, its first process pid 1; an Exec's processes made by the engine: docs/exec.md)
        var a: [String] = tty ? ["-t"] : []
        a.append("--accept-execs")
        a += Engine.identityArguments(ids: (uid, gid), groups: groups.isEmpty ? nil : groups)
        if let hostname { a += ["--hostname", hostname] }
        // (the Mac user's own files: owned by whichever container user asks, as the server's bind mounts)
        for m in mounts { a += ["-v", "\(m.host):\(m.guest)" + (m.readOnly ? ":ro,caller" : ":caller")] }
        if let image { a += ["--lower", image] }
        a += extraArguments
        return a + [root] + command
    }

    // the same with every host path absolute, against the caller's directory: the engine starts in the
    // container's directory, where a relative one would be looked up
    var absolute: Configuration {
        var c = self
        let here = FileManager.default.currentDirectoryPath
        let abs = { (p: String) in p.hasPrefix("/") ? p : "\(here)/\(p)" }
        c.root = abs(c.root)
        c.image = c.image.map(abs)
        c.engine = abs(c.engine ?? Engine.executablePath)
        c.gpu = c.gpu.map(abs)
        for i in c.mounts.indices { c.mounts[i].host = abs(c.mounts[i].host) }
        return c
    }
}

// What a container and an exec in it have in common: a process of the container, stood for by one of the Mac's
// (the container's engine, an exec's client), whose end is its end.
public class GuestProcess: @unchecked Sendable {
    public let pid: pid_t  // the Mac's: the engine's (the container's kernel), or the exec's client's
    public let input: FileHandle?  // the first process's stdin (the pty with tty)
    public let output: FileHandle  // its stdout (the pty with tty: stdout and stderr both)
    public let error: FileHandle?  // its stderr; nil with tty
    private let control: Int32
    private let end: End

    // The engine's end, apart from the container: the thread waiting for it holds only this, so a container
    // dropped while it runs lets its stdio go (a guest reading stdin sees EOF)
    private final class End: @unchecked Sendable {
        let pid: pid_t
        let done = NSCondition()
        var status: Int32?
        var waiters: [CheckedContinuation<Int32, Never>] = []
        init(_ pid: pid_t) { self.pid = pid }

        func reap() {
            // An embedding app may already have reaped the engine.
            let s = (try? Engine.waitForExit(pid).code) ?? -1
            done.lock()
            status = s
            let ws = waiters
            waiters = []
            done.broadcast()
            done.unlock()
            for w in ws { w.resume(returning: s) }
        }

        func wait() -> Int32 {
            done.lock()
            defer { done.unlock() }
            while status == nil { done.wait() }
            return status!
        }

        // resumed by reap, or at once when it has been: no thread of its own waits
        func wait(_ k: CheckedContinuation<Int32, Never>) {
            done.lock()
            if let s = status {
                done.unlock()
                k.resume(returning: s)
            } else {
                waiters.append(k)
                done.unlock()
            }
        }
    }

    fileprivate init(_ p: Engine.Process, tty: Bool) {
        pid = p.pid
        control = p.control
        end = End(p.pid)
        if tty {
            let pty = FileHandle(fileDescriptor: p.stdin, closeOnDealloc: true)
            (input, output, error) = (pty, pty, nil)
        } else {
            input = p.stdin >= 0 ? FileHandle(fileDescriptor: p.stdin, closeOnDealloc: true) : nil
            output = FileHandle(fileDescriptor: p.output[0].fd, closeOnDealloc: true)
            error = FileHandle(fileDescriptor: p.output[1].fd, closeOnDealloc: true)
        }
    }
    deinit { if control >= 0 { close(control) } }

    // its end waited for, on a thread of its own
    fileprivate func watch() {
        let end = self.end
        Thread.detachNewThread { end.reap() }
    }

    // GPU engines alone: the renderer's word waited for; without it the engine ended (and reaped: watch not called yet)
    fileprivate func awaitRenderer() throws {
        if Engine.rendererReady(control) { return }
        Darwin.kill(pid, SIGKILL)
        end.reap()
        throw DocklessError("GPU renderer failed to start")
    }

    // a Linux signal (its number: SIGTERM 15, SIGKILL 9, real-time ones too) to the process (the container's
    // first, or the exec's), as the guest's kill would send it; false once the engine, or the client, has gone
    @discardableResult
    public func signal(_ linuxSignal: Int32) -> Bool {
        guard control >= 0 else { return false }
        let line = Array("\(linuxSignal)\n".utf8)
        return write(control, line, line.count) == line.count
    }

    // the process ended at once: SIGKILL to it through the engine, as docker kill sends it (every process of the
    // container ends with its first). Never to the engine's pid, which another process may
    // have by the time it is sent; false once the engine has gone. An engine that no longer answers is the
    // app's to end with pid.
    @discardableResult
    public func kill() -> Bool { signal(9) }

    // its exit status as a shell gives it (128 + N for a signal; -1 when another reaped it); nil while it runs
    public var exitStatus: Int32? {
        end.done.lock()
        defer { end.done.unlock() }
        return end.status
    }

    public func waitUntilExit() -> Int32 { end.wait() }

    public func exited() async -> Int32 {
        let end = self.end
        return await withCheckedContinuation { end.wait($0) }
    }
}

public final class Container: GuestProcess, @unchecked Sendable {
    private let configuration: Configuration  // as started: its host paths absolute

    private init(_ p: Engine.Process, _ c: Configuration) {
        configuration = c
        super.init(p, tty: c.tty)
    }

    // The container's first process started; throws when the engine cannot be (the guest's command not
    // found is its exit status, 127, as a shell's). The engine is this process's child, reaped here: an
    // app that ignores SIGCHLD, or reaps every child itself, gets -1 for its status. With a GPU it returns once
    // the renderer is up (the guest starts after it), and throws when that has not come in 25 s.
    public static func start(_ given: Configuration) throws -> Container {
        // an engine started in an app's sandbox keeps it, and cannot put on the container's own profile
        if dkl_sandboxed() != 0 { throw DocklessError("the app is sandboxed: its engines would have its reach, not their containers'") }
        let c = given.absolute
        // the engine reads HOST:GUEST[:ro]: a colon in either would move the mount, or drop :ro
        // (a NUL would end the argument there, :ro with it)
        for m in c.mounts where [m.host, m.guest].contains(where: { $0.contains(":") || $0.contains("\0") }) {
            throw DocklessError("mount \(m.host) at \(m.guest): a path with a colon or a NUL")
        }
        for p in [c.root, c.image ?? "", c.engine!, c.gpu ?? "", c.workingDirectory] + c.command where p.contains("\0") {
            throw DocklessError("\(p): a NUL in it")
        }
        // the descriptors spawn hands the engine are its own to name: another --env-fd or --control-fd would
        // have the engine read its environment, or take signals, from elsewhere (signal() writing to nothing)
        // (nor a terminal: tty, which spawn sets up the descriptors for)
        // (nor a GPU's directory: gpu, whose renderer start waits for)
        let reserved: Set = ["--env-fd", "--control-fd", "-t", "--tty", "-it", "-ti", "--gpu-dir"]
        for a in c.extraArguments where reserved.contains(a) {
            throw DocklessError("\(a): spawn's own, not an extra argument")
        }
        let cwd = try Engine.launchDirectory(c.workingDirectory, root: c.root, image: c.image)
        let p = try Engine.spawn(
            cwd.arguments + c.engineArguments, environment: c.environment, directory: cwd.host, tty: c.tty, stdin: c.input, size: c.terminalSize,
            control: true, executable: c.engine!, hostEnvironment: engineEnvironment(), gpuDirectory: c.gpu)
        let ctr = Container(p, c)
        if c.gpu != nil { try ctr.awaitRenderer() }
        ctr.watch()
        return ctr
    }

    // this process's environment for the engine, less what would loosen its sandbox (dockless's debugging
    // switches: the container's isolation is not to hang on what the app happened to inherit)
    static func engineEnvironment(_ env: [String: String] = ProcessInfo.processInfo.environment) -> [String] {
        let loosening: Set = ["DOCKLESS_NO_SANDBOX", "DOCKLESS_SANDBOX_EXTRA", "DOCKLESS_SANDBOX_SELFTEST"]
        return env.filter { !loosening.contains($0.key) }.map { "\($0.key)=\($0.value)" }
    }

    // command in this container, with the container's environment, user and working directory, for Exec.start
    // (or to change first: input, a terminal)
    public func execConfiguration(_ command: [String]) -> ExecConfiguration {
        var x = ExecConfiguration(root: configuration.root, command: command)
        x.environment = configuration.environment
        let wd = configuration.workingDirectory
        x.workingDirectory = wd.hasPrefix("/") ? wd : "/" + wd  // (as start takes it)
        (x.uid, x.gid, x.groups) = (configuration.uid, configuration.gid, configuration.groups)
        x.engine = configuration.engine
        x.container = pid
        return x
    }

    // command run in this container
    public func exec(_ command: [String]) throws -> Exec {
        if exitStatus != nil { throw DocklessError("the container has ended") }
        return try Exec.start(execConfiguration(command))
    }
}

// A command to run in a container already running, whichever process of this Mac user started it: found by its root.
public struct ExecConfiguration: Sendable {
    public var root: String  // the running container's Configuration.root
    public var command: [String]  // a path inside the root, or a name looked up in the exec's PATH
    public var environment: [String] = []  // K=V; PATH and HOME are given defaults when absent
    public var workingDirectory = "/"  // a guest path, one there already
    public var uid = 0
    public var gid = 0
    public var groups: [Int] = []  // supplementary groups
    public var tty = false  // a terminal of its own (Exec.input and output both the pty)
    public var terminalSize: (rows: Int, columns: Int)?
    public var input = false  // a pipe to its stdin (/dev/null otherwise); with tty, always
    public var engine: String?  // the executable that is the engine, as Configuration's
    // Container.pid, when known: the exec is then never another container's, started on the same root since
    public var container: pid_t?

    public init(root: String, command: [String]) { (self.root, self.command) = (root, command) }

    // the client's arguments after `run`
    var clientArguments: [String] {
        var a: [String] = tty ? ["-t"] : []
        if let container { a += ["--engine-pid", String(container)] }
        a += ["--exec"] + Engine.identityArguments(ids: (uid, gid), groups: groups.isEmpty ? nil : groups)
        return a + ["--workdir", workingDirectory, root] + command
    }
}

// A process made in a running container by its engine, as docker exec makes one (docs/exec.md). Its exit
// status is the command's; 127 when there is no such command or directory, 126 when it cannot be run or no
// container that takes execs runs on the root (said on error, after 5 s of trying), 137 when the container
// ended first. Dropping it, or the app's end, leaves the command running.
public final class Exec: GuestProcess, @unchecked Sendable {
    public static func start(_ c: ExecConfiguration) throws -> Exec {
        guard !c.command.isEmpty else { throw DocklessError("no command to run") }
        guard c.workingDirectory.hasPrefix("/") else { throw DocklessError("working directory \(c.workingDirectory): not an absolute path") }
        let engine = c.engine ?? Engine.executablePath
        for p in [c.root, engine, c.workingDirectory] + c.command where p.contains("\0") { throw DocklessError("\(p): a NUL in it") }
        // (the client runs in the caller's directory: relative host paths are as given)
        let p = try Engine.spawn(
            c.clientArguments, environment: c.environment, directory: FileManager.default.currentDirectoryPath, tty: c.tty, stdin: c.input,
            size: c.terminalSize, control: true, exec: true, executable: engine, hostEnvironment: Container.engineEnvironment())
        let x = Exec(p, tty: c.tty)
        x.watch()
        return x
    }
}
