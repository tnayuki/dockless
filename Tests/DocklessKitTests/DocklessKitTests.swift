// DocklessKit as an app uses it: a container's engine arguments, a container started (a script standing
// in for the engine: no VM here), signalled and waited for, and a root filesystem's tar made an image.
import CryptoKit
import Darwin
import Foundation
import Testing

@testable import DocklessKit

private func tempDir() -> String {
    let d = NSTemporaryDirectory() + "dkltest-" + UUID().uuidString
    mkdir(d, 0o755)
    guard let r = realpath(d, nil) else { return d }  // (/var is /private/var)
    defer { free(r) }
    return String(cString: r)
}

private func readAll(_ h: FileHandle) -> String { String(decoding: h.readDataToEndOfFile(), as: UTF8.self) }

@Suite(.serialized) struct DocklessKitTests {  // (one changes the directory)
    @Test func engineArguments() {
        var c = Configuration(root: "/r", image: "/s/chains/abc", command: ["/bin/sh", "-c", "true"])
        c.uid = 1000
        c.gid = 100
        c.groups = [100, 27]
        c.hostname = "box"
        c.mounts = [.init(host: "/Users/a/p", guest: "/project"), .init(host: "/x", guest: "/y", readOnly: true)]
        c.tty = true
        #expect(
            c.engineArguments == [
                "-t", "--accept-execs", "--ids", "1000:1000:1000:100:100:100", "--groups", "100,27", "--hostname", "box",
                "-v", "/Users/a/p:/project:caller", "-v", "/x:/y:ro,caller", "--lower", "/s/chains/abc", "/r", "/bin/sh", "-c", "true",
            ])
        c.tty = false
        #expect(c.engineArguments.prefix(2) == ["--accept-execs", "--ids"])
        #expect(!c.engineArguments.contains { $0.hasSuffix("-pids") })
        #expect(!c.engineArguments.contains("--amd64"))
    }

    // the stand-in engine: its arguments and environment (fd 3) to stdout, its directory to stderr, then the
    // first line of its control fd (4) its exit status
    private func standIn(_ dir: String) -> String {
        let path = "\(dir)/engine"
        try! """
        #!/bin/sh
        echo "$@"
        tr '\\0' '\\n' <&3
        pwd >&2
        read sig <&4
        exit $sig
        """.write(toFile: path, atomically: true, encoding: .utf8)
        chmod(path, 0o755)
        return path
    }

    @Test func startSignalWait() throws {
        let d = tempDir()
        let root = "\(d)/root"
        mkdir(root, 0o755)
        var c = Configuration(root: root, command: ["/bin/true"])
        c.environment = ["A=1", "B=two words"]
        c.workingDirectory = "/work/here"
        c.engine = standIn(d)
        let ctr = try Container.start(c)
        #expect(ctr.input == nil)
        #expect(ctr.exitStatus == nil)
        #expect(ctr.signal(15))
        let out = readAll(ctr.output)
        #expect(out.hasPrefix("run --env-fd 3 --control-fd 4 --accept-execs --ids 0:0:0:0:0:0 \(root) /bin/true\n"))
        #expect(out.contains("A=1\nB=two words"))
        #expect(readAll(ctr.error!).trimmingCharacters(in: .newlines) == "\(root)/work/here")
        #expect(ctr.waitUntilExit() == 15)
        #expect(ctr.exitStatus == 15)
    }

    @Test func killedAndAsync() async throws {
        let d = tempDir()
        var c = Configuration(root: d, command: ["/bin/true"])
        c.engine = standIn(d)
        c.input = true
        let ctr = try Container.start(c)
        #expect(ctr.input != nil)
        #expect(ctr.kill())  // (the stand-in exits with the signal it is sent: an engine's first process, 137)
        #expect(await ctr.exited() == 9)
        #expect(await ctr.exited() == 9)  // (once it has ended too)
    }

    // once the engine has gone, a signal is false and input EPIPE: the pipes this side writes give no
    // SIGPIPE (F_SETNOSIGPIPE: checked as set, not by putting SIGPIPE back to its default, which is the
    // whole test process's and other suites' too), even with an environment more than a pipe holds
    @Test func afterTheEnd() throws {
        let d = tempDir()
        let quick = "\(d)/quick"
        try "#!/bin/sh\nexit 3\n".write(toFile: quick, atomically: true, encoding: .utf8)
        chmod(quick, 0o755)
        var c = Configuration(root: d, command: ["/bin/true"])
        c.engine = quick
        c.input = true
        c.environment = [String](repeating: "K=" + String(repeating: "v", count: 1000), count: 200)
        let ctr = try Container.start(c)
        #expect(fcntl(ctr.input!.fileDescriptor, F_GETNOSIGPIPE) == 1)
        #expect(ctr.waitUntilExit() == 3)
        #expect(!ctr.signal(15))
        #expect(!ctr.kill())
        let b: [UInt8] = [1]
        #expect(write(ctr.input!.fileDescriptor, b, 1) == -1 && errno == EPIPE)
    }

    // relative host paths are the caller's directory's, though the engine starts in the container's
    @Test func relativePaths() throws {
        let d = tempDir()
        mkdir("\(d)/rootfs", 0o755)
        _ = standIn(d)
        let here = FileManager.default.currentDirectoryPath
        FileManager.default.changeCurrentDirectoryPath(d)
        defer { FileManager.default.changeCurrentDirectoryPath(here) }
        var c = Configuration(root: "rootfs", command: ["/bin/true"])
        c.engine = "engine"
        c.mounts = [.init(host: "proj", guest: "/p")]
        let ctr = try Container.start(c)
        ctr.signal(0)
        let out = String(decoding: ctr.output.readDataToEndOfFile(), as: UTF8.self)
        #expect(out.contains("-v \(d)/proj:/p:caller \(d)/rootfs /bin/true\n"))
        #expect(ctr.waitUntilExit() == 0)
    }

    // a container dropped while it runs lets its stdio go: its engine, reading stdin, sees EOF and ends
    @Test func droppedLetsGo() throws {
        let d = tempDir()
        let reader = "\(d)/reader"
        try "#!/bin/sh\ncat >/dev/null\nexit 7\n".write(toFile: reader, atomically: true, encoding: .utf8)
        chmod(reader, 0o755)
        var c = Configuration(root: d, command: ["/bin/true"])
        c.engine = reader
        c.input = true
        let pid = try Container.start(c).pid
        var gone = false
        for _ in 0..<250 where !gone {
            gone = kill(pid, 0) != 0
            if !gone { usleep(20_000) }
        }
        #expect(gone)
    }

    // an engine the app reaped itself (a reaper of its own, as SIGCHLD ignored has the system do) has no
    // status for the container: -1, not a made-up 0. (The app and the container's thread race for it: the
    // status is the engine's when the container's thread won.)
    @Test func reapedByAnother() throws {
        let d = tempDir()
        let slow = "\(d)/slow"
        try "#!/bin/sh\nsleep 0.2\nexit 3\n".write(toFile: slow, atomically: true, encoding: .utf8)
        chmod(slow, 0o755)
        var c = Configuration(root: d, command: ["/bin/true"])
        c.engine = slow
        let ctr = try Container.start(c)
        var st: Int32 = 0
        let r = waitpid(ctr.pid, &st, 0)
        #expect(ctr.waitUntilExit() == (r == ctr.pid ? -1 : 3))
    }

    // a colon in a mount's path would move the mount, or drop :ro (the engine reads HOST:GUEST[:ro])
    @Test func colonInMount() {
        let d = tempDir()
        var c = Configuration(root: d, command: ["/bin/true"])
        c.engine = standIn(d)
        c.mounts = [.init(host: "/x", guest: "/a:ro", readOnly: true)]
        #expect(throws: DocklessError.self) { try Container.start(c) }
        c.mounts = [.init(host: "/x:y", guest: "/a")]
        #expect(throws: DocklessError.self) { try Container.start(c) }
        c.mounts = [.init(host: "/x", guest: "/a\0", readOnly: true)]
        #expect(throws: DocklessError.self) { try Container.start(c) }
    }

    // --env-fd and --control-fd are spawn's: not to be given again among the extra arguments
    @Test func reservedOptions() {
        let d = tempDir()
        var c = Configuration(root: d, command: ["/bin/true"])
        c.engine = standIn(d)
        c.extraArguments = ["--control-fd", "9"]
        #expect(throws: DocklessError.self) { try Container.start(c) }
        c.extraArguments = ["--env-fd", "0"]
        #expect(throws: DocklessError.self) { try Container.start(c) }
        c.extraArguments = ["-t"]
        #expect(throws: DocklessError.self) { try Container.start(c) }
        c.extraArguments = ["--gpu-dir", "/x"]
        #expect(throws: DocklessError.self) { try Container.start(c) }
        c.extraArguments = []
        c.workingDirectory = "/work\0/other"
        #expect(throws: DocklessError.self) { try Container.start(c) }
    }

    // the engine's environment is this process's less dockless's switches that loosen its sandbox
    @Test func engineEnvironment() {
        let env = Container.engineEnvironment([
            "HOME": "/h", "DOCKLESS_NO_SANDBOX": "1", "DOCKLESS_SANDBOX_EXTRA": "(allow default)", "DOCKLESS_DEBUG": "1",
        ])
        #expect(Set(env) == ["HOME=/h", "DOCKLESS_DEBUG=1"])
    }

    // an exec: the client's arguments the container's own (its root, engine, user, directory and environment), its
    // signals through its control fd
    @Test func execInContainer() throws {
        let d = tempDir()
        let root = "\(d)/root"
        mkdir(root, 0o755)
        var c = Configuration(root: root, command: ["/bin/true"])
        c.environment = ["A=1"]
        c.workingDirectory = "work"
        (c.uid, c.gid, c.groups) = (1000, 100, [27])
        c.engine = standIn(d)
        let ctr = try Container.start(c)
        var x = ctr.execConfiguration(["ls", "-l"])
        #expect(x.container == ctr.pid)
        x.input = true
        let e = try Exec.start(x)
        #expect(e.input != nil)
        #expect(e.signal(34))
        let out = readAll(e.output)
        #expect(
            out.hasPrefix(
                "run --env-fd 3 --control-fd 4 --engine-pid \(ctr.pid) --exec --ids 1000:1000:1000:100:100:100 --groups 27 --workdir /work \(root) ls -l\n"
            ))
        #expect(out.contains("A=1"))
        #expect(e.waitUntilExit() == 34)
        #expect(ctr.exitStatus == nil)
        x.command = []
        #expect(throws: DocklessError.self) { try Exec.start(x) }
        x.command = ["ls"]
        x.workingDirectory = "work"
        #expect(throws: DocklessError.self) { try Exec.start(x) }
        ctr.kill()
        #expect(ctr.waitUntilExit() == 9)
        #expect(throws: DocklessError.self) { try ctr.exec(["ls"]) }
    }

    // a GPU engine: start returns once it says its renderer is up, and throws when it ends, or says something else,
    // before that, the engine then gone
    @Test func gpuEngine() throws {
        let d = tempDir()
        func engine(_ body: String) throws -> String {
            let path = "\(d)/\(UUID().uuidString)"
            try "#!/bin/sh\necho $$ >'\(d)/pid'\n\(body)\n".write(toFile: path, atomically: true, encoding: .utf8)
            chmod(path, 0o755)
            return path
        }
        var c = Configuration(root: d, command: ["/bin/true"])
        c.gpu = "\(d)/gpu"
        c.engine = try engine("printf 1 >&4; echo \"$@\"; read sig <&4; exit $sig")
        let ctr = try Container.start(c)
        #expect(ctr.signal(5))
        #expect(readAll(ctr.output).contains("--gpu-dir \(d)/gpu "))
        #expect(ctr.waitUntilExit() == 5)
        for body in ["exit 0", "printf 0 >&4; exec sleep 60"] {
            c.engine = try engine(body)
            let e = #expect(throws: DocklessError.self) { try Container.start(c) }
            #expect(e?.message == "GPU renderer failed to start")
            let pid = try #require(pid_t(try String(contentsOfFile: "\(d)/pid", encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)))
            #expect(kill(pid, 0) != 0)
        }
    }
    // no word from the renderer within the time given
    @Test func rendererSilent() throws {
        var pair: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        defer { pair.forEach { close($0) } }
        #expect(!Engine.rendererReady(pair[0], milliseconds: 50))
        try #require(write(pair[1], "1", 1) == 1)
        #expect(Engine.rendererReady(pair[0], milliseconds: 50))
    }

    @Test func nameStores() {
        let d = tempDir()
        #expect(!Layers.isStore(d))
        #expect(Layers.createStore("\(d)/volume", dev: false) && Layers.isStore("\(d)/volume"))
        #expect(Layers.createStore("\(d)/root") && Layers.isStore("\(d)/root"))
        #expect(!Layers.createStore("\(d)/none/below"))
        #expect(!Layers.isStore("\(d)/none"))
    }

    @Test func noEngine() {
        var c = Configuration(root: tempDir(), command: ["/bin/true"])
        c.engine = "/nonexistent/engine"
        #expect(throws: DocklessError.self) { try Container.start(c) }
    }

    @Test func workingDirectoryStaysInside() throws {
        let root = tempDir()
        #expect(throws: DocklessError.self) { try Engine.workingDirectory("/a/../../etc", root: root) }
        try #require(symlink("/etc", "\(root)/link") == 0)
        #expect(throws: DocklessError.self) { try Engine.workingDirectory("/link", root: root) }
        #expect(throws: DocklessError.self) { try Engine.workingDirectory("/link/x", root: root) }
        #expect(try Engine.workingDirectory("/a/./b", root: root) == "\(root)/a/b")
        var isDir: ObjCBool = false
        #expect(FileManager.default.fileExists(atPath: "\(root)/a/b", isDirectory: &isDir) && isDir.boolValue)
    }

    // a root filesystem's tar (as ubuntu-base comes) made an image, with no registry: its files read through it
    @Test func tarMadeImage() throws {
        let d = tempDir()
        let tree = "\(d)/tree"
        mkdir(tree, 0o755)
        mkdir("\(tree)/etc", 0o755)
        try "hello\n".write(toFile: "\(tree)/etc/motd", atomically: true, encoding: .utf8)
        let tar = "\(d)/rootfs.tar"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        p.arguments = ["--format", "ustar", "-cf", tar, "-C", tree, "etc"]
        try p.run()
        p.waitUntilExit()
        #expect(p.terminationStatus == 0)
        let diff = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: tar))).map { String(format: "%02x", $0) }.joined()
        mkdir("\(d)/chains", 0o755)
        let chain = "\(d)/chains/\(diff)"
        try Layers.importLayer(parent: nil, blob: tar, diffID: "sha256:" + diff, out: chain)
        #expect(Layers.chainOK(chain))
        #expect(Layers.blobs(chain) == [diff])
        #expect(Layers.readData(lower: chain, upper: "", "/etc/motd") == Data("hello\n".utf8))
        #expect(Layers.readData(lower: chain, upper: "", "/etc/none") == nil)
        let upper = "\(d)/upper"
        mkdir(upper, 0o755)
        #expect(try Engine.workingDirectory("/etc/new", root: upper, image: chain) == "\(upper)/etc/new")
        #expect(Layers.has(lower: chain, "/etc/motd"))
    }
}
