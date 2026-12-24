// DocklessKit on bin/dockless as its engine: containers and the processes run in them, as an app has them.
import CryptoKit
import Darwin
import DocklessKit
import Foundation
import Testing

@Suite(.serialized, .root("rootfs-kit")) struct KitTests {
    typealias F = Fixture

    private func text(_ h: FileHandle?) -> String {
        String(decoding: h?.readDataToEndOfFile() ?? Data(), as: UTF8.self)
    }
    private func directory() throws -> String {
        let d = "\(F.data)/kit-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        return d
    }
    // a container that stays until it is killed
    private func sleeper(_ change: (inout Configuration) -> Void = { _ in }) throws -> Container {
        try F.ready.get()
        var c = Configuration(root: F.root, command: ["/bin/sleep", "1000"])
        c.engine = F.binary
        change(&c)
        return try Container.start(c)
    }

    @Test(.enabled(if: F.hypervisor)) func execs() throws {
        let c = try sleeper { $0.environment = ["FROM=container"] }
        defer {
            c.kill()
            _ = c.waitUntilExit()
        }
        // one pid namespace, the container's environment, its own exit status
        let a = try c.exec(["/bin/sh", "-c", "echo $FROM; cat /proc/1/cmdline | tr '\\0' ' '; echo no >&2; exit 7"])
        #expect(text(a.output) == "container\n/bin/sleep 1000 ")
        #expect(text(a.error) == "no\n")
        #expect(a.waitUntilExit() == 7)
        // no input: /dev/null, for reading alone, as docker exec's
        let nothing = try c.exec(["/bin/sh", "-c", "cat; (echo x >&0) 2>/dev/null; echo $?"])
        #expect(text(nothing.output) == "1\n")
        #expect(nothing.waitUntilExit() == 0)
        // its input, its directory and its user; by the root alone, as another process would
        var x = ExecConfiguration(root: F.root, command: ["sh", "-c", "pwd; id -u; cat"])
        (x.engine, x.workingDirectory, x.uid, x.input) = (F.binary, "/tmp", 1000, true)
        let b = try Exec.start(x)
        try b.input?.write(contentsOf: Data("given\n".utf8))
        try b.input?.close()
        #expect(text(b.output) == "/tmp\n1000\ngiven\n")
        #expect(b.waitUntilExit() == 0)
        // signals, any of Linux's: a trapped one, a real-time one, SIGKILL
        let t = try c.exec(["/bin/sh", "-c", "trap 'echo caught; exit 3' USR2; echo up; while :; do sleep 0.05; done"])
        #expect(String(decoding: t.output.availableData, as: UTF8.self) == "up\n")
        t.signal(12)
        #expect(text(t.output) == "caught\n")
        #expect(t.waitUntilExit() == 3)
        for sig: Int32 in [9, 40] {
            let s = try c.exec(["/bin/sleep", "1000"])
            s.signal(sig)
            #expect(s.waitUntilExit() == 128 + sig)
        }
        // no such command; the container still there
        let none = try c.exec(["no-such-command"])
        #expect(text(none.error).contains("no-such-command"))
        #expect(none.waitUntilExit() == 127)
        #expect(c.exitStatus == nil)
        // a terminal
        x = c.execConfiguration(["/bin/sh", "-c", "tty; stty size"])
        (x.tty, x.terminalSize) = (true, (33, 101))
        let term = try Exec.start(x)
        var shown = ""
        while !shown.contains("101"), case let d = term.output.availableData, !d.isEmpty { shown += String(decoding: d, as: UTF8.self) }
        #expect(shown.contains("/dev/pts/") && shown.contains("33 101"))
        #expect(term.waitUntilExit() == 0)
        // the container's end is its execs'
        let last = try c.exec(["/bin/sleep", "1000"])
        usleep(300_000)
        c.kill()
        #expect(last.waitUntilExit() == 137)
    }

    // an app started by launchd has a soft limit of 256 descriptors: the engine's is not that (the guest's its own)
    @Test(.enabled(if: F.hypervisor)) func descriptorsPastTheCallers() throws {
        try F.ready.get()
        let script = "ulimit -n; i=10; while [ $i -lt 700 ]; do eval \"exec $i</dev/null\" || exit 1; i=$((i+1)); done; echo $i"
        let r = F.run("/bin/sh", ["-c", "ulimit -Sn 256; exec \"$@\"", "sh", F.binary, "run", F.root, "/bin/busybox", "sh", "-c", script])
        let n = r.stdout.split(separator: "\n").compactMap { Int($0) }
        #expect(n == [1024, 700], "\(r)")
    }

    // a store root over an image with a store volume in it, both made here, and an exec in it
    @Test(.enabled(if: F.hypervisor)) func stores() throws {
        try F.ready.get()
        let d = try directory()
        defer { try? FileManager.default.removeItem(atPath: d) }
        let tar = "\(d)/image.tar"
        #expect(F.run("/usr/bin/tar", ["--format", "ustar", "-cf", tar, "-C", F.root, "bin", "lib", "etc"]).status == 0)
        let diff = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: tar))).map { String(format: "%02x", $0) }.joined()
        try FileManager.default.createDirectory(atPath: "\(d)/chains", withIntermediateDirectories: true)
        try Layers.importLayer(parent: nil, blob: tar, diffID: diff, out: "\(d)/chains/\(diff)")
        try #require(Layers.createStore("\(d)/volume", dev: false) && Layers.createStore("\(d)/root"))
        try #require(Layers.createStore("\(d)/users", dev: false) && Layers.setRoot("\(d)/users", uid: 1000, gid: 100))
        var c = Configuration(root: "\(d)/root", image: "\(d)/chains/\(diff)", command: ["/bin/sleep", "1000"])
        c.engine = F.binary
        c.workingDirectory = "/v"
        c.mounts = [.init(host: "\(d)/volume", guest: "/v"), .init(host: "\(d)/users", guest: "/u")]
        let ctr = try Container.start(c)
        defer {
            ctr.kill()
            _ = ctr.waitUntilExit()
        }
        let x = try ctr.exec(["/bin/sh", "-c", "pwd; echo A >Name; echo b >name; cat Name name; stat -c '%a %u' ."])
        #expect(text(x.output) == "/v\nA\nb\n755 0\n")
        #expect(text(x.error) == "")
        #expect(x.waitUntilExit() == 0)
        // a new store is root's: another user writes only in one given to it
        var u = ctr.execConfiguration(["/bin/sh", "-c", "touch /v/mine 2>/dev/null; echo $?; touch /u/mine; echo $?; stat -c '%a %u %g' /u"])
        (u.uid, u.gid) = (1000, 100)
        let y = try Exec.start(u)
        #expect(text(y.output) == "1\n0\n755 1000 100\n")
        #expect(y.waitUntilExit() == 0)
    }

    // the renderer really started, on a Mac with its libraries (make gpu, or $DOCKLESS_GPU); without them a failed start
    @Test(.enabled(if: F.hypervisor)) func gpu() throws {
        try F.ready.get()
        let given = ProcessInfo.processInfo.environment["DOCKLESS_GPU"] ?? ""
        let dir = given.isEmpty ? (F.binary as NSString).deletingLastPathComponent : given
        var c = Configuration(root: F.root, command: ["/bin/sh", "-ec", "test -c /dev/dri/renderD128; /tmp/dockless-tests/gpudiscovery"])
        c.engine = F.binary
        c.gpu = "\(F.data)/no-gpu-here"
        let e = #expect(throws: DocklessError.self) { try Container.start(c) }
        #expect(e?.message == "GPU renderer failed to start")
        guard ["libgfxstream_backend.dylib", "libvulkan_kosmickrisp.dylib"].allSatisfy({ FileManager.default.isReadableFile(atPath: "\(dir)/\($0)") }) else { return }
        c.gpu = dir
        let ctr = try Container.start(c)
        #expect(ctr.waitUntilExit() == 0)
    }
}
