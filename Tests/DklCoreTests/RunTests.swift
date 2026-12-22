// What a container's start takes from its root (Run.swift): its user, its working directory, its
// volumes.
import Darwin
import DocklessKit
import Foundation
import Testing

@testable import DklCore

@Suite(.serialized) struct RunHelperTests {
    init() { _ = TestEnv.home }

    @Test func engineIdentityOptions() {
        #expect(Engine.identityArguments(ids: (42, 3), groups: [3, 5]) == ["--ids", "42:42:42:3:3:3", "--groups", "3,5"])
        #expect(Engine.identityArguments(ids: (0, 0), groups: nil) == ["--ids", "0:0:0:0:0:0"])
        #expect(Engine.identityArguments(ids: nil, groups: []) == ["--groups", ""])
    }

    @Test func childStatus() throws {
        var calls = 0
        let exited = try Run.waitChild(42) { pid, status, _ in
            calls += 1
            if calls == 1 {
                errno = EINTR
                return -1
            }
            status?.pointee = 7 << 8
            return pid
        }
        #expect(calls == 2 && exited.code == 7 && !exited.signaled)
        let killed = try Run.waitChild(42) { pid, status, _ in
            status?.pointee = SIGKILL
            return pid
        }
        #expect(killed.code == 137 && killed.signaled)
        #expect(throws: Failure.self) {
            try Run.waitChild(42) { _, _, _ in
                errno = ECHILD
                return -1
            }
        }
    }

    @Test func spawnEnvironments() {
        let dir = TestEnv.dir("spawn")
        let payload = String(repeating: "a", count: 90000)
        DispatchQueue.concurrentPerform(iterations: 6) { i in
            let args = ["run", dir, "/bin/sh", "-c", #"test "$ID" = "\#(i)" && test "${#VALUE}" = 90000"#]
            let env = ["ID=\(i)", "VALUE=" + payload]
            #expect((try? Run.spawnSelf(args, env: env, in: dir, stdin: false)) == 0)
        }
        func openCount() -> Int { (0..<256).filter { fcntl(Int32($0), F_GETFD) >= 0 }.count }
        let before = openCount()
        for _ in 0..<128 {
            #expect(throws: Failure.self) { try Run.spawnSelf(["run"], env: ["ID=bad"], in: dir + "/missing") }
        }
        // (other tests running open and close theirs meanwhile; one these calls left, 128 or more, stays)
        var after = openCount()
        for _ in 0..<1000 {
            if after < before + 64 { break }
            usleep(10000)
            after = openCount()
        }
        #expect(after < before + 64)
    }

    @Test func usersPathsAndVolumes() throws {
        let root = TestEnv.dir("root")
        Store.mkdirs("\(root)/etc")
        try "root:x:0:0::/root:/bin/sh\n33:x:55:55::/n:/bin/sh\nweb:x:33:34::/var/www:/bin/sh\n".write(toFile: "\(root)/etc/passwd", atomically: true, encoding: .utf8)
        try "root:x:0:root\nwww:x:50:\nops:x:60:root,web\nlog:x:70:web\n".write(toFile: "\(root)/etc/group", atomically: true, encoding: .utf8)
        #expect(try Run.lookupUser(root, "web") == (33, 34, "/var/www"))
        #expect(try Run.lookupUser(root, "web:www") == (33, 50, "/var/www"))
        #expect(try Run.lookupUser(root, "1234:5") == (1234, 5, nil))
        #expect(try Run.lookupUser(root, "1234") == (1234, 0, nil))  // (a uid none has: gid 0)
        #expect(try Run.lookupUser(root, "33") == (33, 34, "/var/www"))  // (a number: a uid, not a user named so)
        #expect(try Run.lookupUser(root, "033") == (33, 34, "/var/www"))
        // a name none has: an error, as runc's, never root
        #expect(throws: (any Error).self) { try Run.lookupUser(root, "nosuch") }
        #expect(throws: (any Error).self) { try Run.lookupUser(root, "web:nosuch") }
        #expect(throws: (any Error).self) { try Run.lookupUser(root, "1000:nosuch") }
        // supplementary groups, as Docker gives them: the gid, the groups listing the user's name unless a group
        // is named, then --group-add's (a gid, or a group's name; one none has an error, as runc's)
        #expect(try Run.userGroups(root, "web", gid: 34) == [34, 60, 70])
        #expect(try Run.userGroups(root, "33", gid: 34, extra: ["www", "9"]) == [34, 60, 70, 50, 9])  // (33: web's uid)
        #expect(try Run.userGroups(root, "web:www", gid: 50) == [50])
        #expect(try Run.userGroups(root, "root", gid: 0) == [0, 0, 60])
        #expect(try Run.userGroups(root, "4242", gid: 0) == [0])
        #expect(throws: (any Error).self) { try Run.userGroups(root, "web", gid: 34, extra: ["none"]) }
        // the bounding set, as Docker's: its default, an add winning over a drop, ALL either way, --privileged all
        let dflt: UInt64 = 0xa804_25fb
        #expect(try Run.capabilities(add: [], drop: [], privileged: false) == dflt)
        #expect(try Run.capabilities(add: ["sys_admin"], drop: ["CAP_KILL"], privileged: false) == (dflt | 1 << 21) & ~(1 << 5))
        #expect(try Run.capabilities(add: ["CHOWN"], drop: ["CHOWN"], privileged: false) == dflt)
        #expect(try Run.capabilities(add: ["DAC_READ_SEARCH"], drop: ["ALL"], privileged: false) == 1 << 2)
        #expect(try Run.capabilities(add: ["ALL"], drop: ["CHOWN"], privileged: false) == Run.capAll - 1)
        #expect(try Run.capabilities(add: ["ALL"], drop: ["ALL"], privileged: false) == Run.capAll)
        #expect(try Run.capabilities(add: [], drop: ["CHOWN"], privileged: true) == Run.capAll)
        #expect(throws: (any Error).self) { try Run.capabilities(add: ["NO_SUCH"], drop: [], privileged: false) }
        #expect(throws: (any Error).self) { try Run.capabilities(add: [], drop: ["NO_SUCH"], privileged: true) }
        // a seccomp profile's capability conditions see that set, by name
        let names = API.capabilities([:])
        #expect(names.contains("CAP_CHOWN") && !names.contains("CAP_SYS_ADMIN") && names.count == 14)
        #expect(API.capabilities(["CapAdd": ["SYS_ADMIN"], "CapDrop": ["CHOWN"]]).contains("CAP_SYS_ADMIN"))
        #expect(!API.capabilities(["CapAdd": ["SYS_ADMIN"], "CapDrop": ["CHOWN"]]).contains("CAP_CHOWN"))
        // the command reports the engine's working directory error as a Failure
        #expect(throws: Failure.self) { try Run.workdir(root, "/../outside") }
        #expect(try Run.volumeSource("./rel", guest: "/x", rootfs: root, startwd: "/here") == "/here/./rel")
        #expect(try Run.volumeSource("~/x", guest: "/x", rootfs: root, startwd: "/") == NSHomeDirectory() + "/x")
        #expect(throws: (any Error).self) { try Run.volumeSource("a/b", guest: "/x", rootfs: root, startwd: "/") }
    }

    @Test func guestFileMode() throws {
        let file = TestEnv.dir("attributes") + "/file"
        try Data().write(to: URL(fileURLWithPath: file))
        try #require(chmod(file, 0o600) == 0)
        var info = stat()
        try #require(lstat(file, &info) == 0)
        #expect(GuestMetadata.mode(file, info) == 0o600)
        try #require(GuestMetadata.setMode(file, 0o4751))
        #expect(GuestMetadata.mode(file, info) == 0o4751)
        try #require(lstat(file, &info) == 0)
        #expect(info.st_mode & 0o7777 == 0o600)
        let encoded = try #require(API.pathStat(file, "/tool"))
        let data = try #require(Data(base64Encoded: encoded))
        let fields = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(fields["mode"] as? Int == 0o751)
    }

    @Test func launchDirectories() throws {
        let base = TestEnv.dir("dirs")
        let lower = try Store.effectiveLower(nil)
        let plain = base + "/plain"
        let root = base + "/store"
        Store.mkdirs(plain)
        Store.mkdirs(root)
        try #require(Layers.createStore(root, dev: false))
        let path = "work//./here/"
        let host = try Run.workdir(plain, path, lower: lower)
        #expect(host.host == plain + "/work/here" && host.guest == nil)
        #expect(host.arguments.isEmpty && Store.isDir(host.host))
        let store = try Run.workdir(root, path, lower: lower)
        #expect(store.host == root && store.guest == "/work/here")
        #expect(store.arguments == ["--workdir", "/work/here"])
        #expect(!Store.exists(root + "/work"))
        #expect(Layers.stat(lower: lower, upper: root, "/work/here") != nil)
        #expect(throws: Failure.self) { try Run.workdir(root, "/bad/../path", lower: lower) }
    }

    @Test func volumeLayouts() throws {
        let old = TestEnv.dir("old")
        let root = TestEnv.dir("root")
        try #require(Layers.createStore(root))
        TestEnv.image("unit/volume-base:1", files: ["data/f": "image data"])
        let lower = try #require(Store.imageDir("unit/volume-base:1").flatMap { Store.lower(ofImage: $0) })
        func mount(_ name: String, _ dir: String) throws -> String {
            try Run.volumeSource(name, guest: "/data", rootfs: dir, startwd: "/", lower: lower)
        }
        let name = UUID().uuidString
        let legacy = Store.legacyVolume(name)
        Store.mkdirs(legacy)
        try "kept".write(toFile: legacy + "/f", atomically: false, encoding: .utf8)
        for dir in [old, root] { #expect(try mount(name, dir) == legacy) }
        #expect(try String(contentsOfFile: legacy + "/f", encoding: .utf8) == "kept")
        #expect(!Store.exists("\(Store.home)/store.noindex/v/\(name)"))

        let fresh = UUID().uuidString
        #expect(throws: Failure.self) { try mount(fresh, old) }
        #expect(!Store.exists(Store.volume(fresh)))
        let host = try mount(fresh, root)
        #expect(Layers.isStore(host))
        #expect(Layers.read(lower: try Store.effectiveLower(nil), upper: host, "/f") == "image data")
        #expect(try mount(fresh, root) == host)
        #expect(throws: Failure.self) { try mount(fresh, old) }
        #expect(!Store.exists(Store.legacyVolume(fresh)))
    }
}
