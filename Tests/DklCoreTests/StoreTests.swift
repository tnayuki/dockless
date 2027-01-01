// The store's pure parts: image references, digests, and paths kept inside a root.
import CDockless
import DocklessKit
import Foundation
import Testing

@testable import DklCore

@Suite struct ReferenceTests {
    init() { _ = TestEnv.home }  // the test store, before anything reads Store.home

    @Test func dockerHubNamesGetLibraryAndLatest() {
        let r = Store.Ref("alpine")
        #expect(r.registry == "registry-1.docker.io")
        #expect(r.repo == "library/alpine")
        #expect(r.tag == "latest")
    }

    // what Docker's clients send: the same image and the same file as "alpine:3.22"
    @Test func dockerIoIsDockerHub() {
        let r = Store.Ref("docker.io/library/alpine:3.22")
        #expect(r.registry == "registry-1.docker.io" && r.repo == "library/alpine" && r.tag == "3.22")
        #expect(r.key == Store.Ref("alpine:3.22").key)
        #expect(Store.Ref("index.docker.io/user/app").repo == "user/app")
    }

    @Test func aHostWithADotOrPortIsTheRegistry() {
        let r = Store.Ref("public.ecr.aws/docker/library/ruby:3-alpine")
        #expect(r.registry == "public.ecr.aws")
        #expect(r.repo == "docker/library/ruby")
        #expect(r.tag == "3-alpine")
        let p = Store.Ref("localhost:5000/team/app:1")
        #expect(p.registry == "localhost:5000")
        #expect(p.repo == "team/app")
    }

    @Test func aDigestIsTheTag() {
        let d = "sha256:" + String(repeating: "a", count: 64)
        let r = Store.Ref("ghcr.io/x/y@\(d)")
        #expect(r.tag == d)
        #expect(r.repo == "x/y")
    }

    @Test func theKeyIsAFileName() {
        #expect(!Store.Ref("ghcr.io/a/b:c").key.contains("/"))
        #expect(Store.Ref("ghcr.io/a/b:c").key == "ghcr.io_a_b_c")
    }

    @Test func distinctNamesRemainDistinctWithLegacyRefs() throws {
        let name = "fixture.invalid/a/b:\(UUID().uuidString)"
        let other = name.replacingOccurrences(of: "a/b:", with: "a_b:")
        let legacy = "\(Store.home)/refs/\(Store.Ref(name).key)"
        #expect(Store.Ref(name).key == Store.Ref(other).key)
        #expect(Store.Ref(name).storageKey != Store.Ref(other).storageKey)
        #expect(Store.Ref("docker.io/library/alpine:latest").storageKey == Store.Ref("alpine").storageKey)
        Store.mkdirs("\(Store.home)/refs")
        defer {
            unlink(legacy)
            unlink(Store.refPath(other))
        }
        try (String(repeating: "a", count: 64) + "\n\(name)\n").write(toFile: legacy, atomically: true, encoding: .utf8)
        #expect(Store.refPath(name) == legacy)
        #expect(Store.refPath(other) != legacy)
        #expect(Store.refName(Store.refPath(other)) == nil)
        Store.writeRef(other, ["arm64": String(repeating: "b", count: 64)])
        #expect(Store.refName(Store.refPath(name)) == name)
        #expect(Store.refName(Store.refPath(other)) == other)
    }

    @Test func onlyCanonicalSha256Digests() {
        #expect(Store.validDigest("sha256:" + String(repeating: "0", count: 64)))
        #expect(!Store.validDigest("sha256:" + String(repeating: "A", count: 64)))  // upper case
        #expect(!Store.validDigest("sha256:../../etc"))
        #expect(!Store.validDigest("sha512:" + String(repeating: "0", count: 128)))
        #expect(!Store.validDigest(nil))
    }
}

@Suite struct BeneathTests {
    init() { _ = TestEnv.home }  // the test store, before anything reads Store.home

    let root: String = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("dockless-beneath-\(getpid())").path
        try? FileManager.default.createDirectory(atPath: "\(d)/a/b", withIntermediateDirectories: true)
        try? FileManager.default.createSymbolicLink(atPath: "\(d)/link", withDestinationPath: "/etc")
        FileManager.default.createFile(atPath: "\(d)/file", contents: Data())
        return d
    }()

    @Test func pathsStayInside() {
        #expect(Store.beneath(root, "a/b/c") == "\(root)/a/b/c")
        #expect(Store.beneath(root, "./a/./b") == "\(root)/a/b")
    }

    @Test func nothingLeaves() {
        #expect(Store.beneath(root, "../x") == nil)
        #expect(Store.beneath(root, "a/../../x") == nil)
        #expect(Store.beneath(root, "/etc/passwd") == nil)
    }

    @Test func noSymlinkOrFileOnTheWay() {
        #expect(Store.beneath(root, "link/passwd") == nil)  // a lower layer's symlink must not carry a deletion out
        #expect(Store.beneath(root, "file/x") == nil)
        #expect(Store.beneath(root, "link") == "\(root)/link")  // the last component itself may be one
    }
}

@Suite struct RemovalTests {
    // a tree with directories nobody can write or read, a link out of it, and paths that are no directory
    @Test func removesAllAndFollowsNoLink() throws {
        _ = TestEnv.home
        let d = TestEnv.dir("rmrf")
        defer { Store.rmrf(d) }
        let fm = FileManager.default
        try fm.createDirectory(atPath: "\(d)/kept", withIntermediateDirectories: true)
        try "x".write(toFile: "\(d)/kept/file", atomically: true, encoding: .utf8)
        try fm.createDirectory(atPath: "\(d)/tree/closed/below", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: "\(d)/tree/open/a/b", withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: "\(d)/tree/open/out", withDestinationPath: "\(d)/kept")
        try "x".write(toFile: "\(d)/tree/closed/below/file", atomically: true, encoding: .utf8)
        chmod("\(d)/tree/closed/below", 0o555)
        chmod("\(d)/tree/closed", 0)
        try fm.createSymbolicLink(atPath: "\(d)/link", withDestinationPath: "\(d)/kept")
        try fm.createSymbolicLink(atPath: "\(d)/nowhere", withDestinationPath: "\(d)/none")
        try "x".write(toFile: "\(d)/file", atomically: true, encoding: .utf8)
        for p in ["tree", "link", "nowhere", "file", "missing"] {
            Store.rmrf("\(d)/\(p)")
            #expect(!Store.linkExists("\(d)/\(p)"), "\(p)")
        }
        #expect(try fm.contentsOfDirectory(atPath: d) == ["kept"])
        #expect(try String(contentsOfFile: "\(d)/kept/file", encoding: .utf8) == "x")
    }
}

@Suite struct EmptyIndexTests {
    @Test func sharedLower() throws {
        _ = TestEnv.home
        let path = TestEnv.dir("index") + "/empty"
        DispatchQueue.concurrentPerform(iterations: 16) { _ in
            do {
                try Layers.emptyIndex(at: path)
                #expect(Layers.has(lower: path, "/"))
            } catch { Issue.record(error) }
        }
        try Data([0]).write(to: URL(fileURLWithPath: path))
        try Layers.emptyIndex(at: path)
        #expect(Layers.has(lower: path, "/"))
        let lower = try Store.effectiveLower(nil)
        Store.sweepLayers()
        #expect(!Store.isID((lower as NSString).lastPathComponent))
        #expect(Layers.chainOK(lower) && Layers.blobs(lower).isEmpty)
        let upper = TestEnv.dir("upper")
        try #require(Layers.createStore(upper, dev: false))
        let stage = try Layers.Stage(lower: lower, upper: upper)
        #expect(stage.isEmpty && stage.mode("/") == 0o40755)
        #expect(stage.mkdir("/first", mode: 0o755) == 0)
        try Store.withLayersLock(exclusive: false) {
            let w = try Layers.commit(parent: nil, upper: upper, chains: "\(Store.home)/chains")
            #expect(w.chain == w.diff)
            let chain = "\(Store.home)/chains/\(w.chain)"
            #expect(try Store.effectiveLower(chain) == chain)
            #expect(Layers.blobs(chain) == [w.diff])
        }
    }
}

@Suite(.serialized) struct ContainerDevTests {
    init() { _ = TestEnv.home }

    // a new container's root: a name store whose /dev, /dev/shm, /dev/mqueue and /dev/pts have Docker's modes
    @Test func devInANewRoot() throws {
        let image = "\(Store.home)/i/\(TestEnv.image("unit/devmodes:1"))"
        let (id, root) = try Store.createContainer(image: image, id: nil)
        defer { Store.removeContainer(id) }
        #expect(root == Store.storeRoot(id) && Layers.isStore(root))
        let lower = "\(Store.home)/chains/\(try String(contentsOfFile: "\(image)/chain", encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines))"
        for (d, m) in [("/dev", 0o40755), ("/dev/shm", 0o41777), ("/dev/mqueue", 0o41777), ("/dev/pts", 0o40755)] {
            #expect(Layers.stat(lower: lower, upper: root, d)?.mode == UInt32(m), "\(d)")
        }
    }

    @Test func layerlessRoot() throws {
        let dir = try TestEnv.layerless("unit/bare:1")
        let (id, root) = try Store.createContainer(image: dir, id: nil)
        defer { Store.removeContainer(id) }
        let lower = try String(contentsOfFile: "\(Store.containerDir(id))/lower", encoding: .utf8).trimmingCharacters(in: .newlines)
        #expect(lower == (try Store.effectiveLower(nil)))
        #expect(Store.lower(ofImage: dir) == nil && Store.diffIDs(ofImage: dir).isEmpty)
        #expect(Store.rootfs(id) == root && Layers.isStore(root))
        #expect(Layers.stat(lower: lower, upper: root, "/dev/shm")?.mode == 0o41777)
        #expect(!Store.exists("\(Store.containerDir(id))/rootfs"))
    }

    @Test func plainRoot() throws {
        let id = String(UUID().uuidString.prefix(12))
        defer { Store.removeContainer(id) }
        let dir = Store.containerDir(id)
        Store.mkdirs("\(dir)/rootfs")
        try "\n".write(toFile: "\(dir)/lower", atomically: true, encoding: .utf8)
        try "old".write(toFile: "\(dir)/rootfs/entry", atomically: true, encoding: .utf8)
        #expect(Run.rootFile(Store.rootfs(id), lower: nil, "/entry") == "old")
        #expect(!Store.exists(Store.storeRoot(id)))
    }

    // the older layout's /dev and /dev/pts made 0755 once (a marker beside the root says so), a guest's later 0700 kept
    @Test func devModesOnceNotAtEachStart() throws {
        let cdir = "\(Store.home)/tmp/devmodes-\(getpid())"
        let root = "\(cdir)/rootfs"
        defer { Store.rmrf(cdir) }
        Store.mkdirs("\(root)/dev/pts")
        chmod("\(root)/dev", 0o700)
        chmod("\(root)/dev/pts", 0o700)
        func mode(_ d: String) -> mode_t {
            var st = stat()
            return lstat("\(root)\(d)", &st) == 0 ? st.st_mode & 0o7777 : 0
        }
        Store.devModesOnce(root)
        #expect(mode("/dev") == 0o755 && mode("/dev/pts") == 0o755)
        chmod("\(root)/dev", 0o700)
        Store.devModesOnce(root)
        #expect(mode("/dev") == 0o700)  // (the guest's)
    }
}

@Suite(.serialized) struct InitBinaryTests {
    init() { _ = TestEnv.home }

    @Test func runnerBesideDockless() throws {
        let staged = "\(Store.home)/staged"
        Store.mkdirs(staged)
        defer {
            try? FileManager.default.removeItem(atPath: staged)
        }
        #expect(Store.runner(beside: "\(staged)/dockless", "docker-init") == nil)
        FileManager.default.createFile(atPath: "\(staged)/docker-init", contents: Data(), attributes: [.posixPermissions: 0o755])
        #expect(Store.runner(beside: "\(staged)/dockless", "docker-init") == "\(staged)/docker-init")
    }
}

// the store is refused off APFS (its clones never fall back to copies)
@Suite struct APFSTests {
    @Test func theStoresVolumeIsAPFS() {
        #expect(Store.onAPFS(NSTemporaryDirectory()))
        #expect(!Store.onAPFS("/dev"))  // devfs
        #expect(!Store.onAPFS("/nonexistent-\(getpid())"))
    }
}

// what Time Machine leaves out (re-creatable, whole) and what it keeps (volumes, records), as Time Machine
// itself answers
@Suite(.serialized) struct BackupExclusionTests {
    init() { _ = TestEnv.home }

    // Time Machine's answer for path, or none after 30 s: the call goes to backupd, which a test's time limit
    // cannot cut short, so it waits on a thread of its own (left there if backupd never answers)
    static func excluded(_ path: String) -> Bool? {
        final class Box: @unchecked Sendable { var excluded = false }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            box.excluded = Store.isExcludedFromBackup(path)
            done.signal()
        }
        return done.wait(timeout: .now() + 30) == .success ? box.excluded : nil
    }

    @Test func rebuildablePartsAreExcluded() {
        for d in Store.rebuildable { #expect(Self.excluded("\(Store.home)/\(d)") == true, "\(d)") }
        #expect(Self.excluded(Store.home) == false)  // the store's top, records and logs: backed up
    }

    // a container's root, whole, from when it is made; its record beside it is backed up
    @Test func aContainersRootIsExcluded() throws {
        let layered = "\(Store.home)/i/\(TestEnv.image("unit/backup:1"))"
        for image in [layered, try TestEnv.layerless("unit/backup:bare")] {
            let (id, root) = try Store.createContainer(image: image, id: nil)
            defer { Store.removeContainer(id) }
            #expect(Self.excluded(root) == true)
            #expect(Self.excluded(Store.containerDir(id)) == false)
        }
    }

    // excluded once, when made: at a later start the parts already there are left as they are (an exclusion
    // taken away stays away; nothing asked of Time Machine)
    @Test func aStartLeavesWhatIsThere() throws {
        let root = "\(Store.home)/store.noindex/c"
        var url = URL(fileURLWithPath: root)
        var v = URLResourceValues()
        v.isExcludedFromBackup = false
        try url.setResourceValues(v)
        defer { Store.excludeFromBackup(root) }
        Store.keepOut(Store.home)
        #expect(Self.excluded(root) == false)
    }

    // volumes are user data: backed up unless the user excludes them (and dockless leaves that be)
    @Test func volumesAreBackedUp() throws {
        let root = TestEnv.dir("root")
        try #require(Layers.createStore(root))
        let host = try Run.volumeSource("unit-backup-vol", guest: "/data", rootfs: root, startwd: "/")
        defer { Store.rmrf(host) }
        #expect(Self.excluded(host) == false)
        #expect(Self.excluded("\(Store.home)/store.noindex/v") == false)
        Store.excludeFromBackup(host)  // (as `tmutil addexclusion` does)
        Store.keepOut(Store.home)
        #expect(Self.excluded(host) == true)
    }
}

@Suite struct RootResourceTests {
    @Test func liveGenerations() throws {
        let file = TestEnv.home + "/" + UUID().uuidString
        let fd = open(file, O_CREAT | O_RDWR, 0o600)
        try #require(fd >= 0)
        defer { close(fd) }
        unlink(file)
        #expect(root_touch_fd(fd, 1) == -1)
        try #require(ftruncate(fd, 4096) == 0)
        let page = try #require(mmap(nil, 4096, PROT_READ, MAP_SHARED, fd, 0))
        try #require(page != MAP_FAILED)
        defer { munmap(page, 4096) }
        let g = page.assumingMemoryBound(to: UInt32.self)
        #expect(root_touch_fd(fd, 1) == 0)
        #expect(g[0] == 1 && g[1] == 1)
        #expect(root_touch_fd(fd, 0) == 0)
        #expect(g[0] == 2 && g[1] == 1)
    }

    @Test func sharedNames() {
        let root = Store.realRoot("/tmp/dockless")
        for (i, prefix) in ["dkl", "dklo", "dkle"].enumerated() {
            var name = [CChar](repeating: 0, count: 40)
            dkl_test_root_name(root, Int32(i), &name)
            #expect(String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) == "/\(prefix).12a79014c7bc5578")
        }
    }

    @Test(.enabled(if: dkl_sandboxed() == 0, "Needs POSIX shared memory"))
    func disposal() throws {
        let id = UUID().uuidString
        let stage = "\(TestEnv.home)/store.noindex/b/\(id)"
        let volume = "\(Store.home)/store.noindex/v/\(id)"
        let roots = [stage, volume, Store.storeRoot(id), Store.storeRoot(id) + ".tmp"]
        defer { for root in roots { Store.removeRoot(root) } }
        for root in roots {
            Store.mkdirs(root)
            for kind: Int32 in 0...2 {
                let fd = dkl_test_root_open(root, kind, 1)
                try #require(fd >= 0, "shm_open errno \(errno)")
                close(fd)
            }
        }
        var st = Build.Stage(root: stage)
        try Build.Builder.resetRoot(&st)
        API.lock.lock()
        API.removeVolume(id)
        API.lock.unlock()
        Store.removeContainer(id)
        for root in roots {
            for kind: Int32 in 0...2 {
                let fd = dkl_test_root_open(root, kind, 0)
                #expect(fd == -1 && errno == ENOENT)
                if fd >= 0 { close(fd) }
            }
        }
    }
}
