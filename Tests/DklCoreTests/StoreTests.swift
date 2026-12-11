// The store's pure parts: image references, digests, and paths kept inside a root.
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

@Suite(.serialized) struct ContainerDevTests {
    init() { _ = TestEnv.home }

    // /dev and /dev/pts made 0755; a container from before has them so once, a guest's later 0700 kept
    @Test func devModesOnceNotAtEachStart() throws {
        let image = "\(Store.home)/i/\(TestEnv.image("unit/devmodes:1"))"
        let (id, root) = try Store.createContainer(image: image, id: nil)
        defer { Store.removeContainer(id) }
        func mode(_ d: String) -> mode_t {
            var st = stat()
            return lstat("\(root)\(d)", &st) == 0 ? st.st_mode & 0o7777 : 0
        }
        #expect(mode("/dev") == 0o755 && mode("/dev/pts") == 0o755)
        chmod("\(root)/dev", 0o700)
        Store.devModesOnce(root)
        #expect(mode("/dev") == 0o700)  // (the guest's)
        unlink("\(Store.containerDir(id))/dev-modes")  // (one made before the marker)
        Store.devModesOnce(root)
        #expect(mode("/dev") == 0o755)
        chmod("\(root)/dev", 0o700)
        Store.devModesOnce(root)
        #expect(mode("/dev") == 0o700)
    }
}

@Suite(.serialized) struct Amd64RunnerTests {
    init() { _ = TestEnv.home }

    // the x86-64 runner is the one beside dockless (the cask's staged directory, bin/), never the store's
    @Test func runnerBesideDockless() throws {
        let fex = "\(Store.home)/fex"
        let staged = "\(Store.home)/staged"
        Store.mkdirs(fex)
        Store.mkdirs(staged)
        defer {
            try? FileManager.default.removeItem(atPath: fex)
            try? FileManager.default.removeItem(atPath: staged)
        }
        FileManager.default.createFile(atPath: "\(fex)/dkl-amd64", contents: Data(), attributes: [.posixPermissions: 0o755])
        #expect(Store.runner(beside: "\(staged)/dockless") == nil)
        FileManager.default.createFile(atPath: "\(staged)/dkl-amd64", contents: Data(), attributes: [.posixPermissions: 0o755])
        #expect(Store.runner(beside: "\(staged)/dockless") == "\(staged)/dkl-amd64")
        // docker-init (--init's) found the same way, by its own name
        #expect(Store.runner(beside: "\(staged)/dockless", "docker-init") == nil)
        FileManager.default.createFile(atPath: "\(staged)/docker-init", contents: Data(), attributes: [.posixPermissions: 0o755])
        #expect(Store.runner(beside: "\(staged)/dockless", "docker-init") == "\(staged)/docker-init")
    }
}
