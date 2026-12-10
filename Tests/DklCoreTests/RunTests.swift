// What a container's start takes from its root (Run.swift): its user, its working directory, its
// volumes.
import Darwin
import Foundation
import Testing

@testable import DklCore

@Suite(.serialized) struct RunHelperTests {
    init() { _ = TestEnv.home }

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
        // a working directory through a link is refused; one through plain directories is made
        symlink("/tmp", "\(root)/link")
        #expect(throws: (any Error).self) { try Run.workdir(root, "/link/x") }
        #expect(try Run.workdir(root, "/a/./b") == "\(root)/a/b")
        Store.mkdirs("\(root)/data")
        try "image data".write(toFile: "\(root)/data/f", atomically: true, encoding: .utf8)
        let name = "unit-vs-\(UUID().uuidString.prefix(6))"
        let host = try Run.volumeSource(name, guest: "/data", rootfs: root, startwd: "/")
        #expect((try? String(contentsOfFile: "\(host)/f", encoding: .utf8)) == "image data")  // a new volume starts as the image's copy
        #expect(try Run.volumeSource("./rel", guest: "/x", rootfs: root, startwd: "/here") == "/here/./rel")
        #expect(try Run.volumeSource("~/x", guest: "/x", rootfs: root, startwd: "/") == NSHomeDirectory() + "/x")
        #expect(throws: (any Error).self) { try Run.volumeSource("a/b", guest: "/x", rootfs: root, startwd: "/") }
        Store.rmrf(host)
    }
}
