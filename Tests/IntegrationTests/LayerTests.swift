// A container over an image of layers (dockless run --lower CHAIN ROOT): the Alpine root as one layer, read
// in as a pulled one is (sys/index.c), from its clone made before any test ran (Fixture.pristine: the other
// suites' tests write in the root meanwhile). What the guest sees, reads and writes, is what it sees on the
// root unpacked; the container's own directory holds only what it changed.
import CDockless
import CryptoKit
import Foundation
import Testing

@Suite(.serialized) struct LayerTests {
    typealias F = Fixture

    // the Alpine root as a layer's tar, read in once per test process: its chain's table
    static let chain: Result<String, Error> = {
        do {
            try F.ready.get()
            let store = "\(F.data)/layers-store"
            try? FileManager.default.removeItem(atPath: store)
            try FileManager.default.createDirectory(atPath: "\(store)/chains", withIntermediateDirectories: true)
            let tar = "\(store)/rootfs.tar"
            // (owned by root, as an image's files are; the root's own attributes are dockless's, not the layer's)
            try F.check(
                F.run("/usr/bin/tar", ["--format", "pax", "--no-mac-metadata", "--no-xattrs", "--uid", "0", "--gid", "0", "-cf", tar, "-C", F.pristine, "."]),
                "making the layer")
            let diff = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: tar))).map { String(format: "%02x", $0) }.joined()
            var err = [CChar](repeating: 0, count: 512)
            let out = "\(store)/chains/\(diff)"
            guard dkl_layer_import(nil, tar, diff, out, &err, err.count) == 0 else {
                throw F.Failure(String(decoding: err.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
            }
            // and one more layer: a file of the image's own under /dev (the engine's devices stay its own)
            let extra = "\(store)/extra"
            try FileManager.default.createDirectory(atPath: "\(extra)/dev", withIntermediateDirectories: true)
            try "from the image\n".write(toFile: "\(extra)/dev/fromimage", atomically: false, encoding: .utf8)
            try F.check(
                F.run("/usr/bin/tar", ["--format", "pax", "--no-mac-metadata", "--no-xattrs", "--uid", "0", "--gid", "0", "-cf", "\(extra).tar", "-C", extra, "dev"]),
                "making the second layer")
            let diff2 = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: "\(extra).tar"))).map { String(format: "%02x", $0) }.joined()
            let out2 = "\(store)/chains/\(diff2)-on-\(diff.prefix(8))"
            guard dkl_layer_import(out, "\(extra).tar", diff2, out2, &err, err.count) == 0 else {
                throw F.Failure(String(decoding: err.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
            }
            return .success(out2)
        } catch {
            return .failure(error)
        }
    }()

    // a new, empty directory: a container's own root (store: a name store, sys/store.c, as 0.4's roots are)
    func upper(_ name: String, store: Bool = false) -> String {
        _ = Self.chain  // (first: making the chain makes its store anew)
        let d = "\(F.data)/layers-store/\(name)-\(UUID().uuidString.prefix(8))"
        try? FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        if store {
            var s: OpaquePointer?
            if ns_open(d, 1, &s) == 0 { ns_close(s) }
        }
        return d
    }
    // what a name store holds at path (its root's names, walked), or whether a plain root does
    func has(_ up: String, _ path: String) -> Bool {
        var s: OpaquePointer?
        guard ns_is_store(up) != 0 else { return FileManager.default.fileExists(atPath: up + path) }
        guard ns_open(up, 0, &s) == 0 else { return false }
        defer { ns_close(s) }
        var ino: UInt64 = 1
        for c in path.split(separator: "/") {
            var next: UInt64 = 0
            if ns_lookup(s, ino, String(c), c.utf8.count, &next) != 0 { return false }
            ino = next
        }
        return true
    }
    // a name store's root: the names in it (none: nothing copied up)
    func storeRoot(_ up: String) -> [String] {
        var s: OpaquePointer?
        guard ns_open(up, 0, &s) == 0 else { return ["?"] }
        defer { ns_close(s) }
        var l: UnsafeMutablePointer<ns_dent>?
        var n: Int32 = 0
        guard ns_list(s, 1, 1, &l, &n) == 0 else { return ["?"] }
        defer { free(l) }
        return (0..<Int(n)).map { i in withUnsafeBytes(of: l![i].name) { String(decoding: $0.prefix(Int(l![i].len)), as: UTF8.self) } }
    }
    func layered(_ upper: String, _ argv: [String], options: [String] = []) throws -> Fixture.Output {
        let chain = try Self.chain.get()
        return F.run(F.binary, ["run"] + options + ["--lower", chain, upper] + argv)
    }
    func contents(_ dir: String) -> [String] {
        (FileManager.default.enumerator(atPath: dir)?.allObjects as? [String] ?? []).sorted()
    }

    static let reads = """
        for p in / /bin/sh /lib/ld-musl-aarch64.so.1 /usr/bin/../bin/env /etc/../etc/os-release /bin/sh/x /nope /usr//lib/ /etc/hosts /dev/null; do
          stat -c "%n %F" $p 2>&1; stat -L -c "%n %F %a" $p 2>&1
        done
        cat /etc/os-release | head -2; ls /bin | head -3; ls /; readlink /bin/sh
        cd /usr/lib && pwd && ls | head -3; cd ..; ls -d lib/../bin
        md5sum /bin/busybox /etc/apk/world; find /etc/apk | sort | head; find / -xdev -path /tmp -prune -o -path /dev -prune -o -print | wc -l
        cat /usr/share/apk/keys/aarch64/*.pub | md5sum; readlink /proc/self/exe; md5sum /proc/self/exe | cut -c1-32
        echo notdir-$(cat /etc/os-release/../os-release 2>&1 | grep -c 'Not a directory')-$(cat /etc/os-release/. 2>&1 | grep -c 'Not a directory')
        """
    static let writes = """
        set -e
        echo hello >> /etc/motd; tail -1 /etc/motd
        echo new > /etc/newfile; ls /etc | wc -l
        rm /etc/os-release; test -e /etc/os-release || echo os-release-gone; ls /etc | wc -l
        rm -rf /etc/apk; test -d /etc/apk || echo apk-gone; mkdir /etc/apk; ls -A /etc/apk | wc -l
        echo x > /etc/apk/fresh; ls /etc/apk
        mv /usr/share/apk /tmp/apkmoved; ls /tmp/apkmoved; test -e /usr/share/apk || echo share-apk-gone
        mv /etc/newfile /etc/renamed; cat /etc/renamed
        ln -s /etc/renamed /tmp/l; cat /tmp/l
        chmod 600 /etc/passwd; stat -c '%a' /etc/passwd
        touch -d '2001-02-03 04:05:06' /etc/fstab; stat -c '%y' /etc/fstab | cut -c1-19
        mkdir -p /usr/local/x/y; echo deep > /usr/local/x/y/z; cat /usr/local/x/y/z
        cd /var; echo rel > ./rel.txt; cat /var/rel.txt
        rmdir /etc 2>&1 || true
        sed -i 's/ash/ASH/' /etc/shells; grep -c ASH /etc/shells
        """

    // a layer's extended attributes (PAX SCHILY.xattr records, and a Windows layer's MSWINDOWS ones) on the
    // image's files, as getfattr shows them: by path, through a descriptor, from an x86-64 program; NTFS
    // metadata asked for by name only; a POSIX ACL, which nothing enforces, not at all. Kept when the file is
    // copied up into a store
    @Test(arguments: [false, true]) func extendedAttributes(store: Bool) throws {
        let base = try Self.chain.get()
        let dir = "\(F.data)/layers-store/xattr-\(UUID().uuidString.prefix(8))"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        // (a tar written here: the Mac's tar writes neither a Linux name's record alone nor a Windows one)
        func header(_ name: String, _ type: Character, _ size: Int) -> Data {
            var h = [UInt8](repeating: 0, count: 512)
            func put(_ s: String, _ at: Int) { for (i, b) in s.utf8.enumerated() { h[at + i] = b } }
            put(name, 0)
            put(type == "5" ? "0000755" : "0000644", 100)
            put("0000000", 108)
            put("0000000", 116)
            put(String(format: "%011o", size), 124)
            put("00000000000", 136)
            h[156] = type.asciiValue!
            put("ustar", 257)
            put("00", 263)
            for i in 148..<156 { h[i] = 32 }
            put(String(format: "%06o", h.reduce(0) { $0 + Int($1) }), 148)
            h[154] = 0
            return Data(h)
        }
        func entry(_ name: String, _ type: Character, _ body: Data) -> Data { header(name, type, body.count) + body + Data(count: (512 - body.count % 512) % 512) }
        func pax(_ records: [(String, Data)]) -> Data {
            var out = Data()
            for (k, v) in records {
                let body = 1 + k.utf8.count + 1 + v.count + 1
                var len = body + 1
                while String(len).count + body > len { len += 1 }
                out += Data("\(len) \(k)=".utf8) + v + Data("\n".utf8)
            }
            return entry("PaxHeader", "x", out)
        }
        var tar = pax([("SCHILY.xattr.user.dir", Data("d".utf8))]) + entry("srv/xa/", "5", Data())
        tar += pax([
            ("SCHILY.xattr.user.greeting", Data("hello world".utf8)), ("SCHILY.xattr.user.bin", Data([0x61, 0, 0x62])), ("MSWINDOWS.fileattr", Data("32".utf8)),
            ("SCHILY.xattr.system.posix_acl_access", Data([2, 0, 0, 0, 1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff])),
        ])
        tar += entry("srv/xa/file", "0", Data("contents\n".utf8)) + entry("srv/xa/plain", "0", Data()) + Data(count: 1024)
        let blob = "\(dir)/xattr.tar"
        try tar.write(to: URL(fileURLWithPath: blob))
        let diff = SHA256.hash(data: tar).map { String(format: "%02x", $0) }.joined()
        var err = [CChar](repeating: 0, count: 512)
        let chain = "\(F.data)/layers-store/chains/\(diff)-on-\(base.suffix(8))"  // (beside the base's: its layers' data is in layers/ there)
        try #require(dkl_layer_import(base, blob, diff, chain, &err, err.count) == 0, "\(String(decoding: err.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))")
        let up = upper("xattr", store: store)
        let script = """
            g=/tmp/dockless-tests/getfattr
            $g /srv/xa/file; $g -f /srv/xa/file; /tmp/dockless-tests/getfattr-x86 /srv/xa/file
            $g -n system.ntfs_attrib /srv/xa/file; $g /srv/xa; $g -h /srv/xa/plain; $g -n user.none /srv/xa/plain 2>&1
            $g -n system.posix_acl_access /srv/xa/file 2>&1
            chmod 600 /srv/xa/file && $g /srv/xa/file
            $g -d /srv/xa/file; $g -p /srv/xa/file 2>&1; $g -u 1000 -f -n user.greeting /srv/xa/file 2>&1
            /tmp/dockless-tests/setfattr set /srv/xa/file user.added yes 2>&1 && $g /srv/xa/file; exit 0
            """
        let r = F.run(F.binary, ["run", "--lower", chain, up, "/bin/sh", "-c", script])
        let file = "# file: /srv/xa/file\nuser.greeting=\"hello world\"\nuser.bin=\"a\\000b\"\n"
        var want = file + file + file + "# file: /srv/xa/file\nsystem.ntfs_attrib=\" \\000\\000\\000\"\n"
        want += "# file: /srv/xa\nuser.dir=\"d\"\n# file: /srv/xa/plain\n# file: /srv/xa/plain\n/srv/xa/plain: user.none: No data available\n"
        want += "# file: /srv/xa/file\n/srv/xa/file: system.posix_acl_access: No data available\n"
        // (copied up: the store keeps them, names in its order; a root without a store has none to keep)
        let copied = store ? "# file: /srv/xa/file\nuser.bin=\"a\\000b\"\nuser.greeting=\"hello world\"\n" : "# file: /srv/xa/file\n"
        want += copied + copied  // (and by /dev/fd/N: the file the descriptor has open)
        // an O_PATH descriptor: EBADF; a user.* value through a descriptor: the caller's permission, as by path
        want += "# file: /srv/xa/file\n/srv/xa/file: Bad file descriptor\n# file: /srv/xa/file\n/srv/xa/file: user.greeting: Permission denied\n"
        // one set beside the image's (copied up with them); a root without a store has no place for it
        want += store ? "# file: /srv/xa/file\nuser.added=\"yes\"\nuser.bin=\"a\\000b\"\nuser.greeting=\"hello world\"\n" : "/srv/xa/file: user.added: Not supported\n"
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr.prefix(300))")
    }

    // setting and removing extended attributes in a store, as Linux's setxattr(2) and removexattr(2) answer
    // (setfattr.c's lines): flags, limits, namespaces and who may set them, by path, link and descriptor; the
    // change's ctime and IN_ATTRIB; the image's file copied up first. Then a bind mount's file, which has none
    // and takes none (EOPNOTSUPP, as Docker Desktop's shares; the Mac file's own never shown), and a read-only
    // mount's (EROFS first)
    @Test func settingExtendedAttributes() throws {
        let up = upper("xset", store: true)
        let r = try layered(up, ["/bin/sh", "-c", "mkdir /tmp/x && /tmp/dockless-tests/setfattr calls /tmp/x /etc/motd"])
        let want = """
            set: 0
            create-there: EEXIST
            replace-none: ENODATA
            replace: 0
            get: "22"
            flags: EINVAL
            empty-name: ERANGE
            name-256: ERANGE
            name-255: 0
            remove-255: 0
            value-65537: E2BIG
            empty-value: 0
            get-empty: ""
            bad-value: EFAULT
            prefix-alone: EINVAL
            no-namespace: EOPNOTSUPP
            acl: EOPNOTSUPP
            system-other: EOPNOTSUPP
            no-file: ENOENT
            link-user: EPERM
            link-trusted: 0
            link-own: "1"
            followed: 0
            target: "1"
            fifo-user: EPERM
            fifo-trusted: 0
            dir: 0
            trusted: 0
            security: 0
            caps-v2: 0
            caps-v3-size: 20
            caps-v3: 0
            caps-v3-root: "\\001\\000\\000\\002\\000 \\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000"
            caps-v3-other: 0
            caps-v3-other-size: 24
            caps-write-fd: 1
            caps-written: ENODATA
            caps-v1: EINVAL
            caps-bad-rev: EINVAL
            ntfs-attrib: 0
            ntfs-get: " \\000\\000\\000"
            ntfs-attrib-size: EINVAL
            ntfs-crtime-size: EINVAL
            ntfs-remove: EPERM
            listed: security.capability
            remove: 0
            remove-again: ENODATA
            remove-acl: ENODATA
            remove-other: EOPNOTSUPP
            lremove: 0
            left: security.other trusted.t user.e user.via
            fset: 0
            fset-create: EEXIST
            fremove: 0
            fset-opath: EBADF
            fremove-opath: EBADF
            fset-badfd: EBADF
            rmdir-fset: 0
            rmdir: 0
            rmdir-fstat: 40750 0
            rmdir-fget: 1
            rmdir-fset-after: 0
            rmdir-fremove: 0
            rmdir-flist: user.e
            ctime-changed: 1
            in-attrib: 1
            image-remove-none: ENODATA
            image-replace-none: ENODATA
            image-not-copied: 1
            image: 0
            image-listed: user.new
            image-contents-kept: 1
            image-fd-get: 1
            image-fd-set: 0
            image-listed-fd: user.fd user.new
            noadmin-trusted: EPERM
            noadmin-trusted-remove: EPERM
            noadmin-trusted-get: ENODATA
            noadmin-security: EPERM
            nosetfcap-caps: EPERM
            nosetfcap-caps-remove: EPERM
            noadmin-listed: security.other user.e user.via
            noadmin-user: 0
            user-not-writable: EACCES
            user-not-writable-remove: EACCES
            user-own: 0
            user-sticky-other: EPERM
            user-sticky-below: 0
            ntfs-other: EPERM
            ntfs-own: 0
            caps-unprivileged: EPERM
            flags-unsearchable: EINVAL
            unsearchable: EACCES

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr.prefix(300))")
        #expect(has(up, "/etc/motd"))  // (copied up)

        let m = upper("xmount")
        let ro = upper("xro")
        FileManager.default.createFile(atPath: m + "/f", contents: nil)
        FileManager.default.createFile(atPath: ro + "/f", contents: nil)
        for (k, v) in [("com.apple.test", "mac"), ("user.mac", "hi")] { #expect(setxattr(m + "/f", k, v, v.utf8.count, 0, 0) == 0) }
        let b = try layered(upper("xm", store: true), ["/tmp/dockless-tests/setfattr", "mount", "/m", "/r"], options: ["-v", "\(m):/m", "-v", "\(ro):/r:ro"])
        let mounted = """
            listed-first: EOPNOTSUPP
            set: EOPNOTSUPP
            create-there: EOPNOTSUPP
            replace-none: EOPNOTSUPP
            get: EOPNOTSUPP
            get-mac: EOPNOTSUPP
            trusted: EOPNOTSUPP
            security: EOPNOTSUPP
            set-mac: EOPNOTSUPP
            dir: EOPNOTSUPP
            fset: EOPNOTSUPP
            fremove: EOPNOTSUPP
            listed: EOPNOTSUPP
            link-list: EOPNOTSUPP
            remove: EOPNOTSUPP
            remove-again: EOPNOTSUPP
            ro-set: EROFS
            ro-remove: EROFS
            ro-fset: EROFS

            """
        #expect(b.status == 0 && b.stdout == mounted, "\(b.stdout) \(b.stderr.prefix(300))")
        #expect(getxattr(m + "/d", "user.d", nil, 0, 0, 0) == -1 && getxattr(m + "/f", "user.m", nil, 0, 0, 0) == -1)  // (nothing reached the Mac's files)
        #expect(getxattr(m + "/f", "com.apple.test", nil, 0, 0, 0) == 3 && getxattr(m + "/f", "user.mac", nil, 0, 0, 0) == 2)
        // the same with a plain root (no layers): its bind mounts found by path too
        for n in ["/d", "/l"] { try? FileManager.default.removeItem(atPath: m + n) }
        let p = F.run(F.binary, ["run", "-v", "\(m):/m", "-v", "\(ro):/r:ro", F.root, "/tmp/dockless-tests/setfattr", "mount", "/m", "/r"])
        #expect(p.status == 0 && p.stdout == mounted, "\(p.stdout) \(p.stderr.prefix(300))")
    }

    // file capabilities at exec, as Linux's commoncap gives them: cap_net_raw+ep lets another user open a raw
    // socket (ping's), effective and AT_SECURE; +p permitted only; one the bounding set lacks, effective, is no
    // exec (EPERM) for root too; no_new_privs keeps them from being raised. A write takes them
    @Test func fileCapabilitiesAtExec() throws {
        let up = upper("fcaps", store: true)
        let script = """
            s=/tmp/dockless-tests/setfattr; cp $s /tmp/r && cp /bin/busybox /tmp/ping
            $s caps /tmp/r 2000 1 && $s caps /tmp/ping 2000 1
            su nobody -s /bin/sh -c "$s raw; /tmp/r raw; /tmp/ping -c1 -W2 127.0.0.1 >/dev/null && echo ping-ok"
            $s caps /tmp/r 2000 0; su nobody -s /bin/sh -c "/tmp/r raw"
            $s caps /tmp/r 200000 1; su nobody -s /bin/sh -c "/tmp/r raw" 2>&1 | sed 's/.*: //'; /tmp/r raw 2>&1 | sed 's/.*: //'
            $s caps /tmp/r 200000 0; su nobody -s /bin/sh -c "/tmp/r raw"
            $s caps /tmp/r 2000 1; su nobody -s /bin/sh -c "$s nnp /tmp/r raw"
            echo >> /tmp/r; su nobody -s /bin/sh -c "/tmp/r raw"
            """
        let r = try layered(up, ["/bin/sh", "-c", script], options: ["--caps", "a80425fb"])
        let want = """
            eff=0 prm=0 secure=0 raw=EPERM
            eff=2000 prm=2000 secure=1 raw=0
            ping-ok
            eff=0 prm=2000 secure=1 raw=EPERM
            Operation not permitted
            Operation not permitted
            eff=0 prm=0 secure=0 raw=EPERM
            eff=0 prm=0 secure=1 raw=EPERM
            eff=0 prm=0 secure=0 raw=EPERM

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr.prefix(300))")
    }

    // reading: what the unpacked root shows, from the image alone; nothing copied into the root for it
    // (a link's own mode and a directory's size left out: Linux's are 0777 and 4096, the unpacked root's the Mac's)
    @Test(arguments: [false, true]) func readsAsUnpacked(store: Bool) throws {
        let up = upper("reads", store: store)
        let unpacked = F.run(F.binary, ["run", F.pristine, "/bin/sh", "-c", Self.reads])
        let r = try layered(up, ["/bin/sh", "-c", Self.reads])
        let a = unpacked.stdout.split(separator: "\n")
        let b = r.stdout.split(separator: "\n")
        #expect(r.status == 0 && a == b, "\(zip(a, b).filter { $0 != $1 }.prefix(5)) \(a.count) \(b.count) \(r.stderr.prefix(300))")
        #expect(a.contains("notdir-1-1"))  // (a file's /.. and /. : ENOTDIR, as Linux's, both ways)
        #expect(store ? storeRoot(up).isEmpty : contents(up).isEmpty)
    }

    @Test(arguments: [false, true]) func readsRunningImageAfterUnlink(store: Bool) throws {
        let up = upper("running-image", store: store)
        let script = """
            set -e
            cp /bin/busybox /tmp/busybox
            /tmp/busybox cmp /proc/$$/exe /tmp/busybox
            /tmp/busybox mv /bin/busybox /bin/original
            /tmp/busybox cmp /proc/$$/exe /tmp/busybox
            /tmp/busybox rm /bin/original
            /tmp/busybox cmp /proc/$$/exe /tmp/busybox
            """
        let result = try layered(up, ["/bin/sh", "-c", script])
        #expect(result.status == 0, "\(result.stderr.prefix(300))")
    }

    // writing: what a copy of the unpacked root shows, run after run; the root holds only the changes
    @Test(arguments: [false, true]) func writesAsUnpacked(store: Bool) throws {
        _ = try Self.chain.get()  // (first: making the chain makes its store anew)
        let clone = "\(F.data)/layers-store/clone-\(UUID().uuidString.prefix(8))"
        try F.check(F.run("/bin/cp", ["-c", "-R", "-p", F.pristine, clone]), "cloning the root")
        defer { try? FileManager.default.removeItem(atPath: clone) }
        let unpacked = F.run(F.binary, ["run", clone, "/bin/sh", "-c", Self.writes])
        let up = upper("writes", store: store)
        let r = try layered(up, ["/bin/sh", "-c", Self.writes])
        #expect(unpacked.status == 0 && r.status == 0 && r.stdout == unpacked.stdout)
        let after = "ls /etc | wc -l; tail -1 /etc/motd; test -e /etc/os-release || echo gone; ls /etc/apk; stat -c %a /etc/passwd"
        #expect(try layered(up, ["/bin/sh", "-c", after]).stdout == F.run(F.binary, ["run", clone, "/bin/sh", "-c", after]).stdout)
        #expect(!has(up, "/bin/busybox") && has(up, "/etc/motd"))
    }

    // reading below directories the container wrote in (root's /usr, /etc, /usr/share/apk): what a copy
    // of the unpacked root shows after the same writes, links through them followed; what is made after
    // a lookup found nothing there is seen, a write to what root has already in between
    static let ownDirs = """
        mkdir -p /usr/share/apk/new; echo x > /usr/x; echo y > /etc/y; rm /usr/share/apk/keys/aarch64/*616ae350*
        mkdir /usr/lib/gone; touch /usr/lib/gone/f; rm -r /usr/lib/gone
        """
    static let ownDirsAfter = """
        test -e /usr/q || echo absent; echo again >> /usr/x; touch /usr/q; test -e /usr/q && echo present
        stat -c %F /usr/lib/gone 2>&1 | tail -c 26; mkdir /usr/lib/gone; ls -A /usr/lib/gone | wc -l
        """
    @Test(arguments: [false, true]) func readsBelowItsOwnDirectories(store: Bool) throws {
        _ = try Self.chain.get()  // (first: making the chain makes its store anew)
        let clone = "\(F.data)/layers-store/clone-\(UUID().uuidString.prefix(8))"
        try F.check(F.run("/bin/cp", ["-c", "-R", "-p", F.pristine, clone]), "cloning the root")
        defer { try? FileManager.default.removeItem(atPath: clone) }
        let up = upper("own", store: store)
        #expect(F.run(F.binary, ["run", clone, "/bin/sh", "-c", Self.ownDirs]).status == 0)
        #expect(try layered(up, ["/bin/sh", "-c", Self.ownDirs]).status == 0)
        for script in [Self.reads, Self.ownDirsAfter] {
            let a = F.run(F.binary, ["run", clone, "/bin/sh", "-c", script]).stdout.split(separator: "\n")
            let r = try layered(up, ["/bin/sh", "-c", script])
            let b = r.stdout.split(separator: "\n")
            #expect(r.status == 0 && a == b, "\(zip(a, b).filter { $0 != $1 }.prefix(5)) \(a.count) \(b.count) \(r.stderr.prefix(300))")
        }
    }

    // out of a mount to the image's directories: "..", from the mount and below it, and links in the mount,
    // absolute and relative, come to the container's /, with all the image has in it (".." out of a mount
    // many times over is no link followed; a link out of the mount and back into it, again and again, is
    // ELOOP); ".." after a file is ENOTDIR; rmdir of a link with a trailing slash is ENOTDIR, its target
    // left as it is, and rename of one ENOTDIR too, though stat follows it; ".." from a directory mounted
    // twice goes to the parent of the place walked, and of the place the working directory is in
    // access asks as the real ids, faccessat2's AT_EACCESS as the effective (fs) ones, of the image's files (whose
    // owners and modes dockless has): root with only its effective uid another's (eaccess.c)
    @Test(arguments: [false, true]) func accessAsTheRealIds(store: Bool) throws {
        #expect(try layered(upper("eaccess", store: store), ["/tmp/dockless-tests/eaccess"]).stdout == "access=0 eaccess=-13 x=-13 other=0 back=0\n")
    }

    // a program in a directory mounted twice, run from each place: its /proc/self/exe that place's
    static let execTwice = "mkdir /m/bb; cp /bin/busybox /m/bb/readlink; /tmp/n/bb/readlink /proc/self/exe; /m/bb/readlink /proc/self/exe; rm -r /m/bb"

    // mounts inside mounts, and their places kept (as ContainerTests3.mountsInsideMounts, with the layers: none
    // of the places inside a mount made in root)
    @Test(arguments: [false, true]) func mountsInsideMounts(store: Bool) throws {
        let dir = try ContainerTests3.nestedSources()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let up = upper("nest", store: store)
        let r = try layered(up, ["/bin/sh", "-c", ContainerTests3.nested], options: ContainerTests3.nestedMounts(dir))
        #expect(F.words(r.stdout) == ContainerTests3.nestedWant, "\(r.stdout) \(r.stderr.prefix(300))")
        #expect(ContainerTests3.nestedLeft(dir))
        #expect(has(up, "/nest") && !has(up, "/nest/in") && !has(up, "/nest/new"))
    }

    // a volume (a name store) inside a bind mount, and a bind mount inside a volume: each the innermost one's at
    // its place (the volume's place made in the bind's source), and kept there (EBUSY)
    @Test func volumesInsideMounts() throws {
        let dir = try ContainerTests3.nestedSources()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let vol = upper("nestvol", store: true)
        let vol2 = upper("nestvol2", store: true)
        let r = try layered(
            upper("nestv", store: true),
            [
                "/bin/sh", "-c",
                """
                echo v > /app/node_modules/v; cat /app/node_modules/v; ls /app; cd /app/node_modules && cat ../src/s; cd /
                cat /data/sub/f; echo d > /data/d; ls /data; cd /data/sub && ls ../; cd /
                rmdir /app/node_modules 2>&1 | grep -c busy; mv /data/sub /data/sub2 2>&1 | grep -c busy; rmdir /data 2>&1 | grep -c busy
                """,
            ], options: ["-v", "\(vol2):/data", "-v", "\(dir)/sub:/data/sub", "-v", "\(vol):/app/node_modules", "-v", "\(dir)/proj:/app"])
        #expect(F.words(r.stdout) == "v node_modules src src sub d sub d sub 1 1 1", "\(r.stdout) \(r.stderr.prefix(300))")
        let fm = FileManager.default
        #expect(fm.fileExists(atPath: "\(dir)/proj/node_modules") && (try? fm.contentsOfDirectory(atPath: "\(dir)/proj/node_modules")) == [])
        #expect(has(vol, "/v") && has(vol2, "/sub") && fm.fileExists(atPath: "\(dir)/sub/f"))
        // a mount on a volume's own link: at its target, which the volume has
        let l = try layered(upper("nestl", store: true), ["/bin/sh", "-c", "mkdir /data/real; ln -s real /data/link"], options: ["-v", "\(vol2):/data"])
        let m = try layered(upper("nestl", store: true), ["/bin/cat", "/data/link/f", "/data/real/f"], options: ["-v", "\(dir)/sub:/data/link", "-v", "\(vol2):/data"])
        #expect(l.status == 0 && m.stdout == "sub\nsub\n", "\(l.stderr.prefix(200)) \(m.stderr.prefix(300))")
    }

    @Test func outOfAMount() throws {
        let vol = upper("vol")
        let r = try layered(
            upper("out"),
            [
                "/bin/sh", "-c",
                """
                cd /m && ln -s /etc/os-release abs && ln -s ../etc/os-release rel && mkdir d && ls | wc -l
                test "$(ls -a ..)" = "$(ls -a /)" && echo same-root
                for p in ../etc/os-release abs rel d/../../etc/os-release; do head -1 $p | cut -c1-4; done
                cd d && ls -d ../../bin && cat ../../etc/alpine-release >/dev/null && cd ../.. && pwd
                p=; for i in $(seq 45); do p=$p/m/..; done; test -d $p/bin && echo no-loop
                ln -s ../m/loop /m/loop; cat /m/loop 2>&1 | grep -q 'link loop' && echo loop-refused
                echo x > /m/f; cat /m/f/../../etc/alpine-release 2>&1 | grep -q 'Not a directory' && echo notdir
                /tmp/dockless-tests/trailslash /m
                test -e /tmp/n/../n && echo own-parent
                cd /tmp/n && test -e ../n && /bin/pwd && cd /m && test -e ../m && /bin/pwd
                mkdir /tmp/bd && cp /bin/busybox /tmp/bd/ && cd /tmp/n && ../bd/busybox sh -c 'readlink /proc/$$/exe; :' && cd /
                /tmp/dockless-tests/dirplace /tmp/n ../n ../bd/busybox /m
                mkdir /m/sd; ln -s ../m/sd /m/sl; stat -c %F /m/sl/; mv /m/sl/ /m/x 2>&1 | grep -c 'Not a directory'
                \(Self.execTwice)
                """,
            ], options: ["-v", "\(vol):/m", "-v", "\(vol):/tmp/n"])
        let want =
            "3 same-root NAME NAME NAME NAME ../../bin / no-loop loop-refused notdir rmdir Not a directory target-kept mkdir File exists open Is a directory none-made open-missing No such file or directory"
            + " open-file Is a directory open-loop Is a directory open-below-file Not a directory rename-file Not a directory rename-dir done own-parent"
            + " /tmp/n /m /tmp/bd/busybox /tmp/n found found /tmp/n /m found /tmp/n /m empty-ENOENT flags-own append-opened append-set async-ENOTTY file-async-ENOTTY /m /m /m /tmp/n after-dropped /tmp/n /tmp/n /tmp/bd/busybox directory 1 /tmp/n/bb/readlink /m/bb/readlink"
        #expect(r.status == 0 && F.words(r.stdout) == want, "\(r.stdout) \(r.stderr.prefix(300))")
        // without the layers too (the place the lookup reached, not the layers' walk), on a copy of the root: a
        // mount's place made in the shared one would go into the layers later tests make of it
        let clone = "\(F.data)/layers-store/clone-\(UUID().uuidString.prefix(8))"
        try F.check(F.run("/bin/cp", ["-c", "-R", "-p", F.pristine, clone]), "cloning the root")
        defer { try? FileManager.default.removeItem(atPath: clone) }
        let plain = upper("vol3")
        let u = F.run(F.binary, ["run", "-v", "\(plain):/m", "-v", "\(plain):/tmp/n", clone, "/bin/sh", "-c", Self.execTwice])
        #expect(F.words(u.stdout) == "/tmp/n/bb/readlink /m/bb/readlink", "\(u.stdout) \(u.stderr.prefix(300))")
    }

    // a directory mounted twice without the layers (an unpacked root): "..", getcwd, a directory's descriptor and
    // one received for it by SCM_RIGHTS, an execveat from it, of the place they were had through
    @Test func mountedTwiceUnpacked() throws {
        _ = try Self.chain.get()  // (first: making the chain makes its store anew)
        let clone = "\(F.data)/layers-store/clone-\(UUID().uuidString.prefix(8))"
        try F.check(F.run("/bin/cp", ["-c", "-R", "-p", F.pristine, clone]), "cloning the root")
        defer { try? FileManager.default.removeItem(atPath: clone) }
        let vol = upper("vol2")
        let r = F.run(
            F.binary,
            [
                "run", "-v", "\(vol):/m", "-v", "\(vol):/tmp/n", clone, "/bin/sh", "-c",
                """
                mkdir -p /tmp/bd /tmp/n/sub/child && cp /bin/busybox /tmp/bd/ && ln -s sub/child /tmp/n/link
                cd -P /tmp/n/link/.. && /bin/pwd && test -d child && echo in-sub
                cd /tmp/n && test -e ../n && /bin/pwd && /tmp/dockless-tests/dirplace /tmp/n ../n ../bd/busybox /m
                """,
            ])
        let want =
            "/tmp/n/sub in-sub /tmp/n /tmp/n found found /tmp/n /m found /tmp/n /m empty-ENOENT flags-own"
            + " append-opened append-set async-ENOTTY file-async-ENOTTY /m /m /m /tmp/n after-dropped /tmp/n /tmp/n /tmp/bd/busybox"
        #expect(F.words(r.stdout) == want, "\(r.stdout) \(r.stderr.prefix(300))")
    }

    // a directory mounted four times: descriptors of the fourth's and the first's, passed by SCM_RIGHTS, are
    // of those places still (the open file's mark, read by the receiver)
    @Test func mountedFourTimes() throws {
        _ = try Self.chain.get()  // (first: making the chain makes its store anew)
        let clone = "\(F.data)/layers-store/clone-\(UUID().uuidString.prefix(8))"
        try F.check(F.run("/bin/cp", ["-c", "-R", "-p", F.pristine, clone]), "cloning the root")
        defer { try? FileManager.default.removeItem(atPath: clone) }
        let vol = upper("vol4")
        let r = F.run(
            F.binary,
            [
                "run", "-v", "\(vol):/m", "-v", "\(vol):/tmp/n", "-v", "\(vol):/a3", "-v", "\(vol):/a4", clone, "/bin/sh", "-c",
                "mkdir -p /bd && cp /bin/busybox /bd/ && /tmp/dockless-tests/dirplace /a4 ../a4 ../bd/busybox /m",
            ])
        let want =
            "/a4 found found /a4 /m found /a4 /m empty-ENOENT flags-own"
            + " append-opened append-set async-ENOTTY file-async-ENOTTY /m /m /m /a4 after-dropped /a4 /a4 /bd/busybox"
        #expect(F.words(r.stdout) == want, "\(r.stdout) \(r.stderr.prefix(300))")
    }

    // locks between processes on an image's file; a rename into a mount (EXDEV: copied and removed, the
    // image's file stays gone); a link to /proc in the image followed; a file open to read sees a write
    // through another open, which copied it up, but not a file put in its place; a rename that fails
    // keeps what it would have moved as it was
    @Test(arguments: [false, true]) func locksMountsAndProcLinks(store: Bool) throws {
        let up = upper("misc", store: store)
        let m = upper("mount")
        let r = try layered(
            up,
            [
                "/bin/sh", "-c",
                """
                flock -x /etc/os-release sleep 2 & sleep 0.5
                flock -n -x /etc/os-release true && echo got-it || echo locked-out
                wait
                mv /etc/alpine-release /m/ && cat /m/alpine-release >/dev/null && (test -e /etc/alpine-release || echo moved)
                head -c 6 /etc/mtab; echo
                exec 3</etc/motd; echo added >> /etc/motd; tail -1 <&3
                exec 4</etc/issue; echo replaced > /tmp/n; mv /tmp/n /etc/issue; head -c 7 <&4; echo
                rm /etc/apk/world; mv /etc/apk /etc/apk/keys/x 2>/dev/null; test -e /etc/apk/world || echo still-gone
                rm -rf /etc/apk/keys; mv /etc/apk /etc/apk/keys 2>/dev/null; test -e /etc/apk/keys || echo keys-gone
                rm -rf /usr/share/apk/keys/*; mv /usr/share/apk /usr/share/apk/keys 2>/dev/null; echo "keys-left=$(ls -A /usr/share/apk/keys | wc -l)"
                cat /dev/fromimage; ls /dev | grep -c fromimage; echo x > /dev/null && echo null-ok
                """,
            ], options: ["-v", "\(m):/m"])
        // (/proc/mounts: dockless's says overlay)
        #expect(F.words(r.stdout) == "locked-out moved overla added Welcome still-gone keys-gone keys-left=0 from the image 1 null-ok")
        // an image's directory and file open, each replaced by a rename: the directory's descriptor a deleted
        // one's (nothing below it, renamed on or not), the file's reading what it had
        #expect(
            try layered(upper("repl", store: store), ["/tmp/dockless-tests/replaced", "/srv", "/etc/issue", "/srv2", "/mnt", "/mnt2", "/etc/motd"]).stdout
                == "nothing-below\n/srv (deleted)\nnothing-below\nfile-kept\n/etc/issue (deleted)\nremoved-stays\ncopy-read no-link\n")
        // an image's directory and a file in it open, the directory renamed: a lookup from its descriptor finds
        // what is below it, and /proc/self/fd says where both are now
        #expect(
            try layered(upper("rendir", store: store), ["/tmp/dockless-tests/renamedir", "/etc/apk", "world", "/etc/apk2"]).stdout
                == "found\nread\n/etc/apk2\n/etc/apk2/world\n")
        // paths relative to the working directory, an image's directory: chdir, statfs, a program run (and the
        // unpacked root's, for the program's /proc/self/exe, its .. gone as d_path has it)
        #expect(try layered(upper("rel", store: store), ["/tmp/dockless-tests/relpaths"]).stdout == "/usr/lib\n/bin/busybox\n")
        #expect(F.run(F.binary, ["run", F.root, "/tmp/dockless-tests/relpaths"]).stdout == "/usr/lib\n/bin/busybox\n")
        // execveat: a link in the image is still a link to AT_SYMLINK_NOFOLLOW; AT_EMPTY_PATH runs the
        // image's file opened; names below an image's directory's descriptor (unpacked, the same)
        let execat =
            "nofollow ELOOP\nfollow ran\nemptypath ran\nscript cloexec ENOENT\nscript open ran\nimage script ran\ndir script ran\ndir script cloexec ENOENT\n"
            + "dir program cloexec ran\nfile as dir ENOTDIR\nheld dir ran\nheld dir below ran\nheld dir link ran\nheld dir nofollow ELOOP\nheld dir missing ENOENT\nwritable ETXTBSY\nbelow root ok\nroot program ran\nexe by fd /bin/busybox\nexe below dir /bin/busybox\nnullpath EFAULT\nbadargv EFAULT\nbigargv E2BIG\nbelow file ENOTDIR\n"
        #expect(try layered(upper("execat", store: store), ["/tmp/dockless-tests/execat"]).stdout == execat)
        #expect(F.run(F.binary, ["run", F.root, "/tmp/dockless-tests/execat"]).stdout == execat)
        // poll on an image's file opened 100 times (no host fd behind any): all ready at once, as a regular
        // file is; the file asking for nothing, poll waits
        #expect(try layered(upper("poll", store: store), ["/tmp/dockless-tests/pollfile", "/etc/os-release"]).stdout == "100 100 pipe-not\n0 waited\n")
        // an image's file open, opened again by /dev/fd/N (a link to it too) and /proc/self/fd/N: anew (the
        // descriptor's offset not moved), the very file still once another has its path, or none (read
        // only then: no path to write it at); /dev/fd/N a link as Linux has it
        let reopen =
            "exec 3</etc/alpine-release; ln -s /dev/fd/3 /tmp/l; cat /dev/fd/3 /proc/self/fd/3 /tmp/l | wc -l"
            + "; echo new > /tmp/n; mv /tmp/n /etc/alpine-release; grep -c '^3' /dev/fd/3 /proc/self/fd/3; rm /etc/alpine-release; grep -c '^3' /dev/fd/3 /proc/self/fd/3"
            + "; { echo x > /dev/fd/3; } 2>/dev/null || echo refused; read x <&3 && echo read; stat -c %F /dev/fd/3"
        #expect(
            try layered(upper("reopen", store: store), ["/bin/sh", "-c", reopen]).stdout
                == "3\n/dev/fd/3:1\n/proc/self/fd/3:1\n/dev/fd/3:1\n/proc/self/fd/3:1\nrefused\nread\nsymbolic link\n")
        // and copied into root since (another open wrote it): that copy, /dev//fd/N too; replaced, not
        // written through it (ENOENT: the file put in its place untouched); its copy gone and another file
        // put there, not that file (ENOENT); written through it, it still there (or its copy), truncated
        // first as O_TRUNC asks, once what was opened is known to be it
        let rewrite =
            "exec 4</etc/issue; echo appended >> /etc/issue; tail -1 /dev//fd/4; exec 3</etc/alpine-release; echo new > /tmp/n"
            + "; mv /tmp/n /etc/alpine-release; { echo x > /dev/fd/3; } 2>/dev/null || echo refused; { echo x > /proc/self/fd/3; } 2>/dev/null || echo refused"
            + "; cat /etc/alpine-release"
            + "; exec 5</etc/motd; echo more >> /etc/motd; tail -1 <&5; unlink /etc/motd; echo other > /etc/motd; cat /dev/fd/5 2>/dev/null || echo gone"
            + "; cat /proc/self/fd/5 2>/dev/null || echo gone"
            + "; exec 6</etc/shells; chmod 600 /etc/shells; echo w1 > /dev/fd/6; cat /etc/shells; stat -c %a /etc/shells; echo w2 > /dev/fd/4; tail -1 /etc/issue; wc -l < /etc/issue"
            + "; exec 7</etc/profile; chmod 600 /etc/profile; /tmp/dockless-tests/truncro /dev/fd/7; wc -c < /etc/profile"
        #expect(
            try layered(upper("rewrite", store: store), ["/bin/sh", "-c", rewrite]).stdout == "appended\nrefused\nrefused\nnew\nmore\ngone\ngone\nw1\n600\nw2\n1\nro 0\n0\n")
    }

    // a name store's root keeps names as Linux has them (issue #7): names that differ only in case, or in
    // Unicode form (NFC, NFD), apart; 255-byte names; paths past the Mac's 1,024 bytes; as Docker 29 on
    // Linux 6.8 gives it, run for run
    static let names = """
        cd /tmp && touch A a && ls A a | wc -l
        mkdir Dir dir && echo 1 > Dir/f && echo 2 > dir/f && cat Dir/f dir/f
        mv a b && ls | grep -c '^[Aab]$' && test -e A && test ! -e a && echo moved
        touch "$(printf 'caf\\303\\251')" "$(printf 'cafe\\314\\201')" && ls | grep -c '^caf'
        rm "$(printf 'cafe\\314\\201')" && ls | grep -c '^caf'
        n=$(printf '%0255d' 0); touch $n && echo name-255; touch ${n}1 2>&1 | grep -c 'too long'
        p=/tmp/deep; s=$(printf '%060d' 0); for i in $(seq 40); do p=$p/$s; done; mkdir -p $p && echo deep > $p/f && cat $p/f && echo ${#p}
        cd $p && pwd | wc -c && cd / && rm -r /tmp/deep && echo removed
        mkdir /usr/LIB && test -d /usr/lib && ls -d /usr/lib /usr/LIB | wc -l
        """
    @Test func namesAsLinuxKeepsThem() throws {
        let r = try layered(upper("names", store: true), ["/bin/sh", "-c", Self.names])
        #expect(r.status == 0 && F.words(r.stdout) == "2 1 2 2 moved 2 1 name-255 1 deep 2449 2450 removed 2", "\(r.stdout) \(r.stderr.prefix(300))")
    }

    // an image's file of 300 MB (a layer of its own over the chain), read whole by one read and one pread:
    // as on Linux (it failed with EIO, the buffer prefaulted only 64 MB at once)
    @Test func largeReadsOfAnImagesFile() throws {
        let below = try Self.chain.get()
        let store = "\(F.data)/layers-store"
        let dir = "\(store)/big"
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: "\(dir)/srv", withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(atPath: dir)
            try? FileManager.default.removeItem(atPath: "\(dir).tar")
        }
        var words = [UInt64](repeating: 0, count: 300 << 17)  // 300 MB, each word its own index
        for i in words.indices { words[i] = UInt64(i) }
        try words.withUnsafeBytes { try Data($0).write(to: URL(fileURLWithPath: "\(dir)/srv/big")) }
        words = []
        try F.check(
            F.run("/usr/bin/tar", ["--format", "pax", "--no-mac-metadata", "--no-xattrs", "--uid", "0", "--gid", "0", "-cf", "\(dir).tar", "-C", dir, "srv"]),
            "making the layer")
        let diff = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: "\(dir).tar"))).map { String(format: "%02x", $0) }.joined()
        let chain = "\(store)/chains/\(diff)-big"
        var err = [CChar](repeating: 0, count: 512)
        try #require(dkl_layer_import(below, "\(dir).tar", diff, chain, &err, err.count) == 0)
        let r = F.run(F.binary, ["run", "--lower", chain, upper("big"), "/tmp/dockless-tests/bigread", "/srv/big"], timeout: 120)
        #expect(r.stdout == "read 314572800 pread 314572800 ok\n", "\(r.stdout) \(r.stderr.prefix(300))")
    }
}
