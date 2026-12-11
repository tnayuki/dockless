// Permissions as Linux judges them (sys/perm.c): a guest's fs ids, groups and capabilities against the
// owner and mode the guest sees, before a call reaches the host (where the Mac user may do anything).
import CDockless
import Foundation
import Testing

extension Engine {
    @Suite struct PermissionTests {
        private let rdonly: Int32 = 0
        private let wronly: Int32 = 1
        private let creat: Int32 = 0o100
        private let trunc: Int32 = 0o1000
        private let directory: Int32 = 0o40000

        // a tree as root makes it: files and directories of root's, of uid 1000's and of group 2000's
        private func tree(_ b: Box) {
            func own(_ p: String, _ u: UInt32, _ g: UInt32, _ m: UInt64) {
                #expect(sys(54, atFdcwd, b.c(p), UInt64(u), UInt64(g), 0) == 0)
                #expect(sys(53, atFdcwd, b.c(p), m) == 0)
            }
            own("/", 0, 0, 0o755)
            for (p, m) in [("/f600", 0o600), ("/f644", 0o644), ("/f666", 0o666), ("/u600", 0o600), ("/g640", 0o640)] {
                b.file(p, "x")
                own(p, p == "/u600" ? 1000 : 0, p == "/u600" ? 1000 : p == "/g640" ? 2000 : 0, UInt64(m))
            }
            for (p, m) in [("/d700", 0o700), ("/d711", 0o711), ("/d755", 0o755), ("/d777", 0o777), ("/sticky", 0o1777), ("/sgid", 0o2777)] {
                b.dir(p)
                own(p, 0, p == "/sgid" ? 2000 : 0, UInt64(m))
            }
            for d in ["/d700", "/d711", "/d755"] { b.file("\(d)/f", "x") }
            b.file("/sticky/r", "x", mode: 0o666)
            b.file("/sticky/u", "x", mode: 0o666)
            own("/sticky/u", 1000, 1000, 0o666)
            b.dir("/d777/rd")
            own("/d777/rd", 0, 0, 0o755)
        }
        private func opens(_ b: Box, _ p: String, _ flags: Int32) -> Int64 {
            let fd = b.open(p, flags)
            if fd >= 0 { sys_close(fd) }
            return fd >= 0 ? 0 : Int64(fd)
        }

        // a user (1000, group 100 and 2000 besides): the bits of its class, the directories on the way searched
        @Test func aUserHasTheBitsOfItsClass() {
            let b = Box()
            tree(b)
            sys_set_ids("1000:1000:1000:100:100:100")
            sys_set_groups("100,2000")
            defer {
                sys_set_ids("0:0:0:0:0:0")
                sys_set_groups("")
            }
            #expect(opens(b, "/f600", rdonly) == -13)
            #expect(opens(b, "/f644", rdonly) == 0)
            #expect(opens(b, "/f644", wronly) == -13)
            #expect(opens(b, "/f644", rdonly | trunc) == -13)  // (O_TRUNC writes)
            #expect(opens(b, "/f666", wronly) == 0)
            #expect(opens(b, "/u600", rdonly) == 0)  // its own
            #expect(opens(b, "/g640", rdonly) == 0)  // its group's (a supplementary one)
            // directories: x to go through, r to list
            #expect(opens(b, "/d700/f", rdonly) == -13)
            #expect(b.stat("/d700/f") == nil && sys(79, atFdcwd, b.c("/d700/f"), addr(b.buf(128)), 0) == -13)
            #expect(opens(b, "/d711/f", rdonly) == 0)
            #expect(opens(b, "/d711", rdonly | directory) == -13)
            #expect(opens(b, "/d755", rdonly | directory) == 0)
            // a new entry: its directory written
            #expect(opens(b, "/d755/new", wronly | creat) == -13)
            #expect(opens(b, "/d755/f", rdonly | creat) == 0)  // (there already: opened, not made)
            #expect(sys(34, atFdcwd, b.c("/d755/x"), 0o755) == -13)
            #expect(sys(36, b.c("f"), atFdcwd, b.c("/d755/l")) == -13)
            #expect(opens(b, "/d777/new", wronly | creat) == 0)
            #expect(b.stat("/d777/new")?.uid == 1000 && b.stat("/d777/new")?.gid == 100)
            #expect(sys(35, atFdcwd, b.c("/d755/f"), 0) == -13)
            #expect(sys(38, atFdcwd, b.c("/d777/new"), atFdcwd, b.c("/d755/new")) == -13)
            // a directory moved to another: itself written (its ".."); in the same one, not
            #expect(sys(38, atFdcwd, b.c("/d777/rd"), atFdcwd, b.c("/d777/rd2")) == 0)
            #expect(sys(38, atFdcwd, b.c("/d777/rd2"), atFdcwd, b.c("/sticky/rd2")) == -13)
            // sticky: the file's owner's (or the directory's)
            #expect(sys(35, atFdcwd, b.c("/sticky/r"), 0) == -1)
            #expect(sys(35, atFdcwd, b.c("/sticky/u"), 0) == 0)
            // a file it makes that it may not write (0400), a directory it may not (0555): still its own
            #expect(b.open("/sticky/ro", rdonly | creat, 0o400) >= 0)
            #expect(sys(34, atFdcwd, b.c("/sticky/rodir"), 0o555) == 0)
            #expect(b.stat("/sticky/ro")?.uid == 1000 && b.stat("/sticky/ro")?.mode == UInt32(S_IFREG) | 0o400)
            #expect(b.stat("/sticky/rodir")?.uid == 1000 && b.stat("/sticky/rodir")?.mode == UInt32(S_IFDIR) | 0o555)
            #expect(sys(35, atFdcwd, b.c("/sticky/ro"), 0) == 0)
            // set-group-ID directory: its group, a directory set-group-ID too
            #expect(opens(b, "/sgid/nf", wronly | creat) == 0 && b.stat("/sgid/nf")?.gid == 2000)
            #expect(sys(34, atFdcwd, b.c("/sgid/nd"), 0o755) == 0)
            #expect(b.stat("/sgid/nd")?.gid == 2000 && (b.stat("/sgid/nd")?.mode ?? 0) & 0o2000 != 0)
            // truncate, utimensat: written; times other than now, the owner's
            #expect(sys(45, b.c("/f644"), 0) == -13 && sys(45, b.c("/f666"), 1) == 0)
            #expect(sys(88, atFdcwd, b.c("/f644"), 0, 0) == -13)
            #expect(sys(88, atFdcwd, b.c("/f666"), 0, 0) == 0)
            let times = b.buf(32)
            #expect(sys(88, atFdcwd, b.c("/f666"), addr(times), 0) == -1)
            #expect(sys(88, atFdcwd, b.c("/u600"), addr(times), 0) == 0)
            // chmod: the owner's (set-group-ID dropped outside its group); chown: its own uid, a group of its
            #expect(sys(53, atFdcwd, b.c("/f644"), 0o666) == -1)
            #expect(sys(53, atFdcwd, b.c("/u600"), 0o2640) == 0 && b.stat("/u600")?.mode == UInt32(S_IFREG) | 0o640)
            #expect(sys(54, atFdcwd, b.c("/u600"), 1001, reg(-1), 0) == -1)
            #expect(sys(54, atFdcwd, b.c("/u600"), 1000, reg(-1), 0) == 0)
            #expect(sys(54, atFdcwd, b.c("/u600"), reg(-1), 3000, 0) == -1)
            #expect(sys(54, atFdcwd, b.c("/u600"), reg(-1), 2000, 0) == 0 && b.stat("/u600")?.gid == 2000)
            #expect(sys(54, atFdcwd, b.c("/f666"), reg(-1), 2000, 0) == -1)  // (another's)
            // a hard link (protected_hardlinks): its owner's, or one it may read and write
            #expect(sys(37, atFdcwd, b.c("/f600"), atFdcwd, b.c("/d777/l1"), 0) == -1)
            #expect(sys(37, atFdcwd, b.c("/u600"), atFdcwd, b.c("/d777/l2"), 0) == 0)
            #expect(sys(37, atFdcwd, b.c("/f666"), atFdcwd, b.c("/d777/l3"), 0) == 0)
            // a unix socket's file is its binder's: its mode its to change (postgres chmods its socket)
            let sa = b.buf(110)
            sa.storeBytes(of: UInt16(1), as: UInt16.self)
            _ = "/d777/s".withCString { strcpy(sa.advanced(by: 2).assumingMemoryBound(to: CChar.self), $0) }
            let s = sys(198, 1, 1, 0)
            #expect(s >= 0 && sys(200, UInt64(s), addr(sa), 10) == 0)
            #expect(b.stat("/d777/s")?.uid == 1000 && sys(53, atFdcwd, b.c("/d777/s"), 0o777) == 0)
            sys_close(Int32(s))
        }

        // a directory found searchable is remembered until a chmod (or a chown, a rename, a removal)
        @Test func aChmodIsSeenAtOnce() {
            let b = Box()
            tree(b)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            #expect(opens(b, "/d755/f", rdonly) == 0)
            #expect(opens(b, "/d755/f", rdonly) == 0)  // (remembered)
            sys_set_ids("0:0:0:0:0:0")
            #expect(sys(53, atFdcwd, b.c("/d755"), 0o700) == 0)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            #expect(opens(b, "/d755/f", rdonly) == -13)
            sys_set_ids("0:0:0:0:0:0")
            #expect(sys(53, atFdcwd, b.c("/d755"), 0o755) == 0)
        }

        // a symbolic link on the way: its target's directories searched too (absolute, relative, the last
        // component's when followed, not when the link itself is the call's)
        @Test func linksHaveTheirTargetsDirectoriesSearched() {
            let b = Box()
            tree(b)
            for (t, l) in [("/d700/f", "/d777/abs"), ("../d700/f", "/d777/rel"), ("/d700", "/d777/dir"), ("/d711/f", "/d777/ok")] {
                #expect(sys(36, b.c(t), atFdcwd, b.c(l)) == 0)
            }
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            defer { sys_set_ids("0:0:0:0:0:0") }
            #expect(opens(b, "/d777/abs", rdonly) == -13)
            #expect(opens(b, "/d777/rel", rdonly) == -13)
            #expect(opens(b, "/d777/dir/f", rdonly) == -13)
            #expect(sys(79, atFdcwd, b.c("/d777/dir/f"), addr(b.buf(128)), 0) == -13)
            #expect(sys(79, atFdcwd, b.c("/d777/abs"), addr(b.buf(128)), 0) == -13)
            #expect(sys(79, atFdcwd, b.c("/d777/abs"), addr(b.buf(128)), 0x100) == 0)  // (the link's own)
            #expect(sys(78, atFdcwd, b.c("/d777/abs"), addr(b.buf(64)), 64) == 7)
            #expect(opens(b, "/d777/ok", rdonly) == 0)
            #expect(opens(b, "/d777/dir/../d777/ok", rdonly) == -13)  // (through /d700 before its "..")
        }

        // fs.protected_symlinks: a trailing link in a sticky world-writable directory followed by its owner only (or
        // where the directory's owner owns it), root with every capability refused too, a link to it as well; a link
        // on the way, or elsewhere, anyone's
        @Test func linksInStickyDirectoriesTheirOwnersOnly() {
            let b = Box()
            tree(b)
            for (t, l) in [("/f644", "/sticky/rl"), ("/f644", "/sticky/ul"), ("/sticky", "/sticky/ud"), ("/f644", "/d777/ul"), ("/sticky/ul", "/d777/chain")] {
                #expect(sys(36, b.c(t), atFdcwd, b.c(l)) == 0)
            }
            for l in ["/sticky/ul", "/sticky/ud", "/d777/ul"] { #expect(sys(54, atFdcwd, b.c(l), 1000, 1000, 0x100) == 0) }
            #expect(opens(b, "/sticky/rl", rdonly) == 0)  // (the directory's owner's)
            #expect(opens(b, "/sticky/ul", rdonly) == -13)
            #expect(opens(b, "/sticky/ud/r", rdonly) == 0)  // (a link on the way: not judged)
            #expect(opens(b, "/sticky/ud", rdonly | directory) == -13)
            #expect(opens(b, "/d777/chain", rdonly) == -13)  // (the chain's trailing link)
            #expect(opens(b, "/d777/chain", rdonly) == -13)  // (again: nothing remembered lets it through)
            #expect(sys(36, b.c("/sticky/ud"), atFdcwd, b.c("/d777/dchain")) == 0)
            #expect(opens(b, "/d777/dchain/", rdonly | 0o100000) == -13)  // (O_NOFOLLOW, but "/": the chain followed)
            let dir = b.open("/sticky", rdonly | directory)
            defer { sys_close(dir) }
            for _ in 0..<2 {  // (from a descriptor, twice: the second remembered)
                #expect(sys(56, reg(dir), b.c("ul"), 0) == -13)
                let f = sys(56, reg(dir), b.c("rl"), 0)
                #expect(f >= 0)
                if f >= 0 { sys_close(Int32(f)) }
            }
            // a link followed once, then another's: what was remembered of it gone with the chown
            #expect(opens(b, "/sticky/rl", rdonly) == 0)
            #expect(sys(54, atFdcwd, b.c("/sticky/rl"), 1000, 1000, 0x100) == 0)
            #expect(opens(b, "/sticky/rl", rdonly) == -13)
            #expect(sys(56, reg(dir), b.c("rl"), 0) == -13)
            #expect(sys(54, atFdcwd, b.c("/sticky/rl"), 0, 0, 0x100) == 0)
            // none there, then another's link made there: judged anew (a symlink is a new generation)
            #expect(opens(b, "/sticky/later", rdonly) == -2)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            #expect(sys(36, b.c("/f644"), atFdcwd, b.c("/sticky/later")) == 0)
            sys_set_ids("0:0:0:0:0:0")
            #expect(opens(b, "/sticky/later", rdonly) == -13)
            #expect(sys(79, atFdcwd, b.c("/sticky/ul"), addr(b.buf(128)), 0) == -13)
            #expect(sys(79, atFdcwd, b.c("/sticky/ul"), addr(b.buf(128)), 0x100) == 0)  // (not followed)
            #expect(opens(b, "/d777/ul", rdonly) == 0)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            #expect(opens(b, "/sticky/ul", rdonly) == 0)  // (its own)
            #expect(opens(b, "/sticky/rl", rdonly) == 0)
            sys_set_ids("1001:1001:1001:1001:1001:1001")
            defer { sys_set_ids("0:0:0:0:0:0") }
            #expect(opens(b, "/sticky/ul", rdonly) == -13)
            #expect(opens(b, "/sticky/rl", rdonly) == 0)
        }

        // access asks as the real ids (root's capabilities its permitted ones), AT_EACCESS as the fs ones
        @Test func accessAsksAsTheRealIds() {
            let b = Box()
            tree(b)
            sys_set_ids("0:1000:0:0:1000:0")
            defer { sys_set_ids("0:0:0:0:0:0") }
            #expect(sys(48, atFdcwd, b.c("/f600"), 4) == 0)
            #expect(sys(439, atFdcwd, b.c("/f600"), 4, 0x200) == -13)
            #expect(sys(48, atFdcwd, b.c("/f644"), 1) == -13)  // (x: root's too only with an x bit)
            #expect(sys(439, atFdcwd, b.c("/d700/f"), 0, 0x200) == -13)  // (F_OK: the lookup's search)
        }

        // root without some capabilities: what the bits give it, and those left
        @Test func rootWithCapabilitiesDropped() {
            let b = Box()
            tree(b)
            defer { sys_set_caps(0x1ff_ffff_ffff) }
            sys_set_caps(0xa804_25f9)  // Docker's default without DAC_OVERRIDE
            #expect(opens(b, "/u600", rdonly) == -13)
            #expect(opens(b, "/f600", rdonly) == 0)  // (its own)
            #expect(sys(53, atFdcwd, b.c("/u600"), 0o644) == 0)  // (CAP_FOWNER)
            sys_set_caps(0x4)  // DAC_READ_SEARCH alone: reads and searches
            #expect(opens(b, "/u600", rdonly) == 0)
            #expect(opens(b, "/u600", wronly) == -13)
            #expect(opens(b, "/d700/f", rdonly) == 0)
            #expect(sys(53, atFdcwd, b.c("/u600"), 0o600) == -1)
            #expect(sys(54, atFdcwd, b.c("/u600"), 0, reg(-1), 0) == -1)
            #expect(sys(88, atFdcwd, b.c("/u600"), addr(b.buf(32)), 0) == -1)  // (times: CAP_FOWNER's)
            #expect(sys(35, atFdcwd, b.c("/sticky/u"), 0) == 0)  // (in a sticky directory of its own)
        }
    }
}
