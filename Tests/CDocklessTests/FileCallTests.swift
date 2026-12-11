// File system calls through sys_dispatch (sys/dispatch.c, sys/file.c, sys/identity.c): paths inside the
// root, Linux numbers in and out, owners and modes recorded beside the files.
import CDockless
import Foundation
import Testing

extension Engine {
    @Suite struct FileCallTests {
        private let rdwr: Int32 = 2
        private let creat: Int32 = 0o100
        private let excl: Int32 = 0o200
        private let trunc: Int32 = 0o1000
        private let nofollow: Int32 = 0o100000
        private let directory: Int32 = 0o40000

        @Test func openWriteReadStat() {
            let b = Box()
            let fd = b.open("/f", rdwr | creat | excl, 0o640)
            #expect(fd >= 0)
            defer { sys_close(fd) }
            let data = b.c("hello world")
            #expect(sys(64, reg(fd), data, 11) == 11)
            let out = b.buf(32)
            #expect(sys(67, reg(fd), addr(out), 5, 6) == 5)  // pread
            #expect(cstring(out) == "world")
            #expect(sys(62, reg(fd), 0, 0) == 0)  // lseek
            #expect(sys(63, reg(fd), addr(out), 5) == 5)
            #expect(cstring(out) == "hello")
            let st = b.buf(128)
            #expect(sys(80, reg(fd), addr(st)) == 0)
            let s = LinuxStat(st)
            #expect(s.size == 11)
            #expect(s.mode == UInt32(S_IFREG) | 0o640)
            #expect(s.uid == 0 && s.gid == 0)  // the Mac user is the guest's root
            #expect(b.open("/f", rdwr | creat | excl) == -17)  // EEXIST
            #expect(b.open("/missing") == -2)
            #expect(b.open("/f", directory) == -20)
        }

        @Test func noFollowRefusesALink() {
            let b = Box()
            b.file("/target")
            b.link("/l", to: "/target")
            #expect(b.open("/l", nofollow) == -40)
            let fd = b.open("/l")
            #expect(fd >= 0)
            sys_close(fd)
        }

        @Test func aNewFileOfANonRootGuestIsItsOwn() {
            let b = Box()
            #expect(sys(53, atFdcwd, b.c("/"), 0o777) == 0)  // (a directory anyone may write: the root's own is root's)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            let fd = b.open("/mine", rdwr | creat)
            sys_close(fd)
            #expect(sys(34, atFdcwd, b.c("/dir"), 0o755) == 0)
            #expect(sys(36, b.c("mine"), atFdcwd, b.c("/link")) == 0)
            #expect(b.stat("/mine")?.uid == 1000)
            #expect(b.stat("/dir")?.gid == 1000)
            #expect(b.stat("/link", flags: 0x100)?.uid == 1000)  // (a link's own: recorded on the link itself)
            #expect(b.stat("/link", flags: 0x100)?.mode == 0o120777)  // (0777, as Linux's every symlink)
            sys_set_ids("0:0:0:0:0:0")
        }

        // what a non-root guest makes is its own as Linux has it: in a mode it may not write (0400, 0555),
        // in a set-group-ID directory (the directory's group; a directory set-group-ID too), a unix socket's
        // file it binds
        @Test func aNewFileIsItsMakersInAnyModeOrDirectory() {
            let b = Box()
            #expect(sys(53, atFdcwd, b.c("/"), 0o777) == 0)  // (a directory the user may write: permissions are judged)
            #expect(sys(34, atFdcwd, b.c("/sg"), 0o777) == 0)
            #expect(sys(54, atFdcwd, b.c("/sg"), 0, 2000, 0) == 0 && sys(53, atFdcwd, b.c("/sg"), 0o2777) == 0)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            defer { sys_set_ids("0:0:0:0:0:0") }
            let fd = b.open("/ro", rdwr | creat, 0o400)
            #expect(fd >= 0)
            sys_close(fd)
            #expect(sys(34, atFdcwd, b.c("/rodir"), 0o555) == 0)
            #expect(b.stat("/ro")?.uid == 1000 && b.stat("/ro")?.mode == UInt32(S_IFREG) | 0o400)
            #expect(b.stat("/rodir")?.uid == 1000 && b.stat("/rodir")?.mode == UInt32(S_IFDIR) | 0o555)
            let f2 = b.open("/sg/f", rdwr | creat)
            sys_close(f2)
            #expect(sys(34, atFdcwd, b.c("/sg/d"), 0o755) == 0)
            #expect(b.stat("/sg/f")?.uid == 1000 && b.stat("/sg/f")?.gid == 2000)
            #expect(b.stat("/sg/d")?.gid == 2000 && (b.stat("/sg/d")?.mode ?? 0) & 0o2000 != 0)
            // a set-group-ID program made there by one not in its group: that bit taken (kept by a member, and
            // by one with CAP_FSETID)
            let x = b.open("/sg/x", rdwr | creat, 0o2755)
            sys_close(x)
            #expect(b.stat("/sg/x")?.gid == 2000 && b.stat("/sg/x")?.mode == UInt32(S_IFREG) | 0o755)
            sys_set_ids("1000:1000:1000:2000:2000:2000")
            let y = b.open("/sg/y", rdwr | creat, 0o2755)
            sys_close(y)
            #expect(b.stat("/sg/y")?.mode == UInt32(S_IFREG) | 0o2755)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            sys_set_groups("2000")  // (a member by a supplementary group: kept too)
            let v = b.open("/sg/v", rdwr | creat, 0o2755)
            sys_close(v)
            sys_set_groups("")
            #expect(b.stat("/sg/v")?.mode == UInt32(S_IFREG) | 0o2755)
            sys_set_ids("0:0:0:0:0:0")
            let z = b.open("/sg/z", rdwr | creat, 0o2755)
            sys_close(z)
            #expect(b.stat("/sg/z")?.gid == 2000 && b.stat("/sg/z")?.mode == UInt32(S_IFREG) | 0o2755)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            // (decided by the mode asked for, before the umask: its group x taken by the umask, the bit still taken)
            let was = sys(166, 0o010)
            let w = b.open("/sg/w", rdwr | creat, 0o2750)
            sys_close(w)
            sys(166, UInt64(was))
            #expect(b.stat("/sg/w")?.mode == UInt32(S_IFREG) | 0o740)
            let sa = b.buf(110)
            sa.storeBytes(of: UInt16(1), as: UInt16.self)
            _ = "/s".withCString { strcpy(sa.advanced(by: 2).assumingMemoryBound(to: CChar.self), $0) }
            let s = sys(198, 1, 1, 0)
            #expect(s >= 0 && sys(200, UInt64(s), addr(sa), 5) == 0)
            #expect(b.stat("/s")?.uid == 1000 && b.stat("/s")?.gid == 1000)
            sys_close(Int32(s))
        }

        @Test func directoriesListAndRewind() {
            let b = Box()
            b.dir("/d")
            for n in ["a", "bb", "ccc"] { b.file("/d/" + n) }
            let fd = b.open("/d", directory)
            defer { sys_close(fd) }
            let buf = b.buf(4096)
            func names() -> [String] {
                var all: [String] = []
                while true {
                    let n = Int(sys(61, reg(fd), addr(buf), 4096))
                    if n <= 0 { break }
                    var off = 0
                    while off < n {
                        let rec = Int(buf.load(fromByteOffset: off + 16, as: UInt16.self))
                        all.append(cstring(buf + off + 19))
                        off += rec
                    }
                }
                return all.sorted()
            }
            #expect(names() == [".", "..", "a", "bb", "ccc"])
            #expect(names() == [])  // at the end
            #expect(sys(62, reg(fd), 0, 0) == 0)  // rewinds the stream too
            #expect(names().count == 5)
            #expect(sys(62, reg(fd), 0, 0) == 0)
            #expect(sys(61, reg(fd), addr(buf), 8) == -22)  // no room for one record
            #expect(do_getdents64(-1, buf.assumingMemoryBound(to: CChar.self), 64) == -9)
            #expect(do_getdents64(5000, buf.assumingMemoryBound(to: CChar.self), 64) == -9)
        }

        @Test func makeAndRemove() {
            let b = Box()
            #expect(sys(34, atFdcwd, b.c("/d"), 0o755) == 0)
            #expect(sys(34, atFdcwd, b.c("/d"), 0o755) == -17)
            b.file("/d/f")
            #expect(sys(35, atFdcwd, b.c("/d"), 0x200) == -39)  // ENOTEMPTY
            #expect(sys(35, atFdcwd, b.c("/d/f"), 0) == 0)
            #expect(sys(35, atFdcwd, b.c("/d"), 0x200) == 0)
            #expect(!FileManager.default.fileExists(atPath: b.host("/d")))
            #expect(sys(35, atFdcwd, b.c("/d"), 0) == -2)
        }

        @Test func linksAndRenames() {
            let b = Box()
            b.file("/a", "A")
            b.file("/b", "B")
            #expect(sys(36, b.c("/a"), atFdcwd, b.c("/sym")) == 0)
            let out = b.buf(64)
            #expect(sys(78, atFdcwd, b.c("/sym"), addr(out), 64) == 2)
            #expect(cstring(out, 2) == "/a")
            #expect(sys(78, atFdcwd, b.c("/sym"), addr(out), 1) == 1)  // truncated, as readlink does
            #expect(sys(78, atFdcwd, b.c("/a"), addr(out), 64) == -22)
            #expect(sys(37, atFdcwd, b.c("/a"), atFdcwd, b.c("/hard"), 0) == 0)
            #expect(b.stat("/a")?.nlink == 2)
            #expect(sys(38, atFdcwd, b.c("/hard"), atFdcwd, b.c("/moved")) == 0)
            #expect(b.text(b.host("/moved")) == "A")
            #expect(sys(276, atFdcwd, b.c("/moved"), atFdcwd, b.c("/b"), 1) == -17)  // RENAME_NOREPLACE
            #expect(sys(276, atFdcwd, b.c("/moved"), atFdcwd, b.c("/b"), 2) == 0)  // RENAME_EXCHANGE
            #expect(b.text(b.host("/b")) == "A")
            #expect(b.text(b.host("/moved")) == "B")
            #expect(sys(276, atFdcwd, b.c("/moved"), atFdcwd, b.c("/c"), 4) == -22)  // RENAME_WHITEOUT
        }

        @Test func modesAreRecordedWhereTheMacNeedsMore() {
            let b = Box()
            let f = b.file("/f")
            #expect(sys(53, atFdcwd, b.c("/f"), 0o444) == 0)
            #expect(b.stat("/f")?.mode == UInt32(S_IFREG) | 0o444)
            var st = stat()
            lstat(f, &st)
            #expect(st.st_mode & 0o777 == 0o644)  // still the Mac user's to write
            #expect(xattrNames(f) == ["dev.tnayuki.dockless.mode"])
            #expect(sys(53, atFdcwd, b.c("/f"), 0o4755) == 0)  // setuid: recorded too, a clone would clear it
            #expect(b.stat("/f")?.mode == UInt32(S_IFREG) | 0o4755)
            lstat(f, &st)
            #expect(st.st_mode & 0o7777 == 0o755)  // and only for the guest: no setuid program on the Mac
            #expect(xattrNames(f) == ["dev.tnayuki.dockless.mode"])
            #expect(sys(53, atFdcwd, b.c("/f"), 0o755) == 0)  // nothing to record: the attribute goes
            #expect(b.stat("/f")?.mode == UInt32(S_IFREG) | 0o755)
            #expect(xattrNames(f).isEmpty)
            b.dir("/d")
            let fd = b.open("/d", directory)
            #expect(sys(52, reg(fd), 0o555) == 0)
            #expect(b.stat("/d")?.mode == UInt32(S_IFDIR) | 0o555)
            lstat(b.host("/d"), &st)
            #expect(st.st_mode & 0o777 == 0o755)
            #expect(sys(52, reg(fd), 0o700) == 0)
            #expect(xattrNames(b.host("/d")).isEmpty)
            sys_close(fd)
        }

        // a non-root guest's write or truncation takes setuid away (and setgid with group execute), as
        // Linux does without CAP_FSETID; root's keeps them, unless capset dropped CAP_FSETID
        @Test func writesTakeSetIDBitsAway() {
            let b = Box()
            _ = b.file("/w")
            let x = b.c("x")
            #expect(sys(53, atFdcwd, b.c("/w"), 0o6777) == 0)
            let fd = b.open("/w", 1)  // O_WRONLY
            #expect(sys(64, reg(fd), x, 1) == 1 && b.stat("/w")?.mode == UInt32(S_IFREG) | 0o6777)
            #expect(sys(147, 1000, 1000, 0) == 0)  // (the saved one kept 0: back to root later, as Linux lets it)
            #expect(sys(64, reg(fd), x, 1) == 1 && b.stat("/w")?.mode == UInt32(S_IFREG) | 0o777)
            #expect(sys(147, 0, 0, 0) == 0)
            #expect(sys(53, atFdcwd, b.c("/w"), 0o4777) == 0)  // given them again while open: the next write too
            #expect(sys(147, 1000, 1000, 0) == 0)
            #expect(sys(68, reg(fd), x, 1, 0) == 1 && b.stat("/w")?.mode == UInt32(S_IFREG) | 0o777)
            sys_close(fd)
            #expect(sys(147, 0, 0, 0) == 0)
            #expect(sys(53, atFdcwd, b.c("/w"), 0o2777) == 0)
            #expect(sys(147, 1000, 1000, 0) == 0)
            #expect(sys(45, b.c("/w"), 0) == 0 && b.stat("/w")?.mode == UInt32(S_IFREG) | 0o777)  // truncate
            #expect(sys(147, 0, 0, 0) == 0)
            #expect(sys(53, atFdcwd, b.c("/w"), 0o4777) == 0)
            #expect(sys(147, 1000, 1000, 0) == 0)
            let t = b.open("/w", 0o1001)  // O_WRONLY | O_TRUNC
            #expect(t >= 0 && b.stat("/w")?.mode == UInt32(S_IFREG) | 0o777)
            sys_close(t)
            #expect(sys(147, 0, 0, 0) == 0)
            #expect(sys(53, atFdcwd, b.c("/w"), 0o2767) == 0)  // setgid without group execute: kept
            #expect(sys(147, 1000, 1000, 0) == 0)
            let k = b.open("/w", 1)
            #expect(sys(64, reg(k), x, 1) == 1 && b.stat("/w")?.mode == UInt32(S_IFREG) | 0o2767)
            sys_close(k)
            #expect(sys(147, 0, 0, 0) == 0)
            // root without CAP_FSETID (capset dropped it): its write takes them away too, its fs uid 0
            defer { sys_set_ids("0:0:0:0:0:0") }
            #expect(sys(53, atFdcwd, b.c("/w"), 0o4777) == 0)
            let hdr = b.buf(8)
            let caps = b.buf(24)
            hdr.storeBytes(of: UInt32(0x2008_0522), as: UInt32.self)
            #expect(sys(90, addr(hdr), addr(caps)) == 0)
            caps.storeBytes(of: caps.load(as: UInt32.self) & ~(1 << 4), as: UInt32.self)  // CAP_FSETID not effective
            #expect(sys(91, addr(hdr), addr(caps)) == 0)
            let r = b.open("/w", 1)
            #expect(sys(64, reg(r), x, 1) == 1 && b.stat("/w")?.mode == UInt32(S_IFREG) | 0o777)
            sys_close(r)
        }

        @Test func ownersAreRecordedNotApplied() {
            let b = Box()
            let f = b.file("/f")
            #expect(sys(54, atFdcwd, b.c("/f"), 1000, 50, 0) == 0)
            #expect(b.stat("/f")?.uid == 1000 && b.stat("/f")?.gid == 50)
            #expect(sys(54, atFdcwd, b.c("/f"), reg(-1), 60, 0) == 0)  // -1 keeps the uid
            #expect(b.stat("/f")?.uid == 1000 && b.stat("/f")?.gid == 60)
            let fd = b.open("/f")
            #expect(sys(55, reg(fd), 7, 7) == 0)
            #expect(b.stat("/f")?.uid == 7)
            #expect(sys(54, reg(fd), b.c(""), 0, 0, 0x1000) == 0)  // AT_EMPTY_PATH: the fd's file, back to root
            // chown takes setuid away (and setgid with group execute), even with both ids -1
            #expect(sys(53, atFdcwd, b.c("/f"), 0o6755) == 0)
            #expect(sys(54, atFdcwd, b.c("/f"), reg(-1), reg(-1), 0) == 0 && b.stat("/f")?.mode == UInt32(S_IFREG) | 0o755)
            #expect(sys(53, atFdcwd, b.c("/f"), 0o6755) == 0)
            #expect(sys(54, atFdcwd, b.c("/f"), 0, 0, 0) == 0 && b.stat("/f")?.mode == UInt32(S_IFREG) | 0o755)
            // a file a non-root guest creates setuid stays so: recording its owner is no chown
            #expect(sys(53, atFdcwd, b.c("/"), 0o777) == 0)  // (where it may make one)
            #expect(sys(147, 1000, 1000, 0) == 0)
            let was = sys(166, 0o22)  // umask
            #expect(b.open("/g", 0o101, 0o4755) >= 0)  // O_CREAT | O_WRONLY
            #expect(b.stat("/g")?.uid == 1000 && b.stat("/g")?.mode == UInt32(S_IFREG) | 0o4755)
            #expect(sys(53, atFdcwd, b.c("/g"), 0o644) == 0)
            #expect(b.open("/g", 0o101, 0o6777) >= 0)  // there already: the mode asked for is not its
            b.dir("/gd")
            #expect(b.open("/gd", 0o100) == -21)  // O_CREAT on a directory: EISDIR
            #expect(b.stat("/g")?.mode == UInt32(S_IFREG) | 0o644)
            sys(166, UInt64(was))
            #expect(sys(147, 0, 0, 0) == 0)
            #expect(sys(53, atFdcwd, b.c("/f"), 0o2745) == 0)  // setgid without group execute: kept
            #expect(sys(54, atFdcwd, b.c("/f"), 0, 0, 0) == 0 && b.stat("/f")?.mode == UInt32(S_IFREG) | 0o2745)
            #expect(sys(53, atFdcwd, b.c("/f"), 0o644) == 0)
            #expect(xattrNames(f).isEmpty)
            var u: UInt32 = 9
            var g: UInt32 = 9
            var st = stat()
            fstat(fd, &st)
            guest_owner(&st, nil, fd, &u, &g)
            #expect(u == 0 && g == 0)
            #expect(set_owner(nil, fd, 3, -1) == 0)
            fstat(fd, &st)
            guest_owner(&st, nil, fd, &u, &g)
            #expect(u == 3 && g == 0)
            #expect(guest_mode(&st, nil, fd) == UInt32(st.st_mode))
            #expect(set_mode(nil, fd, 0o400) == 0)
            fstat(fd, &st)
            #expect(guest_mode(&st, nil, fd) == UInt32(S_IFREG) | 0o400)
            sys_close(fd)
            #expect(set_owner("/nonexistent/x", -1, 1, 1) == -1)
            #expect(set_mode("/nonexistent/x", -1, 0o600) == -1)
            // statx sees the same owner and mode
            let sx = b.buf(256)
            #expect(sys(291, atFdcwd, b.c("/f"), 0, 0x7ff, addr(sx)) == 0)
            #expect(sx.load(fromByteOffset: 20, as: UInt32.self) == 3)
            #expect(sx.load(fromByteOffset: 28, as: UInt16.self) == UInt16(S_IFREG) | 0o400)
            #expect(sx.load(fromByteOffset: 40, as: UInt64.self) == 0)
        }

        @Test func statVariants() {
            let b = Box()
            b.file("/f", "12345")
            b.link("/l", to: "/f")
            #expect(b.stat("/l")?.size == 5)
            #expect(((b.stat("/l", flags: 0x100)?.mode ?? 0) & UInt32(S_IFMT)) == UInt32(S_IFLNK))
            #expect(sys(79, atFdcwd, 0, addr(b.buf(128)), 0) == -14)  // EFAULT
            #expect(b.stat("/nope") == nil)
            let fd = b.open("/f")
            let st = b.buf(128)
            #expect(sys(79, reg(fd), b.c(""), addr(st), 0x1000) == 0)
            #expect(LinuxStat(st).size == 5)
            let sx = b.buf(256)
            #expect(sys(291, reg(fd), b.c(""), 0x1000, 0x7ff, addr(sx)) == 0)
            #expect(sx.load(fromByteOffset: 40, as: UInt64.self) == 5)
            #expect(sys(291, atFdcwd, b.c("/f"), 0, 0x7ff, 0) == -14)
            #expect(sys(291, atFdcwd, b.c("/nope"), 0, 0x7ff, addr(sx)) == -2)
            #expect(sys(80, 9999, addr(st)) == -9)
            sys_close(fd)
            let fs = b.buf(120)
            #expect(sys(43, b.c("/"), addr(fs)) == 0)
            #expect(fs.load(as: UInt64.self) == 0xEF53)  // as ext4 reports itself
            #expect(fs.load(fromByteOffset: 64, as: UInt64.self) == 255)  // f_namelen
            #expect(sys(44, 9999, addr(fs)) == -9)
            #expect(sys(43, b.c("/nope"), addr(fs)) == -2)
        }

        @Test func accessChecksTheModeBits() {
            let b = Box()
            b.file("/plain", mode: 0o644)
            b.file("/tool", mode: 0o755)
            b.dir("/d")
            #expect(sys(48, atFdcwd, b.c("/plain"), 1) == -13)  // X_OK on a non-executable: EACCES
            #expect(sys(48, atFdcwd, b.c("/tool"), 1) == 0)
            #expect(sys(48, atFdcwd, b.c("/d"), 1) == 0)
            #expect(sys(439, atFdcwd, b.c("/plain"), 4, 0) == 0)  // faccessat2 R_OK
            #expect(sys(48, atFdcwd, b.c("/nope"), 0) == -2)
            #expect(sys(48, atFdcwd, b.c("/nope"), 1) == -2)
        }

        @Test func sizesAndTimes() {
            let b = Box()
            let f = b.file("/f", "0123456789")
            #expect(sys(45, b.c("/f"), 4) == 0)
            #expect(b.text(f) == "0123")
            let fd = b.open("/f", rdwr)
            #expect(sys(46, reg(fd), 2) == 0)
            #expect(sys(47, reg(fd), 1, 0, 10) == -95)  // a mode other than 0: EOPNOTSUPP
            #expect(sys(47, reg(fd), 0, 0, 100) == 0)  // extends
            #expect(b.stat("/f")?.size == 100)
            #expect(sys(47, reg(fd), 0, 0, 10) == 0)  // within: nothing to do
            #expect(sys(47, 9999, 0, 0, 10) == -9)
            let ts = b.buf(32)
            ts.storeBytes(of: Int64(1_000_000), toByteOffset: 0, as: Int64.self)  // atime
            ts.storeBytes(of: Int64(0), toByteOffset: 8, as: Int64.self)
            ts.storeBytes(of: Int64(2_000_000), toByteOffset: 16, as: Int64.self)  // mtime
            ts.storeBytes(of: Int64(5), toByteOffset: 24, as: Int64.self)
            #expect(sys(88, atFdcwd, b.c("/f"), addr(ts), 0) == 0)
            let s = b.stat("/f")
            #expect(s?.mtime == 2_000_000 && s?.mtimeNs == 5 && s?.atime == 1_000_000)
            ts.storeBytes(of: Int64((1 << 30) - 2), toByteOffset: 8, as: Int64.self)  // UTIME_OMIT
            ts.storeBytes(of: Int64((1 << 30) - 1), toByteOffset: 24, as: Int64.self)  // UTIME_NOW
            #expect(sys(88, reg(fd), 0, addr(ts), 0) == 0)
            #expect(b.stat("/f")?.atime == 1_000_000)
            #expect((b.stat("/f")?.mtime ?? 0) > 2_000_000)
            #expect(sys(88, atFdcwd, b.c("/f"), 0, 0) == 0)  // now
            #expect(sys(82, reg(fd)) == 0)  // fsync
            #expect(sys(83, reg(fd)) == 0)
            #expect(sys(84, reg(fd), 0, 0, 0) == 0)
            #expect(sys(223, reg(fd), 0, 0, 0) == 0)  // fadvise64
            #expect(sys(223, 9999, 0, 0, 0) == -9)
            #expect(sys(45, b.c("/nope"), 0) == -2)
            sys_close(fd)
        }

        @Test func nodesAreFifosAndFilesOnly() {
            let b = Box()
            #expect(sys(33, atFdcwd, b.c("/fifo"), UInt64(S_IFIFO) | 0o600, 0) == 0)
            var st = stat()
            lstat(b.host("/fifo"), &st)
            #expect(st.st_mode & S_IFMT == S_IFIFO)
            #expect(sys(33, atFdcwd, b.c("/reg"), UInt64(S_IFREG) | 0o600, 0) == 0)
            #expect(sys(33, atFdcwd, b.c("/plain"), 0o600, 0) == 0)  // no type: a file
            #expect(sys(33, atFdcwd, b.c("/reg"), UInt64(S_IFREG) | 0o600, 0) == -17)
            #expect(sys(33, atFdcwd, b.c("/null"), UInt64(S_IFCHR) | 0o600, 0x103) == -1)  // EPERM
            #expect(sys(33, atFdcwd, b.c("/"), UInt64(S_IFREG) | 0o600, 0) == -17)
        }

        @Test func aReadOnlyMountRefusesChanges() {
            let b = Box()
            let outside = b.base + "/ro"
            mkdir(outside, 0o755)
            FileManager.default.createFile(atPath: outside + "/f", contents: Data("x".utf8))
            sys_mount(outside, "/ro", 1)
            #expect(b.open("/ro/f", rdwr) == -30)
            #expect(sys(34, atFdcwd, b.c("/ro/d"), 0o755) == -30)
            #expect(sys(35, atFdcwd, b.c("/ro/f"), 0) == -30)
            #expect(sys(53, atFdcwd, b.c("/ro/f"), 0o600) == -30)
            let fd = b.open("/ro/f")
            #expect(fd >= 0)
            #expect(sys(52, reg(fd), 0o600) == -30)
            #expect(sys(55, reg(fd), 1, 1) == -30)
            #expect(sys(54, reg(fd), b.c(""), 1, 1, 0x1000) == -30)
            #expect(sys(88, reg(fd), 0, 0, 0) == -30)
            sys_close(fd)
        }

        @Test func vectoredAndPositionedIO() {
            let b = Box()
            let fd = b.open("/v", rdwr | creat | trunc)
            defer { sys_close(fd) }
            let iov = b.buf(32)
            iov.storeBytes(of: b.c("abc"), toByteOffset: 0, as: UInt64.self)
            iov.storeBytes(of: 3, toByteOffset: 8, as: UInt64.self)
            iov.storeBytes(of: b.c("defg"), toByteOffset: 16, as: UInt64.self)
            iov.storeBytes(of: 4, toByteOffset: 24, as: UInt64.self)
            #expect(sys(66, reg(fd), addr(iov), 2) == 7)  // writev
            #expect(sys(70, reg(fd), addr(iov), 2, 7) == 7)  // pwritev at 7
            #expect(sys(287, reg(fd), addr(iov), 1, reg(-1), 0) == 3)  // pwritev2 at the offset
            #expect(sys(287, reg(fd), addr(iov), 1, 0, 0) == 3)  // pwritev2 at 0
            let r1 = b.buf(8)
            let r2 = b.buf(8)
            let riov = b.buf(32)
            riov.storeBytes(of: addr(r1), toByteOffset: 0, as: UInt64.self)
            riov.storeBytes(of: 2, toByteOffset: 8, as: UInt64.self)
            riov.storeBytes(of: addr(r2), toByteOffset: 16, as: UInt64.self)
            riov.storeBytes(of: 3, toByteOffset: 24, as: UInt64.self)
            #expect(sys(69, reg(fd), addr(riov), 2, 7) == 5)  // preadv at 7
            #expect(cstring(r1) + cstring(r2) == "abcde")
            #expect(sys(62, reg(fd), 0, 0) == 0)
            #expect(sys(65, reg(fd), addr(riov), 2) == 5)  // readv
            #expect(cstring(r1) + cstring(r2) == "abcde")
            #expect(sys(286, reg(fd), addr(riov), 1, reg(-1), 0) == 2)  // preadv2 at the offset
            #expect(cstring(r1) == "fg")
            #expect(sys(286, reg(fd), addr(riov), 1, 3, 0) == 2)
            #expect(cstring(r1) == "de")
            #expect(sys(65, reg(fd), addr(riov), 2000) == -22)  // more than IOV_MAX
            #expect(sys(66, reg(fd), addr(riov), reg(-1)) == -22)
            #expect(sys(69, reg(fd), addr(riov), 2000, 0) == -22)
            #expect(sys(70, reg(fd), addr(riov), 2000, 0) == -22)
            #expect(sys(286, reg(fd), addr(riov), 2000, 0, 0) == -22)
            #expect(b.text(b.host("/v")) == "abcdefgabcdefg")
            #expect(sys(68, reg(fd), b.c("Z"), 1, 0) == 1)  // pwrite
            #expect(b.text(b.host("/v"))?.hasPrefix("Zbc") == true)
        }

        @Test func sendfileAndCopyFileRange() {
            let b = Box()
            b.file("/src", "0123456789")
            let src = b.open("/src")
            let dst = b.open("/dst", rdwr | creat)
            defer {
                sys_close(src)
                sys_close(dst)
            }
            let off = b.buf(8)
            off.storeBytes(of: Int64(2), as: Int64.self)
            #expect(sys(71, reg(dst), reg(src), addr(off), 4) == 4)  // sendfile with an offset: the fd's stays
            #expect(off.load(as: Int64.self) == 6)
            #expect(lseek(src, 0, SEEK_CUR) == 0)
            #expect(sys(71, reg(dst), reg(src), 0, 3) == 3)  // from the fd's offset, which moves
            #expect(lseek(src, 0, SEEK_CUR) == 3)
            #expect(b.text(b.host("/dst")) == "2345012")
            #expect(sys(71, reg(dst), 9999, 0, 3) == -9)
            let oi = b.buf(8)
            let oo = b.buf(8)
            oi.storeBytes(of: Int64(8), as: Int64.self)
            oo.storeBytes(of: Int64(0), as: Int64.self)
            #expect(sys(285, reg(src), addr(oi), reg(dst), addr(oo), 10, 0) == 2)
            #expect(oi.load(as: Int64.self) == 10 && oo.load(as: Int64.self) == 2)
            #expect(b.text(b.host("/dst"))?.hasPrefix("89") == true)
            #expect(sys(285, reg(src), 0, reg(dst), 0, 3, 0) == 3)  // from and to the fds' offsets
            #expect(sys(285, reg(src), addr(oi), reg(dst), 0, 3, 0) == 0)  // at the end: nothing
            #expect(sys(285, reg(src), 0, reg(dst), 0, 3, 1) == -22)  // flags
            #expect(sys(285, reg(dst), 0, reg(src), 0, 3, 0) == -9)  // the output is read-only
            oi.storeBytes(of: Int64(0), as: Int64.self)
            oo.storeBytes(of: Int64(1), as: Int64.self)
            #expect(sys(285, reg(dst), addr(oi), reg(dst), addr(oo), 3, 0) == -22)  // overlapping in one file
            b.dir("/d")
            let d = b.open("/d", directory)
            #expect(sys(285, reg(d), 0, reg(dst), 0, 3, 0) == -21)  // EISDIR
            let (r, w) = pipePair()
            #expect(sys(285, reg(r), 0, reg(dst), 0, 3, 0) == -22)  // a pipe
            #expect(sys(285, 9999, 0, reg(dst), 0, 3, 0) == -9)
            close(r)
            close(w)
            sys_close(d)
        }

        // a memfd: a file in dockless's private directory while the fd that made it is open (so /proc/self/fd
        // opens it anew), unlinked as it closes
        @Test func memfdUnlinkedAsItCloses() {
            let b = Box()
            let fd = Int32(sys(279, b.c("buf"), 1))
            #expect(fd >= 0)
            #expect(fcntl(fd, F_GETFD) & FD_CLOEXEC != 0)
            #expect(sys(64, reg(fd), b.c("xyz"), 3) == 3)
            var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
            #expect(fcntl(fd, F_GETPATH, &path) == 0 && FileManager.default.fileExists(atPath: str(path)))
            sys_close(fd)
            #expect(!FileManager.default.fileExists(atPath: str(path)))
        }

        @Test func fcntlInLinuxNumbers() {
            let b = Box()
            let fd = b.open("/f", rdwr | creat)
            defer { sys_close(fd) }
            #expect(sys(25, reg(fd), 3) == 2 | 0o400000)  // F_GETFL: O_RDWR, O_LARGEFILE
            #expect(sys(25, reg(fd), 4, 0o4000 | 0o2000) == 0)  // F_SETFL: O_NONBLOCK | O_APPEND
            #expect(sys(25, reg(fd), 3) == 2 | 0o4000 | 0o2000 | 0o400000)
            #expect(sys(25, reg(fd), 2, 1) == 0)  // F_SETFD
            #expect(sys(25, reg(fd), 1) == 1)
            let dup = Int32(sys(25, reg(fd), 0, 100))  // F_DUPFD
            #expect(dup >= 100)
            close(dup)
            let dupc = Int32(sys(25, reg(fd), 1030, 0))  // F_DUPFD_CLOEXEC
            #expect(fcntl(dupc, F_GETFD) & FD_CLOEXEC != 0)
            close(dupc)
            let s = socket(AF_UNIX, SOCK_STREAM, 0)
            #expect(sys(25, reg(s), 8, UInt64(getpid())) == 0)  // F_SETOWN
            #expect(sys(25, reg(s), 9) == Int64(getpid()))
            close(s)
            #expect(sys(25, reg(fd), 99) == -22)
            #expect(sys(25, 9999, 3) == -9)
            // record locks: Linux's struct flock (short type, short whence, start, len, pid)
            let fl = b.buf(32)
            fl.storeBytes(of: Int16(1), as: Int16.self)  // F_WRLCK
            fl.storeBytes(of: Int64(0), toByteOffset: 8, as: Int64.self)
            fl.storeBytes(of: Int64(10), toByteOffset: 16, as: Int64.self)
            #expect(sys(25, reg(fd), 6, addr(fl)) == 0)  // F_SETLK
            #expect(sys(25, reg(fd), 5, addr(fl)) == 0)  // F_GETLK: our own lock is no conflict
            #expect(fl.load(as: Int16.self) == 2)  // F_UNLCK
            fl.storeBytes(of: Int16(0), as: Int16.self)
            #expect(sys(25, reg(fd), 36, addr(fl)) == 0)  // F_OFD_GETLK
            #expect(fl.load(fromByteOffset: 24, as: Int32.self) == -1)
            fl.storeBytes(of: Int16(2), as: Int16.self)
            #expect(sys(25, reg(fd), 7, addr(fl)) == 0)  // F_SETLKW: unlock
            #expect(sys(32, reg(fd), UInt64(LOCK_EX)) == 0)  // flock
            #expect(sys(32, reg(fd), UInt64(LOCK_UN)) == 0)
        }

        @Test func fileIoctls() {
            let b = Box()
            let (r, w) = pipePair()
            defer {
                close(r)
                close(w)
            }
            _ = write(w, "abc", 3)
            let n = b.buf(4)
            #expect(sys(29, reg(r), 0x541B, addr(n)) == 0)  // FIONREAD
            #expect(n.load(as: Int32.self) == 3)
            let on = b.buf(4)
            on.storeBytes(of: Int32(1), as: Int32.self)
            #expect(sys(29, reg(r), 0x5421, addr(on)) == 0)  // FIONBIO
            #expect(fcntl(r, F_GETFL) & O_NONBLOCK != 0)
            on.storeBytes(of: Int32(0), as: Int32.self)
            #expect(sys(29, reg(r), 0x5452, addr(on)) == 0)  // FIOASYNC
            #expect(sys(29, reg(r), 0x5451, 0) == 0)  // FIOCLEX
            #expect(fcntl(r, F_GETFD) & FD_CLOEXEC != 0)
            #expect(sys(29, reg(r), 0x5450, 0) == 0)  // FIONCLEX
            #expect(fcntl(r, F_GETFD) & FD_CLOEXEC == 0)
            #expect(sys(29, reg(r), 0x5401, 0) == -25)  // TCGETS: no terminal here (ENOTTY)
            #expect(sys(29, 9999, 0x541B, addr(n)) == -9)
            let s = socket(AF_UNIX, SOCK_STREAM, 0)
            let pid = b.buf(4)
            pid.storeBytes(of: getpid(), as: Int32.self)
            #expect(do_ioctl(s, 0x8902, addr(pid)) == 0)  // SIOCSPGRP
            let got = b.buf(4)
            #expect(do_ioctl(s, 0x8904, addr(got)) == 0)  // SIOCGPGRP
            #expect(got.load(as: Int32.self) == getpid())
            #expect(do_ioctl(9999, 0x8903, addr(got)) == -9)
            close(s)
        }

        @Test func pipesWithFlags() {
            let b = Box()
            let fds = b.buf(8)
            #expect(sys(59, addr(fds), 0o2000000 | 0o4000) == 0)  // O_CLOEXEC | O_NONBLOCK
            let r = fds.load(as: Int32.self)
            let w = fds.load(fromByteOffset: 4, as: Int32.self)
            #expect(fcntl(r, F_GETFD) & FD_CLOEXEC != 0)
            #expect(fcntl(w, F_GETFL) & O_NONBLOCK != 0)
            let c = b.buf(1)
            #expect(sys(63, reg(r), addr(c), 1) == -11)  // EAGAIN
            #expect(sys(64, reg(w), b.c("x"), 1) == 1)
            #expect(sys(63, reg(r), addr(c), 1) == 1)
            let pf = b.buf(8)
            pf.storeBytes(of: r, as: Int32.self)
            pf.storeBytes(of: Int16(POLLIN), toByteOffset: 4, as: Int16.self)
            let ts = b.buf(16)
            #expect(sys(73, addr(pf), 1, addr(ts)) == 0)  // ppoll: nothing to read
            let bad = b.buf(16)
            bad.storeBytes(of: Int64(2_000_000_000), toByteOffset: 8, as: Int64.self)
            #expect(sys(73, addr(pf), 1, addr(bad)) == -22)  // a timeout's nanoseconds past a second: EINVAL
            close(w)
            #expect(sys(73, addr(pf), 1, 0) == 1)  // without a timeout: the hang-up
            #expect(sys(63, reg(r), addr(c), 1) == 0)
            close(r)
            #expect(sys(64, 9999, b.c("x"), 1) == -9)
            #expect(sys(63, 9999, addr(c), 1) == -9)
        }
    }
}
