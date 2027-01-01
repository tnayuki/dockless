// What sys/ answers about the process and the machine: identities, uname, limits, clocks, prctl and
// capabilities, and the /proc and /etc files it writes (sys/procfs.c).
import CDockless
import Foundation
import Testing

extension Engine {
    @Suite struct ProcessCallTests {
        // tracked, and changed as Linux allows: root to anything, another only among the ids it has
        @Test func identitiesChangeAsLinuxAllows() {
            let b = Box()
            let r = b.buf(4)
            let e = b.buf(4)
            let s = b.buf(4)
            func resuid() -> [UInt32] {
                #expect(sys(148, addr(r), addr(e), addr(s)) == 0)
                return [r, e, s].map { $0.load(as: UInt32.self) }
            }
            func resgid() -> [UInt32] {
                #expect(sys(150, addr(r), addr(e), addr(s)) == 0)
                return [r, e, s].map { $0.load(as: UInt32.self) }
            }
            #expect(resuid() == [0, 0, 0])
            // root: anything
            #expect(sys(146, 7) == 0)  // setuid as root: all three
            #expect(resuid() == [7, 7, 7])
            sys_set_ids("0:0:0:0:0:0")
            #expect(sys(145, reg(-1), 5) == 0)  // setreuid: the saved one follows an effective one not the real one
            #expect(resuid() == [0, 5, 5])
            sys_set_ids("0:0:0:0:0:0")
            #expect(sys(146, reg(-1)) == -22)  // no such uid
            #expect(sys(151, 1000) == 0)  // setfsuid: the fs one only, root's the rest (a file server reaching files as a user)
            #expect(sys(175) == 0 && sys(159, 0, 0) == 0)
            let caps = b.buf(24)
            let capHdr = b.buf(8)
            capHdr.storeBytes(of: UInt32(0x2008_0522), as: UInt32.self)
            #expect(sys(90, addr(capHdr), addr(caps)) == 0)  // capget: the filesystem ones not effective, still permitted
            #expect(caps.load(as: UInt32.self) == 0xffff_ffff & ~0x0800_021f && caps.load(fromByteOffset: 4, as: UInt32.self) == 0xffff_ffff)
            #expect(sys(151, reg(-1)) == 1000)  // -1: a query, nothing changed
            #expect(sys(147, reg(-1), reg(-1), reg(-1)) == 0)  // setresuid with nothing to change: nor the fs one
            #expect(sys(151, reg(-1)) == 1000)
            #expect(sys(147, reg(-1), 0, reg(-1)) == 0)  // the effective one given: the fs one follows it again
            #expect(sys(151, reg(-1)) == 0)
            let groups = b.buf(16)
            for (k, g) in [UInt32(5), 2, 5].enumerated() { groups.storeBytes(of: g, toByteOffset: 4 * k, as: UInt32.self) }
            #expect(sys(159, 3, addr(groups)) == 0)  // setgroups as root (CAP_SETGID): kept sorted, as Linux's
            #expect(sys(149, 1, 2, 3) == 0)  // setresgid as root
            #expect(resgid() == [1, 2, 3])
            #expect(sys(147, 1, 2, 3) == 0)  // setresuid as root
            #expect(resuid() == [1, 2, 3])
            // not root (euid 2): only among the ids it has
            #expect(sys(147, reg(-1), reg(-1), 9) == -1)  // setresuid: 9 it has not
            #expect(resuid() == [1, 2, 3])
            #expect(sys(147, reg(-1), 3, 2) == 0)  // its own, -1 keeping
            #expect(resuid() == [1, 3, 2])
            #expect(sys(146, 5) == -1)  // setuid: not its real nor saved one
            #expect(sys(146, 1) == 0)  // its real one: the effective one only
            #expect(resuid() == [1, 1, 2])
            #expect(sys(145, reg(-1), 2) == 0)  // setreuid: the effective to the saved one, which follows
            #expect(resuid() == [1, 2, 2])
            #expect(sys(145, 2, reg(-1)) == 0)  // the real one to the effective one
            #expect(resuid() == [2, 2, 2])
            #expect(sys(145, 0, 0) == -1)  // no way back to root
            #expect(sys(174) == 2 && sys(175) == 2)
            #expect(sys(151, 8) == 2)  // setfsuid: the old one, and not 8, one it has not
            #expect(sys(175) == 2)
            #expect(sys(144, 4) == -1)  // setgid: 4 it has not
            #expect(sys(144, 1) == 0)  // its real one: the effective one only
            #expect(resgid() == [1, 1, 3])
            #expect(sys(143, reg(-1), 3) == 0)  // setregid: the effective to the saved one
            #expect(resgid() == [1, 3, 3])
            #expect(sys(149, 9, reg(-1), reg(-1)) == -1)  // setresgid: 9 it has not
            #expect(sys(176) == 1 && sys(177) == 3)
            #expect(sys(152, 6) == 3)  // setfsgid: the old one, unchanged
            #expect(sys(177) == 3)
            groups.storeBytes(of: UInt64(0), as: UInt64.self)
            #expect(sys(158, 0, 0) == 3)  // getgroups: how many
            #expect(sys(158, 2, addr(groups)) == -22)  // too little room
            #expect(sys(158, 4, addr(groups)) == 3)
            #expect((0..<3).map { groups.load(fromByteOffset: 4 * $0, as: UInt32.self) } == [2, 5, 5])
            #expect(sys(159, 0, 0) == -1)  // setgroups: CAP_SETGID's only (EPERM)
            #expect(sys(158, 0, 0) == 3)
            // capabilities: none for a non-root guest
            let hdr = b.buf(8)
            let data = b.buf(24)
            hdr.storeBytes(of: UInt32(0x2008_0522), as: UInt32.self)
            #expect(sys(90, addr(hdr), addr(data)) == 0)
            #expect(data.load(as: UInt32.self) == 0)
            sys_set_ids("0:0:0:0:0:0")  // (root again: no call does that for a process that is not)
            #expect(sys(90, addr(hdr), addr(data)) == 0)
            #expect(data.load(as: UInt32.self) == 0xffff_ffff)
            #expect(data.load(fromByteOffset: 12, as: UInt32.self) == 0x1ff)
            hdr.storeBytes(of: UInt32(0x1998_0330), as: UInt32.self)  // version 1: one set
            #expect(sys(90, addr(hdr), addr(data)) == 0)
            #expect(sys(91, addr(hdr), addr(data)) == 0)  // capset: accepted
            hdr.storeBytes(of: UInt32(1), as: UInt32.self)
            #expect(sys(90, addr(hdr), 0) == 0)  // a probe: the version it should have used
            #expect(hdr.load(as: UInt32.self) == 0x2008_0522)
            hdr.storeBytes(of: UInt32(1), as: UInt32.self)
            #expect(sys(90, addr(hdr), addr(data)) == -22)
            sys_set_ids("10:11:12:13:14:15")
            #expect(resuid() == [10, 11, 12] && resgid() == [13, 14, 15])
        }

        // capabilities as Linux's root has them: an effective uid leaving 0 takes the effective ones, coming back
        // gives them again while permitted; all three uids leaving 0, none permitted; an fs uid leaving 0 the
        // filesystem ones; capset only lowers them; an exec's by its real and effective uids
        @Test func capabilitiesFollowTheUids() {
            let b = Box()
            let hdr = b.buf(8)
            let data = b.buf(24)
            hdr.storeBytes(of: UInt32(0x2008_0522), as: UInt32.self)
            func caps() -> [UInt64] {  // effective, permitted, inheritable
                #expect(sys(90, addr(hdr), addr(data)) == 0)
                return (0..<3).map { k in UInt64(data.load(fromByteOffset: 4 * k, as: UInt32.self)) | UInt64(data.load(fromByteOffset: 12 + 4 * k, as: UInt32.self)) << 32 }
            }
            func set(_ e: UInt64, _ p: UInt64, _ i: UInt64) -> Int64 {
                for (k, v) in [e, p, i].enumerated() {
                    data.storeBytes(of: UInt32(truncatingIfNeeded: v), toByteOffset: 4 * k, as: UInt32.self)
                    data.storeBytes(of: UInt32(truncatingIfNeeded: v >> 32), toByteOffset: 12 + 4 * k, as: UInt32.self)
                }
                return sys(91, addr(hdr), addr(data))
            }
            let all: UInt64 = 0x1ff_ffff_ffff
            let fs: UInt64 = 0x1_0800_021f
            defer { sys_set_ids("0:0:0:0:0:0") }
            sys_set_ids("0:0:0:0:0:0")
            #expect(caps() == [all, all, 0])
            #expect(sys(147, reg(-1), 1000, reg(-1)) == 0)  // seteuid(1000): none effective, all still permitted
            #expect(caps() == [0, all, 0])
            #expect(sys(147, reg(-1), 0, reg(-1)) == 0)  // back to 0: those permitted effective again
            #expect(caps() == [all, all, 0])
            #expect(sys(151, 1000) == 0)  // setfsuid(1000): the filesystem ones not effective
            #expect(caps() == [all & ~fs, all, 0])
            #expect(sys(151, 0) == 1000)  // back: effective again
            #expect(caps() == [all, all, 0])
            let setuid: UInt64 = 1 << 7
            #expect(set(all & ~setuid, all & ~setuid, setuid) == 0)  // capset: CAP_SETUID dropped, inheritable as permitted
            #expect(caps() == [all & ~setuid, all & ~setuid, setuid])
            #expect(set(all, all, 0) == -1)  // not raised again
            #expect(set(all & ~setuid, all & ~setuid & ~1, 0) == -1)  // none effective that is not permitted
            #expect(sys(146, 1000) == -1)  // no CAP_SETUID, though uid 0: only among the ids it has
            #expect(sys(144, 1000) == 0)  // CAP_SETGID still
            #expect(set(0, all & ~setuid, 0) == 0)
            #expect(caps() == [0, all & ~setuid, 0])
            #expect(sys(146, 0) == 0)  // (its own: allowed)
            sys_set_ids("0:0:0:0:0:0")
            #expect(sys(146, 1000) == 0)  // setuid(1000) as root: all three leave 0, none permitted
            #expect(caps() == [0, 0, 0])
            #expect(sys(147, reg(-1), 0, reg(-1)) == -1)
            sys_set_ids("1000:0:0:0:0:0")  // a setuid-root program: all of them
            #expect(caps() == [all, all, 0])
            sys_set_ids("0:1000:1000:0:0:0")  // root running a set-user-ID program of 1000: permitted, not effective
            #expect(caps() == [0, all, 0])
            #expect(sys(147, 1000, reg(-1), reg(-1)) == 0)  // its real one leaving 0 too: none
            #expect(caps() == [0, 0, 0])
        }

        // an exec's capabilities with a program's file capabilities, as Linux's cap_bprm_creds_from_file gives them:
        // permitted the file's the bounding set has and its inheritable ones the thread's has, effective with the
        // file's bit; a file's effective ones the bounding set lacks no exec (EPERM); root keeps root's, but for a
        // set-user-ID-root program run by another; no_new_privs no more than was permitted; the ambient set cleared
        @Test func fileCapabilitiesAtExec() {
            let all: UInt64 = 0x1ff_ffff_ffff
            let docker: UInt64 = 0xa804_25fb
            let raw: UInt64 = 1 << 13
            let admin: UInt64 = 1 << 21
            let chown: UInt64 = 1
            func exec(_ ids: String, prm: UInt64 = 0, inh: UInt64 = 0, amb: UInt64 = 0, bnd: UInt64 = 0xa804_25fb, nnp: Bool = false, _ file: [UInt64]?) -> (Int32, [UInt64]) {
                var out = [UInt64](repeating: 0, count: 3)
                let r =
                    file.map { f in f.withUnsafeBufferPointer { dkl_test_exec_caps(ids, prm, inh, amb, bnd, nnp ? 1 : 0, $0.baseAddress, &out) } }
                    ?? dkl_test_exec_caps(ids, prm, inh, amb, bnd, nnp ? 1 : 0, nil, &out)
                return (r, out)
            }
            let user = "1000:1000:1000:1000:1000:1000"
            let root = "0:0:0:0:0:0"
            #expect(exec(user, nil) == (0, [0, 0, 0]))
            #expect(exec(user, [1, raw, 0]) == (3, [raw, raw, 0]))  // +ep: a secure exec, permitted grown
            #expect(exec(user, [0, raw, 0]) == (3, [0, raw, 0]))  // +p
            #expect(exec(user, [1, admin, 0]).0 == -1)  // +ep beyond the bounding set
            #expect(exec(user, [0, admin, 0]) == (0, [0, 0, 0]))  // +p beyond it: none
            #expect(exec(user, inh: raw, [1, 0, raw]) == (3, [raw, raw, 0]))  // +ei with the thread's inheritable
            #expect(exec(user, inh: raw, amb: raw, nil) == (0, [raw, raw, raw]))  // ambient, no file capabilities
            #expect(exec(user, inh: raw, amb: raw, [1, chown, 0]) == (3, [chown, chown, 0]))  // cleared by them
            #expect(exec(user, nnp: true, [1, raw, 0]) == (1, [0, 0, 0]))  // no_new_privs
            #expect(exec(root, prm: docker, bnd: docker, [1, raw, 0]) == (0, [docker, docker, 0]))  // root's own
            #expect(exec(root, prm: docker, bnd: docker, [1, admin, 0]).0 == -1)  // (for root too)
            #expect(exec("1000:0:0:1000:1000:1000", bnd: docker, [1, raw, 0]) == (3, [raw, raw, 0]))  // set-user-ID root: the file's alone
            #expect(exec("1000:0:0:1000:1000:1000", bnd: docker, nil) == (3, [docker, docker, 0]))
            #expect(exec("0:1000:1000:0:0:0", bnd: all, [1, raw, 0]) == (2, [all, all, 0]))  // real uid 0: root's, effective by the file's bit
        }

        @Test func unameIsLinuxOnTheContainersHost() {
            let b = Box()
            let u = b.buf(6 * 65)
            sys_set_hostname("web-1")
            #expect(sys(160, addr(u)) == 0)
            #expect(cstring(u) == "Linux")
            #expect(cstring(u + 65) == "web-1")
            #expect(cstring(u + 130) == "6.8.0-dockless")
            #expect(cstring(u + 260) == "aarch64")
            var out = [CChar](repeating: 0, count: 64)
            sys_hostname(&out, 64)
            #expect(str(out) == "web-1")
            sys_set_hostname("")
            sys_hostname(&out, 64)
            #expect(!str(out).isEmpty)  // the Mac's
        }

        // (resource limits are a process's, vm/limits.c's: the integration tests' rlimits)
        @Test func usage() {
            let b = Box()
            let ru = b.buf(144)
            #expect(sys(165, 0, addr(ru)) == 0)
            #expect(sys(165, reg(-1), addr(ru)) == 0)
            let t = b.buf(32)
            #expect(sys(153, addr(t)) > 0)  // times
            #expect(sys(153, 0) > 0)
            let si = b.buf(112)
            #expect(sys(179, addr(si)) == 0)  // sysinfo
            #expect(si.load(fromByteOffset: 32, as: UInt64.self) == ProcessInfo.processInfo.physicalMemory)  // totalram
            #expect(si.load(fromByteOffset: 104, as: UInt32.self) == 1)
            let mask = b.buf(8)
            #expect(sys(123, 0, 8, addr(mask)) == 8)  // sched_getaffinity
            #expect(mask.load(as: UInt64.self).nonzeroBitCount == min(64, ProcessInfo.processInfo.processorCount))
            #expect(sys(123, 0, 4, addr(mask)) == -22)
            #expect(sys(122, 0, 8, addr(mask)) == 0)
            #expect(sys(124) == 0)
            let old = sys(166, 0o27)  // umask
            #expect(sys(166, UInt64(old)) == 0o27)
            #expect(sys(155, 0) == Int64(getpgrp()))
        }

        @Test func clocks() {
            let b = Box()
            let ts = b.buf(16)
            for id: UInt64 in [0, 1, 2, 3, 4, 7] { #expect(sys(113, id, addr(ts)) == 0) }
            #expect(sys(114, 1, addr(ts)) == 0)
            #expect(ts.load(fromByteOffset: 8, as: Int64.self) == 1000)
            #expect(sys(114, 1, 0) == 0)
            let tv = b.buf(16)
            let tz = b.buf(8)
            tz.storeBytes(of: UInt64.max, as: UInt64.self)
            #expect(sys(169, addr(tv), addr(tz)) == 0)
            #expect(tv.load(as: Int64.self) > 1_700_000_000)
            #expect(tz.load(as: UInt64.self) == 0)
            ts.storeBytes(of: Int64(0), as: Int64.self)
            ts.storeBytes(of: Int64(1000), toByteOffset: 8, as: Int64.self)
            #expect(sys(101, addr(ts), 0) == 0)  // nanosleep
            #expect(sys(115, 1, 0, addr(ts), 0) == 0)  // clock_nanosleep, relative
            ts.storeBytes(of: Int64(1), as: Int64.self)  // TIMER_ABSTIME, long past
            #expect(sys(115, 1, 1, addr(ts), 0) == 0)
            var now = timespec()
            clock_gettime(CLOCK_REALTIME, &now)
            ts.storeBytes(of: Int64(now.tv_sec), as: Int64.self)
            ts.storeBytes(of: Int64(now.tv_nsec) + 1_000_000, toByteOffset: 8, as: Int64.self)
            #expect(sys(115, 0, 1, addr(ts), 0) == 0)  // a millisecond ahead
        }

        @Test func prctlAnswersWhatEntrypointsAsk() {
            let b = Box()
            let name = b.buf(16)
            #expect(sys(167, 16, addr(name)) == 0)  // PR_GET_NAME
            #expect(cstring(name) == "dockless")
            #expect(sys(167, 3) == 1)  // PR_GET_DUMPABLE
            #expect(sys(167, 23, 10) == 1)  // PR_CAPBSET_READ
            #expect(sys(167, 23, 41) == -22)
            sys_set_caps(0xa804_25fb)  // a bounding set (Docker's default): root's capabilities only those
            #expect(sys(167, 23, 2) == 0 && sys(167, 23, 1) == 1)
            let hdr = b.buf(8)
            let data = b.buf(24)
            hdr.storeBytes(of: UInt32(0x2008_0522), as: UInt32.self)
            #expect(sys(90, addr(hdr), addr(data)) == 0 && data.load(as: UInt32.self) == 0xa804_25fb)
            #expect(sys(167, 24, 1) == 0 && sys(167, 23, 1) == 0)  // PR_CAPBSET_DROP (CAP_SETPCAP's)
            #expect(sys(167, 24, 41) == -22)
            sys_set_ids("1000:1000:1000:1000:1000:1000")
            #expect(sys(167, 24, 0) == -1 && sys(167, 23, 0) == 1)  // without CAP_SETPCAP: EPERM
            sys_set_ids("0:0:0:0:0:0")
            #expect(sys(167, 39) == 0)  // PR_GET_NO_NEW_PRIVS
            #expect(sys(167, 38, 2) == -22)  // PR_SET_NO_NEW_PRIVS takes 1 only
            #expect(sys(167, 38, 1) == 0 && sys(167, 39) == 1)  // and keeps it (exec then ignores set-ID bits)
            #expect(sys(167, 27) == 0)
            #expect(sys(167, 47, 1) == 0)
            #expect(sys(167, 15, b.c("x")) == 0)  // PR_SET_NAME, read back
            #expect(sys(167, 16, addr(name)) == 0 && cstring(name) == "x")
            #expect(sys(167, 4, 0) == 0 && sys(167, 3) == 0 && sys(167, 4, 2) == -22 && sys(167, 4, 1) == 0)  // PR_SET_DUMPABLE: 0 or 1
            #expect(sys(167, 30) == 50000 && sys(167, 29, 1000) == 0 && sys(167, 30) == 1000)  // the timer slack
            #expect(sys(167, 29, 0) == 0 && sys(167, 30) == 50000)  // (0: the default again)
            #expect(sys(167, 34) == 2 && sys(167, 33, 1, 1) == 0 && sys(167, 34) == 1)  // PR_MCE_KILL
            #expect(sys(167, 42) == 0 && sys(167, 41, 1) == 0 && sys(167, 42) == 1 && sys(167, 41, 0) == 0)  // THP
            #expect(sys(167, 14, 1) == -22 && sys(167, 13) == 0)  // PR_SET_TIMING: statistical only
            #expect(sys(167, 47, 2, 5) == -1)  // PR_CAP_AMBIENT_RAISE: not inheritable
            #expect(sys(167, 47, 1, 99) == -22)
            #expect(sys(167, 0x5961_6d61, 0) == 0)  // PR_SET_PTRACER: accepted
            #expect(sys(167, 0) == -22 && sys(167, 0xcafe_babe) == -22)  // an option Linux has not: EINVAL
            for o in [17, 18, 48, 49, 71, 78] { #expect(sys(167, UInt64(o)) == -22, "\(o)") }  // none (6.8's), or later
            for o in [5, 9, 11, 19, 25, 43, 45, 50, 63, 69] { #expect(sys(167, UInt64(o)) == -22, "\(o)") }  // not arm64's, or no SVE, SME
            for o in [1, 4, 36] { #expect(sys(167, UInt64(o)) == 0, "\(o)") }  // taken
            for o in [2, 37, 40] { #expect(sys(167, UInt64(o)) == -14, "\(o)") }  // (where to write: none)
            // what this kernel has not (seccomp, pointer authentication, tagged addresses, syscall user dispatch,
            // core scheduling, MDWE, KSM): EINVAL
            for o in [21, 22, 54, 55, 56, 59, 60, 61, 62, 65, 66, 67, 68] { #expect(sys(167, UInt64(o)) == -22, "\(o)") }
            #expect(sys(167, 0x5356_4d41, 0) == 0)  // PR_SET_VMA
        }

        @Test func memoryProbesAndRandomness() {
            let b = Box()
            let g = GuestProcess(b)
            let page: UInt64 = 0x2000_0000
            #expect(g.call(222, page, 3 * 16384, 3, 0x32, reg(-1)) == Int64(page))
            #expect(g.call(215, page + 16384, 16384) == 0)  // a hole in the middle
            let vec = g.alloc(4)
            g.store(page, UInt8(1))
            #expect(g.call(232, page, 16384, vec) == 0)  // mincore
            #expect(g.load(vec, as: UInt8.self) == 1)
            #expect(g.call(232, page + 16384, 4096, vec) == -12)  // nothing mapped: ENOMEM
            #expect(g.call(232, page, 3 * 16384, vec) == -12)  // the same hole on a longer walk
            let r = b.buf(32)
            #expect(sys(278, addr(r), 32, 0) == 32)  // getrandom
            #expect(UnsafeRawBufferPointer(start: r, count: 32).contains { $0 != 0 })
            #expect(sys(99, 0) == -38)  // set_robust_list
            #expect(sys(293, 0) == -38)  // rseq
            #expect(sys(450) == -38)  // unknown
            #expect(sys(-1) == -38)
        }

        @Test func procCleanup() throws {
            let b = Box()
            var out = [CChar](repeating: 0, count: 4096)
            try #require(proc_path("/proc", &out, 1) == 0)
            let dir = str(out)
            try #require(dir.hasPrefix(b.priv + "/proc-"))
            try #require(proc_path("/proc/sys/net/core/somaxconn", &out, 1) == 0)
            let fm = FileManager.default
            let threads = dir + "-threads"
            try fm.createDirectory(atPath: threads, withIntermediateDirectories: false)
            try Data().write(to: URL(fileURLWithPath: threads + "/1-status"))
            try Data().write(to: URL(fileURLWithPath: b.priv + "/keep"))
            proc_cleanup()
            proc_cleanup()
            #expect(try fm.contentsOfDirectory(atPath: b.priv) == ["keep"])
            #expect(proc_dir_ready() == 0)
            #expect(proc_path("/proc", &out, 1) == -2)
            #expect(sys_cpu_path("online", &out) == -2)
            #expect(try fm.contentsOfDirectory(atPath: b.priv) == ["keep"])
        }

        @Test func procFilesForThisProcess() throws {
            let b = Box()
            b.dir("/usr/bin")
            b.file("/usr/bin/app", mode: 0o755)
            dkl_test_set_exe("/usr/bin/app")
            sys_set_hostname("h1")
            func file(_ guest: String) -> String? {
                var out = [CChar](repeating: 0, count: 4096)
                return proc_path(guest, &out, 1) == 0 ? b.text(str(out)) : nil
            }
            #expect(file("/proc/self/stat")?.hasPrefix("\(getpid()) (app) R ") == true)
            #expect(file("/proc/\(getpid())/stat")?.hasPrefix("\(getpid()) (app)") == true)
            #expect(file("/proc/thread-self/status")?.contains("Name:\tapp\n") == true)
            #expect(file("/proc/self/cmdline") == "/usr/bin/app\0")
            #expect(file("/proc/meminfo")?.hasPrefix("MemTotal: ") == true)
            #expect(file("/proc/cpuinfo")?.components(separatedBy: "processor\t:").count == ProcessInfo.processInfo.processorCount + 1)
            #expect(file("/proc/stat")?.contains("cpu0 ") == true)
            #expect(file("/proc/uptime")?.hasSuffix(" 0.00\n") == true)
            #expect(file("/proc/loadavg") == "0.00 0.00 0.00 1/1 1\n")
            #expect(file("/proc/version")?.hasPrefix("Linux version 6.8.0-dockless") == true)
            #expect(file("/proc/self/cgroup") == "0::/\n")
            #expect(file("/proc/self/mountinfo")?.contains("overlay") == true)
            let mounts =
                "overlay / overlay rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                + "cgroup /sys/fs/cgroup cgroup2 ro,nosuid,nodev,noexec,relatime 0 0\n"
            #expect(file("/proc/self/mounts") == mounts)
            #expect(file("/proc/mounts") == mounts)
            #expect(file("/proc/sys/kernel/hostname") == "h1\n")
            #expect(file("/proc/sys/kernel/ostype") == "Linux\n")
            #expect(file("/proc/sys/kernel/osrelease") == "6.8.0-dockless\n")
            #expect(file("/proc/sys/kernel/version") == "#1 SMP dockless\n")
            #expect(file("/proc/sys/kernel/pid_max") == "4194304\n")
            #expect(file("/proc/sys/vm/overcommit_memory") == "1\n")
            #expect(file("/proc/sys/net/core/somaxconn") == "4096\n")
            #expect(file("/proc/sys/net/core/nothing") == nil)
            #expect(file("/proc/nothing") == nil)
            var out = [CChar](repeating: 0, count: 4096)
            // /proc/sys's directories are directories, listing what is in them (a path through them resolves)
            func dir(_ guest: String) -> [String]? {
                var isDir: ObjCBool = false
                guard proc_path(guest, &out, 1) == 0, FileManager.default.fileExists(atPath: str(out), isDirectory: &isDir), isDir.boolValue else { return nil }
                return (try? FileManager.default.contentsOfDirectory(atPath: str(out)))?.sorted()
            }
            #expect(dir("/proc/sys") == ["fs", "kernel", "net", "vm"])
            #expect(dir("/proc/sys/") == ["fs", "kernel", "net", "vm"])
            #expect(
                dir("/proc/sys/kernel") == [
                    "cap_last_cap", "core_pattern", "domainname", "hostname", "msgmax", "msgmnb", "msgmni", "osrelease", "ostype", "pid_max", "random", "sem", "shmall",
                    "shmmax", "shmmni", "tainted", "threads-max", "version",
                ])
            #expect(dir("/proc/sys/kernel/random") == ["entropy_avail", "poolsize"])
            #expect(dir("/proc/sys/net") == ["core"])
            #expect(dir("/proc/sys/net/core") == ["somaxconn"])
            #expect(dir("/proc/sys/vm") == ["overcommit_memory"])
            #expect(
                dir("/proc/sys/fs") == [
                    "aio-max-nr", "inotify", "mqueue", "pipe-max-size", "pipe-user-pages-hard", "pipe-user-pages-soft", "protected_fifos", "protected_hardlinks",
                    "protected_regular", "protected_symlinks",
                ])
            #expect(dir("/proc/sys/fs/inotify") == ["max_queued_events", "max_user_instances", "max_user_watches"])
            #expect(dir("/proc/sys/fs/mqueue") == ["msg_default", "msg_max", "msgsize_default", "msgsize_max", "queues_max"])
            #expect(dir("/proc/sys/dev") == nil)
            #expect(proc_path("/proc/sys/net/core/somaxconn/", &out, 1) == -20)  // ENOTDIR: a file's name with a slash
            #expect(proc_path("/proc/self", &out, 1) == 0)
            #expect(str(out).hasPrefix(b.priv + "/proc-"))
            #expect(proc_path("/proc/self/fd/3", &out, 1) == 0 && str(out) == "/dev/fd/3")
            #expect(proc_path("/proc/self/fd", &out, 1) == 0 && str(out) == "/dev/fd")
            #expect(proc_path("/proc/self/exe", &out, 1) == 0 && str(out) == b.host("/usr/bin/app"))
            #expect(proc_path("/proc/self/root", &out, 1) == 0 && str(out) == b.root)
            #expect(proc_path("/proc/self/cwd", &out, 1) == 0)
            #expect(b.resolve("/proc/meminfo").0 == 0)  // the same through path resolution
            // readlink of /proc/self/exe and of an fd, without a VM's own /proc
            let target = b.buf(256)
            #expect(sys(78, atFdcwd, b.c("/proc/self/exe"), addr(target), 256) == 12)
            #expect(cstring(target, 12) == "/usr/bin/app")
            let fd = b.open("/usr/bin/app")
            #expect(sys(78, atFdcwd, b.c("/proc/self/fd/\(fd)"), addr(target), 256) == 12)
            #expect(cstring(target, 12) == "/usr/bin/app")
            #expect(sys(78, atFdcwd, b.c("/proc/self/fd/9999"), addr(target), 256) == -2)
            sys_close(fd)
        }

        @Test func resolvConfKeepsIPv4NameServers() {
            let b = Box()
            #expect(String(cString: sys_private_dir()) == b.priv)
            sys_prepare_resolv()
            let text = b.text(b.priv + "/resolv.conf") ?? ""
            let lines = text.split(separator: "\n")
            #expect(!lines.isEmpty)
            for l in lines {
                #expect(l.hasPrefix("nameserver "))
                var a = in_addr()
                #expect(inet_pton(AF_INET, String(l.dropFirst(11)), &a) == 1)
            }
        }
    }
}
