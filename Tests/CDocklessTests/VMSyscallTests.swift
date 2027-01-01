// System calls as a VM task makes them (vm/syscall.c's vm_syscall): guest addresses in the task's own
// address space, guest fd numbers, the calls vm/ answers itself and the ones it passes on to sys/.
import CDockless
import Foundation
import Testing

/// a process with one task and an address space, its working directory the box's root; guest memory
/// for the calls' buffers comes from one mapping
final class GuestProcess: @unchecked Sendable {
    let m: OpaquePointer
    let p: OpaquePointer
    let t: OpaquePointer
    let pid: Int32
    private var next: UInt64 = 0x1000_0000

    // its own session's leader, or (forkedFrom: the parent's pid, a session leader's) in that one's group and session
    init(_ b: Box, pid: Int32 = 7000, parent: OpaquePointer? = nil, forkedFrom: Int32? = nil) {
        dkl_test_vm_memory()
        self.pid = pid
        m = mm_new()!
        _ = vm_mmap(m, next, 1 << 20, 3, 0x32, -1, 0)  // MAP_FIXED | MAP_ANONYMOUS | MAP_PRIVATE
        p = dkl_test_proc_new(pid, forkedFrom ?? pid, forkedFrom ?? pid, parent, m)!
        dkl_test_proc_set_cwd(p, b.root)
        t = dkl_test_task_new(p, pid)!
    }

    deinit {
        dkl_test_proc_free(p)
        mm_put(m)
    }

    @discardableResult func call(_ nr: Int32, _ a: UInt64...) -> Int64 {
        let r = a + [UInt64](repeating: 0, count: 6 - a.count)
        return dkl_test_vm_syscall(t, nr, r[0], r[1], r[2], r[3], r[4], r[5], nil)
    }

    /// guest memory of n bytes, zeroed and present
    func alloc(_ n: Int) -> UInt64 {
        let a = next
        next += UInt64((n + 15) & ~15)
        var p = a & ~4095
        while p < a + UInt64(n) {
            #expect(fault_in(m, p, 1) == 0)
            p += 4096
        }
        return a
    }

    func string(_ s: String) -> UInt64 {
        let n = s.utf8.count + 1
        let a = alloc(n)
        let result = s.withCString { user_write(m, a, $0, n) }
        #expect(result == 0)
        return a
    }

    func u64(_ v: UInt64...) -> UInt64 {
        let a = alloc(8 * v.count)
        #expect(user_write(m, a, v, 8 * v.count) == 0)
        return a
    }

    func read(_ va: UInt64, _ n: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: n)
        #expect(user_read(m, va, &bytes, n) == 0)
        return String(decoding: bytes, as: UTF8.self)
    }

    func load<T: FixedWidthInteger>(_ va: UInt64, as: T.Type) -> T { guestLoad(m, va, as: T.self) }
    func store<T: FixedWidthInteger>(_ va: UInt64, _ value: T) { guestStore(m, va, value) }
}

private func bit(_ sig: Int32) -> UInt64 { 1 << UInt64(sig - 1) }

extension Engine {
    @Suite struct VMSyscallTests {
        @Test func memoryCalls() {
            let b = Box()
            let g = GuestProcess(b)
            let a = UInt64(bitPattern: g.call(222, 0, 8192, 3, 0x22, reg(-1), 0))  // mmap
            #expect(a > 0 && a % 4096 == 0)
            #expect(UInt64(bitPattern: g.call(216, a, 8192, 4096, 0, 0)) == a)  // mremap: shrink
            #expect(g.call(226, a, 4096, 1) == 0)  // mprotect
            #expect(g.call(226, 1 << 48, 4096, 1) == -12)
            #expect(g.call(233, a, 4096, 4) == 0)  // madvise
            #expect(g.call(233, 1 << 48, 4096, 4) == -12)  // (no area there: ENOMEM, as Linux)
            #expect(g.call(215, a, 4096) == 0)  // munmap
            #expect(g.call(215, a + 1, 4096) == -22)
            #expect(fault_in(g.m, a, 0) == -14)
            #expect(g.call(222, 0, 4096, 1, 2, 77, 0) == -9)  // a file mapping of no guest fd
            #expect(g.call(214, 0) == 0)  // brk: none in an address space with no program
            // a shared file mapping, synced
            let f = b.file("/data", String(repeating: "a", count: 100))
            let fd = g.call(56, atFdcwd, g.string("/data"), 2)
            #expect(fd >= 0)
            let s = UInt64(bitPattern: g.call(222, 0, 4096, 3, 1, UInt64(fd), 0))
            #expect(fault_in(g.m, s, 1) == 0)
            g.store(s, UInt8(ascii: "Z"))
            #expect(g.call(227, s, 4096, 4) == 0)  // msync
            #expect(b.text(f)?.hasPrefix("Za") == true)
            #expect(g.call(227, 1 << 48, 1, 4) == -12)
        }

        // kill and tkill as Linux allows them: root anything; another uid only a process whose real or saved
        // uid is its real or effective one; SIGCONT within the session
        @Test func signalPermissions() {
            let b = Box()
            let root = GuestProcess(b, pid: 7300)
            let user = GuestProcess(b, pid: 7301, parent: root.p, forkedFrom: 7300)
            let other = GuestProcess(b, pid: 7302, parent: root.p, forkedFrom: 7300)
            #expect(user.call(146, 1000) == 0)  // setuid
            #expect(other.call(146, 2000) == 0)
            #expect(user.call(129, 7302, 0) == -1)  // kill: EPERM
            #expect(user.call(129, 7300, 0) == -1)
            #expect(user.call(130, 7302, 0) == -1)  // tkill
            #expect(user.call(131, 7302, 7302, 0) == -1)  // tgkill
            #expect(user.call(129, 7302, 18) == 0)  // SIGCONT, in the session
            #expect(user.call(129, 7301, 0) == 0)
            #expect(user.call(129, reg(-7300), 0) == 0)  // a group: those of it it may
            #expect(root.call(129, 7302, 0) == 0)
            #expect(root.call(130, 7301, 0) == 0)
            // root without CAP_KILL (capset dropped it): only as another uid may, though its uid is 0
            let hdr = root.alloc(8)
            let data = root.alloc(24)
            root.store(hdr, UInt32(0x2008_0522))
            #expect(root.call(90, hdr, data) == 0)
            let eff = root.load(data, as: UInt32.self)
            root.store(data, eff & ~(1 << 5))  // CAP_KILL not effective
            #expect(root.call(91, hdr, data) == 0)
            #expect(root.call(129, 7302, 0) == -1)
            #expect(root.call(131, 7301, 7301, 0) == -1)
            #expect(root.call(129, 7302, 18) == 0)  // SIGCONT, in the session, still
        }

        // the container's pid 1 takes from its own processes only what it has a handler for (or has blocked)
        @Test func initTakesOnlyHandledSignals() {
            let b = Box()
            let initp = GuestProcess(b, pid: 1)
            let child = GuestProcess(b, pid: 7500, parent: initp.p)
            dkl_test_set_init(initp.p)
            defer { dkl_test_set_init(nil) }
            #expect(child.call(129, 1, 15) == 0)  // SIGTERM, no handler: taken, dropped
            #expect(child.call(129, 1, 9) == 0)  // SIGKILL never has one
            #expect(child.call(130, 1, 15) == 0)  // tkill alike
            #expect(dkl_test_proc_pending(initp.p) & (bit(15) | bit(9)) == 0)
            #expect(dkl_test_task_pending(initp.t) & bit(15) == 0)
            #expect(initp.call(134, 10, initp.u64(0x1234, 0x0400_0000, 0x5678, 0), 0, 8) == 0)  // a handler for SIGUSR1
            #expect(child.call(129, 1, 10) == 0)
            #expect(dkl_test_proc_pending(initp.p) & bit(10) != 0)
            #expect(initp.call(134, 10, initp.u64(0, 0, 0, 0), 0, 8) == 0)  // its handler gone before it comes:
            #expect(dkl_test_deliver_dropped(initp.t) == 1)  // dropped then, pid 1 alive
            #expect(initp.call(135, 0, initp.u64(bit(1)), 0, 8) == 0)  // SIGHUP blocked: queued for when it is not
            #expect(child.call(129, 1, 1) == 0)
            #expect(dkl_test_proc_pending(initp.p) & bit(1) != 0)
            #expect(dkl_test_proc_guest_sent(initp.p) & bit(1) != 0)
            #expect(initp.call(135, 1, initp.u64(bit(1)), 0, 8) == 0)  // unblocked with no handler set meanwhile:
            #expect(dkl_test_deliver_dropped(initp.t) == 1)  // dropped as it comes, pid 1 alive
            #expect(initp.call(135, 0, initp.u64(bit(15)), 0, 8) == 0)  // SIGTERM blocked: the host's (docker stop),
            control_signal(15)
            #expect(child.call(129, 1, 15) == 0)  // then a process's, coalescing with it:
            #expect(dkl_test_proc_guest_sent(initp.p) & bit(15) == 0)  // still the host's, not to be dropped
            #expect(initp.call(135, 0, initp.u64(bit(12)), 0, 8) == 0)  // SIGUSR2 blocked, a process's,
            #expect(child.call(129, 1, 12) == 0)
            #expect(dkl_test_proc_guest_sent(initp.p) & bit(12) != 0)
            #expect(initp.call(137, initp.u64(bit(12)), 0, initp.u64(0, 1_000_000), 8) == 12)  // taken by sigtimedwait:
            #expect(dkl_test_proc_guest_sent(initp.p) & bit(12) == 0)  // its mark with it (a later one is not dropped)
        }

        // kill(-1): every process but pid 1 and the caller's own (the suite is serialized: no other test's
        // processes are in the table)
        // a zombie is there until reaped: kill of it 0 (nothing comes of it), as Linux's
        @Test func killAZombie() {
            let b = Box()
            let parent = GuestProcess(b, pid: 7600)
            let z = GuestProcess(b, pid: 7601, parent: parent.p, forkedFrom: 7600)
            dkl_test_proc_state(z.p, 1, 0)
            #expect(parent.call(129, 7601, 0) == 0)
            #expect(parent.call(129, 7601, 15) == 0)
            #expect(dkl_test_proc_pending(z.p) & bit(15) == 0)
            #expect(parent.call(129, 7602, 0) == -3)
        }

        @Test func killEveryProcess() {
            let b = Box()
            let initp = GuestProcess(b, pid: 1)
            let caller = GuestProcess(b, pid: 7400, parent: initp.p)
            let other = GuestProcess(b, pid: 7401, parent: initp.p)
            #expect(caller.call(129, reg(-1), 12) == 0)  // SIGUSR2
            #expect(dkl_test_proc_pending(other.p) & bit(12) != 0)
            #expect(dkl_test_proc_pending(caller.p) & bit(12) == 0)
            #expect(dkl_test_proc_pending(initp.p) & bit(12) == 0)
            #expect(other.call(146, 1000) == 0)  // (another uid: none it may signal but still 0, as Linux's)
            #expect(other.call(129, reg(-1), 0) == 0)
        }

        @Test func pidfdSharesAnOpenDescription() throws {
            let b = Box()
            b.file("/data", "abc")
            let caller = GuestProcess(b, pid: 7100)
            let target = GuestProcess(b, pid: 7101, parent: caller.p, forkedFrom: 7100)
            let targetfd = target.call(56, atFdcwd, target.string("/data"), 0)
            try #require(targetfd >= 0)
            let pidfd = caller.call(434, 7101, 0)
            try #require(pidfd >= 0)
            #expect(caller.call(438, UInt64(pidfd), UInt64(targetfd), 1) == -22)
            #expect(caller.call(438, UInt64(pidfd), 10000, 0) == -9)
            let copy = caller.call(438, UInt64(pidfd), UInt64(targetfd), 0)
            try #require(copy >= 0)
            #expect(caller.call(25, UInt64(copy), 1) == 1)  // F_GETFD, FD_CLOEXEC
            let a = caller.alloc(1)
            let b2 = target.alloc(1)
            #expect(caller.call(63, UInt64(copy), a, 1) == 1)
            #expect(caller.read(a, 1) == "a")
            #expect(target.call(63, UInt64(targetfd), b2, 1) == 1)
            #expect(target.read(b2, 1) == "b")
            #expect(caller.call(438, UInt64(copy), UInt64(targetfd), 0) == -9)
            #expect(target.call(57, UInt64(targetfd)) == 0)
            #expect(caller.call(63, UInt64(copy), a, 1) == 1)
            #expect(caller.read(a, 1) == "c")
            #expect(caller.call(146, 1000) == 0)
            #expect(caller.call(438, UInt64(pidfd), UInt64(targetfd), 0) == -1)  // access check precedes fd lookup
            dkl_test_proc_state(target.p, 1, 0)
            #expect(caller.call(438, UInt64(pidfd), UInt64(targetfd), 0) == -3)
        }

        @Test func processIdentity() {
            let b = Box()
            let parent = GuestProcess(b, pid: 7100)
            let g = GuestProcess(b, pid: 7101, parent: parent.p, forkedFrom: 7100)
            #expect(g.call(172) == 7101)  // getpid
            #expect(g.call(178) == 7101)  // gettid
            #expect(g.call(173) == 7100)  // getppid
            #expect(parent.call(173) == 0)
            #expect(g.call(155, 0) == 7100)  // getpgid: the parent's group, as forked
            #expect(g.call(154, 0, 0) == 0)  // setpgid: a group of its own
            #expect(g.call(155, 7101) == 7101)
            let c = GuestProcess(b, pid: 7102, parent: g.p, forkedFrom: 7100)
            #expect(c.call(154, 0, 7101) == 0)  // its child into it (a group of the session)
            #expect(parent.call(154, 7101, 7100) == 0)  // the parent moves its child back into its group
            #expect(g.call(157) == -1)  // setsid: not while its pid is a group's id (its child's)
            #expect(c.call(154, 0, 0) == 0)
            dkl_test_proc_state(c.p, 1, 0)  // it exits, not reaped yet: its group still there
            #expect(g.call(154, 0, 7102) == 0)
            #expect(g.call(154, 0, 7100) == 0)
            #expect(g.call(155, 0) == 7100)
            #expect(g.call(154, 0, 99998) == -1)  // no such group in the session: EPERM
            #expect(g.call(154, 0, reg(-1)) == -22)
            #expect(parent.call(154, 0, 0) == -1)  // a session leader stays where it is
            #expect(g.call(155, 99999) == -3)
            #expect(g.call(154, 99999, 0) == -3)  // nor the caller nor a child of its
            #expect(g.call(156, 0) == 7100)  // getsid
            #expect(g.call(156, 99999) == -3)
            #expect(parent.call(157) == -1)  // setsid: not by a group's leader
            #expect(g.call(157) == 7101)
            #expect(g.call(157) == -1)
            #expect(parent.call(154, 7101, 7100) == -1)  // a child in another session now
            #expect(g.call(96, 0x1234) == 7101)  // set_tid_address
            #expect(dkl_test_task_clear_tid(g.t) == 0x1234)
            #expect(g.call(141, 0, 0) == 20)  // getpriority: 20 - nice
            #expect(g.call(140, 0, 0, 5) == 0)
            #expect(g.call(141, 0, 7101) == 15)
            #expect(g.call(140, 0, 0, 100) == 0)
            #expect(dkl_test_proc_nice(g.p) == 19)
            #expect(g.call(140, 0, 0, reg(-100)) == 0)
            #expect(dkl_test_proc_nice(g.p) == -20)
            #expect(g.call(141, 3, 0) == -22)
            #expect(g.call(141, 0, 99999) == -3)
            #expect(g.call(120, 0) == 0)  // sched_getscheduler: SCHED_OTHER
            #expect(g.call(118, 0, 0) == -22 && g.call(119, 0, 0, 0) == -22)  // sched_setparam, sched_setscheduler: no param, EINVAL as Linux's
            let prio = g.alloc(4)
            g.store(prio, Int32(9))
            #expect(g.call(121, 0, prio) == 0 && g.load(prio, as: Int32.self) == 0)
            let cpu = g.alloc(8)
            #expect(g.call(168, cpu, cpu + 4) == 0)  // getcpu
            #expect(Int(g.load(cpu, as: UInt32.self)) < ProcessInfo.processInfo.processorCount)
        }

        @Test func signalMasksAndHandlers() {
            let b = Box()
            let g = GuestProcess(b)
            let act = g.u64(0x1234, 0x0400_0000, 0x5678, bit(2))  // handler, SA_RESTORER, restorer, mask
            let old = g.alloc(32)
            #expect(g.call(134, 10, act, old, 8) == 0)  // rt_sigaction
            #expect(g.call(134, 10, 0, old, 8) == 0)
            #expect(g.load(old, as: UInt64.self) == 0x1234)
            #expect(g.call(134, 9, act, 0, 8) == -22)  // SIGKILL's is not to be changed
            #expect(g.call(134, 0, 0, old, 8) == -22)
            #expect(g.call(134, 65, 0, old, 8) == -22)
            #expect(g.call(129, 7000, 12) == 0)  // kill: SIGUSR2 pending
            #expect(dkl_test_proc_pending(g.p) & bit(12) != 0)
            #expect(g.call(134, 12, g.u64(1, 0, 0, 0), 0, 8) == 0)  // now ignored: the pending one goes
            #expect(dkl_test_proc_pending(g.p) & bit(12) == 0)
            // the mask
            let set = g.u64(bit(10) | bit(9))
            let was = g.alloc(8)
            #expect(g.call(135, 0, set, was, 8) == 0)  // SIG_BLOCK (SIGKILL is not blocked)
            #expect(g.call(135, 0, 0, was, 8) == 0)
            #expect(g.load(was, as: UInt64.self) == bit(10))
            #expect(g.call(129, 7000, 10) == 0)
            let pend = g.alloc(8)
            #expect(g.call(136, pend, 8) == 0)  // rt_sigpending: blocked and pending
            #expect(g.load(pend, as: UInt64.self) == bit(10))
            #expect(g.call(135, 1, set, 0, 8) == 0)  // SIG_UNBLOCK
            #expect(g.call(135, 2, g.u64(bit(3)), 0, 8) == 0)  // SIG_SETMASK
            #expect(g.call(135, 0, 0, was, 8) == 0 && g.load(was, as: UInt64.self) == bit(3))
            #expect(g.call(135, 7, set, 0, 8) == -22)
            // sigtimedwait takes a pending one at once, or times out
            let info = g.alloc(128)
            #expect(g.call(137, g.u64(bit(10)), info, g.u64(0, 1_000_000), 8) == 10)
            #expect(g.load(info, as: Int32.self) == 10)
            #expect(dkl_test_proc_pending(g.p) & bit(10) == 0)
            #expect(g.call(137, g.u64(bit(10)), 0, g.u64(0, 1_000_000), 8) == -11)
            #expect(g.call(130, 7000, 11) == 0)  // tkill: the task's own
            #expect(g.call(137, g.u64(bit(11)), 0, 0, 8) == 11)
            #expect(g.call(131, 7000, 7000, 11) == 0)  // tgkill
            #expect(g.call(131, 99999, 7000, 0) == -3)  // the thread, but not of that process
            #expect(g.call(131, 0, 7000, 0) == -22)
            #expect(g.call(130, 0, 0) == -22)
            #expect(dkl_test_task_pending(g.t) & bit(11) != 0)
            #expect(g.call(130, 99999, 11) == -3)
            #expect(g.call(130, 7000, 99) == -22)
            #expect(g.call(129, 99999, 1) == -3)
            #expect(g.call(129, 7000, 99) == -22)
            #expect(g.call(129, 0, 0) == 0)  // its own group: there
            #expect(g.call(129, reg(-7000), 0) == 0)
            // an alternate stack
            let ss = g.u64(0x7000_0000, 0, 65536)
            let oss = g.alloc(24)
            #expect(g.call(132, ss, oss) == 0)
            #expect(g.load(oss + 8, as: UInt64.self) == 2)  // SS_DISABLE before
            #expect(dkl_test_task_altstack(g.t) == 0x7000_0000)
            #expect(g.call(132, g.u64(0, 2, 0), oss) == 0)  // disabled again
            #expect(g.load(oss, as: UInt64.self) == 0x7000_0000)
            #expect(dkl_test_task_altstack(g.t) == 0)
        }

        @Test func fdNumbersAreTheProcesss() {
            let b = Box()
            let g = GuestProcess(b)
            b.file("/f", "hello")
            let fd = Int32(g.call(56, atFdcwd, g.string("/f"), 0))
            #expect(fd == 0)  // the process's first number, whatever the host's is
            #expect(g.call(23, 0) == 1)  // dup
            #expect(g.call(24, 0, 5, 0x80000) == 5)  // dup3 with O_CLOEXEC
            #expect(g.call(25, 5, 1) == 1)  // F_GETFD: the guest fd's own flag
            #expect(g.call(25, 5, 2, 0) == 0)
            #expect(g.call(25, 5, 1) == 0)
            #expect(g.call(25, 0, 0, 10) == 10)  // F_DUPFD
            #expect(g.call(25, 0, 1030, 0) == 2)  // F_DUPFD_CLOEXEC
            #expect(g.call(25, 0, 3) == 0o400000)  // F_GETFL, through to sys/: O_RDONLY, O_LARGEFILE (a file)
            #expect(g.call(25, 77, 1) == -9)
            #expect(g.call(25, 77, 0, 0) == -9)
            #expect(g.call(24, 0, 0, 0) == -22)
            #expect(g.call(24, 77, 3, 0) == -9)
            #expect(g.call(24, 0, 1 << 21, 0) == -9)
            #expect(g.call(23, 77) == -9)
            let buf = g.alloc(16)
            #expect(g.call(63, 10, buf, 16) == 5)  // read through a dup
            #expect(g.read(buf, 5) == "hello")
            #expect(g.call(57, 10) == 0)  // close
            #expect(g.call(57, 10) == -9)
            #expect(g.call(63, 10, buf, 16) == -9)
            #expect(g.call(436, 1, 2, 4) == 0)  // close_range CLOSE_RANGE_CLOEXEC
            #expect(g.call(25, 1, 1) == 1)
            #expect(g.call(436, 1, 100, 0) == 0)  // close_range
            #expect(g.call(25, 1, 1) == -9 && g.call(25, 5, 1) == -9)
            #expect(g.call(25, 0, 1) == 0)  // below the range: kept
            #expect(g.call(67, 0, 0x5000_0000, 16, 0) == -14)  // a buffer nowhere: EFAULT
        }

        @Test func pipesPollAndSelect() {
            let b = Box()
            let g = GuestProcess(b)
            let fds = g.alloc(8)
            #expect(g.call(59, fds, 0o4000) == 0)  // pipe2: guest numbers
            let r = g.load(fds, as: Int32.self)
            let w = g.load(fds + 4, as: Int32.self)
            #expect(r == 0 && w == 1)
            #expect(g.call(64, UInt64(w), g.string("abc"), 3) == 3)
            let pfd = g.alloc(16)
            g.store(pfd, r)
            g.store(pfd + 4, Int16(POLLIN))
            g.store(pfd + 8, Int32(55))  // not open
            g.store(pfd + 12, Int16(POLLIN))
            let zero = g.u64(0, 0)
            #expect(g.call(73, pfd, 2, zero, 0, 8) == 2)  // ppoll
            #expect(g.load(pfd + 6, as: Int16.self) == Int16(POLLIN))
            #expect(g.load(pfd + 14, as: Int16.self) == Int16(POLLNVAL))
            #expect(g.call(73, pfd, 1 << 21, zero, 0, 8) == -22)
            // pselect6: the sets hold guest numbers
            let rset = g.u64(1 << UInt64(r))
            let wset = g.u64(1 << UInt64(w))
            #expect(g.call(72, 2, rset, wset, 0, zero, 0) == 2)
            #expect(g.load(rset, as: UInt64.self) == 1 << UInt64(r))
            #expect(g.call(72, 2000, rset, 0, 0, zero, 0) == -22)
            #expect(g.call(72, 64, g.u64(1 << 40), 0, 0, zero, 0) == -9)
            let ex = g.u64(1 << UInt64(r))
            #expect(g.call(72, 2, 0, 0, ex, zero, 0) >= 0)  // (what a pipe says to POLLPRI is the host's)
            let buf = g.alloc(8)
            #expect(g.call(63, UInt64(r), buf, 8) == 3)
            // a terminal ioctl without a terminal; FIONREAD through to sys/
            #expect(g.call(29, UInt64(w), 0x5401, buf) == -25)
            #expect(g.call(29, 77, 0x5401, buf) == -9)
            let sv = g.alloc(8)
            #expect(g.call(199, 1, 1, 0, sv) == 0)
            let x = g.load(sv, as: Int32.self)
            let y = g.load(sv + 4, as: Int32.self)
            #expect(g.call(64, UInt64(y), g.string("12"), 2) == 2)
            #expect(g.call(29, UInt64(x), 0x541B, buf) == 0)
            #expect(g.load(buf, as: Int32.self) == 2)
            // a write nobody will read: EPIPE, and SIGPIPE for the task
            #expect(g.call(57, UInt64(x)) == 0)
            #expect(g.call(64, UInt64(y), g.string("x"), 1) == -32)
            #expect(dkl_test_task_pending(g.t) & bit(13) != 0)
        }

        @Test func workingDirectory() {
            let b = Box()
            let g = GuestProcess(b)
            b.dir("/home/u")
            b.file("/home/f")
            let buf = g.alloc(64)
            #expect(g.call(17, buf, 64) == 2)  // getcwd
            #expect(g.read(buf, 1) == "/")
            #expect(g.call(49, g.string("/home/u")) == 0)  // chdir
            #expect(g.call(17, buf, 64) == 8 && g.read(buf, 7) == "/home/u")
            #expect(g.call(17, buf, 3) == -34)  // ERANGE
            #expect(g.call(49, g.string("../f")) == -20)
            #expect(g.call(49, g.string("/nope")) == -2)
            b.file("/home/u/note", "n")
            #expect(g.call(56, atFdcwd, g.string("note"), 0) >= 0)  // relative to it
            let d = g.call(56, atFdcwd, g.string("/home"), 0o40000)
            #expect(g.call(50, UInt64(d)) == 0)  // fchdir
            #expect(g.call(17, buf, 64) == 6 && g.read(buf, 5) == "/home")
            #expect(g.call(50, 77) == -9)
        }

        @Test func readsAndWritesSeeSharedMappings() {
            let b = Box()
            let g = GuestProcess(b)
            let path = b.file("/m", String(repeating: ".", count: 16384))
            let fd = UInt64(g.call(56, atFdcwd, g.string("/m"), 2))
            let s = UInt64(bitPattern: g.call(222, 0, 16384, 3, 1, fd, 0))  // MAP_SHARED
            #expect(fault_in(g.m, s, 1) == 0)
            func mapped(_ off: Int, _ n: Int) -> String { g.read(s + UInt64(off), n) }
            #expect(g.call(64, fd, g.string("AB"), 2) == 2)  // write: into the mapping too
            #expect(mapped(0, 2) == "AB")
            #expect(g.call(68, fd, g.string("CD"), 2, 100) == 2)  // pwrite
            #expect(mapped(100, 2) == "CD")
            let iov = g.u64(g.string("EF"), 2, g.string("GH"), 2)
            #expect(g.call(66, fd, iov, 2) == 4)  // writev
            #expect(mapped(2, 4) == "EFGH")
            #expect(g.call(70, fd, iov, 2, 200) == 4)  // pwritev
            #expect(mapped(200, 4) == "EFGH")
            #expect(g.call(287, fd, iov, 1, reg(-1), 0) == 2)  // pwritev2 at the offset
            #expect(mapped(6, 2) == "EF")
            // what the guest wrote to the mapping is what a read returns
            #expect(user_write(g.m, s + 300, "xyz", 3) == 0)
            let buf = g.alloc(8)
            #expect(g.call(67, fd, buf, 3, 300) == 3)  // pread
            #expect(g.read(buf, 3) == "xyz")
            #expect(g.call(62, fd, 300, 0) == 300)
            #expect(g.call(63, fd, buf, 3) == 3)  // read
            #expect(g.read(buf, 3) == "xyz")
            let riov = g.u64(buf, 3)
            #expect(g.call(69, fd, riov, 1, 300) == 3)  // preadv
            #expect(g.call(286, fd, riov, 1, reg(-1), 0) == 3)  // preadv2
            // copy_file_range and sendfile write the file in the host kernel: the mapping follows
            b.file("/src", "0123456789")
            let src = UInt64(g.call(56, atFdcwd, g.string("/src"), 0))
            #expect(g.call(285, src, g.u64(0), fd, g.u64(400), 4, 0) == 4)
            #expect(mapped(400, 4) == "0123")
            #expect(g.call(62, fd, 500, 0) == 500)
            #expect(g.call(71, fd, src, g.u64(6), 4) == 4)  // sendfile
            #expect(mapped(500, 4) == "6789")
            // splice uses guest fds in x0 and x2 and checks both offset pointers before moving data.
            let pipe = g.alloc(8)
            #expect(g.call(59, pipe, 0o4000) == 0)
            let r = reg(g.load(pipe, as: Int32.self))
            let w = reg(g.load(pipe + 4, as: Int32.self))
            // Each loff_t crosses a guest page and a host chunk boundary.
            let from: UInt64 = 0x1002_0000 - 4
            let to: UInt64 = 0x1003_0000 - 4
            g.store(from, UInt64(300))
            g.store(to, UInt64(600))
            #expect(user_write(g.m, s + 300, "ijk", 3) == 0)
            #expect(g.call(76, fd, 0x5000_0000, w, 0, 3, 2) == -14)
            #expect(g.call(76, fd, from, w, 0, 3, 2) == 3)
            #expect(g.load(from, as: UInt64.self) == 303)
            #expect(g.call(76, r, 0, fd, 0x5000_0000, 3, 2) == -14)
            #expect(g.call(76, r, 0, fd, to, 3, 2) == 3)
            #expect(g.load(to, as: UInt64.self) == 603 && mapped(600, 3) == "ijk")
            #expect(g.call(76, r, 0, 9999, 0, 3, 2) == -9)
            // truncations clear what the mapping holds past them
            #expect(g.call(46, fd, 1000) == 0)  // ftruncate
            #expect(mapped(999, 2) == ".\0")
            #expect(g.call(45, g.string("/m"), 500) == 0)  // truncate
            #expect(mapped(499, 2) == ".\0")
            #expect(g.call(56, atFdcwd, g.string("/m"), 2 | 0o1000) >= 0)  // O_TRUNC
            #expect(mapped(0, 1) == "\0")
            _ = path
        }

        @Test func signalfdReadsPendingSignals() {
            let b = Box()
            let g = GuestProcess(b)
            let mask = g.u64(bit(10) | bit(9))
            #expect(g.call(135, 0, mask, 0, 8) == 0)
            let sfd = g.call(74, reg(-1), mask, 8, 0o4000)  // signalfd4, non-blocking
            #expect(sfd >= 0)
            let buf = g.alloc(256)
            #expect(g.call(63, UInt64(sfd), buf, 256) == -11)
            #expect(g.call(63, UInt64(sfd), buf, 64) == -22)  // smaller than a record
            #expect(g.call(129, 7000, 10) == 0)
            #expect(g.call(63, UInt64(sfd), buf, 256) == 128)
            #expect(g.load(buf, as: UInt32.self) == 10)
            #expect(dkl_test_proc_pending(g.p) & bit(10) == 0)  // taken
            #expect(g.call(74, UInt64(sfd), g.u64(bit(12)), 8, 0) == sfd)  // a new mask on the same fd
            #expect(g.call(74, 77, mask, 8, 0) == -9)  // no fd there (EBADF; one that is no signalfd: EINVAL)
        }

        @Test func timers() {
            let b = Box()
            let g = GuestProcess(b)
            let idp = g.alloc(4)
            #expect(g.call(107, 1, 0, idp) == 0)  // timer_create, default sigevent: SIGALRM
            let id = UInt64(g.load(idp, as: Int32.self))
            let its = g.u64(0, 0, 0, 2_000_000)  // in 2 ms
            let old = g.alloc(32)
            #expect(g.call(110, id, 0, its, old) == 0)  // timer_settime
            #expect(g.call(108, id, old) == 0)  // timer_gettime
            #expect(g.call(109, id) == 0)  // timer_getoverrun
            for _ in 0..<200 where dkl_test_proc_pending(g.p) & bit(14) == 0 { usleep(1000) }
            #expect(dkl_test_proc_pending(g.p) & bit(14) != 0)
            var now = timespec()
            clock_gettime(CLOCK_REALTIME, &now)
            #expect(g.call(110, id, 1, g.u64(0, 0, UInt64(now.tv_sec) + 100, 0), 0) == 0)  // TIMER_ABSTIME, later
            #expect(g.call(108, id, old) == 0)
            #expect(g.load(old + 16, as: UInt64.self) > 90)
            #expect(g.call(110, id, 0, g.u64(0, 0, 0, 0), 0) == 0)  // disarmed
            #expect(g.call(111, id) == 0)  // timer_delete
            #expect(g.call(111, id) == -22)
            #expect(g.call(110, id, 0, its, 0) == -22)
            #expect(g.call(107, 1, g.u64(0, 2 << 32), idp) == -22)  // SIGEV_THREAD: libc's own
            #expect(g.call(107, 1, g.u64(0, 0), idp) == -22)  // signal 0
            // a thread's own timer, signal 12
            #expect(g.call(107, 1, g.u64(77, 12 | (4 << 32), 7000), idp) == 0)
            let tid = UInt64(g.load(idp, as: Int32.self))
            #expect(g.call(110, tid, 0, its, 0) == 0)
            for _ in 0..<200 where dkl_test_task_pending(g.t) & bit(12) == 0 { usleep(1000) }
            #expect(dkl_test_task_pending(g.t) & bit(12) != 0)
            #expect(g.call(111, tid) == 0)
            // interval timers
            let itv = g.u64(0, 0, 0, 1000)  // a millisecond (in microseconds)
            #expect(g.call(103, 0, itv, old) == 0)  // setitimer ITIMER_REAL
            #expect(g.call(102, 0, old) == 0)  // getitimer
            #expect(g.call(103, 5, itv, old) == -22)
            #expect(g.call(103, 0, g.u64(0, 0, 0, 0), 0) == 0)
        }

        @Test func waitingForChildren() {
            let b = Box()
            let g = GuestProcess(b, pid: 7200)
            let st = g.alloc(4)
            #expect(g.call(260, reg(-1), st, 1) == -10)  // no children: ECHILD
            dkl_test_vm_memory()
            let c1 = dkl_test_proc_new(7201, 7200, 7200, g.p, nil)!
            let c2 = dkl_test_proc_new(7202, 7200, 7200, g.p, nil)!
            #expect(g.call(260, reg(-1), st, 1) == 0)  // WNOHANG, none done
            dkl_test_proc_handler(g.p, 17, 0x1000)
            dkl_test_proc_exit(c1, 3 << 8, 17)
            #expect(dkl_test_proc_pending(g.p) & bit(17) != 0)  // the parent told
            #expect(g.call(260, 7201, st, 0) == 7201)  // reaped (and gone from the table)
            #expect(g.load(st, as: Int32.self) == 3 << 8)
            #expect(proc_by_pid(7201) == nil)
            // a continued child, for WCONTINUED; then its end, through waitid
            dkl_test_proc_state(c2, 0, 1)
            signal_proc_locked(c2, 18)
            let info = g.alloc(128)
            #expect(g.call(95, 1, 7202, info, 8) == 0)  // waitid(P_PID, WCONTINUED)
            #expect(g.load(info + 8, as: Int32.self) == 6)  // CLD_CONTINUED
            dkl_test_proc_exit(c2, 9, 0)  // killed by SIGKILL
            #expect(g.call(95, 2, 0, info, 4 | 0x0100_0000) == 0)  // P_PGID (its own), WEXITED, WNOWAIT
            #expect(g.load(info + 8, as: Int32.self) == 2)  // CLD_KILLED
            #expect(g.load(info + 24, as: Int32.self) == 9)
            #expect(g.call(95, 0, 0, info, 4) == 0)  // P_ALL: now reaped
            #expect(g.load(info + 16, as: Int32.self) == 7202)
            #expect(g.call(95, 0, 0, info, 0) == -22)  // nothing to wait for
            #expect(g.call(95, 7, 0, info, 4) == -22)
            #expect(g.call(95, 0, 0, 0x5000_0000, 4) == -14)
            #expect(g.call(95, 0, 0, 0, 4 | 1) == -10)
        }

        // capget and capset: a header or data nowhere EFAULT (not a fault of the engine's); capset of another
        // thread EPERM, of its own (0 or its tid) as asked
        @Test func capabilitiesThroughCalls() {
            let b = Box()
            let g = GuestProcess(b)
            let hdr = g.alloc(8)
            let data = g.alloc(24)
            g.store(hdr, UInt32(0x2008_0522))
            #expect(g.call(90, 0x5000_0000, data) == -14)
            #expect(g.call(90, hdr, 0x5000_0000) == -14)
            #expect(g.call(91, hdr, 0x5000_0000) == -14)
            #expect(g.call(90, hdr, data) == 0)
            g.store(hdr + 4, UInt32(7001))
            #expect(g.call(91, hdr, data) == -1)  // another thread's
            #expect(g.call(91, hdr, 0x5000_0000) == -1)  // (its data not looked at)
            g.store(hdr + 4, UInt32(7000))
            #expect(g.call(91, hdr, data) == 0)  // its own, by its tid
        }

        // capabilities are each thread's own, as Linux's: capset in one leaves another's as they were; capget reads
        // any by its tid (ESRCH for none); a uid change (libc's makes every thread's call) moves every thread's
        @Test func capabilitiesPerThread() {
            let b = Box()
            let g = GuestProcess(b, pid: 7600)
            let t2 = dkl_test_task_new(g.p, 7601)!
            let hdr = g.alloc(8)
            let data = g.alloc(24)
            func caps(_ tid: UInt32, from t: OpaquePointer? = nil) -> (Int64, UInt32, UInt32) {  // the result, effective and permitted (low 32)
                g.store(hdr, UInt32(0x2008_0522))
                g.store(hdr + 4, tid)
                let r = dkl_test_vm_syscall(t ?? g.t, 90, hdr, data, 0, 0, 0, 0, nil)
                return (r, g.load(data, as: UInt32.self), g.load(data + 4, as: UInt32.self))
            }
            let all: UInt32 = 0xffff_ffff
            #expect(caps(0) == (0, all, all))
            g.store(hdr + 4, UInt32(0))
            g.store(data, all & ~(1 << 5))  // CAP_KILL not effective, in the first thread
            #expect(g.call(91, hdr, data) == 0)
            #expect(caps(0) == (0, all & ~(1 << 5), all))
            #expect(caps(7601) == (0, all, all))  // the other thread's: as they were
            #expect(caps(0, from: t2) == (0, all, all))
            #expect(caps(7600, from: t2) == (0, all & ~(1 << 5), all))
            #expect(caps(9999).0 == -3)  // no such thread: ESRCH
            #expect(caps(0x8000_0000).0 == -22)  // a negative pid: EINVAL
            // seteuid(1000), the system call alone: the calling thread's effective ones go, the other's stay (each
            // thread its own credentials, as Linux's; libc makes every thread's call)
            #expect(g.call(147, reg(-1), 1000, reg(-1)) == 0)
            #expect(caps(0) == (0, 0, all))
            #expect(caps(7601) == (0, all, all))
            #expect(g.call(147, reg(-1), 0, reg(-1)) == 0)  // back: its permitted ones effective again
            #expect(caps(0) == (0, all, all))
        }

        @Test func sysvSegmentsThroughCalls() {
            let b = Box()
            let g = GuestProcess(b)
            let id = g.call(194, 0, 4096, 0o600)  // shmget(IPC_PRIVATE)
            #expect(id >= 0)
            let at = UInt64(bitPattern: g.call(196, UInt64(id), 0, 0))
            #expect(at % 16384 == 0)
            let ds = g.alloc(112)
            #expect(g.call(195, UInt64(id), 2, ds) == 0)  // IPC_STAT
            #expect(g.load(ds + 48, as: UInt64.self) == 4096)
            #expect(g.call(197, at) == 0)
            #expect(g.call(195, UInt64(id), 0, 0) == 0)
        }

        // a watch is a read: one the user may not read, or behind a directory it may not search, refused
        @Test func inotifyWatchesWhatTheUserMayRead() {
            let b = Box()
            b.file("/mine", "x", mode: 0o644)
            b.file("/secret", "x", mode: 0o600)
            b.dir("/closed")
            b.file("/closed/f", "x", mode: 0o644)
            #expect(sys(53, atFdcwd, b.c("/"), 0o755) == 0 && sys(53, atFdcwd, b.c("/closed"), 0o700) == 0)
            let g = GuestProcess(b)
            #expect(g.call(149, 1000, 1000, 1000) == 0 && g.call(147, 1000, 1000, 1000) == 0)  // setresgid, setresuid: root left
            let fd = g.call(26, 0)
            #expect(fd >= 0)
            #expect(g.call(27, UInt64(fd), g.string("/mine"), 0x2) >= 1)
            #expect(g.call(27, UInt64(fd), g.string("/secret"), 0x2) == -13)
            #expect(g.call(27, UInt64(fd), g.string("/closed/f"), 0x2) == -13)
            #expect(g.call(27, 77, g.string("/secret"), 0x2) == -22)  // (not an inotify fd: that first, as Linux's)
        }

        @Test func inotifyWatchesAndForgets() {
            let b = Box()
            let g = GuestProcess(b)
            b.dir("/w")
            let fd = g.call(26, 0o4000)  // inotify_init1(IN_NONBLOCK)
            #expect(fd >= 0)
            let buf = g.alloc(1024)
            #expect(g.call(63, UInt64(fd), buf, 1024) == -11)
            let wd = g.call(27, UInt64(fd), g.string("/w"), 0x100 | 0x200)  // IN_CREATE | IN_DELETE
            #expect(wd == 1)
            #expect(g.call(27, UInt64(fd), g.string("/w"), 0x2 | 0x2000_0000) == 1)  // the same path: the same watch
            #expect(g.call(27, UInt64(fd), g.string("/nope"), 0x100) == -2)
            b.file("/f")
            #expect(g.call(27, UInt64(fd), g.string("/f"), 0x0100_0000) == -20)  // IN_ONLYDIR
            #expect(g.call(27, 77, g.string("/w"), 0x100) == -22)  // not an inotify fd
            // files made in the watched directory (FSEvents reports them a little later)
            var n: Int64 = -11
            for k in 0..<100 where n == -11 {
                close(open(b.host("/w/new\(k)"), O_CREAT | O_WRONLY, 0o644))  // (made in place: not by a rename)
                usleep(50000)
                n = g.call(63, UInt64(fd), buf, 1024)
            }
            #expect(n >= 16)
            #expect(g.load(buf + 4, as: UInt32.self) & 0x100 != 0)  // IN_CREATE
            #expect(g.read(buf + 16, 3) == "new")
            #expect(g.call(28, UInt64(fd), UInt64(wd)) == 0)  // rm: IN_IGNORED follows
            let q = g.alloc(4)
            #expect(g.call(29, UInt64(fd), 0x541B, q) == 0)  // FIONREAD: what is queued
            #expect(g.load(q, as: Int32.self) >= 16)
            var got: [UInt32] = []
            for _ in 0..<10 {
                let k = g.call(63, UInt64(fd), buf, 1024)
                if k <= 0 { break }
                var off: UInt64 = 0
                while off < UInt64(k) {
                    got.append(g.load(buf + off + 4, as: UInt32.self))
                    off += 16 + UInt64(g.load(buf + off + 12, as: UInt32.self))
                }
            }
            #expect(got.contains(0x8000))
            #expect(g.call(28, UInt64(fd), 99) == -22)
            #expect(g.call(28, 77, 1) == -22)
        }

        @Test func exitsEndTheThreadOrTheProcess() {
            let b = Box()
            let g = GuestProcess(b)
            var done: Int32 = 0
            _ = dkl_test_vm_syscall(g.t, 93, 0, 0, 0, 0, 0, 0, &done)  // exit
            #expect(done == 1)
            _ = dkl_test_vm_syscall(g.t, 94, 7, 0, 0, 0, 0, 0, &done)  // exit_group
            #expect(done == 2)
            #expect(fd_host(g.p, 0) == -1)  // its files gone with it
        }
    }
}
