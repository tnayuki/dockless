// The VM's processes without threads or vCPUs (vm/process.c, vm/signal.c, vm/procfs.c, vm/shm.c,
// vm/futex.c): fd tables, signals and job control, /proc, SysV shared memory, futexes.
import CDockless
import Foundation
import Testing

private func poke32(_ m: OpaquePointer, _ va: UInt64, _ v: UInt32) {
    guestStore(m, va, v)
}

private func bit(_ sig: Int32) -> UInt64 { 1 << UInt64(sig - 1) }

/// a futex call's six arguments
private func futex(_ t: OpaquePointer, _ a: [UInt64]) -> Int64 {
    var r = a + [UInt64](repeating: 0, count: 6 - a.count)
    return dkl_test_futex(t, &r)
}

extension Engine {
    @Suite struct VMProcessTests {
        init() { dkl_test_vm_memory() }

        @Test func execWireFormat() { #expect(dkl_test_exec_protocol() == 0) }
        @Test func execVersionMismatch() { #expect(dkl_test_exec_versions() == 0) }
        @Test func execWatchReleasedOnEOF() { #expect(dkl_test_exec_watch() == 0) }
        @Test func failedLaunchReleasesProcessAndFiles() { #expect(dkl_test_external_process() == 0) }

        @Test func fdTablesShareHostFds() {
            let p = dkl_test_proc_new(9001, 9001, 9001, nil, nil)!
            let (r, w) = pipePair()
            #expect(fd_install(p, r, 0, 0) == 0)
            #expect(fd_install(p, r, 0, 0) == 1)  // a dup: the same host fd, counted
            #expect(fd_install(p, w, 10, 1) == 10)
            #expect(fd_host(p, 1) == r && fd_host(p, 10) == w)
            #expect(fd_host(p, 2) == -1 && fd_host(p, -1) == -1 && fd_host(p, 5000) == -1)
            #expect(fd_install(p, r, -1, 0) == -22)
            #expect(fd_install(p, r, 1 << 21, 0) == -22)
            fd_drop(p, 0)
            #expect(isOpen(r))  // still held by 1
            fd_drop(p, 1)
            #expect(!isOpen(r))  // the last one: closed
            fd_drop(p, 1)  // (nothing there)
            let (r2, w2) = pipePair()
            #expect(fd_adopt(p, r2, 0) == 0)
            #expect(fd_install_at(p, w2, 0, 0) == 0)  // dup2 over it: r2 goes
            #expect(!isOpen(r2) && fd_host(p, 0) == w2)
            #expect(fd_install_at(p, w2, -1, 0) == -9)
            #expect(fd_adopt(p, -1, 0) == -9)
            dkl_test_proc_free(p)
            #expect(!isOpen(w) && !isOpen(w2))  // the table went, and its fds
        }

        @Test func processTable() {
            let p = dkl_test_proc_new(9002, 9002, 9002, nil, nil)!
            defer { dkl_test_proc_free(p) }
            #expect(proc_by_pid(9002) == p)
            #expect(proc_by_pid(9003) == nil)
            let pid = alloc_pid()
            #expect(pid > 0 && proc_by_pid(pid) == nil)
            var av = cArgs(["sh", "-c", "true"])
            var ev = cArgs(["A=1"])
            defer { (av + ev).forEach { free($0) } }
            proc_set_args(p, "/bin/sh", &av, &ev)
            proc_set_args(p, "/bin/sh", &av, &ev)  // (again: the old copies go)
        }

        // the counter come round: a pid a process, a thread, a group or a session has (a group or a session
        // outliving its leader) is passed over, as on Linux
        @Test func pidsInUsePassedOver() {
            let p = dkl_test_proc_new(9100, 9101, 9102, nil, nil)!
            _ = dkl_test_task_new(p, 9103)
            defer { dkl_test_proc_free(p) }
            dkl_test_set_next_pid(9100)
            #expect(alloc_pid() == 9104)
        }

        // a server's control fd: a Linux signal number a line, for the first process; any of the 64
        @Test func controlFdSignalsTheFirstProcess() {
            let p = dkl_test_proc_new(9020, 9020, 9020, nil, nil)!
            defer {
                dkl_test_set_init(nil)
                dkl_test_proc_free(p)
            }
            dkl_test_proc_handler(p, 10, 2)  // handled (not dropped), as a guest's trap makes them
            dkl_test_proc_handler(p, 40, 2)
            control_signal(10)
            dkl_test_set_init(p)
            control_signal(10)
            control_signal(65)
            control_signal(0)
            #expect(dkl_test_proc_pending(p) == bit(10))
            let (r, w) = pipePair()
            dkl_test_set_control_fd(r)
            host_control()
            dkl_test_set_control_fd(-1)
            _ = "4".withCString { write(w, $0, 1) }  // a line in two writes
            _ = "0\n".withCString { write(w, $0, 2) }
            let end = Date().addingTimeInterval(5)
            while dkl_test_proc_pending(p) & bit(40) == 0 && Date() < end { usleep(1000) }
            #expect(dkl_test_proc_pending(p) == bit(10) | bit(40))  // a real-time one too
            close(w)
        }

        @Test func signalsJobControlAndOrphans() {
            let parent = dkl_test_proc_new(9010, 9010, 9010, nil, nil)!
            let child = dkl_test_proc_new(9011, 9011, 9010, parent, nil)!
            defer {
                dkl_test_proc_free(child)
                dkl_test_proc_free(parent)
            }
            let t = dkl_test_task_new(child, 9011)!
            signal_proc_locked(child, 10)  // SIGUSR1
            #expect(dkl_test_proc_pending(child) == bit(10))
            #expect(deliverable(t) == bit(10))
            dkl_test_task_block(t, bit(10) | bit(9))
            #expect(deliverable(t) == 0)  // blocked (and SIGKILL cannot be)
            signal_proc_locked(child, 9)
            #expect(deliverable(t) == bit(9))
            dkl_test_task_block(t, 0)
            #expect(dropped(child, 17) == 1)  // SIGCHLD: ignored by default
            signal_proc_locked(child, 17)
            #expect(dkl_test_proc_pending(child) & bit(17) == 0)
            dkl_test_proc_handler(child, 15, 1)  // SIG_IGN
            #expect(dropped(child, 15) == 1)
            signal_task_locked(t, 15)
            #expect(dkl_test_task_pending(t) == 0)
            signal_task_locked(t, 12)
            #expect(dkl_test_task_pending(t) == bit(12))
            // a stop drops a pending continue; a continue drops pending stops and wakes a stopped process
            signal_proc_locked(child, 18)
            signal_proc_locked(child, 20)  // SIGTSTP
            #expect(dkl_test_proc_pending(child) & bit(18) == 0)
            dkl_test_proc_state(child, 0, 1)
            #expect(deliverable(t) & bit(64) != 0)  // stopped: the task's wait ends
            dkl_test_proc_handler(parent, 17, 0x1234)  // the parent handles SIGCHLD
            signal_proc_locked(child, 18)
            var ev: Int32 = 0
            #expect(dkl_test_proc_stopped(child, &ev) == 0 && ev == 2)  // continued, for wait's WCONTINUED
            #expect(dkl_test_proc_pending(child) & bit(20) == 0)
            #expect(dkl_test_proc_pending(parent) & bit(17) != 0)  // told
            // the child's group has a parent outside it in the same session: not orphaned
            #expect(pgrp_orphaned(9011) == 0)
            #expect(pgrp_orphaned(9010) == 1)
            dkl_test_proc_state(child, 1, 0)  // a zombie gets nothing
            let before = dkl_test_proc_pending(child)
            signal_proc_locked(child, 1)
            #expect(dkl_test_proc_pending(child) == before)
        }

        @Test func procFilesOfTheVMsProcesses() throws {
            let b = Box()
            b.dir("/bin")
            let exe = b.file("/bin/prog", "#!/bin/prog\n", mode: 0o755)
            let m = mm_new()!
            defer { mm_put(m) }
            _ = vm_mmap(m, 0, 16384, 3, 0x22, -1, 0)
            let fd = open(exe, O_RDONLY)
            let mapped = UInt64(bitPattern: vm_mmap(m, 0, 4096, 1, 2, fd, 0))
            #expect(fault_in(m, mapped, 0) == 0)
            let p = dkl_test_proc_new(4242, 4242, 4242, nil, m)!
            defer { dkl_test_proc_free(p) }
            _ = dkl_test_task_new(p, 4242)
            var av = cArgs(["prog", "-x"])
            var ev = cArgs(["K=V"])
            defer { (av + ev).forEach { free($0) } }
            proc_set_args(p, "/bin/prog", &av, &ev)
            #expect(fd_install(p, fd, 0, 0) == 0)
            let (r, w) = pipePair()
            #expect(fd_install(p, r, 0, 0) == 1)
            close(w)
            let dir = b.priv + "/vmproc"
            mkdir(dir, 0o700)
            var out = [CChar](repeating: 0, count: 4096)
            func file(_ name: String) -> String? {
                vm_proc("/proc/4242/" + name, &out, 1, dir) == 0 ? b.text(str(out)) : nil
            }
            #expect(file("cmdline") == "prog\0-x\0")
            #expect(file("environ") == "K=V\0")
            #expect(file("comm") == "prog\n")
            #expect(file("stat")?.hasPrefix("4242 (prog) R 0 4242 4242 0 -1 4194304") == true)  // (its thread waits in no call)
            #expect(file("statm")?.hasPrefix("5 ") == true)  // 16 KB and 4 KB of areas, in pages
            #expect(file("status")?.contains("Name:\tprog\n") == true)
            #expect(file("status")?.contains("Threads:\t1\n") == true)
            let maps = file("maps") ?? ""
            var info = stat()
            #expect(fstat(fd, &info) == 0)
            let prog = try #require(maps.split(separator: "\n").first { $0.hasSuffix("/bin/prog") })
            let fields = prog.split(separator: " ")
            try #require(fields.count == 6)
            #expect(fields[1] == "r--p" && fields[2] == "00000000")
            #expect(fields[4] == String(info.st_ino))
            #expect(maps.contains("rw-p 00000000 00:00 0 "))
            #expect(file("smaps")?.contains("Rss:") == true)
            #expect(file("cgroup") == "0::/\n")
            #expect(file("mountinfo")?.contains("overlay") == true)
            let mounts =
                "overlay / overlay rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                + "cgroup /sys/fs/cgroup cgroup2 ro,nosuid,nodev,noexec,relatime 0 0\n"
            #expect(file("mounts") == mounts)
            #expect(file("oom_score_adj") == "0\n")
            // coredump_filter: Linux's default; a write is taken as Linux takes one (kstrtouint, base 0)
            #expect(file("coredump_filter") == "00000033\n")
            #expect(file("coredump_filter") == "00000033\n")
            func parsed(_ s: String) -> Int64 {
                var v: UInt32 = 0
                let r = s.withCString { dump_filter_parse($0, strlen($0), &v) }
                return r == 0 ? Int64(v) : Int64(r)
            }
            #expect(parsed("0x23\n") == 0x23)
            #expect(parsed("35") == 35)
            #expect(parsed("017\n") == 0o17)
            #expect(parsed("+5") == 5)
            #expect(parsed("0") == 0)
            #expect(parsed("0xfff") == 0xfff)  // (its 9 bits are what the process keeps)
            #expect(parsed("4294967295") == 4_294_967_295)
            #expect(parsed("4294967296") == -34)  // ERANGE
            for bad in ["-1\n", " 3", "0x33\n\n", "", "\n", "08", "0x", "12a"] { #expect(parsed(bad) == -22, "\(bad)") }
            // oom_score_adj: a write taken as Linux takes one (12 bytes, blanks stripped, kstrtoint, -1000..1000)
            func oom(_ s: String) -> Int {
                var v: Int32 = 0
                let r = s.withCString { oom_adj_parse($0, strlen($0), &v) }
                return r == 0 ? Int(v) : Int(r)
            }
            #expect(oom("-1000\n") == -1000)
            #expect(oom(" 1000 \n") == 1000)
            #expect(oom("+5") == 5)
            #expect(oom("-0x10") == -16)
            #expect(oom("0") == 0)
            #expect(oom("2147483648") == -34)  // ERANGE: no int
            #expect(oom("-2147483649") == -34)
            for bad in ["-1001", "1001", "", "\n", "--1", "1 2", "12a", "-2147483648"] { #expect(oom(bad) == -22, "\(bad)") }
            #expect(file("limits")?.contains("Max open files") == true)
            #expect(file("nonsense") == nil)
            #expect(vm_proc("/proc/4242", &out, 1, dir) == 0 && str(out) == dir + "/4242")
            #expect(FileManager.default.fileExists(atPath: dir + "/4242/status"))
            #expect(vm_proc("/proc/4242/exe", &out, 0, dir) == 0)
            #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: str(out))) == "/bin/prog")
            #expect(vm_proc("/proc/4242/exe", &out, 1, dir) == 0 && str(out) == exe)
            #expect(vm_proc("/proc/4242/root", &out, 0, dir) == 0)
            #expect(vm_proc("/proc/4242/fd", &out, 1, dir) == 0 && str(out) == dir + "/4242/fd")
            #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: dir + "/4242/fd/0")) == "/bin/prog")
            #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: dir + "/4242/fd/1"))?.hasPrefix("pipe:[") == true)
            #expect(vm_proc("/proc/4242/fd/0", &out, 0, dir) == 0 && str(out) == dir + "/4242/fd/0")
            #expect(vm_proc("/proc/4242/fd/0", &out, 1, dir) == 0 && str(out).hasPrefix("/dev/fd/"))
            #expect(vm_proc("/proc/4242/fd/7", &out, 1, dir) == -2)
            // the directory lists live processes; a gone one's files go
            mkdir(dir + "/777", 0o700)
            FileManager.default.createFile(atPath: dir + "/777/stat", contents: Data())
            #expect(vm_proc("/proc", &out, 1, dir) == 0 && str(out) == dir)
            #expect(!FileManager.default.fileExists(atPath: dir + "/777"))
            #expect(FileManager.default.fileExists(atPath: dir + "/4242"))
            #expect(vm_proc("/proc/4243/stat", &out, 1, dir) == -2)
            #expect(vm_proc("/proc/meminfo", &out, 1, dir) == 1)  // not a process's: sys/'s to answer
            #expect(vm_proc("/proc/12x", &out, 1, dir) == 1)
        }

        @Test func sysvSharedMemory() {
            let m1 = mm_new()!
            let m2 = mm_new()!
            defer {
                mm_put(m1)
                mm_put(m2)
            }
            let p1 = dkl_test_proc_new(9020, 9020, 9020, nil, m1)!
            let p2 = dkl_test_proc_new(9021, 9021, 9020, nil, m2)!
            let t1 = dkl_test_task_new(p1, 9020)!
            let t2 = dkl_test_task_new(p2, 9021)!
            defer {
                dkl_test_proc_free(p1)
                dkl_test_proc_free(p2)
            }
            let key: Int32 = 0x5eed
            let id = do_shmget(key, 10000, 0o1000 | 0o600)  // IPC_CREAT
            #expect(id >= 0)
            #expect(do_shmget(key, 100, 0) == id)
            #expect(do_shmget(key, 100, 0o1000 | 0o2000) == -17)  // IPC_EXCL
            #expect(do_shmget(key, 20000, 0) == -22)  // bigger than it is
            #expect(do_shmget(0x5eee, 100, 0) == -2)
            #expect(do_shmget(0, 0, 0o1000) == -22)
            #expect(do_shmat(t1, Int32(id), 1 << 48, 0) == -22)
            let a1 = UInt64(bitPattern: do_shmat(t1, Int32(id), 0, 0))
            let a2 = UInt64(bitPattern: do_shmat(t2, Int32(id), 0, 0o10000))  // SHM_RDONLY
            #expect(a1 % 16384 == 0 && a2 % 16384 == 0)
            poke32(m1, a1 + 8, 0xC0FFEE)
            #expect(fault_in(m2, a2 + 8, 0) == 0)
            #expect(guestLoad(m2, a2 + 8, as: UInt32.self) == 0xC0FFEE)
            #expect(fault_in(m2, a2 + 8, 1) == -14)  // read-only there
            let ds = UnsafeMutableRawPointer.allocate(byteCount: 112, alignment: 8)
            defer { ds.deallocate() }
            #expect(do_shmctl(Int32(id), 2, addr(ds)) == 0)  // IPC_STAT
            #expect(ds.load(as: Int32.self) == key)
            #expect(ds.load(fromByteOffset: 48, as: UInt64.self) == 10000)
            #expect(ds.load(fromByteOffset: 88, as: UInt64.self) == 2)  // attached twice
            #expect(do_shmctl(Int32(id), 13, addr(ds)) == id)  // SHM_STAT
            #expect(do_shmctl(Int32(id), 1, 0) == -14)  // IPC_SET: no struct to read
            #expect(do_shmctl(Int32(id), 1, addr(ds)) == 0)
            #expect(do_shmctl(Int32(id), 99, 0) == -22)
            #expect(do_shmat(t1, Int32(id), 0x1000_1000, 0) == -22)  // not on a boundary
            #expect(do_shmat(t1, Int32(id), 0x1000_1000, 0o20000) == 0x1000_0000)  // SHM_RND
            #expect(do_shmdt(t1, 0x1000_0000) == 0)
            #expect(do_shmdt(t1, 0x1000_0000) == -22)
            #expect(do_shmdt(t2, a2) == 0)
            #expect(do_shmctl(Int32(id), 0, 0) == 0)  // IPC_RMID: gone from the namespace, kept while attached
            #expect(do_shmctl(Int32(id), 2, addr(ds)) == 0)
            #expect(ds.load(as: Int32.self) == 0 && ds.load(fromByteOffset: 20, as: UInt32.self) & 0o1000 != 0)  // key private, SHM_DEST
            #expect(do_shmget(key, 100, 0) == -2)
            #expect(fault_in(m1, a1 + 8, 0) == 0)  // still mapped where attached
            #expect(do_shmdt(t1, a1) == 0)
            #expect(do_shmctl(Int32(id), 2, addr(ds)) == -22)  // its last attachment gone: so is it
            #expect(do_shmat(t1, -1, 0, 0) == -22)
            #expect(do_shmctl(-1, 2, 0) == -22)
            let priv = do_shmget(0, 100, 0)  // IPC_PRIVATE
            #expect(priv >= 0)
            do_shmctl(Int32(priv), 0, 0)
        }

        @Test func sharedFutexUsesTheSameWordAcrossAddressSpaces() {
            let b = Box()
            let h = open(b.file("/shared", String(repeating: "x", count: 16384)), O_RDWR)
            defer { close(h) }
            let one = GuestProcess(b, pid: 9031)
            let two = GuestProcess(b, pid: 9032)
            let a: UInt64 = 1 << 32
            let bva: UInt64 = 1 << 34
            // The second view starts one 4 KB page into the file, at another 16 KB phase.
            #expect(vm_mmap(one.m, a, 16384, 3, 0x11, h, 0) == Int64(a))
            #expect(vm_mmap(two.m, bva, 4096, 3, 0x11, h, 4096) == Int64(bva))
            one.store(a + 4096, UInt32(37))
            let limit = one.u64(5, 0)
            let done = DispatchSemaphore(value: 0)
            let woke = Held<Int64>()
            Thread {
                woke.value = futex(one.t, [a + 4096, 0, 37, limit])
                done.signal()
            }.start()
            var n: Int64 = 0
            for _ in 0..<500 where n == 0 {
                #expect(futex(two.t, [bva, 129, 1]) == 0)  // private
                #expect(futex(two.t, [bva + 4, 1, 1]) == 0)
                n = futex(two.t, [bva, 1, 1])
                if n == 0 { usleep(1000) }
            }
            #expect(n == 1)
            done.wait()
            #expect(woke.value == 0)
            #expect(futex(two.t, [bva, 5, 1, 1, bva, 0x1000_1000]) == 0)  // add 1
            #expect(one.load(a + 4096, as: UInt32.self) == 38)
        }

        @Test func futexWakeOpCopiesOnlyPrivateMemory() {
            let b = Box()
            let g = GuestProcess(b)
            let word = g.u64(10)
            let shared: UInt64 = (1 << 33) + 4096
            #expect(vm_mmap(g.m, shared, 4096, 3, 0x31, -1, 0) == Int64(shared))
            let child = mm_fork(g.m)!
            defer { mm_put(child) }
            #expect(futex(g.t, [word, 133, 1, 1, word, 0x1000_1000]) == 0)
            #expect(g.load(word, as: UInt32.self) == 11)
            #expect(guestLoad(child, word, as: UInt32.self) == 10)
            // The first touch of the fixed shared mapping is after fork.
            #expect(futex(g.t, [word, 5, 1, 1, shared, 0x1000_3000]) == 0)
            #expect(guestLoad(child, shared, as: UInt32.self) == 3)
            #expect(futex(g.t, [word + 1, 132, 0, 1, word, 11]) == -22)
        }

        @Test func futexesWaitAndWake() {
            let m = mm_new()!
            defer { mm_put(m) }
            let p = dkl_test_proc_new(9030, 9030, 9030, nil, m)!
            let t = dkl_test_task_new(p, 9030)!
            let task = UInt(bitPattern: t)  // (for the waiting threads)
            defer { dkl_test_proc_free(p) }
            let a = UInt64(bitPattern: vm_mmap(m, 0, 4096, 3, 0x22, -1, 0))
            poke32(m, a, 5)
            let priv: UInt64 = 128
            #expect(futex(t, [a, 0 | priv, 4]) == -11)  // WAIT on a value that differs: EAGAIN
            #expect(futex(t, [a + 1, 0 | priv, 5]) == -22)
            #expect(futex(t, [0x1000, 0 | priv, 5]) == -14)
            let ts = a + 64  // a timespec in guest memory, as the call reads it there
            guestStore(m, ts, Int64(0))
            guestStore(m, ts + 8, Int64(5_000_000))
            #expect(futex(t, [a, 0 | priv, 5, ts]) == -110)  // ETIMEDOUT
            guestStore(m, ts, Int64(1))  // WAIT_BITSET: absolute, on the monotonic clock, long past
            guestStore(m, ts + 8, Int64(0))
            #expect(futex(t, [a, 9 | priv, 5, ts, 0, ~0]) == -110)
            #expect(futex(t, [a, 9 | priv | 256, 5, ts, 0, ~0]) == -110)  // FUTEX_CLOCK_REALTIME
            #expect(futex(t, [a, 1 | priv, 1]) == 0)  // nobody to wake
            // a waiter on another thread, woken; private and shared both (each wait bounded: a wake that
            // misses fails the test rather than hanging it)
            let limit = a + 96
            guestStore(m, limit, Int64(5))
            guestStore(m, limit + 8, Int64(0))
            for flags in [priv, 0] {
                let woke = Held<Int64>()
                let done = DispatchSemaphore(value: 0)
                Thread {
                    woke.value = futex(OpaquePointer(bitPattern: task)!, [a, 0 | flags, 5, limit])
                    done.signal()
                }.start()
                var n: Int64 = 0
                for _ in 0..<500 where n == 0 {
                    n = futex(t, [a, 1 | flags, 1])
                    if n == 0 { usleep(1000) }
                }
                #expect(n == 1)
                done.wait()
                #expect(woke.value == 0)
            }
            // a bitset waiter is woken only through its bits
            do {
                var now = timespec()
                clock_gettime(CLOCK_MONOTONIC, &now)
                let deadline = a + 128  // WAIT_BITSET's is absolute, on the monotonic clock
                guestStore(m, deadline, Int64(now.tv_sec) + 5)
                guestStore(m, deadline + 8, Int64(now.tv_nsec))
                let done = DispatchSemaphore(value: 0)
                Thread {
                    _ = futex(OpaquePointer(bitPattern: task)!, [a, 9 | priv, 5, deadline, 0, 0b10])
                    done.signal()
                }.start()
                var n: Int64 = 0
                for _ in 0..<500 where n == 0 {
                    #expect(futex(t, [a, 10 | priv, 1, 0, 0, 0b01]) == 0)
                    n = futex(t, [a, 10 | priv, 1, 0, 0, 0b10])
                    if n == 0 { usleep(1000) }
                }
                #expect(n == 1)
                done.wait()
            }
            // REQUEUE and CMP_REQUEUE
            #expect(futex(t, [a, 4 | priv, 1, 1, a + 8, 4]) == -11)  // the value is not 4
            #expect(futex(t, [a, 4 | priv, 1, 1, a + 8, 5]) == 0)
            #expect(futex(t, [a, 3 | priv, 1, 1, a + 8]) == 0)
            #expect(futex(t, [0x1000, 3 | priv, 1, 1, a + 8]) == -14)
            // WAKE_OP: op (4 bits, 8 shifting oparg) << 28 | cmp << 24 | oparg (12 bits, signed) << 12 | cmparg
            poke32(m, a + 4, 0)
            let steps: [(UInt64, UInt32)] = [
                ((0 << 28) | (0 << 24) | (7 << 12), 7),  // SET 7, if it was 0
                ((1 << 28) | (1 << 24) | (0xfff << 12), 6),  // ADD -1
                ((2 << 28) | (2 << 24) | (8 << 12) | 0xfff, 14),  // OR 8, if it was below -1
                ((3 << 28) | (3 << 24) | (2 << 12), 12),  // ANDN 2
                ((4 << 28) | (4 << 24) | (5 << 12), 9),  // XOR 5
                ((8 << 28) | (5 << 24) | (4 << 12), 16),  // SET 1 << 4
            ]
            for (op, want) in steps {
                #expect(futex(t, [a, 5 | priv, 1, 1, a + 4, op]) == 0)
                #expect(guestLoad(m, a + 4, as: UInt32.self) == want)
            }
            #expect(futex(t, [a, 5 | priv, 1, 1, 0x1000, 0]) == -14)
            // the PI ops on a word naming tid 5, which no task has: UNLOCK_PI's EPERM, TRYLOCK_PI's ESRCH; on a
            // free word, TRYLOCK_PI takes it (the caller's tid), LOCK_PI of one's own is EDEADLK, UNLOCK_PI frees it
            #expect(futex(t, [a, 7 | priv]) == -1)
            #expect(futex(t, [a, 8 | priv]) == -3)
            poke32(m, a, 0)
            #expect(futex(t, [a, 8 | priv]) == 0)
            #expect(guestLoad(m, a, as: UInt32.self) == 9030)
            #expect(futex(t, [a, 6 | priv]) == -35)
            #expect(futex(t, [a, 6 | priv | 256]) == -38)  // FUTEX_CLOCK_REALTIME: LOCK_PI's ENOSYS
            #expect(futex(t, [a, 7 | priv]) == 0)
            #expect(guestLoad(m, a, as: UInt32.self) == 0)
        }
    }
}
