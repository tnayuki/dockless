// dockless running Linux programs in a VM: processes, signals, the virtual network, mounts, the guest
// boundary and the system calls with tests of their own (Guest/*.c). Three suites, cut where their times come
// out about even, so they run beside each other (and beside ApiTests and LayerTests); each serialized within
// (the network tests share addresses and ports), and each on a root of its own (an exec goes to the engine
// running on its root).
import Foundation
import Testing

@Suite(.serialized) struct ContainerTests {
    typealias F = Fixture

    @Test func staticBinary() throws {
        #expect(try F.dockless(["/tmp/dockless-tests/hello"]).stdout == "hello from linux\n")
    }

    @Test func dynamicBusybox() throws {
        #expect(try F.dockless(["/bin/busybox", "echo", "hi"]).stdout == "hi\n")
    }

    @Test func spliceInterruptedAndOutOfSpace() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let result = try F.dockless(["/tmp/dockless-tests/splice"], options: ["-v", "\(dir.path):/limited:tmpfs=4"], timeout: 15)
        #expect(result.status == 0 && result.stdout == "splice ok\n", "\(result.stderr)")
    }

    // the program's own pseudo-terminals (vm/tty.c)
    @Test(arguments: ["ptys", "ptys-amd64", "ptys-i386"]) func pseudoTerminalsAsLinux(_ guest: String) throws {
        let want = """
            open 1 gptn 0 0 locked EIO early EAGAIN 0 master 5:2 slave 136:0 20620 0:5 /dev/pts/0
            termios 500 5 bf 8a3b 3 bad EFAULT EFAULT ENOTTY termio 0
            line ab^J echo ab^M^J pending 3 set 0 kept x^M^J epoll 0 closed 1 last then 10 EIO epoll 1 10 again EAGAIN echo 0
            packet ^@p peer /dev/pts/0 chown 0 chmod 0 1000:5 600 pgrp ENOTTY 0
            gone No such file or directory
            ctty none No such device or address open 1 1 1 scty 0
            signals 0123 sid 1 hup 4 hung read 0 write EIO
            run up ended by 2 read EIO
            number 0 rights EIO
            modes 0 write Bad file descriptor read 3 1 write 3 read Bad file descriptor slave 3

            """
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60)
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // /proc/<pid>/mem and pagemap (vm/procmem.c); under the translator too, whose copy of patched code goes
    @Test(arguments: ["procmem", "procmem-amd64", "procmem-i386"], [false, true]) func processMemoryFilesAsLinux(_ guest: String, translated: Bool) throws {
        let want = """
            self 5 here write 6 there seek 1 readv 5 th ere moved 5 rdonly EBADF null EIO
            readonly 3 MEMf file ffff shared EIO none 7 hidden cut 4096 hole EIO
            code 2 2
            pagemap 1 0 1 file 0 1 place EBADF EBADF EBADF odd EINVAL EINVAL end 0
            child 6 child own 0 child sees poked after exec 0 other EACCES self EACCES

            """
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60, env: translated ? ["DOCKLESS_TRANSLATE": "1"] : [:])
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // a process's own root (sys/chroot.c), the answers Linux 6.8's
    @Test(arguments: ["chroots", "chroots-amd64", "chroots-i386"]) func chrootAsLinux(_ guest: String) throws {
        _ = try F.dockless(["/bin/rm", "-rf", "/tmp/chroots"], timeout: 15)
        let want = """
            errors ENOENT ENOTDIR
            root x user second closed EACCES EACCES EACCES again EACCES chroot EPERM ENOENT access EACCES
            chroot ok chdir ok cwd / /name inner ../../name inner /proc ENOENT /tmp ENOENT
            links inner inner inner ELOOP nofollow ELOOP slash ok text /name lstat 1 dir ENOTDIR ENOTDIR ENOENT
            make ok ok ok through move ok through ok gone ok ok ok EINVAL EBUSY EEXIST ok ok
            calls ok ok ok ok 640 5:6 2 ok xattr ENOENT
            changed deep ENOENT second new ENOENT new
            openat2 in beneath EXDEV inroot ok fd in in
            asked ENOTDIR ENOTDIR deep shut EACCES EACCES EACCES EACCES open ok
            nested ok cwd (unreachable)/tmp/chroots/jail ok /inner deep ../name ELOOP fd ELOOP
            outside ok cwd (unreachable)/tmp/chroots realpath ENOENT name outer jail/name in jail/../name in fd outer root / cwd /tmp/chroots through outer fchdir ok chroot . ok / root /
            socket ok listen ok name /sub/sock connect ok by the container's ENOENT unlink ok watch 1 new
            exec in / /name second
            script in /sub /name second
            renamed cwd /sub /name2 second
            parent outer ENOENT

            """
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60)
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // descriptors the engine keeps as pipes are none to splice, tee and vmsplice (LTP's splice07)
    @Test func spliceRefusesAnonymousFiles() throws {
        let r = try F.dockless(["/tmp/dockless-tests/anonsplice"], timeout: 15)
        let one = " pipe EINVAL file EINVAL socket EINVAL into refused tee EINVAL vmsplice EBADF\n"
        let want = "signalfd\(one)inotify\(one)pidfd\(one)unconnected EINVAL pipes ok\n"
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // (Guest/tmpcalls.c: inotify's events in the order Linux's fsnotify gives them, a directory's mark before its file's)
    @Test func tmpfsCallsAsLinux() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/tmpcalls"], options: ["-v", "\(dir.path):/t:tmpfs=1048576"], timeout: 30)
        let want = """
            xattr ok File exists No data available ok 5 hello 5 -1 Result not representable -1 No data available 17 2 ok No data available
            cwd 1 /t/e ok
            inotify 1 2 3 1:C:f 1:O:f 1:M:f 2:M 1:A:f 2:A 1:CW:f 2:CW 1:O:f 2:O 1:CN:f 2:CN 1:T:f 2:T
            inotify 1:MF:f# 1:MT:g= 2:MS 1:MF:g# 1:MT:k= 2:MS 3:T 3:DS 3:I 1:C/:s 2:T 2:DS 2:I 1:D:k 1:D/:s
            oneshot 1 1:C:h 1:I
            unlinked 1 1:M:u
            excl 2 1:I
            fdinfo 84000002 3 2400002
            dnotify 0 0 0 0 1 chmodps renamep out file Not a directory sigio 1
            tmpfile ok ok 644 hello! No such file or directory Not a directory Invalid argument
            created 1 0 0
            overflow 16384 1 1

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // descriptors, and what is told of their files (Guest/fdcalls.c)
    @Test(arguments: ["fdcalls", "fdcalls-x86", "fdcalls-i386"]) func descriptorsAsLinux(program: String) throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/\(program)", "/t"], options: ["-v", "\(dir.path):/t:tmpfs=1048576"], timeout: 30)
        let want = """
            tmpfile read Bad file descriptor size 3 links 0 cloexec 0 1 flags Invalid argument, Invalid argument
            linked ok xy z links 1 elsewhere Cross-device link
            limit ok No space left on device zeroed ok No space left on device
            many 80 group 321 links 0 0 in 1
            epoll level 1 2 none 0 0 edge 1 1 sum 5 then 0 drained 1 1 oneshot 0 1 4 then 0
            opath Bad file descriptor, Bad file descriptor, Bad file descriptor, Bad file descriptor
            async ok 0 0 dnotify 1 1 root ok
            created 1 0 refused No file descriptors available 0 device 620 0 1 mode 0
            pipes 5
            in time 1:O:f 2:T 2:I; links 1 1:O:new 3:T 3:M; open 1:O:g 3:T; closed 3:M 3:DS 3:I;
            trunc 1:M; exchange 3:MF:f 3:MT:h 1:MS 3:MF:h 3:MT:f 2:MS; itself; root 1:O/ 1:CN/;
            named 1:C:t 2:T; closed 2:DS 2:I; oneshot 1 3:O 3:I;
            fdinfo 3 1 reaped 0 0
            group No such device, ok, Address in use
            i386 1 1

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // devices and sockets made by mknod, file handles, namespaces and a few errors (Guest/nodecalls.c)
    @Test(arguments: ["nodecalls", "nodecalls-x86", "nodecalls-i386"]) func nodesAndHandlesAsLinux(program: String) throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/\(program)", "/t"], options: ["-v", "\(dir.path):/t:tmpfs=1048576"], timeout: 30)
        let want = """
            null: ok 20640 1,3 entry 2 statx 20640 1,3 open ok 1 0 120 own 1 1 again File exists xattr Operation not permitted gone ok
            zero: ok 20666 1,5 entry 2 statx 20666 1,5 open ok 1 1 0 own 1 1 again File exists xattr Operation not permitted gone ok
            loop: ok 60600 7,300 entry 6 statx 60600 7,300 open Operation not permitted again File exists xattr Operation not permitted gone ok
            sock: ok 140777 0,0 entry 12 statx 140777 0,0 open No such device or address again File exists xattr Operation not permitted gone ok
            handle Value too large for data type 12 ok ok same 1 1 ok differ 1
            handle errors Bad file descriptor, Not a directory, Bad address, Bad address, Invalid argument, Bad address, Invalid argument, No such file or directory, fid ok, Invalid argument
            ns 1 12 0 Invalid argument, Invalid argument, Operation not permitted, Operation not permitted, 4000000 ok 0 owner 1 Not a tty
            group Address not available, ok, Address in use, ok
            setgroups Invalid argument, Bad address
            bind Address family not supported by protocol

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
        // (a bind mount takes no device: the Mac's user makes none)
        let b = try F.dockless(["/bin/busybox", "mknod", "/t/null", "c", "1", "3"], options: ["-v", "\(dir.path):/t"], timeout: 30)
        #expect(b.status != 0 && b.stderr.contains("Operation not permitted"), "\(b.stderr)")
    }

    // the same calls in a bind mount: inotify's events from the engine's own calls, as in a tmpfs mount
    @Test func bindMountCallsAsLinux() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/tmpcalls"], options: ["-v", "\(dir.path):/t"], timeout: 30)
        let lines = r.stdout.split(separator: "\n").filter { ["inotify", "oneshot", "unlinked", "excl", "dnotify"].contains($0.split(separator: " ").first ?? "") }
        let want = [
            "inotify 1 2 3 1:C:f 1:O:f 1:M:f 2:M 1:A:f 2:A 1:CW:f 2:CW 1:O:f 2:O 1:CN:f 2:CN 1:T:f 2:T",
            "inotify 1:MF:f# 1:MT:g= 2:MS 1:MF:g# 1:MT:k= 2:MS 3:T 3:DS 3:I 1:C/:s 2:T 2:DS 2:I 1:D:k 1:D/:s",
            "oneshot 1 1:C:h 1:I", "unlinked 1 1:M:u", "excl 2 1:I",
            "dnotify 0 0 0 0 1 chmodps renamep out file Not a directory sigio 1",
        ]
        #expect(r.status == 0 && lines == want[...].map { Substring($0) }, "\(r.stdout) \(r.stderr)")
    }

    // a bind mount the Mac changes while watched (Guest/macwatch.c): the Mac's changes, from FSEvents, and the
    // container's own once, from the engine (FSEvents' own marked and left out)
    @Test func bindMountWatchedWhileTheMacChangesIt() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let fm = FileManager.default
        Thread {  // (not GCD's global queue, which the tests' blocked threads can starve: Fixture.run)
            for _ in 0..<300 where !fm.fileExists(atPath: dir.appendingPathComponent("ready").path) { usleep(100_000) }
            usleep(500_000)
            let step = { _ = usleep(500_000) }
            try? Data("hi".utf8).write(to: dir.appendingPathComponent("mac"))  // (in place: createFile's renames a copy in)
            step()
            try? fm.moveItem(at: dir.appendingPathComponent("mac"), to: dir.appendingPathComponent("mac2"))
            step()
            try? fm.removeItem(at: dir.appendingPathComponent("mac2"))
            step()
            try? Data().write(to: dir.appendingPathComponent("done"))
        }.start()
        let r = try F.dockless(["/tmp/dockless-tests/macwatch"], options: ["-v", "\(dir.path):/t"], timeout: 60)
        #expect(r.status == 0 && r.stdout == "events C:ready CW:ready C:sock C:mac M:mac CW:mac MF:mac MT:mac2 D:mac2 C:done\n", "\(r.stdout) \(r.stderr)")
    }

    // many watches in a bind mount, the Mac changing what is watched while more are added (Guest/manywatch.c): each
    // change told, once, and none from before a watch
    @Test(.timeLimit(.minutes(1))) func bindMountChangedWhileWatchesAreAdded() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("x/y"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try Data("a".utf8).write(to: dir.appendingPathComponent("file"))
        let count = 600
        @Sendable func place(_ i: Int) -> String { dir.path + (i < count / 3 ? "/x/y/d\(i)" : i < 2 * count / 3 ? "/x/d\(i)" : "/d\(i)") }
        @Sendable func add(_ path: String, _ text: String = "x") {  // (in place: createFile's renames a copy in)
            let h = open(path, O_CREAT | O_WRONLY | O_APPEND, 0o644)
            write(h, text, text.utf8.count)
            close(h)
        }
        final class Made: @unchecked Sendable { var n = 0 }
        let made = Made()
        let ended = DispatchSemaphore(value: 0)
        let root = dir.path
        Thread {  // (not GCD's global queue, which the tests' blocked threads can starve: Fixture.run)
            defer { ended.signal() }
            let end = Date().addingTimeInterval(40)
            var last = -1
            while last < count - 1, Date() < end {  // the directory watched last, as soon as it is
                var n: Int32 = 0
                let h = open("\(root)/progress", O_RDONLY)
                if h < 0 || read(h, &n, 4) != 4 { n = 0 }
                if h >= 0 { close(h) }
                if Int(n) - 1 == last || n == 0 {
                    usleep(100)
                    continue
                }
                last = Int(n) - 1
                add("\(place(last))/m")
                made.n += 1
            }
            add("\(place(0))/done")
            while access("\(root)/removed", F_OK) != 0, Date() < end { usleep(1000) }
            for path in ["\(place(0))/done", "\(root)/file", "\(root)/written"] { add(path) }
            while access("\(root)/again", F_OK) != 0, Date() < end { usleep(10_000) }
            for (path, text) in [("\(place(0))/once", "x"), ("\(place(0))/spent", "x"), ("\(root)/file", "x"), ("\(place(count - 1))/last", "")] {
                usleep(200_000)
                add(path, text)
            }
        }.start()
        let r = try F.dockless(["/tmp/dockless-tests/manywatch"], options: ["-v", "\(dir.path):/t"], timeout: 50)
        ended.wait()
        #expect(made.n > 50, "\(made.n) made")
        let want = "told \(made.n) again 0\nolder 0\nagain 0:Conce 0:I 1:M 599:Clast\n"
        #expect(r.status == 0 && r.stdout == want, "\(made.n) made: \(r.stdout) \(r.stderr)")
    }

    @Test(arguments: ["addrform", "addrform-amd64", "addrform-i386"]) func ipv6AddressForm(_ guest: String) throws {
        let net = "\(F.data)/net-\(guest)-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: net) }
        try "127.0.0.1 localhost\n10.89.0.9 a\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        for options in [[], ["--net", net, "--ip", "10.89.0.9"]] {
            let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], options: options, timeout: 30)
            #expect(r.status == 0 && r.stdout == "addrform ok\n", "\(options) \(r.stdout) \(r.stderr)")
        }
    }

    @Test(arguments: ["procinfo", "procinfo-amd64", "procinfo-i386"]) func processInfoIoctls(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "proc ioctls ok\n", "\(r.stdout) \(r.stderr)")
    }

    @Test(arguments: ["residency", "residency-amd64", "residency-i386"]) func pageResidency(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "page residency ok\n", "\(r.stdout) \(r.stderr)")
    }

    // memfd seals (Guest/memseals.c), as Linux's
    @Test func memfdSealsAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/memseals"])
        let want = """
            get 0 1 Invalid argument
            plain Operation not permitted
            busy Resource busy ok
            write Operation not permitted Operation not permitted Permission denied 1 Operation not permitted ok
            resize ok 14 Operation not permitted Operation not permitted ok Operation not permitted 4096
            grow 4096 Operation not permitted Operation not permitted Operation not permitted Operation not permitted
            trunc 1 0 1 0 1 0
            again Operation not permitted, Operation not permitted, Operation not permitted, Operation not permitted, Operation not permitted, Resource temporarily unavailable, ok, Invalid argument, Operation not permitted 2 2 5 aio -1
            exec 32 Operation not permitted ok 3e many 300 made 666 777 3e Operation not permitted

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    @Test func shellPipesForkExec() throws {
        let r = try F.dockless(["/bin/sh", "-c", "a=$((6*7)); n=$(for i in 1 2 3; do echo $i; done | wc -l); cd /etc; echo $a $n $(pwd)"])
        #expect(F.words(r.stdout) == "42 3 /etc")
    }

    @Test func exitStatus() throws {
        #expect(try F.dockless(["/bin/sh", "-c", "exit 7"]).status == 7)
    }

    // /proc/sys's directories are directories: a path through them resolves (Elasticsearch takes the real
    // path of /proc/sys/net/core/somaxconn), and they list what is in them; /proc lists sys from the first;
    // a write is refused (read-only, as Docker mounts it)
    @Test func procSysIsADirectoryTree() throws {
        let sh = """
            ls /proc | grep -c '^sys$'; realpath /proc/sys/net/core/somaxconn; stat -c %F /proc/sys/net; ls /proc/sys/net/core
            echo 32768 > /proc/sys/kernel/pid_max || cat /proc/sys/kernel/pid_max
            """
        let r = try F.dockless(["/bin/sh", "-c", sh])
        #expect(r.stdout == "1\n/proc/sys/net/core/somaxconn\ndirectory\nsomaxconn\n4194304\n", "\(r.stderr)")
        #expect(r.stderr.contains("Read-only file system"), "\(r.stderr)")
    }

    // /proc/self/status's signal lines (the JDK's attach checks SigCgt for SIGQUIT): pending on the thread and
    // on the process (SigQ counting each queue's), blocked, ignored and caught; thread-self's the calling thread's
    @Test func statusSignalMasks() throws {
        #expect(
            try F.dockless(["/tmp/dockless-tests/sigstatus"]).stdout
                == "SigQ:\t3\nSigPnd:\t0000000000004001\nShdPnd:\t0000000000000001\nSigBlk:\t0000000000004001\nSigIgn:\t0000000000000200\nSigCgt:\t0000000000000804\n"
                + "ThreadSigBlk:\t0000000000004003\nThreadPid:\t1,1\nThreadRace:\t0\n")
    }

    // SO_PEERCRED: the peer process's pid, uid and gid as of its connect, listen or socketpair (the JDK's
    // attach listener checks them)
    // (the socket files' host paths within macOS's 104 bytes, and past them: made short for the host's calls)
    @Test(arguments: [0, 120]) func peerCredentials(_ longer: Int) throws {
        let dir = "/tmp/dockless-pc-\(getpid())-" + String(repeating: "d", count: longer)
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/peercred", "/run/pc"], options: ["-v", "\(dir):/run/pc"], env: ["DKL_PEERCRED_SWEEP": "1"])  // (a sweep at every note)
        let want = "pair=1 listening=1 client=1,1 accepted=1,1000,1000 inherited=1,1000 kept=1,1000 again=1 relisten=1,2000 renamed=1 bindmove=1 early=1,1000 "
        let sent = "passed=1 dgpair=1 dgconnect=0,-1,0 in-flight=1,1 two-ways=1 five-ways=1 named=1 "
        #expect(r.stdout == want + sent + "unconnected=0,-1,-1 tcp=0,-1,-1 pipe=ENOTSOCK short=4,1\n", "\(r.stderr)")
    }

    // SCM_RIGHTS received with no control buffer: closed, MSG_CTRUNC set, as Linux has them (they were
    // left open, a pipe's reader never at its end, and the flag not set)
    @Test func rightsWithoutControlBuffer() throws {
        let r = try F.dockless(["/tmp/dockless-tests/nocontrol"])
        #expect(r.stdout == "received 1 MSG_CTRUNC\npipe eof\n", "\(r.stderr)")
    }

    // A short mount path for Unix sockets. Only some clients wait for the server's first line.
    private func execPair(
        _ program: String, _ server: String, _ client: String, mount: String, file: String = "", ready: String? = nil,
        env: [String: String] = [:], options: [String] = [], check: (F.Output, F.Output, String) throws -> Void
    ) throws {
        try F.ready.get()
        let dir = "/tmp/dkl-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let path = file.isEmpty ? mount : "\(mount)/\(file)"
        let exe = "/tmp/dockless-tests/\(program)"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = ["run", "--accept-execs", "-v", "\(dir):\(mount)", F.root, exe, server, path]
        p.environment = ProcessInfo.processInfo.environment.merging(env) { $1 }
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        try p.run()
        let pid = p.processIdentifier
        Thread {  // (not GCD's global queue: Fixture.run)
            sleep(30)
            if p.isRunning { kill(pid, SIGKILL) }
        }.start()
        defer {
            if p.isRunning {
                kill(pid, SIGKILL)
                p.waitUntilExit()
            }
        }
        let h = out.fileHandleForReading
        var seen = Data()
        if let ready {
            while !String(decoding: seen, as: UTF8.self).contains(ready) {
                let d = h.availableData
                try #require(!d.isEmpty, "server exited before \(ready)")
                seen += d
            }
        }
        let c = try F.dockless([exe, client, path], options: ["--exec"] + options, timeout: 30)
        if c.status != 0 && p.isRunning { kill(pid, SIGKILL) }
        seen += h.readDataToEndOfFile()
        p.waitUntilExit()
        try check(F.Output(stdout: String(decoding: seen, as: UTF8.self), stderr: "", status: p.terminationStatus, pid: pid), c, dir)
    }

    // SO_PEERCRED between a container's server and docker exec's client as another uid (psql to postgres's peer
    // authentication); each sees the other as it is
    @Test func peerCredentialsWithAnExec() throws {
        try execPair("crossfds", "serve", "connect", mount: "/run/pc", file: "s", ready: "listening", options: ["--ids", "1000:1000:1000:1000:1000:1000"]) { server, c, _ in
            #expect(c.stdout == "peer pid=1 uid=0 gid=0\n")
            #expect(server.stdout == "listening\npeer pid=other uid=1000 gid=1000\n")
        }
    }

    // an exec's connect as soon as the container's server listens (before the listen's call has returned to it:
    // DKL_PEERCRED_LISTEN_PAUSE holds it there) still sees that server, and is seen by it
    @Test func peerCredentialsRightAsItListens() throws {
        try execPair("crossfds", "serve", "connect", mount: "/run/pc", file: "s", env: ["DKL_PEERCRED_LISTEN_PAUSE": "2000"], options: ["--ids", "1000:1000:1000:1000:1000:1000"]) {
            server, c, _ in
            #expect(c.stdout == "peer pid=1 uid=0 gid=0\n")
            #expect(server.stdout == "listening\npeer pid=other uid=1000 gid=1000\n")
        }
    }

    // tgkill and tkill from docker exec at a thread of the container's process but its first (a JVM's, a Go
    // runtime's), as Linux reaches it in the one pid namespace; at that tid as another process's, ESRCH
    @Test func threadsReachedFromAnExec() throws {
        try execPair("peertids", "hold", "send", mount: "/run/pt", file: "t", ready: "ready") { server, c, _ in
            // (its priority changed and read)
            #expect(c.stdout == "tgkill=0 tkill=0 wrong=-3\npriority set=0 get=0\n")
            #expect(server.stdout == "ready\nthread usr1=1 usr2=1 first=1\n")
        }
    }

    // the container's process seen from docker exec's process: its /proc/<pid>/status with its signal lines and
    // capabilities, capget of it and of its second thread (that thread's own), a child of it ended and not reaped
    // (its status's lines still), as Docker on arm64 Linux prints peerstate.c's lines with
    // both processes in one container
    @Test func stateSeenFromAnExec() throws {
        try execPair("peerstate", "hold", "ask", mount: "/run/ps", file: "f") { server, c, _ in
            #expect(c.stdout == "status lines=4 blk-hup=1 ign-usr2=1 cgt-usr1=1\ncapget process=0 same-as-status=1 kill=1 thread=0 kill=0\nzombie state=Z lines=3\n", "\(c.stderr)")
            #expect(server.stdout == "held\n")
        }
    }

    // the container's process whose first thread has ended (its second going on), seen from docker exec's process:
    // its status's signal and capability lines still there, as Linux keeps the ended first thread (Threads: 2,
    // and its mask as it was, which musl's pthread_exit left blocking every signal: SIGUSR2 too)
    @Test func stateOfAProcessWhoseFirstThreadEnded() throws {
        try execPair("peerstate", "lead", "led", mount: "/run/ps", file: "f") { server, c, _ in
            #expect(c.stdout == "led threads=2 lines=3 blk-usr2=1\n", "\(c.stderr)")
            #expect(server.status == 0)
        }
    }

    // a kill from docker exec's process to the container's process: its siginfo names the sender (SI_USER, its pid),
    // as Linux's in one pid namespace; its priority read and changed, its /proc's cwd, environ, maps, fd and task
    @Test func aSignalFromAnExecCarriesItsSender() throws {
        try execPair("xkill", "wait", "send", mount: "/run/xk", file: "pid") { _, c, dir in
            let lines = c.stdout.split(separator: "\n").map(String.init)
            let sender = lines.last ?? ""
            let got = (try? String(contentsOfFile: "\(dir)/pid.out", encoding: .utf8)) ?? ""
            #expect(lines.first == "nice=7 ", "\(c.stdout)")  // (getpriority of it: its nice)
            // (its /proc entries: cwd, environ, maps, fd, task; its priority changed by it)
            #expect(lines.count == 4 && lines[2] == "cwd=/run/xk environ=1 maps=1 fds=1 tasks=1 set=0 nice=9", "\(c.stdout)")
            #expect(lines.count == 4 && lines[1] == "sigq=1", "\(c.stdout)")  // (its own status's SigQ: the exec's pending one counted)
            #expect(!sender.isEmpty && got == "0 \(sender)\n", "\(got) \(sender) \(c.stderr)")
        }
    }

    // an eventfd and a socketpair's end sent by the container's process to docker exec's by SCM_RIGHTS: the
    // eventfd still one (a count written on either side read on the other), the socket's SO_PEERCRED its sender's
    @Test func eventfdsAndPeerCredsPassedToAnExec() throws {
        try execPair("xefd", "a", "b", mount: "/run/xe") { server, c, _ in
            #expect(c.stdout == "b read=8 got=4 peercred-is-a=1\n", "\(c.stdout) \(c.stderr)")
            #expect(server.stdout == "a got=3\n")
        }
    }

    // capabilities in /proc/<pid>/status, as an exec gives them: root's every one, another uid's none
    @Test func capabilitiesInStatus() throws {
        let sh = ["/bin/sh", "-c", "grep -E '^Cap(Prm|Eff|Bnd)' /proc/self/status"]
        let all = "000001ffffffffff"
        let none = "0000000000000000"
        #expect(try F.dockless(sh).stdout == "CapPrm:\t\(all)\nCapEff:\t\(all)\nCapBnd:\t\(all)\n")
        #expect(try F.dockless(sh, options: ["--ids", "1000:1000:1000:1000:1000:1000"]).stdout == "CapPrm:\t\(none)\nCapEff:\t\(none)\nCapBnd:\t\(all)\n")
        // a bounding set (Docker's default): root's only those, kept across exec; another uid's none, the set kept
        let docker = "00000000a80425fb"
        #expect(try F.dockless(sh, options: ["--caps", "a80425fb"]).stdout == "CapPrm:\t\(docker)\nCapEff:\t\(docker)\nCapBnd:\t\(docker)\n")
        #expect(
            try F.dockless(sh, options: ["--caps", "a80425fb", "--ids", "1000:1000:1000:1000:1000:1000"]).stdout
                == "CapPrm:\t\(none)\nCapEff:\t\(none)\nCapBnd:\t\(docker)\n")
    }

    // the calls that name a thread (sched_*, ioprio_*, prlimit64): for itself, for none there is (ESRCH), for a
    // negative pid; a policy, an I/O priority and sched_setattr's nice kept and answered, as Docker on arm64
    // Linux prints pidcalls.c's lines
    @Test func callsThatNameAThread() throws {
        let want = [
            "getscheduler 0 0 -3 -22",
            "getparam 0 0 -3 -22 null=-22",
            "setparam 0 -3 -22 prio1=-22",
            "setscheduler 0 -3 -22 badpolicy=-22",
            "batch 0 3 0 0",
            "getaffinity 1 -3 -3 small=-22",
            "setaffinity 0 -3 -3",
            "rr_interval 0 0.001000000 -3 -22",
            "getattr 0 size=56 policy=0 nice=0 -3 -22",
            "setattr 0 policy=3 nice=5 sched=3 prio=15 back=0 small=-7 badpolicy=-22 nopid=-3 flags=-22",
            "prlimit 0 -3 -3",
            "getpriority -3 -3",
            "ioprio_get 0 0 -3 16389 16389 badwho=-22",
            "ioprio_set 0 16391 0 24576 nopid=-3 badclass=-22 badlevel=0",
        ]
        let r = try F.dockless(["/tmp/dockless-tests/pidcalls"], options: ["--caps", "a80425fb"])  // (Docker's default capabilities)
        #expect(r.stdout == want.joined(separator: "\n") + "\n", "\(r.stderr)")
    }

    // whose priorities a process may change (another uid's: not without CAP_SYS_NICE, by sched_*, setpriority or
    // ioprio_set for a thread, a group or a user), and what is each thread's own (its nice; SCHED_RESET_ON_FORK's
    // fork; the flag kept; its utilization clamps), as Docker on arm64 Linux prints pidperms.c's lines with
    // --cap-add SYS_NICE (its bounding set given the engine as Docker's would be)
    @Test func prioritiesWhoseAndOwn() throws {
        let want = [
            "other sched -1 -1 -1 setpriority -1",
            "other ioprio -1 -1 -1",
            "reset-flag 0 -1",
            "after other: sched=0 nice=0 ioprio=0",
            "thread nice set=0 main=0 thread=7 prio main=20 thread=13",
            "setpriority thread=0 main=0 thread=4 ioprio-grp=16388",
            "prlimit by tid 0",
            "fork fifo: set=0 sched=0 prio=0",
            "fork batch: set=0 nice-set=0 sched=3 nice=0",
            "parent after: sched=0x40000003 nice=-5",
            "uclamp set=0 min=100 max=200 big=-22 crossed=-22 short=-22 min=100",
            "rr_interval null -14 -3",
        ]
        let r = try F.dockless(["/tmp/dockless-tests/pidperms"], options: ["--caps", "a88425fb"])  // (Docker's default and SYS_NICE)
        #expect(r.stdout == want.joined(separator: "\n") + "\n", "\(r.stderr)")
    }

    // PR_SET_KEEPCAPS and the securebits (mysql's entrypoint sets the flag before it leaves root): the permitted
    // capabilities kept as all three uids leave 0, the effective ones gone; the flag a fork's too, an exec's
    // not; locked, kept; SECBIT_NO_SETUID_FIXUP; the bits CAP_SETPCAP's. As Docker on arm64 Linux prints
    // keepcaps.c's lines
    @Test func keepCapabilities() throws {
        let want = [
            "root: eff=1 keep=0 bits=0",
            "without: setresuid=0 eff=0 prm=0 keep=0",
            "with: set=0 setresuid=0 eff=0 prm-kept=1 keep=1 bits=16",
            "after exec: eff=0 prm=0 keep=0",
            "fork child keep=1",
            "securebits set=0 get=48 keep=1 unset=-1 bad=-22",
            "no-fixup set=0 seteuid=0 eff-kept=1",
            "unprivileged securebits=-1 keepcaps=0",
        ]
        let r = try F.dockless(["/tmp/dockless-tests/keepcaps"])
        #expect(r.stdout == want.joined(separator: "\n") + "\n", "\(r.stderr)")
    }

    // seccomp as Linux runs it (Seccomp.c's cases): the calls' answers, refused programs, ERRNO, TRAP's siginfo,
    // stacked filters, an argument looked at, TSYNC, a fork's and an exec's, the kills, strict mode,
    // /proc's Seccomp lines. Docker on arm64 Linux (--security-opt seccomp=unconfined) prints the same but
    // its listener line (avail=0 new=0: dockless has no user notification)
    @Test func seccompFilters() throws {
        let want = [
            "start mode=0",
            "avail 0 0 0 0 0 0 0 -95",
            "sizes 0 80 24 64",
            "ops -22 -22 -22",
            "no-nnp exit 0",
            "strict write ok",
            "strict signal 9",
            "refused -22 -22 -22 -22 -22 -22 -22 -22 -22 -14",
            "flags -22",
            "listener avail=-95 new=-22",
            "errno-filter 0",
            "getppid -42 getpid-ok 1",
            "tsync thread getppid -42",
            "trap-filter 0",
            "trap ret=1234 code=1 errno=7 nr=155 arch=0xc00000b7 addr=1",
            "stacked gettid -6 getppid -42",
            "trace -38 log 0 notif -38",
            "arg 0:1 99:-13",
            "status mode=2 filters=+9 prctl=2",
            "fork exit 0",
            "exec mode=2 getppid=-42 prctl=2",
            "execve exit 0",
            "tsync diverged tid=1 esrch=-3 getsid=1",
            "kill-process signal 31",
            "kill-thread signal 31",
            "kill-thread-of-two exit 5",
            "trap-blocked signal 31",
        ]
        let r = try F.dockless(["/tmp/dockless-tests/seccomp"], timeout: 60)
        #expect(r.stdout == want.joined(separator: "\n") + "\n", "\(r.stderr)")
        #expect(r.status == 0)
    }

    // supplementary groups as the engine was given them (sorted, as Linux's setgroups keeps them), kept across fork
    // and exec (sh's child grep, id)
    @Test func supplementaryGroups() throws {
        let sh = ["/bin/sh", "-c", "grep Groups /proc/self/status; id -G"]
        #expect(try F.dockless(sh, options: ["--groups", "27,0,10"]).stdout == "Groups:\t0 10 27 \n0 10 27\n")
        #expect(try F.dockless(sh).stdout == "Groups:\t\n0\n")
    }

    // a user's permissions where only the VM looks (exec, chdir) and in a bind mount (its files as the guest
    // sees them: the Mac user's are root's), as Linux judges them; root without CAP_DAC_OVERRIDE the bits only
    @Test func permissionsOfAUser() throws {
        let dir = "\(F.data)/perm-mount"
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try "host\n".write(toFile: "\(dir)/f", atomically: true, encoding: .utf8)
        chmod(dir, 0o755)
        chmod("\(dir)/f", 0o644)
        let setup =
            "rm -rf /tmp/pt; mkdir -p /tmp/pt/d700; chmod 700 /tmp/pt/d700; printf '#!/bin/sh\\necho ran\\n' > /tmp/pt/x700; chmod 700 /tmp/pt/x700;"
            + " cp /tmp/pt/x700 /tmp/pt/x755; chmod 755 /tmp/pt/x755; cp /tmp/pt/x700 /tmp/pt/mine; chown 1000 /tmp/pt/mine; echo s > /tmp/pt/s600; chmod 600 /tmp/pt/s600"
        _ = try F.dockless(["/bin/sh", "-c", setup])
        let probe =
            "for c in '/tmp/pt/x700' '/tmp/pt/x755' '/tmp/pt/mine' 'cd /tmp/pt/d700' 'cat /mnt/f' 'echo w >> /mnt/f' 'cat /tmp/pt/s600'; do"
            + " if (eval \"$c\") >/dev/null 2>&1; then echo \"$c ok\"; else echo \"$c no\"; fi; done"
        let user = try F.dockless(["/bin/sh", "-c", probe], options: ["--ids", "1000:1000:1000:1000:1000:1000", "-v", "\(dir):/mnt"])
        #expect(
            user.stdout == "/tmp/pt/x700 no\n/tmp/pt/x755 ok\n/tmp/pt/mine ok\ncd /tmp/pt/d700 no\ncat /mnt/f ok\necho w >> /mnt/f no\ncat /tmp/pt/s600 no\n")
        let root = try F.dockless(["/bin/sh", "-c", probe], options: ["--caps", "a80425f9", "-v", "\(dir):/mnt"])  // (Docker's, DAC_OVERRIDE dropped)
        #expect(root.stdout == "/tmp/pt/x700 ok\n/tmp/pt/x755 ok\n/tmp/pt/mine no\ncd /tmp/pt/d700 ok\ncat /mnt/f ok\necho w >> /mnt/f ok\ncat /tmp/pt/s600 ok\n")
        _ = try F.dockless(["/bin/rm", "-rf", "/tmp/pt"])
    }

    // an eventfd, a timerfd and a memfd passed by SCM_RIGHTS stay what they were (an eventfd's 8-byte counter,
    // its original closed first); /proc names each as Linux does
    @Test func fdsStayWhatTheyAreThroughScmRights() throws {
        let want = "links anon_inode:[eventfd] anon_inode:[timerfd] /memfd:crossfds (deleted)\neventfd read=8 value=5\nagain write=8 read=8 value=7\n"
        let more = "timerfd read=8 value=1\nmemfd pread=5 hello\nin flight read=8 value=9 anon_inode:[eventfd]\ndropped ok=1\nmemfd names -14 -22\n"
        #expect(try F.dockless(["/tmp/dockless-tests/crossfds"]).stdout == want + more)
    }

    // the interface ioctls (Java's NetworkInterface lists interfaces by them; Elasticsearch could not pick
    // its address): lo alone, and with a network eth0 too, as netlink shows them
    @Test func interfaceIoctls() throws {
        let lo = "lo 127.0.0.1 flags=0x49 addr=127.0.0.1 brd=0.0.0.0 mask=255.0.0.0 mtu=65536 hw=772,00:00:00:00:00:00 index=1 name=lo\n"
        let tail = "other=ENODEV pipe=ENOTTY bad=EFAULT conf-bad=EFAULT conf-pipe=ENOTTY\n"
        let alone = try F.dockless(["/tmp/dockless-tests/ifioctl"])
        #expect(alone.stdout == "need=40 got=1\n" + lo + tail, "\(alone.stderr)")
        let net = "\(F.data)/ifnet"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n10.89.0.7 a\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        let r = F.run(F.binary, ["run", "--net", net, "--ip", "10.89.0.7", F.root, "/tmp/dockless-tests/ifioctl"])
        let eth0 = "eth0 10.89.0.7 flags=0x1043 addr=10.89.0.7 brd=10.89.255.255 mask=255.255.0.0 mtu=65536 hw=1,02:42:0a:59:00:07 index=2 name=eth0\n"
        #expect(r.stdout == "need=80 got=2\n" + lo + eth0 + tail, "\(r.stderr)")
    }

    // coredump_filter: Linux's default, read again unchanged; each write taken as Linux takes one, also one
    // not truncating the file, one through an fd opened before other lookups, one through a link to it; a bad
    // one refused, one through an fd open only to read too; a fork's from its parent
    @Test func coredumpFilter() throws {
        let r = try F.dockless([
            "/bin/sh", "-c",
            """
            cat /proc/$$/coredump_filter; cat /proc/$$/coredump_filter; echo 0x23 > /proc/self/coredump_filter; cat /proc/self/coredump_filter
            exec 3<>/proc/$$/coredump_filter; cat /proc/$$/coredump_filter >/dev/null; printf 1 >&3; cat /proc/self/coredump_filter
            echo -1 > /proc/self/coredump_filter 2>/dev/null || echo refused; cat /proc/self/coredump_filter
            ln -sf /proc/$$/coredump_filter /tmp/cdf; echo 3 > /tmp/cdf; rm /tmp/cdf; cat /proc/self/coredump_filter
            exec 4</proc/$$/coredump_filter; printf 7 >&4 2>/dev/null || echo read-only; cat /proc/self/coredump_filter
            """,
        ])
        #expect(r.stdout == "00000033\n00000033\n00000023\n00000001\nrefused\n00000001\n00000003\nread-only\n00000003\n", "\(r.stderr)")
    }

    // oom_score_adj: 0 at first; a write kept (also through an fd opened before, also of another process's);
    // out of range refused; a child's from its parent, kept across exec; lowered below what a root writer
    // set only by one with CAP_SYS_RESOURCE (EACCES without it)
    @Test func oomScoreAdj() throws {
        let r = try F.dockless([
            "/bin/sh", "-c",
            """
            cat /proc/self/oom_score_adj; echo -1000 > /proc/self/oom_score_adj; cat /proc/self/oom_score_adj
            sh -c 'cat /proc/$$/oom_score_adj'; exec 3<>/proc/$$/oom_score_adj; printf ' 7\n' >&3; cat /proc/$$/oom_score_adj
            echo 1001 > /proc/self/oom_score_adj 2>/dev/null || echo refused; cat /proc/self/oom_score_adj
            sh -c 'echo 300 > /proc/$PPID/oom_score_adj'; cat /proc/self/oom_score_adj
            """,
        ])
        #expect(r.stdout == "0\n-1000\n-1000\n7\nrefused\n7\n300\n", "\(r.stderr)")
        // Docker's default capabilities, without CAP_SYS_RESOURCE: raised freely, never below the least (0)
        let docker = try F.dockless(
            [
                "/bin/sh", "-c",
                """
                echo 5 > /proc/self/oom_score_adj; echo -1 > /proc/self/oom_score_adj 2>/dev/null || echo denied
                echo 0 > /proc/self/oom_score_adj; cat /proc/self/oom_score_adj
                """,
            ], options: ["--caps", "a80425fb"])
        #expect(docker.stdout == "denied\n0\n", "\(docker.stderr)")
    }

    // /proc's files opened relative to an open /proc directory: made fresh, as by their whole path
    @Test func procRelativeOpens() throws {
        let r = try F.dockless(["/tmp/dockless-tests/procat"])
        #expect(r.stdout == "status=0000000000000000,0000000000000200,0000000000000a00,0000000000004a00,0000000000004a00 hostname=1 errors=1,1,1,1\n", "\(r.stderr)")
    }

    // coredump_filter read and written through one fd: the value written read back, pwritev and preadv
    @Test func coredumpFilterIO() throws {
        let r = try F.dockless(["/tmp/dockless-tests/dumpio"])
        let want = "first=9 write=5 read=9,00000011 again=0 pwritev=4 preadv=9,00000002 pread=3 relative=00000005 passed=00000006 "
        #expect(r.stdout == want + "via-fd=00000009 dev-fd=0000000a preadv-1=EINVAL wronly=EBADF reopen=9,1,9,4,1 rwf=1,1,1,1,4 other=rAoT size=9\n", "\(r.stderr)")
    }

    // a script's /proc/<pid>/exe is its interpreter, as Linux has it (uutils' coreutils check it against
    // the utility asked for, so #!/usr/bin/env bash failed on the script's path); its name stays the script's.
    // An interpreter named by a link (/bin/sh, busybox's) is the file the link reaches, as d_path has it.
    @Test func scriptExeIsItsInterpreter() throws {
        let r = try F.dockless([
            "/bin/sh", "-c",
            "printf '#!/bin/busybox sh\\nreadlink /proc/$$/exe; cat /proc/$$/comm; cut -d\" \" -f2 /proc/$$/stat\\n' >/tmp/s; chmod +x /tmp/s; /tmp/s"
                + "; printf '#!/bin/sh\\nreadlink /proc/$$/exe\\n' >/tmp/exe-via-link; chmod +x /tmp/exe-via-link; /tmp/exe-via-link; rm /tmp/exe-via-link",
        ])
        #expect(r.stdout == "/bin/busybox\ns\n(s)\n/bin/busybox\n", "\(r.stderr)")
    }

    // children that run code their parent already ran, a few times over
    @Test func manyForksWithPipes() throws {
        for _ in 0..<5 {
            let r = try F.dockless(["/bin/sh", "-c", "for i in 1 2 3 4 5 6 7 8; do echo $i | wc -c >/dev/null; x=$(echo a | cat); done"])
            #expect(r.status == 0)
            #expect(!r.stderr.contains("host signal"))
        }
    }

    @Test func signalsAndConversions() throws {
        let r = try F.dockless(["/tmp/dockless-tests/signals"])
        #expect(
            r.stdout == """
                siginfo handler hits=1 pc_nonzero=1 fp_ok=1
                blocked SIGTERM survived
                SIGTERM pending=1
                unblocked with SIG_IGN, alive
                alarm + siglongjmp ok
                recv MSG_DONTWAIT -> -1 errno=11 (want -1/11)
                /dev/null major=1 minor=3

                """)
        #expect(r.status == 3)
    }

    @Test func fixedAddressExecutable() throws {
        #expect(try F.dockless(["/tmp/dockless-tests/nopie"]).stdout == "add mul 55 hello from a fixed address sum=6 counter=400000 main=low\nhello\n")
    }

    // two servers on one port, reached by name from a third container; a container's localhost is its own
    @Test func virtualNetwork() throws {
        let net = "\(F.data)/net"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n10.89.0.2 a\n10.89.0.3 b\n10.89.0.4 c\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        try F.ready.get()
        var servers: [Process] = []
        defer { for s in servers { s.terminate() } }
        for (ip, word) in [("10.89.0.2", "from-a"), ("10.89.0.3", "from-b")] {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: F.binary)
            p.arguments = ["run", "--net", net, "--ip", ip, F.root, "/bin/sh", "-c", "echo \(word) | nc -l -p 5000"]
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            servers.append(p)
        }
        for _ in 0..<50 {
            if FileManager.default.fileExists(atPath: "\(net)/ports/tcp-10.89.0.2-5000") && FileManager.default.fileExists(atPath: "\(net)/ports/tcp-10.89.0.3-5000") { break }
            usleep(100_000)
        }
        let a = try F.dockless(["/bin/sh", "-c", "nc a 5000 </dev/null"], options: ["--net", net, "--ip", "10.89.0.4"])
        let b = try F.dockless(["/bin/sh", "-c", "nc b 5000 </dev/null"], options: ["--net", net, "--ip", "10.89.0.4"])
        #expect(F.words(a.stdout + " " + b.stdout) == "from-a from-b")
        let own = try F.dockless(["/bin/sh", "-c", "nc 127.0.0.1 5000 </dev/null || echo refused"], options: ["--net", net, "--ip", "10.89.0.4"])
        #expect(F.words(own.stdout) == "refused")
    }

    // --no-outbound: the engine's own profile closed to the outside (host code asks, past the guest's checks)
    @Test func noOutboundClosesTheSandbox() throws {
        let net = "\(F.data)/net-closed"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        let env = ["DOCKLESS_SANDBOX_SELFTEST": "1"]
        let options = ["--net", net, "--ip", "10.89.0.9"]
        let open = try F.dockless(["/bin/true"], options: options, env: env)
        #expect(!open.stderr.contains("connect 192.0.2.1 from host code: Operation not permitted"), "\(open.stderr)")
        let closed = try F.dockless(["/bin/cat", "/etc/resolv.conf"], options: options + ["--no-outbound"], env: env)
        #expect(closed.stderr.contains("connect 192.0.2.1 from host code: Operation not permitted"), "\(closed.stderr)")
        #expect(closed.status == 0 && closed.stdout == "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n", "\(closed.stdout)")
        #expect(try F.dockless(["/bin/true"], options: ["--no-outbound"]).status != 0)  // (its loopback would be the Mac's)
    }

    // --egress: the helper's connections and name server, to a server of the Mac's (Guest/egress.c); the helper
    // gone with the engine
    @Test func egressHelper() throws {
        let net = "\(F.data)/net-egress"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        let (fd, port) = F.echoServer()
        defer { close(fd) }
        let dir = "\(F.data)/egress-rules"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let rules = "\(dir)/\(getpid())"
        try "host.docker.internal \(port)\n".write(toFile: rules, atomically: true, encoding: .utf8)
        // (a log almost full: the lines before go to its .1 on the way)
        let log = "\(rules).log"
        let line = "1.000\tconnected\told.test\t443\n"
        try String(repeating: line, count: (4 << 20) / line.utf8.count).write(toFile: log, atomically: true, encoding: .utf8)
        defer { for f in [rules, log, log + ".1"] { unlink(f) } }
        let options = ["--net", net, "--ip", "10.89.0.2"]
        let r = try F.dockless(["/tmp/dockless-tests/egress", "\(port)"], options: options + ["--no-outbound", "--egress", rules, "--egress-log", log], timeout: 60)
        #expect(r.status == 0 && r.stdout == "egress ok\n", "\(r.stdout) \(r.stderr)")
        let logged = (try? String(contentsOfFile: log, encoding: .utf8)) ?? ""
        for want in ["connected\thost.docker.internal\t\(port)", "refused\t1.1.1.1\t443", "refused\tnot-allowed.example\t-", "refused\thost.docker.internal\t"] {
            #expect(logged.contains(want), "\(want)")
        }
        #expect(!logged.contains("old.test") && ((try? String(contentsOfFile: log + ".1", encoding: .utf8)) ?? "").hasPrefix(line))
        var left = true
        for _ in 0..<50 where left {
            left = F.run("/usr/bin/pgrep", ["-f", "__egress \(rules)"], timeout: 5).status == 0
            if left { usleep(100_000) }
        }
        #expect(!left)
        #expect(try F.dockless(["/bin/true"], options: options + ["--egress", rules]).status != 0)  // (not without --no-outbound)
    }

    // --net-counts: what goes over eth0 by every call that can send or receive, and what does not (Guest/netcount.c)
    @Test func trafficCounted() throws {
        let net = "\(F.data)/net-counted"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        let (tcp, tcpPort) = F.echoServer()
        let (udp, udpPort) = F.listener(SOCK_DGRAM)
        defer {
            close(tcp)
            close(udp)
        }
        Thread.detachNewThread {
            var buf = [UInt8](repeating: 0, count: 65536)
            var from = sockaddr_storage()
            withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    var l = socklen_t(128)
                    while case let n = recvfrom(udp, &buf, buf.count, 0, $0, &l), n >= 0 {
                        sendto(udp, buf, n, 0, $0, l)
                        l = 128
                    }
                }
            }
        }
        let counts = "\(net)/counts"
        let options = ["--net", net, "--ip", "10.89.0.2", "--net-counts", counts]
        for _ in 0..<2 {  // (a new engine counts from 0)
            let r = try F.dockless(["/tmp/dockless-tests/netcount", "\(tcpPort)", "\(udpPort)"], options: options, timeout: 60)
            #expect(r.status == 0, "\(r.stdout) \(r.stderr)")
            let d = try Data(contentsOf: URL(fileURLWithPath: counts))
            #expect(d.count == 4096)
            let sums = d.withUnsafeBytes { b in
                [0, 2, 1, 3].map { k in stride(from: 8 * k, to: b.count, by: 128).reduce(UInt64(0)) { $0 + b.loadUnaligned(fromByteOffset: $1, as: UInt64.self) } }
            }
            #expect(sums.map(String.init).joined(separator: " ") == F.words(r.stdout))
        }
    }

    // Erlang's epmd on the virtual network: an IPv4 socket on 0.0.0.0 and an IPv6 one (IPV6_V6ONLY) on ::
    // of one port. A client by 127.0.0.1 is the IPv4 one's, by ::1 the IPv6 one's, each seeing a loopback
    // peer, as on Linux (checked on 6.8); the IPv6 one took both before, its IPv4 peer the container's
    // address, and epmd let no node register (rabbitmq's BOOT FAILED, epmd_close)
    @Test func ipv6OnlyBesideIPv4OnOnePort() throws {
        let net = "\(F.data)/net-v6only"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        let r = try F.dockless(["/tmp/dockless-tests/v6only"], options: ["--net", net, "--ip", "10.89.0.9"])
        #expect(
            r.stdout
                == "v6 listener [::]:port\nv4 taken by v4 peer 127.0.0.1:other local 127.0.0.1:port; client's peer 127.0.0.1:port\n"
                + "v6 taken by v6 peer [::1]:other local [::1]:port; client's peer [::1]:port\ntcp6 listed\n", "\(r.stderr)")
    }

    // what has no poll of its own (/dev/null, /dev/zero, a regular file, a directory): epoll_ctl refuses it,
    // poll has it ready for what is asked, as on Linux (checked on 6.8). A container's stdin with nothing
    // attached is /dev/null; Erlang took the Mac's POLLNVAL on it for "Bad input fd in erts_poll()!"
    @Test func pollOfWhatHasNoPoll() throws {
        let r = try F.dockless(["/tmp/dockless-tests/devpoll"])
        let ready = "epoll_ctl=EPERM poll=2 in=1 inout=5\n"
        #expect(
            r.stdout == "/dev/null  \(ready)/dev/zero  \(ready)file       \(ready)dir        \(ready)pipe       epoll_ctl=ok\n", "\(r.stderr)")
    }

    // poll with one descriptor in more than one entry (asked for twice, or a dup of it): each entry answered
    // for what it asked, as on Linux (checked on 6.8); the Mac's poll answered only the last such entry
    @Test func pollOfOneDescriptorTwice() throws {
        let r = try F.dockless(["/tmp/dockless-tests/polldup"])
        #expect(
            r.stdout
                == "read twice   poll=2 1 1\nwrite twice  poll=1 4 0\ndup          poll=3 1 1 4\nfile twice   poll=2 1 5\n"
                + "none ready   poll=0 0 0\nnot open     poll=3 20 20 1\nnegative     poll=1 0 0 1\n", "\(r.stderr)")
    }

    // a pipe whose other end is gone, by poll, select and epoll: an empty one's hangup alone, as on Linux (the
    // Mac's says readable too, which kept every .NET process polling for two seconds at its exit)
    @Test func hungUpPipe() throws {
        let r = try F.dockless(["/tmp/dockless-tests/pipehup"])
        #expect(
            r.stdout == """
                bytes left poll=1 11
                bytes left epoll=1 11
                empty      poll=1 10
                empty      epoll=1 10
                empty out  epoll=1 10
                empty both epoll=1 10
                twice      poll=2 10 10
                select=1 1 read=0
                no reader  poll=1 c
                no reader  epoll=1 c
                asked in   poll=1 8
                asked both poll=1 c
                asked in   epoll=1 8
                asked both epoll=1 c
                select=1 1 0

                """, "\(r.stderr)")
    }

    // /proc/net/tcp in another engine on the container's network address: testcontainers' wait.ForListeningPort
    // greps it for the port, and the listener goes away with its engine
    @Test func procNetTcpFromAnotherEngine() throws {
        let net = "\(F.data)/net-procnet"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        try F.ready.get()
        let opts = ["--net", net, "--ip", "10.89.0.7"]
        let wait = "cat /proc/net/tcp* | awk '{print $2}' | grep -i :18eb && echo listening || echo not"  // 6379
        #expect(F.words(try F.dockless(["/bin/sh", "-c", wait], options: opts).stdout) == "not")
        #expect(F.words(try F.dockless(["/bin/sh", "-c", "ls /proc | grep -x net"], options: opts).stdout) == "net")  // listed first thing
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = ["run"] + opts + [F.root, "/bin/sh", "-c", "nc -l -p 6379"]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        defer { if p.isRunning { p.terminate() } }
        func engines() -> [String] { (try? FileManager.default.contentsOfDirectory(atPath: "\(net)/engines")) ?? [] }
        func recorded() -> Bool { engines().count == 1 && engines()[0].hasPrefix("10.89.0.7-\(p.processIdentifier)-") }
        for _ in 0..<50 where !recorded() { usleep(100_000) }  // recorded when it listens
        // busybox nc listens on "::"
        #expect(F.words(try F.dockless(["/bin/sh", "-c", wait], options: opts).stdout) == "00000000000000000000000000000000:18EB listening")
        let other = try F.dockless(["/bin/sh", "-c", wait], options: ["--net", net, "--ip", "10.89.0.8"])
        #expect(F.words(other.stdout) == "not")  // another container's
        p.terminate()
        p.waitUntilExit()
        #expect(F.words(try F.dockless(["/bin/sh", "-c", wait], options: opts).stdout) == "not")
        #expect(engines().isEmpty)  // the exited engine's record, dropped as it was read
        // with no virtual network: the engine's own listeners
        let alone = "nc -l -p 6380 & sleep 1; cat /proc/net/tcp* | awk '{print $2}' | grep -i :18ec && echo listening; kill %1"
        #expect(F.words(try F.dockless(["/bin/sh", "-c", alone]).stdout).hasSuffix(":18EC listening"))
    }

    // --hosts: another file of the network directory is the container's /etc/hosts (compose gives each
    // container its own); a path is refused
    @Test func hostsFile() throws {
        let net = "\(F.data)/net-hosts"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        try "10.89.0.3 only-c\n".write(toFile: "\(net)/hosts.c", atomically: true, encoding: .utf8)
        try F.ready.get()
        let r = try F.dockless(["/bin/cat", "/etc/hosts"], options: ["--net", net, "--ip", "10.89.0.4", "--hosts", "hosts.c"])
        #expect(F.words(r.stdout) == "10.89.0.3 only-c")
        let bad = try F.dockless(["/bin/true"], options: ["--net", net, "--ip", "10.89.0.4", "--hosts", "../hosts"])
        #expect(bad.status == 2)
    }

    @Test func statAfterLastUnlink() throws {
        let layers = LayerTests()
        let r = try layers.layered(layers.upper("unlink", store: true), ["/tmp/dockless-tests/storefd"])
        #expect(r.status == 0, "\(r.stderr)")
        #expect(r.stdout == "5 0\n")
    }

    @Test func volumeAtAnotherTreeNumber() throws {
        let layers = LayerTests()
        let v1 = layers.upper("v1", store: true)
        let v2 = layers.upper("v2", store: true)
        let a = try layers.layered(
            layers.upper("a", store: true), ["/bin/sh", "-ec", "echo hi >/two/f; chown 123:45 /two/f"],
            options: ["-v", "\(v1):/one", "-v", "\(v2):/two"])
        try F.check(a, "writing the second volume")
        let b = try layers.layered(
            layers.upper("b", store: true),
            ["/bin/sh", "-ec", "stat -c %u:%g /vol/f; /tmp/dockless-tests/storefd /vol/f; exec 3</vol/f; readlink /proc/self/fd/3; ls -l /vol"],
            options: ["-v", "\(v2):/vol"])
        #expect(b.status == 0, "\(b.stderr)")
        #expect(b.stdout.hasPrefix("123:45\n123:45\n/vol/f\n"), "\(b.stdout)")
        #expect(b.stdout.hasSuffix(" f\n"), "\(b.stdout)")
    }

    // a directory written through, a single file read-only, and leaving a mount by ..
    @Test func bindMounts() throws {
        let m = "\(F.data)/mount"
        try? FileManager.default.removeItem(atPath: m)
        try FileManager.default.createDirectory(atPath: "\(m)/dir", withIntermediateDirectories: true)
        try "from-mac\n".write(toFile: "\(m)/dir/in", atomically: true, encoding: .utf8)
        try "conf\n".write(toFile: "\(m)/one.conf", atomically: true, encoding: .utf8)
        try "".write(toFile: "\(m)/dir/out", atomically: true, encoding: .utf8)
        let r = try F.dockless(
            ["/bin/sh", "-c", "cat /data/in; echo from-guest > /data/out; cat /etc/one.conf; (echo x > /etc/one.conf) 2>/dev/null || echo refused; cd /data/.. && pwd"],
            options: ["-v", "\(m)/dir:/data", "-v", "\(m)/one.conf:/etc/one.conf:ro"])
        #expect(F.words(r.stdout) == "from-mac conf refused /")
        #expect(try String(contentsOfFile: "\(m)/dir/out", encoding: .utf8) == "from-guest\n")
    }

    // a mount whose source holds the container's own root (-v ~:/x with the root under ~), read-only: what the
    // container runs and opens is still named by its own place, and written; through the mount, by the mount's
    @Test func aMountThatHoldsTheRoot() throws {
        let link = "readlink /proc/self"
        let script = """
            \(link)/exe; cd /tmp; \(link)/cwd; exec 3</etc/passwd; \(link)/fd/3; grep -q ' /bin/busybox$' /proc/self/maps && echo maps
            f=/tmp/holds-root.$$; echo a >$f && chmod 600 $f && echo wrote
            /x/bin/busybox \(link)/exe; cd /x/etc; \(link)/cwd; exec 4<passwd; \(link)/fd/4
            (echo b >/x$f) 2>/dev/null || echo refused; chmod 640 /x$f 2>/dev/null || echo refused; chmod 640 /proc/self/fd/4 2>/dev/null || echo refused
            cd /x/tmp; (echo c >/proc/self/cwd/${f##*/}) 2>/dev/null || echo refused; chmod 700 /proc/self/cwd 2>/dev/null || echo refused
            /tmp/dockless-tests/openatcwd
            cat $f; rm $f
            """
        let r = try F.dockless(["/bin/sh", "-c", script], options: ["-v", "\(F.root):/x:ro"])
        #expect(
            F.words(r.stdout) == "/bin/busybox /tmp /etc/passwd maps wrote /x/bin/busybox /x/etc /x/etc/passwd refused refused refused refused refused /x/tmp 30 a",
            "\(r.stdout)\(r.stderr)")
    }

    // a -v source that is not there is made, its parents too, with a quote in its name taken as a name:
    // no shell sees it (one did once: `'; touch FILE; '` ran)
    @Test func missingMountSourceMade() throws {
        let base = "\(F.data)/made"
        try? FileManager.default.removeItem(atPath: base)
        let pwned = "\(F.data)/pwned"
        try? FileManager.default.removeItem(atPath: pwned)
        let src = "\(base)/a'; touch \(pwned); '/b"
        let r = try F.dockless(["/bin/sh", "-c", "echo hi > /data/f"], options: ["-v", "\(src):/data"])
        #expect(!FileManager.default.fileExists(atPath: pwned))
        #expect(r.status == 0)
        #expect((try? String(contentsOfFile: "\(src)/f", encoding: .utf8)) == "hi\n")
    }

    // unix sockets on the Mac: one shared with -v (a directory, or the socket itself) is connected
    // to, :ro too, as in Docker (docker.sock for Traefik, an ssh-agent's); one not shared is refused
    // even to host code acting for the guest (the sandbox's selftest connects to it)
    @Test func sharedUnixSockets() throws {
        let dir = "/tmp/dockless-sock-\(getpid())"  // short: a unix socket's path is capped at 104 bytes
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let path = "\(dir)/s.sock"
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &a.sun_path) { b in path.utf8CString.withUnsafeBytes { b.copyMemory(from: $0) } }
        let bound = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        try #require(bound == 0 && listen(fd, 8) == 0)
        final class Count: @unchecked Sendable {  // the listener thread's, read by the test's: under a lock
            private let lock = NSLock()
            private var count = 0
            var n: Int { lock.withLock { count } }
            func add() { lock.withLock { count += 1 } }
        }
        let accepted = Count()
        let server = Thread {
            while true {
                let c = accept(fd, nil, nil)
                if c < 0 { return }
                accepted.add()
                var b = [UInt8](repeating: 0, count: 16)
                _ = read(c, &b, b.count)
                _ = write(c, "pong", 4)
                close(c)
            }
        }
        server.start()
        defer {
            shutdown(fd, SHUT_RDWR)
            close(fd)
        }

        let unshared = try F.dockless(["/bin/true"], env: ["DOCKLESS_SANDBOX_SELFTEST": path])
        #expect(unshared.stderr.contains("connect /tmp/dockless-sock-\(getpid())/s.sock from host code: Operation not permitted"))
        #expect(accepted.n == 0)

        let byDir = try F.dockless(["/tmp/dockless-tests/unixconnect", "/run/s/s.sock"], options: ["-v", "\(dir):/run/s"])
        let bySocket = try F.dockless(["/tmp/dockless-tests/unixconnect", "/ssh-agent"], options: ["-v", "\(path):/ssh-agent"])
        let readOnly = try F.dockless(["/tmp/dockless-tests/unixconnect", "/run/docker.sock"], options: ["-v", "\(path):/run/docker.sock:ro"])
        let readOnlyDir = try F.dockless(["/tmp/dockless-tests/unixconnect", "/run/s/s.sock"], options: ["-v", "\(dir):/run/s:ro"])
        #expect(F.words([byDir, bySocket, readOnly, readOnlyDir].map(\.stdout).joined(separator: " ")) == "pong pong pong pong")
        #expect(accepted.n == 4)
    }

    @Test(arguments: ["reset", "stream"])
    func x86TranslationResets(_ mode: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/x86", mode], timeout: 120, env: ["DKL_TEST_FEX_RESET": "1"])
        let expected = mode == "reset" ? "threads" : "stream"
        #expect(r.status == 0 && r.stdout == "reset \(expected) ok\n", "\(r.stderr.suffix(300))")
        #expect(r.stderr.contains("FEX reset 50\n"))
    }

    @Test(arguments: ["tsc-amd64", "tsc-i386"], Fixture.hypervisor ? ["0", "1"] : ["1"]) func timestampCounter(_ guest: String, mode: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 30, env: ["DOCKLESS_TRANSLATE": mode])
        #expect(r.status == 0 && r.stdout == "TSC ok\n", "translate=\(mode): \(r.stdout) \(r.stderr)")
    }

    @Test(arguments: Fixture.hypervisor ? ["0", "1"] : ["1"]) func i386LocalDescriptors(mode: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/ldt"], timeout: 30, env: ["DOCKLESS_TRANSLATE": mode])
        #expect(r.status == 0 && r.stdout == "LDT ok\n", "translate=\(mode): \(r.stdout) \(r.stderr)")
    }

    @Test func i386ProgramsRunWithFEX() throws {
        let r = try F.dockless(["/tmp/dockless-tests/i386"], env: ["DKL_TEST_FEX_RESET": "1"])
        #expect(r.status == 0 && r.stdout.split(separator: "\n") == ["i686 renamed", "i386 ok"], "\(r.stderr.suffix(300))")
        #expect(r.stderr.contains("FEX reset 1\n"))
        let mixed = try F.dockless(["/bin/sh", "-c", "/tmp/dockless-tests/i386 child && /tmp/dockless-tests/x86 child && uname -m"])
        #expect(mixed.status == 0 && mixed.stdout.split(separator: "\n") == ["i686 /tmp/dockless-tests/i386", "child /tmp/dockless-tests/x86", "aarch64"])
    }

    // vfork shares the parent's address space and holds it until exec or exit, killably (x86-64's own call)
    @Test func x86VforkSharesTheAddressSpace() throws {
        let r = try F.dockless(["/tmp/dockless-tests/x86", "vfork"])
        #expect(r.status == 0 && r.stdout == "vfork held 1 status 3\nchild /tmp/dockless-tests/x86\nvfork exec 0\nvfork killed 1 9\n", "\(r.stdout) \(r.stderr.suffix(300))")
    }

    @Test func x86FaultAfterDecommit() throws {
        let r = try F.dockless(["/tmp/dockless-tests/x86", "decommit"])
        #expect(r.status == 0, "\(r.stderr.suffix(300))")
    }

}

@Suite(.serialized, .root("rootfs-2")) struct ContainerTests2 {
    typealias F = Fixture

    // priority inheritance futexes and robust lists (Guest/pifutex.c): PTHREAD_PRIO_INHERIT mutexes contended,
    // a robust one's owner thread or process dying (EOWNERDEAD), condition variables, requeue-PI, the errors, a
    // signal during a lock, a non-robust owner ending. The lines are what Linux 6.8 prints for the program, with
    // musl and with glibc; the same for an x86-64 build (FEX) and under the translator.
    static let piFutexLines = [
        "contend protocol=0 count=16000",
        "ownerdead first=130 consistent=0 again=0 waiting=130 consistent=0 unlock=0",
        "processdead after=130 waiting=130",
        "cond woke=4 timedwait=110 unlock=0",
        "requeue moved=3 waiters=1 done=3 owned=3 signal=1 got=1 badval=11 nwake=22 same=22",
        "requeueothers plainrequeue=22 wake=22 waiter=110 piwake=22",
        "errors self=35 tryself=35 cycle=35 cyclewaiter=0 esrch=3 tryesrch=3 ended=3 busy=11 eperm=1",
        "timeouts lock=110,1 lock2=110,1 lock2rt=110 clockrt=38 inval=22",
        "signal handled=1 errno=0 owned=1",
        "ownerends errno=0 owned=1 died=1 word=0",
    ]
    @Test func priorityInheritanceFutexes() throws {
        for prog in ["pifutex", "pifutex-x86"] {
            let r = try F.dockless(["/tmp/dockless-tests/\(prog)"], timeout: 120)
            #expect(r.status == 0 && r.stdout.split(separator: "\n").map(String.init) == Self.piFutexLines, "\(prog): \(r.stdout) \(r.stderr)")
        }
        if Fixture.hypervisor {  // (else the translator is what ran above)
            let bt = try F.dockless(["/tmp/dockless-tests/pifutex"], timeout: 120, env: ["DOCKLESS_TRANSLATE": "1"])
            #expect(bt.status == 0 && bt.stdout.split(separator: "\n").map(String.init) == Self.piFutexLines, "translator: \(bt.stdout) \(bt.stderr)")
        }
    }

    @Test func x86ProgramsRunWithFEX() throws {
        let r = try F.dockless(["/tmp/dockless-tests/x86"])
        let lines = r.stdout.split(separator: "\n")
        #expect(r.status == 0 && lines == ["x86_64 200000 /tmp/dockless-tests/x86", "child renamed", "child viafd"])
        // signals while it runs in the JIT (at its safe points), its state kept; faults to its handler, or
        // the end of it by the signal
        let a = try F.dockless(["/tmp/dockless-tests/x86", "async"])
        #expect(a.status == 0 && a.stdout == "spin 1\nticks 1 kept 1 1 1 1\nsegv 1\nucontext 1 1 1\n")
        let d = try F.dockless(["/tmp/dockless-tests/x86", "async", "die"])
        #expect(d.status == 139 && d.stdout == "spin 1\nticks 1 kept 1 1 1 1\nsegv 1\nucontext 1 1 1\n")
        let sc = try F.dockless(["/tmp/dockless-tests/x86", "seccomp"])
        #expect(sc.stdout == "exec getppid -1 42\nseccomp 0 getppid -1 42 poll -1 43 brk -1 44 thread 1 child 7\n")
        let ci = try F.dockless(["/tmp/dockless-tests/x86", "cpuinfo"])
        #expect(ci.stdout == "cpuinfo 1\n")
        let lookup = try F.dockless(["/tmp/dockless-tests/x86", "lookup"])
        #expect(lookup.status == 0 && lookup.stdout == "lookup ok\n", "\(lookup.stderr)")
        let split = try F.dockless(["/tmp/dockless-tests/x86", "splitlock"], timeout: 60)
        #expect(split.stdout == "splitlock 100000 100000 1\n", "\(split.stderr)")
        let splitFault = try F.dockless(["/tmp/dockless-tests/x86", "splitfault"], timeout: 60)
        #expect(splitFault.stdout == "splitfault 1 1 1 1\n", "\(splitFault.stdout) \(splitFault.stderr)")
        // (only the translator's: the hardware makes the store itself, the engine the locked operation)
        let splitStore = try F.dockless(["/tmp/dockless-tests/x86", "splitstore"], timeout: 60, env: ["DOCKLESS_TRANSLATE": "1"])
        #expect(splitStore.stdout == "splitstore 0 1\n", "\(splitStore.stdout) \(splitStore.stderr)")
        let misaligned = try F.dockless(["/tmp/dockless-tests/x86", "misaligned"], timeout: 60)
        #expect(misaligned.stdout == "misaligned 0 1 1\n", "\(misaligned.stdout) \(misaligned.stderr)")
        let smc = try F.dockless(["/tmp/dockless-tests/x86", "smc"])
        #expect(smc.stdout == "smc 1 1 1 1 1\n")
        // the same code on a second page: its four blocks moved from the first's translations, each RIP its own
        let moved = try F.dockless(["/tmp/dockless-tests/x86", "moved"], env: ["DOCKLESS_STATS": "1"])
        let moves = moved.stderr.firstMatch(of: #/FEX moved (\d+) /#).flatMap { Int($0.1) } ?? 0
        #expect(moved.status == 0 && moved.stdout == "moved ok\n" && moves >= 4, "\(moved.stdout) \(moved.stderr.suffix(300))")
        // x86-64's calls arm64 has not, each as Linux answers it
        let l = try F.dockless(["/bin/sh", "-c", "rm -rf /tmp/x86dents; /tmp/dockless-tests/x86 legacy; rm -rf /tmp/x86dents"])
        #expect(
            l.stdout
                == "poll 0 1 1\nselect 0 0\nalarm 5 pause -1 1\ntime 1\nepoll -1 1 1 1\ngetdents 0 22 20\nutime 1 1\nmknod 0 1\n")
        // Clocks agree across threads and with the engine.
        let ck = try F.dockless(["/tmp/dockless-tests/x86", "clock"])
        #expect(ck.stdout == "clock 0 1 1 1 1 3\n")
        // the YMM registers' upper halves across a signal handler that clobbers them, in an XSAVE frame
        let ymm = try F.dockless(["/tmp/dockless-tests/x86", "ymm"])
        #expect(ymm.stdout == "ymm 1 1 1\n")
        // a fault's SIGSEGV and another signal pending together: the fault's first, at the instruction that faulted
        let storm = try F.dockless(["/tmp/dockless-tests/x86", "storm"])
        #expect(storm.stdout == "storm 0\n" && storm.status == 0)
        // a setuid x86-64 program runs as the caller (as binfmt_misc without its C flag has it)
        let s = try F.dockless(
            ["/bin/sh", "-c", "cp /tmp/dockless-tests/x86 /tmp/dockless-tests/x86-root && chmod 4755 /tmp/dockless-tests/x86-root"])
        #expect(s.status == 0)
        let u = try F.dockless(["/tmp/dockless-tests/x86-root", "ids"], options: ["--ids", "1000:1000:1000:1000:1000:1000"])
        #expect(u.stdout == "r=1000 e=1000\n")
    }
    @Test func missingInitialExecutable() throws {
        let path = try F.dockless(["/no-such-command"])
        #expect(path.status == 127 && path.stderr.contains("No such file or directory"))
        let name = try F.dockless(["no-such-command"])
        #expect(name.status == 127 && name.stderr.contains("cannot execute (errno 2)"))
    }

    // O_RDONLY|O_TRUNC on a read-only mount: EROFS for a regular file, as Linux has it (truncation writes),
    // the file kept
    @Test func truncateOnReadOnlyMount() throws {
        let dir = "/tmp/dkl-ro-\(getpid())"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try "kept\n".write(toFile: "\(dir)/f", atomically: true, encoding: .utf8)
        let r = try F.dockless(["/tmp/dockless-tests/truncro", "/run/ro/f"], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(r.stdout == "Read-only file system\n" && (try? String(contentsOfFile: "\(dir)/f", encoding: .utf8)) == "kept\n")
        // a FIFO there: O_TRUNC ignored, opened
        #expect(mkfifo("\(dir)/p", 0o600) == 0)
        let p = try F.dockless(["/tmp/dockless-tests/truncro", "/run/ro/p"], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(p.stdout == "ro 0\n")
        // a directory: EISDIR, as a truncating open of one is
        let d = try F.dockless(["/tmp/dockless-tests/truncro", "/run/ro"], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(d.stdout == "Is a directory\n")
        // made by the open itself, mode 0400, by a user who may not write it: opened, empty
        let c = try F.dockless(
            ["/bin/sh", "-c", "rm -f /tmp/truncro.new; /tmp/dockless-tests/truncro /tmp/truncro.new create; rm -f /tmp/truncro.new"],
            options: ["--ids", "1000:1000:1000:1000:1000:1000"])
        #expect(c.stdout == "ro 0\n")
        // O_CREAT there: nothing made (EROFS)
        let n = try F.dockless(["/tmp/dockless-tests/truncro", "/run/ro/new", "create"], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(n.stdout == "Read-only file system\n" && !FileManager.default.fileExists(atPath: "\(dir)/new"))
        // and of one there: a FIFO opened (not waited on), a directory EISDIR
        let fp = try F.dockless(["/tmp/dockless-tests/truncro", "/run/ro/p", "create"], options: ["-v", "\(dir):/run/ro:ro"])
        let dd = try F.dockless(["/tmp/dockless-tests/truncro", "/run/ro", "create"], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(fp.stdout == "ro 0\n" && dd.stdout == "Is a directory\n")
        // and below a directory not there: ENOENT, nothing to make it in
        let np = try F.dockless(["/tmp/dockless-tests/truncro", "/run/ro/none/f", "create"], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(np.stdout == "No such file or directory\n")
        // /proc/self/fd/N of a host file open only to read: the file opened anew, as Linux has it (truncated,
        // the new descriptor read-only); one on the read-only mount EROFS, kept
        let fd = try F.dockless(
            [
                "/bin/sh", "-c",
                "echo data > /tmp/rofd; exec 3</tmp/rofd; /tmp/dockless-tests/truncro /proc/self/fd/3; wc -c < /tmp/rofd; rm -f /tmp/rofd"
                    + "; exec 4</run/ro/f; /tmp/dockless-tests/truncro /proc/self/fd/4",
            ], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(fd.stdout == "ro 0\n0\nRead-only file system\n" && (try? String(contentsOfFile: "\(dir)/f", encoding: .utf8)) == "kept\n")
        // and opened to write (O_WRONLY, O_APPEND, O_RDWR) through it: the file opened anew, as Linux has it,
        // whatever the descriptor's mode; on the read-only mount EROFS, kept
        let wr = try F.dockless(
            [
                "/bin/sh", "-c",
                "echo data > /tmp/rwfd; exec 3</tmp/rwfd; echo new > /proc/self/fd/3; echo more >> /proc/self/fd/3; cat /tmp/rwfd"
                    + "; exec 5<>/proc/self/fd/3 && echo rdwr; rm -f /tmp/rwfd"
                    + "; exec 4</run/ro/f; { echo x > /proc/self/fd/4; } 2>&1 | grep -c 'Read-only file system'"
                    // opened to read, the file anew too: an offset of its own, the descriptor's left where it was
                    + "; printf 'a\\nb\\n' > /tmp/offs; exec 6</tmp/offs; read x <&6; cat /proc/self/fd/6; read y <&6; echo $x$y; rm -f /tmp/offs"
                    // O_CREAT through it, the file removed: nothing made at its old name
                    + "; echo d > /tmp/gone; exec 7<>/tmp/gone; rm /tmp/gone; echo x >> /proc/self/fd/7; [ -e /tmp/gone ] && echo made; rm -f /tmp/gone",
            ], options: ["-v", "\(dir):/run/ro:ro"])
        #expect(wr.stdout == "new\nmore\nrdwr\n1\na\nb\nab\n" && (try? String(contentsOfFile: "\(dir)/f", encoding: .utf8)) == "kept\n")
    }

    // a unix socket's path is the bytes addrlen gives: one without a NUL there, other bytes after it,
    // binds and connects at that path
    @Test func unixPathsByAddrlen() throws {
        let dir = "/tmp/dkl-sun-\(getpid())"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/sunpath", "/run/s/sunpath.sock"], options: ["-v", "\(dir):/run/s"])
        #expect(r.stdout == "bound exact\nconnect ok\n")
    }

    // abstract names: a file each in dockless's private directory, the name again when read back; a
    // listener in flight holding its name, its sender ended, and one dropped letting it go (as on Linux)
    @Test func abstractUnixSockets() throws {
        let r = try F.dockless(["/tmp/dockless-tests/abstract"])
        #expect(
            r.stdout
                == "before listen EADDRINUSE\nconnect ok\nread hi\nname same\nsecond EADDRINUSE\npending none\ndup left EADDRINUSE\nafter close bound\nunbound ECONNREFUSED\ndropped bound\nunbound sendmsg ECONNREFUSED\n"
        )
        let f = try F.dockless(["/tmp/dockless-tests/abstract", "flight"])
        #expect(
            f.stdout
                == "in flight EADDRINUSE\nreceived reached\nheld EADDRINUSE\nclosed bound\ntruncated 1 MSG_CTRUNC bound\nno control 1 MSG_CTRUNC bound\nunread EADDRINUSE\nreceiver closed bound\n"
        )
    }
    // the container's process and docker exec's: one's name is taken for the other, reached by it, and free for it
    // once the socket is closed, the first still running
    @Test func abstractUnixSocketsWithAnExec() throws {
        try F.ready.get()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = ["run", "--accept-execs", F.root, "/tmp/dockless-tests/abstract", "serve"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        try p.run()
        defer {
            if p.isRunning { p.terminate() }
            p.waitUntilExit()
        }
        let h = out.fileHandleForReading
        var seen = Data()
        while !String(decoding: seen, as: UTF8.self).contains("listening") {
            let d = h.availableData
            if d.isEmpty { break }
            seen += d
        }
        #expect(String(decoding: seen, as: UTF8.self) == "listening\n")
        let r = try F.dockless(["/tmp/dockless-tests/abstract", "other"], options: ["--exec"])
        #expect(r.stdout == "in use EADDRINUSE\nread hi\npeer same\nafter close bound\n")
    }
    // bound sockets passed between the container's process and docker exec's (SCM_RIGHTS), the sender ended before
    // they are received: in flight, a name is its socket's still; received, it is until the receiver closes it;
    // dropped by a receive without room for it, it is free
    @Test func abstractUnixSocketsPassedToAnExec() throws {
        try F.ready.get()
        let run = "/tmp/dkl-pass-\(getpid())"  // (a short host directory for the socket they meet at)
        try FileManager.default.createDirectory(atPath: run, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: run) }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = ["run", "--accept-execs", "-v", "\(run):/run/pass", F.root, "/tmp/dockless-tests/abstract", "pass-recv"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        try p.run()
        defer {
            if p.isRunning { p.terminate() }
            p.waitUntilExit()
        }
        let h = out.fileHandleForReading
        var seen = Data()
        while !String(decoding: seen, as: UTF8.self).contains("ready") {
            let d = h.availableData
            if d.isEmpty { break }
            seen += d
        }
        let s = try F.dockless(["/tmp/dockless-tests/abstract", "pass-send"], options: ["--exec"])
        #expect(s.status == 0 && s.stdout == "rebind EADDRINUSE\n")
        FileManager.default.createFile(atPath: "\(run)/go", contents: nil)  // (pass-send has ended)
        seen += h.readDataToEndOfFile()
        #expect(
            String(decoding: seen, as: UTF8.self)
                == "ready\nin flight EADDRINUSE\ndropped 1 MSG_CTRUNC bound\npassed EADDRINUSE\nreached yes\nafter close bound\n")
    }

    @Test func guestBoundary() throws {
        let r = try F.dockless(["/tmp/dockless-tests/boundary"])
        #expect(
            F.words(r.stdout)
                == "fdhigh dupneg dup3big munmap mmapwrap mprotect affinity nowhere slots procdotdot filebase procup procname nofollowdir mkdirroot readlinkroot pair rights ppoll pollnval pollnull fifotrunc"
        )
    }

    @Test func waitid() throws {
        #expect(
            try F.dockless(["/tmp/dockless-tests/waitid"]).stdout
                == "nowait=0 pid_ok=1 code=1 status=7 again=0 pid_ok=1 nohang=0 pid=0 killed=0 code=1 sig=15 group=-1,0 own=1 none=-1 errno_ok=1\n")
    }

    // /proc by its other names, from a working directory in it, and its order; the answers Linux 6.8's
    static let procDirectory = """
        names /proc=11112 /proc/=11112 /proc/.=11112 /proc//=11112 /proc/./=11112
        from /proc ok .=11112 ./=11112 ./.=11112 child ok stat ok same 1 cwd /proc /proc above ok ok top 11111 ENOENT ENOENT at ok ok
        own ok .=11112 /proc/self/fd/=11112 /proc/self/fd/.=11112 stat ok ok ok
        files ENOTDIR ENOTDIR ENOTDIR ENOENT ok ok up ok

        """
    @Test(arguments: ["procdir", "procdir-amd64", "procdir-i386"]) func procDirectoryAsLinux(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60)
        #expect(r.status == 0 && r.stdout == Self.procDirectory, "\(r.stdout) \(r.stderr)")
    }

    // /sys/fs/cgroup (Guest/cgroups.c), on each instruction set and in the translator
    @Test(arguments: ["cgroups", "cgroups-amd64", "cgroups-i386"], [false, true]) func cgroupReadOnly(_ guest: String, translated: Bool) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60, env: translated ? ["DOCKLESS_TRANSLATE": "1"] : [:])
        #expect(r.status == 0 && r.stdout == "cgroup ok\n", "\(r.stdout) \(r.stderr)")
    }

    // a mount of the container's own there is what it sees, and no cgroup mount is listed
    @Test func cgroupCoveredByAMount() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        try Data("own\n".utf8).write(to: dir.appendingPathComponent("mine"))
        let sh = "cat /sys/fs/cgroup/mine; ls /sys/fs/cgroup; grep -c cgroup2 /proc/mounts; echo new > /sys/fs/cgroup/x && cat /sys/fs/cgroup/x"
        let r = try F.dockless(["/bin/sh", "-c", sh], options: ["-v", "\(dir.path):/sys/fs/cgroup"])
        #expect(r.stdout == "own\nmine\n0\nnew\n", "\(r.stderr)")
    }

    // a process's signal goes to another thread when the one told of it blocks it or ends
    @Test(arguments: ["retarget", "retarget-amd64", "retarget-i386"], [false, true]) func processSignalsFindAnotherThread(_ guest: String, translated: Bool) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60, env: translated ? ["DOCKLESS_TRANSLATE": "1"] : [:])
        #expect(r.status == 0 && r.stdout == "blocks ok\nends ok\n", "\(r.stdout) \(r.stderr)")
    }

    // wait4's and waitid's rusage: the child's CPU time and its waited-for children's, i386's words too
    @Test(arguments: ["waitusage", "waitusage-amd64", "waitusage-i386"]) func waitUsageAsLinux(_ guest: String) throws {
        let want = """
            wait4 1 3 1
            idle 1 1 1
            grandchild 1 1
            waitid nowait 0 1 reaped 0 3 1 no info 0 1
            stopped 1 1 1
            none 0 1 0 waitid 0 0 1 gone ECHILD 1
            bad EFAULT 1 ECHILD waitid EFAULT ECHILD
            traced 1 1 1 end 1 5 1 other's 1 6 1 parent 1 6 1

            """
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60)
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // a setuid program (sudo) runs as its owner: the bit a guest chmod sets is kept, and exec takes it
    @Test func setuidPrograms() throws {
        let r = try F.dockless([
            "/bin/sh", "-c",
            "cp /tmp/dockless-tests/setuid /tmp/dockless-tests/setuid-root && chmod 4755 /tmp/dockless-tests/setuid-root && stat -c %a /tmp/dockless-tests/setuid-root",
        ])
        #expect(r.stdout == "4755\n")
        let u = try F.dockless(
            [
                "/bin/sh", "-c",
                "/tmp/dockless-tests/setuid-root; /tmp/dockless-tests/setuid; /tmp/dockless-tests/setuid nnp /tmp/dockless-tests/setuid-root"
                    + "; /tmp/dockless-tests/setuid aslr /tmp/dockless-tests/setuid-root; /tmp/dockless-tests/setuid aslr /tmp/dockless-tests/setuid",
            ],
            options: ["--ids", "1000:1000:1000:1000:1000:1000"])
        #expect(
            u.stdout
                == "r=1000 e=0 s=0 aux=1000,0 secure=1 persona=0\nr=1000 e=1000 s=1000 aux=1000,1000 secure=0 persona=0\n"
                + "r=1000 e=1000 s=1000 aux=1000,1000 secure=0 persona=0\nr=1000 e=0 s=0 aux=1000,0 secure=1 persona=0\n"
                + "r=1000 e=1000 s=1000 aux=1000,1000 secure=0 persona=40000\n")
        // (its bits taken without changing the ids, root running root's program: gone all the same)
        let same = try F.dockless(["/tmp/dockless-tests/setuid", "aslr", "/tmp/dockless-tests/setuid-root"])
        #expect(same.stdout.hasSuffix("persona=0\n"))
    }

    // the first stack's permissions, as Linux (arm64) sets them: PT_GNU_STACK's X; none without it, unless
    // there is no PT_GNU_STACK and personality's READ_IMPLIES_EXEC is set
    @Test func stackPermissions() throws {
        let t = "/tmp/dockless-tests/"
        var out: [String] = []
        for p in ["stackperm", "stackperm-x", "stackperm-none"] {
            out.append(try F.dockless([t + p]).stdout.trimmingCharacters(in: .whitespacesAndNewlines))
            out.append(try F.dockless([t + "stackperm", "rie", t + p]).stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        #expect(out == ["rw-p", "rw-p", "rwxp", "rwxp", "rw-p", "rwxp"])
    }

    @Test func timerfdMemfdAndFriends() throws {
        #expect(
            try F.dockless(["/tmp/dockless-tests/calls"]).stdout
                == "timer=1,1,1 idle=-1 memfd=memfd,W,memfd,fresh trunc=1,0 copy=4,emfd,5 prio=0,5 overlap=-1 advise=0 sync=0 persona=0,0,40000 uname26=2.6.68 rie=r-xp linux32=EINVAL rie-exec=r-x rie-brk=rwxp\n"
        )
        // personality's MMAP_PAGE_ZERO across exec: page 0 mapped for root (CAP_SYS_RAWIO), as Linux's loader
        // maps it; not for another user, the exec going on all the same
        #expect(try F.dockless(["/tmp/dockless-tests/calls", "page0-run"]).stdout == "page0=readable\n")
        // kernel TLS: none, as Linux without its tls module (a TLS library told it took would send its records as
        // they are); UDP's segmentation offload none either (one buffer for many datagrams would go out as one),
        // nor TCP's MD5 signatures (a peer that is to sign would be talked to unsigned)
        #expect(
            try F.dockless(["/tmp/dockless-tests/calls", "ktls"]).stdout
                == "ulp get 0 0\nulp tls -1 No such file or directory\ntls tx -1 Protocol not available\n"
                + "udp gso -1 Protocol not available gro -1 Protocol not available\ntcp md5 -1 Protocol not available ext -1 Protocol not available\n"
                + "not tcp -1 Not a socket -1 Not supported -1 Not supported\n"
                + "other level -1 Protocol not available -1 Not supported -1 Not supported\n")
        let user = try F.dockless(["/tmp/dockless-tests/calls", "page0-run"], options: ["--ids", "1000:1000:1000:1000:1000:1000"])
        #expect(user.stdout == "page0=fault\n")
        // membarrier, as .NET's runtime flushes other threads' writes with it: private expedited once registered
        #expect(
            try F.dockless(["/tmp/dockless-tests/calls", "membarrier"]).stdout
                == "membarrier 1 -1 Operation not permitted 0 0\n")
        // one memfd mapped twice at 4 KB phases in a 16 KB chunk that differ (.NET's W^X views of its code): one
        // memory, either way, run from too, a host call's buffer in it, a pwrite to the memfd out of it, one page fixed
        // in a chunk of private ones, a child's write
        #expect(try F.dockless(["/tmp/dockless-tests/calls", "views"]).stdout == "views 1 1 42 1 1 1 1 1\n")
        // the same memfd's pages at another phase as a signal's alternate stack, FUTEX_WAKE_OP's second word and a
        // futex wait's timeout; a private page fixed beside a mapping dockless lined up with it (private pages touched first too)
        // a wake through an untouched alias, clocks written there
        #expect(try F.dockless(["/tmp/dockless-tests/calls", "views2"]).stdout == "views2 1 1 1 1 1 1 1 1\n")
        #expect(try F.dockless(["/tmp/dockless-tests/calls", "xattr-null"]).stdout == "xattr-null 1\n")
        // the priorities a policy has, as .NET asks before it sets a thread's (MSBuild's workers set theirs)
        #expect(try F.dockless(["/tmp/dockless-tests/calls", "prio-range"]).stdout == "prio 0 0 1 99 -1 Invalid argument\n")
    }

    // a MAP_SHARED mapping's writes, never synced, seen by a later MAP_PRIVATE mapping of the file (as Linux's page
    // cache has them): a memfd in a forked child (Weston's format table to Xwayland), a file from its start and from
    // a page in, a private mapping's untouched pages made before the writes; a page it already copied stays its own
    @Test func privateMappingSeesSharedWrites() throws {
        #expect(try F.dockless(["/tmp/dockless-tests/sharedpriv"]).stdout == "memfd 0 file 0 offset 0 untouched 1 copied 1\n")
    }

    // O_NONBLOCK set with fcntl on inotify and signalfd fds (Java's WatchService sets it so): an empty
    // read is EAGAIN, F_GETFL says so, and clearing it takes; O_APPEND kept, O_DIRECT refused, O_ASYNC not kept, Linux's access modes; FIONBIO the same
    @Test func nonblockingByFcntl() throws {
        // an inotify descriptor closed while another thread reads it: the read keeps the instance (Guest/inoclose.c)
        #expect(try F.dockless(["/tmp/dockless-tests/inoclose"], timeout: 30).stdout == "inoclose made made\n")
        #expect(try F.dockless(["/tmp/dockless-tests/nonblock"]).stdout == "inotify=0,1,EAGAIN,0,1,0,1,0,0,1,1,EAGAIN,0,1 init1=1,EAGAIN signalfd=0,1,1,EAGAIN,128,10,0\n")
    }

    // Rust's std starts a child through fork on a SEQPACKET pair, and hears of a failed exec on it
    @Test func seqpacketPairsCarryAChildsExec() throws {
        #expect(try F.dockless(["/tmp/dockless-tests/seqpacket"]).stdout == "exec=0 missing=2 msgs=3,0,5,0 inet=-1,94\n")
    }

    @Test func mremapAndEmptyPaths() throws {
        #expect(try F.dockless(["/tmp/dockless-tests/mremap"]).stdout == "move=1 inplace=1,1 across=1 shrink=1 none=1 realloc=1 empty=1\n")
    }

    // mremap of shared mappings, as Linux's, on each ISA: a memfd's grown and moved while another mapping of it
    // sees the writes, shared anonymous memory across fork (SIGBUS past its size), a shrink, a file grown past its
    // end (SIGBUS there), MREMAP_DONTUNMAP on private and shared memory, an old length of 0, the error cases
    @Test(arguments: ["mremap", "mremap-x86", "mremap-i386"]) func mremapOfSharedMappings(program: String) throws {
        #expect(
            try F.dockless(["/tmp/dockless-tests/\(program)", "shared"]).stdout
                == "memfd=1,1 dup=1 shrink=1 dontunmap-shared=1 anon=1,1 file=1,1,1 dontunmap-private=1 "
                + "errors=-22,-22,-22,-22,-22,-22,-22,-22,-22,-14 vdso=-22,-14\n")
    }

    // an exec (--exec: docker exec's client, into an engine run with --accept-execs, the server's for a container) is a
    // process of the container's engine: in its pid namespace (numbered after it, its processes in ps, a signal to them
    // delivered: nginx -s reload, pg_ctl reload), its parent none, what it leaves behind running on as init's, its exit
    // code its client's; without, a run on the same root stays apart
    @Test func execRunsInTheContainersEngine() throws {
        try F.ready.get()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = [
            "run", "--accept-execs", F.root, "/bin/sh", "-c",
            "trap 'echo got-hup; exit 0' HUP; cp /bin/busybox /tmp/exec-own; chmod 700 /tmp/exec-own; echo $$ > /tmp/exec-main.pid; echo ready; i=0; while [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done",
        ]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        try p.run()
        let h = out.fileHandleForReading
        var seen = Data()
        while !String(decoding: seen, as: UTF8.self).contains("ready") {
            let d = h.availableData
            if d.isEmpty { break }
            seen += d
        }
        let apart = try F.dockless(["/bin/sh", "-c", "echo $$; ps -o args | grep -c '[e]xec-main'"])
        // (what it leaves not holding the client's stdout: the client hands the engine its own, which stays
        // open while anything has it; the server's monitor stops reading 2 s after the exec, as dockerd does)
        let left = try F.dockless(["/bin/sh", "-c", "sleep 60 >/dev/null 2>&1 & echo $! > /tmp/exec-left.pid; exit 3"], options: ["--exec"])
        let missing = try F.dockless(["/no-such-command"], options: ["--exec"])
        #expect(missing.status == 127 && missing.stderr.contains("No such file or directory"))
        let notFound = try F.dockless(["no-such-command"], options: ["--exec"])
        // its program checked as its user (--user's), not the container's
        let denied = try F.dockless(["/tmp/exec-own", "true"], options: ["--exec", "--ids", "1000:1000:1000:1000:1000:1000"])
        let e = try F.dockless(
            [
                "/bin/sh", "-c",
                "m=$(cat /tmp/exec-main.pid); [ $$ != $m ] && echo own-pid; ps -o pid,args | grep -q \"^ *$m .*exec-main\" && echo sees-main;"
                    + " grep -q '^PPid:.0$' /proc/$m/status && echo proc-status; grep -q '^PPid:.0$' /proc/$$/status && echo no-parent;"
                    + " l=$(cat /tmp/exec-left.pid); grep -q '^PPid:.1$' /proc/$l/status && echo left-is-inits; kill $l;"
                    + " kill -HUP $m && echo sent; kill -0 4000000 2>/dev/null || echo esrch",
            ], options: ["--exec"])
        seen += h.readDataToEndOfFile()
        p.waitUntilExit()
        #expect(F.words(apart.stdout) == "1 0")
        #expect(left.status == 3)
        #expect(notFound.status == 127 && notFound.stderr.contains("executable file not found"))
        #expect(denied.status == 126 && denied.stderr.contains("Permission denied"), "\(denied.stderr)")
        #expect(F.words(e.stdout) == "own-pid sees-main proc-status no-parent left-is-inits sent esrch", "\(e.stderr)")
        #expect(F.words(String(decoding: seen, as: UTF8.self)) == "ready got-hup")
        #expect(p.terminationStatus == 0)
        // the engine gone: an exec has none to go to
        let none = try F.dockless(["/bin/true"], options: ["--exec"], timeout: 30)
        #expect(none.status == 126 && none.stderr.contains("takes no execs"))
    }

    // docker exec -t: the exec's own terminal (a pty its client holds, /dev/pts/1 inside), its session's, with job
    // control and the line discipline's signals (^Z, ^C, a resize) for its foreground group, as the container's own (-t)
    @Test func execTerminal() throws {
        try F.ready.get()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = ["run", "--accept-execs", F.root, "/bin/sh", "-c", "echo ready; sleep 60"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        try p.run()
        defer { if p.isRunning { p.terminate() } }
        let h = out.fileHandleForReading
        var seen = Data()
        while !String(decoding: seen, as: UTF8.self).contains("ready") {
            let d = h.availableData
            if d.isEmpty { break }
            seen += d
        }
        let r = try F.docklessTerminal(
            ["/bin/sh"], options: ["--exec", "-t"],
            [
                .expect("# "), .send("tty\r"), .expect("/dev/pts/1"), .send("stat -c pty=%t,%T /dev/pts/1\r"), .expect("pty=88,1"),
                .send("sleep 30\r"), .pause(0.5), .send("\u{1A}"), .expect("Stopped"), .send("fg\r"), .expect("sleep 30"), .pause(0.5), .send("\u{03}"),
                .send("echo st=$?\r"), .expect("st=130"),
                .resize(rows: 40, cols: 100), .send("stty size\r"), .expect("40 100"),
                .send("exit 4\r"),
            ])
        #expect(r.status == 4, "\(r.stdout)")
    }

    // SIGTERM to dockless (docker stop, compose down) reaches the container's first process, which decides
    @Test func hostSigtermReachesTheGuest() throws {
        try F.ready.get()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = ["run", F.root, "/bin/sh", "-c", "trap 'echo got-term; exit 0' TERM; echo ready; while :; do sleep 0.1; done"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        try p.run()
        let h = out.fileHandleForReading
        var seen = Data()
        while !String(decoding: seen, as: UTF8.self).contains("ready") {
            let d = h.availableData
            if d.isEmpty { break }
            seen += d
        }
        p.terminate()
        seen += h.readDataToEndOfFile()
        p.waitUntilExit()
        #expect(F.words(String(decoding: seen, as: UTF8.self)) == "ready got-term")
        #expect(p.terminationStatus == 0)
    }

    @Test func vcpusComeBackFromSleepers() throws {
        let r = try F.dockless(["/tmp/dockless-tests/vcpus"], timeout: 60)
        #expect(F.words(r.stdout) == "spinners done sleepers done")
        #expect(r.status == 0)
    }

    // -t: the terminal is the container's, with job control, its name, its size and its signals
    @Test func interactiveShell() throws {
        let r = try F.docklessTerminal(
            ["/bin/sh"], options: ["-t"],
            [
                .expect("# "), .send("tty\r"), .expect("/dev/pts/0"), .send("stat -c pty=%t,%T /dev/pts/0\r"), .expect("pty=88,0"),
                .send("sleep 30\r"), .pause(0.5), .send("\u{1A}"), .expect("Stopped"), .send("fg\r"), .expect("sleep 30"), .pause(0.5), .send("\u{03}"),
                .send("echo st=$?\r"), .expect("st=130"),
                // (killed: waited for until the shell has reaped it, which a prompt right after the kill may come before,
                // as on Linux, and then says nothing of it)
                .send("cat &\r"), .pause(0.5), .send("\r"), .expect("Stopped (tty input)"),
                .send("kill -9 %1; while kill -0 $! 2>/dev/null; do sleep 0.1; done\r"), .send("\r"), .expect("Killed"),
                .resize(rows: 40, cols: 100), .send("stty size\r"), .expect("40 100"),
                .send("stty -echo; read x; stty echo; echo got-$x\r"), .pause(0.5), .send("secret\r"), .expect("got-secret"),
                .send("exit 4\r"),
            ])
        #expect(!r.stdout.replacingOccurrences(of: "got-secret", with: "").contains("secret\r"))  // typed while echo was off
        #expect(r.status == 4)
    }

    // -t with a program that never opens /dev/tty (started as the server starts it: a new session, the terminal
    // only open): ^C still the foreground group's, as Linux's line discipline sends it, and pid 1 drops it with
    // no handler of its own, as Linux's init does (sh passes on its child's: ash ends by SIGINT, so 130)
    @Test func terminalSignalsWithoutDevTty() throws {
        let r = try F.docklessTerminal(
            ["/bin/sh", "-c", "echo go; sleep 30; echo after"], options: ["-t"], [.expect("go"), .pause(0.5), .send("\u{03}")], timeout: 10)
        #expect(r.status == 130 && !r.stdout.contains("after"), "\(r.stdout)")
        let start = Date()
        let i = try F.docklessTerminal(["/bin/sleep", "2"], options: ["-t"], [.pause(1), .send("\u{03}")], timeout: 10)
        #expect(i.status == 0 && Date().timeIntervalSince(start) >= 2, "\(i.stdout)")
    }

    // without -t the guest sees no terminal, as on Docker's pipes, even when dockless runs in one
    @Test func noTerminalWithoutT() throws {
        let r = try F.docklessTerminal(
            ["/bin/sh", "-c", "tty; [ -t 0 ] || echo pipes; [ -c /dev/tty ] && stat -c char-dev=%t,%T /dev/tty; (: > /dev/tty) 2>/dev/null || echo no-dev-tty"],
            [.expect("no-dev-tty")])
        #expect(r.stdout.contains("not a tty") && r.stdout.contains("pipes") && r.stdout.contains("char-dev=5,0"))
    }

    // ps's start time: btime in /proc/stat plus the process's start in ticks, which is now
    @Test func processStartTime() throws {
        let r = try F.dockless(["/bin/sh", "-c", "b=$(awk '/btime/{print $2}' /proc/stat); s=$(awk '{print $22}' /proc/self/stat); echo $((b + s / 100 - $(date +%s)))"])
        #expect(["0\n", "-1\n", "1\n"].contains(r.stdout))
    }

    @Test func signalsWakeEveryHostWait() throws {
        let r = try F.dockless(["/tmp/dockless-tests/wakeups"], timeout: 30)
        #expect(F.words(r.stdout) == "pselect=-1,1 eventfd=-1,1 fifo=-1,1 pause=-1,1 futexwake0=1")
        #expect(r.status == 0)
    }

    // a handler with SA_RESTART (signal()'s): the waits for readiness, for a signal and the sleeps end with
    // EINTR all the same, as Linux's do; a read runs again. A signal pending as ppoll starts: a ready fd is
    // its result. ppoll and pselect6 write back what is left of their timeout (not into a page only readable,
    // the result kept; one of 10^10 s whole)
    // PR_SET_PDEATHSIG: sent as the thread that made the child ends (its process exiting, or that thread only),
    // the thread's own (none in a fork's child), cleared by setuid and setfsuid, never sent if set after the parent
    // went
    @Test func parentDeathSignal() throws {
        let r = try F.dockless(["/tmp/dockless-tests/pdeath"], timeout: 30)
        #expect(
            r.stdout == "process 10\nthread 10\nget 12 fork 0 bad -1 1\nsetuid 10 0\nsetfsuid 10 0 1000\nlate 0\n")
    }

    // socket options and prctl's, each set and read back as Linux 6.8 answers them (Guest/opts.expected: Docker's
    // on arm64 Linux, but where dockless differs on purpose: root's capabilities whole (SO_DEBUG,
    // SO_PREFER_BUSY_POLL, PR_CAPBSET_READ, PR_SET_MM, PR_GET_IO_FLUSHER), what it refuses as a kernel without
    // it (SO_PASSCRED, SO_TIMESTAMPING, SO_PEEK_OFF, SO_ZEROCOPY, UDP_CORK, seccomp, pointer authentication,
    // tagged addresses, core scheduling, MDWE, KSM))
    @Test func socketAndPrctlOptions() throws {
        let r = try F.dockless(["/tmp/dockless-tests/opts"], timeout: 30)
        let want = try String(contentsOfFile: "\(F.repo)/Tests/IntegrationTests/Guest/opts.expected", encoding: .utf8)
        #expect(r.stdout == want)
    }

    // what the options do: control messages turned (timestamps, packet info, TTL and TOS, hop limit, traffic
    // class, TCP_INQ), MSG_ERRQUEUE's nothing, MSG_FASTOPEN's connect, TCP_INFO's state, SO_LINGER in seconds, a
    // thread's own name, a subreaper's orphans, dumpable through fork (Guest/sockmsg.expected: Docker's, the same)
    @Test func socketOptionsAtWork() throws {
        let r = try F.dockless(["/tmp/dockless-tests/sockmsg"], timeout: 30)
        let want = try String(contentsOfFile: "\(F.repo)/Tests/IntegrationTests/Guest/sockmsg.expected", encoding: .utf8)
        #expect(r.stdout == want)
    }

    // descriptors sent with SCM_RIGHTS and read by read, readv, recv or recvfrom: dropped as Linux drops them, and
    // what dockless kept of them let go (1100 eventfds so: a new one still comes, past the table's 1024)
    @Test func rightsReadWithoutControl() throws {
        let r = try F.dockless(["/tmp/dockless-tests/rightsdrop"], timeout: 60)
        #expect(r.stdout == "read 1100, eventfd after ok\n")
    }

    // sockets sent with SCM_RIGHTS and closed by the sender before they are received (Node's cluster): none loses what
    // its peer sent, and each ends as soon as the receiver closes it, or its message goes unread
    @Test(arguments: [false, true]) func socketsClosedOnTheirWay(translated: Bool) throws {
        let r = try F.dockless(["/tmp/dockless-tests/rightsclose"], timeout: 60, env: translated ? ["DOCKLESS_TRANSLATE": "1"] : [:])
        let types = ["tcp", "udp", "unix stream", "unix datagram", "unix seqpacket"]
        let kept = ["stream", "datagram", "seqpacket", "datagram to a name"].flatMap { over in types.map { "\($0) over \(over): 20 of 20\n" } }.joined()
        #expect(r.status == 0 && r.stdout == kept + "ended: taken 20, read 20, recv on seqpacket 20, queue closed 20, peeked 20\n", "\(r.stdout) \(r.stderr)")
    }
    // the same from one container to another, by a socket in a directory both have
    @Test func socketsClosedOnTheirWayToAContainer() throws {
        try F.ready.get()
        let dir = "/tmp/dockless-rights-\(getpid())"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        func run(_ role: String) -> F.Output {
            F.run(F.binary, ["run", "-v", "\(dir):/mnt", F.root, "/tmp/dockless-tests/rightsclose", role, "/mnt/s"], timeout: 60)
        }
        nonisolated(unsafe) var taken: F.Output?
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            taken = run("take")
            done.signal()
        }
        let sent = run("send")
        done.wait()
        #expect(sent.stdout == "ended 20\n", "\(sent.stderr)")
        #expect(taken?.stdout == "taken 20\n", "\(taken?.stderr ?? "")")
    }

    // the waits that take a signal mask: it in force while they wait (a pending signal it lets in: EINTR at once,
    // its handler run; one it keeps out: the wait runs out, the handler after), the caller's again after; a
    // thread's blocked signal ends none of its waits. epoll_pwait2's timeout a timespec (Docker's, the same)
    @Test func waitsTakeTheirMask() throws {
        let r = try F.dockless(["/tmp/dockless-tests/waitmask"], timeout: 60)
        #expect(
            r.stdout
                == "ppoll        let-in r=-1 Interrupted system call hit=1 quick=1 blocked-after=1\nppoll        kept-out r=0 - during=1 after=1\npselect6     let-in r=-1 Interrupted system call hit=1 quick=1 blocked-after=1\npselect6     kept-out r=0 - during=1 after=1\nepoll_pwait  let-in r=-1 Interrupted system call hit=1 quick=1 blocked-after=1\nepoll_pwait  kept-out r=0 - during=1 after=1\nepoll_pwait2 let-in r=-1 Interrupted system call hit=1 quick=1 blocked-after=1\nepoll_pwait2 kept-out r=0 - during=1 after=1\n"
        )
    }

    // reads and writes past 64 MB, into or from memory never touched (Guest/bigio2.expected: Docker's on arm64
    // Linux, the same): whole for a regular file by each call, 0 and 100 at its end, past Linux's most and
    // across 1 GB boundaries, what is there of a pipe or stream at once, a datagram across iovecs, devices
    // whole, as far as a hole (EFAULT before it), one place while another thread seeks, two reads of one
    // description apart, a pipe written more than 64 MB to a slow reader
    @Test func largeReadsAndWrites() throws {
        let r = try F.dockless(["/tmp/dockless-tests/bigio2"], timeout: 180)
        let want = try String(contentsOfFile: "\(F.repo)/Tests/IntegrationTests/Guest/bigio2.expected", encoding: .utf8)
        #expect(r.stdout == want, "\(r.stderr.prefix(300))")
    }

}

@Suite(.serialized, .root("rootfs-3")) struct ContainerTests3 {
    typealias F = Fixture

    // clone's flag combinations Linux refuses (CLONE_THREAD without CLONE_SIGHAND, CLONE_SIGHAND without
    // CLONE_VM): EINVAL, more times than there are ASIDs, none leaving an address space behind
    @Test func cloneRefusesBadFlags() throws {
        let r = try F.dockless(["/tmp/dockless-tests/cloneflags"], timeout: 60)
        #expect(r.status == 0 && r.stdout == "cloneflags einval\n", "\(r.stderr)")
    }

    // recvmmsg (Guest/mmsg.c): what sendmmsg queued comes in one call, a timeout's remainder written back,
    // nothing there EAGAIN, a bad timeout EINVAL, a file ENOTSOCK
    @Test func recvmmsgTakesWhatIsQueued() throws {
        let r = try F.dockless(["/tmp/dockless-tests/mmsg"], timeout: 30)
        #expect(
            r.status == 0
                && r.stdout
                    == "sent 3 got 3: one(3) two(3) three(5)\ntimeout got 2 left some\nempty -1 EAGAIN\nbadtime -1 EINVAL\nnotsock -1 ENOTSOCK\n",
            "\(r.stdout) \(r.stderr)")
    }

    @Test(arguments: ["seekholes", "seekholes-amd64", "seekholes-i386"]) func seekHolesAfterSync(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "sparse seek ok\n", "\(r.stdout) \(r.stderr)")
    }

    // F_GETPIPE_SZ and F_SETPIPE_SZ (Guest/pipesz.c): a pipe says it holds 64 KiB and does, can grow to 1 MiB,
    // a larger size EPERM, FIONREAD what is in it at either end, a file, an
    // eventfd and a signalfd EBADF
    @Test(arguments: ["pipesz", "pipesz-amd64", "pipesz-i386"]) func pipeSizes(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 30)
        #expect(
            r.status == 0
                && r.stdout
                    == "get 65536 set 4096 big -1 EPERM\nholds 4096 EAGAIN\nfionread 4096 4096\nmax 1048576\nfile EBADF\neventfd EBADF\nsignalfd EBADF\n",
            "\(r.stdout) \(r.stderr)")
    }

    // SysV message queues and semaphores: kept in the engine, waits woken by other processes, removal and signals
    @Test(arguments: ["sysvipc", "sysvipc-x86"]) func sysvMessagesAndSemaphores(prog: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(prog)"], timeout: 30)
        let want = """
            type2 two except1 three le1 one any uno
            empty ENOMSG small E2BIG noerror 2 to
            stat qnum 2 cbytes 5 qbytes 16384
            waited late removed EIDRM gone EINVAL
            signal EINTR key same excl EEXIST listed 1 busy R asleep EIDRM nokey ENOENT
            semlisted 1 nsems 2
            sem val 0 atomic EAGAIN val 1 efbig EFBIG erange ERANGE
            timeout EAGAIN ncnt 1 waited ok undone 0 signal EINTR all 4 6 gone EINVAL

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // POSIX message queues: kept in the engine, a descriptor poll sees a message on, mq_notify's signal
    @Test func posixMessageQueues() throws {
        let r = try F.dockless(["/tmp/dockless-tests/mqueue"], timeout: 30)
        let want = """
            attr 3 16 3
            poll 1 high/9 low/1 low2/1 poll 0
            empty EAGAIN small EMSGSIZE full EAGAIN big EMSGSIZE prio EINVAL
            timed ETIMEDOUT badtime EINVAL waited late notify ok again EBUSY sig 10 code -3 val 42
            thread ok called 7 again ok off ok
            rdonly EBADF excl EEXIST long ENAMETOOLONG badattr EINVAL unlink ok gone ENOENT stillopen ok closed EBADF

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // arguments Linux refuses, with its errnos: clocks, descriptors, flags, names
    @Test func argumentsRefusedAsLinuxDoes() throws {
        let r = try F.dockless(["/tmp/dockless-tests/argchecks"], timeout: 30)
        let want = """
            clock gettime EINVAL getres EINVAL cpu EINVAL nullreq EFAULT EFAULT sleep EOPNOTSUPP timer EOPNOTSUPP notify EINVAL thread ok
            dup3 EINVAL EINVAL range EINVAL EINVAL epoll EINVAL op EINVAL self EINVAL notep EINVAL wait EINVAL neg EBADF
            pwait2 EINVAL EINVAL signalfd EBADF notsfd EINVAL flags EINVAL timerfd EBADF EBADF sendfile EBADF
            faccessat2 EINVAL getrandom EINVAL EINVAL rusage EINVAL altstack EINVAL wait4 EINVAL memfd EINVAL EINVAL sfr EINVAL EINVAL ESPIPE
            readlink EINVAL notlink EINVAL unlink EISDIR mknod EINVAL
            socket EAFNOSUPPORT EINVAL EPROTONOSUPPORT EPROTONOSUPPORT EPROTONOSUPPORT EPROTONOSUPPORT EPROTONOSUPPORT ESOCKTNOSUPPORT pair EAFNOSUPPORT EINVAL EOPNOTSUPP EOPNOTSUPP EFAULT

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // POSIX timers and timerfds: settings refused, overruns (capped), the order of timerfd's checks
    @Test(arguments: ["timercalls", "timercalls-x86", "timercalls-i386"]) func timersAsLinux(program: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(program)"], timeout: 60)
        let want = """
            null EINVAL range EINVAL overrun ok deleted EINVAL
            past 1 capped 1 handler 1
            gettime EINVAL EFAULT settime EINVAL EINVAL

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // a running program's file: ETXTBSY to open for writing while it runs, as Linux has it
    @Test func runningProgramIsBusyAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/txtbusy"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "busy ETXTBSY ok ETXTBSY ETXTBSY kept 1 after ok exec ETXTBSY\n", "\(r.stdout) \(r.stderr)")
    }

    // RLIMIT_FSIZE: writes at its end EFBIG and SIGXFSZ, past it cut short; truncation and fallocate past it EFBIG
    @Test func fileSizeLimitAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/fsizelimit"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "fsize 4096 0 EFBIG 1 1 EFBIG EFBIG EFBIG 0\n", "\(r.stdout) \(r.stderr)")
    }

    // path calls' flags checked before any lookup, a link from /proc, a link's own O_PATH descriptor, O_NOATIME on
    // another user's file
    @Test func pathFlagsAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/pathflags"], timeout: 30)
        let want = """
            flags EINVAL EINVAL EINVAL EINVAL EINVAL EINVAL EINVAL ok EXDEV link ok ok 1 pf1 EPERM

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // the same on a container network (API containers' bridge): a listener bound to the wildcard's port 0, reached
    // by its own process's connect and a forked one's
    @Test func socketErrorsOnANetworkAsLinux() throws {
        let net = "\(F.data)/sockpathnet"
        try? FileManager.default.removeItem(atPath: net)
        try FileManager.default.createDirectory(atPath: net, withIntermediateDirectories: true)
        try "127.0.0.1 localhost\n10.89.0.9 a\n".write(toFile: "\(net)/hosts", atomically: true, encoding: .utf8)
        let r = F.run(F.binary, ["run", "--net", net, "--ip", "10.89.0.9", F.root, "/tmp/dockless-tests/sockpath"])
        #expect(r.stdout.hasPrefix("sock EOPNOTSUPP EFAULT EFAULT ENOTTY ok ok ENOTSOCK") && r.stdout.hasSuffix("tcp EINVAL EINVAL EPIPE\n"), "\(r.stdout) \(r.stderr)")
    }

    // socket calls' errors (a level an IPv4 socket has not, no ioctl buffer, sendto on a file, a unix address for an
    // internet socket, a socket file not writable), what an O_PATH descriptor is good for, and TCP's EINVAL and EPIPE
    @Test(arguments: ["sockpath", "sockpath-x86", "sockpath-i386"]) func socketAndOpathErrorsAsLinux(program: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(program)"], timeout: 30)
        let want = """
            sock EOPNOTSUPP EFAULT EFAULT ENOTTY ok ok ENOTSOCK EAFNOSUPPORT EACCES
            opath ok ok ok ok ok EBADF EBADF EBADF EBADF EBADF EBADF EBADF
            nosignal EPIPE splice 20000 20000 same
            tcp EINVAL EINVAL EPIPE

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // memory calls' arguments: madvise's advice and areas, mmap's type and the file's access, mprotect of a file
    // not open for writing, msync's flags and areas, prctl's unused arguments, another user's CPU affinity,
    // a new PID namespace without CAP_SYS_ADMIN
    @Test(arguments: ["memcalls", "memcalls-x86", "memcalls-i386"]) func memoryCallArgsAsLinux(program: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(program)"], timeout: 30)
        let want = """
            madvise EINVAL EINVAL EINVAL EINVAL EINVAL EINVAL EINVAL EINVAL ENOMEM ok ok
            mmap EACCES EACCES EINVAL EOPNOTSUPP EINVAL ok mprotect EACCES ok
            msync EBUSY EINVAL EINVAL EINVAL ENOMEM ok
            prctl EINVAL EINVAL
            wipe 1 0 1 0 keep 1
            affinity EPERM ok ok clone EPERM

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // process and descriptor calls' errors in Linux's order: setgroups' list not readable, positioned calls on a
    // pipe, SCHED_DEADLINE's parameters, setpgid on a child that has run exec; close_range's unshare, poll on a
    // regular file, a core signal's death; adjtimex, chroot, RNDGETENTCNT, sendfile to a full datagram socket
    @Test(arguments: ["proccalls", "proccalls-x86", "proccalls-i386"]) func processCallErrorsAsLinux(program: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(program)"], timeout: 30)
        let want = """
            times 1 1 1 1 1
            capset ok EPERM
            adjtimex 0 EINVAL EPERM chroot ok ENOENT rnd 256 full EAGAIN sendfile EAGAIN
            groups EFAULT pipe ESPIPE ESPIPE deadline EINVAL EPERM setpgid EACCES EPERM
            unshare 0 ok poll 1 0x5 core 2 3
            slack 70000 70000

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // later calls as Linux answers them: vhangup and settimeofday without capabilities, readahead, cachestat,
    // fchmodat2's flags; native AIO; pidfds; futex_waitv, FUTEX_CMP_REQUEUE's move; process_vm_readv and _writev; openat2; remap_file_pages; keyrings; RLIMIT_CPU
    @Test(arguments: ["newcalls", "newcalls-x86", "newcalls-i386"]) func laterCallsAsLinux(program: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(program)"], timeout: 30)
        let want = """
            vhangup EPERM settimeofday EPERM
            readahead ok EINVAL EBADF
            cachestat ok 4 0 1 EINVAL
            fchmodat2 ok 600 EOPNOTSUPP EINVAL EBADF ok 640
            io_setup EFAULT EINVAL EINVAL EAGAIN ok
            aio 2 2 7 9 8 9 1 hello aio
            submit EINVAL EINVAL EFAULT EBADF EBADF
            nowait 1 1 EAGAIN resfd 1
            aio errors EINVAL EFAULT EINVAL ok EINVAL
            pidfd_open 1 anon_inode:[pidfd] EINVAL EINVAL ESRCH
            pidfd wait 0 1 0x1 ok 1 3
            pidfd nonblock 1 EAGAIN ok
            pidfd signal ok 42 ok 43 EINVAL EINVAL EBADF
            futex_waitv EINVAL EINVAL EFAULT EINVAL EINVAL EINVAL EAGAIN ETIMEDOUT
            futex_waitv woken 2 1
            requeue 3 1 2 3
            process_vm 21 the child's own bytes 7 PARENT!ld's own bytes EINVAL EFAULT ESRCH EINVAL EPERM
            openat2 ok ok EXDEV EXDEV EBADF EFAULT EINVAL EINVAL EINVAL EINVAL EINVAL E2BIG
            keyring EPERM EPERM EPERM
            xcpu 9 1
            remap ok ok FABDEFGH z EINVAL EINVAL EINVAL EINVAL ok EIDRM
            mlock 000000 110000 111 11 rss 8 locked 8
            full 64 1 1009 ENOSPC EBADF ENOSPC
            udp more 16 -1 EAGAIN 17
            tcp more 16 -1 EAGAIN 17
            pipe whole 500 0
            filled 65536 65536
            sysv 0 3 2 0 1 10 10 7 hello msg ENOMSG EFAULT
            stat_any 1 1 1 1 1
            mq 4 32 1 6 posix 3 ok
            recvmmsg 2 3 5 EBADF
            iovec EINVAL EINVAL
            sock EINVAL EAFNOSUPPORT EPIPE EINVAL EMSGSIZE
            shut0 0 - ok
            shut1 -1 EAGAIN EPIPE
            shut2 0 - EPIPE
            affinity 0 1 1 1 0
            dgram EAGAIN EAGAIN splice 7 spliced
            timers 1 1 1 1
            resolve 1 ELOOP 1 1 EXDEV ELOOP
            kept EFAULT EDESTADDRREQ ENOSPC 5
            more EDESTADDRREQ 30000
            coherent abcdefX 1
            caught 1
            id16 0 0 0 0 5a5a 0 0 1 0
            ino32 0 0 0 1 1
            oldipc 0 600 16384 16384 0 8000 Bad address 0 3
            oldmask 0 0 200 200 2000 0 2000 1
            cpuid 1 No such device
            old 7fffffff ok
            statflags EINVAL 8 selfmem
            epollet 4096 1 1 1 1
            pipewait 4096 S 9
            fasync 0 1 0 0 3 usr1:1 usr1:1 usr1:1 io:1 pgrp 1

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // sync, sendfile, wait and futex arguments: fsync on a pipe, sync_file_range on a device, sendfile's
    // descriptors, waitpid(INT_MIN), a shared futex not mapped, negative requeue counts
    @Test func syncAndFutexArgsAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/synccalls"], timeout: 30)
        let want = """
            fsync EINVAL EINVAL range ESPIPE
            sendfile EBADF EBADF EINVAL ok
            wait ESRCH fadvise 0 EINVAL ok EINVAL
            futex EFAULT EINVAL EINVAL
            pwrite 1 6 poll 1 0x11 1 0x10
            seek 524288 0
            pipesz 4096 4096 4096 EAGAIN poll 0 0 1 epoll 0 0 1 blocked 1

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // eventfd: the counter's limit, bad writes, writable while it has room, its flags
    @Test func eventfdAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/eventfdcalls"], timeout: 30)
        let want = """
            writable 11 full 0 over EAGAIN short EINVAL ones EINVAL
            flags 2 4002 4002 read EAGAIN

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    @Test(arguments: ["epollpipe", "epollpipe-amd64", "epollpipe-i386"]) func epollPipeEdges(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "pipe edges and exclusive wakeups ok\n", "\(r.stdout) \(r.stderr)")
    }

    // epoll's interest list: EEXIST, ENOENT, EPOLLONESHOT armed again, nesting and loops, epoll_create1's close-on-exec
    @Test func epollInterestListAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/epollctl"], timeout: 30)
        let want = """
            cloexec 0 1
            add ok again EEXIST del ENOENT mod ENOENT oneshot 1 0 rearm ok 1
            chain 1 deep ELOOP loop ELOOP

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // signal calls' arguments: sigsetsize, a small alternate stack, rt_sigqueueinfo to a thread, RLIMIT_SIGPENDING;
    // a handler's frame that cannot be written, on each ISA
    @Test(arguments: ["sigcalls", "sigcalls-amd64", "sigcalls-i386"]) func signalCallsAsLinux(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 30)
        let want = """
            frame default 11 both 11 handled 100 code 0x80 ran 0 blocked 0 r 0 d 101.5 then 1
            action EINVAL mask EINVAL altstack ENOMEM
            bytid ok got 1 nopid ESRCH pending EAGAIN

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // tee: its copy, what is left for the pipe's readers and pollers, its errors, a stream through it
    @Test(arguments: ["teecalls", "teecalls-amd64", "teecalls-i386"]) func teeAsLinux(_ guest: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60)
        let want = """
            empty EAGAIN part 5 all 11 left 11 poll 1 epoll 1 1 7 edge 1 0 copy hellohello world
            order hello world!! poll 0 epoll 0 read EAGAIN splice 3 vmsplice 2 hup 17 tee 1 read 1 end 16 tee 0 read 0
            other abcdefabcf same EINVAL file EINVAL ends EBADF flags EINVAL none 0 noreader EPIPE
            waiting 4 late
            stream 1048576 0 bad 0

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // calls that differed from Linux's in LTP, a line each (MAP_32BIT x86-64's alone, 16-bit setgroups i386's)
    @Test(arguments: ["smallcalls", "smallcalls-amd64", "smallcalls-i386"]) func smallCallsAsLinux(_ guest: String) throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dkl-small-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], options: ["-v", "\(dir.path):/t:tmpfs=1048576"], timeout: 60)
        var want = [
            "splice zero-epoll EINVAL dir-pipe EINVAL dir-epoll EINVAL vmsplice EBADF tee EINVAL",
            "mlockall 0 some 1 future 0 munlockall 0 left 0",
        ]
        if guest.hasSuffix("amd64") { want.append("32bit low 1 ends 1 ENOMEM other 1 shared 1 hint 1 2GiB ENOMEM") }
        want += ["ticks 1 1 children 1 clock 1", "unread 131072 read 131072", "link 0 mode 7755"]
        if guest.hasSuffix("i386") { want.append("groups16 EFAULT") }
        want.append("groups EFAULT")
        #expect(r.status == 0 && r.stdout == want.joined(separator: "\n") + "\n", "\(r.stdout) \(r.stderr)")
    }

    // file leases kept and answered, and F_SETPIPE_SZ below what a pipe holds
    @Test func leasesAndPipeSizeAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/leases"], timeout: 30)
        let want = """
            rdwr EAGAIN rd ok get 0 unlock ok get 2 bad EINVAL
            pipe 65536 half EBUSY same ok over ok

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // vmsplice: into a pipe as much as has room, out of one into memory, a full pipe, its errors
    @Test func vmspliceAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/vmsplice"], timeout: 30)
        let want = """
            to pipe 11 read 11 hello world
            to memory 7 abc defg
            fill 65536 full EAGAIN
            badfd EBADF file EBADF many EINVAL flags EINVAL

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // SysV shared memory as Linux keeps it: IPC_SET, IPC_INFO, SHM_LOCK, a removed segment kept while attached
    @Test func sysvSharedMemoryAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/sysvshm"], timeout: 30)
        let want = """
            mode 600 size 4096 set 640 locked 2000 info ok used ok 1
            removed key 0 dest 1000 nattch 1 again kept bykey ENOENT gone EINVAL
            zero EINVAL excl ok EEXIST bigger EINVAL

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // file calls as Linux's: pwrite with O_APPEND, fallocate's modes, fadvise's checks, RWF_ flags
    @Test func fileCallsAsLinux() throws {
        let r = try F.dockless(["/tmp/dockless-tests/filecalls"], timeout: 30)
        let want = """
            append aaaabb
            keep ok 8 punch ok 1111 nokeep EOPNOTSUPP zero ok 16 rdonly EBADF neg EINVAL
            fadvise ok EINVAL ESPIPE preadv2 EOPNOTSUPP pwritev2 EOPNOTSUPP

            """
        #expect(r.status == 0 && r.stdout == want, "\(r.stdout) \(r.stderr)")
    }

    // a misaligned exclusive load: SIGBUS, BUS_ADRALN (1), at that address
    @Test func misalignedExclusiveIsSIGBUS() throws {
        let r = try F.dockless(["/tmp/dockless-tests/unaligned"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "sigbus code=1 addr=1\n", "\(r.stderr)")
    }

    // loads and stores across a page boundary (the translator's bounce buffer), and faults past it
    @Test func accessesAcrossPages() throws {
        let r = try F.dockless(["/tmp/dockless-tests/pagecross"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "cross ok\n", "\(r.stdout) \(r.stderr)")
    }

    // a misaligned branch target, and instructions the host may lack: the guest's signals, not the engine's end
    // (the hardware decides SB and SSBS: whatever it says, the same under the translator)
    @Test func trapsReachTheGuest() throws {
        let args = ["/tmp/dockless-tests/traps"]
        let r = try F.dockless(args, timeout: 30)
        #expect(r.status == 0 && r.stdout.hasPrefix("br1 sig=7 code=1 addr=1\n") && r.stdout.hasSuffix("flag ok\n"), "\(r.stdout) \(r.stderr)")
        if Fixture.hypervisor {
            let hw = try F.dockless(args, timeout: 30, env: ["DOCKLESS_TRANSLATE": "0"])
            let bt = try F.dockless(args, timeout: 30, env: ["DOCKLESS_TRANSLATE": "1"])
            #expect(hw.stdout == bt.stdout && bt.status == 0, "\(hw.stdout) | \(bt.stdout) \(bt.stderr)")
        }
    }

    // the vDSO (Guest/vdso.c), arm64's, x86-64's and i386's, under Hypervisor.framework and the translator: all its checks
    // pass, libc's 200000 clock_gettime calls make no system call (DOCKLESS_STATS counts them: the program's own few
    // hundred remain), and its realtime is the Mac's
    @Test func vdsoClocks() throws {
        let modes = Fixture.hypervisor ? ["0", "1"] : ["1"]
        for program in ["vdso", "vdso-x86", "vdso-i386"] {
            for mode in modes {
                let before = Date().timeIntervalSince1970
                let r = try F.dockless(["/tmp/dockless-tests/\(program)"], timeout: 60, env: ["DOCKLESS_TRANSLATE": mode, "DOCKLESS_STATS": "1"])
                let after = Date().timeIntervalSince1970
                let lines = r.stdout.split(separator: "\n")
                let what = "\(program) DOCKLESS_TRANSLATE=\(mode): \(r.stdout) \(r.stderr)"
                #expect(r.status == 0 && lines.count == 12 && lines[10] == "fork ok", "\(what)")
                let realtime = lines.last.flatMap { $0.hasPrefix("realtime ") ? Double($0.dropFirst(9)) : nil } ?? 0
                #expect(realtime / 1e9 >= before - 0.01 && realtime / 1e9 <= after + 0.01, "\(realtime) not in \(before)...\(after)")
                let calls =
                    r.stderr.split(separator: "\n").first { $0.contains("sys 113:") }
                    .flatMap { $0.split(separator: ":").last?.split(separator: " ").first.flatMap { Int($0) } } ?? 0
                #expect(calls > 100 && calls < 2000, "\(calls) clock_gettime system calls: \(what)")
            }
        }
    }

    // code a program writes and runs, rewritten in place (cache maintenance) and through mprotect: the new
    // instructions run (the translator drops what it translated from those bytes)
    @Test func generatedCodeRewritten() throws {
        let r = try F.dockless(["/tmp/dockless-tests/jitcode"], timeout: 30)
        #expect(r.status == 0 && r.stdout == "jit ok\n", "\(r.stdout) \(r.stderr)")
    }

    // a store across two pages while another thread takes write access to the second away and back: a fault
    // is the store's own, its base not written back (the translator copies such a store out after the fact)
    @Test func storeRacingMprotectFaultsAtTheStore() throws {
        let r = try F.dockless(["/tmp/dockless-tests/storerace"], timeout: 120)
        #expect(r.status == 0 && r.stdout == "store race ok\n", "\(r.stdout) \(r.stderr)")
    }

    // threads rewriting their code over and over, the translator's arena (a small one here) filled and started
    // again while they run
    @Test func translationArenaStartsAgain() throws {
        let r = try F.dockless(
            ["/tmp/dockless-tests/jitcode", "churn"], timeout: 120,
            env: ["DOCKLESS_TRANSLATE": "1", "DOCKLESS_BT_ARENA_MB": "2", "DOCKLESS_STATS": "1"])
        #expect(r.status == 0 && r.stdout == "churn ok\n", "\(r.stdout) \(r.stderr.suffix(600))")
        #expect(r.stderr.contains("arena flushes") && !r.stderr.contains(" 0 arena flushes"), "\(r.stderr.suffix(600))")
    }

    // random instruction sequences (Guest/insnfuzz.c) under Hypervisor.framework and under the translator: the
    // same signals, registers, flags, vector registers and memory after each
    @Test(.enabled(if: Fixture.hypervisor)) func translatorMatchesHardware() throws {
        let args = ["/tmp/dockless-tests/insnfuzz", "17", "20000"]
        let hw = try F.dockless(args, timeout: 120, env: ["DOCKLESS_TRANSLATE": "0"])
        let bt = try F.dockless(args, timeout: 120, env: ["DOCKLESS_TRANSLATE": "1"])
        #expect(hw.status == 0 && hw.stdout.split(separator: "\n").count == 20000, "\(hw.stderr)")
        let differ = zip(hw.stdout.split(separator: "\n"), bt.stdout.split(separator: "\n")).filter { $0 != $1 }
        #expect(bt.status == 0 && differ.isEmpty, "\(differ.prefix(5)) \(bt.stderr)")
    }

    // what a signal carries, to a handler, sigtimedwait and signalfd (Docker's, the same): kill's sender
    // (SI_USER), tgkill's (SI_TKILL), sigqueue's value (SI_QUEUE), a child's exit, stop and kill (CLD_*), the
    // first sender kept while it stays pending, a timer's (SI_TIMER), PR_SET_PDEATHSIG's parent
    @Test func whatSignalsCarry() throws {
        let r = try F.dockless(["/tmp/dockless-tests/siginfo"], timeout: 60)
        #expect(
            r.stdout
                == "kill             code=0 from=1 uid=0\nraise            code=-6 from=1 uid=0\nsigqueue         code=-1 from=1 value=42\nchild exit       code=1 from=1 status=7\nchild stop       code=5 from=1 status=19\nchild killed     code=2 from=1 status=9\nsigtimedwait     sig=10 code=0 first=1\nsignalfd         sig=12 code=-1 from=1 int=99\ntimer            code=-2 value=7\npdeathsig        code=0 from=1\n"
                + "realtime         count=3 sum=6\n"  // (a real-time signal sent three times while blocked: each, its own value)
        )
    }

    // a child's SIGCHLD (Docker's, the same): kept while blocked, ignored by default though it is, and sent once the
    // child can be waited for, whether it exited or was killed, with a thread of its own or more (a WNOHANG wait it
    // sets off finds it, as tini's does); a blocked signal ignored, by default or SIG_IGN, pending till unblocked, no
    // EINTR for a thread that does not block it nor for a ppoll whose mask lets it through (dropped there), a handled
    // one unblocked with it run at once, and pid 1's from its child still dropped as it comes
    @Test func aChildsEndAsItsParentIsTold() throws {
        let r = try F.dockless(["/tmp/dockless-tests/reaped"], timeout: 60)
        #expect(
            r.stdout
                == "exited       sig=17 reaped=1 status=3\nkilled       sig=17 reaped=1 status=143\nkilled-mt    sig=17 reaped=1 status=143\n"
                + "exited-mt    sig=17 reaped=1 status=3\nblocked-ignored urg=1 usr1=1 unblocked=0\nignored-worker read=1 kept=0\nppoll-ignored r=0 kept=0\nunblocked-both handler=1\npid1-term kept=1 alive\n"
        )
    }

    // a bind mount's place through the image's links, followed inside the container as Docker follows them
    // (alpine's /var/run is ../run): the file there, and at the link's path too
    @Test func aMountsPlaceThroughALink() throws {
        let dir = "\(F.data)/linkmount-\(getpid())"
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try "here\n".write(toFile: "\(dir)/f", atomically: true, encoding: .utf8)
        let r = try F.dockless(
            ["/bin/sh", "-c", "cat /run/dkl-f /var/run/dkl-f /run/dkl-d/f; test -L /var/run && echo link"],
            options: ["-v", "\(dir)/f:/var/run/dkl-f:ro", "-v", "\(dir):/var/run/dkl-d"])
        #expect(r.stdout == "here\nhere\nhere\nlink\n", "\(r.stderr)")
    }

    // unix sockets at guest paths of 34 and 104 bytes, whose host paths are past Darwin's 104 under this
    // store: bind, connect, a datagram sent by its path, and getsockname and getpeername giving back the guest
    // path (Docker's, the same); so for sockets of one name in several directories, and a hundred more
    @Test func longUnixSocketPaths() throws {
        let r = try F.dockless(["/tmp/dockless-tests/longsun"], timeout: 60)
        #expect(
            r.stdout
                == "bind 34 ok\ngetsockname same\nconnect ok\ngetpeername same\nstream hi\ndgram bind ok\nsendto 2\nrecvfrom yo\nbind 104 ok\ngetsockname same\nconnect ok\ngetpeername same\nstream hi\ndgram bind ok\nsendto 2\nrecvfrom yo\n"
                + "namesakes own=3 peer=3 accepted=3 from=3 later=103\nlongname own=3\n"
        )
    }
    // a socket another container listens on, in a directory both have: its path given back by its peer
    @Test func longSharedSocketPaths() throws {
        try F.ready.get()
        let dir = "\(F.data)/shared-\(UUID().uuidString)-" + String(repeating: "s", count: 60)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let server = Process()
        server.executableURL = URL(fileURLWithPath: F.binary)
        server.arguments = ["run", "-v", "\(dir):/s", F.root, "/tmp/dockless-tests/longsun", "serve"]
        try server.run()
        let r = try F.dockless(["/tmp/dockless-tests/longsun", "call"], options: ["-v", "\(dir):/s"], timeout: 60)
        #expect(r.stdout == "shared peer=1\n", "\(r.stderr)")
        server.waitUntilExit()
        #expect(server.terminationStatus == 0)
    }

    // engines started at once on one root, each making the same mount places (a directory's, a file's): one makes
    // them, the others take them as made; a file where a directory is needed refused still
    @Test func mountPlacesMadeAtOnce() throws {
        try F.ready.get()
        let root = F.root
        let dir = "\(F.data)/places-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try "shared\n".write(toFile: "\(dir)/f", atomically: true, encoding: .utf8)
        let top = "places-\(getpid())"
        defer { try? FileManager.default.removeItem(atPath: "\(root)/\(top)") }
        for round in 0..<10 {
            let at = "/\(top)/\(round)"
            let engines = try (0..<6).map { _ in
                let p = Process()
                p.executableURL = URL(fileURLWithPath: F.binary)
                p.arguments = ["run", "-v", "\(dir):\(at)/a/d", "-v", "\(dir)/f:\(at)/b/f", root, "/usr/bin/cmp", "\(at)/a/d/f", "\(at)/b/f"]
                try p.run()
                return p
            }
            for p in engines {
                p.waitUntilExit()
                #expect(p.terminationStatus == 0, "round \(round)")
            }
        }
        let r = try F.dockless(["/bin/true"], options: ["-v", "\(dir):/\(top)/0/b/f"])
        #expect(r.status != 0 && r.stderr.contains("/\(top)/0/b/f is not a directory in the image"), "\(r.stderr)")
    }

    // /proc/self/fd/N opened, as Linux opens it: a file anew (its own offset), a memfd too, a directory anew
    // (its own place), a pipe's end the same pipe, a socket ENXIO. (A removed file: the descriptor duplicated
    // still, its offset shared, where Linux reads it anew: the Mac opens no unlinked file but by root.)
    @Test func procFdReopened() throws {
        let r = try F.dockless(["/tmp/dockless-tests/fdreopen"], timeout: 60)
        #expect(
            r.stdout
                == "file ok read=ab f-at=6\nremoved ok read=- f-at=6\nmemfd ok read=memfd! m-at=6\ndir ok first=5 again=5\npipe ok read=pp\n"
                + "socket No such device or address\n")
    }

    @Test func procCleanup() throws {
        var tmp = [CChar](repeating: 0, count: Int(PATH_MAX))
        try #require(confstr(_CS_DARWIN_USER_TEMP_DIR, &tmp, tmp.count) > 0)
        let base = String(decoding: tmp.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        let r = try F.dockless(["/bin/cat", "/proc/sys/net/core/somaxconn", "/proc/thread-self/status"])
        try F.check(r, "proc cleanup")
        #expect(r.stdout.contains("Name:"))
        let files = try FileManager.default.contentsOfDirectory(atPath: base + "dockless")
        #expect(files.filter { $0.hasPrefix("proc-\(r.pid)-") }.isEmpty)
    }

    // a memfd's host file, in dockless's private directory, gone as it closes and as the engine exits with it open
    // (unlinked inside the sandbox too)
    @Test(arguments: ["close", "exit"])
    func memfdCleanup(_ mode: String) throws {
        var tmp = [CChar](repeating: 0, count: Int(PATH_MAX))
        try #require(confstr(_CS_DARWIN_USER_TEMP_DIR, &tmp, tmp.count) > 0)
        let base = String(decoding: tmp.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        let dir = URL(fileURLWithPath: base).appendingPathComponent("dockless").resolvingSymlinksInPath()
        let r = try F.dockless(["/tmp/dockless-tests/memfd", mode])
        try F.check(r, "memfd \(mode)")
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(files.filter { $0.hasPrefix("memfd.\(r.pid).") }.isEmpty)
    }

    // what a process of uid and gid 1000 makes is its own, by each way of making it, with the mode Linux gives
    // (Docker's, the same): a symlink too (0777), a FIFO made set-group-ID (the Mac refuses it the bit), a
    // socket bound by a relative path
    @Test func ownersOfWhatIsMade() throws {
        let dir = NSTemporaryDirectory() + "dockless-owners-\(getpid())"
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        chmod(dir, 0o1777)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let r = try F.dockless(["/tmp/dockless-tests/owners", "/tmp/ow-vol/ow"], options: ["--ids", "1000:1000:1000:1000:1000:1000", "-v", "\(dir):/tmp/ow-vol"], timeout: 60)
        #expect(
            r.stdout
                == "open       1000:1000 644\nmkdir      1000:1000 755\nsymlink    1000:1000 777\nsymlinkat  1000:1000 777\nmkfifo     1000:1000 644\nmknod-sgid 1000:1000 2755\nmknod-suid 1000:1000 4755\nmknod-reg  1000:1000 640\nbind-abs   1000:1000 755\nbind-rel   1000:1000 755\nrenamed    1000:1000 600\nlink       1000:1000 644\nopenat     1000:1000 640\nmkdirat    1000:1000 700\n",
            "\(r.stderr.prefix(300))")
    }

    // /etc/resolv.conf and /etc/hosts are the engine's (the Mac's name servers, the network's names), but a
    // file mounted on one of them is what the container reads there instead, as Docker leaves its own out
    @Test func mountedResolvConfAndHosts() throws {
        let dir = NSTemporaryDirectory() + "dockless-etc-\(getpid())"
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: "\(dir)/net", withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try "nameserver 10.9.9.9\n".write(toFile: "\(dir)/resolv.conf", atomically: false, encoding: .utf8)
        try "10.1.2.3 mine\n".write(toFile: "\(dir)/hosts", atomically: false, encoding: .utf8)
        try "10.89.0.5 engine\n".write(toFile: "\(dir)/net/hosts.x", atomically: false, encoding: .utf8)
        let net = ["--net", "\(dir)/net", "--ip", "10.89.0.5", "--hosts", "hosts.x"]
        let own = try F.dockless(["/bin/cat", "/etc/hosts"], options: net)
        #expect(own.stdout == "10.89.0.5 engine\n", "\(own.stderr.prefix(300))")
        let r = try F.dockless(
            ["/bin/cat", "/etc/resolv.conf", "/etc/hosts"],
            options: net + ["-v", "\(dir)/resolv.conf:/etc/resolv.conf", "-v", "\(dir)/hosts:/etc/hosts"])
        #expect(r.stdout == "nameserver 10.9.9.9\n10.1.2.3 mine\n", "\(r.stderr.prefix(300))")
    }

    // A mount inside another (-v .:/app with -v vol:/app/node_modules, a file on /etc/resolv.conf in a mounted
    // /etc), the -v's in any order: the inner one's files at its place, ".." out of it to the outer one's, a
    // relative walk from the outer one into it, its place made in the outer one's source (none in root, and
    // none in a read-only source); two mounts sharing a directory (proj:/app with proj/src:/src) each by its own
    // place. A mount's place is neither removed nor renamed, "." inside one either: EBUSY (EINVAL for rmdir of
    // "."; EXDEV, then EBUSY for mv's unlink, from another mount; EROFS in a read-only parent), the Mac's file
    // or directory there kept.
    static func nestedSources() throws -> String {
        let dir = NSTemporaryDirectory() + "dockless-nest-\(getpid())-\(UUID().uuidString.prefix(8))"
        for d in ["outer/in", "inner", "deep", "etc", "proj/src", "ro/sub", "sub"] {
            try FileManager.default.createDirectory(atPath: "\(dir)/\(d)", withIntermediateDirectories: true)
        }
        for (f, s) in [
            ("outer/in/f", "outer"), ("outer/c", "outer-c"), ("inner/f", "inner"), ("deep/f", "deep"), ("c", "file"),
            ("resolv", "nameserver 10.9.9.9"), ("etc/hosts", "10.1.2.3 mine"), ("proj/src/s", "src"), ("sub/f", "sub"),
        ] {
            try "\(s)\n".write(toFile: "\(dir)/\(f)", atomically: false, encoding: .utf8)
        }
        return dir
    }
    static func nestedMounts(_ dir: String) -> [String] {
        [
            "-v", "\(dir)/deep:/nest/new/deep", "-v", "\(dir)/resolv:/etc/resolv.conf:ro", "-v", "\(dir)/c:/nest/c", "-v", "\(dir)/inner:/nest/in",
            "-v", "\(dir)/outer:/nest", "-v", "\(dir)/etc:/etc", "-v", "\(dir)/proj:/app", "-v", "\(dir)/proj/src:/src", "-v", "\(dir)/sub:/ro/sub",
            "-v", "\(dir)/ro:/ro:ro",
        ]
    }
    static let nested = """
        cat /nest/in/f /nest/c /nest/new/deep/f /etc/resolv.conf /etc/hosts; cd /nest/in && cat ../c; cd /nest && cat in/f
        cd /nest/new/deep/../.. && pwd && ls; cd /src && cat s ../app/src/s && cd /app/src && ls ..; cat /ro/sub/f; cd /
        echo w > /nest/in/w; echo x > /etc/resolv.conf 2>/dev/null || echo ro
        rm /nest/c 2>&1 | grep -c busy; rmdir /nest/new/deep 2>&1 | grep -c busy; mv /nest/in /nest/out 2>&1 | grep -c busy
        touch /tmp/nest-t; mv /tmp/nest-t /nest/c 2>&1 | grep -c busy; rm /tmp/nest-t; rm /etc/resolv.conf 2>&1 | grep -c busy
        rmdir /src 2>&1 | grep -c busy; rmdir /app/src 2>&1 | grep -c 'not empty'; rmdir /ro/sub 2>&1 | grep -c Read-only
        cd /nest/in && rmdir "$PWD/." 2>&1 | grep -c Invalid; mv . x 2>&1 | grep -c busy; cd /; rmdir /nest/in/ 2>&1 | grep -c busy
        mv /nest/in /missing/x 2>&1 | grep -c 'No such'; mv /nest/in /nest/c/x 2>&1 | grep -c 'Not a directory'
        """
    static let nestedWant =
        "inner file deep nameserver 10.9.9.9 10.1.2.3 mine file inner /nest c in new src src src sub ro 1 1 1 1 1 1 1 1 1 1 1 1 1"
    static func nestedLeft(_ dir: String) -> Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: "\(dir)/c") && fm.fileExists(atPath: "\(dir)/inner/w") && fm.fileExists(atPath: "\(dir)/inner/f")
            && fm.fileExists(atPath: "\(dir)/outer/new/deep") && fm.fileExists(atPath: "\(dir)/outer/c") && fm.fileExists(atPath: "\(dir)/etc/resolv.conf")
            && fm.fileExists(atPath: "\(dir)/proj/src/s") && (try? String(contentsOfFile: "\(dir)/resolv", encoding: .utf8)) == "nameserver 10.9.9.9\n"
    }
    @Test func mountsInsideMounts() throws {
        let dir = try Self.nestedSources()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let r = try F.dockless(["/bin/sh", "-c", Self.nested], options: Self.nestedMounts(dir))
        #expect(F.words(r.stdout) == Self.nestedWant, "\(r.stdout) \(r.stderr.prefix(300))")
        #expect(Self.nestedLeft(dir))
        #expect(!FileManager.default.fileExists(atPath: "\(F.root)/nest/in") && !FileManager.default.fileExists(atPath: "\(F.root)/nest/new"))
        // a place missing in a read-only source: not made there, the container not started
        let ro = try F.dockless(["/bin/true"], options: ["-v", "\(dir)/ro:/ro2:ro", "-v", "\(dir)/sub:/ro2/missing"])
        #expect(ro.status != 0 && ro.stderr.contains("read-only") && !FileManager.default.fileExists(atPath: "\(dir)/ro/missing"), "\(ro.stderr.prefix(300))")
        // the same through a link (Alpine's /var/run is one to /run): parent first by the place it resolves to
        let link = try F.dockless(["/bin/true"], options: ["-v", "\(dir)/sub:/run/missing", "-v", "\(dir)/ro:/var/run:ro"])
        #expect(link.status != 0 && link.stderr.contains("read-only") && !FileManager.default.fileExists(atPath: "\(dir)/ro/missing"), "\(link.stderr.prefix(300))")
    }

    // a file mounted on /etc/hosts or /etc/resolv.conf where the image has a link there: at the link's target,
    // which the container reads through the link (not the engine's own file)
    @Test func mountedHostsThroughLink() throws {
        let dir = NSTemporaryDirectory() + "dockless-hostslink-\(getpid())"
        let clone = "\(F.data)/hostslink-\(UUID().uuidString.prefix(8))"
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: "\(dir)/net", withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(atPath: dir)
            try? FileManager.default.removeItem(atPath: clone)
        }
        try "10.1.2.3 mine\n".write(toFile: "\(dir)/hosts", atomically: false, encoding: .utf8)
        try "nameserver 10.9.9.9\n".write(toFile: "\(dir)/resolv", atomically: false, encoding: .utf8)
        try "10.89.0.5 engine\n".write(toFile: "\(dir)/net/hosts.x", atomically: false, encoding: .utf8)
        try F.check(F.run("/bin/cp", ["-c", "-R", "-p", F.root, clone]), "cloning the root")
        for (f, t) in [("hosts", "../run/hosts"), ("resolv.conf", "../run/resolv")] {
            try? FileManager.default.removeItem(atPath: "\(clone)/etc/\(f)")
            try FileManager.default.createSymbolicLink(atPath: "\(clone)/etc/\(f)", withDestinationPath: t)
        }
        let r = F.run(
            F.binary,
            [
                "run", "--net", "\(dir)/net", "--ip", "10.89.0.5", "--hosts", "hosts.x", "-v", "\(dir)/hosts:/etc/hosts", "-v", "\(dir)/resolv:/etc/resolv.conf",
                clone, "/bin/cat", "/etc/hosts", "/run/hosts", "/etc/resolv.conf",
            ])
        #expect(r.stdout == "10.1.2.3 mine\n10.1.2.3 mine\nnameserver 10.9.9.9\n", "\(r.stderr.prefix(300))")
    }

    // the Mac user's own files in a bind mount (:caller, the server's binds): owned by whoever asks, as Docker
    // Desktop's are to a devcontainer's vscode (uid 1000): a 0600 file read (config/master.key), a 0644 one
    // written (Gemfile.lock); root sees them as its own; a chown recorded, root's too, and then judged by
    @Test func callerOwnsMacFiles() throws {
        let dir = NSTemporaryDirectory() + "dockless-caller-\(getpid())"
        try? FileManager.default.removeItem(atPath: dir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        chmod(dir, 0o755)  // (whatever the umask)
        try "key\n".write(toFile: "\(dir)/secret", atomically: false, encoding: .utf8)
        chmod("\(dir)/secret", 0o600)
        try "lock\n".write(toFile: "\(dir)/lock", atomically: false, encoding: .utf8)
        chmod("\(dir)/lock", 0o644)
        try "ro\n".write(toFile: "\(dir)/ro", atomically: false, encoding: .utf8)
        chmod("\(dir)/ro", 0o400)  // (its owner may not write it: the owner attribute still recorded)
        let ids = ["--ids", "1000:1000:1000:1000:1000:1000"]
        let user = try F.dockless(
            ["/bin/sh", "-c", "stat -c '%u:%g %a' /w /w/secret /w/lock; cat /w/secret; echo new > /w/lock; mkdir /w/d && stat -c '%u:%g' /w/d"],
            options: ids + ["-v", "\(dir):/w:caller"])
        #expect(F.words(user.stdout) == "1000:1000 755 1000:1000 600 1000:1000 644 key 1000:1000", "\(user.stderr.prefix(300))")
        #expect(try String(contentsOfFile: "\(dir)/lock", encoding: .utf8) == "new\n")
        let root = try F.dockless(
            ["/bin/sh", "-c", "stat -c '%u:%g' /w/secret /w/d; chown 0:0 /w/secret /w/ro; stat -c '%u:%g' /w/secret; stat -c '%u:%g %a' /w/ro"],
            options: ["-v", "\(dir):/w:caller"])
        #expect(F.words(root.stdout) == "0:0 1000:1000 0:0 0:0 400", "\(root.stderr.prefix(300))")
        let after = try F.dockless(
            ["/bin/sh", "-c", "stat -c '%u:%g' /w/secret; cat /w/secret 2>/dev/null || echo refused; cat /w/ro 2>/dev/null || echo refused"],
            options: ids + ["-v", "\(dir):/w:caller"])
        #expect(F.words(after.stdout) == "0:0 refused refused", "\(after.stderr.prefix(300))")
        // without :caller (a build's mounts, dockless's own files): the Mac user's files root's, as before
        let plain = try F.dockless(["/bin/sh", "-c", "stat -c '%u:%g' /w/lock"], options: ids + ["-v", "\(dir):/w"])
        #expect(F.words(plain.stdout) == "0:0")
    }

    // a process whose first thread ended (pthread_exit) while another runs on, as Linux keeps it (Docker's, the
    // same): a zombie in its status, counted among its threads and in its task directory, capget of it still
    // answered; an exec from the other thread takes the pid as its tid
    @Test func anEndedFirstThread() throws {
        let r = try F.dockless(["/tmp/dockless-tests/leader"], timeout: 60)
        #expect(
            r.stdout
                == "State:\tZ (zombie)\nThreads:\t2\ntasks 2\nState:\tZ (zombie)\ncapget-leader 0 some=1\nafter exec tid==pid 1\nThreads:\t1\n")
    }

    // uids a thread's own (Docker's, the same): a raw setuid in one thread changes its own, the first thread's and
    // the process's status not; libc's setuid every thread's, another one alive meanwhile too
    @Test func uidsPerThread() throws {
        let r = try F.dockless(["/tmp/dockless-tests/threaduid"], timeout: 60)
        #expect(
            r.stdout
                == "raw setuid=0 thread-euid=1000\nfirst-thread euid=0\nprocess status Uid 0\t0\t0\t0\nchanger status Uid 1000\t1000\t1000\t1000\n"
                + "libc setuid=0 first-thread euid=1000 other Uid 1000\t1000\t1000\t1000\n")
    }

    // a process's /proc entries owned as Linux's task_dump_owner owns them (Docker's, the same): its directory by
    // its effective uid and gid (what ps shows as its user), its files too once an exec made it dumpable again,
    // root's after a setuid alone
    @Test func procEntriesOwnedByTheProcess() throws {
        let r = try F.dockless(["/tmp/dockless-tests/procowner"], timeout: 60)
        #expect(r.stdout == "setuid dir 1000:1000\nsetuid status 0:0\nexec'd dir 1000:1000\nexec'd status 1000:1000\nself dir 0:0\n")
    }

    // resource limits as Docker's (Docker 29 on Linux, the same, its default capabilities): the ones a container
    // starts with, /proc/self/limits; setrlimit's and prlimit64's checks; a fork's and an exec's; RLIMIT_NOFILE as
    // descriptors meet it; the mlock family against RLIMIT_MEMLOCK and VmLck, as root and as another uid; memory locked
    // as it is mapped (MCL_FUTURE, MAP_LOCKED) against it too: mmap, mremap, brk and shmat
    @Test func resourceLimitsAndLocking() throws {
        let r = try F.dockless(["/tmp/dockless-tests/rlimits"], options: ["--caps", "a80425fb"], timeout: 60)
        #expect(
            r.stdout
                == "cpu inf inf\nfsize inf inf\ndata inf inf\nstack 8388608 inf\ncore 0 0\nrss inf inf\nnproc inf inf\n"
                + "nofile 1024 524288\nmemlock 8388608 8388608\nas inf inf\nlocks inf inf\nsigpending - -\n"
                + "msgqueue 819200 819200\nnice 0 0\nrtprio 0 0\nrttime inf inf\nbad resource=-22\n"
                + "Limit                     Soft Limit           Hard Limit           Units     \n"
                + "Max stack size            8388608              unlimited            bytes     \n"
                + "Max open files            1024                 524288               files     \n"
                + "Max locked memory         8388608              8388608              bytes     \n"
                + "Max nice priority         0                    0                    \nnofile soft=4096 0 now 4096 524288\n"
                + "nofile cross=-22 over-nr-open=-1 inf=-1\nprlimit 0 old 4096 now 4000 negative=-3 bad=-22\nfork nofile 4000\n"
                + "after exec nofile 4000 524288\ndup2 3999=3999 4000=-9 F_DUPFD 4000=-22 3990=3990\nsoft 8: opened 5, then -24\n"
                + "hard down=0 up=-1 now 8 2048\n"
                + "root mlock=0 vmlck=64 again=0 vmlck=64 munlock=0 vmlck=0 mlock2=0 vmlck=4 bad=-22\n"
                + "root len0=0 nowhere=-12 munlock-nowhere=-12 16M=-12 mlockall-16M=-12 vmlck=0\n"
                + "root mlockall=0 all=1 future-1M=1024 fork=0 0=-22 onfault=-22 munlockall=0 vmlck=0\n"
                + "root future=0 unlocked-grown=0 mmap-4M=0 mmap-6M=-11 mremap-6M=0 mremap-12M=-11 brk-4M=0 brk-64k=1 shmat-4M=-11 munlockall=0 MAP_LOCKED-16M=-11 MAP_LOCKED-1M=0 vmlck=1024 mremap-part-locked=-14\n"
                + "user prlimit parent: as root=0 as 1000=-1; same=0 hard-down=0 hard-up=-1\n"
                + "user mlock=0 vmlck=64 again=0 vmlck=64 munlock=0 vmlck=0 mlock2=0 vmlck=4 bad=-22\n"
                + "user len0=0 nowhere=-12 munlock-nowhere=-12 16M=-12 mlockall-16M=-12 vmlck=0\n"
                + "user mlockall=0 all=1 future-1M=1024 fork=0 0=-22 onfault=-22 munlockall=0 vmlck=0\n"
                + "user future=0 unlocked-grown=0 mmap-4M=0 mmap-6M=-11 mremap-6M=0 mremap-12M=-11 brk-4M=0 brk-64k=1 shmat-4M=-11 munlockall=0 MAP_LOCKED-16M=-11 MAP_LOCKED-1M=0 vmlck=1024 mremap-part-locked=-14\n"
        )
    }

    // with CAP_SYS_RESOURCE and CAP_IPC_LOCK (--cap-add): a hard limit raised again, memory locked past
    // RLIMIT_MEMLOCK (root's; uid 1000's none, its capabilities gone with its setuid); --ulimit's over the defaults
    @Test func resourceLimitsWithCapabilitiesAndUlimits() throws {
        let r = try F.dockless(["/tmp/dockless-tests/rlimits"], options: ["--caps", "a90465fb"], timeout: 60)
        #expect(r.stdout.contains("hard down=0 up=0 now 8 4096\n"))
        #expect(r.stdout.contains("root len0=0 nowhere=-12 munlock-nowhere=-12 16M=0 mlockall-16M=0 "))
        #expect(r.stdout.contains("user len0=0 nowhere=-12 munlock-nowhere=-12 16M=-12 mlockall-16M=-12 vmlck=0\n"))
        #expect(
            r.stdout.contains(
                "root future=0 unlocked-grown=0 mmap-4M=0 mmap-6M=0 mremap-6M=0 mremap-12M=0 brk-4M=1 brk-64k=1 shmat-4M=0 munlockall=0 MAP_LOCKED-16M=0 MAP_LOCKED-1M=0 vmlck=1024 mremap-part-locked=-14\n"
            ))
        let u = try F.dockless(
            ["/tmp/dockless-tests/rlimits"], options: ["--caps", "a80425fb", "--ulimit", "nofile=2048:8192", "--ulimit", "memlock=-1:-1"], timeout: 60)
        #expect(u.stdout.contains("nofile 2048 8192\nmemlock inf inf\n"))
    }

    // record locks and flock between a container's processes (Guest/reclock.c; Guest/reclock.expected: Linux 6.8's
    // on arm64, the same for its x86-64 and i386 builds): conflicts and F_GETLK's pid, a close's and exit's
    // release, execve's keeping, split and merged ranges, OFD locks, F_SETLKW's wake, EINTR and SA_RESTART,
    // EDEADLK, flock apart from fcntl's locks. Each ISA, under Hypervisor.framework and the translator
    @Test(arguments: ["reclock", "reclock-amd64", "reclock-i386"]) func recordLocksAsLinux(program: String) throws {
        let want = try String(contentsOfFile: "\(F.repo)/Tests/IntegrationTests/Guest/reclock.expected", encoding: .utf8)
        for mode in Fixture.hypervisor ? ["0", "1"] : ["1"] {
            let r = try F.dockless(["/tmp/dockless-tests/\(program)"], timeout: 60, env: ["DOCKLESS_TRANSLATE": mode])
            #expect(r.status == 0 && r.stdout == want, "translate=\(mode): \(r.stdout) \(r.stderr)")
        }
    }

    // a container's record lock and flock on a bind mount's file, as another container and a Mac process see
    // them: a conflict each way (flock and fcntl's locks too, as macOS has it), a lock waited for until the
    // other container lets it go. The holder says when it has the lock (ready) and lets it go when told (go)
    @Test func recordLocksAcrossContainers() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("reclock-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        func appears(_ name: String) -> Bool {
            let end = Date().addingTimeInterval(30)
            while Date() < end {
                if FileManager.default.fileExists(atPath: "\(dir)/\(name)") { return true }
                Thread.sleep(forTimeInterval: 0.05)
            }
            return false
        }
        func container(_ script: String) throws -> Process {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: F.binary)
            p.arguments = ["run", "-v", "\(dir):/shared", F.root, "/bin/sh", "-c", script]
            p.standardOutput = Pipe()
            try p.run()
            return p
        }
        try F.ready.get()
        let hold = try container("flock -x /shared/f sh -c 'touch /shared/ready; until [ -e /shared/go ]; do sleep 0.05; done'")
        defer {
            FileManager.default.createFile(atPath: "\(dir)/go", contents: nil)
            hold.waitUntilExit()
        }
        #expect(appears("ready"))
        // the Mac's flock and fcntl lock on the file: both refused while the container holds its flock
        let fd = open("\(dir)/f", O_RDWR)
        defer { close(fd) }
        #expect(flock(fd, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK)
        var fl = Darwin.flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
        #expect(fcntl(fd, F_SETLK, &fl) == -1)
        // another container: refused at once, then had once the first lets it go
        let other = try container(
            "flock -n -x /shared/f true && echo got-it || echo locked-out; touch /shared/waiting; flock -x /shared/f echo waited")
        #expect(appears("waiting"))
        FileManager.default.createFile(atPath: "\(dir)/go", contents: nil)
        let out = (other.standardOutput as! Pipe).fileHandleForReading.readDataToEndOfFile()
        other.waitUntilExit()
        hold.waitUntilExit()
        #expect(String(decoding: out, as: UTF8.self) == "locked-out\nwaited\n")
        #expect(flock(fd, LOCK_EX | LOCK_NB) == 0)
        flock(fd, LOCK_UN)
    }

    // an O_PATH descriptor refuses every lock command (F_GETLK and unlocking too) and lets nothing go, as Linux's
    // check_fcntl_cmd; and an O_PATH open the descriptor limit refused leaves no mark on the file opened after it
    @Test(arguments: ["reclock", "reclock-amd64", "reclock-i386"]) func recordLocksThroughOPath(program: String) throws {
        let r = try F.dockless(["/tmp/dockless-tests/\(program)", "opath"], timeout: 30)
        #expect(r.stdout == "getlk EBADF unlock EBADF flock EBADF held 1\nrefused EMFILE flock ok lock ok\n", "\(r.stdout) \(r.stderr)")
    }

    // a container's fcntl lock stays the Mac's to see while the file is mapped, read through and unmapped (a
    // fault reads through a descriptor it closes, and closing one drops a process's own POSIX locks)
    @Test func recordLockOutlivesMappingsOfItsFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("maplock-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try Data(repeating: UInt8(ascii: "x"), count: 4096).write(to: URL(fileURLWithPath: "\(dir)/f"))
        try F.ready.get()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: F.binary)
        p.arguments = ["run", "-v", "\(dir):/shared", F.root, "/tmp/dockless-tests/reclock", "map", "/shared/f", "/shared/ready", "/shared/go"]
        try p.run()
        defer {
            FileManager.default.createFile(atPath: "\(dir)/go", contents: nil)
            p.waitUntilExit()
        }
        let end = Date().addingTimeInterval(30)
        while !FileManager.default.fileExists(atPath: "\(dir)/ready") && p.isRunning && Date() < end { Thread.sleep(forTimeInterval: 0.05) }
        #expect(FileManager.default.fileExists(atPath: "\(dir)/ready"))
        let fd = open("\(dir)/f", O_RDWR)
        defer { close(fd) }
        var fl = Darwin.flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
        #expect(fcntl(fd, F_SETLK, &fl) == -1)
        FileManager.default.createFile(atPath: "\(dir)/go", contents: nil)
        p.waitUntilExit()
        #expect(p.terminationStatus == 0)
    }

    @Test func restartOnlyWhatLinuxRestarts() throws {
        let r = try F.dockless(["/tmp/dockless-tests/eintr"], timeout: 30)
        #expect(
            r.stdout
                == "ppoll-none EINTR\nppoll-pipe EINTR\npselect6 EINTR\nepoll_pwait EINTR\nnanosleep EINTR\nrt_sigsuspend EINTR\nfutex-timeout EINTR\n"
                + "ready 1 1\nleft ppoll -1 1 pselect6 -1 1 timed-out 0 1\nread-only 1 1 huge 1 1\nbad-timeout -1 1 -1 1\nread 1 z 1\n")
    }

    // ptrace: every kind of stop, what is read at it, the errors, the ends (Guest/ptrace.c)
    @Test(arguments: ["ptrace", "ptrace-amd64", "ptrace-i386"]) func ptraceAsLinux(_ guest: String) throws {
        let want = """
            signals 63 63 x7
            swapped s12 s15 k15
            fault s11 11 1 16 k11
            calls s19 ok entry s133 80 1 1 args -1 77 123 regs 1 exit 33 2 -22 1 end x3
            events ok last x5 fork 1 vfork 1 clone 1 exec 2 vdone 1 exit 4 first-stops 3 ends 4 named 3 codes 1 1
            exec s5 x5
            attached ok s19 1234567 bad EIO state t by 1 again EPERM cont ok running ESRCH s28 detach ok by 0 x5
            seized ok none 0 interrupt s5.128 listen ok s19 s19.128 si 19 8013 ok none 0 busy ESRCH s5.128 s18 s10 x6
            stopped s19 ok at once EINVAL s19 s19 then T x8
            others ok waits x12 early 0 then x12
            orphaned x0 x13
            exitkill x0 k9
            errors none ESRCH self EPERM untraced ESRCH seize-options EIO seize-addr EIO options EINVAL signal EIO request EIO interrupt EIO listen EIO regset EINVAL EINVAL kill ok k9
            traceme ok twice EPERM
            user EPERM

            """
        for mode in !Fixture.hypervisor ? ["1"] : guest == "ptrace" ? ["0", "1"] : ["0"] {
            let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60, env: ["DOCKLESS_TRANSLATE": mode])
            #expect(r.status == 0 && r.stdout == want, "translate=\(mode): \(r.stdout) \(r.stderr)")
        }
    }

    // what a tracer writes: memory, code, registers, a call's number, arguments and result, also at a seccomp filter's
    // RET_TRACE; a function run in a tracee that waits in a call; arm64's single step (Guest/ptraceset.c)
    @Test(arguments: ["ptraceset", "ptraceset-amd64", "ptraceset-i386"]) func ptraceWrites(_ guest: String) throws {
        let arm = guest == "ptraceset"
        let want = """
            memory s19 ok ok ok bad EIO break s5 1 x7 own 1 2
            calls x63
            filtered s5.7 s5.7 s5.7 s5.7 x15
            inferior s19 s5 42 ok waits 0 x5
            vectors ok EFAULT x21
            errors mode refused user EIO part ok odd EINVAL none EINVAL fault EFAULT x9
            auxv 1 1 1 mem 1 77 ENOENT
            step s5 \(arm ? "29 traced 28 call 1 x0 103" : "43 traced 42 call 1 x0 10") s10 s5 handler 1 5 s5 1 x14

            """
        for mode in Fixture.hypervisor ? ["0", "1"] : ["1"] {
            let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60, env: ["DOCKLESS_TRANSLATE": mode])
            #expect(r.status == 0 && r.stdout == want, "translate=\(mode): \(r.stdout) \(r.stderr)")
        }
    }

    // the debug registers: watchpoints before (arm64) or after (x86) an access, one thread's breakpoints
    @Test(arguments: ["ptracedebug", "ptracedebug-amd64", "ptracedebug-i386"]) func ptraceDebugRegisters(_ guest: String) throws {
        let arm = guest == "ptracedebug"
        let i386 = guest == "ptracedebug-i386"
        let refused =
            arm
            ? "info 6 4 size 264 kernel EINVAL none EINVAL holes EINVAL many ENOSPC back 1000 115"
            : "six ffff0ff0 odd EINVAL dr0 ok ok 2 dr4 EIO io EINVAL 0 long EINVAL kernel \(i386 ? "-" : "EINVAL") at 2"
        let hits =
            arm
            ? "ok ok watch 1 3 4 6 7 8 9 10 12 13 14"
            : i386
                ? "ok ok ok watch 1 3 4(4) 6 7 8 9(2) 10(2) 12(2) 13 14(4)"
                : "ok ok watch 1 3 4 6 7 8 9(2) 10(2) 12(2) 13 14"
        let more = arm ? "" : "copy 2 wrong 0 x5 segment 4 4 128 at 0 2 step 1 4000 2 step 2 4001 2\nmoved 8 at 8 x8\n"
        let want = "\(refused)\nset \(hits) x3\nset ok break at at at x6\nexec x4\n\(more)"
        for mode in Fixture.hypervisor ? ["0", "1"] : ["1"] {
            let r = try F.dockless(["/tmp/dockless-tests/\(guest)"], timeout: 60, env: ["DOCKLESS_TRANSLATE": mode])
            #expect(r.status == 0 && r.stdout == want, "translate=\(mode): \(r.stdout) \(r.stderr)")
        }
    }
}
