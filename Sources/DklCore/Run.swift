// Running the engine: this program again, as `dockless run [options] ROOTFS PATH ARGS` (libdockless's
// dkl_main), spawned rather than forked (a pull leaves URLSession's threads behind, and a fork must
// not inherit their locks); and what a container's start needs from its root (its user, its working
// directory, its volumes).
import Darwin
import Foundation

public enum Run {
    // posix_spawn file actions handing env to the child as fd 3 (the read end of a pipe); returns the
    // write end, for the parent to fill once the child runs
    static func envPipe(_ env: [String], _ fa: inout posix_spawn_file_actions_t?) throws -> Int32? {
        if env.isEmpty { return nil }
        var p: [Int32] = [0, 0]
        guard pipe(&p) == 0 else { throw Failure("pipe: \(String(cString: strerror(errno)))") }
        _ = fcntl(p[1], F_SETFD, FD_CLOEXEC)
        // the read end above 3 first: were it 3 already, the dup2 would do nothing and the close undo it
        let r = fcntl(p[0], F_DUPFD_CLOEXEC, 10)
        close(p[0])
        guard r >= 0 else {
            close(p[1])
            throw Failure("dup: \(String(cString: strerror(errno)))")
        }
        posix_spawn_file_actions_adddup2(&fa, r, 3)
        envReadEnds.append(r)
        return p[1]
    }
    nonisolated(unsafe) static var envReadEnds: [Int32] = []
    static func envSend(_ env: [String], to w: Int32?) {
        guard let w else { return }
        for r in envReadEnds { close(r) }
        envReadEnds.removeAll()
        let data = Data(env.joined(separator: "\0").utf8)
        data.withUnsafeBytes { b in
            var off = 0
            while off < b.count {
                let n = write(w, b.baseAddress! + off, b.count - off)
                if n <= 0 { break }
                off += n
            }
        }
        close(w)
    }

    // a file of the container's root, as text: rootfs's, or (with lower, an image of layers) theirs together
    static func rootFile(_ rootfs: String, lower: String?, _ path: String) -> String {
        guard let lower else { return (try? String(contentsOfFile: "\(rootfs)\(path)", encoding: .utf8)) ?? "" }
        return Layers.read(lower: lower, upper: rootfs, path)
    }
    // "name", "uid", "name:group" or "uid:gid" against the container's /etc/passwd and /etc/group. A name neither
    // has is an error, as runc's (never root in its place); a uid it has not, that uid with gid 0
    static func lookupUser(_ rootfs: String, _ spec: String, lower: String? = nil) throws -> (uid: Int, gid: Int, home: String?) {
        let parts = spec.split(separator: ":", maxSplits: 1).map(String.init)
        let user = parts.first ?? ""
        let group = parts.count > 1 ? parts[1] : ""
        var uid = 0
        var gid = 0
        var home: String?
        var found = false
        let n = Int(user)  // (a number is a uid, matched by uid only; a name by name, as Docker's runc reads them)
        for line in rootFile(rootfs, lower: lower, "/etc/passwd").split(separator: "\n") {
            let f = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard f.count > 2 else { continue }
            if n.map({ Int(f[2]) == $0 }) ?? (f[0] == user) {
                uid = Int(f[2]) ?? 0
                gid = f.count > 3 ? Int(f[3]) ?? 0 : 0
                if f.count > 5 { home = f[5] }
                found = true
                break
            }
        }
        if !found, let n { uid = n }
        if !found && n == nil { throw Failure("unable to find user \(user): no matching entries in passwd file") }
        if !group.isEmpty {
            if let n = Int(group) {
                gid = n
            } else {
                var had = false
                for line in rootFile(rootfs, lower: lower, "/etc/group").split(separator: "\n") {
                    let f = line.split(separator: ":", omittingEmptySubsequences: false)
                    if f.count > 2 && f[0] == group {
                        gid = Int(f[2]) ?? 0
                        had = true
                        break
                    }
                }
                if !had { throw Failure("unable to find group \(group): no matching entries in group file") }
            }
        }
        return (uid, gid, home)
    }
    // Linux's capabilities by number (CAP_CHOWN is 0), as Docker names them for --cap-add and --cap-drop
    static let capNames = [
        "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE",
        "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT",
        "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE",
        "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ",
        "PERFMON", "BPF", "CHECKPOINT_RESTORE",
    ]
    static let capAll: UInt64 = (1 << 41) - 1
    // Docker's default 14: CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID, SETPCAP, NET_BIND_SERVICE,
    // NET_RAW, SYS_CHROOT, MKNOD, AUDIT_WRITE, SETFCAP
    static let capDefault: UInt64 = 0xa804_25fb
    // the bounding set Docker gives a container: every one with --privileged; else, as moby's TweakCapabilities,
    // all but those dropped when ALL is added (every one when ALL is dropped too); otherwise the default (none
    // when ALL is dropped) without those dropped, and those added, an add winning over a drop (a name with or
    // without CAP_, any case)
    static func capabilities(add: [String], drop: [String], privileged: Bool) throws -> UInt64 {
        // (a name none is: Docker's error, as it refuses one)
        func bits(_ names: [String], _ what: String) throws -> UInt64 {
            try names.reduce(0) { m, n in
                var u = n.uppercased()
                if u.hasPrefix("CAP_") { u.removeFirst(4) }
                if u == "ALL" { return m }
                guard let k = capNames.firstIndex(of: u) else { throw Failure("invalid \(what): unknown capability: \"CAP_\(u)\"") }
                return m | UInt64(1) << UInt64(k)
            }
        }
        let addBits = try bits(add, "CapAdd")
        let dropBits = try bits(drop, "CapDrop")
        if privileged { return capAll }
        func all(_ names: [String]) -> Bool { names.contains { $0.uppercased() == "ALL" || $0.uppercased() == "CAP_ALL" } }
        if all(add) { return all(drop) ? capAll : capAll & ~dropBits }
        return (all(drop) ? 0 : capDefault & ~dropBits) | addBits
    }

    // The supplementary groups Docker gives a process run as spec (lookupUser's) whose gid is gid: that gid;
    // unless spec names a group, each group of /etc/group that lists the user's name (from /etc/passwd); then
    // extra's (--group-add: a gid, or a group's name; one none has an error, as runc's). The engine sorts them, as
    // Linux's setgroups does. (A number is a uid, its passwd line found by uid, as lookupUser's.)
    static func userGroups(_ rootfs: String, _ spec: String, gid: Int, extra: [String] = [], lower: String? = nil) throws -> [Int] {
        let parts = spec.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        var name: String?
        let n = Int(parts[0])
        for line in rootFile(rootfs, lower: lower, "/etc/passwd").split(separator: "\n") {
            let f = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            if f.count > 2 && (n.map { Int(f[2]) == $0 } ?? (f[0] == parts[0])) {
                name = f[0]
                break
            }
        }
        var out = [gid]
        let groups = rootFile(rootfs, lower: lower, "/etc/group").split(separator: "\n").map {
            $0.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        }
        if parts.count == 1, let name {
            for f in groups where f.count > 3 && f[3].split(separator: ",").contains(Substring(name)) { out.append(Int(f[2]) ?? 0) }
        }
        for g in extra {
            if let n = Int(g) {
                out.append(n)
            } else if let f = groups.first(where: { $0.count > 2 && $0[0] == g }) {
                out.append(Int(f[2]) ?? 0)
            } else {
                throw Failure("unable to find group \(g): no matching entries in group file")
            }
        }
        return out
    }

    // Every process of a container is a dockless process whose arguments name the container's root: when the
    // main process ends, the rest (daemons that detached from it, say) are stopped, as Docker does.
    static func argsMention(_ pid: pid_t, _ needle: String) -> Bool {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 1 << 16
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return false }
        let n = Array(needle.utf8)
        guard size >= n.count + 4 else { return false }
        for k in 4...(size - n.count) where buf[k] == n[0] && Array(buf[k..<(k + n.count)]) == n { return true }
        return false
    }
    static func stopContainerProcesses(_ rootfs: String) {
        for round in 0..<3 {
            var pids = [pid_t](repeating: 0, count: 8192)
            let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
            var left = 0
            for pid in pids.prefix(max(0, n)) where pid > 1 && pid != getpid() {
                var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
                guard proc_pidpath(pid, &path, UInt32(path.count)) > 0 else { continue }
                guard (String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) as NSString).lastPathComponent == "dockless", argsMention(pid, rootfs)
                else { continue }
                kill(pid, round > 0 ? SIGKILL : SIGTERM)
                left += 1
            }
            if left == 0 { return }
            usleep(round > 0 ? 100_000 : 500_000)
        }
    }

    // this program, which is also the engine; unit tests stand a script in for it
    nonisolated(unsafe) static var selfOverride: String?
    static var selfPath: String {
        if let o = selfOverride { return o }
        var buf = [CChar](repeating: 0, count: 4096)
        var size = UInt32(buf.count)
        if _NSGetExecutablePath(&buf, &size) == 0, let r = realpath(buf, nil) {
            defer { free(r) }
            return String(cString: r)
        }
        return CommandLine.arguments[0]
    }

    // this program with args, in dir; its exit status the way a shell reports it
    // this program with args, in dir; env goes as `--env-fd 3` (the option is put first), never on the
    // command line, where every process listing would show the values for the container's whole life
    // stdin: false gives the child /dev/null; tty: the terminal is the child's (its settings put back after)
    static func spawnSelf(_ args: [String], env: [String] = [], in dir: String?, ignoreSignals: Bool = false, stdin: Bool = true, tty: Bool = false) throws -> Int32 {
        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        if let dir { posix_spawn_file_actions_addchdir(&fa, dir) }
        if !stdin { posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0) }
        var saved = termios()
        let restore = tty && tcgetattr(0, &saved) == 0
        defer { if restore { tcsetattr(0, TCSANOW, &saved) } }  // whatever the container left it in, even if dockless was killed
        let w = try envPipe(env, &fa)
        var full = args
        if w != nil, let cmd = full.first { full = [cmd, "--env-fd", "3"] + full.dropFirst() }
        let path = selfPath
        let argv = ([path] + full).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var pid: pid_t = 0
        let r = posix_spawn(&pid, path, &fa, nil, argv, environ)
        if r != 0 {
            if let w {
                close(w)
                for e in envReadEnds { close(e) }
                envReadEnds.removeAll()
            }
            throw Failure("cannot start dockless: \(String(cString: strerror(r)))")
        }
        envSend(env, to: w)
        if ignoreSignals {  // the container's main process: signals for dockless go to it, and its end ends the container
            signal(SIGINT, SIG_IGN)
            signal(SIGTERM, SIG_IGN)
            signal(SIGQUIT, SIG_IGN)
            if tty { signal(SIGTSTP, SIG_IGN) }  // ^Z is for the container's foreground job
        }
        var st: Int32 = 0
        while waitpid(pid, &st, 0) < 0 && errno == EINTR {}
        return (st & 0x7f) == 0 ? (st >> 8) & 0xff : 128 + (st & 0x7f)
    }

    // the working directory, inside the container: made component by component, refusing ".." and any
    // symlink on the way, so an image cannot have it created outside the root; its host path
    static func workdir(_ rootfs: String, _ wd: String, lower: String? = nil) throws -> String {
        if let lower {  // over an image of layers: its directories on the way copied up (sys/index.c)
            if wd.split(separator: "/").contains("..") { throw Failure("working directory \(wd) leaves the container") }
            guard let h = Layers.up(lower: lower, upper: rootfs, wd.hasPrefix("/") ? wd : "/" + wd, mkdirs: true) else {
                throw Failure("working directory \(wd) is not a plain directory")
            }
            return h
        }
        var hostwd = rootfs
        for comp in wd.split(separator: "/") where comp != "." {
            if comp == ".." { throw Failure("working directory \(wd) leaves the container") }
            hostwd += "/" + comp
            var st = stat()
            if lstat(hostwd, &st) != 0 {
                mkdir(hostwd, 0o755)
            } else if (st.st_mode & S_IFMT) != S_IFDIR {
                throw Failure("working directory \(wd) is not a plain directory")
            }
        }
        return hostwd
    }

    // a -v source: a path (relative to startwd, or ~), or a named volume under ~/.dockless/volumes that
    // starts as a copy of what the image has at guest
    static func volumeSource(_ src: String, guest: String, rootfs: String, startwd: String, lower: String? = nil) throws -> String {
        if src.hasPrefix("/") || src.hasPrefix(".") || src.hasPrefix("~") {
            return src.hasPrefix("~") ? NSHomeDirectory() + src.dropFirst() : src.hasPrefix(".") ? "\(startwd)/\(src)" : src
        }
        guard !src.contains("/"), !src.isEmpty else { throw Failure("a volume name is one path component") }
        Store.mkdirs("\(Store.home)/volumes")
        let host = "\(Store.home)/volumes/\(src)"
        if mkdir(host, 0o755) == 0 {  // new: what the image has there
            if let lower {  // (an image of layers: the container's tree there, both layers, written out)
                Layers.export(lower: lower, upper: rootfs, guest, to: host)
            } else {
                var ls = stat()
                if let from = Store.beneath(rootfs, String(guest.drop(while: { $0 == "/" }))), lstat(from, &ls) == 0, (ls.st_mode & S_IFMT) == S_IFDIR {  // not a link to one
                    Store.run("/bin/cp", ["-c", "-R", "-p", "\(from)/.", "\(host)/"], quiet: true)
                }
            }
        }
        return host
    }
}
