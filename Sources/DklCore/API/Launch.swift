// Running an API container: the engine (`dockless run [options] ROOTFS ARGV`) as a child of the server,
// its own session, its output read here into the container's log and to whoever is attached, its end
// waited for here (and the restart policy applied). An exec (a health check's probe too) is a process the
// container's engine makes: its client (`dockless run --exec`) runs here in an engine's place.
import Darwin
import DocklessKit
import Foundation

extension API {
    struct Launch {
        var args: [String] = []  // after "run"
        var env: [String] = []
        var cwd = "/"
        var gpuDirectory: String?
    }

    // Granting the whole card includes microphone access. Never silently widen
    // a request for just one node or a restricted device mapping.
    static func soundRequested(_ hc: [String: Any]) throws -> Bool {
        var sound = false
        for device in hc["Devices"] as? [[String: Any]] ?? [] {
            guard let path = device["PathOnHost"] as? String else { continue }
            if path.hasPrefix("/dev/snd/") {
                throw APIError(500, "error gathering device information while adding custom device \"\(path)\": no such file or directory")
            }
            guard path == "/dev/snd" else { continue }
            let target = device["PathInContainer"] as? String ?? ""
            let permissions = device["CgroupPermissions"] as? String ?? ""
            guard target.isEmpty || target == path, permissions.isEmpty || Set(permissions) == Set("rwm") || Set(permissions) == Set("rw") else {
                throw APIError(400, "dockless supports /dev/snd only at /dev/snd with read and write access")
            }
            sound = true
        }
        return sound
    }

    // lock held: the engine's arguments for c's main process, or for an exec in it
    static func launch(_ c: Ctr, exec e: Exec? = nil) throws -> Launch {
        if c.windows { return try windowsLaunch(c, exec: e) }
        var l = Launch()
        Store.devModesOnce(c.rootfs)
        let user = e?.user ?? (c.config["User"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        var uid = 0
        var gid = 0
        let accounts = Run.Accounts(c.rootfs, lower: c.lower)
        var home = "/root"
        if let u = user {
            let r = try accounts.lookupUser(u)
            (uid, gid) = (r.uid, r.gid)
            if let h = r.home { home = h }
        }
        l.env = c.config["Env"] as? [String] ?? []
        for kv in e?.env ?? [] {
            let k = kv.split(separator: "=", maxSplits: 1).first.map { $0 + "=" } ?? kv
            l.env.removeAll { $0.hasPrefix(k) }
            l.env.append(kv)
        }
        if !l.env.contains(where: { $0.hasPrefix("HOME=") }) { l.env.append("HOME=\(home)") }
        if (e?.tty ?? c.tty) && !l.env.contains(where: { $0.hasPrefix("TERM=") }) { l.env.append("TERM=xterm") }
        if !l.env.contains(where: { $0.hasPrefix("HOSTNAME=") }) { l.env.append("HOSTNAME=\(c.config["Hostname"] as? String ?? c.short)") }
        let directory = try Run.workdir(c.rootfs, e?.workdir ?? (c.config["WorkingDir"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "/", lower: c.lower)

        // (as Docker resolves them for a container's processes, root's too: HostConfig.GroupAdd added)
        let groups = try accounts.userGroups(user ?? "root", gid: gid, extra: c.hostConfig["GroupAdd"] as? [String] ?? [])
        let identity = Engine.identityArguments(ids: (uid, gid), groups: groups)
        // its bounding set, as Docker's: HostConfig.CapAdd, CapDrop and Privileged (an exec's too)
        let caps = try Run.capabilities(
            add: c.hostConfig["CapAdd"] as? [String] ?? [], drop: c.hostConfig["CapDrop"] as? [String] ?? [],
            privileged: c.hostConfig["Privileged"] as? Bool ?? false)
        l.cwd = directory.host
        var a = directory.arguments
        if e?.tty ?? c.tty { a.append("-t") }
        // an exec: a process the container's engine makes (vm/exec.c), as the container's like the rest; its client
        // needs only what is its own (the container's mounts, network, limits and the rest are the engine's). A
        // health check's probe (an Exec of no id, made with the run it is for) too. Not an engine that makes none:
        // one an older dockless started, still running after the server's upgrade (restarted, it does)
        if let e = e {
            let running = (try? Data(contentsOf: URL(fileURLWithPath: c.specPath))).flatMap { try? JSONDecoder().decode(MonitorSpec.self, from: $0) }
            let options = running?.args.prefix { $0 != c.rootfs }  // (the engine's: the guest's command comes after the root)
            guard e.id.isEmpty || options?.contains("--accept-execs") == true else {
                throw APIError(409, "Container \(c.id) was started by an older dockless, which does not run execs in its container: restart it to exec in it")
            }
            l.args = a + ["--exec"] + identity + [c.rootfs] + e.cmd
            return l
        }
        l.gpuDirectory = try gpuDirectory(c.hostConfig)
        a.append("--accept-execs")
        if try soundRequested(c.hostConfig) {
            a += ["--device", "/dev/snd"]
        }
        a += ["--path-cache", "1"] + identity
        a += [
            "--caps", String(caps, radix: 16),
            "--net", netDir, "--ip", c.ip, "--hosts", "hosts.\(c.short)", "--hostname", c.config["Hostname"] as? String ?? c.short,
        ]
        a += ["--unsupported", Unsupported.file(c.cdir)]  // what it lacks, the container's and its execs' together
        a += ["--net-counts", netCounts(c)]
        a += try ulimits(c.hostConfig)  // (its execs' too, as runc gives an exec the container's)
        if keptIn(c) { a.append("--no-outbound") }
        if egress(c) != nil { a += ["--egress", egressFile(c), "--egress-log", Egress.log(c.cdir)] }
        for p in portsToPublish(c) where p.proto == "tcp" { a += ["-p", "\(p.guest):\(p.host)" + (p.any ? ":any" : "")] }
        for m in try mounts(c) { a += ["-v", m] }
        // HostConfig.Init (--init): the container's first process docker-init (tini), read-only at /sbin/docker-init as
        // Docker puts it there (its execs see it too), the command its child (not an exec's: Docker's runs beside it, as
        // here). A mount of the container's own there is the one seen, as on Docker.
        let initGiven = c.hostConfig["Init"] as? Bool == true
        if initGiven {
            guard let x = Store.initBinary else { throw APIError(500, Store.noInit) }
            a += ["-v", "\(x):/sbin/docker-init:ro"]
        }
        if let lw = c.lower { a += ["--lower", lw] }
        // its seccomp profile (--security-opt seccomp=FILE), as one BPF program on its first process, and on an
        // exec's, as runc's on each (none by default: dockless puts on no profile of its own, unlike Docker)
        if let json = seccompJSON(c.hostConfig) {
            let bpf = try seccompProgram(json, c.hostConfig)
            let path = "\(c.cdir)/seccomp.bpf"
            try bpf.write(to: URL(fileURLWithPath: path), options: .atomic)
            a += ["--seccomp", path]
        }
        a.append(c.rootfs)
        let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
        guard !argv.isEmpty else { throw APIError(400, "no command specified") }
        l.args = a + (initGiven ? ["/sbin/docker-init", "--"] : []) + argv
        return l
    }

    // HostConfig.SecurityOpt's seccomp profile, the JSON the Docker CLI read from FILE (seccomp=FILE, or the older
    // seccomp:FILE); nil for none, unconfined, or builtin (Docker's default profile, which dockless does not put on)
    static func seccompJSON(_ hc: [String: Any]) -> String? {
        for o in hc["SecurityOpt"] as? [String] ?? [] where o.hasPrefix("seccomp=") || o.hasPrefix("seccomp:") {
            let v = String(o.dropFirst(8))
            return v == "unconfined" || v == "builtin" ? nil : v
        }
        return nil
    }
    // HostConfig.Ulimits (--ulimit, compose's ulimits) as the engine's --ulimit NAME=SOFT:HARD, over the limits a
    // container starts with (vm/limits.c): -1 unlimited. A name there is none of, or a soft one above its hard
    // one, refused as the docker CLI refuses it (the daemon's runc fails the start for either)
    static let ulimitNames: Set<String> = [
        "core", "cpu", "data", "fsize", "locks", "memlock", "msgqueue", "nice", "nofile", "nproc", "rss", "rtprio", "rttime", "sigpending", "stack",
    ]
    static func ulimits(_ hc: [String: Any]) throws -> [String] {
        var out: [String] = []
        for u in hc["Ulimits"] as? [[String: Any]] ?? [] {
            let name = u["Name"] as? String ?? ""
            let soft = (u["Soft"] as? NSNumber)?.int64Value ?? 0
            let hard = (u["Hard"] as? NSNumber)?.int64Value ?? 0
            guard ulimitNames.contains(name) else { throw APIError(400, "invalid ulimit type: \(name)") }
            guard (soft < 0 ? UInt64.max : UInt64(soft)) <= (hard < 0 ? UInt64.max : UInt64(hard)) else {
                throw APIError(400, "ulimit soft limit must be less than or equal to hard limit: \(soft) > \(hard)")
            }
            out += ["--ulimit", "\(name)=\(max(soft, -1)):\(max(hard, -1))"]
        }
        return out
    }
    // that profile as a BPF program (APIError 400 for one Docker refuses too)
    static func seccompProgram(_ json: String, _ hc: [String: Any]) throws -> Data {
        do { return try SeccompProfile.compile(Data(json.utf8), caps: capabilities(hc)) } catch let e as SeccompProfile.Failure { throw APIError(400, e.description) }
    }
    // the container's capabilities ("CAP_*"), as a seccomp profile's includes and excludes test them: its bounding
    // set (HostConfig.CapAdd, CapDrop and Privileged, as the engine is given it), whoever its user is (as Docker's)
    static func capabilities(_ hc: [String: Any]) -> Set<String> {
        // (a name Docker knows not: none, the container refused for it anyway, as create refuses it)
        let caps =
            (try? Run.capabilities(
                add: hc["CapAdd"] as? [String] ?? [], drop: hc["CapDrop"] as? [String] ?? [], privileged: hc["Privileged"] as? Bool ?? false)) ?? 0
        return Set(Run.capNames.indices.filter { caps >> UInt64($0) & 1 == 1 }.map { "CAP_" + Run.capNames[$0] })
    }

    static func dim(_ n: Int) -> UInt16 { UInt16(clamping: max(1, n)) }

    // the engine with l, in a session of its own; its stdio a terminal (tty) or pipes, stdin a pipe
    // only when it is to be given input (DocklessKit's Engine.spawn)
    static func spawn(_ l: Launch, tty: Bool, stdin: Bool, size: (Int, Int)? = nil, control: Bool = false) throws -> Engine.Process {
        do {
            return try Engine.spawn(
                l.args, environment: l.env, directory: l.cwd, tty: tty, stdin: stdin, size: size.map { (rows: $0.0, columns: $0.1) },
                control: control, executable: Run.selfPath, gpuDirectory: l.gpuDirectory)
        } catch let e as DocklessError {
            throw APIError(500, e.message)
        }
    }
}
