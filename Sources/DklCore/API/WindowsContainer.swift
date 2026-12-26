// A Windows container (windows/amd64): its C: drive its image's chain with a name store of its own over it, as a
// Linux container's root (WindowsImage), its processes x64 Windows user mode on the NT engine (`dockless run
// --windows`, Sources/CDockless/nt), which finds the program on PATH as CreateProcess does. The rest is
// a Linux container's: the monitor, the log, wait, attach, stop, rm, exec (a process its engine makes:
// nt/exec.c). What a Windows container does not have yet (docker cp, tmpfs) is refused rather than half done. Its network is a
// Linux container's (address, hosts file, published TCP ports, --no-outbound). Its bind mounts and volumes (-v HOST:C:\DIR) go on
// C: as a Linux container's on its root, at the overlay's path of DIR, lowercased as Windows Server makes it.
import Darwin
import Foundation

extension Ctr {
    var windows: Bool { hostConfig["DklOS"] as? String == "windows" }
}

extension API {
    // what a Windows container's HostConfig asks for that it does not have yet: refused at the create
    static func windowsRefusals(_ hc: [String: Any]) throws {
        func given(_ key: String) -> Bool {
            !((hc[key] as? [Any])?.isEmpty ?? true) || !((hc[key] as? [String: Any])?.isEmpty ?? true)
        }
        for key in ["Tmpfs", "VolumesFrom"] where given(key) {
            throw APIError(400, "a Windows container has no \(key == "Tmpfs" ? "tmpfs" : "--volumes-from") yet")
        }
        for m in ContainerMount.parse(hc) {
            if case .tmpfs = m.source { throw APIError(400, "a Windows container has no tmpfs yet") }
            _ = try windowsGuest(m.target)
        }
        if given("Devices") || given("DeviceRequests") { throw APIError(400, "a Windows container has no devices") }
    }

    // lock held: the networks a Windows container is to be on. One that lists what it allows outside is refused, as the
    // engine has no helper for Windows programs yet and would let nothing out
    static func windowsNetworks(_ names: some Sequence<String>) throws {
        for n in names where network(n)?.options[Egress.option] != nil {
            throw APIError(400, "a Windows container cannot be on network \(n) yet: it has a list of allowed hosts (\(Egress.option))")
        }
    }

    // a mount's destination in a Windows container (C:\DIR, c:/dir) as the engine's overlay has it (/dir): on C:,
    // not C:\ itself, lowercased as Windows Server makes a destination
    static func windowsGuest(_ target: String) throws -> String {
        var t = target.replacingOccurrences(of: "\\", with: "/")
        if t.count >= 2, t.first?.lowercased() == "c", t.dropFirst().first == ":" {
            t.removeFirst(2)
        } else if !t.hasPrefix("/") {
            throw APIError(400, "invalid mount path: '\(target)' (a Windows container's mounts are on C:)")
        }
        let parts = t.split(separator: "/").map(String.init)
        guard !parts.isEmpty else { throw APIError(400, "invalid mount path: '\(target)' (C:\\ itself cannot be mounted on)") }
        guard !parts.contains(".."), !parts.contains(".") else { throw APIError(400, "invalid mount path: '\(target)'") }
        return "/" + parts.joined(separator: "/").lowercased()
    }

    // lock held: c's root, a name store over its image's chain
    static func createWindowsRoot(_ image: String, record: [String: Any], _ c: Ctr) throws {
        try WindowsImage.createContainer(image, record: record, id: c.short)
    }

    // the engine's arguments for c's process: `--lower CHAIN --accept-execs --windows C_DIR --cwd DIR [--user NAME] PROGRAM ARGS`;
    // an exec's, its client's: `--workdir DIR --env-as-given [--user NAME] --exec C_DIR ARGV` (the container's environment with the
    // exec's over it, as Docker gives an exec; Windows' own, a logon's, under them both, in the engine)
    static func windowsLaunch(_ c: Ctr, exec e: Exec?) throws -> Launch {
        var l = Launch()
        l.cwd = c.rootfs
        let hostname = c.config["Hostname"] as? String ?? c.short
        l.env = c.config["Env"] as? [String] ?? []
        func has(_ name: String) -> Bool { l.env.contains { $0.uppercased().hasPrefix(name.uppercased() + "=") } }
        for kv in e?.env ?? [] {  // (Windows' names any case)
            let k = (kv.split(separator: "=", maxSplits: 1).first.map(String.init) ?? kv).uppercased() + "="
            l.env.removeAll { $0.uppercased().hasPrefix(k) }
            l.env.append(kv)
        }
        if !has("COMPUTERNAME") { l.env.append("COMPUTERNAME=\(hostname.uppercased())") }
        // its user's name, the engine's to look up (nt/load.c); without one, ContainerAdministrator
        let user = (e?.user ?? c.config["User"] as? String).flatMap { $0.isEmpty ? nil : ["--user", $0] } ?? []
        let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
        guard let first = argv.first else { throw APIError(400, "no command specified") }
        let wd = (c.config["WorkingDir"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "C:\\"
        if let e = e {  // (an engine an older dockless started takes none: refused, as a Linux container's)
            let running = (try? Data(contentsOf: URL(fileURLWithPath: c.specPath))).flatMap { try? JSONDecoder().decode(MonitorSpec.self, from: $0) }
            guard e.id.isEmpty || running?.args.contains("--accept-execs") == true else {
                throw APIError(409, "Container \(c.id) was started by an older dockless, which does not run execs in its container: restart it to exec in it")
            }
            let dir = e.workdir.flatMap { $0.isEmpty ? nil : $0 } ?? wd
            l.args = (e.tty ? ["-t"] : []) + ["--workdir", dir, "--env-as-given"] + user + ["--exec", c.rootfs] + e.cmd
            return l
        }
        guard let lower = c.lower else { throw APIError(500, "Windows container \(c.id) has no image chain") }
        let hives = WindowsImage.deltaDirs(container: c.short).flatMap { ["--hives", $0] }
        let volumes = try mounts(c, guest: windowsGuest).flatMap { ["-v", $0] }
        l.args = (c.tty ? ["-t"] : []) + ["--path-cache", "1", "--lower", lower, "--accept-execs"] + volumes
        // its network, as a Linux container's (API/Launch.swift)
        try windowsNetworks(networkOwner(c).networks.keys)
        l.args += ["--net", netDir, "--ip", c.ip, "--hosts", "hosts.\(c.short)"]
        if keptIn(c) { l.args.append("--no-outbound") }
        l.args += portsToPublish(c).filter { $0.proto == "tcp" }.flatMap { ["-p", "\($0.guest):\($0.host)" + ($0.any ? ":any" : "")] }
        l.args += ["--windows", c.rootfs, "--cwd", wd, "--hostname", hostname] + user
        l.args += hives + [first] + argv.dropFirst()
        return l
    }
}
