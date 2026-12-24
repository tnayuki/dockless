// A Windows container (windows/amd64): its C: drive its image's chain with a name store of its own over it, as a
// Linux container's root (WindowsImage), its processes x64 Windows user mode on the NT engine (`dockless run
// --windows`, Sources/CDockless/nt), which finds the program on PATH as CreateProcess does. The rest is
// a Linux container's: the monitor, the log, wait, attach, stop, rm. What a Windows container does not have yet
// (exec, docker cp, mounts) is refused rather than half done. Its published ports (TCP's) are given to the
// engine, whose sockets listen at them on the Mac's loopback.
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
        for key in ["Binds", "Mounts", "Tmpfs", "VolumesFrom"] where given(key) {
            throw APIError(400, "a Windows container has no mounts yet (\(key))")
        }
        if given("Devices") || given("DeviceRequests") { throw APIError(400, "a Windows container has no devices") }
    }

    // lock held: c's root, a name store over its image's chain
    static func createWindowsRoot(_ image: String, record: [String: Any], _ c: Ctr) throws {
        try WindowsImage.createContainer(image, record: record, id: c.short)
    }

    // the engine's arguments for c's process: `--lower CHAIN --windows C_DIR --cwd DIR PROGRAM ARGS`
    static func windowsLaunch(_ c: Ctr, exec e: Exec?) throws -> Launch {
        if e != nil { throw APIError(501, "exec in a Windows container is not supported yet") }
        var l = Launch()
        l.cwd = c.rootfs
        let hostname = c.config["Hostname"] as? String ?? c.short
        l.env = c.config["Env"] as? [String] ?? []
        func has(_ name: String) -> Bool { l.env.contains { $0.uppercased().hasPrefix(name.uppercased() + "=") } }
        if !has("COMPUTERNAME") { l.env.append("COMPUTERNAME=\(hostname.uppercased())") }
        if let user = (c.config["User"] as? String).flatMap({ $0.isEmpty ? nil : $0 }), !has("USERNAME") {
            l.env += ["USERNAME=\(user)", "USERPROFILE=C:\\Users\\\(user)"]
        }
        let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
        guard let first = argv.first else { throw APIError(400, "no command specified") }
        let wd = (c.config["WorkingDir"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "C:\\"
        guard let lower = c.lower else { throw APIError(500, "Windows container \(c.id) has no image chain") }
        let hives = WindowsImage.deltaDirs(container: c.short).flatMap { ["--hives", $0] }
        l.args = (c.tty ? ["-t"] : []) + ["--path-cache", "1", "--lower", lower, "--windows", c.rootfs, "--cwd", wd, "--hostname", hostname]
        l.args += c.ports.filter { $0.proto == "tcp" }.flatMap { ["--publish", "\($0.guest):\($0.host)"] }
        l.args += hives + [first] + argv.dropFirst()
        return l
    }
}
