import Darwin
import Foundation

extension API {
    // lock held
    static func portsList(_ c: Ctr) -> [[String: Any]] {
        var out: [[String: Any]] = []
        let ports = published(c)
        for p in ports { out.append(["IP": p.any ? "0.0.0.0" : "127.0.0.1", "PrivatePort": p.guest, "PublicPort": p.host, "Type": p.proto]) }
        for k in (c.config["ExposedPorts"] as? [String: Any] ?? [:]).keys {
            let pp = k.split(separator: "/")
            if let g = Int(pp.first ?? ""), !ports.contains(where: { $0.guest == g }) { out.append(["PrivatePort": g, "Type": pp.count > 1 ? String(pp[1]) : "tcp"]) }
        }
        return out
    }
    static func status(_ c: Ctr) -> String {
        func ago(_ d: Date?) -> String {
            let s = Int(Date().timeIntervalSince(d ?? Date()))
            return s < 60 ? "\(max(1, s)) seconds" : s < 3600 ? "\(s / 60) minutes" : s < 86400 ? "\(s / 3600) hours" : "\(s / 86400) days"
        }
        switch c.state {
        case "running":
            let h = (c.health?["Status"] as? String).map { " (\($0 == "starting" ? "health: starting" : $0))" } ?? ""
            return "Up \(ago(c.startedAt))\(c.paused ? " (Paused)" : h)"
        case "restarting": return "Restarting (\(c.exitCode)) \(ago(c.finishedAt)) ago"
        case "exited": return "Exited (\(c.exitCode)) \(ago(c.finishedAt)) ago"
        default: return "Created"
        }
    }
    static func networkSettings(_ c: Ctr) -> [String: Any] {
        var ns: [String: Any] = [:]
        for (n, e) in c.networks {
            let links = linkStrings(c, network: n)
            ns[n] = [
                "IPAMConfig": NSNull(), "Links": links.isEmpty ? NSNull() as Any : links as Any,
                "Aliases": e.aliases.isEmpty ? NSNull() as Any : e.aliases as Any, "NetworkID": network(n)?.id ?? "",
                "EndpointID": e.endpoint,
                "Gateway": n == "none" ? "" : gateway, "IPAddress": n == "none" ? "" : c.ip, "IPPrefixLen": n == "none" ? 0 : 16, "IPv6Gateway": "",
                "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0, "MacAddress": "",
                "DriverOpts": NSNull(), "DNSNames": [c.name, c.short] + e.aliases,
            ]
        }
        return ns
    }
    // lock held
    static func listContainers(_ r: Request) -> [[String: Any]] {
        let f = r.filters
        var cs = containers.values.filter { r.flag("all") || $0.state == "running" || $0.state == "restarting" }
        cs = cs.filter { c in
            if !matchesLabels(c.labels, f["label"]) { return false }
            if let ns = f["name"], !ns.contains(where: { c.name.contains($0.hasPrefix("/") ? String($0.dropFirst()) : $0) }) { return false }
            if let ids = f["id"], !ids.contains(where: { c.id.hasPrefix($0) }) { return false }
            if let st = f["status"], !st.contains(c.paused ? "paused" : c.state) { return false }
            if let nw = f["network"], !nw.contains(where: { n in c.networks[n] != nil || c.networks.keys.contains { network($0)?.id == n } }) { return false }
            if let a = f["ancestor"], !a.contains(where: { c.image == $0 || imageID($0).map { "sha256:\($0)" } == c.imageID }) { return false }
            return true
        }
        cs.sort { $0.created > $1.created }
        if let n = r.int("limit"), n > 0 { cs = Array(cs.prefix(n)) }
        return cs.map { c in
            [
                "Id": c.id, "Names": ["/\(c.name)"], "Image": c.image, "ImageID": c.imageID,
                "Command": ((c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])).joined(separator: " "),
                "Created": Int((ISO8601DateFormatter().date(from: String(c.created.prefix(19)) + "Z") ?? Date()).timeIntervalSince1970), "Ports": portsList(c),
                "Labels": c.labels, "State": c.paused ? "paused" : c.state, "Status": status(c), "HostConfig": ["NetworkMode": c.hostConfig["NetworkMode"] as? String ?? "default"],
                "NetworkSettings": ["Networks": networkSettings(c)], "Mounts": mountsInfo(c),
            ]
        }
    }
    // lock held
    static func inspect(_ c: Ctr) -> [String: Any] {
        var ports: [String: Any] = [:]
        for p in published(c) {
            ports["\(p.guest)/\(p.proto)", default: [[String: String]]()] =
                ((ports["\(p.guest)/\(p.proto)"] as? [[String: String]]) ?? []) + [["HostIp": p.any ? "0.0.0.0" : "127.0.0.1", "HostPort": "\(p.host)"]]
        }
        for k in (c.config["ExposedPorts"] as? [String: Any] ?? [:]).keys where ports[k] == nil { ports[k] = NSNull() }
        var state: [String: Any] = [
            "Status": c.paused ? "paused" : c.state, "Running": c.state == "running", "Paused": c.paused, "Restarting": c.state == "restarting", "OOMKilled": false, "Dead": false,
            "Pid": Int(c.pid), "ExitCode": c.exitCode, "Error": "", "StartedAt": iso(c.startedAt), "FinishedAt": iso(c.finishedAt),
        ]
        if let h = c.health { state["Health"] = h }
        let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
        var hc = c.hostConfig
        hc["DklAnonymousVolumes"] = nil
        hc["DklLinks"] = nil
        hc[ownerKey] = nil
        let links = linkStrings(c, network: nil)
        hc["Links"] = links.isEmpty ? hc["Links"] ?? NSNull() as Any : links as Any  // (a container of 0.2 kept them as sent)
        let firstNet = c.networks.keys.contains("bridge") ? "bridge" : c.networks.keys.sorted().first ?? ""
        return [
            "Id": c.id, "Created": c.created, "Path": argv.first ?? "", "Args": Array(argv.dropFirst()), "State": state, "Image": c.imageID,
            "ResolvConfPath": "", "HostnamePath": "", "HostsPath": "\(netDir)/hosts.\(c.short)", "LogPath": c.log, "Name": "/\(c.name)",
            "RestartCount": c.restartCount, "Driver": "dockless", "Platform": c.windows ? "windows" : "linux", "MountLabel": "", "ProcessLabel": "", "AppArmorProfile": "",
            "ExecIDs": execs.values.filter { $0.ctr == c.id && $0.running }.map { $0.id }, "HostConfig": hc,
            "GraphDriver": ["Name": "dockless", "Data": ["MergedDir": c.rootfs]], "Mounts": mountsInfo(c), "Config": c.config,
            "NetworkSettings": [
                "Bridge": "", "SandboxID": c.id, "HairpinMode": false, "LinkLocalIPv6Address": "", "LinkLocalIPv6PrefixLen": 0, "Ports": ports,
                "SandboxKey": "", "SecondaryIPAddresses": NSNull(), "SecondaryIPv6Addresses": NSNull(), "EndpointID": c.networks[firstNet]?.endpoint ?? "",
                "Gateway": firstNet == "none" ? "" : gateway, "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0,
                "IPAddress": firstNet == "none" ? "" : c.ip, "IPPrefixLen": firstNet == "none" ? 0 : 16, "IPv6Gateway": "", "MacAddress": "",
                "Networks": networkSettings(c),
            ],
            "Dockless": Unsupported.inspect(Unsupported.file(c.cdir)),  // what it asked for that dockless lacks
        ]
    }
}
