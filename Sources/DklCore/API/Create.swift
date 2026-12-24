import Darwin
import Foundation

extension API {
    static func validName(_ n: String) -> Bool {
        guard let f = n.utf8.first, (f >= 48 && f <= 57) || (f >= 65 && f <= 90) || (f >= 97 && f <= 122), n.utf8.count <= 128 else { return false }
        return n.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 95 || $0 == 46 || $0 == 45 }
    }
    static func randomName() -> String {
        let a = ["brave", "calm", "eager", "fond", "gentle", "keen", "lucid", "merry", "nifty", "quiet", "sharp", "witty"]
        let b = ["lovelace", "turing", "hopper", "knuth", "ritchie", "thompson", "liskov", "dijkstra", "hamilton", "noether", "curie", "shannon"]
        while true {
            let n = "\(a.randomElement()!)_\(b.randomElement()!)"
            if container(n) == nil { return n }
            let m = "\(n)_\(Int.random(in: 1...99))"
            if container(m) == nil { return m }
        }
    }
    static func freePort() throws -> Int {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { throw APIError(500, "no port to publish on: \(String(cString: strerror(errno)))") }
        defer { close(s) }
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        var l = socklen_t(MemoryLayout<sockaddr_in>.size)
        let b = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, l) } }
        let g = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &l) } }
        let port = Int(UInt16(bigEndian: a.sin_port))
        guard b == 0, g == 0, port > 0 else { throw APIError(500, "no port to publish on: \(String(cString: strerror(errno)))") }
        return port
    }
    static func matchesLabels(_ labels: [String: String], _ want: [String]?) -> Bool {
        for l in want ?? [] {
            let kv = l.split(separator: "=", maxSplits: 1).map(String.init)
            if kv.count == 2 ? labels[kv[0]] != kv[1] : labels[kv[0]] == nil { return false }
        }
        return true
    }

    // Resource limits a create or an update asks for, which the engine holds no container to: said, as Docker
    // says it of a limit its kernel cannot hold (0 is not given, -1 unlimited)
    static let limitOptions = [
        ("Memory", "--memory"), ("MemorySwap", "--memory-swap"), ("MemoryReservation", "--memory-reservation"), ("NanoCpus", "--cpus"), ("CpuQuota", "--cpu-quota"),
        ("CpuShares", "--cpu-shares"), ("CpusetCpus", "--cpuset-cpus"), ("PidsLimit", "--pids-limit"),
    ]
    static func limitWarnings(_ resources: [String: Any]) -> [String] {
        let asked = limitOptions.filter { key, _ in
            if let list = resources[key] as? String { return !list.isEmpty }
            return ((resources[key] as? NSNumber)?.int64Value ?? 0) > 0
        }
        return asked.isEmpty ? [] : ["dockless does not enforce resource limits; ignored: \(asked.map(\.1).joined(separator: ", "))"]
    }

    // POST /containers/create: the image's config under the request's, a root cloned for it, an address
    static func create(_ r: Request) throws -> (String, [String]) {
        var b = r.json
        guard let image = b["Image"] as? String, !image.isEmpty else { throw APIError(400, "Config cannot be empty in order to create a container") }
        // the image, and its architecture: for a platform asked for, the tag's if it is of that one, else
        // the one a pull for it left (the tag moved to another's since); none means the client is to pull it
        let iid: String
        let arch: String
        // a windows/amd64 image (WindowsImage): asked for, or the name's when no Linux image has it
        let askedWindows = r.q("platform").map(platformName) == "windows/amd64"
        let windows = askedWindows || ((r.q("platform") ?? "").isEmpty && imageID(image) == nil) ? WindowsImage.inspect(image) : nil
        if askedWindows && windows == nil { throw APIError(404, "No such image: \(image) (for windows/amd64)") }
        if let w = windows {
            guard let id = w["Id"] as? String, Store.validDigest(id) else { throw APIError(500, "invalid Windows image record for \(image)") }
            (iid, arch) = (String(id.dropFirst(7)), "amd64")
        } else if let pl = r.q("platform"), !pl.isEmpty {
            guard let want = Registry.arch(platform: pl) else { throw APIError(400, "dockless runs \(Registry.platforms) images (asked for \(pl))") }
            let ref = image.hasPrefix("sha256:") ? String(image.dropFirst(7)) : image  // (an id, as imageID takes one)
            guard let d = Store.imageDir(ref, arch: want) else { throw APIError(404, "No such image: \(image) (for \(pl))") }
            (iid, arch) = ((d as NSString).lastPathComponent, want)
        } else {
            guard let id = imageID(image) else { throw APIError(404, "No such image: \(image)") }
            (iid, arch) = (id, Store.arch(ofImage: "\(Store.home)/i/\(id)"))
        }
        var hc = (b.removeValue(forKey: "HostConfig") as? [String: Any] ?? [:]).filter { !$0.key.hasPrefix("Dkl") }  // (dockless's own are not a client's to give)
        _ = try gpuDirectory(hc)
        _ = try soundRequested(hc)
        if let json = seccompJSON(hc) { _ = try seccompProgram(json, hc) }  // (a profile Docker refuses: refused at the create, as Docker's)
        let nc = b.removeValue(forKey: "NetworkingConfig") as? [String: Any] ?? [:]
        let ic = windows.map { $0["Config"] as? [String: Any] ?? [:] } ?? imageConfigJSON(iid)["config"] as? [String: Any] ?? [:]
        func list(_ v: Any?) -> [String]? { (v as? [String]).flatMap { $0.isEmpty ? nil : $0 } }
        func str(_ v: Any?) -> String? { (v as? String).flatMap { $0.isEmpty ? nil : $0 } }
        var cfg = b
        var env = ic["Env"] as? [String] ?? []
        for kv in b["Env"] as? [String] ?? [] {
            let k = kv.split(separator: "=", maxSplits: 1).first.map { $0 + "=" } ?? kv
            env.removeAll { $0.hasPrefix(k) || $0 == String(k.dropLast()) }
            env.append(kv)
        }
        cfg["Env"] = env
        if let ep = b["Entrypoint"] as? [String] {  // an entrypoint given drops the image's command too
            cfg["Entrypoint"] = ep.filter { !$0.isEmpty }
            cfg["Cmd"] = list(b["Cmd"]) ?? []
        } else {
            cfg["Entrypoint"] = ic["Entrypoint"] as? [String] ?? []
            cfg["Cmd"] = list(b["Cmd"]) ?? ic["Cmd"] as? [String] ?? []
        }
        cfg["WorkingDir"] = str(b["WorkingDir"]) ?? ic["WorkingDir"] as? String ?? ""
        cfg["User"] = str(b["User"]) ?? ic["User"] as? String ?? ""
        cfg["Labels"] = (ic["Labels"] as? [String: String] ?? [:]).merging(b["Labels"] as? [String: String] ?? [:]) { $1 }
        cfg["ExposedPorts"] = (ic["ExposedPorts"] as? [String: Any] ?? [:]).merging(b["ExposedPorts"] as? [String: Any] ?? [:]) { $1 }
        if healthTest(b["Healthcheck"] ?? [:]) == nil && ((b["Healthcheck"] as? [String: Any])?["Test"] as? [String])?.first != "NONE" { cfg["Healthcheck"] = ic["Healthcheck"] }
        cfg["StopSignal"] = str(b["StopSignal"]) ?? ic["StopSignal"] as? String
        if windows != nil { cfg["Shell"] = list(b["Shell"]) ?? list(ic["Shell"]) }  // (its health checks')
        cfg["Image"] = image

        lock.lock()
        defer { lock.unlock() }
        var name = r.q("name") ?? ""
        if name.hasPrefix("/") { name.removeFirst() }
        if name.isEmpty {
            name = randomName()
        } else {
            guard validName(name) else { throw APIError(400, "Invalid container name (\(name)), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed") }
            if let o = container(name), o.name == name {
                throw APIError(
                    409,
                    "Conflict. The container name \"/\(name)\" is already in use by container \"\(o.id)\". You have to remove (or rename) that container to be able to reuse that name."
                )
            }
        }
        let id = newID()
        if str(cfg["Hostname"]) == nil { cfg["Hostname"] = String(id.prefix(12)) }
        // anonymous volumes get their names now, so every start mounts the same ones
        var anon: [String] = []
        if var ms = hc["Mounts"] as? [[String: Any]] {
            for i in ms.indices where (ms[i]["Type"] as? String ?? "volume") == "volume" && (ms[i]["Source"] as? String ?? "").isEmpty {
                let v = newID()
                ms[i]["Source"] = v
                anon.append(v)
            }
            hc["Mounts"] = ms
        }
        hc["DklAnonymousVolumes"] = anon
        // --link: HostConfig's (the default bridge), and an endpoint's (a user-defined network, as the CLI
        // sends them there)
        var links: [[String: String]] = []
        for l in hc.removeValue(forKey: "Links") as? [String] ?? [] {
            let (lid, alias) = try resolveLink(l)
            links.append(["Id": lid, "Alias": alias])
        }
        for (k, v) in nc["EndpointsConfig"] as? [String: [String: Any]] ?? [:] {
            for l in v["Links"] as? [String] ?? [] {
                let (lid, alias) = try resolveLink(l)
                let n = k == "default" || k.isEmpty ? "bridge" : network(k)?.name ?? k  // as eps names it
                if links.contains(where: { $0["Id"] == lid && $0["Alias"] == alias && $0["Network"] == n }) { continue }
                // HostConfig's too (the CLI sends both): one link, the endpoint's
                if let i = links.firstIndex(where: { $0["Id"] == lid && $0["Alias"] == alias && $0["Network"] == nil }) {
                    links[i] = ["Id": lid, "Alias": alias, "Network": n, "Host": "1"]
                } else {
                    links.append(["Id": lid, "Alias": alias, "Network": n])
                }
            }
        }
        if !links.isEmpty { hc["DklLinks"] = links }
        hc["DklArch"] = arch
        if windows != nil {
            hc["DklOS"] = "windows"
            try windowsRefusals(hc)
        }
        let c = Ctr(id: id, name: name, image: image, imageID: "sha256:\(iid)", config: cfg, hostConfig: hc)

        // networks: the mode's, and every endpoint asked for; another container's (container:NAME) shares its address
        let mode = (hc["NetworkMode"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "default"
        var eps: [String: [String: Any]] = [:]  // "default" is the default bridge, as the CLI names it
        for (k, v) in nc["EndpointsConfig"] as? [String: [String: Any]] ?? [:] { eps[k == "default" || k.isEmpty ? "bridge" : k] = v }
        if mode.hasPrefix("container:") {
            guard let o = container(String(mode.dropFirst(10))) else { throw APIError(404, "No such container: \(mode.dropFirst(10))") }
            c.ip = o.ip
            let owner = networkOwner(o)  // (o may share another's itself)
            c.hostConfig[ownerKey] = owner.id
            c.networks = owner.networks.mapValues { _ in Endpoint() }
        } else {
            let first = ["default", "host"].contains(mode) ? "bridge" : mode
            let asked = Set(([first] + eps.keys).map { network($0)?.name ?? $0 })  // (by name, id or its beginning)
            if asked.contains("none"), asked.count > 1 { throw APIError(400, noneAlone) }
            for n in [first] + eps.keys.filter({ $0 != first }) {
                guard network(n) != nil else { throw APIError(404, "network \(n) not found") }
                c.networks[network(n)!.name] = Endpoint(aliases: (eps[n]?["Aliases"] as? [String] ?? []).filter { $0 != name })
            }
            c.ip = allocateIP()
        }
        if windows != nil { try windowsNetworks(networkOwner(c).networks.keys) }
        // ports: the bindings, a free one where no host port is given; every exposed one with -P
        var binds = hc["PortBindings"] as? [String: [[String: Any]]] ?? [:]
        if hc["PublishAllPorts"] as? Bool == true { for k in (cfg["ExposedPorts"] as? [String: Any] ?? [:]).keys where binds[k] == nil { binds[k] = [["HostPort": ""]] } }
        var used = Set(containers.values.flatMap { $0.ports.map { $0.host } })
        for (k, bs) in binds {
            let pp = k.split(separator: "/")
            guard let g = Int(pp.first ?? "") else { continue }
            for bnd in bs {
                var h = Int(bnd["HostPort"] as? String ?? "") ?? 0
                if h == 0 {
                    repeat { h = try freePort() } while used.contains(h)
                }
                used.insert(h)
                c.ports.append((g, pp.count > 1 ? String(pp[1]) : "tcp", h, bnd["HostIp"] as? String == "0.0.0.0"))
            }
        }
        do {
            if let w = windows {
                try createWindowsRoot(image, record: w, c)  // (what it does not have refused before: windowsRefusals)
            } else {
                _ = try Store.createContainer(image: "\(Store.home)/i/\(iid)", id: c.short)
            }
        } catch {
            throw APIError(500, "\(error)")
        }
        containers[id] = c
        c.save()
        writeHosts([id])
        event("container", "create", id: id, attrs: c.attrs)
        return (id, limitWarnings(hc))
    }
}
