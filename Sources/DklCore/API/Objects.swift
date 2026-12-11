// Volumes, healthchecks, images and the system as the API shows them.
import Darwin
import Foundation

// ---- volumes: directories under ~/.dockless/volumes (what `dockless run -v NAME:...` uses too), their
// labels and creation time kept under api/volumes
extension API {
    static var volumesDir: String { "\(Store.home)/volumes" }
    static func volumeMeta(_ name: String) -> String { "\(dir)/volumes/\(name).json" }

    static func validVolumeName(_ n: String) -> Bool {
        !n.isEmpty && n.utf8.count <= 200 && !n.hasPrefix(".")
            && n.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 95 || $0 == 46 || $0 == 45 }
    }
    // its record (the directory itself is made on first use, so a new volume starts as a copy of what
    // the image has where it is mounted, as Docker's do)
    static func ensureVolume(_ name: String, labels: [String: String], anonymous: Bool = false) throws {
        guard validVolumeName(name) else { throw APIError(400, "invalid volume name \(name)") }
        if load(volumeMeta(name)) == nil {
            save(["Name": name, "Labels": labels, "CreatedAt": now(), "Driver": "local", "Anonymous": anonymous], volumeMeta(name))
            event("volume", "create", id: name, attrs: ["driver": "local"])
        }
    }
    static func volumeNames() -> [String] {
        let dirs = ((try? FileManager.default.contentsOfDirectory(atPath: volumesDir)) ?? []).filter { validVolumeName($0) }
        let metas = ((try? FileManager.default.contentsOfDirectory(atPath: "\(dir)/volumes")) ?? []).filter { $0.hasSuffix(".json") }.map { String($0.dropLast(5)) }
        return Array(Set(dirs + metas)).sorted()
    }
    static func volume(_ name: String) -> [String: Any]? {
        let m = load(volumeMeta(name))
        guard m != nil || Store.isDir("\(volumesDir)/\(name)") else { return nil }
        return [
            "Name": name, "Driver": "local", "Mountpoint": "\(volumesDir)/\(name)", "Labels": m?["Labels"] ?? [String: String](), "Scope": "local",
            "Options": [String: String](), "CreatedAt": m?["CreatedAt"] as? String ?? now(),
        ]
    }
    // lock held
    static func volumeUsers(_ name: String) -> [Ctr] {
        containers.values.filter { c in
            (c.hostConfig["Binds"] as? [String] ?? []).contains { $0.hasPrefix(name + ":") }
                || (c.hostConfig["Mounts"] as? [[String: Any]] ?? []).contains { ($0["Type"] as? String ?? "volume") == "volume" && $0["Source"] as? String == name }
        }
    }
    static func removeVolume(_ name: String) {
        guard validVolumeName(name) else { return }
        Store.rmrf("\(volumesDir)/\(name)")
        unlink(volumeMeta(name))
        event("volume", "destroy", id: name, attrs: ["driver": "local"])
    }
}

final class OutBox: @unchecked Sendable { var d = Data() }  // a probe's output, from its reader threads

// ---- healthchecks, run by the server while a container runs: its Healthcheck's test as an exec
extension API {
    static func healthTest(_ h: Any) -> [String]? {
        guard let t = (h as? [String: Any])?["Test"] as? [String], let k = t.first else { return nil }
        switch k {
        case "CMD": return t.count > 1 ? Array(t.dropFirst()) : nil
        case "CMD-SHELL": return t.count > 1 ? ["/bin/sh", "-c", t[1]] : nil
        default: return nil
        }
    }

}

// ---- images, from the store
extension API {
    static let pullLock = NSLock()  // the store's unpacking is per process: one pull at a time

    // how Docker shows a reference: alpine:3.22, user/app:1, ghcr.io/o/r:tag
    static func familiar(_ s: String) -> String {
        let r = Store.Ref(s)
        let name = r.registry == "registry-1.docker.io" ? (r.repo.hasPrefix("library/") ? String(r.repo.dropFirst(8)) : r.repo) : "\(r.registry)/\(r.repo)"
        return r.tag.hasPrefix("sha256:") ? "\(name)@\(r.tag)" : "\(name):\(r.tag)"
    }
    // the store's references by image id, as Docker names them: a tag on each platform's image under it,
    // as docker images lists a tag of containerd's store once per platform
    static func imageRefs() -> [String: [String]] {
        var out: [String: [String]] = [:]
        let d = "\(Store.home)/refs"
        for f in (try? FileManager.default.contentsOfDirectory(atPath: d)) ?? [] where !f.hasPrefix(".") {
            let id = Store.refID("\(d)/\(f)")
            guard Store.isID(id) else { continue }
            if let n = Store.refName("\(d)/\(f)") {
                for i in Set(Store.refImages("\(d)/\(f)").values) { out[i, default: []].append(familiar(n)) }
            } else if f.hasPrefix("registry-1.docker.io_library_") {  // from before names were kept: library/NAME_TAG
                let rest = f.dropFirst("registry-1.docker.io_library_".count)
                if let u = rest.lastIndex(of: "_") { out[id, default: []].append("\(rest[..<u]):\(rest[rest.index(after: u)...])") }
            }
        }
        return out
    }
    static func imageConfigJSON(_ id: String) -> [String: Any] {
        load("\(Store.home)/i/\(id)/config.json") ?? [:]
    }
    static func imageSize(_ id: String) -> Int {
        let cache = "\(Store.home)/i/\(id)/size"
        if let s = try? String(contentsOfFile: cache, encoding: .utf8), let n = Int(s.trimmingCharacters(in: .whitespacesAndNewlines)) { return n }
        let dir = "\(Store.home)/i/\(id)"
        var n = 0  // its layers' contents
        for d in Store.diffIDs(ofImage: dir) {
            var st = stat()
            if stat("\(Store.home)/layers/\(d.dropFirst(7))", &st) == 0 { n += Int(st.st_size) }
        }
        try? "\(n)\n".write(toFile: cache, atomically: true, encoding: .utf8)
        return n
    }
    static func imageIDs() -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: "\(Store.home)/i")) ?? []).filter { Store.isID($0) && Store.isImage("\(Store.home)/i/\($0)") }
    }
    // an image id from a reference, an id or sha256:id
    static func imageID(_ ref: String) -> String? {
        let r = ref.hasPrefix("sha256:") ? String(ref.dropFirst(7)) : ref
        return Store.imageDir(r).map { ($0 as NSString).lastPathComponent }
    }
    static func imageSummary(_ id: String, _ refs: [String]) -> [String: Any] {
        let cfg = imageConfigJSON(id)
        let created = (cfg["created"] as? String).flatMap { ISO8601DateFormatter().date(from: String($0.prefix(19)) + "Z") }
        return [
            "Id": "sha256:\(id)", "ParentId": "", "RepoTags": refs, "RepoDigests": [String](), "Created": Int(created?.timeIntervalSince1970 ?? 0),
            "Size": imageSize(id), "SharedSize": -1, "Labels": (cfg["config"] as? [String: Any])?["Labels"] ?? [String: String](), "Containers": -1,
        ]
    }
    static func imageInspect(_ id: String, _ refs: [String]) -> [String: Any] {
        let cfg = imageConfigJSON(id)
        return [
            "Id": "sha256:\(id)", "RepoTags": refs, "RepoDigests": [String](), "Parent": "", "Comment": "", "Created": cfg["created"] as? String ?? now(),
            "DockerVersion": "", "Author": cfg["author"] as? String ?? "", "Config": cfg["config"] ?? [String: Any](), "Architecture": cfg["architecture"] as? String ?? "arm64",
            "Os": "linux",
            "Size": imageSize(id), "GraphDriver": ["Name": "dockless", "Data": [String: String]()],
            "RootFS": ["Type": "layers", "Layers": (cfg["rootfs"] as? [String: Any])?["diff_ids"] ?? [String]()], "Metadata": ["LastTagTime": now()],
        ]
    }
}

// ---- the system
extension API {
    static func versionInfo() -> [String: Any] {
        var u = utsname()
        uname(&u)
        let kernel = withUnsafeBytes(of: &u.release) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        return [
            "Platform": ["Name": "dockless"], "Version": serverVersion, "ApiVersion": version, "MinAPIVersion": minVersion, "Os": "linux", "Arch": "arm64",
            "KernelVersion": kernel, "GoVersion": "", "GitCommit": "dockless", "BuildTime": "", "Experimental": false,
            "Components": [["Name": "Engine", "Version": serverVersion, "Details": ["ApiVersion": version, "MinAPIVersion": minVersion, "Os": "linux", "Arch": "arm64"]]],
        ]
    }
    // lock held
    static func info() -> [String: Any] {
        var ncpu = 1
        var mem: UInt64 = 0
        var l = MemoryLayout<Int>.size
        sysctlbyname("hw.ncpu", &ncpu, &l, nil, 0)
        l = MemoryLayout<UInt64>.size
        sysctlbyname("hw.memsize", &mem, &l, nil, 0)
        let cs = containers.values
        return [
            "ID": Store.sha256(Data(Store.home.utf8)), "Containers": cs.count, "ContainersRunning": cs.filter { $0.state == "running" }.count,
            "ContainersPaused": 0, "ContainersStopped": cs.filter { $0.state != "running" }.count, "Images": imageIDs().count, "Driver": "dockless",
            "DriverStatus": [[String]](), "DockerRootDir": Store.home, "OperatingSystem": "dockless", "OSType": "linux", "OSVersion": "", "Architecture": "aarch64",
            "KernelVersion": versionInfo()["KernelVersion"] ?? "", "NCPU": ncpu, "MemTotal": mem, "Name": ProcessInfo.processInfo.hostName, "ServerVersion": serverVersion,
            "Labels": [String](), "ExperimentalBuild": false, "SecurityOptions": [String](), "CgroupDriver": "none", "CgroupVersion": "2", "LoggingDriver": "json-file",
            "Plugins": ["Volume": ["local"], "Network": ["bridge", "host", "null"], "Log": ["json-file"]], "MemoryLimit": false, "SwapLimit": false,
            "IndexServerAddress": "https://index.docker.io/v1/", "RegistryConfig": ["IndexConfigs": [String: Any](), "InsecureRegistryCIDRs": [String]()],
            "Runtimes": ["dockless": ["path": Run.selfPath]], "DefaultRuntime": "dockless", "Swarm": ["LocalNodeState": "inactive"], "LiveRestoreEnabled": false,
            "SystemTime": now(), "Isolation": "", "InitBinary": "docker-init", "InitCommit": ["ID": "de40ad0"], "ProductLicense": "", "Warnings": [String](),
        ]
    }
}
