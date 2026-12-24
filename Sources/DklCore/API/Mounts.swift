// Docker keeps the original HostConfig for inspect. Decode its three mount
// formats together so launch, inspect and volume removal agree on each entry.
import Foundation

struct ContainerMount {
    enum Source {
        case bind(String, path: String?, legacy: Bool)
        case volume(String, explicit: Bool)
        case tmpfs
        case unsupported(String)
        case malformed(String)
    }

    let source: Source
    let target: String
    let mode: String
    let readOnly: Bool

    private init(_ source: Source, _ target: String, mode: String = "", readOnly: Bool? = nil) {
        self.source = source
        self.target = target
        self.mode = mode
        self.readOnly = readOnly ?? mode.split(separator: ",").contains("ro")
    }

    static func parse(_ config: [String: Any]) -> [ContainerMount] {
        var mounts: [ContainerMount] = []
        for spec in config["Binds"] as? [String] ?? [] {
            var fields = spec.split(separator: ":").map(String.init)
            // a Windows container's destination has its drive (SOURCE:C:\DIR[:MODE]): one field
            if fields.count > 2, fields[1].count == 1, fields[1].first?.isLetter == true, fields[2].hasPrefix("\\") || fields[2].hasPrefix("/") {
                fields[1] += ":" + fields.remove(at: 2)
            }
            guard fields.count >= 2 else {
                mounts.append(Self(.malformed(spec), ""))
                continue
            }
            let source: Source
            if let path = Run.bindPath(fields[0], startwd: "/") {
                source = .bind(fields[0], path: path, legacy: true)
            } else {
                source = .volume(fields[0], explicit: false)
            }
            mounts.append(Self(source, fields[1], mode: fields.count > 2 ? fields[2] : ""))
        }
        for m in config["Mounts"] as? [[String: Any]] ?? [] {
            guard let target = m["Target"] as? String else { continue }
            let name = m["Source"] as? String ?? ""
            let source: Source
            switch m["Type"] as? String ?? "volume" {
            case "bind": source = .bind(name, path: Run.bindPath(name, startwd: "/"), legacy: false)
            case "volume": source = .volume(name, explicit: true)
            case "tmpfs": source = .tmpfs
            case let type: source = .unsupported(type)
            }
            // (a tmpfs's size, TmpfsOptions.SizeBytes: as --tmpfs's size= option)
            let size = (m["TmpfsOptions"] as? [String: Any])?["SizeBytes"] as? Int
            mounts.append(Self(source, target, mode: size.map { "size=\($0)" } ?? "", readOnly: m["ReadOnly"] as? Bool ?? false))
        }
        for (target, options) in config["Tmpfs"] as? [String: String] ?? [:] {
            mounts.append(Self(.tmpfs, target, mode: options))
        }
        return mounts
    }

    var volumeName: String? {
        if case .volume(let name, _) = source { return name }
        return nil
    }

    var info: [String: Any]? {
        let type: String
        var path = ""
        var propagation = ""
        switch source {
        case .bind(let raw, let resolved, let legacy):
            type = "bind"
            path = resolved ?? raw
            if legacy { propagation = "rprivate" }
        case .volume(let name, _):
            type = "volume"
            path = Store.volume(name)
        case .tmpfs: type = "tmpfs"
        case .unsupported(let name): type = name
        case .malformed: return nil
        }
        var info: [String: Any] = [
            "Type": type, "Name": volumeName ?? "", "Source": path, "Destination": target,
            "Mode": mode, "RW": !readOnly, "Propagation": propagation,
        ]
        if volumeName != nil { info["Driver"] = "local" }  // (Docker's; the CLI counts a container's local volumes by it)
        return info
    }
}

extension API {
    static func mountsInfo(_ c: Ctr) -> [[String: Any]] { c.mounts.compactMap(\.info) }

    // the engine's -v HOST:GUEST[:OPTIONS] for c's mounts; guest: a target as the engine has it (a Windows
    // container's C:\DIR as /dir)
    static func mounts(_ c: Ctr, guest: (String) throws -> String = { $0 }) throws -> [String] {
        let anonymous = c.hostConfig["DklAnonymousVolumes"] as? [String] ?? []
        return try c.mounts.map { mount in
            let target = try guest(mount.target)
            let host: String
            var options = mount.readOnly ? ["ro"] : []
            switch mount.source {
            case .bind(let raw, let path, _):
                guard let path else { throw APIError(400, "invalid bind source \(raw)") }
                host = path
                // the Mac user's own files: owned by whichever container user asks, as Docker Desktop's are
                // to a devcontainer's vscode (docs/storage.md)
                options.append("caller")
            case .volume(let name, let explicit):
                if explicit { try ensureVolume(name, labels: [:], anonymous: anonymous.contains(name)) }
                host = try Run.volumeSource(name, guest: target, rootfs: c.rootfs, startwd: "/", lower: c.lower)
            case .tmpfs:
                // the engine's tmpfs (sys/tmpfs.c): Linux's tmpfs answers (statfs, xattrs, O_TMPFILE, inotify from
                // the engine's own calls), within its size= if it has one (0: none). A read-only one stays a plain
                // read-only directory (the engine's -v takes tmpfs= alone)
                host = tmpfsDir(c, mount.target)
                if !mount.readOnly { options.append("tmpfs=\(Self.tmpfsSize(mount.mode))") }
            case .unsupported(let type): throw APIError(400, "mount type \(type) is not supported")
            case .malformed(let spec): throw APIError(400, "invalid bind \(spec)")
            }
            return "\(host):\(target)" + (options.isEmpty ? "" : ":" + options.joined(separator: ","))
        }
    }

    // a tmpfs's size= option (k, m, g, t suffixes, binary, as Docker's RAMInBytes), in bytes; 0 for none
    static func tmpfsSize(_ options: String) -> UInt64 {
        for option in options.split(separator: ",") where option.hasPrefix("size=") {
            var digits = option.dropFirst(5).lowercased()
            if digits.hasSuffix("b") { digits.removeLast() }
            let shift: UInt64 = ["k": 10, "m": 20, "g": 30, "t": 40][digits.last.map(String.init) ?? ""] ?? 0
            if shift > 0 { digits.removeLast() }
            if let n = UInt64(digits), n <= UInt64.max >> shift { return n << shift }
        }
        return 0
    }

    static func tmpfsDir(_ c: Ctr, _ dst: String) -> String { "\(c.cdir)/tmpfs/\(Store.sha256(Data(dst.utf8)).prefix(12))" }

    static func tmpfsDirs(_ c: Ctr) -> [String] {
        c.mounts.compactMap { mount in
            guard case .tmpfs = mount.source else { return nil }
            return tmpfsDir(c, mount.target)
        }
    }
}
