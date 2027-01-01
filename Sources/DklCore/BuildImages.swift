import Darwin
import DocklessKit
import Foundation

extension Build.Builder {
    // ---- stages
    static func baseConfig(_ idir: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: "\(idir)/config.json"),
            let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return j["config"] as? [String: Any]
    }

    func fromStage(_ image: String, arch: String? = nil, snapshot: Bool = false) throws -> Stage {
        var st = Stage(arch: arch ?? targetArch, pin: pin)
        st.root = "\(sdir)/\(stages.count)"
        if image == "scratch" {
            try Self.resetRoot(&st)
            st.key = "scratch"
            Self.keyNext(&st.key, "")
        } else {
            let idir: String
            if snapshot {
                idir = Store.home + "/i/" + image
                guard Store.isID(image), Store.isImage(idir), Store.arch(ofImage: idir) == st.arch else { throw Failure("missing build snapshot") }
            } else {
                idir = try Registry.image(image, arch: st.arch, session: buildSession)
            }
            // the stage over the image's chain, found and pinned in one hold of the lock (an image removed
            // meanwhile is swept either before, and found gone, or after the pin)
            try Store.withLayersLock(exclusive: false) {
                guard let lw = Store.lower(ofImage: idir) else { return }  // (no layers: nothing below)
                let diffs = Store.diffIDs(ofImage: idir)
                guard Store.exists(lw), diffs.allSatisfy({ Store.exists("\(Store.home)/layers/\($0.dropFirst(7))") }) else {
                    throw Failure("\(image): removed while the build began")
                }
                Store.pin(st.pin, [lw], layers: diffs)
                st.chain = lw
                st.diffs = diffs
            }
            try Self.resetRoot(&st)
            if snapshot { st.steps = ImageTimes.readSteps(idir) ?? [] }  // (a snapshot's own steps' layer times)
            // its layers as a raw LLB image's history tells them: their times, from its history's items with layers
            let full = (try? JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: idir + "/config.json")))) as? [String: Any]
            let times = ((full?["history"] as? [[String: Any]]) ?? []).filter { $0["empty_layer"] as? Bool != true }.map { $0["created"] as? String }
            st.baseLayers = st.diffs.indices.map { (created: $0 < times.count ? times[$0] : nil, by: "pulled from " + image) }
            if let c = Self.baseConfig(idir) {  // what the image's config sets carries on, but its ONBUILD
                for e in (c["Env"] as? [Any])?.compactMap({ $0 as? String }) ?? [] {
                    let kv = e.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                    if kv.count == 2 { st.env[String(kv[0])] = String(kv[1]) }
                }
                st.workdir = c["WorkingDir"] as? String ?? ""
                st.user = c["User"] as? String ?? ""
                if let e = c["Entrypoint"] as? [String], !e.isEmpty { st.entry = e }
                if let e = c["Cmd"] as? [String], !e.isEmpty { st.cmd = e }
                if let e = c["Shell"] as? [String], !e.isEmpty { st.shell = e }
                st.labels = ((c["Labels"] as? [String: Any]) ?? [:]).compactMap { k, v in (v as? String).map { (k, $0) } }.sorted { $0.0 < $1.0 }
                st.exposed = ((c["ExposedPorts"] as? [String: Any]) ?? [:]).keys.sorted()
                st.volumes = ((c["Volumes"] as? [String: Any]) ?? [:]).keys.sorted()
                st.healthcheck = c["Healthcheck"] as? [String: Any]
                st.stopSignal = c["StopSignal"] as? String ?? ""
            }
            st.key = (idir as NSString).lastPathComponent
        }
        Self.keyNext(&st.key, "stage-store-v3|\(st.arch)|\(targetArch)")
        st.snap = st.key
        return st
    }

    static func config(_ st: Stage, created: String, inlineCache: String? = nil) throws -> Data {
        var exposed: [String: Any] = [:]
        for p in st.exposed { exposed[p] = [String: Any]() }
        var labels: [String: Any] = [:]
        for (k, v) in st.labels { labels[k] = v }
        var cfg: [String: Any] = [
            "Env": st.env.keys.map { "\($0)=\(st.env[$0]!)" },
            "Entrypoint": st.entry.map { $0 as Any } ?? NSNull(),
            "Cmd": st.cmd.map { $0 as Any } ?? NSNull(),
            "WorkingDir": st.workdir, "User": st.user, "ExposedPorts": exposed, "Labels": labels,
        ]
        if !st.volumes.isEmpty {
            var v: [String: Any] = [:]
            for p in st.volumes { v[p] = [String: Any]() }
            cfg["Volumes"] = v
        }
        if !st.stopSignal.isEmpty { cfg["StopSignal"] = st.stopSignal }
        if let hc = st.healthcheck { cfg["Healthcheck"] = hc }
        if let sh = st.shell { cfg["Shell"] = sh }
        var doc: [String: Any] = [
            "architecture": st.arch, "os": "linux", "created": created, "config": cfg,
            "rootfs": ["type": "layers", "diff_ids": st.diffs],
        ]
        doc[ExternalCache.inlineKey] = inlineCache
        return try JSONSerialization.data(withJSONObject: doc, options: [.sortedKeys, .withoutEscapingSlashes])
    }
    // the image's time, to the nanosecond as Docker's (images of different roots with the same
    // config are not made in the same one, and the id is the config's digest): when this result
    // (its root's snapshot, its last step's key and its config) was first built, kept with the
    // snapshot, so a build all from the cache gives the same image again, as Docker's does; a
    // new snapshot for the key, or --no-cache, a new time. Builds of the same at once: the first one's
    static func created(_ st: Stage, noCache: Bool) throws -> String {
        try Store.withLock("lcache") {
            Store.withLayersLock(exclusive: false) { Store.pin(st.pin, [], cacheKeys: [st.snap]) }
            let path = "\(createdDir(st.snap))/\(Store.sha256(Data((st.key + "\n").utf8) + (try config(st, created: ""))))"
            if !noCache, let s = try? String(contentsOfFile: path, encoding: .utf8), s.hasSuffix("Z") { return s }
            let t = Date().timeIntervalSince1970
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime]
            let now = String(f.string(from: Date(timeIntervalSince1970: t.rounded(.down))).dropLast()) + String(format: ".%09dZ", Int((t - t.rounded(.down)) * 1e9))
            Store.mkdirs(createdDir(st.snap))
            let tmp = "\(path).\(UUID().uuidString)"
            defer { unlink(tmp) }
            try? now.write(toFile: tmp, atomically: false, encoding: .utf8)
            if noCache {
                rename(tmp, path)  // (this build's time from now on)
            } else if link(tmp, path) != 0, let s = try? String(contentsOfFile: path, encoding: .utf8), s.hasSuffix("Z") {
                return s  // another build of the same got there first: its time
            }
            return now
        }
    }
}
