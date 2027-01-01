import Darwin
import DocklessKit
import Foundation

extension BuildCoordinator {
    static func diskUsage() -> Bk_DiskUsage { diskUsage(filter: try! CacheFilter()) }

    static func diskUsage(filter: CacheFilter) -> Bk_DiskUsage {
        Store.withLock("lcache") {
            Store.withLayersLock(exclusive: false) {
                let inventory = CacheInventory()
                return Bk_DiskUsage.with { $0.records = inventory.records.values.filter(filter.matches).sorted { $0.id < $1.id } }
            }
        }
    }

    static func prune(all: Bool) -> [Bk_Usage] { (try? prune(CachePruneRequest(all: all))) ?? [] }

    static func prune(_ request: CachePruneRequest) throws -> [Bk_Usage] {
        var free: Int64 = 0
        if request.minimumFree > 0 {
            var disk = statfs()
            guard statfs(Store.home, &disk) == 0 else { throw Failure("could not read cache volume free space") }
            let (bytes, overflow) = UInt64(disk.f_bavail).multipliedReportingOverflow(by: UInt64(disk.f_bsize))
            free = overflow ? Int64.max : Int64(clamping: bytes)
        }
        return Store.withLock("lcache") {
            Store.withLayersLock(exclusive: true) {
                var inventory = CacheInventory()
                return inventory.prune(request, free: free)
            }
        }
    }
}

// The cache lookup key names an entire snapshot. Usage records describe the
// physical diff IDs once, so deleting a key may not release any layer at all.
private struct CacheInventory {
    struct Snapshot {
        let key: String
        let ids: Set<String>
        let top: String
    }
    struct Mount {
        let key: String
        let base: String
        let paths: [String]
    }
    var records: [String: Bk_Usage] = [:]
    var snapshots: [String: Snapshot] = [:]
    var refs: [String: Set<String>] = [:]
    var mounts: [String: Mount] = [:]
    let pinned = Store.pinnedLayers()
    let busy = Store.pinnedCacheKeys()
    let shared: Set<String>

    init() {
        let home = Store.home
        let images = home + "/i"
        var shared = Set(
            Self.names(images).filter(Store.isID).flatMap {
                Store.diffIDs(ofImage: images + "/" + $0).map { String($0.dropFirst(7)) }
            })
        for id in Self.names(home + "/c") {
            guard let lower = try? String(contentsOfFile: "\(home)/c/\(id)/lower", encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
                !lower.isEmpty
            else { continue }
            shared.formUnion(Layers.blobs(lower))
        }
        self.shared = shared

        var described = [String: Date]()
        for key in Self.names(home + "/b/lcache").filter(Store.isID).sorted() {
            let path = Build.Builder.cachePath(key)
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            let lines = text.split(separator: "\n").map(String.init)
            guard let chain = lines.first, chain == "-" || Store.isID(chain), lines.dropFirst().allSatisfy(Store.validDigest) else { continue }
            let diffs = lines.dropFirst().map { String($0.dropFirst(7)) }
            // Old snapshots can have no layers at all. They still have a key
            // (and may have an image timestamp) that can be pruned.
            let ids = diffs.isEmpty ? ["snapshot-" + key] : diffs
            let top = ids.last!
            let snapshot = Snapshot(key: key, ids: Set(ids), top: top)
            snapshots[key] = snapshot
            let meta = CacheMetadata.read(Build.Builder.cacheUsagePath(key), entry: path)
            for id in snapshot.ids {
                refs[id, default: []].insert(key)
                var record =
                    records[id]
                    ?? Bk_Usage.with {
                        $0.id = id
                        $0.created = CacheFilter.timestamp(Self.creationDate(home + "/layers/" + id) ?? Self.creationDate(path) ?? meta.lastUsed)
                        $0.size = Self.fileSize(home + "/layers/" + id) + Self.fileSize(home + "/tar-metadata/" + id)
                        $0.detail = diffs.isEmpty ? "LLB snapshot " + key : "LLB layer sha256:" + id
                        $0.kind = "regular"
                        $0.shared = shared.contains(id)
                    }
                record.inUse = record.inUse || busy.contains(key)
                if !record.hasLastUsed || CacheFilter.date(record.lastUsed) < meta.lastUsed { record.lastUsed = CacheFilter.timestamp(meta.lastUsed) }
                record.usageCount = min(record.usageCount, Int64.max - max(0, meta.count)) + max(0, meta.count)
                if id == top, !meta.detail.isEmpty, described[id].map({ $0 < meta.lastUsed }) ?? true {
                    record.detail = meta.detail
                    described[id] = meta.lastUsed
                }
                records[id] = record
            }
            for (parent, child) in zip(diffs, diffs.dropFirst()) where parent != child {
                if records[child]?.parents.contains(parent) == false { records[child]?.parents.append(parent) }
            }
        }
        for key in Set(Self.names(home + "/b/mounts") + Self.names(home + "/store.noindex/m")).filter(Store.isID) {
            let base = home + "/b/mounts/" + key
            let paths = [base, home + "/store.noindex/m/" + key].filter(Self.directory)
            guard !paths.isEmpty else { continue }
            let mount = Mount(key: key, base: base, paths: paths)
            let id = "mount-" + key
            mounts[id] = mount
            Store.mkdirs(home + "/b/mounts")
            let fd = Store.cacheMountUseLock(base, exclusive: true)
            records[id] = Self.mountUsage(mount, inUse: fd == nil)
            if let fd { close(fd) }
        }
    }

    static func directory(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR
    }
    static func names(_ path: String) -> [String] { (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? [] }
    static func creationDate(_ path: String) -> Date? { (try? FileManager.default.attributesOfItem(atPath: path))?[.creationDate] as? Date }
    static func fileSize(_ path: String) -> Int64 { ((try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? NSNumber)?.int64Value ?? 0 }
    static func mountSize(_ paths: [String]) -> Int64 {
        let result = Store.lines("/usr/bin/du", ["-sk"] + paths)
        return result.lines.reduce(0) { $0 + (Int64($1.split(separator: "\t").first ?? "") ?? 0) * 1024 }
    }
    static func mountUsage(_ mount: Mount, inUse: Bool) -> Bk_Usage {
        let meta = CacheMetadata.read(mount.base + ".usage", entry: mount.paths[0])
        return Bk_Usage.with {
            $0.id = "mount-" + mount.key
            $0.kind = "exec.cachemount"
            $0.mutable = true
            $0.inUse = inUse
            $0.created = CacheFilter.timestamp(creationDate(mount.paths[0]) ?? meta.lastUsed)
            $0.lastUsed = CacheFilter.timestamp(meta.lastUsed)
            $0.detail = meta.detail.isEmpty ? "cache mount " + mount.key : meta.detail
            $0.usageCount = meta.count
            $0.size = inUse ? 0 : mountSize(mount.paths)
        }
    }

    mutating func prune(_ request: CachePruneRequest, free: Int64) -> [Bk_Usage] {
        let selected = Set(records.values.filter { request.filter.matches($0) && !$0.inUse && (request.all || !$0.shared) }.map(\.id))
        var total = records.values.filter { !$0.shared }.reduce(Int64(0)) { $0 + $1.size }
        let target = request.target(total: total, free: free)
        let bounded = target != nil
        var groups = [String: [Snapshot]]()
        for snapshot in snapshots.values where !busy.contains(snapshot.key) {
            let terminal = selected.contains(snapshot.top)
            let mixed = request.filter.unrestricted && !snapshot.ids.isDisjoint(with: selected)
            if terminal || mixed { groups[snapshot.top, default: []].append(snapshot) }
        }
        let ids = Set(groups.keys).union(mounts.keys.filter(selected.contains)).sorted { a, b in
            let left = records[a]?.lastUsed ?? Bk_Timestamp()
            let right = records[b]?.lastUsed ?? Bk_Timestamp()
            let da = CacheFilter.date(left)
            let db = CacheFilter.date(right)
            return da == db ? a < b : da < db
        }
        var removed: [Bk_Usage] = []
        var progress = true
        while progress && (target.map { total > $0 } ?? true) {
            progress = false
            for id in ids {
                if let target, total <= target { break }
                if let mount = mounts[id] {
                    guard let fd = Store.cacheMountUseLock(mount.base, exclusive: true) else { continue }
                    defer { close(fd) }
                    let record = Self.mountUsage(mount, inUse: false)
                    guard request.filter.matches(record), !bounded || total - record.size >= request.reserved else { continue }
                    for path in mount.paths { Store.removeRoot(path) }
                    guard mount.paths.allSatisfy({ !Store.linkExists($0) }) else { continue }
                    unlink(mount.base + ".usage")
                    mounts.removeValue(forKey: id)
                    removed.append(record)
                    total -= record.size
                    progress = true
                    continue
                }
                guard let group = groups[id] else { continue }
                let keys = Set(group.map(\.key))
                // A still-retained child references this layer. Leave its
                // parent's own lookup key available until the child is gone.
                if !request.filter.unrestricted, selected.contains(id), let users = refs[id], !users.isSubset(of: keys) { continue }
                let lost = Set(group.flatMap(\.ids)).filter { refs[$0]?.isSubset(of: keys) == true }
                guard lost.allSatisfy({ selected.contains($0) || shared.contains($0) }) else { continue }
                let reclaim = lost.filter { !shared.contains($0) && !pinned.contains($0) }.reduce(Int64(0)) { $0 + (records[$1]?.size ?? 0) }
                if bounded && total - reclaim < request.reserved { continue }
                for snapshot in group {
                    guard Store.removeBuildSnapshot(snapshot.key) else { continue }
                    for layer in snapshot.ids {
                        refs[layer]?.remove(snapshot.key)
                        if refs[layer]?.isEmpty == true, selected.contains(layer), var record = records[layer] {
                            if record.shared || pinned.contains(layer) { record.size = 0 }
                            removed.append(record)
                            total -= record.size
                        }
                    }
                    progress = true
                }
                groups.removeValue(forKey: id)
            }
        }
        let clearLegacy = request.all && request.filter.unrestricted && !bounded
        if clearLegacy { _ = Store.removeLegacyBuildCache(keeping: busy) }
        if !removed.isEmpty || clearLegacy { Store.sweepLayersLocked() }
        // A pin or a reference in the store can survive the cache lookup key.
        // Report only the bytes the sweep actually freed.
        for i in removed.indices where removed[i].kind == "regular" && removed[i].size > 0 {
            let id = removed[i].id
            removed[i].size = max(0, removed[i].size - Self.fileSize(Store.home + "/layers/" + id) - Self.fileSize(Store.home + "/tar-metadata/" + id))
        }
        return removed
    }
}
