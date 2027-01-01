import Darwin
import DocklessKit
import Foundation
import Testing

@testable import DklCore

@Suite(.serialized) struct CacheUsageTests {
    init() { _ = TestEnv.home }

    private func number(_ value: UInt64) -> Data {
        var n = value
        var result = Data()
        while n >= 128 {
            result.append(UInt8(n & 127) | 128)
            n >>= 7
        }
        result.append(UInt8(n))
        return result
    }

    private func request(_ filter: String, age: UInt64 = 0, all: Bool = false) throws -> CachePruneRequest {
        let bytes = Data(filter.utf8)
        let message = number(10) + number(UInt64(bytes.count)) + bytes + number(16) + number(all ? 1 : 0) + number(24) + number(age)
        return try CachePruneRequest(LLBMessage(message))
    }

    @Test func selectorsAndAgeLimits() throws {
        let now = Date(timeIntervalSince1970: 2_000_000_000)
        let old = Bk_Usage.with {
            $0.id = "abcd"
            $0.kind = "regular"
            $0.detail = "RUN echo x,y"
            $0.lastUsed = CacheFilter.timestamp(now.addingTimeInterval(-60))
            $0.parents = ["parent"]
        }
        let active = Bk_Usage.with {
            $0.id = "efgh"
            $0.kind = "exec.cachemount"
            $0.mutable = true
            $0.inUse = true
            $0.shared = true
            $0.lastUsed = CacheFilter.timestamp(now.addingTimeInterval(-1))
        }
        let filter = try CacheFilter(["type==regular,description==\"RUN echo x,y\",private,immutable,parents==parent,id~=^abc"], age: 30_000_000_000, now: now)
        #expect(filter.matches(old))
        #expect(!filter.matches(active))
        #expect(try CacheFilter(["mutable,inuse,shared"]).matches(active))
        #expect(try CacheFilter(["id==abcd", "id==efgh"]).matches(active))
        #expect(try CacheFilter(["type!=regular,private==false"]).matches(active))
        #expect(!(try CacheFilter(["inuse", "mutable"], age: 30_000_000_000, now: now)).matches(active))
        #expect(try CacheFilter([""]).matches(old))
        for invalid in ["type", "nonsense!=x", "id~=([", "id==", "id==\"a", "private,", "shared==maybe"] {
            #expect(throws: (any Error).self) { try CacheFilter([invalid]) }
        }
        #expect(throws: Failure.self) { try CacheFilter(["", "id==abcd"]) }
        #expect(throws: Failure.self) { try CacheFilter(age: -1) }
    }

    @Test func pruneStorageThresholds() throws {
        func options(reserved: UInt64 = 0, maximum: UInt64 = 0, minimumFree: UInt64 = 0) throws -> CachePruneRequest {
            try CachePruneRequest(LLBMessage(number(32) + number(reserved) + number(40) + number(maximum) + number(48) + number(minimumFree)))
        }
        #expect(try options().target(total: 100, free: 50) == nil)
        #expect(try options(reserved: 20).target(total: 100, free: 50) == 20)
        #expect(try options(maximum: 80).target(total: 100, free: 50) == 80)
        #expect(try options(minimumFree: 40).target(total: 100, free: 50) == 100)
        #expect(try options(minimumFree: 80).target(total: 100, free: 50) == 70)
        #expect(try options(reserved: 70, maximum: 50, minimumFree: 120).target(total: 100, free: 50) == 70)
        #expect(throws: Failure.self) { try CachePruneRequest(LLBMessage(number(48) + number(UInt64.max))) }
        #expect(throws: Failure.self) { try CachePruneRequest(LLBMessage(number(56) + number(1))) }
    }

    @Test func cacheHitsTrackUseWithoutChangingImageTimeAndProtectLiveKeys() throws {
        let b = Build.Builder()
        b.sdir = TestEnv.dir("cache-times")
        defer {
            Store.rmrf(b.sdir)
            Store.unpin(b.pin)
        }
        var stage = try b.fromStage("scratch")
        stage.key = Store.sha256(Data(UUID().uuidString.utf8))
        defer {
            Store.withLock("lcache") { _ = Store.removeBuildSnapshot(stage.key) }
            Store.sweepLayers()
        }
        let root = try Build.Builder.stageStore(stage)
        #expect(root.mkdir("/unique-" + UUID().uuidString, mode: 0o755) == 0)
        try Build.Builder.cacheStore(&stage, detail: "test cache hit")
        let originalTime = ImageTimes.fileTime(Build.Builder.cachePath(stage.key))
        let originalMetadata = CacheMetadata.read(Build.Builder.cacheUsagePath(stage.key), entry: Build.Builder.cachePath(stage.key))
        let id = String(try #require(stage.diffs.last).dropFirst(7))
        let rawFilter = "id==" + id
        let filter = try CacheFilter([rawFilter])
        let old = CacheMetadata(lastUsed: Date(timeIntervalSince1970: 1000), count: originalMetadata.count, detail: originalMetadata.detail)
        try JSONEncoder().encode(old).write(to: URL(fileURLWithPath: Build.Builder.cacheUsagePath(stage.key)), options: .atomic)
        #expect(try Build.Builder.cacheHit(&stage))
        #expect(ImageTimes.fileTime(Build.Builder.cachePath(stage.key)) == originalTime)
        let record = try #require(BuildCoordinator.diskUsage(filter: filter).records.first)
        #expect(record.inUse && record.usageCount == 2)
        #expect(record.detail == "test cache hit")
        #expect(CacheFilter.date(record.lastUsed) > old.lastUsed)
        #expect(try BuildCoordinator.prune(request(rawFilter, all: true)).isEmpty)
        #expect(Store.exists(Build.Builder.cachePath(stage.key)))
        Store.unpin(b.pin)
        #expect(try BuildCoordinator.prune(request(rawFilter, age: 86_400_000_000_000)).isEmpty)
        #expect(try BuildCoordinator.prune(request(rawFilter)).contains { $0.id == id })
        #expect(!Store.exists(Build.Builder.cachePath(stage.key)))
    }

    @Test func selectivePruneRetainsLayersReferencedByUnmatchedChildren() throws {
        let b = Build.Builder()
        b.sdir = TestEnv.dir("cache-dependency")
        defer {
            Store.rmrf(b.sdir)
            Store.unpin(b.pin)
        }
        var stage = try b.fromStage("scratch")
        let keys = (0..<2).map { _ in Store.sha256(Data(UUID().uuidString.utf8)) }
        defer {
            Store.withLock("lcache") { for key in keys { _ = Store.removeBuildSnapshot(key) } }
            Store.sweepLayers()
        }
        for key in keys {
            stage.key = key
            #expect(try Build.Builder.stageStore(stage).mkdir("/unique-" + UUID().uuidString, mode: 0o755) == 0)
            try Build.Builder.cacheStore(&stage)
        }
        Store.unpin(b.pin)
        let parent = String(stage.diffs[0].dropFirst(7))
        let child = String(stage.diffs[1].dropFirst(7))
        #expect(try BuildCoordinator.prune(request("id==" + parent)).isEmpty)
        #expect(Store.exists(Build.Builder.cachePath(keys[0])))
        #expect(Store.exists(Build.Builder.cachePath(keys[1])))
        #expect(try BuildCoordinator.prune(request("id==" + child)).map(\.id) == [child])
        #expect(Store.exists(Build.Builder.cachePath(keys[0])))
        #expect(!Store.exists(Build.Builder.cachePath(keys[1])))
        #expect(Store.exists(Store.home + "/layers/" + parent))
        #expect(try BuildCoordinator.prune(request("id==" + parent)).map(\.id) == [parent])
    }

    @Test func cacheMountUsageAndPruneRespectSharedUsers() throws {
        let b = Build.Builder()
        let mount = Build.Mount(type: "cache", target: "/cache", id: UUID().uuidString, sharing: "shared")
        let paths = Store.cachePaths(mount.id)
        let id = "mount-" + (paths.old as NSString).lastPathComponent
        var undo: [() -> Void] = []
        defer {
            undo.reversed().forEach { $0() }
            Store.removeRoot(paths.old)
            Store.removeRoot(paths.store)
            unlink(paths.old + ".usage")
        }
        let path = try b.cacheMount(mount, undo: &undo)
        let predicate = "type==exec.cachemount,id==" + id
        let filter = try CacheFilter([predicate])
        let live = try #require(BuildCoordinator.diskUsage(filter: filter).records.first)
        #expect(live.inUse && live.mutable && live.usageCount == 1)
        #expect(try BuildCoordinator.prune(request(predicate, all: true)).isEmpty)
        #expect(Store.exists(path))
        undo.reversed().forEach { $0() }
        undo.removeAll()
        let idle = try #require(BuildCoordinator.diskUsage(filter: filter).records.first)
        #expect(!idle.inUse && idle.size > 0)
        #expect(try BuildCoordinator.prune(request(predicate)).map(\.id) == [id])
        #expect(!Store.exists(path))
    }
}
