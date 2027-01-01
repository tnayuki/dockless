// LLB worker operations against a temporary image store.
import CryptoKit
import Darwin
import DocklessKit
import Foundation
import Testing

@testable import DklCore

@Suite(.serialized) struct BuilderTests {
    init() { TestEnv.image("unit/build-base:1", files: ["base.txt": "base\n"], config: ["Env": ["PATH=/usr/bin:/bin"], "WorkingDir": "/", "Labels": ["base": "1"]]) }

    // a context directory with these files; a Dockerfile among them
    func context(_ files: [String: String]) -> String {
        let d = TestEnv.dir("ctx")
        for (rel, text) in files {
            Store.mkdirs(("\(d)/\(rel)" as NSString).deletingLastPathComponent)
            try! text.write(toFile: "\(d)/\(rel)", atomically: true, encoding: .utf8)
        }
        return d
    }

    // A host directory as a reference first layer, independent of the builder.
    func fixtureLayer(_ root: String) throws -> String {
        try Store.withLayersLock(exclusive: false) {
            let layer = try Layers.commit(parent: nil, upper: root, chains: Store.home + "/chains")
            Store.pin("build", [layer.chain], layers: [layer.diff])
            return layer.diff
        }
    }
    // an image's tree (written out to look at; none for an image without layers) and config
    func image(_ tag: String) -> (root: String, config: [String: Any]) {
        let dir = Store.imageDir(tag) ?? "/nonexistent"
        let cfg = API.load("\(dir)/config.json")?["config"] as? [String: Any] ?? [:]
        if let lower = Store.lower(ofImage: dir) {
            let out = TestEnv.dir("image") + "/root"
            Layers.export(lower: lower, upper: nil, "/", to: out)
            return (out, cfg)
        }
        return (TestEnv.dir("image"), cfg)
    }
    func read(_ p: String) -> String? { try? String(contentsOfFile: p, encoding: .utf8) }

    @Test func symbolicCopyModes() throws {
        typealias Mode = Build.Builder.CopyMode
        #expect(try Mode("u=rw,go=r").apply(0o777) == 0o644)
        #expect(try Mode("+w").apply(0o444) == 0o666)
        #expect(try Mode("a+X").apply(0o644) == 0o644)
        #expect(try Mode("a+X").apply(S_IFDIR | 0o644) == 0o755)
        #expect(try Mode("a+X").apply(0o744) == 0o755)
        #expect(try Mode("g=u-w,o=").apply(0o747) == 0o750)
        #expect(try Mode("u+s,g+s,+t").apply(0o755) == 0o7755)
        for invalid in ["", "a", "a+r,", "a+z", "a=888"] { #expect(throws: Failure.self) { try Mode(invalid) } }
    }

    @Test func provenanceOmitsProxyArguments() throws {
        let options = ["build-arg:HTTP_PROXY": "http://private.invalid", "build-arg:no_proxy": "private.invalid", "build-arg:PUBLIC": "visible"]
        let capture = BuildProvenance(options: options, definition: Data())
        let predicate = try capture.predicate(record: Bk_HistoryRecord(), arch: "arm64", sources: BuildSources())
        let text = String(decoding: try JSONSerialization.data(withJSONObject: predicate), as: UTF8.self)
        #expect(text.contains("visible") && !text.contains("private.invalid"))
    }

    @Test func inlineCacheRecords() throws {
        let inline = Bk_Exporter.with { $0.kind = "inline" }
        try ExternalCache.validate(inline, export: true)
        #expect(throws: Failure.self) { try ExternalCache.validate(inline, export: false) }
        let cache = ExternalCache(exports: [inline])
        let first = "sha256:" + Store.sha256(Data("base".utf8))
        let last = "sha256:" + Store.sha256(Data("last".utf8))
        let key = Store.sha256(Data("op".utf8))
        let other = Store.sha256(Data("unrelated".utf8))
        cache.collect(Build.Stage(key: key, diffs: [first, last]))
        cache.collect(Build.Stage(key: other, diffs: [last]))
        #expect(try cache.inlineCache(for: [], arch: "arm64") == nil)
        #expect(try cache.inlineCache(for: [first], arch: "arm64") == nil)
        #expect(try cache.inlineCache(for: [first, last], arch: "amd64") == nil)
        let value = try #require(try cache.inlineCache(for: [first, last], arch: "arm64"))
        let cfg = ExternalCache.Descriptor(mediaType: "application/vnd.oci.image.config.v1+json", digest: first, size: 100)
        let manifest = ExternalCache.Manifest(config: cfg, layers: [last, first].map { .init(mediaType: ExternalCache.layerType, digest: $0, size: 10) })
        func decode(_ diffs: [String], _ encoded: String?) throws -> ExternalCache.Index {
            var doc: [String: Any] = ["rootfs": ["type": "layers", "diff_ids": diffs] as [String: Any]]
            doc["moby.buildkit.cache.v0"] = encoded
            return try ExternalCache.Index.decode(JSONSerialization.data(withJSONObject: doc), manifest: manifest)
        }
        let index = try decode([first, last], value)
        #expect(index.records.map { $0.digest } == ["sha256:" + key])
        #expect(index.records.first?.layers?.first?.layer == 1)
        #expect(index.layers.map { $0.parent } == [-1, 0])
        #expect(index.layers.map { $0.blob } == [last, first])
        #expect(index.layers.map { $0.annotations.diffID } == [first, last])
        let merged = try #require(try cache.inlineCache(for: [first, last], arch: "arm64", mergingThrough: 1))
        let bytes = try #require(Data(base64Encoded: merged))
        let records = try JSONDecoder().decode([ExternalCache.Record].self, from: bytes)
        #expect(records.first?.layers?.first?.layer == 0)
        #expect(try decode([first, last], nil).records.isEmpty)
        // the layers' times: the history's items with layers, in order (as BuildKit's import reads them)
        var timed: [String: Any] = ["rootfs": ["type": "layers", "diff_ids": [first, last]] as [String: Any], "moby.buildkit.cache.v0": value]
        timed["history"] = [["created": "2025-01-01T00:00:00Z"], ["created": "2026-01-01T00:00:00Z", "empty_layer": true], ["created": "2026-12-17T00:00:00Z"]]
        let withTimes = try ExternalCache.Index.decode(JSONSerialization.data(withJSONObject: timed), manifest: manifest)
        #expect(withTimes.layers.map { $0.annotations.createdAt } == ["2025-01-01T00:00:00Z", "2026-12-17T00:00:00Z"])
        #expect(index.layers.map { $0.annotations.createdAt } == [nil, nil])
        #expect(throws: Failure.self) { try decode([first], value) }
        #expect(throws: Failure.self) { try decode([first, last], "invalid!") }
    }

    @Test func historyRoundTrip() throws {
        let record = Bk_HistoryRecord.with {
            $0.ref = "../" + UUID().uuidString
            $0.created = BuildHistory.now()
            $0.completed = BuildHistory.now()
            $0.attrs = BuildHistory.attributes([
                "build-arg:BUILDKIT_BUILD_NAME": "demo", "build-arg:OTHER": "omitted",
                "input:context": "https://user:pass@example.org/demo.git?ref=branch&extra=omitted",
            ])
            $0.error.code = 13
            $0.error.message = "Build failed"
        }
        #expect(record.attrs == ["build-arg:BUILDKIT_BUILD_NAME": "demo", "input:context": "https://example.org/demo.git?ref=branch"])
        let query = Bk_HistoryQuery.with { $0.ref = record.ref }
        try BuildHistory.save(record)
        #expect(try BuildHistory.list(query, active: []) == [record])
        var update = Bk_HistoryUpdate.with {
            $0.ref = record.ref
            $0.pinned = true
        }
        try BuildHistory.update(update)
        update.finalize = true
        update.pinned = false
        try BuildHistory.update(update)
        let saved = try #require(BuildHistory.list(query, active: []).first)
        #expect(saved.pinned && saved.generation == 2 && saved.error.code == 13)
        update.remove = true
        try BuildHistory.update(update)
        #expect(try BuildHistory.list(query, active: []).isEmpty)
    }

    @Test func historyLogLifecycle() throws {
        let record = Bk_HistoryRecord.with {
            $0.ref = UUID().uuidString
            $0.created = BuildHistory.now()
            $0.completed = BuildHistory.now()
        }
        var log = BuildLog()
        let event = Bk_Progress.with { $0.vertices = [Bk_Vertex.with { $0.digest = record.ref }] }
        let line = Bk_Progress.with { $0.logs = [Bk_VertexLog.with { $0.msg = Data("hello".utf8) }] }
        log.append(event)
        log.append(line)
        log.append(Bk_Progress.with { $0.logs = [Bk_VertexLog.with { $0.msg = Data(count: BuildLog.limit) }] })
        #expect(log.truncated)
        try BuildHistory.save(record, log: log)
        let bytes = try #require(try BuildHistory.log(record.ref))
        var seen = [Bk_Progress]()
        try BuildLog.replay(bytes) { seen.append($0) }
        #expect(seen == [event, line])
        #expect(throws: Failure.self) { try BuildLog.replay(bytes.dropLast()) { _ in } }
        #expect(throws: Failure.self) { try BuildLog.replay(Data([1, 0])) { _ in } }
        let query = Bk_HistoryQuery.with { $0.ref = record.ref }
        let saved = try #require(BuildHistory.list(query, active: []).first)
        #expect(saved.logs.annotations["io.dockless.truncated"] == "true")
        try BuildHistory.update(
            Bk_HistoryUpdate.with {
                $0.ref = record.ref
                $0.remove = true
            })
        #expect(try BuildHistory.log(record.ref) == nil)
        #expect(throws: (any Error).self) { try BuildHistory.content(Bk_ContentRead.with { $0.digest = saved.logs.digest }) }
    }

    @Test func provenanceContentLifecycle() throws {
        let record = Bk_HistoryRecord.with {
            $0.ref = UUID().uuidString
            $0.frontend = "dockerfile.v0"
            $0.attrs = ["build-arg:PRIVATE": "omitted"]
            $0.created = BuildHistory.now()
            $0.completed = BuildHistory.now()
        }
        let query = Bk_HistoryQuery.with { $0.ref = record.ref }
        let remove = Bk_HistoryUpdate.with {
            $0.ref = record.ref
            $0.remove = true
        }
        defer { try? BuildHistory.update(remove) }
        try BuildHistory.save(record, architectures: ["arm64", "amd64"])
        let history = try #require(BuildHistory.list(query, active: []).first)
        #expect(!history.hasResult)
        #expect(Set(history.results.keys) == ["linux/arm64", "linux/amd64"])
        let arm = try #require(history.results["linux/arm64"]?.attestations.first)
        let amd = try #require(history.results["linux/amd64"]?.attestations.first)
        let request = Bk_ContentRead.with { $0.digest = arm.digest }
        let data = try BuildHistory.content(request)
        #expect(arm.digest == "sha256:" + Store.sha256(data))
        #expect(arm.size == data.count)
        #expect(!String(decoding: data, as: UTF8.self).contains("omitted"))
        var range = request
        range.offset = 4
        range.size = 3
        #expect(try BuildHistory.content(range) == data.subdata(in: 4..<7))
        range.size = Int64.max
        #expect(try BuildHistory.content(range) == data.dropFirst(4))
        range.offset = -1
        #expect(throws: Failure.self) { try BuildHistory.content(range) }
        try BuildHistory.save(record, architectures: ["arm64"])
        let single = try #require(BuildHistory.list(query, active: []).first)
        #expect(single.result.attestations == [arm])
        #expect(try BuildHistory.content(request) == data)
        #expect(throws: (any Error).self) { try BuildHistory.content(Bk_ContentRead.with { $0.digest = amd.digest }) }
        try BuildHistory.update(remove)
        #expect(throws: (any Error).self) { try BuildHistory.content(request) }
    }

    @Test func maxProvenanceCapturesGraphAndRejectsCredentials() throws {
        let record = Bk_HistoryRecord.with {
            $0.ref = "example"
            $0.frontend = "dockerfile.v0"
            $0.created = BuildHistory.now()
            $0.completed = BuildHistory.now()
        }
        let definition = try BuildSources.snapshotDefinition(String(repeating: "1", count: 64), arch: "arm64")
        let options = ["build-arg:VERSION": "2", "session": "unused-session", "attest:provenance": "mode=max"]
        let capture = BuildProvenance(options: options, definition: definition)
        let predicate = try capture.predicate(record: record, arch: "arm64", sources: BuildSources())
        let build = try #require(predicate["buildDefinition"] as? BuildProvenance.JSON)
        let params = try #require(build["internalParameters"] as? BuildProvenance.JSON)
        #expect(params["targetPlatform"] as? String == "linux/arm64")
        let config = try #require(params["buildConfig"] as? BuildProvenance.JSON)
        let steps = try #require(config["llbDefinition"] as? [BuildProvenance.JSON])
        #expect(steps.count == 1)
        let json = String(decoding: try JSONSerialization.data(withJSONObject: predicate), as: UTF8.self)
        #expect(json.contains("build-arg:VERSION"))
        #expect(!json.contains("unused-session"))
        let unsafe = BuildProvenance(options: ["context": "https://user:password@example.org/archive"], definition: definition)
        #expect(throws: Failure.self) { try unsafe.predicate(record: record, arch: "arm64", sources: BuildSources()) }
    }

    @Test func httpSourceSnapshot() throws {
        let sources = BuildSources()
        let url = "https://example.org/context"
        let bytes = Data("first".utf8)
        let digest = "sha256:" + Store.sha256(bytes)
        let original = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try bytes.write(to: original)
        defer { try? FileManager.default.removeItem(at: original) }
        let path = try sources.http(url, checksum: nil) { (original.path, digest) }
        try Data("changed".utf8).write(to: original)
        let reused = try sources.http(url, checksum: digest) { throw Failure("duplicate request") }
        #expect(path == reused)
        #expect(try Data(contentsOf: URL(fileURLWithPath: reused)) == bytes)
        #expect(throws: Failure.self) {
            try sources.http(url, checksum: "sha256:" + String(repeating: "0", count: 64)) { (original.path, digest) }
        }
    }

    @Test func taggedDigestReference() {
        let digest = "sha256:" + String(repeating: "a", count: 64)
        let ref = Store.Ref("localhost:5000/acme/base:v1@" + digest)
        #expect(ref.registry == "localhost:5000")
        #expect(ref.repo == "acme/base")
        #expect(ref.tag == digest)
    }

    @Test func evaluationRunsOnceAndRetainsFailures() throws {
        var calls = 0
        let pending = BuildEvaluation {
            calls += 1
            return "image"
        }
        #expect(calls == 0)
        #expect(try pending.value() == "image")
        #expect(try pending.value() == "image")
        #expect(calls == 1)
        let failed = BuildEvaluation {
            calls += 1
            throw Failure("failed")
        }
        #expect(throws: Failure.self) { try failed.value() }
        #expect(throws: Failure.self) { try failed.value() }
        #expect(calls == 2)
    }

    @Test func linkedTargetUsesCompletedImage() throws {
        let dir = try #require(Store.imageDir("unit/build-base:1"))
        let id = (dir as NSString).lastPathComponent
        let arch = Store.arch(ofImage: dir)
        let definition = try BuildSources.snapshotDefinition(id, arch: arch)
        let b = Build.Builder()
        let (_, result) = try b.solve(LLBGraph(definition), noCache: true)
        let output = Store.home + "/i/" + result
        #expect(Store.diffIDs(ofImage: output) == Store.diffIDs(ofImage: dir))
        let invalid = try LLBGraph(BuildSources.snapshotDefinition("../bad", arch: arch))
        #expect(throws: Failure.self) { try Build.Builder().solve(invalid, noCache: true) }
    }

    // a frontend's solve: its result held under the frontend's pin, not an image; the frontend's image
    // of it the only one registered
    @Test func frontendSolveRegistersOnlyTheFrontendImage() throws {
        let dir = try #require(Store.imageDir("unit/build-base:1"))
        let arch = Store.arch(ofImage: dir)
        let definition = try BuildSources.snapshotDefinition((dir as NSString).lastPathComponent, arch: arch)
        let pin = "frontend-" + UUID().uuidString
        defer { Store.unpin(pin) }
        let images = { Set((try? FileManager.default.contentsOfDirectory(atPath: Store.home + "/i")) ?? []) }
        let before = images()
        let b = Build.Builder()
        b.holdResult = pin
        let (_, ref) = try b.solve(LLBGraph(definition), noCache: true)
        let held = try #require(b.held)
        #expect(!images().subtracting(before).contains(ref))  // (other suites' images may come meanwhile)
        #expect(Store.sha256(held.config) == ref)
        #expect(held.chain.map { ($0 as NSString).lastPathComponent } == Store.lower(ofImage: dir).map { ($0 as NSString).lastPathComponent })
        let pins = (try? String(contentsOfFile: "\(Store.home)/pins/\(getpid())-\(pin)", encoding: .utf8)) ?? ""
        #expect(held.chain.map { pins.contains("chains/" + ($0 as NSString).lastPathComponent + "\n") } == true)
        let config = try JSONSerialization.data(withJSONObject: ["architecture": arch, "os": "linux", "config": ["Cmd": ["sh"]]])
        let id = try DockerfileFrontend.register(ref, ["containerimage.config": config], held: held)
        defer { _ = Store.removeImage(id) }
        #expect(images().contains(id) && !images().subtracting(before).contains(ref))
        #expect(Store.diffIDs(ofImage: Store.home + "/i/" + id) == Store.diffIDs(ofImage: dir))
        #expect(Store.lower(ofImage: Store.home + "/i/" + id) == Store.lower(ofImage: dir))
    }

    @Test func gatewayReadsOnlyRegularFilesInSource() throws {
        let dir = context(["sub/marker": "0123456789"])
        var req = Bk_Read.with { $0.path = "/sub/marker" }
        #expect(try BuildSources.statFile(req, from: dir).stat.size == 10)
        req.range.offset = 3
        req.range.length = 4
        #expect(try BuildSources.read(req, from: dir).data == Data("3456".utf8))
        req.range.offset = -1
        #expect(throws: Failure.self) { try BuildSources.read(req, from: dir) }
        req.clearRange()
        try FileManager.default.createSymbolicLink(atPath: dir + "/link", withDestinationPath: dir + "/sub")
        req.path = "link/marker"
        #expect(throws: Failure.self) { try BuildSources.read(req, from: dir) }
        req.path = "link"
        #expect(throws: Failure.self) { try BuildSources.statFile(req, from: dir) }
        req.path = "sub"
        #expect(throws: Failure.self) { try BuildSources.read(req, from: dir) }
    }

    @Test func cacheUsageCountsEachStoredLayerOnce() throws {
        let diff = try fixtureLayer(context(["unique": UUID().uuidString]))
        defer { Store.unpin("build") }
        let keys = (0..<2).map { _ in Store.sha256(Data(UUID().uuidString.utf8)) }
        Store.mkdirs(Store.home + "/b/lcache")
        defer { for key in keys { unlink(Build.Builder.cachePath(key)) } }
        for key in keys {
            try (diff + "\nsha256:" + diff + "\n").write(toFile: Build.Builder.cachePath(key), atomically: true, encoding: .utf8)
        }
        let matches = BuildCoordinator.diskUsage().records.filter { $0.id == diff }
        #expect(matches.count == 1)
        #expect((matches.first?.size ?? 0) > 0)
    }

    @Test func pruneKeepsSharedCacheUntilAll() throws {
        let base = try #require(Store.imageDir("unit/build-base:1"))
        let shared = try #require(Store.diffIDs(ofImage: base).last)
        let other = try fixtureLayer(context(["unique": UUID().uuidString]))
        defer { Store.unpin("build") }
        let keys = [shared, "sha256:" + other].map { Store.sha256(Data($0.utf8)) }
        Store.mkdirs(Store.home + "/b/lcache")
        for (key, diff) in zip(keys, [shared, "sha256:" + other]) {
            try (String(diff.dropFirst(7)) + "\n" + diff + "\n").write(toFile: Build.Builder.cachePath(key), atomically: true, encoding: .utf8)
            Store.mkdirs(Build.Builder.createdDir(key))
        }
        let removed = BuildCoordinator.prune(all: false)
        #expect(removed.contains { $0.id == other })
        #expect(!removed.contains { $0.shared })
        #expect(Store.exists(Build.Builder.cachePath(keys[0])))
        #expect(Store.exists(Build.Builder.createdDir(keys[0])))
        #expect(!Store.exists(Build.Builder.cachePath(keys[1])))
        #expect(!Store.exists(Build.Builder.createdDir(keys[1])))
        #expect(BuildCoordinator.prune(all: true).contains { "sha256:" + $0.id == shared })
        #expect(!Store.exists(Build.Builder.cachePath(keys[0])))
        #expect(Store.exists(Store.home + "/layers/" + shared.dropFirst(7)))
    }

    // FileActionCopy from solver/pb/ops.proto. These tests supply the LLB operation
    // that a frontend would send, so the worker decodes the options and selects the input.
    private func fileCopy(
        _ b: Build.Builder, _ stage: Build.Stage, _ path: String, _ destination: String,
        mode: Int = -1, owner: (Int, Int)? = nil, unpack: Bool = false, wildcard: Bool = false,
        exclude: [String] = [], include: [String] = [], required: [String] = [], follow: Bool = false
    ) throws {
        func varint(_ value: Int) -> Data {
            var n = UInt64(bitPattern: Int64(value))
            var bytes = Data()
            while n >= 128 {
                bytes.append(UInt8(n & 127) | 128)
                n >>= 7
            }
            bytes.append(UInt8(n))
            return bytes
        }
        func number(_ field: Int, _ value: Int) -> Data { varint(field << 3) + varint(value) }
        func bytes(_ field: Int, _ value: Data) -> Data { varint(field << 3 | 2) + varint(value.count) + value }

        var op = bytes(1, Data(path.utf8)) + bytes(2, Data(destination.utf8))
        if let (uid, gid) = owner { op += bytes(3, bytes(1, number(2, uid)) + bytes(2, number(2, gid))) }
        op += number(4, mode)
        if follow { op += number(5, 1) }  // followSymlink
        op += number(6, 1)  // dirCopyContents
        if unpack { op += number(7, 1) }
        op += number(8, 1)  // createDestPath
        if wildcard { op += number(9, 1) }
        op += number(11, -1)  // timestamp
        for p in include { op += bytes(12, Data(p.utf8)) }
        for p in exclude { op += bytes(13, Data(p.utf8)) }
        for p in required { op += bytes(16, Data(p.utf8)) }
        let action = number(1, -1) + number(2, 0) + bytes(4, op)
        if b.dir.isEmpty { b.dir = TestEnv.dir("fileop") }
        try b.applyFiles([action], inputs: [0], to: stage)
    }

    // Freeze the fixture in an input layer, independently of the destination store.
    private func localInput(_ b: Build.Builder, file: String? = nil) throws {
        var root = b.ctx
        if let file {
            root = TestEnv.dir("input")
            try FileManager.default.copyItem(atPath: b.ctx + "/" + file, toPath: root + "/" + file)
        }
        let diff = try fixtureLayer(root)
        let chain = Store.home + "/chains/" + diff
        var src = Build.Stage(root: TestEnv.dir("source") + "/root", chain: chain, diffs: ["sha256:" + diff])
        try Build.Builder.resetRoot(&src)
        b.stages = [src]
    }

    private func unpack(_ b: Build.Builder, _ stage: Build.Stage, _ file: String, into destination: String) throws {
        try localInput(b, file: file)
        try fileCopy(b, stage, "/" + file, destination, unpack: true)
    }

    // another output's epoch over an unclamped image: the base image's history, its metadata items
    // after its last layer too, keeps its times; the build's own are clamped
    @Test func clampedKeepsTheBaseHistory() throws {
        let base = TestEnv.image("unit/clamp-base:1")
        defer { _ = Store.removeImage("unit/clamp-base:1") }
        let dir = "\(Store.home)/i/\(base)"
        let diffs = Store.diffIDs(ofImage: dir)
        let config: [String: Any] = [
            "architecture": "arm64", "os": "linux", "config": [String: Any](), "created": "2026-06-01T00:00:00Z",
            "rootfs": ["type": "layers", "diff_ids": diffs],
            "history": [
                ["created": "2025-01-01T00:00:00Z", "created_by": "ADD rootfs"],
                ["created": "2025-01-01T00:00:01Z", "created_by": "CMD [\"sh\"]", "empty_layer": true],
                ["created": "2026-06-01T00:00:00Z", "created_by": "ENV A=1", "empty_layer": true],
            ],
        ]
        let id = try Store.registerLayers(
            chain: Store.lower(ofImage: dir), config: JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), tag: "unit/clamp:1")
        defer { _ = Store.removeImage("unit/clamp:1") }
        ImageTimes.writeNumber(2, ImageTimes.baseHistoryFile, to: "\(Store.home)/i/\(id)")
        #expect(try ImageTimes.clamped(id, epoch: nil) == id)
        let clamped = try ImageTimes.clamped(id, epoch: 1_600_000_000)
        defer { _ = Store.removeImage(clamped) }
        let history = API.imageConfigJSON(clamped)["history"] as? [[String: Any]] ?? []
        #expect(history.map { $0["created"] as? String } == ["2025-01-01T00:00:00Z", "2025-01-01T00:00:01Z", "2020-09-13T12:26:40Z"])
        #expect(API.imageConfigJSON(clamped)["created"] as? String == "2020-09-13T12:26:40Z")
        #expect(ImageTimes.readNumber(ImageTimes.baseHistoryFile, "\(Store.home)/i/\(clamped)") == 2)
    }

    // an image a build makes only on the way to its outputs (an exporter's times) is held: it goes when
    // the build lets it go, unless it was there before, another build holds it too, something else
    // registered it since or a reference names it
    @Test func heldImagesGoUnlessKept() throws {
        let base = TestEnv.image("unit/held-base:1")
        defer { _ = Store.removeImage("unit/held-base:1") }
        let dir = "\(Store.home)/i/\(base)"
        let chain = Store.lower(ofImage: dir)
        func config(_ label: String) throws -> Data {
            let c: [String: Any] = [
                "architecture": "arm64", "os": "linux", "config": ["Labels": ["held": label]],
                "rootfs": ["type": "layers", "diff_ids": Store.diffIDs(ofImage: dir)],
            ]
            return try JSONSerialization.data(withJSONObject: c, options: [.sortedKeys])
        }
        let label = UUID().uuidString
        func register(_ name: String, hold: String?) throws -> String {
            try Store.registerLayers(chain: chain, config: config(label + name), tag: nil, hold: hold)
        }
        func exists(_ id: String) -> Bool { Store.isImage("\(Store.home)/i/\(id)") }
        // made and let go: gone
        let made = try register("made", hold: "one")
        #expect(exists(made))
        Store.releaseImage(made, hold: "one")
        #expect(!exists(made) && exists(base))
        // there before: kept
        let before = try register("before", hold: nil)
        defer { _ = Store.removeImage(before) }
        #expect(try register("before", hold: "one") == before)
        Store.releaseImage(before, hold: "one")
        #expect(exists(before))
        // registered by something else since, or kept as an output: kept
        let claimed = try register("claimed", hold: "one")
        defer { _ = Store.removeImage(claimed) }
        _ = try register("claimed", hold: nil)
        Store.releaseImage(claimed, hold: "one")
        #expect(exists(claimed))
        let output = try register("output", hold: "one")
        defer { _ = Store.removeImage(output) }
        Store.keepImage(output)
        Store.releaseImage(output, hold: "one")
        #expect(exists(output))
        // held by two builds: gone with the second
        let shared = try register("shared", hold: "one")
        _ = try register("shared", hold: "two")
        Store.releaseImage(shared, hold: "one")
        #expect(exists(shared))
        Store.releaseImage(shared, hold: "two")
        #expect(!exists(shared))
        // a reference names it: kept
        let named = try register("named", hold: "one")
        Store.setRef("unit/held-named:1", named)
        defer { _ = Store.removeImage("unit/held-named:1") }
        Store.releaseImage(named, hold: "one")
        #expect(exists(named))
        // another output's epoch: the clamped image held, the image it was made of left as it is
        let clamped = try ImageTimes.clamped(before, epoch: 1_600_000_000, hold: "one")
        #expect(clamped != before && exists(clamped))
        Store.releaseImage(clamped, hold: "one")
        #expect(!exists(clamped) && exists(before))
        // a metadata-only image an unclamped solve made with a null time: clamped, the epoch's time,
        // the image that epoch alone makes
        var meta: [String: Any] = [
            "architecture": "arm64", "os": "linux", "config": ["Labels": ["held": label + "meta"]], "rootfs": ["type": "layers", "diff_ids": [String]()],
            "history": [["created_by": "LABEL held", "empty_layer": true]],
        ]
        var unclamped = meta
        ImageTimes.patch(&unclamped, layers: 0, layerTime: nil, epoch: nil, base: nil)
        #expect(unclamped["created"] is NSNull)
        let null = try Store.registerLayers(chain: nil, config: JSONSerialization.data(withJSONObject: unclamped, options: [.sortedKeys, .withoutEscapingSlashes]), tag: nil)
        defer { _ = Store.removeImage(null) }
        let late = try ImageTimes.clamped(null, epoch: 1_600_000_000)
        defer { _ = Store.removeImage(late) }
        ImageTimes.patch(&meta, layers: 0, layerTime: nil, epoch: 1_600_000_000, base: nil)
        #expect(API.imageConfigJSON(late)["created"] as? String == "2020-09-13T12:26:40Z")
        #expect(late == Store.sha256(try JSONSerialization.data(withJSONObject: meta, options: [.sortedKeys, .withoutEscapingSlashes])))
    }

    @Test func scratchCache() throws {
        let b = Build.Builder()
        b.dir = TestEnv.dir("scratch")
        b.sdir = b.dir
        b.stages = [try b.fromStage("scratch")]
        var old = "scratch"
        Build.Builder.keyNext(&old, "")
        #expect(b.stages[0].key != old)
        var st = try b.fromStage("scratch")
        let bind = Build.Mount(target: "/mnt", input: 0)
        let volumes = try b.prepareMounts(st, [bind])
        defer { volumes.undo.reversed().forEach { $0() } }
        let root = String(try #require(volumes.volumes.first).prefix { $0 != ":" })
        #expect(try FileManager.default.contentsOfDirectory(atPath: root).isEmpty)
        #expect(Layers.isStore(st.root) && Layers.isStore(b.stages[0].root))
        st.key = UUID().uuidString
        defer { Store.unpin("build") }
        try Build.Builder.cacheStore(&st)
        // a step that changed nothing: BuildKit's empty layer
        let empty = "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"
        #expect(read(Build.Builder.cachePath(st.key))?.hasSuffix("\n\(empty)\n") == true)
        #expect(st.diffs == [empty])
        let chain = st.chain
        try fileCopy(b, st, "/", "/out")
        #expect(try Build.Builder.stageStore(st).mode("/out") & 0o777 == 0o755)
        let hit = try Build.Builder.cacheHit(&st)
        try #require(hit)
        #expect(st.chain == chain && st.diffs == [empty])
        #expect(try Build.Builder.stageStore(st).isEmpty)
        #expect(st.lower == (try Store.effectiveLower(chain)))
    }

    @Test func ownerRanges() throws {
        let b = Build.Builder()
        b.ctx = context(["f": "payload"])
        b.sdir = TestEnv.dir("owners")
        let st = try b.fromStage("scratch")
        defer { Store.unpin("build") }
        try localInput(b)
        let max = Int(UInt32.max)
        for owner in [(-1, 0), (0, -1), (max + 1, 0), (0, max + 1), (Int.max, 0)] {
            #expect(throws: Failure.self) { try fileCopy(b, st, "/f", "/f", owner: owner) }
        }
        try fileCopy(b, st, "/f", "/f", owner: (max, 0))
        #expect(Layers.read(lower: st.lower, upper: st.root, "/f") == "payload")
        var mount = Build.Mount(type: "cache", target: "/x")
        mount.gid = Int(UInt32.max) + 1
        #expect(throws: Failure.self) { try b.makeCache(mount, at: b.sdir + "/cache") }
    }

    @Test func workdirHostPathLimit() throws {
        let b = Build.Builder()
        b.sdir = TestEnv.dir("workdir")
        let st = try b.fromStage("scratch")
        let prefix = String(repeating: "/" + String(repeating: "a", count: 99), count: 8)
        let path = prefix + "/" + String(repeating: "b", count: Int(PATH_MAX) - st.root.utf8.count - prefix.utf8.count - 2)
        #expect(Layers.up(lower: st.lower, upper: st.root, path, mkdirs: true) == st.root + path)
        #expect(Layers.up(lower: st.lower, upper: st.root, path + "b", mkdirs: true) == nil)
    }

    @Test func deepStoreWalks() throws {
        let b = Build.Builder()
        b.sdir = TestEnv.dir("deep")
        let stage = try b.fromStage("scratch")
        let root = stage.root
        let lower = stage.lower
        let path = "/tree" + String(repeating: "/d", count: 200)
        try #require(Layers.up(lower: lower, upper: root, path, mkdirs: true) != nil)
        let dst = TestEnv.dir("export") + "/root"
        let done = DispatchSemaphore(value: 0)
        defer { Store.unpin("build") }
        Thread.detachNewThread {
            defer { done.signal() }
            let fd = open("/dev/null", O_WRONLY)
            defer { close(fd) }
            #expect(Layers.tar(lower: lower, upper: root, "/tree", top: "tree", to: fd))
            #expect(Layers.export(lower: lower, upper: root, "/", to: dst))
            #expect(Store.isDir(dst + path))
            do {
                try Store.withLayersLock(exclusive: false) {
                    let chains = Store.home + "/chains"
                    let layer = try Layers.commit(parent: nil, upper: root, chains: chains)
                    Store.pin("build", [layer.chain], layers: [layer.diff])
                    let chain = chains + "/" + layer.chain
                    #expect(Layers.has(lower: chain, path))
                    #expect(Layers.tar(lower: chain, upper: nil, "/tree", top: "tree", to: fd))
                    let copy = TestEnv.dir("copy")
                    try #require(Layers.createStore(copy, dev: false))
                    #expect(Layers.up(lower: chain, upper: copy, "/tree", all: true) != nil)
                    #expect(try Layers.Stage(lower: lower, upper: copy).mode(path) & UInt32(S_IFMT) == UInt32(S_IFDIR))
                }
            } catch { Issue.record(error) }
        }
        done.wait()
    }

    @Test func scratchFirstLayer() throws {
        let b = Build.Builder()
        b.ctx = context(["tool": "payload"])
        b.sdir = TestEnv.dir("scratch")
        var st = try b.fromStage("scratch")
        let plain = context(["tool": "payload"])
        try #require(chmod(plain + "/tool", 0o755) == 0)
        try #require(setxattr(plain + "/tool", "dev.tnayuki.dockless.owner", "42:43", 5, 0, XATTR_NOFOLLOW) == 0)
        try localInput(b)
        try fileCopy(b, st, "/tool", "/tool", mode: 0o755, owner: (42, 43))
        // COPY keeps the source's time (to the second, as layers carry it). Compare the two tar streams at the same second.
        let file = try #require(Layers.stat(lower: st.lower, upper: st.root, "/tool"))
        var times = Array(repeating: timeval(tv_sec: Int(file.mtime), tv_usec: 0), count: 2)
        try #require(utimes(plain + "/tool", &times) == 0)
        defer { Store.unpin("build") }
        let diff = try fixtureLayer(plain)
        try Build.Builder.commit(&st)
        #expect(st.diffs == ["sha256:" + diff])
        #expect(st.lower == st.chain)
        #expect(st.diffs == ["sha256:" + (st.chain! as NSString).lastPathComponent])
    }

    // a local source's files: what its include patterns select and the directories on the way to it,
    // with their modification times; a directory nothing selected is under left out
    @Test func contextSelection() throws {
        let b = Build.Builder()
        b.dir = TestEnv.dir("selection")
        b.sdir = b.dir
        let root = context(["good.txt": "g", "a/b/deep.txt": "d", "unrelated/sub/other.md": "o", "top.md": "t"])
        var old = Array(repeating: timeval(tv_sec: 1_000_000, tv_usec: 0), count: 2)
        try #require(utimes(root + "/good.txt", &old) == 0)
        let st = try b.fromStage("scratch")
        defer { Store.unpin("build") }
        try Build.Builder.importContext(root, into: Build.Builder.stageStore(st), excluding: [], including: [["**", "*.txt"]])
        func has(_ path: String) -> Bool { Layers.stat(lower: st.lower, upper: st.root, path) != nil }
        #expect(has("/good.txt") && has("/a/b/deep.txt") && has("/a/b"))
        #expect(!has("/top.md") && !has("/unrelated") && !has("/unrelated/sub"))
        #expect(Layers.stat(lower: st.lower, upper: st.root, "/good.txt")?.mtime == 1_000_000)
    }

    @Test func scratchCopyFrom() throws {
        let b = Build.Builder()
        b.dir = TestEnv.dir("copy")
        b.sdir = b.dir
        var src = try b.fromStage("scratch")
        let input = TestEnv.dir("input")
        Store.mkdirs(input + "/files")
        let file = input + "/files/x"
        try "same".write(toFile: file, atomically: false, encoding: .utf8)
        try #require(link(file, input + "/files/y") == 0)
        var old = Array(repeating: timeval(tv_sec: 123, tv_usec: 0), count: 2)
        try #require(utimes(file, &old) == 0)
        defer { Store.unpin("build") }
        let source = try fixtureLayer(input)
        src.chain = Store.home + "/chains/" + source
        src.diffs = ["sha256:" + source]
        try Build.Builder.resetRoot(&src)
        b.stages = [src]
        let plain = context(["out/x": "same", "out/y": "same"])
        var st = try b.fromStage("scratch")
        try fileCopy(b, st, "/files", "/out")
        let lower = st.lower
        for name in ["/out/x", "/out/y", "/out"] {
            let entry = try #require(Layers.stat(lower: lower, upper: st.root, name))
            if name != "/out" { #expect(entry.mtime == 123) }  // (the source's time, as BuildKit's copy keeps it)
            var times = Array(repeating: timeval(tv_sec: Int(entry.mtime), tv_usec: 0), count: 2)
            try #require(utimes(plain + name, &times) == 0)
        }
        let diff = try fixtureLayer(plain)
        try Build.Builder.commit(&st)
        #expect(st.diffs == ["sha256:" + diff])
    }

    @Test func copyFromDirectoryModes() throws {
        let b = Build.Builder()
        b.dir = TestEnv.dir("copy")
        b.sdir = b.dir
        defer { Store.unpin("build") }
        var src = try b.fromStage("scratch")
        let store = try Build.Builder.stageStore(src)
        try #require(store.mkdir("/private", mode: 0o700) == 0)
        try #require(store.mkdir("/private/sub", mode: 0o710) == 0)
        try Build.Builder.commit(&src)
        b.stages = [src]
        let st = try b.fromStage("scratch")
        _ = try Build.Builder.layerDir(st, "/app/sub")
        for dest in ["/app", "/new"] { try fileCopy(b, st, "/private", dest) }
        let dst = try Build.Builder.stageStore(st)
        #expect(dst.mode("/app") & 0o777 == 0o755)
        #expect(dst.mode("/app/sub") & 0o777 == 0o755)
        #expect(dst.mode("/new") & 0o777 == 0o700)
        #expect(dst.mode("/new/sub") & 0o777 == 0o710)
    }

    // BuildKit's paths: links on the way followed inside the root (an absolute one from the root), the
    // source's last one when the copy follows links, the destination's always
    @Test func copyThroughLinks() throws {
        let b = Build.Builder()
        b.dir = TestEnv.dir("copy")
        b.sdir = b.dir
        defer { Store.unpin("build") }
        var src = try b.fromStage("scratch")
        let store = try Build.Builder.stageStore(src)
        try #require(store.mkdir("/real", mode: 0o755) == 0)
        try #require(store.mkdir("/real/sub", mode: 0o755) == 0)
        let tmp = TestEnv.dir("copy-input") + "/f"
        try "hello".write(toFile: tmp, atomically: false, encoding: .utf8)
        let fd = open(tmp, O_RDONLY)
        defer { close(fd) }
        try #require(store.file("/real/sub/f", from: fd, mode: 0o644, uid: 0, gid: 0) == 0)
        try #require(store.symlink("/link", "real", uid: 0, gid: 0) == 0)
        try #require(store.symlink("/abs", "/real/sub", uid: 0, gid: 0) == 0)
        try #require(store.symlink("/real/flink", "sub/f", uid: 0, gid: 0) == 0)
        try #require(store.symlink("/up", "../../real", uid: 0, gid: 0) == 0)
        try #require(store.symlink("/loop", "loop", uid: 0, gid: 0) == 0)
        try #require(store.symlink("/alias", "missing/../link", uid: 0, gid: 0) == 0)
        for name in ["/r1", "/r2"] { try #require(store.symlink(name, "/", uid: 0, gid: 0) == 0) }
        try Build.Builder.commit(&src)
        b.stages = [src]
        #expect(try Layers.resolve(lower: src.lower, upper: src.root, "/link/sub/f", last: true) == "/real/sub/f")
        #expect(try Layers.resolve(lower: src.lower, upper: src.root, "/abs/f", last: true) == "/real/sub/f")
        #expect(try Layers.resolve(lower: src.lower, upper: src.root, "/up/sub", last: true) == "/real/sub")
        #expect(try Layers.resolve(lower: src.lower, upper: src.root, "/real/flink", last: true) == "/real/sub/f")
        #expect(try Layers.resolve(lower: src.lower, upper: src.root, "/real/flink", last: false) == "/real/flink")
        #expect(try Layers.resolve(lower: src.lower, upper: src.root, "/link/missing/x", last: true) == "/real/missing/x")
        #expect(try Layers.resolve(lower: src.lower, upper: src.root, "/alias/sub/f", last: true) == "/real/sub/f")

        let st = try b.fromStage("scratch")
        let dst = try Build.Builder.stageStore(st)
        try #require(dst.mkdir("/target", mode: 0o755) == 0)
        try #require(dst.symlink("/to", "target", uid: 0, gid: 0) == 0)
        try fileCopy(b, st, "/link/sub/f", "/a", follow: true)
        try fileCopy(b, st, "/abs/f", "/to/", follow: true)
        try fileCopy(b, st, "/real/flink", "/b", follow: true)
        try fileCopy(b, st, "/real/flink", "/c")
        try fileCopy(b, st, "/link", "/d", follow: true)
        try fileCopy(b, st, "/lin*/sub/f", "/to/w", wildcard: true, follow: true)
        let lower = st.lower
        for path in ["/a", "/target/f", "/b", "/d/sub/f", "/target/w"] {
            #expect(Layers.read(lower: lower, upper: st.root, path) == "hello", "\(path)")
        }
        #expect(Layers.stat(lower: lower, upper: st.root, "/c")?.link == "sub/f")
        #expect(Layers.stat(lower: lower, upper: st.root, "/d/flink")?.link == "sub/f")
        #expect(Layers.stat(lower: lower, upper: st.root, "/to")?.link == "target")
        #expect(throws: Failure.self) { try fileCopy(b, st, "/link/missing", "/e", follow: true) }
        // a loop of links is an error, not the link copied; aliases of one directory are listed once
        #expect(throws: Failure.self) { try Layers.resolve(lower: src.lower, upper: src.root, "/loop", last: true) }
        #expect(throws: Failure.self) { try fileCopy(b, st, "/loop", "/e", follow: true) }
        #expect(!Store.exists(st.root + "/e") && Layers.stat(lower: lower, upper: st.root, "/e") == nil)
        let aliases = try Build.Builder.copyPaths("/r[12]/r[12]/r[12]/real/sub/f", chain: src.lower, upper: src.root, first: false, allowEmpty: false)
        #expect(aliases == ["/real/sub/f"])
        #expect(throws: Failure.self) { try Build.Builder.copyPaths("/loop/*", chain: src.lower, upper: src.root, first: false, allowEmpty: true) }
    }

    @Test func scratchArchive() throws {
        let b = Build.Builder()
        b.ctx = context(["file": "payload"])
        b.sdir = TestEnv.dir("scratch")
        let args = ["--no-mac-metadata", "--no-xattrs", "--uid", "123", "--gid", "456", "-cf", b.ctx + "/files.tar", "-C", b.ctx, "file"]
        try #require(Store.run("/usr/bin/tar", args) == 0)
        defer { Store.unpin("build") }
        let plain = TestEnv.dir("archive")
        try #require(Store.run("/usr/bin/tar", ["-xf", b.ctx + "/files.tar", "-C", plain, "--no-same-owner"]) == 0)
        let diff = try fixtureLayer(plain)
        var st = try b.fromStage("scratch")
        try unpack(b, st, "files.tar", into: "/")
        try Build.Builder.commit(&st)
        #expect(st.diffs == ["sha256:" + diff])
    }

    func entry(_ type: Character, _ body: String, name: String = "hole", suffix: [UInt8] = []) -> Data {
        var h = Data(count: 512)
        func put(_ s: String, _ at: Int) { h.replaceSubrange(at..<(at + s.utf8.count), with: s.utf8) }
        put(name, 0)
        h.replaceSubrange(name.utf8.count..<(name.utf8.count + suffix.count), with: suffix)
        put(String(format: "%011o", body.utf8.count), 124)
        put("        ", 148)
        h[156] = type.asciiValue!
        put(type == "S" ? "ustar  " : "ustar", 257)
        if type == "S" { put("00000010000", 483) }
        if type == "3" || type == "4" {
            put("0000640", 100)
            put("0000123", 108)
            put("0000456", 116)
            put(type == "3" ? "0000001" : "0000456", 329)
            put(type == "3" ? "0000003" : "0123456", 337)
        }
        put(String(format: "%06o", h.reduce(0) { $0 + Int($1) }), 148)
        h[154] = 0
        return h + Data(body.utf8) + Data(count: (512 - body.utf8.count) % 512)
    }

    func copyBuilder(_ entries: Data) throws -> (Build.Builder, String) {
        let b = Build.Builder()
        b.dir = TestEnv.dir("copy")
        b.sdir = b.dir
        var src = try b.fromStage("scratch")
        let tar = entries + Data(count: 1024)
        let diff = Store.hex(SHA256.hash(data: tar))
        let blob = b.dir + "/source.tar"
        try tar.write(to: URL(fileURLWithPath: blob))
        Store.mkdirs(b.dir + "/chains")
        let chain = b.dir + "/chains/" + diff
        try Layers.importLayer(parent: nil, blob: blob, diffID: diff, out: chain)
        src.chain = chain
        src.diffs = ["sha256:" + diff]
        try Build.Builder.resetRoot(&src)
        b.stages = [src]
        return (b, diff)
    }

    @Test func addDevices() throws {
        let b = Build.Builder()
        b.ctx = TestEnv.dir("devices")
        b.sdir = TestEnv.dir("scratch")
        defer { Store.unpin("build") }
        var st = try b.fromStage("scratch")
        let tar = entry("3", "", name: "null") + entry("4", "", name: "disk") + Data(count: 1024)
        try tar.write(to: URL(fileURLWithPath: b.ctx + "/devices.tar"))
        for dir in ["/first", "/later"] {
            try unpack(b, st, "devices.tar", into: dir + "/")
            try Build.Builder.commit(&st)
            let chain = try #require(st.chain)
            for (name, offset) in [("null", 0), ("disk", 512)] {
                let path = b.ctx + "/out.tar"
                let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
                try #require(fd >= 0)
                let ok = Layers.tar(lower: chain, upper: nil, dir + "/" + name, top: name, to: fd)
                close(fd)
                try #require(ok)
                let header = try Data(contentsOf: URL(fileURLWithPath: path))
                try #require(header.count >= 512)
                #expect(header[156] == tar[offset + 156])
                #expect(header[100..<108] == tar[(offset + 100)..<(offset + 108)])
                #expect(header[329..<345] == tar[(offset + 329)..<(offset + 345)])
                let owner = dir == "/first" ? Data("0000000\0".utf8) + Data("0000000\0".utf8) : tar[108..<124]
                #expect(header[108..<124] == owner)
            }
        }
    }

    @Test func layeredDeviceCache() throws {
        let b = Build.Builder()
        b.ctx = context(["Dockerfile": "FROM unit/build-base:1\nADD devices.tar /dev/\n"])
        b.sdir = TestEnv.dir("cache")
        let tar = entry("3", "", name: "null") + Data(count: 1024)
        try tar.write(to: URL(fileURLWithPath: b.ctx + "/devices.tar"))
        let base = try b.fromStage("unit/build-base:1")
        try #require(base.chain != nil)
        defer { Store.unpin("build") }
        try localInput(b, file: "devices.tar")
        let digest = try Layers.copySource(b.stages[0].lower, "/", firstLayer: false, dry: true).digest
        var st = base
        Build.Builder.keyNext(&st.key, Store.hex(digest))
        try fileCopy(b, st, "/devices.tar", "/dev/", unpack: true)
        try Build.Builder.cacheStore(&st)
        #expect(try Build.Builder.cacheHit(&st))
        let chain = try #require(st.chain)
        _ = try Layers.copySource(chain, "/dev/null", firstLayer: false, dry: false)
    }

    @Test func copyDeviceMatches() throws {
        let tar = entry("0", "payload", name: "dev/file") + entry("3", "", name: "dev/null") + entry("4", "", name: "dev/disk")
        for base in ["scratch", "unit/build-base:1"] {
            let (b, _) = try copyBuilder(tar)
            let st = try b.fromStage(base)
            let lower = try Store.effectiveLower(st.chain)
            var options = [["null", "disk"]]
            if st.chain != nil { options += [["null"], []] }
            for (i, exclude) in options.enumerated() {
                let out = "/out\(i)"
                try fileCopy(b, st, "/dev/*", out + "/", wildcard: true, exclude: exclude)
                try fileCopy(b, st, "/dev/null", out + "/", exclude: ["null"])
                #expect(Layers.read(lower: lower, upper: st.root, out + "/file") == "payload")
                for name in ["null", "disk"] { #expect(Layers.stat(lower: lower, upper: st.root, out + "/" + name) == nil) }
            }
        }
    }

    @Test func scratchCopyExcludedPipe() throws {
        let (b, _) = try copyBuilder(entry("0", "payload", name: "tree/file") + entry("6", "", name: "tree/pipe"))
        let st = try b.fromStage("scratch")
        try fileCopy(b, st, "/tree/*", "/out/", wildcard: true, exclude: ["pipe"])
        try fileCopy(b, st, "/tree/pipe", "/out/", exclude: ["pipe"])
        #expect(throws: Failure.self) { try fileCopy(b, st, "/tree/missing", "/out/", exclude: ["missing"]) }
        #expect(throws: Failure.self) { try fileCopy(b, st, "/tree/pipe", "/out/") }
        let lower = try Store.effectiveLower(st.chain)
        #expect(Layers.read(lower: lower, upper: st.root, "/out/file") == "payload")
        #expect(Layers.stat(lower: lower, upper: st.root, "/out/pipe") == nil)
    }

    @Test func scratchCopyWildcard() throws {
        let tar = entry("0", "bad", name: "files/", suffix: [0xff]) + entry("0", "valid", name: "files/\u{fffd}")
        let (b, _) = try copyBuilder(tar)
        let st = try b.fromStage("scratch")
        do {
            try fileCopy(b, st, "/files/*", "/out/", wildcard: true)
            Issue.record("matched an invalid UTF-8 filename")
        } catch {
            #expect(String(describing: error).contains("invalid UTF-8 filename in /files"))
        }
        try fileCopy(b, st, "/files/\u{fffd}*", "/out/", wildcard: true)
        #expect(Layers.read(lower: try Store.effectiveLower(st.chain), upper: st.root, "/out/\u{fffd}") == "valid")
    }

    @Test func scratchCopySources() throws {
        var tar = entry("0", "payload", name: "tree/file")
        for type: Character in ["3", "4", "6"] { tar += entry(type, "", name: "tree/\(type)") }
        let (b, diff) = try copyBuilder(tar)
        let st = try b.fromStage("scratch")
        let lower = try Store.effectiveLower(st.chain)
        for (out, exclude) in [("/out", []), ("/out/tree", []), ("/filtered", ["other"])] {
            for type in ["3", "4", "6"] {
                let path = "/tree/" + type
                do {
                    try fileCopy(b, st, path, out, exclude: exclude)
                    Issue.record("copied unsupported source \(path)")
                } catch {
                    #expect(String(describing: error).contains("\(path): unsupported file type"))
                }
            }
            try fileCopy(b, st, "/tree", out, exclude: exclude)
            #expect(Layers.read(lower: lower, upper: st.root, out + "/file") == "payload")
            for type in ["3", "4", "6"] {
                #expect(Layers.stat(lower: lower, upper: st.root, out + "/" + type) == nil)
            }
        }

        // The layer becomes short between hashing the tree and writing its archive.
        _ = try Layers.copySource(b.stages[0].lower, "/tree", firstLayer: true, dry: true)
        try #require(truncate(b.dir + "/layers/" + diff, 16 * 1024 + 3) == 0)
        #expect(throws: Failure.self) { try fileCopy(b, st, "/tree", "/out") }
        #expect(Layers.read(lower: lower, upper: st.root, "/out/file") == "payload")
    }

    @Test func shortLayerFailsItsArchive() throws {
        let (b, diff) = try copyBuilder(entry("0", String(repeating: "x", count: 64 * 1024), name: "tree/file"))
        let chain = try #require(b.stages[0].chain)
        func archive() -> Bool {
            let fd = open("/dev/null", O_WRONLY)
            defer { close(fd) }
            return Layers.tar(lower: chain, upper: nil, "/tree", top: "tree", to: fd)
        }
        #expect(archive())
        // (the layer's data shorter than its index says: the archive fails, no zeros in its place)
        try #require(truncate(b.dir + "/layers/" + diff, 16 * 1024) == 0)
        #expect(!archive())
    }

    @Test func scratchSparseArchive() throws {
        let b = Build.Builder()
        b.ctx = TestEnv.dir("sparse")
        b.sdir = TestEnv.dir("scratch")
        defer { Store.unpin("build") }
        let st = try b.fromStage("scratch")
        let pax = entry("x", "24 GNU.sparse.size=4096\n") + entry("0", "")
        for tar in [entry("S", ""), pax, entry("V", "")] {
            try (tar + Data(count: 1024)).write(to: URL(fileURLWithPath: b.ctx + "/hole.tar"))
            do {
                try unpack(b, st, "hole.tar", into: "/")
                Issue.record("accepted an unsupported tar entry")
            } catch {
                #expect(String(describing: error).contains(tar[156] == UInt8(ascii: "V") ? "unsupported tar entry" : "unsupported GNU sparse"))
            }
        }
    }

    @Test func stagePaths() throws {
        let b = Build.Builder()
        b.ctx = context(["dir/keep": "data", "dir/omit": "skip"])
        b.sdir = TestEnv.dir("stage")
        let st = try b.fromStage("scratch")
        defer { Store.unpin("build") }
        try localInput(b)
        try fileCopy(b, st, "/", "/out", exclude: ["dir/omit"], include: ["dir"], required: ["/dir"])
        #expect(throws: Failure.self) { try fileCopy(b, st, "/", "/out", include: ["missing"], required: ["/missing"]) }
        #expect(Layers.read(lower: st.lower, upper: st.root, "/out/dir/keep") == "data")
        let store = try Build.Builder.stageStore(st)
        #expect(store.mode("/out/dir/omit") == 0)
        let paths = try Build.Builder.stubs(st, "/out/mount/sub")
        #expect(paths == ["/out/mount/sub", "/out/mount"])
        _ = try Build.Builder.layerDir(st, "/out/mount/sub")
        #expect(try Build.Builder.removeStubs(st, paths))
        #expect(store.mode("/out/mount") == 0 && store.mode("/out") != 0)
        #expect(!Store.exists(st.root + "/out"))
    }

    @Test func requiredStageStore() throws {
        let lower = try #require(Store.imageDir("unit/build-base:1").flatMap { Store.lower(ofImage: $0) })
        let b = Build.Builder()
        b.ctx = context(["file": "contents"])
        var st = Build.Stage(root: b.ctx + "/file/root", key: UUID().uuidString, chain: lower)
        #expect(throws: Failure.self) { try Build.Builder.resetRoot(&st) }
        st.root = b.ctx + "/root"
        try Build.Builder.resetRoot(&st)
        try FileManager.default.removeItem(atPath: st.root + "/names.db")
        defer { Store.unpin("build") }
        try localInput(b, file: "file")
        #expect(throws: Failure.self) { try fileCopy(b, st, "/file", "/out/file") }
        #expect(throws: Failure.self) { try b.prepareMounts(st, []) }
        #expect(throws: Failure.self) { try Build.Builder.cacheStore(&st) }
        #expect(!Store.exists(st.root + "/out"))
        #expect(!Store.exists(Build.Builder.cachePath(st.key)))
    }

    @Test func storeArchives() throws {
        let lower = try #require(Store.imageDir("unit/build-base:1").flatMap { Store.lower(ofImage: $0) })
        let b = Build.Builder()
        b.ctx = context([:])
        defer { Store.unpin("build") }
        var bytes = Data(count: 140000)
        bytes.withUnsafeMutableBytes { arc4random_buf($0.baseAddress!, $0.count) }
        try bytes.write(to: URL(fileURLWithPath: b.ctx + "/file"))
        var st = Build.Stage(root: b.ctx + "/stage", chain: lower)
        try Build.Builder.resetRoot(&st)
        try #require(chmod(b.ctx + "/file", 0o751) == 0)
        try #require(symlink("file", b.ctx + "/link") == 0)
        try Data([1]).write(to: URL(fileURLWithPath: b.ctx + "/BZhello"))
        for (ext, flags) in [("tar", []), ("tar.gz", ["-z"]), ("tar.bz2", ["-j"]), ("tar.xz", ["-J"]), ("tar.zst", ["--zstd"])] {
            let name = "bundle." + ext
            let src = b.ctx + "/" + name
            let args = flags + ["--no-mac-metadata", "--no-xattrs", "-cf", src, "-C", b.ctx, "BZhello", "file", "link"]
            try #require(Store.run("/usr/bin/tar", args) == 0)
            if ext == "tar.bz2" || ext == "tar.xz" {
                // A member boundary inside the file, with the next header already buffered.
                let tar = b.ctx + "/plain"
                try #require(Store.run("/usr/bin/tar", Array(args.dropFirst()).map { $0 == src ? tar : $0 }) == 0)
                let data = try Data(contentsOf: URL(fileURLWithPath: tar))
                var members = Data()
                var parts = [data.prefix(2000), data.dropFirst(2000)]
                if ext == "tar.bz2" { parts.insert(Data(), at: 0) }
                for part in parts {
                    if ext == "tar.bz2" {
                        try part.write(to: URL(fileURLWithPath: tar))
                        try #require(Store.run("/usr/bin/bzip2", ["-f", tar]) == 0)
                        members += try Data(contentsOf: URL(fileURLWithPath: tar + ".bz2"))
                    } else {
                        members += try (part as NSData).compressed(using: .lzma) as Data
                        members += Data(count: members.count < 65536 ? 65536 : 4)
                    }
                }
                try members.write(to: URL(fileURLWithPath: src))
            }
            try unpack(b, st, name, into: "/\(ext)/")
            #expect(Layers.stat(lower: lower, upper: st.root, "/\(ext)/BZhello")?.size == 1)
            let file = try #require(Layers.stat(lower: lower, upper: st.root, "/\(ext)/file"))
            #expect(file.mode & 0o777 == 0o751 && file.size == 140000)
            #expect(Layers.stat(lower: lower, upper: st.root, "/\(ext)/link")?.link == "file")
            let out = b.ctx + "/out." + ext
            try #require(Layers.export(lower: lower, upper: st.root, "/\(ext)/file", to: out))
            #expect(try Data(contentsOf: URL(fileURLWithPath: out)) == bytes)
            var sb = stat()
            try #require(stat(src, &sb) == 0)
            if ext == "tar.xz" {
                try #require(truncate(src, sb.st_size - 1) == 0)
                #expect(throws: Failure.self) { try unpack(b, st, name, into: "/padding/") }
                sb.st_size -= 4
            }
            // Keep the signature. LLB treats an unrecognizable header as a plain file.
            try #require(truncate(src, ext == "tar" ? 300 : sb.st_size - 4) == 0)
            #expect(throws: Failure.self) { try unpack(b, st, name, into: "/bad/") }
        }
    }

    @Test func unrecognizedArchiveIsCopied() throws {
        let b = Build.Builder()
        b.sdir = TestEnv.dir("scratch")
        let name = "short.tar"
        let payload = "0123456789abcdef"
        b.ctx = context([name: payload])
        defer { Store.unpin("build") }
        let stage = try b.fromStage("scratch")
        #expect(throws: Failure.self) { try Layers.put(lower: stage.lower, upper: stage.root, "/", tar: b.ctx + "/" + name) }
        try unpack(b, stage, name, into: "/plain/")
        #expect(Layers.read(lower: stage.lower, upper: stage.root, "/plain/" + name) == payload)
    }

    @Test func selectedMountSources() throws {
        let b = Build.Builder()
        b.dir = TestEnv.dir("mounts")
        b.sdir = TestEnv.dir("stages")
        b.ctx = context(["src/keep": "one", "other/omit": "two"])
        try #require(symlink("src", b.ctx + "/link") == 0)
        defer { Store.unpin("build") }
        try localInput(b)
        let st = try b.fromStage("scratch")
        let cache = Build.Mount(type: "cache", target: "/cache", source: "/src", input: 0)
        let cacheRoot = b.sdir + "/cache"
        try b.makeCache(cache, at: cacheRoot)
        #expect(Layers.read(lower: st.lower, upper: cacheRoot, "/keep") == "one")
        #expect(try FileManager.default.contentsOfDirectory(atPath: b.dir).isEmpty)

        func mount(_ source: String, readonly: Bool = true) throws -> (path: String, undo: [() -> Void]) {
            let m = Build.Mount(target: "/mnt", source: source, input: 0, readonly: readonly)
            let result = try b.prepareMounts(st, [m])
            let spec = try #require(result.volumes.first)
            #expect(spec.hasSuffix(readonly ? ":/mnt:ro" : ":/mnt"))
            return (String(spec.prefix { $0 != ":" }), result.undo)
        }
        let dir = try mount("/src").path
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir) == ["keep"])
        #expect(try mount("src/").path == dir)
        // Exporting the entire layer would leave this sibling on disk.
        #expect(!Store.exists((dir as NSString).deletingLastPathComponent + "/other"))
        #expect(read(try mount("/src/keep").path) == "one")
        let writable = try mount("/src", readonly: false)
        try "changed".write(toFile: writable.path + "/keep", atomically: true, encoding: .utf8)
        #expect(read(dir + "/keep") == "one")
        writable.undo.reversed().forEach { $0() }
        #expect(!Store.exists(writable.path))
        for source in ["/missing", "/link", "/link/keep", "/src/keep/child"] {
            #expect(throws: Failure.self) { try mount(source) }
        }
    }

    @Test func cacheOrder() {
        var a = Build.Mount(type: "cache", target: "/a", id: "a", sharing: "locked", readonly: false)
        var b = Build.Mount(type: "cache", target: "/b", id: "b", sharing: "shared", readonly: false)
        let keys = Build.Builder.cacheOrder([a, b]).map { $0.0 }
        a.sharing = "shared"
        b.sharing = "locked"
        #expect(Build.Builder.cacheOrder([b, a]).map { $0.0 } == keys)
        b.id = a.id
        #expect(Build.Builder.cacheOrder([a, b]).map { $0.1.sharing } == ["locked"])
    }

    @Test func cacheLayouts() throws {
        let b = Build.Builder()
        b.dir = TestEnv.dir("build")
        let lower = try #require(Store.imageDir("unit/build-base:1").flatMap { Store.lower(ofImage: $0) })
        var st = Build.Stage(root: b.dir + "/stage", chain: lower)
        try Build.Builder.resetRoot(&st)
        var m = Build.Mount(type: "cache", target: "/cache", id: UUID().uuidString, sharing: "locked", readonly: false)
        let paths = Store.cachePaths(m.id)
        Store.mkdirs(paths.old)
        try "kept".write(toFile: paths.old + "/entry", atomically: true, encoding: .utf8)
        let locked = try b.prepareMounts(st, [m])
        defer { locked.undo.reversed().forEach { $0() } }
        #expect(locked.volumes == [paths.old + ":/cache"])
        #expect(read(paths.old + "/entry") == "kept")
        #expect(!Store.exists(paths.store))
        let fd = open(paths.old + ".lock", O_RDWR)
        try #require(fd >= 0)
        defer { close(fd) }
        #expect(flock(fd, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK)
        m.sharing = "private"
        let other = try b.prepareMounts(st, [m])
        let tmp = String(other.volumes[0].prefix { $0 != ":" })
        #expect(tmp != paths.old && Layers.isStore(tmp))
        other.undo.reversed().forEach { $0() }
        #expect(!Store.exists(tmp))

        m.id = UUID().uuidString
        m.sharing = "shared"
        let fresh = Store.cachePaths(m.id)
        for target in ["/bad:path", "/cache/child"] {
            var bad = m
            bad.target = target
            #expect(throws: Failure.self) { try b.prepareMounts(st, [m, bad]) }
            #expect(!Store.exists(fresh.store))
        }
        let made = try b.prepareMounts(st, [m])
        #expect(made.volumes == [fresh.store + ":/cache"])
        let again = try b.prepareMounts(st, [m])
        #expect(again.volumes == made.volumes)
        #expect(!Store.exists(fresh.old))
        #expect(throws: Failure.self) { try b.makeCache(m, at: fresh.store) }
        #expect(Layers.isStore(fresh.store))
    }
    // protoc --encode=pb.Definition against BuildKit solver/pb/ops.proto.
    @Test func llbFilesAndExec() throws {
        // Scratch -> mkdir /dir, mkfile /dir/x -> exec with the resulting root.
        let input = try #require(
            Data(
                base64Encoded: """
                    CmkiZxI5CP///////////wEQ////////////ARj///////////8BMhYKBC9kaXIQ7QMYASj///////////8BEioQ////////////
                    ASodCgYvZGlyL3gQpAMaBWhlbGxvKP///////////wEKdQpJCkdzaGEyNTY6M2MyZDUwZmVmNTVhZjg0NDc5YzQ1YWRhOThiZWM4
                    MWEyMzlkNGExZjI1OTgzYWQyMTJmYWQwZDVkYzAzMmY0ZBIoCiEKBy9iaW4vc2gKAi1jCg9jYXQgZGlyL3ggPiBvdXQaAS8SAxoB
                    LwpLCkkKR3NoYTI1Njo2YWQ4ZGNjZjI3ZGYwODFlM2I3OWI3ODQ3YmI5ZmZjYmI3NjA3ZmUzODA5NzdhMTc4ZGIzNTk5NTU4OWUw
                    OGUx
                    """, options: .ignoreUnknownCharacters))
        let graph = try LLBGraph(input)
        #expect(graph.vertices.map(\.kind) == [4, 2])
        var calls = 0
        for bypass in [true, false] {
            let b = Build.Builder()
            b.spawn = { args, _, root in
                calls += 1
                let i = try #require(args.firstIndex(of: "--lower"))
                #expect(Layers.read(lower: args[i + 1], upper: root, "/dir/x") == "hello")
                #expect(args.suffix(3) == ["/bin/sh", "-c", "cat dir/x > out"])
                return 0
            }
            _ = try b.solve(graph, noCache: bypass)
        }
        #expect(calls == 1)
        #expect(throws: Failure.self) { try LLBGraph(input.dropLast()) }
        var broken = input
        broken[20] ^= 1
        #expect(throws: Failure.self) { try LLBGraph(broken) }
    }

    @Test func llbContextCopy() throws {
        // local://context -> copy /x to /y in scratch. Rebuild with changed content.
        let input = try #require(
            Data(
                base64Encoded: """
                    ChMaEQoPbG9jYWw6Ly9jb250ZXh0Cn4KSQpHc2hhMjU2OmE2MDIxMjc5MTY0MWNiZWFhM2E0OWRlNGY3ZGZmOWU0MGFlNTBlYzE5
                    ZDFiZTk2MDcyMzIwMzdjMWRiMTY3MDIiMRIvCP///////////wEiIgoCL3gSAi95IP///////////wEoAUABWP///////////wEK
                    SwpJCkdzaGEyNTY6MGY3NmEyNWJhZWJmNDk0Y2YwZTM0YzdjZWUwNWE1OTYwMDBmZjk1ZTRjMmNmN2ViNGQ1YTcxYTVlZjA1NDZm
                    OA==
                    """, options: .ignoreUnknownCharacters))
        let graph = try LLBGraph(input)
        for value in ["first", "second"] {
            let ctx = context(["x": value])
            let b = Build.Builder()
            b.ctx = ctx
            let (_, id) = try b.solve(graph, noCache: false)
            Store.setRef("unit/llb:1", id)
            let root = image("unit/llb:1").root
            #expect(read(root + "/y") == value)
            #expect(read(root + "/x") == nil)
        }
    }

    @Test func concurrentSolveLifetimes() throws {
        let a = Build.Builder()
        let b = Build.Builder()
        a.beginSolve()
        b.beginSolve()
        defer { b.endSolve() }
        do {
            defer { a.endSolve() }
            a.stages = [try a.fromStage("unit/build-base:1")]
            b.stages = [try b.fromStage("unit/build-base:1")]
            #expect(a.dir != b.dir && a.sdir != b.sdir)
            #expect(a.stages[0].pin != b.stages[0].pin)
        }
        #expect(!Store.exists(a.dir) && !Store.exists(a.sdir))
        #expect(Store.exists(b.dir) && Store.exists(b.stages[0].root))
        #expect(!Store.exists("\(Store.home)/pins/\(getpid())-\(a.pin)"))
        #expect(Store.exists("\(Store.home)/pins/\(getpid())-\(b.pin)"))
    }

    @Test func addFromAURL() throws {
        // a one-request HTTP server on loopback
        let s = socket(AF_INET, SOCK_STREAM, 0)
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        var l = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, l) } }
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &l) } }
        listen(s, 4)
        let port = Int(UInt16(bigEndian: a.sin_port))
        Thread.detachNewThread {
            for _ in 0..<4 {
                let c = accept(s, nil, nil)
                if c < 0 { return }
                var b = [UInt8](repeating: 0, count: 4096)
                _ = Darwin.read(c, &b, b.count)
                let r = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfetched"
                _ = r.withCString { write(c, $0, strlen($0)) }
                close(c)
            }
        }
        defer { close(s) }
        let sum = Store.sha256(Data("fetched".utf8))
        let b = Build.Builder()
        b.dir = TestEnv.dir("download")
        let url = "http://127.0.0.1:\(port)/file.txt"
        let path = try b.download(url, checksum: "sha256:" + sum).path
        #expect(read(path) == "fetched")
        #expect(throws: Failure.self) { try b.download(url, checksum: "sha256:" + String(repeating: "0", count: 64)) }
    }

    @Test func runAsUsersIDs() throws {
        TestEnv.image(
            "unit/ids-base:1",
            files: ["etc/passwd": "root:x:0:0::/root:/bin/sh\nweb:x:33:34::/var/www:/bin/sh\n", "etc/group": "root:x:0:\nwww:x:50:\n"],
            config: ["Env": ["PATH=/usr/bin:/bin"], "WorkingDir": "/"])
        let b = Build.Builder()
        b.beginSolve()
        defer { b.endSolve() }
        var st = try b.fromStage("unit/ids-base:1")
        b.stages.append(st)
        for (user, ids) in [("33", "33:33:33:34:34:34"), ("web:www", "33:33:33:50:50:50"), ("33:50", "33:33:33:50:50:50")] {
            st.user = user
            b.spawn = { args, _, _ in
                let i = try #require(args.firstIndex(of: "--ids"))
                #expect(args[i + 1] == ids)
                return 0
            }
            try b.run(st, ["true"])
        }
    }
}
