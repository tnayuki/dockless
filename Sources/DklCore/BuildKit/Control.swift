import Foundation
import NIOCore
import SwiftProtobuf

// Control.Solve, Status and the gateway calls arrive on separate HTTP/2 streams.
// The build id is the client's Solve ref, never a path in the store.
final class BuildCoordinator: @unchecked Sendable {
    struct Output {
        var id: String
        let names: [String]
        var images: [String: String]
        var metadata: [String: Data] = [:]
        var definition = Data()
        var evaluation: BuildEvaluation?
        // Attestations and history attributes belong to the selected solve
        // result, including when a gateway returns an earlier or lazy result.
        var frontend: String?
        var historyAttrs: [String: String]?
        var attest = false
        var scan = false
        var sboms: [String: [OCIOutput.JSON]] = [:]
        var provenance: [String: BuildProvenance] = [:]
        var network: [String: NetworkProxyCapture] = [:]
        var completeMaterials = false
        // SOURCE_DATE_EPOCH by platform: the one each image was made with, and the frontend's own;
        // unclamped: the images made with none, the outputs asking for different ones (each applies
        // its own at export)
        var epochs: [String: Int64] = [:]
        var frontendEpochs: [String: Int64] = [:]
        var unclamped = false
        func resolved() throws -> Output {
            guard let evaluation, let arch = images.keys.first else { return self }
            let final = try evaluation.value()
            var out = self
            out.id = final
            out.images = [arch: final]
            out.evaluation = nil
            return out
        }

        func validateNetworkMaterials(required: Bool = false) throws {
            guard completeMaterials || required else { return }
            for arch in images.keys.sorted() {
                guard let capture = network[arch] else { throw Failure("missing build network capture for \(arch)") }
                try capture.validateMaterials()
            }
        }
    }
    final class Job: @unchecked Sendable {
        let sources = BuildSources()
        let frontendImages = FrontendImages()
        let cache: ExternalCache
        var roots: [String: String] = [:]
        var pending: [String: Output] = [:]
        let request: Bk_Solve
        var result: Result<Output?, Error>?
        var events: [Bk_Progress] = []
        var logBytes = 0
        var savedLog: BuildLog?

        func emit(_ event: Bk_Progress) {
            events.append(event)
            savedLog?.append(event)
        }

        var finished = false
        var history: Bk_HistoryRecord
        // what holds the images it makes only on the way to its outputs (Store.registerLayers)
        let hold = "build-" + UUID().uuidString
        init(_ request: Bk_Solve) {
            self.request = request
            if !request.internalBuild && ProcessInfo.processInfo.environment["DOCKLESS_BUILDKIT_HISTORY_LOGS"] == "1" {
                savedLog = BuildLog()
            }
            cache = ExternalCache(exports: request.cache.exports)
            history = Bk_HistoryRecord.with {
                $0.ref = request.ref
                $0.created = BuildHistory.now()
                $0.frontend = request.frontend
                $0.attrs = BuildHistory.attributes(request.options)
                $0.exporters = request.exporters.map { output in Bk_Exporter.with { $0.kind = output.kind } }
            }
        }
    }
    // All mutable job state and both registries share this condition.
    // Release it before evaluating a reference or writing to a channel.
    let condition = NSCondition()
    private var jobs: [String: Job] = [:]
    private var sessions: [String: BuildStream] = [:]
    private let version = Bk_Version.with {
        $0.package = "dockless"
        $0.version = "v0.35.2"
    }
    var worker: Bk_Worker {
        Bk_Worker.with {
            $0.id = "dockless"
            $0.labels = ["org.mobyproject.buildkit.worker.snapshotter": "dockless", "org.mobyproject.buildkit.worker.moby.host-gateway-ip": API.gateway]
            $0.version = version
            $0.platforms = Registry.arches.map { arch in
                Bk_Platform.with {
                    $0.arch = arch
                    $0.os = "linux"
                }
            }
        }
    }
    func add(_ id: String, _ mux: BuildStream) throws {
        condition.lock()
        defer { condition.unlock() }
        guard sessions[id] == nil else { throw Failure("duplicate BuildKit session") }
        sessions[id] = mux
        condition.broadcast()
    }
    func remove(_ id: String) {
        condition.lock()
        sessions.removeValue(forKey: id)
        condition.unlock()
    }
    private func wait<T>(_ channel: Channel, seconds: Double = 20, _ get: () -> T?) throws -> T {
        let deadline = Date(timeIntervalSinceNow: seconds)
        condition.lock()
        defer { condition.unlock() }
        while channel.isActive && deadline.timeIntervalSinceNow > 0 {
            if let value = get() { return value }
            _ = condition.wait(until: Date(timeIntervalSinceNow: 0.5))
        }
        throw Failure("BuildKit: timed out or disconnected")
    }

    func warning(_ job: Job, _ bytes: Data) {
        condition.lock()
        job.history.warnings += 1
        job.emit(Bk_Progress.with { $0.warnings = [bytes] })
        condition.broadcast()
        condition.unlock()
    }

    // Retain events until Status attaches. The client may open the streams in either order.
    func start(_ job: Job, _ name: String) -> BuildStep {
        var vertex = Bk_Vertex()
        vertex.digest = "sha256:" + Store.sha256(Data(UUID().uuidString.utf8))
        vertex.name = String(name.prefix(4096))
        vertex.started = BuildHistory.now()
        func record(_ event: Bk_Vertex) {
            condition.lock()
            if !job.finished {
                if event.cached { job.history.cached += 1 }
                if event.hasCompleted { job.history.done += 1 } else { job.history.total += 1 }
                job.emit(Bk_Progress.with { $0.vertices = [event] })
            }
            condition.broadcast()
            condition.unlock()
        }
        record(vertex)
        let digest = vertex.digest
        return BuildStep(
            write: { [self] stream, data in
                condition.lock()
                defer { condition.unlock() }
                // A disconnected or absent Status reader must not block the guest.
                guard !job.finished, job.logBytes < 4 << 20 else { return }
                let log = Bk_VertexLog.with {
                    $0.vertex = digest
                    $0.timestamp = BuildHistory.now()
                    $0.stream = Int64(stream)
                    $0.msg = data
                }
                job.logBytes += data.count
                job.emit(Bk_Progress.with { $0.logs = [log] })
                condition.broadcast()
            },
            finish: { cached in
                vertex.cached = cached
                vertex.completed = BuildHistory.now()
                record(vertex)
            })
    }

    func waitForSession(_ id: String, _ channel: Channel) throws -> BuildStream {
        try wait(channel) { sessions[id] }
    }

    func sourcePolicy(_ job: Job, mux: BuildStream, channel: Channel, extra: [Data] = []) throws -> SourcePolicy? {
        try SourcePolicy.make(job.request, sourceSession: mux, sources: job.sources, extra: extra) { id in
            try waitForSession(id, channel)
        }
    }

    func waitForJob(_ id: String, _ channel: Channel) throws -> Job {
        try wait(channel) { jobs[id] }
    }

    func linkedOutput(_ id: String) -> Output? {
        condition.withLock { jobs.values.lazy.compactMap { $0.pending[id] }.first }
    }

    struct Reply {
        let channel: Channel
        func send(_ value: some SwiftProtobuf.Message) throws {
            try channel.writeAndFlush(BuildRPC.packet(value.serializedData())).wait()
        }
        func empty() throws { try channel.writeAndFlush(BuildRPC.packet(Data())).wait() }
    }

    func handle(_ path: String, _ build: String, _ bytes: Data, _ channel: Channel) throws {
        let reply = Reply(channel: channel)
        if ProcessInfo.processInfo.environment["DOCKLESS_API_LOG"] != nil { warn("dockless RPC: \(path)") }
        let control = "/moby.buildkit.v1.Control/"
        if path.hasPrefix(Self.gateway) {
            try handleGateway(path, build, bytes, reply)
            return
        }
        switch path {
        case "/containerd.services.content.v1.Content/Read":
            let request = try Bk_ContentRead(serializedBytes: bytes)
            let data = try BuildHistory.content(request)
            try reply.send(
                Bk_ContentChunk.with {
                    $0.offset = request.offset
                    $0.data = data
                })
        case "/containerd.services.content.v1.Content/Info":
            let request = try Bk_ContentRead(serializedBytes: bytes)
            let data = try BuildHistory.content(request)
            try reply.send(
                Bk_ContentInfo.with {
                    $0.info.digest = request.digest
                    $0.info.size = Int64(data.count)
                })
        case control + "DiskUsage":
            let request = try LLBMessage(bytes)
            try request.check([1], [2])
            let filter = try CacheFilter(request.all(1).map(LLBMessage.string), age: request.int(2))
            try reply.send(Self.diskUsage(filter: filter))
        case control + "Prune":
            let request = try CachePruneRequest(LLBMessage(bytes))
            for record in try Self.prune(request) { try reply.send(record) }
        case control + "ListWorkers":
            try reply.send(Bk_Workers.with { $0.records = [worker] })
        case control + "Info":
            try reply.send(Bk_Info.with { $0.version = version })
        case control + "Status":
            try status(Bk_Status(serializedBytes: bytes).ref, reply)
        case control + "Solve":
            try solve(Bk_Solve(serializedBytes: bytes), reply)
        case control + "ListenBuildHistory":
            let query = try Bk_HistoryQuery(serializedBytes: bytes)
            condition.lock()
            let active = jobs.values.filter { !$0.finished && !$0.request.internalBuild }.map { $0.history }
            condition.unlock()
            for record in try BuildHistory.list(query, active: active) {
                try reply.send(
                    Bk_HistoryEvent.with {
                        $0.kind = record.hasCompleted ? 1 : 0
                        $0.record = record
                    })
            }
        case control + "UpdateBuildHistory":
            try BuildHistory.update(Bk_HistoryUpdate(serializedBytes: bytes))
            try reply.empty()
        default: throw Failure("unimplemented RPC \(path)")
        }
    }

    private func status(_ id: String, _ reply: Reply) throws {
        let channel = reply.channel
        // The build's own Status stream takes precedence over replay, even
        // if a fast build finished before its first reader attached.
        let replay = condition.withLock {
            guard let job = jobs[id] else { return true }
            return job.finished && job.events.isEmpty
        }
        if replay, let log = try BuildHistory.log(id) {
            try BuildLog.replay(log) { try reply.send($0) }
            return
        }
        let job = try waitForJob(id, channel)
        while true {
            let batch: [Bk_Progress] = try wait(channel, seconds: 86400) {
                if job.events.isEmpty { return job.finished ? [] : nil }
                let batch = job.events
                job.events.removeAll()
                job.logBytes = 0
                return batch
            }
            if batch.isEmpty { break }
            for event in batch { try reply.send(event) }
        }
    }

    private func solve(_ request: Bk_Solve, _ reply: Reply) throws {
        let channel = reply.channel
        guard !request.ref.isEmpty else { throw Failure("missing build ref") }
        if !request.policy.isEmpty { _ = try SourceRules(request.policy) }
        let job = Job(request)
        condition.lock()
        if jobs[request.ref] != nil {
            condition.unlock()
            throw Failure("duplicate build ref")
        }
        jobs[request.ref] = job
        condition.broadcast()
        condition.unlock()
        var architectures: [String] = []
        var success = false
        var response: [String: String] = [:]
        defer { finish(job, success: success, architectures: architectures, response: response) }
        let output: Output?
        if request.frontend.isEmpty && request.definition.isEmpty {
            output = try wait(channel, seconds: 86400) { job.result }.get()
        } else {
            output = try execute(job, request.frontend, request.options, request.definition, request.inputs, channel, raw: request.frontend.isEmpty)
        }
        guard let output = try output?.resolved() else {
            success = true
            try reply.empty()
            return
        }
        if output.id.isEmpty {
            success = true
            try reply.send(Bk_Response.with { $0.values = output.metadata.mapValues { String(decoding: $0, as: UTF8.self) } })
            return
        }
        architectures = Array(output.images.keys)
        condition.withLock {
            if let frontend = output.frontend { job.history.frontend = frontend }
            if let attrs = output.historyAttrs { job.history.attrs = attrs }
        }
        try output.validateNetworkMaterials(required: request.proxyNetwork && BuildProvenance.requiresCompleteMaterials(request.options))
        try export(output, job: job, channel: channel, response: &response)
        success = true
        try reply.send(Bk_Response.with { $0.values = response })
    }

    private func finish(_ job: Job, success: Bool, architectures: [String], response: [String: String]) {
        let request = job.request
        condition.lock()
        job.finished = true
        job.pending.removeAll()
        job.result = nil
        job.history.completed = BuildHistory.now()
        job.history.response = response
        if !success {
            job.history.error.code = 13
            job.history.error.message = "Build failed"
        }
        let history = job.history
        let log = job.savedLog
        job.savedLog = nil
        condition.broadcast()
        condition.unlock()
        if !request.internalBuild {
            do { try BuildHistory.save(history, architectures: architectures, log: log) } catch { warn("could not save build history: \(error)") }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 30) { [self] in
            condition.lock()
            jobs.removeValue(forKey: request.ref)
            condition.unlock()
        }
    }
}
