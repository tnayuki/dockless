import Darwin
import Foundation
import SwiftProtobuf

// A frontend's solves' results, held (not images) under a pin of their own until its image is made of
// the one it returns. Owned apart from the frontend, by the evaluations that may still need them: one
// left unrun (a gateway client that cancels a lazy solve, or returns another ref) lets them go with it,
// and keeps nothing else of the frontend's.
final class FrontendResults: @unchecked Sendable {
    let pin = "frontend-" + UUID().uuidString
    private let lock = NSLock()
    private var held: [String: Build.Held] = [:]
    deinit { Store.unpin(pin) }
    func release() { Store.unpin(pin) }
    func held(_ id: String) -> Build.Held? { lock.withLock { held[id] } }
    // a solve of the frontend's: its result held, not registered (the frontend's image is made of it)
    func solve(_ builder: Build.Builder, _ graph: LLBGraph, noCache: Bool) throws -> String {
        builder.holdResult = pin
        let (_, id) = try builder.solve(graph, noCache: noCache)
        if let result = builder.held { lock.withLock { held[id] = result } }
        return id
    }
}

// The frontend runs as an arm64 guest. Its stdin and stdout form the two
// directions of a private gRPC connection. No daemon socket enters the guest.
final class DockerfileFrontend: @unchecked Sendable {
    static let llbCaps =
        BuildSources.caps + [
            "source.ocilayout", "source.http", "source.http.checksum", "source.http.perm", "soruce.http.uidgid",
            "source.image", "source.local", "source.local.unique", "source.local.sessionid", "source.local.followpaths", "source.local.includepatterns",
            "source.local.excludepatterns", "source.local.sharedkeyhint", "exec.meta.base", "exec.meta.ulimit", "exec.meta.network", "exec.mount.bind", "file.base", "constraints",
            "platform",
            "exec.mount.selector", "exec.meta.proxyenv", "meta.description",
            "meta.ignorecache", "exec.mount.cache", "exec.mount.cache.sharing", "exec.mount.tmpfs", "exec.mount.tmpfs.size", "exec.mount.ssh", "exec.mount.secret",
            "exec.secretenv", "file.copy.includeexcludepatterns", "file.copy.requiredpaths", "file.copy.modestring",
        ]
    static let image = "docker.io/docker/dockerfile@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183"
    let context: String
    let dockerfile: String
    let options: [String: String]
    let arch: String
    let session: BuildStream
    var inputs: [String: Data] = [:]
    var cache = ExternalCache()
    var links: [String: BuildEvaluation] = [:]
    var capture = false
    var deferResult = false
    var epoch: Int64??  // the exporters' SOURCE_DATE_EPOCH (ImageTimes.exporterEpoch; nil: not given)
    private var deferred: [String: BuildEvaluation] = [:]
    private(set) var evaluation: BuildEvaluation?
    var policy: SourcePolicy?
    var sources = BuildSources()
    private var roots: [String: String] = [:]
    var progress: ((String) -> BuildStep)?
    var warning: ((Data) -> Void)?
    private(set) var metadata: [String: Data] = [:]
    private let lock = NSLock()
    private var returned: Bk_Return?
    private var results: [String: Data] = [:]
    private(set) var definition = Data()
    private let solved = FrontendResults()
    // the build its image is held by (Store.registerLayers), when an output may replace it
    var hold: String?
    init(context: String, dockerfile: String, options: [String: String], arch: String, session: BuildStream) {
        self.context = context
        self.dockerfile = dockerfile
        self.options = options
        self.arch = arch
        self.session = session
    }

    func run() throws -> String {
        var later = false  // (its image made later: the results held until then, or until they go)
        defer { if !later { solved.release() } }
        let host = Build.Builder()
        host.beginSolve()
        defer { host.endSolve() }
        let stage = try host.fromStage(Self.image)
        host.stages.append(stage)
        var pair: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw Failure("frontend socketpair") }
        let server = pair[0]
        let guest = pair[1]
        defer { close(guest) }
        let done = DispatchGroup()
        done.enter()
        DispatchQueue.global().async {
            defer { done.leave() }
            do { try BuildRPC.serve(server, buffered: [], session: nil, frontend: self) } catch { warn("frontend connection: \(error)") }
        }
        var env = ["BUILDKIT_SESSION_ID=dockless", "BUILDKIT_WORKERS=[]", "BUILDKIT_EXPORTEDPRODUCT=dockless"]
        for (i, key) in options.keys.sorted().enumerated() {
            env.append("BUILDKIT_FRONTEND_OPT_\(i)=\(key)=\(options[key]!)")
        }
        host.spawn = { args, env, root in try Run.spawnSelf(args, env: env, in: root, rpc: guest) }
        defer { shutdown(guest, SHUT_RDWR) }
        do { try host.run(stage, stage.entry ?? ["/bin/dockerfile-frontend"], env: env) } catch {
            if let failure = lock.withLock({ returned?.error }), let message = try? LLBMessage(failure).text(2) { throw Failure(message) }
            throw error
        }
        shutdown(guest, SHUT_RDWR)
        done.wait()
        guard let response = lock.withLock({ returned }) else { throw Failure("Dockerfile frontend exited without a result") }
        if !response.error.isEmpty { throw Failure((try? LLBMessage(response.error).text(2)) ?? "Dockerfile frontend failed") }
        let result = response.result
        metadata = result.metadata
        if options["requestid"] != nil { return "" }
        let ref = result.hasRef ? result.ref.id : result.legacy
        if !ref.isEmpty {
            guard let graph = lock.withLock({ results[ref] }) else { throw Failure("frontend returned an unknown ref") }
            definition = graph
        }
        if let pending = lock.withLock({ deferred[ref] }) {
            let (info, epoch, hold, solved) = (metadata, epoch, hold, solved)
            later = true
            evaluation = BuildEvaluation {
                defer { solved.release() }
                let id = try pending.value()
                return try Self.register(id, info, epoch: epoch, held: solved.held(id), hold: hold)
            }
            return ref
        }
        return try Self.register(ref, metadata, epoch: epoch, held: solved.held(ref), hold: hold)
    }

    // the image of the frontend's result: its config, with the snapshot's layers and the times
    // BuildKit's exporter adds (ImageTimes), the only image registered; epoch: the exporters'
    // SOURCE_DATE_EPOCH, else (not given) the frontend's. The snapshot: its solve's held result, else
    // (a nested frontend's result) the image ref names
    static func register(_ ref: String, _ metadata: [String: Data], epoch: Int64?? = nil, held: Build.Held? = nil, hold: String? = nil) throws -> String {
        let dir = Store.home + "/i/" + ref
        let snapshot =
            held.map { (try? JSONSerialization.jsonObject(with: $0.config)) as? [String: Any] ?? [:] } ?? (ref.isEmpty ? [:] : API.imageConfigJSON(ref))
        guard let data = metadata["containerimage.config"], var config = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw Failure("Dockerfile frontend: missing image config")
        }
        let rootfs = snapshot["rootfs"] ?? (["type": "layers", "diff_ids": []] as [String: Any])
        config["rootfs"] = rootfs
        config[ExternalCache.inlineKey] = snapshot[ExternalCache.inlineKey]
        let layers = ((rootfs as? [String: Any])?["diff_ids"] as? [Any])?.count ?? 0
        let base = metadata[ImageTimes.baseConfigKey].flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        let resolved = try metadata[ImageTimes.epochKey].flatMap { try ImageTimes.parseEpoch(String(decoding: $0, as: UTF8.self), key: "SOURCE_DATE_EPOCH") }
        let sde: Int64? = epoch ?? resolved
        let steps = held.map(\.steps) ?? (ref.isEmpty ? nil : ImageTimes.readSteps(dir))
        ImageTimes.patch(&config, layers: layers, layerTime: layers == 0 ? nil : snapshot["created"] as? String, epoch: sde, base: base, steps: steps)
        let out = try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .withoutEscapingSlashes])
        let chain = held.map(\.chain) ?? (ref.isEmpty ? nil : Store.lower(ofImage: dir))
        let id = try Store.registerLayers(chain: chain, config: out, tag: nil, hold: hold)
        // (kept with this image too: a parent frontend of a nested one registers its result again)
        if let steps { ImageTimes.writeSteps(steps, to: Store.home + "/i/" + id) }
        // (for rewrite-timestamp and another output's epoch: the base image's layers and history items,
        // as the frontend gave them)
        let baseLayers = ((base?["rootfs"] as? [String: Any])?["diff_ids"] as? [Any])?.count
        ImageTimes.writeNumber(baseLayers.map { Int64(min($0, layers)) }, ImageTimes.baseFile, to: Store.home + "/i/" + id)
        ImageTimes.writeNumber((base?["history"] as? [Any]).map { Int64($0.count) }, ImageTimes.baseHistoryFile, to: Store.home + "/i/" + id)
        return id
    }

    func call(_ path: String, _ data: Data) throws -> Data {
        guard path.hasPrefix("/moby.buildkit.v1.frontend.LLBBridge/") else { throw Failure("unexpected frontend method") }
        if ProcessInfo.processInfo.environment["DOCKLESS_API_LOG"] != nil { warn("frontend: \(path)") }
        switch path.split(separator: "/").last {
        case "Ping":
            func caps(_ names: [String]) -> [Bk_Cap] {
                names.map { name in
                    Bk_Cap.with {
                        $0.id = name
                        $0.enabled = true
                    }
                }
            }
            return try Bk_Pong.with {
                $0.workers = [BuildRPC.state.worker]
                $0.frontend = caps(["solve.base", "return", "proto.refarray", "readfile", "statfile", "resolveimage", "frontend.inputs", "gateway.warnings"])
                $0.llb = caps(Self.llbCaps)
            }.serializedData()
        case "Inputs": return try Bk_Inputs.with { $0.definitions = inputs }.serializedData()
        case "Warn":
            // WarnRequest and VertexWarning share the same protobuf fields.
            warning?(data)
            return Data()
        case "ReadFile", "StatFile":
            let request = try Bk_Read(serializedBytes: data)
            let root: String
            if let source = lock.withLock({ roots[request.ref] }) {
                root = source
            } else if lock.withLock({ results[request.ref] != nil }) {
                let pending = lock.withLock { deferred[request.ref] }
                let id = try pending?.value() ?? request.ref
                if let result = solved.held(id) { root = try sources.snapshot(lower: result.chain) } else { root = try sources.snapshot(id) }
            } else {
                throw Failure("unknown frontend input")
            }
            if path.hasSuffix("/StatFile") { return try BuildSources.statFile(request, from: root).serializedData() }
            return try BuildSources.read(request, from: root).serializedData()
        case "ResolveImageConfig":
            let request = try Bk_Resolve(serializedBytes: data)
            guard request.platform.os.isEmpty || request.platform.os == "linux" else { throw Failure("unsupported image OS") }
            let target = request.platform.arch.isEmpty ? arch : request.platform.arch
            guard request.policies.isEmpty else { throw Failure("inline source policies unsupported") }
            if request.resolver != 0 {
                return try OCIInput.resolve(request, platform: target, session: session, policy: policy).serializedData()
            }
            let checked = try policy?.checkImage(request.ref, arch: target)
            let dir = try checked.map { Store.home + "/i/" + $0 } ?? Registry.image(request.ref, arch: target)
            if capture {
                let resolved = try sources.policyImage(request.ref, arch: target)
                guard resolved.dir == dir else { throw Failure("local image differs from registry material") }
            }
            let config = try Data(contentsOf: URL(fileURLWithPath: dir + "/config.json"))
            return try Bk_Image.with {
                $0.ref = request.ref
                $0.config = config
            }.serializedData()
        case "Solve":
            let request = try Bk_GatewaySolve(serializedBytes: data)
            guard request.policies.isEmpty else { throw Failure("nested inline policies unsupported") }
            try cache.load(request.cacheImports, session: session, warning: warning)
            if !request.frontend.isEmpty {
                // # syntax=docker/dockerfile:1 delegates to the stable Dockerfile
                // frontend. Reuse our pinned frontend, with cmdline preventing
                // a second syntax dispatch. Never run arbitrary gateway images.
                guard request.frontend == "gateway.v0", options["cmdline"] == nil,
                    let source = request.options["source"],
                    ["docker/dockerfile:1", "docker.io/docker/dockerfile:1", Self.image].contains(source),
                    request.options["cmdline"] != nil, request.definition.isEmpty
                else { throw Failure("unsupported nested frontend \(request.frontend)") }
                let child = DockerfileFrontend(context: context, dockerfile: dockerfile, options: request.options, arch: arch, session: session)
                child.inputs = request.inputs.isEmpty ? inputs : request.inputs
                child.capture = capture
                child.epoch = epoch
                child.hold = hold
                child.cache = cache
                child.policy = policy
                child.links = links
                child.sources = sources
                child.progress = progress
                child.warning = warning
                let ref = try child.run()
                lock.withLock { results[ref] = child.definition }
                return try Bk_GatewayResponse.with {
                    $0.result.metadata = child.metadata
                    if request.allowArray {
                        $0.result.ref.id = ref
                        $0.result.ref.definition = child.definition
                    } else if request.allowResult {
                        $0.result.legacy = ref
                    } else {
                        $0.ref = ref
                    }
                }.serializedData()
            }
            var id = ""
            if !request.definition.isEmpty {
                let graph = try LLBGraph(request.definition)
                let checked = try policy?.check(graph, arch: arch)
                if let source = try graph.gitSource {
                    let root = try sources.resolve(source, session: session)
                    id = UUID().uuidString
                    lock.withLock { roots[id] = root }
                } else if graph.vertices.count == 1, let v = graph.vertices.first, v.kind == 3,
                    let source = try? v.op.message(3).text(1), ["local://dockerfile", "local://context"].contains(source)
                {
                    id = String(source.dropFirst(8))
                    lock.withLock { roots[id] = id == "context" ? context : dockerfile }
                } else {
                    let builder = Build.Builder()
                    builder.checkedImages = checked ?? [:]
                    if capture {
                        for vertex in graph.vertices where vertex.kind == 3 {
                            let name = try vertex.op.message(3).text(1)
                            if name.hasPrefix("docker-image://") {
                                let target = try vertex.op.all(10).isEmpty ? arch : vertex.op.message(10).text(1)
                                let ref = String(name.dropFirst("docker-image://".count))
                                let remote = try sources.policyImage(ref, arch: target)
                                guard try Registry.image(ref, arch: target) == remote.dir else { throw Failure("image material changed during build") }
                                builder.checkedImages[vertex.digest] = remote.id
                            }
                        }
                    }
                    builder.links = links
                    builder.buildSession = session
                    builder.sources = sources
                    builder.externalCache = cache
                    builder.progress = progress
                    builder.ctx = context
                    builder.sourceRoot = { [sources, session] in try sources.resolve($0, session: session) }
                    builder.targetArch = arch
                    builder.secretProvider = { [session] in try SessionCall.secret(session, $0) }
                    let noCache = options["no-cache"] != nil
                    if deferResult && !request.evaluate && (!links.isEmpty || graph.vertices.contains(where: { $0.kind == 2 || $0.kind == 4 })) {
                        id = UUID().uuidString
                        lock.withLock { deferred[id] = BuildEvaluation { [solved] in try solved.solve(builder, graph, noCache: noCache) } }
                    } else {
                        id = try solved.solve(builder, graph, noCache: noCache)
                    }
                    lock.withLock { results[id] = request.definition }
                }
            }
            return try Bk_GatewayResponse.with {
                if request.allowArray { $0.result.ref.id = id } else if request.allowResult { $0.result.legacy = id } else { $0.ref = id }
            }.serializedData()
        case "Return":
            let result = try Bk_Return(serializedBytes: data)
            lock.withLock { returned = result }
            return Data()
        default: throw Failure("unsupported frontend method \(path)")
        }
    }
}
