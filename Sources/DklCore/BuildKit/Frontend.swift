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
    private var images = Set<String>()
    private var scanStages: [String: SBOMSnapshot] = [:]
    func scanSnapshot(_ digest: String) -> SBOMSnapshot? { lock.withLock { scanStages[digest] } }
    deinit { release() }
    func release() {
        let ids = lock.withLock {
            let ids = images
            images.removeAll()
            return ids
        }
        for id in ids { Store.releaseImage(id, hold: pin) }
        Store.unpin(pin)
    }
    func trackImage(_ id: String) { _ = lock.withLock { images.insert(id) } }
    func held(_ id: String) -> Build.Held? { lock.withLock { held[id] } }
    // a solve of the frontend's: its result held, not registered (the frontend's image is made of it)
    func solve(_ builder: Build.Builder, _ graph: LLBGraph, noCache: Bool) throws -> String {
        builder.holdResult = pin
        let (_, id) = try builder.solve(graph, noCache: noCache)
        lock.withLock {
            if let result = builder.held { held[id] = result }
            if builder.retainScanVertices {
                for (vertex, stage) in zip(graph.vertices, builder.stages) {
                    scanStages[vertex.digest] = SBOMSnapshot(chain: stage.chain)
                }
            }
        }
        return id
    }
}

// Select each frontend image once for the entire build, regardless of the target platform.
final class FrontendImages: @unchecked Sendable {
    private let lock = NSLock()
    private var images: [String: String] = [:]

    func resolve(_ ref: String, explicit: Bool, policy: SourcePolicy?, sources: BuildSources, capture: Bool, session: BuildStream? = nil) throws -> String {
        try lock.withLock {
            let selected = explicit ? try policy?.image(ref, arch: "arm64") : nil
            let ref = selected?.ref ?? ref
            let checked = selected?.id
            let name = Store.Ref(ref)
            let key = name.registry + "/" + name.repo + "@" + name.tag
            if let id = images[key] {
                guard checked == nil || checked == id else { throw Failure("frontend image changed during build") }
                return id
            }
            let dir = try checked.map { Store.home + "/i/" + $0 } ?? Registry.image(ref, arch: "arm64", session: session)
            if explicit && capture {
                let remote = try sources.policyImage(ref, arch: "arm64", session: session)
                guard remote.dir == dir else { throw Failure("frontend image differs from registry material") }
            }
            let id = (dir as NSString).lastPathComponent
            images[key] = id
            return id
        }
    }
}

// The frontend runs as an arm64 guest. Its stdin and stdout form the two
// directions of a private gRPC connection. No daemon socket enters the guest.
final class DockerfileFrontend: @unchecked Sendable {
    static let llbCaps =
        BuildSources.caps + [
            "source.ocilayout", "source.http", "source.http.checksum", "source.http.perm", "soruce.http.uidgid",
            "source.image", "source.local", "source.local.unique", "source.local.sessionid", "source.local.followpaths", "source.local.includepatterns",
            "source.local.excludepatterns", "source.local.sharedkeyhint", "exec.meta.base", "exec.meta.ulimit", "exec.meta.network", "exec.meta.network.proxy", "exec.mount.bind",
            "file.base", "constraints",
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
    let sessionID: String
    let imageRef: String
    let explicitImage: Bool
    let depth: Int
    var frontendImages = FrontendImages()
    var inputs: [String: Data] = [:]
    var cache = ExternalCache()
    var links: [String: BuildEvaluation] = [:]
    var capture = false
    var sbomScanner: SBOMScanner?
    private var scanBundles: [String: SBOMBundle] = [:]
    private(set) var sbomAttestations: [String: Bk_Attestations] = [:]
    private(set) var sbomPredicates: [[String: Any]] = []
    var deferResult = false
    var epoch: Int64??  // the exporters' SOURCE_DATE_EPOCH (ImageTimes.exporterEpoch; nil: not given)
    private var deferred: [String: BuildEvaluation] = [:]
    private(set) var evaluation: BuildEvaluation?
    var policy: SourcePolicy?
    var proxyNetwork = false
    var networkCapture: NetworkProxyCapture?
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
    init(
        context: String, dockerfile: String, options: [String: String], arch: String, session: BuildStream, sessionID: String,
        imageRef: String = DockerfileFrontend.image, explicitImage: Bool = false, depth: Int = 0
    ) {
        self.context = context
        self.dockerfile = dockerfile
        self.options = options
        self.arch = arch
        self.session = session
        self.sessionID = sessionID
        self.imageRef = imageRef
        self.explicitImage = explicitImage
        self.depth = depth
    }

    static func selectImage(_ frontend: String, options: [String: String]) throws -> String {
        if frontend == "dockerfile.v0" { return image }
        guard frontend == "gateway.v0", options["devel"] == nil, let source = options["source"] else {
            throw Failure("unsupported frontend or missing gateway source: " + frontend)
        }
        let ref = Store.Ref(source)
        try RegistrySessionAuth.validateReference(source)
        if ref.registry == "registry-1.docker.io", ref.repo == "docker/dockerfile", ref.tag == "1" { return image }
        return source
    }

    static func nestedImage(parent: String, depth: Int, options: [String: String], request: Bk_GatewaySolve) throws -> String {
        guard depth == 0, request.definition.isEmpty else { throw Failure("unsupported nested frontend " + request.frontend) }
        if request.frontend == "dockerfile.v0" { return image }
        // Only the built-in Dockerfile parser may select a gateway image by a #syntax directive.
        guard parent == image, options["cmdline"] == nil, request.options["cmdline"] != nil, request.frontend == "gateway.v0" else {
            throw Failure("unsupported nested frontend " + request.frontend)
        }
        return try selectImage(request.frontend, options: request.options)
    }

    static func environment(options: [String: String], sessionID: String, worker: Bk_Worker) throws -> [String] {
        let workers: [[String: Any]] = [
            ["ID": worker.id, "Labels": worker.labels, "Platforms": worker.platforms.map { ["os": $0.os, "architecture": $0.arch] }]
        ]
        let json = String(decoding: try JSONSerialization.data(withJSONObject: workers), as: UTF8.self)
        var env = ["BUILDKIT_SESSION_ID=" + sessionID, "BUILDKIT_WORKERS=" + json, "BUILDKIT_EXPORTEDPRODUCT=dockless"]
        for (i, key) in options.keys.sorted().enumerated() {
            guard !key.contains("="), !key.utf8.contains(0), !options[key]!.utf8.contains(0) else { throw Failure("invalid frontend option") }
            env.append("BUILDKIT_FRONTEND_OPT_\(i)=\(key)=\(options[key]!)")
        }
        return env
    }

    func run() throws -> String {
        var later = false  // (its image made later: the results held until then, or until they go)
        defer { if !later { solved.release() } }
        let host = Build.Builder()
        host.proxyNetwork = proxyNetwork
        host.networkSourcePolicy = policy
        host.networkCapture = networkCapture
        host.beginSolve()
        defer { host.endSolve() }
        let id = try frontendImages.resolve(imageRef, explicit: explicitImage, policy: policy, sources: sources, capture: capture, session: session)
        let stage = try host.fromStage(id, snapshot: true)
        host.stages.append(stage)
        let env = try Self.environment(options: options, sessionID: sessionID, worker: BuildRPC.state.worker)
        let argv = stage.entry ?? (imageRef == Self.image ? ["/bin/dockerfile-frontend"] : ["/run"])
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
        host.spawn = { args, env, root in try Run.spawnSelf(args, env: env, in: root, rpc: guest) }
        defer {
            shutdown(guest, SHUT_RDWR)
            done.wait()
        }
        do { try host.run(stage, argv, env: env, offline: !proxyNetwork) } catch {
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
        if ref.isEmpty && metadata["containerimage.config"] == nil { return "" }
        if !ref.isEmpty {
            guard lock.withLock({ scanBundles[ref] == nil }) else { throw Failure("SBOM bundle cannot be used as the image result") }
            guard let graph = lock.withLock({ results[ref] }) else { throw Failure("frontend returned an unknown ref") }
            definition = graph
        }
        if sbomScanner != nil {
            let attestations = result.attestations.values.flatMap(\.attestation)
            guard attestations.count == 1, let attestation = attestations.first,
                attestation.kind == 1, attestation.inTotoPredicateType == "https://spdx.dev/Document", attestation.path.isEmpty,
                attestation.inTotoSubjects.isEmpty, let bundle = lock.withLock({ scanBundles[attestation.ref.id] })
            else { throw Failure("frontend did not return the SBOM scanner bundle") }
            let digest: String? = try definition.isEmpty ? nil : LLBMessage(definition).all(1).last.flatMap { try LLBMessage($0).message(1).text(1) }
            guard bundle.coreDigest == digest else { throw Failure("SBOM scanner did not scan the image result") }
            sbomAttestations = result.attestations
            sbomPredicates = try SBOMScanner.predicates(bundle)
        } else if !result.attestations.isEmpty {
            throw Failure("unsupported frontend attestations")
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
        let data = metadata["containerimage.config"] ?? held?.config ?? (ref.isEmpty ? nil : try? Data(contentsOf: URL(fileURLWithPath: dir + "/config.json")))
        guard let data, var config = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw Failure("frontend: missing image config")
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
                $0.frontend = caps(
                    [
                        "solve.base", "return", "proto.refarray", "readfile", "statfile", "resolveimage", "frontend.inputs", "gateway.warnings", "gateway.evaluate",
                        "source.metaresolver", "source.metaresolver.image.attestations", "source.metaresolver.http.checksumrequest",
                    ]
                        + (sbomScanner == nil ? [] : ["reference.attestations"]))
                $0.llb = caps(Self.llbCaps)
            }.serializedData()
        case "Inputs": return try Bk_Inputs.with { $0.definitions = inputs }.serializedData()
        case "Warn":
            // WarnRequest and VertexWarning share the same protobuf fields.
            warning?(data)
            return Data()
        case "Evaluate":
            let ref = try Bk_Ref(serializedBytes: data).id
            let pending = lock.withLock { deferred[ref] }
            guard lock.withLock({ results[ref] != nil || roots[ref] != nil }) else { throw Failure("unknown frontend input") }
            _ = try pending?.value()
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
        case "ResolveSourceMeta":
            var request = try Bk_PolicyMetaRequest(serializedBytes: data)
            let target = request.platform.arch.isEmpty ? arch : request.platform.arch
            var checked: String?
            if let policy = try SourcePolicy.adding(request.policies, to: self.policy, sources: sources) {
                let selected = try policy.resolve(request.source, arch: target)
                request.source = selected.op
                checked = selected.id
                request.policies = []
            }
            if !request.hasImage, request.source.identifier.hasPrefix("docker-image://") {
                let mode = options["image-resolve-mode"] ?? ""
                if mode == "pull" || (request.resolveMode.isEmpty && request.source.attrs["image.resolvemode"] == nil) { request.resolveMode = mode }
            }
            return try sources.policyMeta(request, arch: target, session: session, checkedImage: checked, allowLocalConfig: true, capture: capture).serializedData()
        case "ResolveImageConfig":
            let request = try Bk_Resolve(serializedBytes: data)
            guard request.platform.os.isEmpty || request.platform.os == "linux" else { throw Failure("unsupported image OS") }
            let target = request.platform.arch.isEmpty ? arch : request.platform.arch
            let policy = try SourcePolicy.adding(request.policies, to: self.policy, sources: sources)
            if request.resolver != 0 {
                return try OCIInput.resolve(request, platform: target, session: session, policy: policy).serializedData()
            }
            let selected = try policy?.image(request.ref, arch: target)
            let ref = selected?.ref ?? request.ref
            let checked = selected?.id
            let dir = try sources.imageDirectory(ref, arch: target, mode: request.resolveMode, session: session, checked: checked)
            if capture {
                let resolved = try sources.policyImage(ref, arch: target, session: session)
                guard resolved.dir == dir else { throw Failure("local image differs from registry material") }
            }
            let config = try Data(contentsOf: URL(fileURLWithPath: dir + "/config.json"))
            return try Bk_Image.with {
                $0.ref = ref
                $0.config = config
            }.serializedData()
        case "Solve":
            let request = try Bk_GatewaySolve(serializedBytes: data)
            let policy = try SourcePolicy.adding(request.policies, to: self.policy, sources: sources)
            try cache.load(request.cacheImports, session: session, warning: warning)
            if !request.frontend.isEmpty {
                let selected = try Self.nestedImage(parent: imageRef, depth: depth, options: options, request: request)
                if sbomScanner != nil, selected != Self.image { throw Failure("SBOM scanning requires the built-in Dockerfile frontend") }
                let child = DockerfileFrontend(
                    context: context, dockerfile: dockerfile, options: request.options, arch: arch, session: session, sessionID: sessionID,
                    imageRef: selected, explicitImage: request.frontend == "gateway.v0", depth: depth + 1)
                child.frontendImages = frontendImages
                child.inputs = request.inputs
                child.deferResult = deferResult && !request.evaluate
                child.capture = capture
                child.sbomScanner = sbomScanner
                child.epoch = epoch
                child.hold = solved.pin
                child.cache = cache
                child.policy = policy
                child.proxyNetwork = proxyNetwork
                child.networkCapture = networkCapture
                child.links = links
                child.sources = sources
                child.progress = progress
                child.warning = warning
                let ref = try child.run()
                lock.withLock {
                    for (id, bundle) in child.scanBundles {
                        scanBundles[id] = bundle
                        roots[id] = bundle.root
                    }
                    if !ref.isEmpty {
                        results[ref] = child.definition
                        if let pending = child.evaluation {
                            deferred[ref] = BuildEvaluation { [solved] in
                                let id = try pending.value()
                                solved.trackImage(id)
                                return id
                            }
                        } else {
                            solved.trackImage(ref)
                        }
                    }
                }
                return try Bk_GatewayResponse.with {
                    $0.result.metadata = child.metadata
                    $0.result.attestations = child.sbomAttestations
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
                if let scanner = sbomScanner, let plan = try SBOMPlan(request.definition) {
                    let id = try scan(plan, scanner: scanner, policy: policy, policies: request.policies)
                    return try Bk_GatewayResponse.with {
                        $0.result.ref.id = id
                        $0.result.ref.definition = request.definition
                    }.serializedData()
                }
                var graph = try LLBGraph(request.definition)
                let checked = try policy?.check(&graph, arch: arch)
                if imageRef == Self.image && !explicitImage && !request.final, let source = try graph.gitSource {
                    let root = try sources.resolve(source, session: session)
                    id = UUID().uuidString
                    lock.withLock { roots[id] = root }
                } else if imageRef == Self.image && !explicitImage && !request.final, graph.vertices.count == 1, let v = graph.vertices.first, v.kind == 3,
                    let source = try? v.op.message(3).text(1), ["local://dockerfile", "local://context"].contains(source),
                    Store.isDir(source == "local://context" ? context : dockerfile)
                {
                    id = UUID().uuidString
                    lock.withLock { roots[id] = source == "local://context" ? context : dockerfile }
                } else {
                    let builder = Build.Builder()
                    builder.checkedImages = checked ?? [:]
                    if capture {
                        for vertex in graph.vertices where vertex.kind == 3 {
                            let name = try vertex.op.message(3).text(1)
                            if name.hasPrefix("docker-image://") {
                                let target = try vertex.op.all(10).isEmpty ? arch : vertex.op.message(10).text(1)
                                let ref = String(name.dropFirst("docker-image://".count))
                                let remote = try sources.policyImage(ref, arch: target, session: session)
                                let mode = try Bk_SourceOp(serializedBytes: vertex.op.one(3)).attrs["image.resolvemode"] ?? ""
                                let dir = try sources.imageDirectory(ref, arch: target, mode: mode, session: session, checked: builder.checkedImages[vertex.digest])
                                guard dir == remote.dir else { throw Failure("image material changed during build") }
                                builder.checkedImages[vertex.digest] = remote.id
                            }
                        }
                    }
                    builder.links = links
                    builder.buildSession = session
                    builder.proxyNetwork = proxyNetwork
                    builder.networkSourcePolicy = policy
                    builder.networkCapture = networkCapture
                    builder.sources = sources
                    builder.externalCache = cache
                    builder.progress = progress
                    if imageRef == Self.image, Store.isDir(context) { builder.ctx = context }
                    let df = imageRef == Self.image ? dockerfile : ""
                    builder.sourceRoot = { [sources, session] source in
                        if try source.text(1) == "local://dockerfile", Store.isDir(df) { return df }
                        return try sources.resolve(source, session: session)
                    }
                    if imageRef != Self.image { builder.resultConfig = { st, inline in try ImageTimes.rawConfig(st, epoch: nil, inlineCache: inline) } }
                    builder.targetArch = arch
                    builder.retainScanVertices = sbomScanner != nil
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
                if request.allowArray {
                    $0.result.ref.id = id
                    $0.result.ref.definition = request.definition
                } else if request.allowResult {
                    $0.result.legacy = id
                } else {
                    $0.ref = id
                }
            }.serializedData()
        case "Return":
            let result = try Bk_Return(serializedBytes: data)
            lock.withLock { returned = result }
            return Data()
        default: throw Failure("unsupported frontend method \(path)")
        }
    }

    private func scan(_ plan: SBOMPlan, scanner: SBOMScanner, policy: SourcePolicy?, policies: [Data]) throws -> String {
        var core: SBOMSnapshot?
        var coreDigest: String?
        var extras: [String: SBOMSnapshot] = [:]
        for input in plan.inputs {
            let snapshot: SBOMSnapshot
            if let digest = input.digest {
                if let held = solved.scanSnapshot(digest) {
                    snapshot = held
                } else {
                    // A scan of the context can introduce a source not needed by
                    // the image. Never re-run a build step to recover an extra.
                    let definition = try plan.subDefinition(digest)
                    let graph = try LLBGraph(definition)
                    guard input.name == "sbom-context", graph.vertices.count == 1, let vertex = graph.vertices.first, vertex.kind == 3 else {
                        throw Failure("SBOM input was not part of the solved image")
                    }
                    let source = try vertex.op.message(3).text(1)
                    guard source == "local://context" || source.hasPrefix("git://") else { throw Failure("unsupported SBOM context source") }
                    let request = Bk_GatewaySolve.with {
                        $0.definition = definition
                        $0.allowArray = true
                        $0.final = true
                        $0.policies = policies
                    }
                    let response = try Bk_GatewayResponse(serializedBytes: call("/moby.buildkit.v1.frontend.LLBBridge/Solve", request.serializedData()))
                    guard let held = solved.held(response.result.ref.id) else { throw Failure("missing SBOM context snapshot") }
                    snapshot = SBOMSnapshot(chain: held.chain)
                }
            } else {
                snapshot = SBOMSnapshot(chain: nil)
            }
            if input.name == "sbom" {
                core = snapshot
                coreDigest = input.digest
            } else {
                extras[input.name] = snapshot
            }
        }
        guard let core else { throw Failure("missing SBOM core scan input") }
        let expected = extras.isEmpty ? [] : Set((Array(extras.keys) + ["sbom"]).map { $0 + ".spdx.json" })
        let bundle = try SBOMBundle(coreDigest: coreDigest, expected: expected)
        let step = progress?("[linux/" + arch + "] generating SBOM using " + scanner.generator)
        defer { step?() }
        try scanner.run(
            core: core, extras: extras, bundle: bundle, sources: sources, policy: policy, session: session, step: step,
            proxyNetwork: proxyNetwork, networkCapture: networkCapture)
        _ = try SBOMScanner.predicates(bundle)
        let id = UUID().uuidString
        lock.withLock {
            scanBundles[id] = bundle
            roots[id] = bundle.root
        }
        return id
    }
}
