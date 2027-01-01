import Foundation
import NIOCore
import SwiftProtobuf

extension BuildCoordinator {
    static let gateway = "/moby.buildkit.v1.frontend.LLBBridge/"

    func handleGateway(_ path: String, _ build: String, _ bytes: Data, _ reply: Reply) throws {
        let channel = reply.channel
        let gateway = Self.gateway
        switch path {
        case gateway + "Ping":
            func caps(_ names: [String]) -> [Bk_Cap] {
                names.map { name in
                    Bk_Cap.with {
                        $0.id = name
                        $0.enabled = true
                    }
                }
            }
            try reply.send(
                Bk_Pong.with {
                    $0.frontend = caps([
                        "solve.base", "return", "returnmap", "proto.refarray", "reference.output", "gateway.evaluate", "gateway.solve.metadata", "frontend.inputs", "statfile",
                        "readfile",
                        "resolveimage", "source.metaresolver", "source.metaresolver.image.attestations", "source.metaresolver.http.checksumrequest",
                    ])
                    $0.llb = caps(DockerfileFrontend.llbCaps + ["exporter.image.attestations", "source.policy.session", "source.policy", "gc.freespacefilter"])
                    $0.workers = [worker]
                })
        case gateway + "ReadFile", gateway + "StatFile":
            try readFile(build, request: Bk_Read(serializedBytes: bytes), stat: path.hasSuffix("/StatFile"), reply: reply)
        case gateway + "ResolveImageConfig":
            try resolveImage(build, request: Bk_Resolve(serializedBytes: bytes), reply: reply)
        case gateway + "ResolveSourceMeta":
            let job = try waitForJob(build, channel)
            let mux = try waitForSession(job.request.session, channel)
            var request = try Bk_PolicyMetaRequest(serializedBytes: bytes)
            let target = request.platform.arch.isEmpty ? "arm64" : request.platform.arch
            var checked: String?
            if let policy = try sourcePolicy(job, mux: mux, channel: channel, extra: request.policies) {
                let selected = try policy.resolve(request.source, arch: target)
                request.source = selected.op
                checked = selected.id
                request.policies = []
            }
            if !request.hasImage, request.source.identifier.hasPrefix("docker-image://") {
                let mode = job.request.options["image-resolve-mode"] ?? ""
                if mode == "pull" || (request.resolveMode.isEmpty && request.source.attrs["image.resolvemode"] == nil) { request.resolveMode = mode }
            }
            let capture = (job.request.options["attest:provenance"] ?? "").split(separator: ",").contains("mode=max")
            try reply.send(job.sources.policyMeta(request, arch: target, session: mux, checkedImage: checked, allowLocalConfig: true, capture: capture))
        case gateway + "Solve":
            let job = try waitForJob(build, channel)
            try gatewaySolve(job, request: Bk_GatewaySolve(serializedBytes: bytes), reply: reply)
        case gateway + "Return":
            let result = try Bk_Return(serializedBytes: bytes)
            let job = try waitForJob(build, channel)
            receiveResult(job, result)
            try reply.empty()
        case gateway + "Evaluate":
            let job = try waitForJob(build, channel)
            let ref = try Bk_Ref(serializedBytes: bytes).id
            condition.lock()
            let pending = job.pending[ref]
            let known = pending != nil || job.roots[ref] != nil
            condition.unlock()
            guard known else { throw Failure("unknown build reference") }
            _ = try pending?.resolved()
            try reply.empty()
        case gateway + "Inputs":
            let job = try waitForJob(build, channel)
            try reply.send(Bk_Inputs.with { $0.definitions = job.request.inputs })
        default: throw Failure("unimplemented RPC \(path)")
        }
    }

    private func readFile(_ build: String, request: Bk_Read, stat: Bool, reply: Reply) throws {
        let job = try waitForJob(build, reply.channel)
        condition.lock()
        let source = job.roots[request.ref]
        let pending = job.pending[request.ref]
        condition.unlock()
        let root: String
        if let source {
            root = source
        } else if let pending, !pending.id.isEmpty {
            root = try job.sources.snapshot(pending.resolved().id)
        } else {
            throw Failure("unknown source reference")
        }
        if stat {
            try reply.send(BuildSources.statFile(request, from: root))
        } else {
            try reply.send(BuildSources.read(request, from: root))
        }
    }

    private func resolveImage(_ build: String, request: Bk_Resolve, reply: Reply) throws {
        let channel = reply.channel
        guard request.platform.os.isEmpty || request.platform.os == "linux" else { throw Failure("unsupported image OS") }
        let target = request.platform.arch.isEmpty ? "arm64" : request.platform.arch
        let job = build.isEmpty ? nil : try waitForJob(build, channel)
        let mux = try job.map { try waitForSession($0.request.session, channel) }
        var policy: SourcePolicy?
        if let job, let mux {
            policy = try sourcePolicy(job, mux: mux, channel: channel, extra: request.policies)
        } else if !request.policies.isEmpty {
            throw Failure("unknown build for source policy")
        }
        if request.resolver != 0 {
            guard let mux else { throw Failure("unknown build for OCI layout") }
            try reply.send(OCIInput.resolve(request, platform: target, session: mux, policy: policy))
            return
        }
        let selected = try policy?.image(request.ref, arch: target)
        let ref = selected?.ref ?? request.ref
        let dir = try (job?.sources ?? BuildSources()).imageDirectory(ref, arch: target, mode: request.resolveMode, session: mux, checked: selected?.id)
        try reply.send(
            Bk_Image.with {
                $0.ref = ref
                $0.config = try Data(contentsOf: URL(fileURLWithPath: dir + "/config.json"))
            })
    }

    private func gatewaySolve(_ job: Job, request req: Bk_GatewaySolve, reply: Reply) throws {
        let channel = reply.channel
        do {
            guard req.frontend.isEmpty || req.definition.isEmpty else { throw Failure("cannot solve a definition and a frontend together") }
            if !req.cacheImports.isEmpty {
                try job.cache.load(req.cacheImports, session: waitForSession(job.request.session, channel)) { [self] in warning(job, $0) }
            }
            if !req.definition.isEmpty, try LLBGraph(req.definition).gitSource != nil {
                let session = try waitForSession(job.request.session, channel)
                var graph = try LLBGraph(req.definition)
                try sourcePolicy(job, mux: session, channel: channel, extra: req.policies)?.check(&graph, arch: "arm64")
                guard let source = try graph.gitSource else { throw Failure("invalid Git source") }
                let step = start(job, "[internal] load Git source")
                defer { step() }
                let path = try job.sources.resolve(source, session: session)
                if try source.all(2).contains(where: { raw in
                    let pair = try LLBMessage(raw)
                    return try pair.text(1) == "git.advice" && pair.text(2) == "true"
                }) {
                    step.write(2, Data("Checked out the requested Git commit in detached HEAD state.\n".utf8))
                }
                let ref = UUID().uuidString
                condition.lock()
                job.roots[ref] = path
                condition.unlock()
                try reply.send(
                    Bk_GatewayResponse.with {
                        if req.allowArray {
                            $0.result.ref.id = ref
                            $0.result.ref.definition = req.definition
                        } else if req.allowResult {
                            $0.result.legacy = ref
                        } else {
                            $0.ref = ref
                        }
                    })
                return
            }
            // (a client's own LLB with no frontend, as buildctl sends it: BuildKit's exporter's image of it)
            let output = try execute(
                job, req.frontend, req.options, req.definition, req.inputs, channel, lazy: !req.evaluate, raw: req.frontend.isEmpty && !req.definition.isEmpty,
                policies: req.policies)
            let id = storePending(output, in: job)
            var answer = Bk_GatewayResponse()
            answer.result.metadata = output.metadata
            if req.allowArray && !id.isEmpty {
                answer.result.ref.id = id
                answer.result.ref.definition = output.definition
            } else if req.allowResult {
                answer.result.legacy = id
            } else {
                answer.ref = id
            }
            try reply.send(answer)
        } catch {
            condition.lock()
            job.result = .failure(error)
            condition.broadcast()
            condition.unlock()
            throw error
        }
    }

    func storePending(_ output: Output, in job: Job) -> String {
        guard !output.id.isEmpty else { return "" }
        // Independent solves can produce the same image config digest but
        // different provenance. The gateway reference identifies a solve.
        // Lazy references already have an opaque ID shared with linked inputs.
        let ref = output.evaluation == nil ? UUID().uuidString : output.id
        condition.withLock { job.pending[ref] = output }
        return ref
    }

    func receiveResult(_ job: Job, _ result: Bk_Return) {
        condition.lock()
        if job.result == nil {
            let id = result.result.hasRef ? result.result.ref.id : result.result.legacy
            if !result.error.isEmpty {
                job.result = .failure(Failure((try? LLBMessage(result.error).text(2)) ?? "BuildKit frontend returned an error"))
            } else if id.isEmpty {
                job.result = .success(Output(id: "", names: [], images: [:], metadata: result.result.metadata))
            } else if var output = job.pending[id] {
                output.metadata.merge(result.result.metadata) { _, value in value }
                job.result = .success(output)
            } else {
                job.result = .failure(Failure("unknown BuildKit result"))
            }
        }
        condition.broadcast()
        condition.unlock()
    }
}
