import Foundation
import NIOCore
import SwiftProtobuf

extension BuildCoordinator {
    // raw: a build request's own definition, not a frontend's or a gateway client's solve
    func execute(
        _ job: Job, _ frontend: String, _ opts: [String: String], _ definition: Data, _ inputs: [String: Data], _ channel: Channel, lazy: Bool = false, raw: Bool = false,
        policies: [Data] = []
    ) throws
        -> Output
    {
        guard definition.isEmpty || frontend.isEmpty else { throw Failure("cannot solve a definition and a frontend together") }
        let frontendImage = definition.isEmpty ? try DockerfileFrontend.selectImage(frontend, options: opts) : nil
        if let size = opts["shm-size"], Int64(size).map({ $0 >= 0 }) != true { throw Failure("invalid /dev/shm size") }
        var maximum = false
        if let value = opts["attest:provenance"] {
            for option in value.split(separator: ",") {
                if option.hasPrefix("mode=") && option != "mode=min" {
                    guard option == "mode=max" else { throw Failure("unsupported provenance mode") }
                    maximum = true
                }
                if option.hasPrefix("version=") && option != (value.split(separator: ",").contains("mode=max") ? "version=v1" : "version=v0.2") {
                    throw Failure("unsupported provenance version for mode")
                }
            }
        }
        let scanner = try opts["attest:sbom"].map(SBOMScanner.init)
        if scanner != nil, frontendImage != DockerfileFrontend.image {
            throw Failure("SBOM scanning requires the built-in Dockerfile frontend")
        }
        guard opts["build-arg:BUILDKIT_ATTEST_SBOM"] == nil else { throw Failure("use the SBOM attestation option") }
        let req = job.request
        let mux = try waitForSession(req.session, channel)
        let policy = try sourcePolicy(job, mux: mux, channel: channel, extra: policies)
        try job.cache.load(req.cache.imports, session: mux) { [self] in warning(job, $0) }
        let dir = NSTemporaryDirectory() + "dockless-build-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        var retained = false
        defer { if !retained { Store.rmrf(dir) } }
        let context = dir + "/context"
        if frontend == "dockerfile.v0" && inputs["context"] == nil && opts["context"] == nil {
            try FileSync.receive(mux, name: "context", into: context)
        }
        let exporters = try Self.exporters(req)
        let (epoch, unclamped) = try ImageTimes.sharedEpoch(exporters, options: opts)
        // the solve's image held by the build when an output may replace it with one of other times
        let rewrites = try exporters.contains { try ImageTimes.bool($0.attrs["rewrite-timestamp"], key: "rewrite-timestamp") }
        let hold = unclamped || rewrites ? job.hold : nil
        var epochs: [String: Int64] = [:]  // (each platform's image's, and the frontend's own)
        var frontendEpochs: [String: Int64] = [:]
        var names: [String] = []
        for exporter in exporters where ["image", "moby"].contains(exporter.kind) {
            names += (exporter.attrs["name"] ?? "").split(separator: ",").map(String.init)
        }
        let df = dir + "/dockerfile"
        if frontend == "dockerfile.v0" {
            let file = opts["filename"] ?? "Dockerfile"
            guard file.utf8.allSatisfy({ (32...126).contains($0) }) else { throw Failure("unsupported Dockerfile name") }
            var include = [file, file + ".dockerignore"]
            if file == "Dockerfile" { include.append("dockerfile") }
            let done = start(job, "[internal] load build definition from " + file)
            defer { done() }
            if inputs["dockerfile"] == nil && (opts["context"] == nil || opts["dockerfilekey"] != nil) {
                try FileSync.receive(mux, name: "dockerfile", into: df, include: include)
            }
        }
        if opts.keys.contains(where: { $0.hasPrefix("attest:") && $0 != "attest:provenance" && $0 != "attest:sbom" }) { throw Failure("unsupported attestation type") }
        if !(opts["platform"] ?? "").contains(","), opts["attest:provenance"] == nil, scanner == nil,
            exporters.contains(where: { $0.attrs.keys.contains { $0.hasPrefix("annotation-index.") } })
        {
            throw Failure("index annotations not supported for single platform export")
        }
        var images: [String: String] = [:]
        var resultMetadata: [String: Data] = [:]
        var resultDefinition = definition
        var output = Output(id: "", names: names, images: [:])
        output.frontend = frontend
        output.historyAttrs = BuildHistory.attributes(opts)
        output.attest = (!frontend.isEmpty && opts["attest:provenance"] != nil) || (maximum && req.proxyNetwork)
        output.scan = scanner != nil
        output.completeMaterials = req.proxyNetwork && BuildProvenance.requiresCompleteMaterials(opts)
        for platform in (opts["platform"] ?? "linux/arm64").components(separatedBy: ",") {
            var options = opts
            if let scanner { options["attest:sbom"] = "generator=" + scanner.generator }
            let arch: String
            if let native = try? Build.architecture(platform) {
                arch = native
                options["platform"] = "linux/" + native
            } else {
                // TARGETPLATFORM may describe a cross-compile target. The guest
                // frontend parses it, while every executable LLB op still has
                // to select a supported Linux worker via BUILDPLATFORM.
                guard definition.isEmpty, !platform.isEmpty, opts["platform"] == platform,
                    exporters.allSatisfy({ $0.kind == "cacheonly" })
                else { throw Failure("unsupported build platform \(platform)") }
                arch = "arm64"
            }
            let networkCapture = req.proxyNetwork ? NetworkProxyCapture() : nil
            if let frontendImage {
                let fe = DockerfileFrontend(
                    context: context, dockerfile: df, options: options, arch: arch, session: mux, sessionID: req.session,
                    imageRef: frontendImage, explicitImage: frontend == "gateway.v0")
                fe.frontendImages = job.frontendImages
                fe.capture = maximum
                fe.epoch = epoch
                fe.hold = hold
                fe.sbomScanner = scanner
                fe.deferResult = scanner == nil && lazy && inputs["context"] == nil && !(opts["platform"] ?? "").contains(",") && opts["requestid"] == nil
                fe.cache = job.cache
                fe.policy = policy
                fe.proxyNetwork = req.proxyNetwork
                fe.networkCapture = networkCapture
                fe.sources = job.sources
                try linkInputs(inputs, options: opts, to: fe)
                fe.progress = { [self] in start(job, $0) }
                fe.warning = { [self] in warning(job, $0) }
                let image = try fe.run()
                if scanner != nil { output.sboms[arch] = fe.sbomPredicates }
                output.network[arch] = networkCapture
                let resolved = try fe.metadata[ImageTimes.epochKey].flatMap { try ImageTimes.parseEpoch(String(decoding: $0, as: UTF8.self), key: "SOURCE_DATE_EPOCH") }
                frontendEpochs[arch] = resolved
                epochs[arch] = epoch ?? resolved
                if maximum { output.provenance[arch] = BuildProvenance(options: options, definition: fe.definition, network: networkCapture) }
                if image.isEmpty {
                    output.metadata = fe.metadata
                    return output
                }
                if let pending = fe.evaluation {
                    retained = true
                    let evaluation = BuildEvaluation {
                        defer { Store.rmrf(dir) }
                        return try pending.value()
                    }
                    job.sources.retainDirectory(dir)
                    var metadata = fe.metadata
                    // Buildx forwards buildinfo to each dependent as input metadata.
                    // The opaque reference is live only during the producing job.
                    metadata["containerimage.buildinfo"] = try JSONEncoder().encode(["dockless.ref": image])
                    output.id = image
                    output.images = [arch: image]
                    output.metadata = metadata
                    output.definition = fe.definition
                    output.evaluation = evaluation
                    (output.epochs, output.frontendEpochs, output.unclamped) = (epochs, frontendEpochs, unclamped)
                    return output
                }
                images[arch] = image
                if !(opts["platform"] ?? "").contains(",") {
                    resultDefinition = fe.definition.isEmpty ? try BuildSources.snapshotDefinition(image, arch: arch) : fe.definition
                    resultMetadata = fe.metadata
                    resultMetadata["containerimage.config"] = try Data(contentsOf: URL(fileURLWithPath: Store.home + "/i/" + image + "/config.json"))
                }
            } else {
                let builder = Build.Builder()
                builder.buildSession = mux
                builder.proxyNetwork = req.proxyNetwork
                builder.networkSourcePolicy = policy
                builder.networkCapture = networkCapture
                builder.sources = job.sources
                builder.externalCache = job.cache
                builder.progress = { [self] in start(job, $0) }
                builder.secretProvider = { try SessionCall.secret(mux, $0) }
                builder.sourceRoot = { try job.sources.resolve($0, session: mux) }
                builder.targetArch = arch
                builder.holdImage = hold
                var graph = try LLBGraph(definition)
                builder.checkedImages = try policy?.check(&graph, arch: arch) ?? [:]
                if maximum && req.proxyNetwork {
                    for vertex in graph.vertices where vertex.kind == 3 {
                        let source = try vertex.op.message(3).text(1)
                        guard source.hasPrefix("docker-image://") else { continue }
                        let target = try vertex.op.all(10).isEmpty ? arch : vertex.op.message(10).text(1)
                        let ref = String(source.dropFirst("docker-image://".count))
                        let remote = try job.sources.policyImage(ref, arch: target, session: mux)
                        let mode = try Bk_SourceOp(serializedBytes: vertex.op.one(3)).attrs["image.resolvemode"] ?? ""
                        let dir = try job.sources.imageDirectory(ref, arch: target, mode: mode, session: mux, checked: builder.checkedImages[vertex.digest])
                        guard dir == remote.dir else { throw Failure("image material changed during build") }
                        builder.checkedImages[vertex.digest] = remote.id
                    }
                }
                // a client's own LLB with no frontend (buildctl): the image BuildKit's exporter makes of it
                // (with the solver's inline cache records, and its steps for rewrite-timestamp), the
                // only one registered
                if raw { builder.resultConfig = { st, inline in try ImageTimes.rawConfig(st, epoch: epoch ?? nil, inlineCache: inline) } }
                let (builtArch, id) = try builder.solve(graph, noCache: opts["no-cache"] != nil)
                if raw, let result = builder.result {
                    epochs[builtArch] = epoch ?? nil
                    ImageTimes.writeNumber(Int64(min(result.baseLayers.count, result.diffs.count)), ImageTimes.baseFile, to: Store.home + "/i/" + id)
                }
                output.network[builtArch] = networkCapture
                if maximum && req.proxyNetwork { output.provenance[builtArch] = BuildProvenance(options: options, definition: definition, network: networkCapture) }
                images[builtArch] = id
            }
        }
        guard let id = Registry.preferredImage(images) else { throw Failure("missing build image") }
        output.id = id
        output.images = images
        output.metadata = resultMetadata
        output.definition = resultDefinition
        (output.epochs, output.frontendEpochs, output.unclamped) = (epochs, frontendEpochs, unclamped)
        return output
    }

    private func linkInputs(_ inputs: [String: Data], options opts: [String: String], to fe: DockerfileFrontend) throws {
        fe.inputs = inputs
        // Bake attaches the producer config to linked inputs. Reuse the
        // completed snapshot instead of running its graph a second time.
        for key in inputs.keys {
            guard let raw = opts["input-metadata:" + key],
                let meta = try? JSONDecoder().decode([String: Data].self, from: Data(raw.utf8)),
                let config = meta["containerimage.config"]
            else { continue }
            if let info = meta["containerimage.buildinfo"],
                let decoded = try? JSONDecoder().decode([String: String].self, from: info),
                let link = decoded["dockless.ref"]
            {
                let parent = linkedOutput(link)
                guard let parent, let value = parent.evaluation, let platform = parent.images.keys.first else {
                    throw Failure("linked build result expired")
                }
                fe.links[link] = value
                fe.inputs[key] = try BuildSources.snapshotDefinition(link, arch: platform, linked: true)
                continue
            }
            let id = Store.sha256(config)
            let dir = Store.home + "/i/" + id
            if Store.isImage(dir) { fe.inputs[key] = try BuildSources.snapshotDefinition(id, arch: Store.arch(ofImage: dir)) }
        }
    }
}
