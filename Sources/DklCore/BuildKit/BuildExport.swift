import Foundation
import NIOCore
import SwiftProtobuf

extension BuildCoordinator {
    func export(_ output: Output, job: Job, channel: Channel, response: inout [String: String]) throws {
        let request = job.request
        let exporters = try Self.exporters(request)
        // each output's images: the solved ones, or their layers' times rewritten where it asks for that
        // (the cache below is the solve's, as BuildKit's)
        var rewritten: [String: String] = [:]
        var clamped: [String: String] = [:]
        // the images made on the way, held by this build (Store.registerLayers): those of its image
        // outputs kept, the others let go once every output is made (with no image output, or should the
        // export fail, the solve's kept, as without other times)
        var kept: Set<String>?
        defer {
            let keep = kept ?? Set(output.images.values)
            for id in keep { Store.keepImage(id) }
            for id in Set(output.images.values).union(clamped.values).union(rewritten.values).subtracting(keep) { Store.releaseImage(id, hold: job.hold) }
        }
        let outputs = try exporters.map {
            try rewriteTimestamps(clampTimes(output, exporter: $0, job: job, done: &clamped), exporter: $0, job: job, done: &rewritten)
        }
        let primary = zip(exporters, outputs).first { ["image", "moby"].contains($0.0.kind) }?.1 ?? outputs.first ?? output
        let id = primary.id
        condition.lock()
        var snapshot = job.history
        snapshot.completed = BuildHistory.now()
        condition.unlock()
        let provenance = output.attest ? snapshot : nil
        let captures = output.provenance
        let sboms = output.sboms
        if output.scan {
            guard exporters.contains(where: { $0.kind == "oci" || $0.attrs["push"] == "true" }) else {
                throw Failure("SBOM requires an OCI or registry output")
            }
            guard output.images.keys.allSatisfy({ sboms[$0]?.isEmpty == false }) else {
                throw Failure("missing SBOM for build platform")
            }
        }
        var digest = "sha256:" + id
        var configDigest = digest
        var pushed: [String: (digest: String, images: [String: String])] = [:]  // each name pushed: the digest the registry has, of these images
        for (index, exporter) in exporters.enumerated() {
            let output = outputs[index]
            let finish = start(job, "exporting to " + exporter.kind)
            defer { finish() }
            let push = exporter.attrs["push"] == "true"
            var oci: OCIOutput?
            let archive = exporter.kind == "oci" || exporter.kind == "docker"
            if archive || push {
                let image = try OCIOutput()
                try image.prepare(
                    output.images, attrs: exporter.attrs, provenance: provenance, captures: captures, sources: job.sources, sboms: sboms, cache: job.cache,
                    docker: exporter.kind == "docker")
                oci = image
                digest = image.root.digest
                if let config = image.imageConfig, output.images.count == 1 {
                    configDigest = config.digest
                }
                if push {
                    let names = (exporter.attrs["name"] ?? "").split(separator: ",")
                    guard !names.isEmpty else { throw Failure("registry push requires a name") }
                    let mux = try waitForSession(request.session, channel)
                    for name in names {
                        try RegistryPush(String(name)).push(image, using: mux)
                        pushed[String(name)] = (image.root.digest, output.images)
                    }
                }
            }
            if archive || exporter.kind == "local" || exporter.kind == "tar" {
                let mux = try waitForSession(request.session, channel)
                if let oci, exporter.kind == "oci", exporter.attrs["tar"] == "false" {
                    for blob in oci.blobs.values {
                        try CacheStream.transfer(mux, store: "export", digest: blob.digest, file: blob.file, size: Int64(blob.size), upload: true, exporting: true)
                    }
                    // The client writes index.json after receiving the descriptor.
                    response["containerimage.descriptor"] = try JSONSerialization.data(withJSONObject: oci.root.descriptor).base64EncodedString()
                    if let name = exporter.attrs["name"], !name.isEmpty { response["image.name"] = name }
                } else {
                    try FileSend.export(mux, index: index, exporter: exporter, images: output.images, oci: oci)
                }
            }
        }
        // each name an image output gives: its images
        var refs = Dictionary(output.names.map { ($0, output.images) }, uniquingKeysWith: { first, _ in first })
        for (exporter, out) in zip(exporters, outputs) where ["image", "moby"].contains(exporter.kind) && out.images != output.images {
            for name in (exporter.attrs["name"] ?? "").split(separator: ",").map(String.init) where refs[name] != nil { refs[name] = out.images }
        }
        Store.withLock("refs") {
            for name in output.names {
                let images = refs[name] ?? output.images
                // (the digest for the platforms whose image is the one pushed: not another output's of the name)
                let p = pushed[name]
                let digests = p.map { p in images.filter { p.images[$0.key] == $0.value }.mapValues { _ in p.digest } } ?? [:]
                Store.writeRef(name, images, digests: digests)
            }
        }
        response["containerimage.digest"] = digest
        response["containerimage.config.digest"] = configDigest
        // Inline records are part of each image config, not a separate cache manifest.
        for entry in request.cache.exports where entry.kind != "inline" {
            let step = start(job, "exporting cache to " + entry.kind)
            defer { step() }
            let mux = try waitForSession(request.session, channel)
            if let descriptor = try job.cache.export(entry, images: output.images, session: mux) {
                response["cache.manifest"] = descriptor
            }
        }
        let images = zip(exporters, outputs).filter { ["image", "moby"].contains($0.0.kind) }.map(\.1)
        kept = images.isEmpty ? Set(output.images.values) : Set(images.flatMap { $0.images.values })
    }

    // a solve whose outputs ask for different epochs made its images with none: this output's own
    // (its source-date-epoch, else the build argument, else the frontend's) applied to each image's
    // config, once an image and epoch (done)
    private func clampTimes(_ output: Output, exporter: Bk_Exporter, job: Job, done: inout [String: String]) throws -> Output {
        guard output.unclamped, ["image", "moby", "oci", "docker"].contains(exporter.kind) else { return output }
        let given = try ImageTimes.exporterEpoch(exporter, options: job.request.options)
        var out = output
        var images: [String: String] = [:]
        out.epochs = [:]
        for (arch, image) in output.images {
            let epoch: Int64? = given ?? output.frontendEpochs[arch]
            out.epochs[arch] = epoch
            let key = image + "@" + (epoch.map(String.init) ?? "")
            if let made = done[key] {
                images[arch] = made
                continue
            }
            let made = try ImageTimes.clamped(image, epoch: epoch, hold: job.hold)
            done[key] = made
            images[arch] = made
        }
        guard images != output.images, let id = Registry.preferredImage(images) else { return out }
        out.id = id
        out.images = images
        out.unclamped = false
        return out
    }

    // rewrite-timestamp=true on an output, with SOURCE_DATE_EPOCH (its own source-date-epoch, else the
    // one each platform's image was made with, as this solve made it): each image with its own layers'
    // file times clamped (RewriteTimestamp), once an image and epoch (done); without an epoch BuildKit
    // only warns
    private func rewriteTimestamps(_ output: Output, exporter: Bk_Exporter, job: Job, done: inout [String: String]) throws -> Output {
        guard try ImageTimes.bool(exporter.attrs["rewrite-timestamp"], key: "rewrite-timestamp") else { return output }
        let given = try ImageTimes.exporterEpoch(exporter, options: job.request.options)
        var images: [String: String] = [:]
        var missing = false
        for (arch, image) in output.images {
            let epoch: Int64? = given ?? output.epochs[arch]
            guard let epoch else {
                missing = true
                images[arch] = image
                continue
            }
            let key = image + "@" + String(epoch)
            if let made = done[key] {
                images[arch] = made
                continue
            }
            let step = start(job, "rewriting layers with source-date-epoch \(epoch)")
            defer { step() }
            let made = try RewriteTimestamp.image(image, epoch: epoch, hold: job.hold)
            done[key] = made
            images[arch] = made
        }
        if missing {
            warning(
                job,
                try Bk_VertexWarning.with {
                    $0.level = 1
                    $0.short = Data("rewrite-timestamp is specified, but no source-date-epoch was found".utf8)
                }.serializedData())
        }
        guard images != output.images, let id = Registry.preferredImage(images) else { return output }
        var out = output
        out.id = id
        out.images = images
        out.unclamped = false
        return out
    }

    static func exporters(_ req: Bk_Solve) throws -> [Bk_Exporter] {
        guard req.cache.exportRef.isEmpty, req.cache.importRefs.isEmpty else { throw Failure("legacy cache options unsupported") }
        guard req.cache.exports.filter({ $0.kind == "local" }).count <= 1 else { throw Failure("multiple local cache destinations unsupported") }
        for entry in req.cache.exports { try ExternalCache.validate(entry, export: true) }
        var outputs = req.exporters
        if outputs.isEmpty && !req.exporter.isEmpty {
            outputs.append(
                Bk_Exporter.with {
                    $0.kind = req.exporter
                    $0.attrs = req.attrs
                })
        }
        for output in outputs {
            guard ["image", "moby", "docker", "local", "tar", "cacheonly", "oci"].contains(output.kind),
                output.attrs["push"] != "true" || ["moby", "image"].contains(output.kind)
            else {
                throw Failure("unsupported BuildKit exporter: " + output.kind)
            }
        }
        return outputs
    }
}
