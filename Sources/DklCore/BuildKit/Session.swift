import CryptoKit
import Foundation
import NIOCore
import NIOHTTP2
import SwiftProtobuf

// A unary call over the client's session. gRPC trailers carry the status,
// including NotFound for an optional secret which the client did not supply.
final class SessionCall: ChannelInboundHandler {
    typealias InboundIn = HTTP2Frame.FramePayload
    private var buffer = RPCBuffer()
    private var response: Data?
    private var pending: EventLoopPromise<Data?>?
    private let optionalAgent: Bool
    private var upload: FileHandle?
    private var hash = SHA256()
    private var size = 0
    init(_ promise: EventLoopPromise<Data?>, optionalAgent: Bool) {
        pending = promise
        self.optionalAgent = optionalAgent
    }

    // Buildx maps stdin to a one-shot stream on the client session. Never
    // send the synthetic buildkit-session URL to DNS or a network proxy.
    static func upload(_ mux: BuildStream, path: String, to file: String) throws -> (path: String, digest: String) {
        guard path.hasPrefix("/"), path.dropFirst().allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }),
            path.count > 1, path.count < 256, FileManager.default.createFile(atPath: file, contents: nil, attributes: [.posixPermissions: 0o600])
        else { throw Failure("invalid session upload") }
        let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: file))
        defer { try? handle.close() }
        let promise = BuildRPC.group.next().makePromise(of: Data?.self)
        let stream = try mux.createStreamChannel { ch in
            ch.eventLoop.makeCompletedFuture {
                let handler = SessionCall(promise, optionalAgent: false)
                handler.upload = handle
                try ch.pipeline.syncOperations.addHandler(handler)
            }
        }.wait()
        let timeout = stream.eventLoop.scheduleTask(in: .minutes(5)) { stream.close(promise: nil) }
        defer {
            timeout.cancel()
            stream.close(promise: nil)
        }
        try stream.writeAndFlush(
            BuildRPC.headers([
                (":method", "POST"), (":scheme", "http"), (":path", "/moby.upload.v1.Upload/Pull"), (":authority", "localhost"),
                ("content-type", "application/grpc"), ("te", "trailers"), ("urlhost", "buildkit-session"), ("urlpath", path),
            ])
        ).wait()
        guard let digest = try promise.futureResult.wait() else { throw Failure("missing session upload") }
        return (file, "sha256:" + Store.hex(digest))
    }

    static func request(_ mux: BuildStream, path: String, message: some SwiftProtobuf.Message, optionalAgent: Bool = false, deadline: TimeAmount = .seconds(30)) throws -> Data? {
        let promise = BuildRPC.group.next().makePromise(of: Data?.self)
        let stream = try mux.createStreamChannel { ch in
            ch.eventLoop.makeCompletedFuture { try ch.pipeline.syncOperations.addHandler(SessionCall(promise, optionalAgent: optionalAgent)) }
        }.wait()
        let timeout = stream.eventLoop.scheduleTask(in: deadline) { stream.close(promise: nil) }
        defer {
            timeout.cancel()
            stream.close(promise: nil)
        }
        try stream.writeAndFlush(
            BuildRPC.headers([
                (":method", "POST"), (":scheme", "http"), (":path", path), (":authority", "localhost"),
                ("content-type", "application/grpc"), ("te", "trailers"),
            ])
        ).wait()
        try stream.writeAndFlush(BuildRPC.packet(message.serializedData(), end: true)).wait()
        return try promise.futureResult.wait()
    }

    func channelInactive(context: ChannelHandlerContext) {
        pending?.fail(Failure("session disconnected"))
        pending = nil
    }
    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard let promise = pending else { return }
        do {
            switch unwrapInboundIn(data) {
            case .headers(let headers):
                guard let status = headers.headers.first(name: "grpc-status") else { return }
                switch status {
                case "0": promise.succeed(upload == nil ? response : Data(hash.finalize()))
                case "2" where optionalAgent: promise.succeed(nil)
                case "5", "12": promise.succeed(nil)
                default: promise.fail(Failure("BuildKit session: gRPC status \(status)"))
                }
                pending = nil
            case .data(let frame):
                try buffer.read(frame) { data in
                    if let upload {
                        let chunk = try Bk_SecretResponse(serializedBytes: data).data
                        size += chunk.count
                        guard size <= Registry.maxBlob else { throw Failure("session upload too large") }
                        try upload.write(contentsOf: chunk)
                        hash.update(data: chunk)
                        return
                    }
                    guard response == nil else { throw Failure("multiple session replies") }
                    response = data
                }
            default: break
            }
        } catch {
            pending = nil
            promise.fail(error)
        }
    }

    static func secret(_ mux: BuildStream, _ id: String) throws -> Data? {
        let req = Bk_SecretRequest.with { $0.id = id }
        guard let response = try request(mux, path: "/moby.buildkit.secrets.v1.Secrets/GetSecret", message: req) else { return nil }
        return try Bk_SecretResponse(serializedBytes: response).data
    }
}

// Buildx owns the Rego evaluator. Only an explicit ALLOW from the session
// authorizes the source, including sources of cached operations.
struct SourcePolicy {
    let verifierSession: BuildStream?
    let sourceSession: BuildStream?
    let sources: BuildSources
    let rules: [SourceRules]

    static func make(
        _ request: Bk_Solve, sourceSession: BuildStream, sources: BuildSources, extra: [Data] = [], lookup: (String) throws -> BuildStream
    ) throws -> Self? {
        let bytes = (request.policy.isEmpty ? [] : [request.policy]) + extra
        if request.policySession.isEmpty && bytes.isEmpty { return nil }
        let verifier: BuildStream?
        if request.policySession.isEmpty {
            verifier = nil
        } else if request.policySession == request.session {
            verifier = sourceSession
        } else {
            verifier = try lookup(request.policySession)
        }
        return try Self(verifierSession: verifier, sourceSession: sourceSession, sources: sources, rules: bytes.map(SourceRules.init))
    }

    static func adding(_ extra: [Data], to parent: Self?, sources: BuildSources) throws -> Self? {
        if extra.isEmpty { return parent }
        return try Self(
            verifierSession: parent?.verifierSession, sourceSession: parent?.sourceSession, sources: sources, rules: (parent?.rules ?? []) + extra.map(SourceRules.init))
    }

    func resolve(_ source: Bk_SourceOp, arch: String, allowMeta: Bool = true) throws -> (op: Bk_SourceOp, id: String?) {
        var op = source
        for _ in 0...20 {
            op = try SourceRules.apply(rules, to: op)
            guard let verifierSession else { return (op, nil) }
            let decision = try evaluate(op, arch: arch, session: verifierSession, allowMeta: allowMeta)
            guard let replacement = decision.update else { return (op, decision.id) }
            try SourceRules.validate(replacement, replacing: op)
            op = replacement
        }
        throw Failure("too many session policy conversions")
    }

    private func evaluate(_ op: Bk_SourceOp, arch: String, session: BuildStream, allowMeta: Bool) throws -> (update: Bk_SourceOp?, id: String?) {
        let source = try op.serializedData()
        var request = Bk_PolicyRequest.with {
            $0.source.op = source
            $0.platform.os = "linux"
            $0.platform.arch = arch
        }
        var checkedID: String?
        for _ in 0..<20 {
            guard
                let bytes = try SessionCall.request(
                    session, path: "/moby.buildkit.v1.sourcepolicy.policysession.PolicyVerifier/CheckPolicy", message: request, deadline: .minutes(5))
            else { throw Failure("missing policy response") }
            let reply = try Bk_PolicyResponse(serializedBytes: bytes)
            if reply.hasDecision && reply.request.isEmpty && reply.unknownFields.data.isEmpty && reply.decision.unknownFields.data.isEmpty {
                if reply.decision.action == 2 {
                    guard reply.decision.hasUpdate, reply.decision.update != op else { throw Failure("invalid source policy conversion") }
                    return (reply.decision.update, nil)
                }
                guard reply.decision.action == 0 else {
                    let detail = reply.decision.denials.map { $0.message }.joined(separator: ", ")
                    let name = op.identifier.hasPrefix("docker-image://") ? op.identifier : String(op.identifier.prefix { $0 != ":" })
                    throw Failure("source \(String(reflecting: name)) not allowed by policy: action DENY" + (detail.isEmpty ? "" : ": " + detail))
                }
                return (nil, checkedID)
            }
            guard allowMeta, !reply.hasDecision, !reply.request.isEmpty, reply.unknownFields.data.isEmpty else {
                throw Failure("policy requires unsupported source metadata")
            }
            let meta = try Bk_PolicyMetaRequest(serializedBytes: reply.request)
            guard meta.hasSource, meta.source == op, meta.policies.isEmpty,
                !meta.hasPlatform || ((meta.platform.os.isEmpty || meta.platform.os == "linux") && (meta.platform.arch.isEmpty || meta.platform.arch == arch))
            else { throw Failure("policy metadata source mismatch") }
            // Source credentials and files belong to Solve.session. The
            // policy verifier may run on a different client session entirely.
            request.source = try request.source.adding(sources.policyMeta(meta, arch: arch, session: sourceSession))
            if request.source.hasImage {
                let ref = String(op.identifier.dropFirst("docker-image://".count))
                let resolved = try sources.policyImage(ref, arch: arch, session: sourceSession)
                guard resolved.digest == request.source.image.digest else { throw Failure("policy image changed during verification") }
                checkedID = resolved.id
            }
        }
        throw Failure("too many source metadata requests")
    }

    func image(_ ref: String, arch: String) throws -> (ref: String, id: String?) {
        let prefix = "docker-image://"
        let result = try resolve(Bk_SourceOp.with { $0.identifier = prefix + ref }, arch: arch)
        return (String(result.op.identifier.dropFirst(prefix.count)), result.id)
    }

    // Keep original vertex IDs for dependencies and progress. Rewritten source
    // digests feed the same downstream cache-key normalization as proxy metadata.
    @discardableResult
    func check(_ graph: inout LLBGraph, arch: String) throws -> [String: String] {
        var checked: [String: String] = [:]
        for (index, vertex) in graph.vertices.enumerated() where vertex.kind == 3 {
            let target = try vertex.op.all(10).isEmpty ? arch : vertex.op.message(10).text(1)
            let original = try Bk_SourceOp(serializedBytes: vertex.op.one(3))
            let result = try resolve(original, arch: target)
            checked[vertex.digest] = result.id
            if result.op != original {
                var options = BinaryEncodingOptions()
                options.useDeterministicOrdering = true
                let source = try result.op.serializedData(options: options)
                let updated = vertex.op.replacing(3) { _ in source }
                graph.vertices[index] = try .init(digest: vertex.digest, op: LLBMessage(updated), inputs: vertex.inputs, kind: 3)
                graph.rewritten[vertex.digest] = "sha256:" + Store.sha256(updated)
            }
        }
        return checked
    }
}
