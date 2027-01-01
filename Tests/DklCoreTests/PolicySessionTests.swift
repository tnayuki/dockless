import Darwin
import Foundation
import NIOCore
import NIOHTTP2
import NIOPosix
import SwiftProtobuf
import Synchronization
import Testing

@testable import DklCore

private final class PolicyTestCalls: Sendable {
    struct Counts {
        var verifier = 0
        var upload = 0
    }
    let counts = Mutex(Counts())
    let body = Data("policy session fixture\n".utf8)
    var digest: String { "sha256:" + Store.sha256(body) }
}

// Model two actual HTTP/2 session peers. One exposes only the client's upload
// service and the other only PolicyVerifier, so using the verifier's connection
// for source metadata (or the build connection for authorization) fails.
private final class PolicyTestPeer: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = HTTP2Frame.FramePayload
    private let calls: PolicyTestCalls
    private let policy: Bool
    private var input = RPCBuffer()
    private var method: String?

    init(_ calls: PolicyTestCalls, policy: Bool) {
        self.calls = calls
        self.policy = policy
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        do {
            switch unwrapInboundIn(data) {
            case .headers(let header):
                method = header.headers.first(name: ":path")
                if policy {
                    guard method == "/moby.buildkit.v1.sourcepolicy.policysession.PolicyVerifier/CheckPolicy" else { throw Failure("wrong policy RPC") }
                } else {
                    guard method == "/moby.upload.v1.Upload/Pull", header.headers.first(name: "urlhost") == "buildkit-session",
                        header.headers.first(name: "urlpath") == "/fixture"
                    else { throw Failure("wrong source RPC") }
                    calls.counts.withLock { $0.upload += 1 }
                    try reply(context, Bk_SecretResponse.with { $0.data = calls.body })
                }
            case .data(let frame):
                guard policy, method != nil else { throw Failure("unexpected session request data") }
                var responses = [Bk_PolicyResponse]()
                try input.read(frame) { bytes in
                    let request = try Bk_PolicyRequest(serializedBytes: bytes)
                    let source = try Bk_SourceOp(serializedBytes: request.source.op)
                    calls.counts.withLock { $0.verifier += 1 }
                    if source.identifier.hasPrefix("local://") {
                        responses.append(Bk_PolicyResponse.with { $0.decision.action = 0 })
                    } else if request.source.hasHTTP {
                        guard request.source.http.checksum == calls.digest else { throw Failure("wrong policy checksum") }
                        responses.append(Bk_PolicyResponse.with { $0.decision.action = 0 })
                    } else {
                        guard source.identifier == "http://buildkit-session/fixture" else { throw Failure("wrong policy source") }
                        let meta = Bk_PolicyMetaRequest.with {
                            $0.source = source
                            $0.platform = request.platform
                            $0.http = Bk_PolicyHTTPRequest()
                        }
                        responses.append(try Bk_PolicyResponse.with { $0.request = try meta.serializedData() })
                    }
                }
                for response in responses { try reply(context, response) }
            default: break
            }
        } catch {
            context.close(promise: nil)
        }
    }

    private func reply(_ context: ChannelHandlerContext, _ message: some SwiftProtobuf.Message) throws {
        context.channel.write(BuildRPC.headers([(":status", "200"), ("content-type", "application/grpc")]), promise: nil)
        try context.channel.write(BuildRPC.packet(message.serializedData()), promise: nil)
        context.channel.writeAndFlush(BuildRPC.headers([("grpc-status", "0")], end: true), promise: nil)
    }
}

struct PolicySessionTests {
    private struct TestSession {
        let client: Channel
        let server: Channel
        let mux: BuildStream

        func close() {
            try? client.close().wait()
            try? server.close().wait()
        }
    }

    private func session(_ calls: PolicyTestCalls, policy: Bool) throws -> TestSession {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw Failure("cannot make test session") }
        let server = try ClientBootstrap(group: BuildRPC.group).channelInitializer { channel in
            channel.configureHTTP2Pipeline(mode: .server, connectionConfiguration: .init(), streamConfiguration: .init()) { stream in
                stream.eventLoop.makeCompletedFuture { try stream.pipeline.syncOperations.addHandler(PolicyTestPeer(calls, policy: policy)) }
            }.map { _ in () }
        }.withConnectedSocket(pair[1]).wait()
        let configured = BuildRPC.group.next().makePromise(of: BuildStream.self)
        let client = try ClientBootstrap(group: BuildRPC.group).channelInitializer { channel in
            channel.configureHTTP2Pipeline(mode: .client, connectionConfiguration: .init(), streamConfiguration: .init()) { stream in
                stream.eventLoop.makeFailedFuture(Failure("unexpected server stream"))
            }.map { configured.succeed($0) }
        }.withConnectedSocket(pair[0]).wait()
        return try TestSession(client: client, server: server, mux: configured.futureResult.wait())
    }

    @Test func distinctSessionRoutesVerifierAndSourceRPCs() throws {
        let calls = PolicyTestCalls()
        let source = try session(calls, policy: false)
        defer { source.close() }
        let verifier = try session(calls, policy: true)
        defer { verifier.close() }
        let coordinator = BuildCoordinator()
        try coordinator.add("build", source.mux)
        try coordinator.add("policy", verifier.mux)
        let request = Bk_Solve.with {
            $0.session = "build"
            $0.policySession = "policy"
        }
        let job = BuildCoordinator.Job(request)
        let policy = try #require(try coordinator.sourcePolicy(job, mux: source.mux, channel: source.client))
        let layered = try #require(try SourcePolicy.adding([Bk_Policy().serializedData()], to: policy, sources: job.sources))
        let op = Bk_SourceOp.with { $0.identifier = "http://buildkit-session/fixture" }
        #expect(try layered.resolve(op, arch: "arm64").op == op)
        let count = calls.counts.withLock { $0 }
        #expect(count.verifier == 2)
        #expect(count.upload == 1)
    }

    @Test func sameSessionNeedsNoLookupAndMissingVerifierFailsClosed() throws {
        let calls = PolicyTestCalls()
        let verifier = try session(calls, policy: true)
        defer { verifier.close() }
        var request = Bk_Solve.with {
            $0.session = "same"
            $0.policySession = "same"
        }
        let sources = BuildSources()
        let shared = try #require(
            try SourcePolicy.make(request, sourceSession: verifier.mux, sources: sources) { _ in
                throw Failure("unnecessary policy session lookup")
            })
        let local = Bk_SourceOp.with { $0.identifier = "local://fixture" }
        #expect(try shared.resolve(local, arch: "arm64").op == local)
        request.policySession = "other"
        #expect(throws: Failure.self) {
            try SourcePolicy.make(request, sourceSession: verifier.mux, sources: sources) { id in
                #expect(id == "other")
                throw Failure("missing policy session")
            }
        }
        request.policySession = ""
        #expect(
            try SourcePolicy.make(request, sourceSession: verifier.mux, sources: sources) { _ in
                throw Failure("unnecessary policy session lookup")
            } == nil)
        #expect(calls.counts.withLock { $0.verifier } == 1)
    }
}
