import Darwin
import Foundation
import NIOCore
import NIOHTTP2
import NIOPosix
import SwiftProtobuf
import Synchronization
import Testing

@testable import DklCore

private final class SessionFrames: ChannelOutboundHandler, @unchecked Sendable {
    typealias OutboundIn = HTTP2Frame.FramePayload
    typealias OutboundOut = IOData
    let frames = Mutex<[HTTP2Frame.FramePayload]>([])

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        frames.withLock { $0.append(unwrapOutboundIn(data)) }
        promise?.succeed(())
    }
}

struct BuildKitRemoteTests {
    private func directory() throws -> String {
        var name = Array("/tmp/dockless-bk.XXXXXX".utf8CString)
        guard let path = mkdtemp(&name).map({ String(cString: $0) }) else { throw Failure("cannot make test directory") }
        return path
    }

    @Test func socketSafety() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let path = dir + "/buildkit.sock"
        #expect(throws: Failure.self) { try BuildKitSocket("relative.sock") }
        chmod(dir, 0o755)
        #expect(throws: Failure.self) { try BuildKitSocket(path) }
        chmod(dir, 0o700)
        try Data("keep".utf8).write(to: URL(fileURLWithPath: path))
        #expect(throws: Failure.self) { try BuildKitSocket(path) }
        #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == Data("keep".utf8))
        let link = dir + "/link.sock"
        try #require(symlink(path, link) == 0)
        #expect(throws: Failure.self) { try BuildKitSocket(link) }
        try #require(unlink(path) == 0)

        // A dead listener leaves a socket path; a new listener can reuse this path.
        let stale = try Serve.listen(path)
        close(stale)
        let listener = try BuildKitSocket(path)
        var st = stat()
        try #require(lstat(path, &st) == 0)
        #expect((st.st_mode & S_IFMT) == S_IFSOCK)
        #expect((st.st_mode & 0o777) == 0o600)
        #expect(st.st_uid == getuid())
        #expect(throws: Failure.self) { try BuildKitSocket(path) }
        try #require(unlink(path) == 0)
        try Data("replacement".utf8).write(to: URL(fileURLWithPath: path))
        listener.removeSocket()
        #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == Data("replacement".utf8))
    }

    @Test func sessionEncoderDoesNotEmitEmptyMessages() throws {
        var pair: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        defer { close(pair[1]) }
        let capture = SessionFrames()
        let channel = try ClientBootstrap(group: BuildRPC.group).channelInitializer { ch in
            ch.eventLoop.makeCompletedFuture { try ch.pipeline.syncOperations.addHandlers([capture, SessionEncoder()]) }
        }.withConnectedSocket(pair[0]).wait()
        defer { try? channel.close().wait() }
        // Two separate writes from the inner HTTP/2 encoder: a zero-length
        // DATA frame header with END_STREAM set, followed by its empty payload.
        let end = Data([0, 0, 0, 0, 1, 0, 0, 0, 1])
        try channel.writeAndFlush(IOData.byteBuffer(ByteBuffer(bytes: end))).wait()
        try channel.writeAndFlush(IOData.byteBuffer(ByteBuffer())).wait()
        let frames = capture.frames.withLock { $0 }
        try #require(frames.count == 1)
        guard case .data(let frame) = frames[0] else { throw Failure("expected encoded session data") }
        var rpc = RPCBuffer()
        var decoded = [Data]()
        try rpc.read(frame) { decoded.append(try Bk_Content(serializedBytes: $0).data) }
        #expect(decoded == [end])
    }

    @Test func directControlRPC() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let path = dir + "/buildkit.sock"
        let listener = try BuildKitSocket(path)
        defer { listener.removeSocket() }
        let mux = BuildRPC.group.next().makePromise(of: BuildStream.self)
        let client = try ClientBootstrap(group: BuildRPC.group).channelInitializer { ch in
            ch.configureHTTP2Pipeline(mode: .client, connectionConfiguration: .init(), streamConfiguration: .init()) { stream in
                stream.eventLoop.makeFailedFuture(Failure("unexpected server stream"))
            }.map { mux.succeed($0) }
        }.connect(unixDomainSocketPath: path).wait()
        defer { try? client.close().wait() }
        let fd = accept(listener.fd, nil, nil)
        try #require(fd >= 0)
        guard BuildRPC.authorizeRemote(fd) else {
            close(fd)
            throw Failure("same-user connection was refused")
        }
        Thread.detachNewThread { BuildRPC.serveRemote(fd) }
        let stream = try mux.futureResult.wait()
        let info = try #require(try SessionCall.request(stream, path: "/moby.buildkit.v1.Control/Info", message: Bk_Info()))
        #expect(try Bk_Info(serializedBytes: info).version.package == "dockless")
        let workers = try #require(try SessionCall.request(stream, path: "/moby.buildkit.v1.Control/ListWorkers", message: Bk_Workers()))
        let records = try Bk_Workers(serializedBytes: workers).records
        #expect(records.count == 1)
        #expect(records.first?.id == "dockless")
        #expect(Set(records.first?.platforms.map(\.arch) ?? []) == ["arm64", "amd64", "386"])
    }
}
