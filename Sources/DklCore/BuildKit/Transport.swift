import Darwin
import Foundation
import NIOCore
import NIOHPACK
import NIOHTTP2
import NIOPosix
import SwiftProtobuf

typealias BuildStream = NIOHTTP2Handler.StreamMultiplexer

enum BuildRPC {
    static let group = MultiThreadedEventLoopGroup(numberOfThreads: 2)
    static let state = BuildCoordinator()

    static func upgrade(_ request: Request, _ conn: Conn) throws -> Bool {
        guard let proto = request.headers["upgrade"]?.lowercased(), ["h2c", "tcp"].contains(proto) else {
            throw APIError(400, "expected an HTTP/2 upgrade")
        }
        let session = request.path == "/session"
        let id = request.headers["x-docker-expose-session-uuid"] ?? ""
        guard !session || !id.isEmpty else { throw APIError(400, "missing session id") }
        let fd = fcntl(conn.fd, F_DUPFD_CLOEXEC, 3)
        guard fd >= 0 else { throw APIError(500, "cannot take over connection") }
        guard conn.write(Data("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: \(proto)\r\n\r\n".utf8)) else {
            close(fd)
            return false
        }
        do {
            try serve(fd, buffered: conn.takeBuffered(), session: session ? id : nil)
        } catch {
            // Buildx opens an upgrade probe and can hang up immediately after
            // the 101 response, while NIO is setting F_SETNOSIGPIPE on Darwin.
            if error is NIOFcntlFailedError {
                var byte: UInt8 = 0
                let received = recv(conn.fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
                if received == 0 || (received < 0 && (errno == ENOTCONN || errno == ECONNRESET)) { return false }
            }
            warn("dockless build: HTTP/2: \(error)")
        }
        return false
    }

    // The raw gRPC endpoint is local to the account that owns the server.
    static func authorizeRemote(_ fd: Int32) -> Bool {
        var uid: uid_t = 0
        var gid: gid_t = 0
        return getpeereid(fd, &uid, &gid) == 0 && uid == getuid() && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0
    }

    static func serveRemote(_ fd: Int32) {
        do { try serve(fd, buffered: [], session: nil) } catch { warn("dockless build: HTTP/2: \(error)") }
    }

    static func serve(_ fd: Int32, buffered: [UInt8], session: String?, frontend: DockerfileFrontend? = nil) throws {
        let channel = try ClientBootstrap(group: group).channelInitializer { ch in
            ch.configureHTTP2Pipeline(
                mode: session == nil ? .server : .client,
                connectionConfiguration: .init(), streamConfiguration: .init(),
                inboundStreamInitializer: { stream in
                    stream.eventLoop.makeCompletedFuture {
                        try stream.pipeline.syncOperations.addHandler(RPCHandler(frontend))
                    }
                }
            ).flatMapThrowing { mux in
                if let session { try state.add(session, mux) }
            }
        }.withConnectedSocket(fd).wait()
        defer { if let session { state.remove(session) } }
        if !buffered.isEmpty {
            channel.eventLoop.execute {
                channel.pipeline.fireChannelRead(ByteBuffer(bytes: buffered))
                channel.pipeline.fireChannelReadComplete()
            }
        }
        try channel.closeFuture.wait()
    }

    static func headers(_ values: [(String, String)], end: Bool = false) -> HTTP2Frame.FramePayload {
        .headers(.init(headers: HPACKHeaders(values), endStream: end))
    }

    static func packet(_ bytes: Data, end: Bool = false) -> HTTP2Frame.FramePayload {
        var buf = ByteBuffer()
        buf.writeInteger(UInt8(0))
        buf.writeInteger(UInt32(bytes.count))
        buf.writeBytes(bytes)
        return .data(.init(data: .byteBuffer(buf), endStream: end))
    }
}

struct RPCBuffer {
    var buffer = ByteBuffer()
    mutating func read(_ payload: HTTP2Frame.FramePayload.Data, onMessage: (Data) throws -> Void) throws {
        guard case .byteBuffer(var bytes) = payload.data else { throw Failure("invalid RPC data") }
        buffer.writeBuffer(&bytes)
        while buffer.readableBytes >= 5 {
            let index = buffer.readerIndex
            guard buffer.getInteger(at: index, as: UInt8.self) == 0, let n = buffer.getInteger(at: index + 1, as: UInt32.self), n <= 64 << 20 else {
                throw Failure("compressed or oversized gRPC message")
            }
            guard buffer.readableBytes >= Int(n) + 5 else { break }
            buffer.moveReaderIndex(forwardBy: 5)
            try onMessage(Data(buffer.readBytes(length: Int(n))!))
        }
        buffer.discardReadBytes()
    }
}

// Control.Session carries an HTTP/2 client connection inside a bidirectional
// stream of protobuf BytesMessages. Keep both flow-control loops on NIO.
final class SessionEncoder: ChannelOutboundHandler {
    typealias OutboundIn = IOData
    typealias OutboundOut = HTTP2Frame.FramePayload

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        do {
            guard case .byteBuffer(let bytes) = unwrapOutboundIn(data) else { throw Failure("invalid session payload") }
            // HTTP/2 separates a DATA frame's header and payload writes, even
            // when the payload is empty (the gRPC client's CloseSend). Only
            // forward actual bytes; an empty BytesMessage is not a TCP write.
            // BuildKit's gRPC session peer otherwise resets that half-closed
            // stream before returning the FileSend status trailers.
            guard bytes.readableBytes > 0 else {
                promise?.succeed(())
                return
            }
            let packet = try Bk_Content.with { $0.data = Data(bytes.readableBytesView) }.serializedData()
            context.write(wrapOutboundOut(BuildRPC.packet(packet)), promise: promise)
        } catch {
            promise?.fail(error)
            context.close(promise: nil)
        }
    }
}

private final class RPCHandler: ChannelInboundHandler {
    typealias InboundOut = ByteBuffer
    typealias InboundIn = HTTP2Frame.FramePayload
    let frontend: DockerfileFrontend?
    init(_ frontend: DockerfileFrontend?) { self.frontend = frontend }
    var input = RPCBuffer()
    var path = "", build = ""
    var body: Data?
    var started = false
    var tunnel = false

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !started else { return }
        let channel = context.channel
        do {
            if tunnel {
                switch unwrapInboundIn(data) {
                case .data(let frame):
                    try input.read(frame) { message in
                        let bytes = try Bk_Content(serializedBytes: message).data
                        context.fireChannelRead(wrapInboundOut(ByteBuffer(bytes: bytes)))
                    }
                    if !frame.endStream { return }
                case .headers(let h) where h.endStream: break
                default: return
                }
                started = true
                let status = input.buffer.readableBytes == 0 ? "0" : "13"
                context.writeAndFlush(NIOAny(BuildRPC.headers([("grpc-status", status)], end: true)), promise: nil)
                return
            }
            switch unwrapInboundIn(data) {
            case .headers(let h):
                path = h.headers.first(name: ":path") ?? ""
                build = h.headers.first(name: "buildkit-controlapi-buildid") ?? ""
                if frontend == nil && path == "/moby.buildkit.v1.Control/Session" {
                    guard !h.endStream, let id = h.headers.first(name: "x-docker-expose-session-uuid"), !id.isEmpty else { throw Failure("missing session id") }
                    tunnel = true
                    context.writeAndFlush(NIOAny(BuildRPC.headers([(":status", "200"), ("content-type", "application/grpc")])), promise: nil)
                    let pipeline = channel.pipeline.syncOperations
                    try pipeline.addHandler(SessionEncoder())
                    let mux = try pipeline.configureHTTP2Pipeline(mode: .client, connectionConfiguration: .init(), streamConfiguration: .init()) { stream in
                        stream.eventLoop.makeFailedFuture(Failure("unexpected session stream"))
                    }
                    try BuildRPC.state.add(id, mux)
                    channel.closeFuture.whenComplete { _ in BuildRPC.state.remove(id) }
                    return
                }
                guard h.endStream else { return }
            case .data(let frame):
                try input.read(frame) { message in
                    guard body == nil else { throw Failure("unexpected streaming request") }
                    body = message
                }
                guard frame.endStream else { return }
            default: return
            }
            guard let body, input.buffer.readableBytes == 0 else { throw Failure("incomplete RPC") }
            started = true
            let path = path
            let build = build
            let frontend = frontend
            DispatchQueue.global().async {
                channel.writeAndFlush(BuildRPC.headers([(":status", "200"), ("content-type", "application/grpc")]), promise: nil)
                do {
                    if let frontend {
                        let answer = try frontend.call(path, body)
                        try channel.writeAndFlush(BuildRPC.packet(answer)).wait()
                    } else {
                        try BuildRPC.state.handle(path, build, body, channel)
                    }
                    channel.writeAndFlush(BuildRPC.headers([("grpc-status", "0")], end: true), promise: nil)
                } catch { Self.fail(channel, error) }
            }
        } catch {
            started = true
            if tunnel {
                context.writeAndFlush(NIOAny(BuildRPC.headers([("grpc-status", "13")], end: true)), promise: nil)
                return
            }
            channel.writeAndFlush(BuildRPC.headers([(":status", "200"), ("content-type", "application/grpc")]), promise: nil)
            Self.fail(channel, error)
        }
    }
    static func fail(_ channel: Channel, _ error: Error) {
        let message = String(describing: error).addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "build%20failed"
        let headers = [("grpc-status", "13"), ("grpc-message", String(message.prefix(4096)))]
        channel.writeAndFlush(BuildRPC.headers(headers, end: true), promise: nil)
    }
}
