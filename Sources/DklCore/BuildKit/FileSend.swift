import CDockless
import Darwin
import DocklessKit
import Foundation
import NIOCore
import NIOHTTP2
import SwiftProtobuf
import Synchronization

// FileSend is a reverse gRPC call. The client owns the destination, including
// merge/delete policy. Only the exporter index travels over the session.
final class FileSend: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = HTTP2Frame.FramePayload
    private var input = RPCBuffer()
    private let condition = NSCondition()
    private var requests: [UInt32] = []
    private var finished = false
    private var status: Result<Void, Error>?

    func channelInactive(context: ChannelHandlerContext) {
        condition.lock()
        defer { condition.unlock() }
        if status == nil { status = .failure(Failure("FileSend disconnected")) }
        condition.broadcast()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        condition.lock()
        defer {
            condition.broadcast()
            condition.unlock()
        }
        guard status == nil else { return }
        do {
            switch unwrapInboundIn(data) {
            case .headers(let frame):
                if let code = frame.headers.first(name: "grpc-status") {
                    guard code == "0" else { throw Failure("FileSend: " + (frame.headers.first(name: "grpc-message") ?? code)) }
                    status = .success(())
                }
            case .data(let frame):
                try input.read(frame) { bytes in
                    let packet = try Bk_Packet(serializedBytes: bytes)
                    switch packet.kind {
                    case 1 where !finished && requests.count < 1_000_000: requests.append(packet.id)
                    case 3: finished = true
                    case 4: throw Failure("FileSend: " + String(decoding: packet.data, as: UTF8.self))
                    default: throw Failure("FileSend: invalid packet")
                    }
                }
            default: break
            }
        } catch { status = .failure(error) }
    }

    private func receive(trailers: Bool) throws -> [UInt32] {
        condition.lock()
        defer { condition.unlock() }
        while status == nil {
            if !trailers {
                if !requests.isEmpty {
                    defer { requests.removeAll() }
                    return requests
                }
                if finished { return [] }
            }
            condition.wait()
        }
        try status?.get()
        guard trailers else { throw Failure("FileSend: premature end") }
        return []
    }

    static func export(_ mux: BuildStream, index: Int, exporter: Bk_Exporter, images: [String: String], oci: OCIOutput?) throws {
        let split = try exporter.attrs["platform-split"].map { try ImageTimes.bool($0, key: "platform-split") } ?? (images.count > 1)
        let rawSource = oci != nil ? "/" : exporter.attrs["src"] ?? "/"
        guard !rawSource.utf8.contains(0) else { throw Failure("invalid export source") }
        let source = Build.Builder.cleanPath(rawSource)
        var roots: [(String, String)] = []
        for arch in images.keys.sorted() {
            guard let id = images[arch], Store.isID(id) else { throw Failure("invalid export image") }
            let dir = Store.home + "/i/" + id
            guard Store.isImage(dir) else { throw Failure("missing export image") }
            let lower = try Store.effectiveLower(Store.lower(ofImage: dir))
            roots.append((split ? "linux_" + arch : "", lower))
        }
        let pin = UUID().uuidString
        Store.pin(pin, roots.map { $0.1 })
        defer { Store.unpin(pin) }
        if source != "/" {
            for (_, lower) in roots {
                let mode = dkl_copy_source(lower, source, 0, nil, nil, nil)
                guard mode >= 0 else { throw Failure("src=\(rawSource): no such file or directory") }
                guard mode & 0o170000 == 0o040000 else { throw Failure("src=\(rawSource): not a directory") }
            }
        }
        // Resolve conflicts before opening FileSend. A failed build must never
        // send a partial tree or let a tar entry overwrite another platform.
        var views: [UnsafeMutableRawPointer] = []
        defer { for view in views { dkl_export_close(view) } }
        let local = exporter.kind == "local"
        let merged = !split && roots.count > 1
        let entries = try oci == nil && (local || merged) ? layout(roots, source, views: &views) : []
        let handler = FileSend()
        let stream = try mux.createStreamChannel { ch in
            ch.eventLoop.makeCompletedFuture { try ch.pipeline.syncOperations.addHandler(handler) }
        }.wait()
        let timeout = stream.eventLoop.scheduleTask(in: .minutes(5)) { stream.close(promise: nil) }
        defer {
            timeout.cancel()
            stream.close(promise: nil)
        }
        try stream.writeAndFlush(
            BuildRPC.headers([
                (":method", "POST"), (":scheme", "http"), (":path", "/moby.filesync.v1.FileSend/DiffCopy"),
                (":authority", "localhost"), ("content-type", "application/grpc"), ("te", "trailers"),
                ("buildkit-attachable-exporter-id", String(index)), ("buildkit-exporter-multi-platform", "1"),
            ])
        ).wait()
        if let oci {
            try oci.archive { data in try send(Bk_Content.with { $0.data = data }, to: stream) }
            try closeSend(stream)
        } else if exporter.kind == "tar" {
            try archive(roots, source, stream)
            try closeSend(stream)
        } else {
            try handler.local(entries, stream)
        }
        _ = try handler.receive(trailers: true)
    }

    private static func send(_ value: some SwiftProtobuf.Message, to stream: Channel, end: Bool = false) throws {
        try stream.writeAndFlush(BuildRPC.packet(value.serializedData(), end: end)).wait()
    }

    private static func archive(_ roots: [(String, String)], _ source: String, _ stream: Channel) throws {
        for (i, root) in roots.enumerated() {
            let pipe = Pipe()
            let writer = pipe.fileHandleForWriting
            let reader = pipe.fileHandleForReading
            let success = Mutex(false)
            let done = DispatchSemaphore(value: 0)
            Thread.detachNewThread {
                let ok = Layers.tar(lower: root.1, upper: nil, source, top: root.0, to: writer.fileDescriptor)
                try? writer.close()
                success.withLock { $0 = ok }
                done.signal()
            }
            do {
                // Keep the end blocks only on the last platform. The tar writer
                // emits two 512-byte zero blocks at the end of each tree.
                let tail = i + 1 == roots.count ? 0 : 1024
                var pending = Data()
                while let data = try reader.read(upToCount: 64 * 1024), !data.isEmpty {
                    pending.append(data)
                    if pending.count > tail {
                        try send(Bk_Content.with { $0.data = pending.dropLast(tail) }, to: stream)
                        pending = Data(pending.suffix(tail))
                    }
                }
            } catch {
                try? reader.close()
                done.wait()
                throw error
            }
            try reader.close()
            done.wait()
            guard success.withLock({ $0 }) else { throw Failure("cannot export tar") }
        }
    }

    private static func closeSend(_ stream: Channel) throws {
        // gRPC CloseSend is an HTTP/2 half-close, without another protobuf message.
        let end = HTTP2Frame.FramePayload.data(.init(data: .byteBuffer(ByteBuffer()), endStream: true))
        try stream.writeAndFlush(end).wait()
    }

    private struct Entry {
        var stat: Bk_Stat
        let view: UnsafeMutableRawPointer
        let index: UInt32
        let inode: UInt64
    }

    private static func layout(_ roots: [(String, String)], _ source: String, views: inout [UnsafeMutableRawPointer]) throws -> [Entry] {
        // Compare guest filenames byte for byte, including the directory boundary.
        let base = source == "/" ? [] : Array(source.utf8)
        var entries: [Entry] = []
        for (prefix, lower) in roots {
            var count: UInt32 = 0
            guard let view = dkl_export_open(lower, &count) else { throw Failure("cannot open export chain") }
            views.append(view)
            for index in 0..<count {
                var item = dkl_export_entry()
                guard dkl_export_stat(view, index, &item) == 0 else { throw Failure("cannot stat export entry") }
                var stat = Bk_Stat()
                let path = UnsafeRawBufferPointer(start: item.path, count: Int(item.path_len))
                guard path.starts(with: base) else { continue }
                let suffix = path.dropFirst(base.count)
                if !suffix.isEmpty && suffix.first != 47 { continue }
                guard let relative = String(bytes: suffix.dropFirst(), encoding: .utf8) else {
                    throw Failure("invalid local export path")
                }
                if relative.isEmpty && prefix.isEmpty { continue }
                stat.path = prefix.isEmpty ? relative : relative.isEmpty ? prefix : prefix + "/" + relative
                stat.uid = item.uid
                stat.gid = item.gid
                stat.modTime = item.mtime
                stat.mode = item.mode & 0o777
                switch item.mode & 0o170000 {
                case 0o040000: stat.mode |= 1 << 31
                case 0o120000:
                    stat.mode |= 1 << 27
                    let link = UnsafeRawBufferPointer(start: item.link, count: Int(item.link_len))
                    guard let target = String(bytes: link, encoding: .utf8) else { throw Failure("invalid link in local export") }
                    stat.link = target
                case 0o100000: stat.size = item.size
                default: throw Failure("local export: unsupported file type at " + stat.path)
                }
                entries.append(Entry(stat: stat, view: view, index: index, inode: item.ino))
            }
        }
        // fsutil.ComparePath orders '/' before every other path byte. Sort
        // across all platforms, since files in a merged directory interleave.
        entries.sort { a, b in
            a.stat.path.utf8.lexicographicallyPrecedes(b.stat.path.utf8) { $0 != $1 && ($0 == 47 || ($1 != 47 && $0 < $1)) }
        }
        var unique: [Entry] = []
        for entry in entries {
            if let prev = unique.last, prev.stat.path.utf8.elementsEqual(entry.stat.path.utf8) {
                guard prev.stat.mode & (1 << 31) != 0 && entry.stat.mode & (1 << 31) != 0 else {
                    throw Failure("duplicate export path across platforms: \(entry.stat.path)")
                }
                continue
            }
            unique.append(entry)
        }
        return unique
    }

    private func local(_ entries: [Entry], _ stream: Channel) throws {
        var files: [UInt32: Entry] = [:]
        // Inodes are unique within a view, not across platform roots.
        var links: [UnsafeMutableRawPointer: [UInt64: String]] = [:]
        for (index, item) in entries.enumerated() {
            var entry = item
            if entry.stat.mode & 0x8800_0000 == 0 {
                if let first = links[entry.view]?[entry.inode] {
                    entry.stat.link = first
                    entry.stat.size = 0
                } else {
                    links[entry.view, default: [:]][entry.inode] = entry.stat.path
                    guard let id = UInt32(exactly: index) else { throw Failure("too many export entries") }
                    files[id] = entry
                }
            }
            try Self.send(Bk_Packet.with { $0.stat = entry.stat }, to: stream)
        }
        try Self.send(Bk_Packet(), to: stream)
        while true {
            let ids = try receive(trailers: false)
            if ids.isEmpty { break }
            for id in ids {
                guard let entry = files.removeValue(forKey: id) else { throw Failure("invalid FileSend request") }
                var packet = Bk_Packet()
                packet.kind = 2
                packet.id = id
                var offset: Int64 = 0
                while offset < entry.stat.size {
                    let size = min(65536, Int(entry.stat.size - offset))
                    packet.data = Data(count: size)
                    let n = packet.data.withUnsafeMutableBytes { dkl_export_read(entry.view, entry.index, $0.baseAddress, size, UInt64(offset)) }
                    guard n == size else { throw Failure("short read from export chain") }
                    offset += n
                    try Self.send(packet, to: stream)
                }
                packet.data = Data()
                try Self.send(packet, to: stream)
            }
        }
        try Self.send(Bk_Packet.with { $0.kind = 3 }, to: stream, end: true)
    }
}
