// HTTP/1.1 for the Docker Engine API, on a unix socket: requests with a body by Content-Length or
// chunked; responses whole, chunked (streams: pull progress, logs, events, wait) or hijacked
// (attach, exec: the connection becomes the container's raw stdin and stdout).
import Darwin
import Foundation

struct Request {
    var method = "", path = "", rawPath = ""
    var version: String?  // the API version the path asked for (/v1.52/...)
    // a listing of every container, as `docker ps -a` asks
    static var listing: Request {
        var r = Request()
        r.query["all"] = ["1"]
        return r
    }
    var query: [String: [String]] = [:]
    var headers: [String: String] = [:]  // names lowercased
    var body = Data()

    func q(_ k: String) -> String? { query[k]?.last }
    func flag(_ k: String) -> Bool { ["1", "true", "True", "yes"].contains(q(k) ?? "") }
    func int(_ k: String) -> Int? { q(k).flatMap { Int($0) } }
    var json: [String: Any] { (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:] }
    // filters={"label":["a=b"]} or the old {"label":{"a=b":true}}
    var filters: [String: [String]] {
        guard let s = q("filters"), let j = try? JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String: Any] else { return [:] }
        var out: [String: [String]] = [:]
        for (k, v) in j {
            if let l = v as? [String] { out[k] = l } else if let m = v as? [String: Any] { out[k] = Array(m.keys) }
        }
        return out
    }
}

struct APIError: Error {
    let status: Int
    let message: String
    init(_ status: Int, _ message: String) {
        self.status = status
        self.message = message
    }
}

final class Conn: @unchecked Sendable {
    let fd: Int32
    private var buf = [UInt8]()
    private var pos = 0
    private let wlock = NSLock()  // a stream's writers: the reader threads of stdout and stderr, say
    var closed = false
    static let maxBody = 8 << 30  // a build context or an archive
    // streams (attach, logs, events) write through a queue of their own, never under API.lock. How a
    // send meets a client that reads slower than it is sent to (8 MB waiting for it):
    // - drop: the client is dropped (events: one that stops reading holds up nobody)
    // - wait: the sender waits for it, as Docker's container output waits for its attached clients and
    //   its logs for their reader (dropping it cut the output short)
    // - queue: queued up to 64 MB, the client dropped past that (what is sent under a lock that may not
    //   wait: an attach's log first)
    // stopWaiting makes a wait a queue from then on (its sender may not wait any more: the run has ended)
    enum Slow { case drop, wait, queue }
    private let queue = DispatchQueue(label: "dockless.conn")
    private var pending = 0
    private var noWaiting = false
    private let room = NSCondition()
    static let pendingMax = 8 << 20
    static let queueMax = 64 << 20
    @discardableResult
    func send(_ d: Data, slow asked: Slow = .drop) -> Bool {
        room.lock()
        let slow = asked == .wait && noWaiting ? Slow.queue : asked  // (stopWaiting: a wait is a queue from then on, its cap too)
        if slow == .wait { while !closed && !noWaiting && pending > 0 && pending + d.count > Conn.pendingMax { room.wait() } }
        if closed || (slow == .drop && pending + d.count > Conn.pendingMax) || (slow == .queue && pending + d.count > Conn.queueMax) {
            room.unlock()
            if !closed {
                closed = true
                shutdown(fd, SHUT_RDWR)
            }
            return false
        }
        pending += d.count
        room.unlock()
        queue.async {
            self.write(d)
            self.room.lock()
            self.pending -= d.count
            self.room.broadcast()  // (a sender waiting: room now, or the client gone)
            self.room.unlock()
        }
        return true
    }
    func stopWaiting() {
        room.lock()
        noWaiting = true
        room.broadcast()
        room.unlock()
    }
    func sendChunk(_ d: Data, slow: Slow = .drop) -> Bool {
        d.isEmpty ? !closed : send(Data(String(d.count, radix: 16).utf8) + Data("\r\n".utf8) + d + Data("\r\n".utf8), slow: slow)
    }
    func sendChunkJSON(_ obj: Any) -> Bool { sendChunk(((try? JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes])) ?? Data()) + Data("\n".utf8)) }
    func drain() { queue.sync {} }  // what was sent, written
    // what was sent, written within seconds; else the client (one that does not read) cut off, and what is left
    // thrown away
    func drain(within seconds: Double) {
        let done = DispatchSemaphore(value: 0)
        queue.async { done.signal() }
        if done.wait(timeout: .now() + seconds) == .timedOut {
            room.lock()
            closed = true
            room.broadcast()
            room.unlock()
            shutdown(fd, SHUT_RDWR)  // (a write blocked on it fails now)
            done.wait()
        }
    }

    init(_ fd: Int32) {
        self.fd = fd
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    }
    deinit { close(fd) }

    private func fill() -> Bool {
        if pos > 0 {
            buf.removeFirst(pos)
            pos = 0
        }
        var tmp = [UInt8](repeating: 0, count: 65536)
        var n: Int
        repeat { n = read(fd, &tmp, tmp.count) } while n < 0 && errno == EINTR
        if n <= 0 { return false }
        buf += tmp[0..<n]
        return true
    }
    // what is already read past the request (a hijacked stream's first bytes), handed over once
    func takeBuffered() -> [UInt8] {
        let r = Array(buf[pos...])
        buf.removeAll()
        pos = 0
        return r
    }
    func readLine(requireCRLF: Bool = false) -> String? {
        while true {
            if let i = buf[pos...].firstIndex(of: 10) {
                var line = buf[pos..<i]
                pos = i + 1
                if line.last == 13 { line = line.dropLast() } else if requireCRLF { return nil }
                return String(decoding: line, as: UTF8.self)
            }
            if buf.count - pos > 1 << 20 || !fill() { return nil }
        }
    }
    func readExact(_ n: Int) -> Data? {
        guard n >= 0 else { return nil }
        while buf.count - pos < n { if !fill() { return nil } }
        let d = Data(buf[pos..<(pos + n)])
        pos += n
        return d
    }

    // begun: called once the request's first line is in (its headers and body still to come)
    func readRequest(begun: () -> Void = {}) -> Request? {
        guard let line = readLine(), !line.isEmpty else { return nil }
        begun()
        let parts = line.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        var r = Request()
        r.method = String(parts[0])
        r.rawPath = String(parts[1])
        let pq = r.rawPath.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        guard r.rawPath.hasPrefix("/"), let first = pq.first else { return nil }
        var path = String(first).removingPercentEncoding ?? String(first)
        // /v1.52/containers/json: the version the client speaks; one API serves them all
        if path.hasPrefix("/v"), let slash = path.dropFirst().firstIndex(of: "/"), path[path.index(path.startIndex, offsetBy: 2)..<slash].allSatisfy({ $0.isNumber || $0 == "." }) {
            r.version = String(path[path.index(path.startIndex, offsetBy: 2)..<slash])
            path = String(path[slash...])
        }
        r.path = path
        if pq.count > 1 {
            for kv in pq[1].split(separator: "&") {
                let p = kv.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map {
                    String($0).replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? String($0)
                }
                guard let k = p.first, !k.isEmpty else { continue }
                r.query[k, default: []].append(p.count > 1 ? p[1] : "")
            }
        }
        let archiveLoad = r.method == "POST" && r.path.split(separator: "/") == ["images", "load"]
        while true {
            guard let h = readLine(requireCRLF: archiveLoad) else { return nil }
            if h.isEmpty { break }
            guard let c = h.firstIndex(of: ":") else { continue }
            let key = h[..<c].lowercased()
            if archiveLoad, ["content-length", "transfer-encoding"].contains(key), r.headers[key] != nil {
                error(APIError(400, "duplicate archive framing header"))
                return nil
            }
            r.headers[key] = h[h.index(after: c)...].trimmingCharacters(in: .whitespaces)
        }
        // Image load reads its own body in bounded chunks straight to disk.
        if archiveLoad { return r }
        if r.headers["transfer-encoding"]?.lowercased().contains("chunked") == true {
            while let sz = readLine(), let n = Int(sz.split(separator: ";").first ?? "", radix: 16), n >= 0, r.body.count + n <= Conn.maxBody {
                if n == 0 {
                    while let t = readLine(), !t.isEmpty {}
                    break
                }
                guard let d = readExact(n) else { return nil }
                r.body += d
                _ = readLine()
            }
        } else if let l = Int(r.headers["content-length"] ?? ""), l > 0 {
            guard l <= Conn.maxBody else { return nil }
            guard let d = readExact(l) else { return nil }
            r.body = d
        }
        return r
    }

    // Consume a complete archive body, including every chunk delimiter and
    // the final trailer terminator, before an image can be published.
    func receiveArchive(_ request: Request, to file: FileHandle) throws {
        let encoding = request.headers["transfer-encoding"]?.lowercased()
        let length = request.headers["content-length"]
        guard encoding == nil || (encoding == "chunked" && length == nil),
            request.headers["content-encoding"].map({ $0.lowercased() == "identity" }) ?? true
        else { throw APIError(400, "unsupported archive transfer encoding") }
        if request.headers["expect"]?.lowercased() == "100-continue" {
            guard write(Data("HTTP/1.1 100 Continue\r\n\r\n".utf8)) else { throw Failure("archive client disconnected") }
        }
        func copy(_ count: Int) throws {
            var remaining = count
            while remaining > 0 {
                let size = min(remaining, 1 << 16)
                guard let bytes = readExact(size) else { throw APIError(400, "truncated archive body") }
                try file.write(contentsOf: bytes)
                remaining -= bytes.count
            }
        }
        if encoding == "chunked" {
            var total = 0
            while true {
                guard let line = readLine(requireCRLF: true), let field = line.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first,
                    !field.isEmpty, field.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
                    let size = Int(field, radix: 16), size <= Self.maxBody - total
                else { throw APIError(400, "invalid archive chunk size") }
                if size == 0 {
                    while true {
                        guard let trailer = readLine(requireCRLF: true) else { throw APIError(400, "truncated archive trailers") }
                        if trailer.isEmpty { return }
                        guard trailer.contains(":") else { throw APIError(400, "invalid archive trailer") }
                    }
                }
                try copy(size)
                total += size
                guard readExact(2) == Data([13, 10]) else { throw APIError(400, "invalid archive chunk delimiter") }
            }
        }
        guard let length, !length.isEmpty, length.utf8.allSatisfy({ (48...57).contains($0) }), let count = Int(length), count > 0, count <= Self.maxBody else {
            throw APIError(400, "invalid archive content length")
        }
        try copy(count)
    }

    @discardableResult
    func write(_ d: Data) -> Bool {
        wlock.lock()
        defer { wlock.unlock() }
        if closed { return false }
        let ok = d.withUnsafeBytes { b -> Bool in
            var off = 0
            while off < b.count {
                let n = Darwin.write(fd, b.baseAddress! + off, b.count - off)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { return false }
                off += n
            }
            return true
        }
        if !ok { closed = true }
        return ok
    }

    static func reason(_ s: Int) -> String {
        [
            101: "UPGRADED", 200: "OK", 201: "Created", 204: "No Content", 304: "Not Modified", 400: "Bad Request", 404: "Not Found", 409: "Conflict", 500: "Internal Server Error",
            501: "Not Implemented",
        ][s] ?? "Status"
    }
    static let commonHeaders = "Api-Version: \(API.version)\r\nDocker-Experimental: false\r\nOstype: linux\r\nServer: dockless\r\n"

    func respond(_ status: Int, _ body: Data = Data(), type: String = "application/json", headers: [String: String] = [:]) {
        var h = "HTTP/1.1 \(status) \(Conn.reason(status))\r\n" + Conn.commonHeaders
        for (k, v) in headers { h += "\(k): \(v)\r\n" }
        if status != 204 && status != 304 { h += "Content-Type: \(type)\r\nContent-Length: \(body.count)\r\n" }
        h += "\r\n"
        write(Data(h.utf8) + body)
    }
    func json(_ status: Int, _ obj: Any) {
        let d = (try? JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes])) ?? Data("{}".utf8)
        respond(status, d + Data("\n".utf8))
    }
    func error(_ e: APIError) { json(e.status, ["message": e.message]) }

    // a streamed response: chunks as they come
    func startChunked(_ status: Int = 200, type: String = "application/json", headers: [String: String] = [:]) {
        var h = "HTTP/1.1 \(status) \(Conn.reason(status))\r\n" + Conn.commonHeaders + "Content-Type: \(type)\r\nTransfer-Encoding: chunked\r\n"
        for (k, v) in headers { h += "\(k): \(v)\r\n" }
        write(Data((h + "\r\n").utf8))
    }
    @discardableResult
    func chunk(_ d: Data) -> Bool {
        if d.isEmpty { return !closed }
        return write(Data(String(d.count, radix: 16).utf8) + Data("\r\n".utf8) + d + Data("\r\n".utf8))
    }
    @discardableResult
    func chunkJSON(_ obj: Any) -> Bool {
        let d = (try? JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes])) ?? Data()
        return chunk(d + Data("\n".utf8))
    }
    func endChunked() { write(Data("0\r\n\r\n".utf8)) }

    // The caller ends the response only after the producer has succeeded too.
    func archiveChunks(from fd: Int32, stat: String) -> Bool {
        startChunked(type: "application/x-tar", headers: ["X-Docker-Container-Path-Stat": stat])
        var buf = [UInt8](repeating: 0, count: 1 << 16)
        while !closed {
            let k = read(fd, &buf, buf.count)
            if k < 0 && errno == EINTR { continue }
            if k <= 0 { return k == 0 }
            if !chunk(Data(buf[0..<k])) { return false }
        }
        return false
    }

    // attach and exec start: the connection is the stream from here on (101 when the client asked to
    // upgrade, else 200 as older clients expect)
    func hijack(_ req: Request, multiplexed: Bool) {
        let type = multiplexed ? "application/vnd.docker.multiplexed-stream" : "application/vnd.docker.raw-stream"
        if req.headers["upgrade"] != nil {
            write(Data("HTTP/1.1 101 UPGRADED\r\nContent-Type: \(type)\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n".utf8))
        } else {
            write(Data("HTTP/1.1 200 OK\r\nContent-Type: \(type)\r\n\r\n".utf8))
        }
    }
    // the 8-byte header a multiplexed stream puts before each frame: stream (1 stdout, 2 stderr), size
    static func frame(_ stream: UInt8, _ d: Data) -> Data {
        var h = Data([stream, 0, 0, 0, 0, 0, 0, 0])
        let n = UInt32(d.count).bigEndian
        withUnsafeBytes(of: n) { h.replaceSubrange(4..<8, with: $0) }
        return h + d
    }
}
