// Docker's events (`docker events`, what compose watches), kept in a log on disk: the server is not always
// there, a container's monitor is. Each event is written once, by the process that does what it tells: a
// monitor its container's starts, ends, health and automatic removal (an exec's monitor the exec's end), the
// server the rest. /events only reads the log, what is new in it too: nothing is told twice or missed between
// the past and the present, whoever wrote it.
import Darwin
import Foundation

// The log: files numbered from 1 in dir, an event a line (Docker's JSON), the highest number written to.
// One that would grow past limit is followed by the next, and only the one before that is kept.
struct EventLog {
    let dir: String
    var limit = 1 << 20

    private func path(_ n: Int) -> String { "\(dir)/\(n)" }
    private func numbers() -> [Int] {
        guard let d = opendir(dir) else { return [] }
        defer { closedir(d) }
        var out: [Int] = []
        while let e = readdir(d) {
            let n = withUnsafePointer(to: &e.pointee.d_name) { $0.withMemoryRebound(to: CChar.self, capacity: Int(e.pointee.d_namlen) + 1) { atol($0) } }
            if n > 0 { out.append(n) }  // (., .. and the lock: 0)
        }
        return out.sorted()
    }

    // One writer at a time, in this process or another; let go if the process dies.
    @discardableResult
    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        func lockFile() -> Int32 { open("\(dir)/lock", O_RDWR | O_CREAT | O_CLOEXEC, 0o600) }
        var fd = lockFile()
        if fd < 0 && errno == ENOENT {
            Store.mkdirs(dir)
            fd = lockFile()
        }
        defer { if fd >= 0 { close(fd) } }
        while fd >= 0 && flock(fd, LOCK_EX) != 0 && errno == EINTR {}
        return try body()
    }

    // The event body gives (nil, or an error thrown: none), written with the time. body runs under the log's lock, and makes what it
    // tells visible (a state saved, a record removed): a client that has seen that and then asks for the events
    // finds this one, and one told of the event finds that. The time is taken under the lock too, so that the
    // log is in its order.
    func append(_ body: () throws -> [String: Any]?) rethrows {
        try locked {
            guard var e = try body() else { return }
            var t = timespec()
            clock_gettime(CLOCK_REALTIME, &t)
            e["time"] = t.tv_sec
            e["timeNano"] = Int64(t.tv_sec) * 1_000_000_000 + Int64(t.tv_nsec)
            if let d = try? JSONSerialization.data(withJSONObject: e, options: [.withoutEscapingSlashes]) { write(d + Data("\n".utf8)) }
        }
    }

    // locked: one write, not synced (a Mac that loses power loses its last events)
    private func write(_ line: Data) {
        let all = numbers()
        var n = all.last ?? 1
        var fd = open(path(n), O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var size = lseek(fd, 0, SEEK_END)
        if size > 0 && Int(size) + line.count > limit {
            let next = open(path(n + 1), O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
            guard next >= 0 else { return }
            close(fd)
            (fd, n, size) = (next, n + 1, 0)
            for old in all where old < n - 1 { unlink(path(old)) }
        }
        // a line cut off (its writer killed, the disk full) is ended first: it alone is lost
        var last = UInt8(ascii: "\n")
        if size > 0 { pread(fd, &last, 1, size - 1) }
        let d = last == UInt8(ascii: "\n") ? line : Data("\n".utf8) + line
        _ = d.withUnsafeBytes { Darwin.write(fd, $0.baseAddress!, $0.count) }
    }

    // A reader: from the oldest event kept, or from now on.
    func reader(fromStart: Bool) -> Reader? {
        locked {
            let all = numbers()
            let n = (fromStart ? all.first : all.last) ?? 1
            let fd = open(path(n), O_RDONLY | O_CREAT | O_CLOEXEC, 0o600)
            guard fd >= 0 else { return nil }
            if !fromStart { lseek(fd, 0, SEEK_END) }
            return Reader(self, n, fd)
        }
    }

    final class Reader {
        private let log: EventLog
        private(set) var number: Int
        private(set) var fd: Int32
        private var partial = Data()

        fileprivate init(_ log: EventLog, _ number: Int, _ fd: Int32) {
            self.log = log
            self.number = number
            self.fd = fd
        }
        deinit { close(fd) }

        // Each whole line since the last read; false when the log went on without this reader (the file after
        // its own is gone already).
        func read(_ each: (Data) -> Void) -> Bool {
            while true {
                // (looked for before the read: once there is a next file nothing more is written to this one)
                var st = stat()
                let gone = fstat(fd, &st) == 0 && st.st_nlink == 0
                let next = open(log.path(number + 1), O_RDONLY | O_CLOEXEC)
                var buf = [UInt8](repeating: 0, count: 1 << 16)
                while true {
                    let n = Darwin.read(fd, &buf, buf.count)
                    if n < 0 && errno == EINTR { continue }
                    if n <= 0 { break }
                    partial += buf[0..<n]
                    guard let end = partial.lastIndex(of: UInt8(ascii: "\n")) else { continue }
                    for line in partial[..<end].split(separator: UInt8(ascii: "\n")) { each(Data(line)) }
                    partial = Data(partial[(end + 1)...])
                }
                guard next >= 0 else { return !gone }
                close(fd)
                (fd, number) = (next, number + 1)
                partial.removeAll()  // (a line cut off: the next file has none of it)
            }
        }
        // What was being written as this was called is in the log on return.
        func settle() { log.locked {} }
    }
}

extension API {
    static var eventLog: EventLog { EventLog(dir: "\(dir)/events") }

    static func event(_ type: String, _ action: String, id: String, attrs: [String: String]) {
        eventLog.append { message(type, action, id: id, attrs: attrs) }
    }
    static func message(_ type: String, _ action: String, id: String, attrs: [String: String]) -> [String: Any] {
        [
            "Type": type, "Action": action, "Actor": ["ID": id, "Attributes": attrs], "scope": "local", "status": action, "id": id,
            "from": attrs["image"] ?? "",
        ]
    }
    static func matches(_ f: [String: [String]], type: String, action: String, id: String, attrs: [String: String]) -> Bool {
        if let ts = f["type"], !ts.contains(type) { return false }
        if let es = f["event"], !es.contains(where: { action == $0 || action.hasPrefix($0 + ":") }) { return false }
        for k in ["container", "network", "volume", "image"] {
            if let l = f[k], type == k, !l.contains(where: { id.hasPrefix($0) || attrs["name"] == $0 }) { return false }
        }
        if let ls = f["label"] {
            for l in ls {
                let kv = l.split(separator: "=", maxSplits: 1).map(String.init)
                if kv.count == 2 ? attrs[kv[0]] != kv[1] : attrs[kv[0]] == nil { return false }
            }
        }
        return true
    }
    // since and until as clients send them, seconds and a fraction (1766650000.012345678), in nanoseconds: exact,
    // which a Double is not (one before 1970 or centuries on: the nearest that is neither)
    static func nanos(_ s: String?) throws -> Int64? {
        guard let s, !s.isEmpty else { return nil }
        let p = s.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        let fraction = p.count > 1 ? p[1].prefix(9) : ""
        guard let seconds = Int64(p[0]), p.count == 1 || p[1].utf8.allSatisfy({ (48...57).contains($0) }) else {
            throw APIError(400, "invalid time: \(s)")
        }
        return min(max(seconds, 0), 1 << 33) * 1_000_000_000 + (Int64(fraction + String(repeating: "0", count: 9 - fraction.count)) ?? 0)
    }

    // GET /events: those kept (from `since`, or up to `until` alone, as Docker's), in order of their time, then
    // each as it is written, until the client goes or `until` passes
    static func events(_ r: Request, _ conn: Conn) throws -> Bool {
        let (since, until) = (try nanos(r.q("since")), try nanos(r.q("until")))
        if let since, let until, since > until { throw APIError(400, "`since` time cannot be after `until` time") }
        let replay = since != nil || until != nil
        let filters = r.filters
        // the line, if it is to be told, and its time (nil: not one, or a line cut off)
        func wanted(_ line: Data) -> Int64? {
            guard let e = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any], let t = (e["timeNano"] as? NSNumber)?.int64Value,
                let type = e["Type"] as? String, let action = e["Action"] as? String, let actor = e["Actor"] as? [String: Any], let id = actor["ID"] as? String
            else { return nil }
            let told = t >= since ?? .min && t <= until ?? .max && matches(filters, type: type, action: action, id: id, attrs: actor["Attributes"] as? [String: String] ?? [:])
            return told ? t : nil
        }
        let queue = kqueue()
        guard queue >= 0, let log = eventLog.reader(fromStart: replay) else {
            if queue >= 0 { close(queue) }
            throw APIError(500, "the event log cannot be read: \(String(cString: strerror(errno)))")
        }
        defer { close(queue) }
        func watch(_ fd: Int32, _ filter: Int32, _ notes: Int32 = 0) {
            var k = kevent(ident: UInt(fd), filter: Int16(filter), flags: UInt16(EV_ADD | (notes == 0 ? 0 : EV_CLEAR)), fflags: UInt32(notes), data: 0, udata: nil)
            kevent(queue, &k, 1, nil, 0, nil)
        }
        // the file written to, and the directory for the one after it
        let directory = open(eventLog.dir, O_EVTONLY | O_CLOEXEC)
        defer { if directory >= 0 { close(directory) } }
        watch(directory, EVFILT_VNODE, NOTE_WRITE)
        watch(conn.fd, EVFILT_READ)

        conn.startChunked()
        var past: [(time: Int64, line: Data)]? = replay ? [] : nil  // (what the first read finds)
        var watched = 0
        while true {
            if watched != log.number {
                watched = log.number
                watch(log.fd, EVFILT_VNODE, NOTE_WRITE | NOTE_EXTEND)
            }
            var now = timespec()
            clock_gettime(CLOCK_REALTIME, &now)
            let left = until.map { $0 - (Int64(now.tv_sec) * 1_000_000_000 + Int64(now.tv_nsec)) }
            if let left, left < 0 { log.settle() }  // (one timed before it, its write under way)
            let whole = log.read { line in
                guard let t = wanted(line) else { return }
                if past == nil { _ = conn.sendChunk(line + Data("\n".utf8)) } else { past!.append((t, line)) }
            }
            if let p = past {
                // (in order already, but for a clock set back; events of one time in the log's order)
                for (_, e) in p.enumerated().sorted(by: { ($0.element.time, $0.offset) < ($1.element.time, $1.offset) }) {
                    _ = conn.sendChunk(e.line + Data("\n".utf8), slow: .wait)
                }
                past = nil
            }
            if !whole {  // events are missing from here on: the client's stream breaks, rather than go on without them
                conn.drain()
                shutdown(conn.fd, SHUT_RDWR)
                return false
            }
            if let left, left < 0 { break }
            if watched != log.number { continue }
            var ev = kevent()
            var wait = timespec(tv_sec: Int((left ?? 0) / 1_000_000_000), tv_nsec: Int((left ?? 0) % 1_000_000_000) + 1)
            let n = left == nil ? kevent(queue, nil, 0, &ev, 1, nil) : kevent(queue, nil, 0, &ev, 1, &wait)
            if n > 0 && ev.filter == Int16(EVFILT_READ) {
                var b = [UInt8](repeating: 0, count: 256)
                if read(conn.fd, &b, b.count) <= 0 { break }  // the client went
            }
        }
        conn.drain()
        conn.endChunked()
        return false
    }
}
