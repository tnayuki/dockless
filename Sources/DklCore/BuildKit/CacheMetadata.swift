import Darwin
import Foundation

// Kept independently of the snapshot's mtime, which is an image layer time.
struct CacheMetadata: Codable {
    var lastUsed: Date
    var count: Int64
    var detail: String

    static func read(_ path: String, entry: String) -> Self {
        if let data = FileManager.default.contents(atPath: path), let value = try? JSONDecoder().decode(Self.self, from: data) { return value }
        let attributes = try? FileManager.default.attributesOfItem(atPath: entry)
        return Self(lastUsed: attributes?[.modificationDate] as? Date ?? .distantPast, count: 0, detail: "")
    }

    static func touch(_ path: String, entry: String, detail: String, reset: Bool = false) throws {
        var value = read(path, entry: entry)
        value.lastUsed = Date()
        value.count = reset ? 1 : min(value.count, Int64.max - 1) + 1
        if reset || !detail.isEmpty { value.detail = String(detail.prefix(4096)) }
        try JSONEncoder().encode(value).write(to: URL(fileURLWithPath: path), options: .atomic)
    }
}

extension Store {
    // Shared for the whole RUN, independent of the cache mount's initialization
    // and sharing-mode lock. Prune acquires it exclusively and without waiting.
    static func cacheMountUseLock(_ path: String, exclusive: Bool) -> Int32? {
        let fd = open(path + ".use.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return nil }
        while flock(fd, exclusive ? LOCK_EX | LOCK_NB : LOCK_SH) != 0 {
            if errno == EINTR { continue }
            close(fd)
            return nil
        }
        return fd
    }
}
