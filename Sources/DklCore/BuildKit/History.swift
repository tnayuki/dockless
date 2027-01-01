import Foundation
import SwiftProtobuf

// BuildKit's history format is a stream of StatusResponse messages, each
// prefixed by a four-byte little-endian length. Keep only complete messages.
struct BuildLog {
    static let limit = 4 << 20
    private(set) var data = Data()
    private(set) var truncated = false

    mutating func append(_ event: Bk_Progress) {
        guard !truncated else { return }
        guard let bytes = try? event.serializedData(), bytes.count + 4 <= Self.limit - data.count else {
            truncated = true
            return
        }
        withUnsafeBytes(of: UInt32(bytes.count).littleEndian) { data.append(contentsOf: $0) }
        data.append(bytes)
    }

    static func replay(_ data: Data, send: (Bk_Progress) throws -> Void) throws {
        guard data.count <= limit else { throw Failure("oversized build log") }
        var rest = data[...]
        while !rest.isEmpty {
            guard rest.count >= 4 else { throw Failure("truncated build log header") }
            let length = rest.prefix(4).reversed().reduce(0) { ($0 << 8) | Int($1) }
            rest = rest.dropFirst(4)
            guard length > 0, length <= rest.count else { throw Failure("invalid build log frame") }
            try send(Bk_Progress(serializedBytes: rest.prefix(length)))
            rest = rest.dropFirst(length)
        }
    }
}

enum BuildHistory {
    private static var root: URL { URL(fileURLWithPath: Store.home + "/b/history", isDirectory: true) }
    private static func file(_ ref: String) -> URL { root.appendingPathComponent(Store.sha256(Data(ref.utf8))) }

    static func now() -> Bk_Timestamp {
        let time = Date().timeIntervalSince1970
        return Bk_Timestamp.with {
            $0.seconds = Int64(time)
            $0.nanos = Int32((time - floor(time)) * 1e9)
        }
    }

    static func attributes(_ options: [String: String]) -> [String: String] {
        // Keep naming fields, never persist arbitrary build args, session IDs,
        // command lines, credential-bearing URLs or raw frontend errors.
        var attrs = options.filter { ["build-arg:BUILDKIT_BUILD_NAME", "filename", "platform", "target", "vcs:localdir:context", "vcs:localdir:dockerfile"].contains($0.key) }
        for key in ["context", "input:context", "vcs:source"] {
            guard let raw = options[key], var url = URLComponents(string: raw), ["http", "https"].contains(url.scheme), url.host != nil else { continue }
            url.user = nil
            url.password = nil
            url.queryItems = url.queryItems?.filter { ["branch", "tag", "ref", "subdir"].contains($0.name) }
            if url.queryItems?.isEmpty == true { url.query = nil }
            attrs[key] = url.string
        }
        return attrs.mapValues { String($0.prefix(2048)) }
    }

    // History stores the exact predicate bytes separately so a serializer change
    // cannot invalidate previously published content digests.
    private static var blobs: URL { root.appendingPathComponent("content", isDirectory: true) }
    private static func blob(_ digest: String) throws -> URL {
        guard Store.validDigest(digest) else { throw Failure("invalid history digest") }
        return blobs.appendingPathComponent(String(digest.dropFirst(7)))
    }

    static func content(_ request: Bk_ContentRead) throws -> Data {
        let data = try Data(contentsOf: blob(request.digest))
        guard "sha256:" + Store.sha256(data) == request.digest else { throw Failure("invalid history content") }
        guard request.offset >= 0, request.offset <= data.count, request.size >= 0 else { throw Failure("invalid content range") }
        let start = Int(request.offset)
        let count = request.size == 0 ? data.count - start : min(Int(request.size), data.count - start)
        return data.subdata(in: start..<(start + count))
    }

    static func predicate(_ record: Bk_HistoryRecord, platform: String) -> [String: Any] {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        func date(_ t: Bk_Timestamp) -> String {
            formatter.string(from: Date(timeIntervalSince1970: Double(t.seconds) + Double(t.nanos) / 1e9))
        }
        let predicate: [String: Any] = [
            "builder": ["id": "https://github.com/tnayuki/dockless"],
            "buildType": "https://mobyproject.org/buildkit@v1",
            "invocation": ["parameters": ["frontend": record.frontend, "platform": platform]],
            "metadata": [
                "buildInvocationID": record.ref, "buildStartedOn": date(record.created), "buildFinishedOn": date(record.completed),
                "completeness": ["parameters": false, "environment": false, "materials": false], "reproducible": false,
            ] as [String: Any],
        ]
        return predicate
    }

    private static func provenance(_ record: Bk_HistoryRecord, platform: String) throws -> Bk_HistoryResult {
        let data = try JSONSerialization.data(withJSONObject: predicate(record, platform: platform), options: [.sortedKeys])
        let digest = "sha256:" + Store.sha256(data)
        try data.write(to: blob(digest), options: .atomic)
        return Bk_HistoryResult.with {
            $0.attestations = [
                Bk_Descriptor.with {
                    $0.mediaType = "application/vnd.in-toto+json"
                    $0.digest = digest
                    $0.size = Int64(data.count)
                    $0.annotations = ["in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"]
                }
            ]
        }
    }

    private static func digests(_ record: Bk_HistoryRecord) -> Set<String> {
        var ids = Set(([record.result] + Array(record.results.values)).flatMap { $0.attestations.map { $0.digest } })
        if record.hasLogs { ids.insert(record.logs.digest) }
        return ids
    }

    private static func discard(_ digests: Set<String>) {
        for digest in digests { try? FileManager.default.removeItem(at: blob(digest)) }
    }

    static func log(_ ref: String) throws -> Data? {
        try Store.withLock("build-history") {
            guard let data = try? Data(contentsOf: file(ref)) else { return nil }
            let record = try Bk_HistoryRecord(serializedBytes: data)
            guard record.ref == ref, record.hasLogs else { throw Failure("no logs saved for this build") }
            let bytes = try content(Bk_ContentRead.with { $0.digest = record.logs.digest })
            guard bytes.count == record.logs.size else { throw Failure("incorrect build log length") }
            return bytes
        }
    }

    static func save(_ original: Bk_HistoryRecord, architectures: [String] = [], log: BuildLog? = nil) throws {
        var record = original
        try Store.withLock("build-history") {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let url = file(record.ref)
            let previous = (try? Data(contentsOf: url)).flatMap { try? Bk_HistoryRecord(serializedBytes: $0) }
            let old = previous.map(digests) ?? []
            var saved = false
            defer {
                let new = digests(record)
                discard(saved ? old.subtracting(new) : new.subtracting(old))
            }
            if let log, !log.data.isEmpty {
                try FileManager.default.createDirectory(at: blobs, withIntermediateDirectories: true)
                let digest = "sha256:" + Store.sha256(log.data)
                try log.data.write(to: blob(digest), options: .atomic)
                record.logs = Bk_Descriptor.with {
                    $0.mediaType = "application/vnd.buildkit.status.v0"
                    $0.digest = digest
                    $0.size = Int64(log.data.count)
                    if log.truncated { $0.annotations["io.dockless.truncated"] = "true" }
                }
            }
            if !architectures.isEmpty && !record.hasError && record.hasCompleted {
                try FileManager.default.createDirectory(at: blobs, withIntermediateDirectories: true)
                for arch in architectures {
                    let platform = "linux/" + arch
                    let result = try provenance(record, platform: platform)
                    if architectures.count == 1 { record.result = result } else { record.results[platform] = result }
                }
            }
            try record.serializedData().write(to: url, options: .atomic)
            saved = true
        }
    }

    static func list(_ query: Bk_HistoryQuery, active: [Bk_HistoryRecord]) throws -> [Bk_HistoryRecord] {
        var records = active
        if !query.activeOnly {
            try Store.withLock("build-history") {
                guard Store.exists(root.path) else { return }
                let files = query.ref.isEmpty ? try FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) : [file(query.ref)]
                let pending = Set(active.map { $0.ref })
                for url in files where Store.isID(url.lastPathComponent) {
                    guard let data = try? Data(contentsOf: url), let record = try? Bk_HistoryRecord(serializedBytes: data),
                        !pending.contains(record.ref)
                    else { continue }
                    records.append(record)
                }
            }
        }
        if !query.ref.isEmpty { records.removeAll { $0.ref != query.ref } }
        for filter in query.filters where !filter.isEmpty {
            for part in filter.split(separator: ",") {
                let term = part.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                if term.hasPrefix("ref==") {
                    records.removeAll { $0.ref != String(term.dropFirst(5)) }
                } else if term.hasPrefix("ref~=") {
                    let regex = try NSRegularExpression(pattern: String(term.dropFirst(5)))
                    records.removeAll { regex.firstMatch(in: $0.ref, range: NSRange(location: 0, length: $0.ref.utf16.count)) == nil }
                } else {
                    throw Failure("unsupported history filter")
                }
            }
        }
        records.sort { ($0.created.seconds, $0.created.nanos) > ($1.created.seconds, $1.created.nanos) }
        return query.limit > 0 ? Array(records.prefix(Int(query.limit))) : records
    }

    static func update(_ change: Bk_HistoryUpdate) throws {
        try Store.withLock("build-history") {
            let url = file(change.ref)
            guard let bytes = try? Data(contentsOf: url), var record = try? Bk_HistoryRecord(serializedBytes: bytes), record.ref == change.ref else {
                throw Failure("no such build record")
            }
            if change.remove {
                try FileManager.default.removeItem(at: url)
                discard(digests(record))
                return
            }
            // Completed builds have no asynchronous trace writer to wait for.
            if !change.finalize { record.pinned = change.pinned }
            record.generation += 1
            try record.serializedData().write(to: url, options: .atomic)
        }
    }
}
