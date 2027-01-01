import Foundation

// Capture what was returned through the proxy. The digest is of the complete
// body delivered to the guest. Authentication-bearing query strings are
// omitted from provenance and make material capture incomplete.
final class NetworkProxyCapture: @unchecked Sendable {
    private let lock = NSLock()
    private var hashes: [String: Set<String>] = [:]
    private var redirects: [String: Set<String>] = [:]
    private var missing: [[String: String]] = []

    func material(_ url: URL, digest: String) {
        guard let identifier = Self.identifier(url) else {
            incomplete("GET", url, reason: "credential_or_query_url")
            return
        }
        _ = lock.withLock { hashes[identifier, default: []].insert(digest) }
    }

    func redirect(_ from: URL, to: URL) {
        guard let source = Self.identifier(from), let destination = Self.identifier(to) else {
            incomplete("GET", from, reason: "credential_or_query_url")
            return
        }
        _ = lock.withLock { redirects[source, default: []].insert(destination) }
    }

    func incomplete(_ method: String, _ url: URL, reason: String) {
        var parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        parts?.query = nil
        let item = ["method": method, "uri": parts?.string ?? "", "reason": reason]
        lock.withLock { if !missing.contains(item) { missing.append(item) } }
    }

    func snapshot() -> (materials: [[String: Any]], incomplete: [[String: String]]) {
        lock.withLock {
            var resolved = hashes
            var unresolved = missing
            // The same URI may redirect to several destinations during a
            // solve. Retain all observed edges, and propagate every digest to
            // each source rather than allowing a later redirect to overwrite it.
            for _ in 0..<redirects.count {
                var changed = false
                for (from, destinations) in redirects {
                    var found = resolved[from] ?? []
                    for to in destinations { found.formUnion(resolved[to] ?? []) }
                    if !found.isEmpty && resolved[from] != found {
                        resolved[from] = found
                        changed = true
                    }
                }
                if !changed { break }
            }
            // Every observed edge needs a terminal material. A cycle remains
            // ambiguous even if another request for one URI reached a material.
            func reaches(_ start: String, _ destination: String) -> Bool {
                var remaining = [start]
                var seen = Set<String>()
                while let next = remaining.popLast() {
                    if next == destination { return true }
                    if seen.insert(next).inserted { remaining += redirects[next] ?? [] }
                }
                return false
            }
            for from in redirects.keys.sorted() {
                for to in redirects[from]!.sorted() {
                    let cycle = reaches(to, from)
                    if cycle || resolved[to] == nil {
                        unresolved.append(["method": "GET", "uri": from, "finalUri": to, "reason": cycle ? "redirect_cycle" : "redirect_unresolved"])
                    }
                }
            }
            let materials: [[String: Any]] = resolved.keys.sorted().flatMap { uri in
                resolved[uri]!.sorted().map { ["uri": uri, "digest": ["sha256": $0]] }
            }
            return (materials, unresolved)
        }
    }

    func validateMaterials() throws {
        let missing = snapshot().incomplete
        guard missing.isEmpty else { throw Failure("provenance materials are incomplete: " + missing.compactMap { $0["uri"] }.joined(separator: ", ")) }
    }

    private static func identifier(_ url: URL) -> String? {
        guard var parts = URLComponents(url: url, resolvingAgainstBaseURL: false), parts.user == nil, parts.password == nil, parts.query == nil else { return nil }
        if (parts.scheme == "http" && parts.port == 80) || (parts.scheme == "https" && parts.port == 443) { parts.port = nil }
        return parts.string
    }
}
