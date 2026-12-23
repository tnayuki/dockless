import Darwin
import Foundation

// What a network's containers may reach outside: docker network create -o dockless.egress.allow=LIST, the
// hosts allowed, separated by commas or spaces, everything else refused. HOST is a name, *.NAME (the names
// below it), * (every name), an IPv4 address or ADDRESS/BITS, with :PORT, :* (every port) or neither (80 and
// 443). CDockless/egress.c goes by the lines made here.
enum Egress {
    static let option = "dockless.egress.allow"

    static func check(_ options: [String: String]) throws {
        // (a mistyped one would leave the network open)
        if let k = options.keys.first(where: { $0.hasPrefix("dockless.") && $0 != option }) { throw APIError(400, "unknown network option \(k) (dockless has \(option))") }
        if let list = options[option] { _ = try rules(list) }
    }

    // the list as lines "HOST PORT" (PORT a number, "*" or "web")
    static func rules(_ list: String) throws -> [String] {
        try list.split { $0 == "," || $0.isWhitespace }.map { entry in
            func bad(_ why: String) -> APIError { APIError(400, "\(option): \(entry): \(why)") }
            if entry.contains("://") { throw bad("a host, not a URL") }
            let parts = entry.lowercased().split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard parts.count <= 2 else { throw bad("a name or an IPv4 address, and one port (IPv6 addresses are not supported)") }
            var port = "web"
            if parts.count == 2 {
                port = parts[1]
                if port != "*" {
                    guard port.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int(port), (1...65535).contains(n) else { throw bad("the port is 1 to 65535, or *") }
                    port = String(n)
                }
            }
            var host = parts[0]
            let slash = host.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            var address = in_addr()
            if slash.count > 1 || host.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 }) {
                guard slash.count <= 2, inet_pton(AF_INET, slash[0], &address) == 1 else { throw bad("not an IPv4 address") }
                if slash.count == 2 {
                    guard slash[1].utf8.allSatisfy({ (48...57).contains($0) }), let bits = Int(slash[1]), (0...32).contains(bits) else { throw bad("a network's bits are 0 to 32") }
                    host = "\(slash[0])/\(bits)"
                }
                return "\(host) \(port)"
            }
            if host.hasSuffix(".") { host.removeLast() }
            let labels = (host == "*" ? "all" : host.hasPrefix("*.") ? String(host.dropFirst(2)) : host).split(separator: ".", omittingEmptySubsequences: false)
            guard host.utf8.count <= 253, !labels.isEmpty,
                labels.allSatisfy({ (1...63).contains($0.utf8.count) && $0.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 } })
            else { throw bad("not a host name (* stands only first, as in *.example.com; an international name is written xn--...)") }
            return "\(host) \(port)"
        }
    }
}
