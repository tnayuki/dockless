import Darwin
import Foundation

// What a network's containers may reach outside: docker network create -o dockless.egress.allow=LIST, the
// hosts allowed, separated by commas or spaces, everything else refused. HOST is a name, *.NAME (the names
// below it), * (every name), an IPv4 address or ADDRESS/BITS, with :PORT, :* (every port) or neither (80 and
// 443). CDockless/egress.c goes by the lines made here.
public enum Egress {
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

    // a list with entries added and removed, as the option's value; one to remove that is not there is an error
    static func change(_ list: String, allow: [String], remove: [String]) throws -> String {
        var now = try rules(list)
        for r in try rules(remove.joined(separator: ",")) {
            guard now.contains(r) else { throw APIError(404, "\(entry(r)) is not in the list") }
            now.removeAll { $0 == r }
        }
        for r in try rules(allow.joined(separator: ",")) where !now.contains(r) { now.append(r) }
        return now.map(entry).joined(separator: ",")
    }
    private static func entry(_ rule: String) -> String {
        let f = rule.split(separator: " ")
        return f[1] == "web" ? String(f[0]) : "\(f[0]):\(f[1])"
    }

    // what a container's helper connected and refused (CDockless/egress.c's lines), beside its other logs
    static func log(_ cdir: String) -> String { "\(cdir)/egress.log" }
    // a line for people: the time, what became of it, the host and port ("lookup" for a name refused)
    static func shown(_ line: Substring) -> String? {
        let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard f.count == 4, let t = Double(f[0]) else { return nil }
        let what = f[1] == "refused-private" ? "refused (private address)" : f[1]
        return "\(API.iso(Date(timeIntervalSince1970: t)))  \(what)  \(f[2])\(f[3] == "-" ? " (lookup)" : ":" + f[3])"
    }

    static let usage = """
        usage: dockless egress log [--refused] CONTAINER       what it connected to outside, and what was refused
               dockless egress list NETWORK                    the hosts the network allows
               dockless egress allow NETWORK HOST[:PORT]...    add to them
               dockless egress remove NETWORK HOST[:PORT]...   take from them
        (--socket PATH: a server's elsewhere than ~/.dockless/docker.sock)
        """
    public static func main(_ given: [String]) throws -> Int32 {
        var args = given
        var socket = "\(Store.home)/docker.sock"
        if let i = args.firstIndex(of: "--socket"), i + 1 < args.count {
            socket = args[i + 1]
            args.removeSubrange(i...i + 1)
        }
        switch args.first {
        case "log":
            let refs = args.dropFirst().filter { $0 != "--refused" }
            guard refs.count == 1, let ref = refs.first else { throw Failure(usage) }
            let file = log(try Ctr.stored(ref).cdir)
            for f in [file + ".1", file] {
                for line in ((try? String(contentsOfFile: f, encoding: .utf8)) ?? "").split(separator: "\n") {
                    if args.contains("--refused"), !line.contains("\trefused") { continue }
                    if let s = shown(line) { print(s) }
                }
            }
        case "list" where args.count == 2, "allow" where args.count > 2, "remove" where args.count > 2:
            let entries = Array(args.dropFirst(2))
            let body: [String: Any] = args[0] == "list" ? [:] : [args[0] == "allow" ? "Allow" : "Remove": entries]
            let name = args[1].addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? args[1]
            let answer = try post(socket, "/networks/\(name)/egress", body)
            if args[0] == "list" { for e in answer["Allow"] as? [String] ?? [] { print(e) } }
        default: throw Failure(usage)
        }
        return 0
    }
    // one request to the server
    private static func post(_ socket: String, _ path: String, _ body: [String: Any]) throws -> [String: Any] {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(fd) }
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        guard socket.utf8.count < MemoryLayout.size(ofValue: a.sun_path) else { throw Failure("\(socket): too long for a socket's path") }
        withUnsafeMutableBytes(of: &a.sun_path) { b in socket.utf8CString.withUnsafeBytes { b.copyMemory(from: $0) } }
        let e = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard e == 0 else { throw Failure("cannot connect to dockless serve at \(socket): \(String(cString: strerror(errno)))") }
        let data = try JSONSerialization.data(withJSONObject: body)
        let h = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        try h.write(contentsOf: Data("POST \(path) HTTP/1.1\r\nHost: dockless\r\nConnection: close\r\nContent-Length: \(data.count)\r\n\r\n".utf8) + data)
        shutdown(fd, SHUT_WR)
        let raw = try h.readToEnd() ?? Data()
        guard let end = raw.range(of: Data("\r\n\r\n".utf8)), let status = Int(String(decoding: raw.prefix(12).suffix(3), as: UTF8.self)) else {
            throw Failure("no answer from \(socket)")
        }
        let answer = (try? JSONSerialization.jsonObject(with: raw[end.upperBound...])) as? [String: Any] ?? [:]
        guard status == 200 else { throw Failure(answer["message"] as? String ?? "the server answered \(status)") }
        return answer
    }
}
