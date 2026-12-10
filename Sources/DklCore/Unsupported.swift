// What a container asked for that dockless lacks, as its engines wrote it (sys/unsupported.c: one line
// per kind of thing per engine, "kind TAB code TAB name TAB comm"): read back for docker inspect's
// Dockless.Unsupported, dockless unsupported, a build's RUN and make compat.
import Foundation

public enum Unsupported {
    public struct Entry: Equatable {
        public var kind: String  // syscall, ioctl, fcntl, prctl, sockopt, sockopt-kept, mmap-shared, amd64-syscall
        public var code: String  // the number(s) asked (a socket option's level:name)
        public var name: String  // what Linux calls it; empty when the engine does not know
        public var processes: [String]  // the names of the processes that asked, as the engines saw them first
        public var engines: Int  // how many engines (the container's, its execs') wrote it

        public var label: String { name.isEmpty ? "\(kind) \(code)" : "\(kind) \(name)" }
        var json: [String: Any] { ["Kind": kind, "Code": code, "Name": name, "Processes": processes, "Engines": engines] }
    }

    public static func file(_ cdir: String) -> String { "\(cdir)/unsupported" }

    // the file's lines, one entry per (kind, code) in the order first written; none when there is no file
    public static func read(_ path: String) -> [Entry] {
        guard let s = try? String(contentsOfFile: path, encoding: .utf8) else { return [] }
        return parse(s)
    }
    public static func parse(_ s: String) -> [Entry] {
        var out: [Entry] = []
        var at: [String: Int] = [:]
        for line in s.split(separator: "\n") {
            let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            guard f.count >= 4, !f[0].isEmpty else { continue }  // (a line cut short: an engine killed mid-write)
            let key = "\(f[0])\t\(f[1])"
            if let i = at[key] {
                out[i].engines += 1
                if !out[i].processes.contains(f[3]) { out[i].processes.append(f[3]) }
            } else {
                at[key] = out.count
                out.append(Entry(kind: f[0], code: f[1], name: f[2], processes: [f[3]], engines: 1))
            }
        }
        return out
    }

    // docker inspect's top-level "Dockless" (absent from Docker's: the docker CLI shows it as it is)
    static func inspect(_ path: String) -> [String: Any] { ["Unsupported": read(path).map(\.json)] }

    // `dockless serve --unsupported-log FILE` (make compat's: tests that make and remove their own containers):
    // the server, its containers' monitors and its builds keep FILE in the environment, and append there what a
    // container asked for as it goes (removed, AutoRemove's end, a build's RUN): its lines, each after the image
    // and the container ("image TAB container TAB kind TAB code TAB name TAB comm"). O_APPEND and a line a
    // write: containers that go at once do not mix their lines.
    static let logVariable = "DOCKLESS_UNSUPPORTED_LOG"
    static func archive(_ path: String, image: String, container: String, to log: String? = nil) {
        guard let p = log ?? getenv(logVariable).map({ String(cString: $0) }), !p.isEmpty else { return }
        guard let s = try? String(contentsOfFile: path, encoding: .utf8), !s.isEmpty else { return }
        let fd = open(p, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0o644)
        guard fd >= 0 else { return }
        defer { close(fd) }
        let clean = { (v: String) in v.replacingOccurrences(of: "\t", with: " ").replacingOccurrences(of: "\n", with: " ") }
        for line in s.split(separator: "\n") where line.split(separator: "\t", omittingEmptySubsequences: false).count >= 4 {
            let b = Array("\(clean(image))\t\(clean(container))\t\(line)\n".utf8)
            _ = b.withUnsafeBufferPointer { write(fd, $0.baseAddress, $0.count) }
        }
    }

    // `dockless unsupported [--json] CONTAINER`: what it asked for, from the store (no server needed), a
    // line each (kind, name or number, the processes); --json as docker inspect's Dockless.Unsupported
    public static func main(_ args: [String]) throws -> Int32 {
        let json = args.contains("--json")
        let refs = args.filter { $0 != "--json" }
        guard refs.count == 1 else { throw Failure("usage: dockless unsupported [--json] CONTAINER") }
        let r = refs[0].hasPrefix("/") ? String(refs[0].dropFirst()) : refs[0]
        let d = "\(API.dir)/containers"
        let all = ((try? FileManager.default.contentsOfDirectory(atPath: d)) ?? []).filter { $0.hasSuffix(".json") }
            .compactMap { API.load("\(d)/\($0)").flatMap(Ctr.from) }
        let m = all.first { $0.id == r || $0.name == r }.map { [$0] } ?? all.filter { $0.id.hasPrefix(r) }
        guard m.count == 1 else { throw Failure(m.isEmpty ? "No such container: \(r)" : "\(r): more than one container") }
        let es = read(file(m[0].cdir))
        if json {
            let data = try JSONSerialization.data(withJSONObject: es.map(\.json), options: [.prettyPrinted, .sortedKeys])
            print(String(decoding: data, as: UTF8.self))
        } else {
            for e in es { print("\(e.kind)\t\(e.name.isEmpty ? e.code : e.name)\t\(e.processes.joined(separator: ","))") }
        }
        return 0
    }

    // one line for people: "syscall io_uring_setup (node), ioctl 0x5401 (sh)"
    public static func summary(_ es: [Entry]) -> String {
        es.map { "\($0.label) (\($0.processes.joined(separator: ", ")))" }.joined(separator: ", ")
    }
}
