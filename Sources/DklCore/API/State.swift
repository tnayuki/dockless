// The Docker Engine API's objects as `dockless serve` keeps them: containers (each run by a dockless engine
// process this one starts), execs, networks and volumes, kept under ~/.dockless/api so a restarted
// server still knows them. One lock guards them all; waits use its condition.
import Darwin
import Foundation

enum API {
    static let version = "1.52"  // what docker 29's clients speak; older ones ask for less
    static let minVersion = "1.24"
    static let serverVersion = "29.10.1"
    static var dir: String { "\(Store.home)/api" }
    // every API container shares one engine network directory; a container's /etc/hosts is its own
    // and names only the containers it shares a network with (dockless's networks are sets of names)
    static var netDir: String { "\(Store.home)/net/api" }
    static let gateway = "10.89.255.254"  // the Mac, as host.docker.internal

    static let lock = NSCondition()
    nonisolated(unsafe) static var containers: [String: Ctr] = [:]  // by id
    nonisolated(unsafe) static var execs: [String: Exec] = [:]
    nonisolated(unsafe) static var networks: [String: Network] = [:]  // by id
    nonisolated(unsafe) static var subscribers: [Subscriber] = []
    nonisolated(unsafe) static var clients = 0  // connections open (the server is idle at none)
    nonisolated(unsafe) static var busy = 0  // requests being answered, streams and attaches till they end
    nonisolated(unsafe) static var lastClient = Date()

    static func now() -> String { iso(Date()) }
    static func iso(_ d: Date?) -> String {
        guard let d else { return "0001-01-01T00:00:00Z" }
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.string(from: d)
    }
    // an RFC 3339 time as image configs and Go write them (a fraction of any length, Z or an offset):
    // its whole seconds since 1970 and its nanoseconds, compared exactly (no rounding into the next second)
    struct Time: Comparable {
        var seconds: Int
        var nanos: Int
        static func < (a: Time, b: Time) -> Bool { (a.seconds, a.nanos) < (b.seconds, b.nanos) }
    }
    nonisolated(unsafe) static let rfc3339: ISO8601DateFormatter = {  // (its parsing is thread-safe)
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()
    static func time(_ s: String) -> Time? {
        let u = Array(s.utf8)
        guard u.count >= 20 else { return nil }
        var i = 19
        var nanos = 0
        if u[i] == UInt8(ascii: ".") {
            var digits = 0
            i += 1
            while i < u.count, (48...57).contains(u[i]) {
                if digits < 9 {
                    nanos = nanos * 10 + Int(u[i] - 48)
                    digits += 1
                }
                i += 1
            }
            for _ in digits..<9 { nanos *= 10 }
        }
        guard let d = rfc3339.date(from: String(decoding: u[..<19], as: UTF8.self) + String(decoding: u[i...], as: UTF8.self)) else { return nil }
        return Time(seconds: Int(d.timeIntervalSince1970), nanos: nanos)
    }
    static func date(_ s: String) -> Date? { time(s).map { Date(timeIntervalSince1970: TimeInterval($0.seconds) + TimeInterval($0.nanos) / 1e9) } }
    static func newID() -> String {
        var b = [UInt8](repeating: 0, count: 32)
        arc4random_buf(&b, b.count)
        return Store.hex(b)
    }
    static func save(_ obj: Any, _ path: String) { try? saveOrThrow(obj, path) }
    static func saveOrThrow(_ obj: Any, _ path: String) throws {
        Store.mkdirs((path as NSString).deletingLastPathComponent)
        try JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes]).write(to: URL(fileURLWithPath: path), options: .atomic)
    }
    static func load(_ path: String) -> [String: Any]? {
        FileManager.default.contents(atPath: path).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }
}

// ---- events: what `docker events` and compose watch
final class Subscriber: @unchecked Sendable {
    let conn: Conn
    let filters: [String: [String]]
    init(_ conn: Conn, _ filters: [String: [String]]) {
        self.conn = conn
        self.filters = filters
    }
}
extension API {
    // lock held
    static func event(_ type: String, _ action: String, id: String, attrs: [String: String]) {
        let t = Date().timeIntervalSince1970
        let e: [String: Any] = [
            "Type": type, "Action": action, "Actor": ["ID": id, "Attributes": attrs], "scope": "local",
            "time": Int(t), "timeNano": Int64(t * 1e9), "status": action, "id": id, "from": attrs["image"] ?? "",
        ]
        subscribers.removeAll { s in
            if !matches(s.filters, type: type, action: action, id: id, attrs: attrs) { return false }
            return !s.conn.sendChunkJSON(e)
        }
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
}

// ---- networks
final class Network: @unchecked Sendable {
    var id, name, driver: String
    var labels: [String: String]
    var created: String
    var options: [String: String] = [:]
    var `internal` = false, attachable = true
    init(id: String, name: String, driver: String = "bridge", labels: [String: String] = [:]) {
        self.id = id
        self.name = name
        self.driver = driver
        self.labels = labels
        self.created = API.now()
    }
    var record: [String: Any] {
        ["Id": id, "Name": name, "Driver": driver, "Labels": labels, "Created": created, "Options": options, "Internal": `internal`, "Attachable": attachable]
    }
    // lock held
    var inspect: [String: Any] {
        var r = record
        r["Scope"] = "local"
        r["EnableIPv6"] = false
        r["Ingress"] = false
        r["ConfigOnly"] = false
        r["ConfigFrom"] = ["Network": ""]
        r["IPAM"] = ["Driver": "default", "Options": [:] as [String: String], "Config": [["Subnet": "10.89.0.0/16", "Gateway": API.gateway]]]
        var cs: [String: Any] = [:]
        for c in API.containers.values where c.networks[name] != nil {
            cs[c.id] = ["Name": c.name, "EndpointID": c.networks[name]!.endpoint, "MacAddress": "", "IPv4Address": name == "none" ? "" : "\(c.ip)/16", "IPv6Address": ""]
        }
        r["Containers"] = cs
        return r
    }
}
extension API {
    static let builtinNetworks = ["bridge", "host", "none"]
    // lock held
    static func network(_ ref: String) -> Network? {
        if let n = networks[ref] { return n }
        if let n = networks.values.first(where: { $0.name == ref }) { return n }
        let m = networks.values.filter { $0.id.hasPrefix(ref) }
        return m.count == 1 ? m[0] : nil
    }
    static func saveNetworks() { try? saveNetworksOrThrow() }
    static func saveNetworksOrThrow() throws { try saveOrThrow(networks.values.map { $0.record }, "\(dir)/networks.json") }
    static func loadNetworks() {
        for r in (FileManager.default.contents(atPath: "\(dir)/networks.json").flatMap { try? JSONSerialization.jsonObject(with: $0) as? [[String: Any]] }) ?? [] {
            guard let id = r["Id"] as? String, let name = r["Name"] as? String else { continue }
            let n = Network(id: id, name: name, driver: r["Driver"] as? String ?? "bridge", labels: r["Labels"] as? [String: String] ?? [:])
            n.created = r["Created"] as? String ?? n.created
            n.options = r["Options"] as? [String: String] ?? [:]
            n.internal = r["Internal"] as? Bool ?? false
            networks[id] = n
        }
        for b in builtinNetworks where network(b) == nil {
            let n = Network(id: Store.sha256(Data("dockless-\(b)".utf8)), name: b, driver: b == "bridge" ? "bridge" : b == "host" ? "host" : "null")
            networks[n.id] = n
        }
    }
}

// ---- containers
struct Endpoint {
    var aliases: [String] = []
    var endpoint = API.newID()
}

final class Ctr: @unchecked Sendable {
    let id: String
    var name: String
    var created: String
    var image: String  // as the client named it
    var imageID: String
    var config: [String: Any]  // Docker's Config, the image's filled in
    var hostConfig: [String: Any]
    let mounts: [ContainerMount]
    var networks: [String: Endpoint] = [:]
    var ip = ""
    // (any: asked for with -p 0.0.0.0:..., at every address of the Mac's, so that other machines reach it. One given
    // without an address stays on loopback, unlike Docker's)
    typealias Port = (guest: Int, proto: String, host: Int, any: Bool)
    var ports: [Port] = []
    var publishing = true  // its last start gave its engine its ports to publish
    var helped = false  // its last start gave its engine an egress helper (CDockless/egress.c)
    var removing = false
    var pendingAttach = 0  // clients attached before the start: its monitor waits for them
    var watching = false  // the server follows its monitor's events
    var starting = false  // a start request is launching its monitor
    var storeWriters = 0  // docker cp's archives being put into its name store (lock held to change): no ns_gc meanwhile
    var startError: Error?  // the last start's failure, for the requests that waited on it
    var startEpoch = 0  // starts made: an attach counted for one is that one's
    var startFailures = 0  // starts that failed: an attach waiting for a start ends with one
    var lastExit: Int?  // the exit code its monitor's last "die" said (kept: an AutoRemove takes the state file)

    // what its monitor last wrote (MonitorState); a monitor gone while the container ran means the
    // container ended with it
    var ms: MonitorState {
        guard var m = MonitorState.read(statePath) else { return MonitorState() }
        if (m.state == "running" || m.state == "restarting") && (m.monitor <= 0 || kill(m.monitor, 0) != 0) {
            m.state = "exited"
            m.pid = 0
            m.paused = false
        }
        return m
    }
    var state: String { ms.state }
    var pid: pid_t { ms.pid }
    var exitCode: Int { ms.exitCode }
    var paused: Bool { ms.paused }
    var restartCount: Int { ms.restartCount }
    var startedAt: Date? { ms.startedAt > 0 ? Date(timeIntervalSince1970: ms.startedAt) : nil }
    var finishedAt: Date? { ms.finishedAt > 0 ? Date(timeIntervalSince1970: ms.finishedAt) : nil }
    // State.Health, as Docker shows it
    var health: [String: Any]? {
        ms.health.map { h in
            [
                "Status": h.status, "FailingStreak": h.failingStreak,
                "Log": h.log.map { ["Start": $0.start, "End": $0.end, "ExitCode": $0.exitCode, "Output": $0.output] as [String: Any] },
            ]
        }
    }
    var statePath: String { "\(cdir)/state.json" }
    var specPath: String { "\(cdir)/monitor.json" }
    var socket: String { API.socketPath(short) }

    var short: String { String(id.prefix(12)) }
    var cdir: String { Store.containerDir(short) }
    var rootfs: String { Store.rootfs(short) }
    // the persisted lower table (nil for an older plain root without layers). A root without layers has
    // chains/empty, made again here when it is of a format before this dockless's (no pull remakes it)
    var lower: String? {
        let s = ((try? String(contentsOfFile: "\(cdir)/lower", encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        return s == "\(Store.home)/chains/empty" ? ((try? Store.effectiveLower(nil)) ?? s) : s
    }
    var log: String { "\(cdir)/api.log" }
    var tty: Bool { config["Tty"] as? Bool ?? false }
    var labels: [String: String] { config["Labels"] as? [String: String] ?? [:] }

    init(id: String, name: String, image: String, imageID: String, config: [String: Any], hostConfig: [String: Any]) {
        self.id = id
        self.name = name
        self.image = image
        self.imageID = imageID
        self.config = config
        self.hostConfig = hostConfig
        self.mounts = ContainerMount.parse(hostConfig)
        self.created = API.now()
    }

    var record: [String: Any] {
        [
            "Id": id, "Name": name, "Created": created, "Image": image, "ImageID": imageID, "Config": config, "HostConfig": hostConfig,
            "Networks": networks.mapValues { ["Aliases": $0.aliases, "EndpointID": $0.endpoint] }, "IP": ip, "NoneKept": true, "Helped": helped, "Publishing": publishing,
            "Ports": ports.map { ["guest": $0.guest, "proto": $0.proto, "host": $0.host, "any": $0.any] },
        ]
    }
    // a container by id, id prefix or name, from the store: for a command, with no server
    static func stored(_ ref: String) throws -> Ctr {
        let r = ref.hasPrefix("/") ? String(ref.dropFirst()) : ref
        let d = "\(API.dir)/containers"
        let all = ((try? FileManager.default.contentsOfDirectory(atPath: d)) ?? []).filter { $0.hasSuffix(".json") }
            .compactMap { API.load("\(d)/\($0)").flatMap(Ctr.from) }
        let m = all.first { $0.id == r || $0.name == r }.map { [$0] } ?? all.filter { $0.id.hasPrefix(r) }
        guard m.count == 1 else { throw Failure(m.isEmpty ? "No such container: \(r)" : "\(r): more than one container") }
        return m[0]
    }
    func save() {
        let path = "\(API.dir)/containers/\(id).json"
        API.save(record, path)
        // (AutoRemove's monitor takes the container's directory first, its record last: one written after that goes too)
        if !Store.isDir(cdir) { unlink(path) }
    }
    static func from(_ r: [String: Any]) -> Ctr? {
        guard let id = r["Id"] as? String, let name = r["Name"] as? String else { return nil }
        let c = Ctr(
            id: id, name: name, image: r["Image"] as? String ?? "", imageID: r["ImageID"] as? String ?? "", config: r["Config"] as? [String: Any] ?? [:],
            hostConfig: r["HostConfig"] as? [String: Any] ?? [:])
        for (n, e) in r["Networks"] as? [String: [String: Any]] ?? [:] {
            c.networks[n] = Endpoint(aliases: e["Aliases"] as? [String] ?? [], endpoint: e["EndpointID"] as? String ?? API.newID())
        }
        // (an older dockless, whose records lack NoneKept, put one of --network none on the default bridge)
        if r["NoneKept"] == nil, c.hostConfig["NetworkMode"] as? String == "none", c.networks["bridge"] != nil { c.networks = ["none": Endpoint()] }
        c.created = r["Created"] as? String ?? c.created
        c.ip = r["IP"] as? String ?? ""
        c.helped = r["Helped"] as? Bool ?? false
        c.publishing = r["Publishing"] as? Bool ?? true
        c.ports = (r["Ports"] as? [[String: Any]] ?? []).compactMap { p in
            guard let g = p["guest"] as? Int, let h = p["host"] as? Int else { return nil }
            return (g, p["proto"] as? String ?? "tcp", h, p["any"] as? Bool ?? false)
        }
        return c
    }
    var attrs: [String: String] {
        var a = labels
        a["name"] = name
        a["image"] = image
        return a
    }
}

extension API {
    // lock held: a container by id, id prefix or name
    static func container(_ ref: String) -> Ctr? {
        // one AutoRemove took while no server watched: its record is gone
        for c in containers.values where !c.removing && !Store.exists("\(dir)/containers/\(c.id).json") {
            forget(c)
            rewriteHostsAround(c)
            event("container", "destroy", id: c.id, attrs: c.attrs)
        }
        let r = ref.hasPrefix("/") ? String(ref.dropFirst()) : ref
        if let c = containers[r] { return c }
        if let c = containers.values.first(where: { $0.name == r }) { return c }
        let m = containers.values.filter { $0.id.hasPrefix(r) }
        return m.count == 1 ? m[0] : nil
    }
    static func mustContainer(_ ref: String) throws -> Ctr {
        guard let c = container(ref) else { throw APIError(404, "No such container: \(ref)") }
        return c
    }
    static func loadContainers() {
        let d = "\(dir)/containers"
        for f in (try? FileManager.default.contentsOfDirectory(atPath: d)) ?? [] where f.hasSuffix(".json") {
            // (0.1's containers, clones of an unpacked image, have no lower: not read)
            guard let r = load("\(d)/\(f)"), let c = Ctr.from(r), Store.isDir(c.rootfs), Store.exists("\(c.cdir)/lower") else { continue }
            containers[c.id] = c  // its monitor, if it runs, kept it going
            for m in (try? FileManager.default.contentsOfDirectory(atPath: c.cdir)) ?? [] where m.hasPrefix("exec-") && m.hasSuffix(".meta") {
                if let e = Exec.load("\(c.cdir)/\(m)") { execs[e.id] = e }  // its execs too, for inspect and pause
            }
        }
        for id in Set(containers.values.compactMap { $0.hostConfig[ownerKey] as? String }) {
            if let o = containers[id] { shareNetworks(o) } else { passNetworkOn(id) }  // (removed while no server ran)
        }
        // AutoRemove exit codes a day old are not waited for any more
        let ex = "\(dir)/exits"
        for f in (try? FileManager.default.contentsOfDirectory(atPath: ex)) ?? [] {
            if let a = try? FileManager.default.attributesOfItem(atPath: "\(ex)/\(f)"), let t = a[.modificationDate] as? Date, Date().timeIntervalSince(t) > 86400 {
                unlink("\(ex)/\(f)")
            }
        }
    }
    // what an AutoRemove container's monitor wrote as it ended (its state went with it)
    static func exitRecord(_ id: String) -> Int? {
        (try? String(contentsOfFile: "\(dir)/exits/\(id)", encoding: .utf8)).flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }

    // an address no container of the server has: 10.89.0.2 up
    static func allocateIP() -> String {
        let used = Set(containers.values.map { $0.ip })
        for a in 0..<255 {
            for b in 2..<255 where !used.contains("10.89.\(a).\(b)") { return "10.89.\(a).\(b)" }
        }
        return "10.89.254.254"
    }

    // lock held: each container's /etc/hosts, from the networks it is on (the default bridge names no
    // one, as Docker's does not)
    static func writeHosts(_ only: Set<String>? = nil, reach: Bool = true) {
        Store.mkdirs(netDir)
        for c in containers.values where only == nil || only!.contains(c.id) {
            var lines = ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost ip6-loopback"]
            let hostname = c.config["Hostname"] as? String ?? c.short
            lines.append("\(c.ip)\t\(hostname) \(c.short)")
            lines.append("\(gateway)\thost.docker.internal gateway.docker.internal")
            // --link: the alias, the linked container's name and short id, whichever network it is on (an
            // endpoint's while c is still on that network); an alias that is also a peer's name is the linked
            // container's alone (musl gives every line that names it)
            var linked = Set<String>()
            let active = links(c).compactMap { l -> (alias: String, o: Ctr)? in
                guard l.network.map({ c.networks[$0] != nil }) ?? true, linked.insert("\(l.id) \(l.alias.lowercased())").inserted, let o = containers[l.id], !o.ip.isEmpty else {
                    return nil
                }
                return (l.alias, o)
            }
            let aliases = Set(active.map { $0.alias.lowercased() })  // (a lookup's names are not case-sensitive)
            // a name another link's alias takes is not this container's, unless it is its own link's
            func free(_ name: String, _ o: Ctr) -> Bool { !aliases.contains(name.lowercased()) || linked.contains("\(o.id) \(name.lowercased())") }
            for (alias, o) in active {
                let names = [alias] + [o.name, o.short].filter { free($0, o) }
                lines.append("\(o.ip)\t" + Array(NSOrderedSet(array: names)).map { "\($0)" }.joined(separator: " "))
            }
            for (n, _) in c.networks where n != "bridge" && n != "none" {
                for o in containers.values where o.id != c.id && o.networks[n] != nil && !o.ip.isEmpty {
                    let names = ([o.name] + (o.networks[n]?.aliases ?? []) + [o.short]).filter { free($0, o) }
                    if names.isEmpty { continue }
                    lines.append("\(o.ip)\t" + Array(NSOrderedSet(array: names)).map { "\($0)" }.joined(separator: " "))
                }
            }
            for e in c.hostConfig["ExtraHosts"] as? [String] ?? [] {
                // name:ip, name=ip (newer clients); host-gateway is the Mac
                guard let sep = e.firstIndex(where: { $0 == ":" || $0 == "=" }) else { continue }
                let host = String(e[..<sep])
                var ip = String(e[e.index(after: sep)...])
                if ip == "host-gateway" { ip = gateway }
                lines.append("\(ip)\t\(host)")
            }
            try? (lines.joined(separator: "\n") + "\n").write(toFile: "\(netDir)/hosts.\(c.short)", atomically: true, encoding: .utf8)
        }
        if reach { do { try writeReach() } catch { warn("dockless: \((error as? APIError)?.message ?? "\(error)")") } }
    }
    // lock held: the container whose network c has: its own, or the one --network container:NAME named at the create
    // (by its id, kept since then: the name may be another container's by now; its own once it took over)
    static func networkOwner(_ c: Ctr) -> Ctr { (c.hostConfig[ownerKey] as? String).flatMap { containers[$0] } ?? c }
    static let ownerKey = "DklNetworkOwner"
    // lock held: those that share c's network (made with it, or with owner, c in its place) have its networks in
    // their records too: it may be removed while no server runs
    static func shareNetworks(_ c: Ctr, of owner: String? = nil) {
        for s in containers.values where s.hostConfig[ownerKey] as? String == owner ?? c.id {
            s.hostConfig[ownerKey] = c.id
            if s !== c { s.networks = Dictionary(uniqueKeysWithValues: c.networks.keys.map { ($0, s.networks[$0] ?? Endpoint()) }) }
            if !s.removing { s.save() }
        }
    }
    // lock held: container id gone: one of those that shared its network has it from now on, for them all
    static func passNetworkOn(_ id: String) {
        let left = containers.values.filter { $0.id != id && $0.hostConfig[ownerKey] as? String == id }
        if let heir = left.min(by: { $0.id < $1.id }) { shareNetworks(heir, of: id) }
    }
    static func forget(_ c: Ctr) {
        shareNetworks(c)
        containers[c.id] = nil
        passNetworkOn(c.id)
    }
    static func leadsOutside(_ n: Network) -> Bool { publishes(n) && n.options[Egress.option] == nil }
    static func publishes(_ n: Network) -> Bool { !n.internal && n.name != "none" }
    // lock held: what a container kept in may reach outside, its networks' lists together; nil: nothing
    static func egress(_ c: Ctr) -> [String]? {
        // (one started with a list, now on a network that leads outside freely: its engine stays closed, and its
        // helper lets everything through)
        guard keptIn(c) else { return opened(c) ? ["* *", "0.0.0.0/0 *", "host.docker.internal *"] : nil }
        let lists = networkOwner(c).networks.keys.compactMap { network($0)?.options[Egress.option] }
        return lists.isEmpty ? nil : Set(lists.flatMap { (try? Egress.rules($0)) ?? [] }).sorted()
    }
    // lock held
    static func opened(_ c: Ctr) -> Bool { !keptIn(c) && c.helped && launched(c) }
    // lock held: its engine started, or being started (again): with what its last launch gave it
    static func launched(_ c: Ctr) -> Bool { c.starting || ["running", "restarting"].contains(c.state) }
    // its file, where its engine cannot write (the engine's sandbox opens netDir, not this)
    static func egressFile(_ c: Ctr) -> String { "\(dir)/egress/\(c.short)" }
    // lock held: on no network that leads outside freely (--network none, --internal ones or ones with a list
    // of what they allow alone, or none left)
    static func keptIn(_ c: Ctr) -> Bool { !networkOwner(c).networks.keys.contains { network($0).map(leadsOutside) ?? false } }
    // lock held: the ports to publish at a start, none where Docker publishes none; and those published: a running
    // container's are the ones it started with, whatever networks it joined or left since
    static func portsToPublish(_ c: Ctr) -> [Ctr.Port] {
        networkOwner(c).networks.keys.contains { network($0).map(publishes) ?? false } ? c.ports : []
    }
    static func published(_ c: Ctr) -> [Ctr.Port] {
        launched(c) ? (c.publishing ? c.ports : []) : portsToPublish(c)
    }
    // lock held: reach/ADDRESS for each container, the addresses of those it shares a network with
    // (sys/net.c reads it at each connect, so a network connect or disconnect is seen at once). Containers sharing an
    // address share its file. "outside" in it: one of its networks leads there
    // A file not written or not removed is an error, for a change of networks not to be taken for one applied. Rules not
    // written are taken away: their helper lets nothing through then
    static func writeReach() throws {
        var failure: Error?
        func clear(_ dir: String, but kept: Set<String>) {
            do {
                for f in try FileManager.default.contentsOfDirectory(atPath: dir) where !kept.contains(f) {
                    if unlink("\(dir)/\(f)") != 0, errno != ENOENT { failure = POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                }
            } catch { failure = error }
        }
        let d = "\(netDir)/reach"
        Store.mkdirs(d)
        let owners = containers.values.filter { !$0.ip.isEmpty && networkOwner($0) === $0 }
        var files = Set<String>()
        var members: [String: Set<String>] = [:]  // (none aside: nobody meets there)
        for c in owners { for n in c.networks.keys where n != "none" { members[n, default: []].insert(c.ip) } }
        for c in owners {
            let peers = c.networks.keys.reduce(into: Set<String>()) { $0.formUnion(members[$1] ?? []) }.subtracting([c.ip]).sorted()
            files.insert(c.ip)
            let text = Data(((keptIn(c) ? [] : ["outside"]) + peers).map { $0 + "\n" }.joined().utf8)
            if FileManager.default.contents(atPath: "\(d)/\(c.ip)") != text {
                do { try text.write(to: URL(fileURLWithPath: "\(d)/\(c.ip)"), options: .atomic) } catch { failure = error }
            }
        }
        clear(d, but: files)
        // (each container's own, one that shares another's network too: its engine has a helper of its own)
        let e = "\(dir)/egress"
        Store.mkdirs(e)
        var listed = Set<String>()
        for c in containers.values {
            guard let rules = egress(c) else { continue }
            listed.insert(c.short)
            let text = Data(rules.map { $0 + "\n" }.joined().utf8)
            if FileManager.default.contents(atPath: egressFile(c)) != text {
                do { try text.write(to: URL(fileURLWithPath: egressFile(c)), options: .atomic) } catch {
                    unlink(egressFile(c))
                    failure = error
                }
            }
        }
        clear(e, but: listed)
        if let failure { throw APIError(500, "the containers' network rules cannot be written: \(failure.localizedDescription)") }
    }
    // lock held: the hosts files of c, of whoever shares a network with it and of whoever links to it
    static func rewriteHostsAround(_ c: Ctr, reach: Bool = true) {
        let nets = Set(c.networks.keys)
        writeHosts(
            Set(
                containers.values.filter { o in o.id == c.id || !nets.isDisjoint(with: o.networks.keys) || links(o).contains { $0.id == c.id } }.map { $0.id }
            ), reach: reach)
    }
    // a container's links (--link NAME[:ALIAS]), as create resolved them: the linked container by id, so
    // a rename keeps it; network is the endpoint the link was asked on, nil for HostConfig's; host, one
    // asked in both (it goes with the endpoint, and inspect shows it in HostConfig too)
    static func links(_ c: Ctr) -> [(id: String, alias: String, network: String?, host: Bool)] {
        (c.hostConfig["DklLinks"] as? [[String: String]] ?? []).compactMap { l in
            guard let id = l["Id"], let alias = l["Alias"] else { return nil }
            return (id, alias, l["Network"], l["Host"] != nil)
        }
    }
    // lock held: NAME[:ALIAS] (or /NAME:/LINKER/ALIAS, as inspect gives it back), as Docker parses it,
    // to a container of the server
    static func resolveLink(_ l: String) throws -> (id: String, alias: String) {
        let p = l.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard p.count <= 2 else { throw APIError(400, "bad format for links: \(l)") }
        var name = p[0]
        var alias = p.count == 2 ? p[1] : p[0]
        if name.hasPrefix("/") {
            name.removeFirst()
            alias = (alias as NSString).lastPathComponent
        }
        guard !name.isEmpty, !alias.isEmpty else { throw APIError(400, "bad format for links: \(l)") }
        guard let o = container(name) else { throw APIError(400, "could not get container for \(name): No such container: \(name)") }
        return (o.id, alias)
    }
    // lock held: c's links as inspect shows them, /NAME:/LINKER/ALIAS (those to a container gone dropped)
    static func linkStrings(_ c: Ctr, network: String?) -> [String] {
        links(c).filter { $0.network == network || network == nil && $0.host }.compactMap { l in containers[l.id].map { "/\($0.name):/\(c.name)/\(l.alias)" } }
    }
}

// ---- execs
final class Exec: @unchecked Sendable {
    let id: String
    let ctr: String
    var cmd: [String]
    var env: [String]
    var user: String?, workdir: String?
    var tty: Bool, attachStdin: Bool, attachStdout: Bool, attachStderr: Bool
    var started = false
    var statePath = ""  // its monitor's (set when the exec is made)
    var ms: MonitorState? { statePath.isEmpty ? nil : MonitorState.read(statePath) }
    var running: Bool { ms.map { $0.state == "running" && $0.monitor > 0 && kill($0.monitor, 0) == 0 } ?? false }
    var exitCode: Int? { ms.flatMap { $0.state == "exited" ? $0.exitCode : nil } }
    var pid: pid_t { ms?.pid ?? 0 }
    var socket: String { API.socketPath("\(ctr.prefix(12))-\(id.prefix(12))") }
    // kept beside the container, so a later server knows it
    var record: [String: Any] {
        [
            "Id": id, "Ctr": ctr, "Cmd": cmd, "Env": env, "User": user ?? "", "WorkingDir": workdir ?? "", "Tty": tty, "AttachStdin": attachStdin,
            "AttachStdout": attachStdout, "AttachStderr": attachStderr, "Started": started, "State": statePath,
        ]
    }
    func save(_ path: String) { API.save(record, path) }
    static func load(_ path: String) -> Exec? {
        guard let r = API.load(path), let id = r["Id"] as? String, let ctr = r["Ctr"] as? String else { return nil }
        let e = Exec(id: id, ctr: ctr, body: r)
        e.started = r["Started"] as? Bool ?? false
        e.statePath = r["State"] as? String ?? ""
        return e
    }
    init(id: String, ctr: String, body: [String: Any]) {
        self.id = id
        self.ctr = ctr
        cmd = body["Cmd"] as? [String] ?? []
        env = body["Env"] as? [String] ?? []
        user = (body["User"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        workdir = (body["WorkingDir"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        tty = body["Tty"] as? Bool ?? false
        attachStdin = body["AttachStdin"] as? Bool ?? false
        attachStdout = body["AttachStdout"] as? Bool ?? false
        attachStderr = body["AttachStderr"] as? Bool ?? false
    }
}
