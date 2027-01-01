// The Docker Engine API server, in process: requests go through one end of a socket pair into the
// server's own connection loop; containers run on the stand-in engine (TestSupport.swift).
import CDockless
import Darwin
import Foundation
import Testing

@testable import DklCore

enum Wire {
    struct Response {
        var status: Int
        var headers: [String: String]
        var body: Data
        var json: [String: Any] { (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:] }
        var list: [[String: Any]] { (try? JSONSerialization.jsonObject(with: body)) as? [[String: Any]] ?? [] }
        var text: String { String(decoding: body, as: UTF8.self) }
    }

    // a connection to the server: its client end
    static func connect() -> Int32 {
        _ = TestEnv.home
        var fds: [Int32] = [0, 0]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &fds)
        _ = fcntl(fds[1], F_SETFD, FD_CLOEXEC)
        let server = Conn(fds[0])
        Thread.detachNewThread { API.serveConnection(server) }
        return fds[1]
    }
    static func send(_ fd: Int32, _ d: Data) { _ = d.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) } }
    static func readAll(_ fd: Int32) -> Data {
        var out = Data()
        var b = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = read(fd, &b, b.count)
            if n <= 0 { break }
            out += b[0..<n]
        }
        return out
    }
    static func request(_ method: String, _ path: String, body: Data = Data(), headers: [String: String] = [:]) -> Data {
        let versioned = path.hasPrefix("/v1.") ? path : "/v1.52" + path  // (a path with its own version kept)
        var h = "\(method) \(versioned) HTTP/1.1\r\nHost: d\r\nContent-Length: \(body.count)\r\n"
        for (k, v) in headers { h += "\(k): \(v)\r\n" }
        return Data((h + "\r\n").utf8) + body
    }
    static func parse(_ raw: Data) -> Response {
        guard let end = raw.range(of: Data("\r\n\r\n".utf8)) else { return Response(status: 0, headers: [:], body: raw) }
        let lines = String(decoding: raw[..<end.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
        let status = Int(lines[0].split(separator: " ")[1]) ?? 0
        var headers: [String: String] = [:]
        for l in lines.dropFirst() {
            if let c = l.firstIndex(of: ":") { headers[l[..<c].lowercased()] = l[l.index(after: c)...].trimmingCharacters(in: .whitespaces) }
        }
        var body = Data(raw[end.upperBound...])
        if headers["transfer-encoding"] == "chunked" {
            var out = Data()
            while let nl = body.range(of: Data("\r\n".utf8)), let n = Int(String(decoding: body[..<nl.lowerBound], as: UTF8.self), radix: 16), n > 0 {
                out += body[nl.upperBound..<(nl.upperBound + n)]
                body = Data(body[(nl.upperBound + n + 2)...])
            }
            body = out
        }
        return Response(status: status, headers: headers, body: body)
    }
    // one request; the client's end closes after it, so the server ends the connection
    // (stay: the client's end stays open, as a stream's does, until the server ends the response)
    static func call(_ method: String, _ path: String, _ json: Any? = nil, raw: Data? = nil, stay: Bool = false) -> Response {
        let fd = connect()
        defer { close(fd) }
        let body = raw ?? (json.map { try! JSONSerialization.data(withJSONObject: $0) } ?? Data())
        send(fd, request(method, path, body: body, headers: ["Content-Type": "application/json"]))
        if !stay { shutdown(fd, SHUT_WR) }
        return parse(readAll(fd))
    }
    // a hijacked stream: the request, then stdin, then the frames until the server ends it
    static func hijack(_ path: String, _ json: Any, stdin: String = "", upgrade: Bool = true) -> (head: String, frames: [(UInt8, String)]) {
        let fd = connect()
        defer { close(fd) }
        let body = try! JSONSerialization.data(withJSONObject: json)
        send(fd, request("POST", path, body: body, headers: upgrade ? ["Connection": "Upgrade", "Upgrade": "tcp"] : [:]))
        send(fd, Data(stdin.utf8))
        shutdown(fd, SHUT_WR)
        let raw = readAll(fd)
        guard let end = raw.range(of: Data("\r\n\r\n".utf8)) else { return ("", []) }
        return (String(decoding: raw[..<end.lowerBound], as: UTF8.self), frames(Data(raw[end.upperBound...])))
    }
    static func frames(_ d: Data) -> [(UInt8, String)] {
        let b = [UInt8](d)
        var out: [(UInt8, String)] = []
        var i = 0
        while i + 8 <= b.count {
            let n = Int(b[(i + 4)..<(i + 8)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
            out.append((b[i], String(decoding: b[(i + 8)..<min(b.count, i + 8 + n)], as: UTF8.self)))
            i += 8 + n
        }
        return out
    }
    static func text(_ fs: [(UInt8, String)], _ stream: UInt8? = nil) -> String { fs.filter { stream == nil || $0.0 == stream }.map { $0.1 }.joined() }
    static func q(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? s }
}

@Suite(.serialized) struct APIServerTests {
    init() {
        _ = TestEnv.home
        API.lock.lock()
        if API.networks.isEmpty { API.loadNetworks() }
        API.lock.unlock()
        TestEnv.image(
            "unit/base:1", files: ["hello.txt": "hi\n"],
            config: ["Env": ["PATH=/usr/bin:/bin", "FROM_IMAGE=1"], "Cmd": ["sh"], "WorkingDir": "/", "ExposedPorts": ["9000/tcp": [String: Any]()], "Labels": ["from": "image"]])
    }
    func create(_ name: String, _ body: [String: Any]) -> String {
        var b = body
        b["Image"] = b["Image"] ?? "unit/base:1"
        let r = Wire.call("POST", "/containers/create?name=\(name)", b)
        #expect(r.status == 201, "\(r.text)")
        return r.json["Id"] as? String ?? ""
    }
    func remove(_ name: String) { _ = Wire.call("DELETE", "/containers/\(name)?force=1&v=1") }

    // a container's engine takes its execs (--accept-execs), an exec's and a healthcheck's client hands its process
    // to it (--exec) with only what is the process's own; an exec in a container whose running engine takes none
    // (an older dockless's, the server since upgraded) refused: it is to be restarted
    @Test func execsAreMadeInTheContainersEngine() throws {
        _ = create("unit-execs", ["Cmd": ["true"], "User": "1:2", "HostConfig": ["Binds": ["/tmp:/data"]]])
        defer { remove("unit-execs") }
        API.lock.lock()
        defer { API.lock.unlock() }
        let c = try #require(API.container("unit-execs"))
        func args(_ e: Exec?) throws -> [String] { try API.launch(c, exec: e).args }
        func running(_ a: [String]) throws {
            try JSONEncoder().encode(MonitorSpec(args: a, env: [], cwd: "/", log: "", state: "", socket: "")).write(to: URL(fileURLWithPath: c.specPath))
        }
        #expect(try args(nil).contains("--accept-execs"))
        let exec = Exec(id: "e1", ctr: c.id, body: ["Cmd": ["sh", "-c", "id"], "User": "3:4"])
        let probe = Exec(id: "", ctr: c.id, body: ["Cmd": ["true"]])
        try running(try args(nil))
        #expect(try args(exec) == ["--workdir", "/", "--exec", "--ids", "3:3:3:4:4:4", "--groups", "4", c.rootfs, "sh", "-c", "id"])
        try running(["--path-cache", "1"])  // an engine of a dockless before execs in it
        #expect(throws: APIError.self) { try args(exec) }
        try running(["--path-cache", "1", c.rootfs, "sh", "--accept-execs"])  // (the guest's argument, not the engine's option)
        #expect(throws: APIError.self) { try args(exec) }
        #expect(try args(probe).starts(with: ["--workdir", "/", "--exec"]))  // (made with the run it is for: a new engine's)
    }

    @Test func soundSelection() throws {
        #expect(try !API.soundRequested(["Privileged": true]))
        #expect(try !API.soundRequested(["Devices": [["PathOnHost": "/dev/dri"]]]))
        #expect(try API.soundRequested(["Devices": [["PathOnHost": "/dev/snd"]]]))
        for (device, status) in [
            (["PathOnHost": "/dev/snd/controlC1"], 500),
            (["PathOnHost": "/dev/snd", "PathInContainer": "/other"], 400),
            (["PathOnHost": "/dev/snd", "CgroupPermissions": "w"], 400),
        ] {
            let response = Wire.call("POST", "/containers/create", ["Image": "unit/base:1", "HostConfig": ["Devices": [device]]])
            #expect(response.status == status)
        }
        let devices = [["PathOnHost": "/dev/snd", "PathInContainer": "/dev/snd", "CgroupPermissions": "rwm"]]
        _ = create("unit-sound", ["Cmd": ["true"], "HostConfig": ["Devices": devices]])
        defer { remove("unit-sound") }
        let hc = try #require(Wire.call("GET", "/containers/unit-sound/json").json["HostConfig"] as? NSDictionary)
        #expect(hc["Devices"] as? [[String: String]] == devices)
        API.lock.lock()
        defer { API.lock.unlock() }
        let c = try #require(API.container("unit-sound"))
        let args = try API.launch(c).args
        let option = try #require(args.firstIndex(of: "--device"))
        #expect(args[option + 1] == "/dev/snd")
        let probe = Exec(id: "", ctr: c.id, body: ["Cmd": ["true"]])
        #expect(try !API.launch(c, exec: probe).args.contains("--device"))
    }

    @Test func gpuSelection() throws {
        #expect(try API.gpuDirectory(["Privileged": true, "Devices": [["PathOnHost": "/dev/dri/card0"]]]) == nil)
        #expect(try API.gpuDirectory(["DeviceRequests": [["Count": 0, "Capabilities": [["gpu"]]], ["Count": -1, "Capabilities": [["video"]]]]]) == nil)
        // Only put stand-ins beside the test engine, never in a developer's library directory.
        guard (ProcessInfo.processInfo.environment["DOCKLESS_GPU"] ?? "").isEmpty else { return }
        let backend = "\(TestEnv.home)/libgfxstream_backend.dylib"
        let vulkan = "\(TestEnv.home)/libvulkan_kosmickrisp.dylib"
        defer {
            unlink(backend)
            unlink(vulkan)
        }
        let requests: [[String: Any]] = [["Driver": "", "Count": -1, "Capabilities": [["gpu"]]]]
        let devices = [["PathOnHost": "/dev/dri", "PathInContainer": "/dev/dri", "CgroupPermissions": "rwm"]]
        func missing(_ hc: [String: Any], _ message: String) {
            let r = Wire.call("POST", "/containers/create", ["Image": "unit/base:1", "HostConfig": hc])
            #expect(r.status == 500)
            #expect(r.json["message"] as? String == message)
        }
        missing(["DeviceRequests": requests], #"could not select device driver "" with capabilities: [[gpu]]"#)
        try Data().write(to: URL(fileURLWithPath: backend))
        missing(["Devices": devices], #"error gathering device information while adding custom device "/dev/dri": no such file or directory"#)
        try Data().write(to: URL(fileURLWithPath: vulkan))
        for selection: [String: Any] in [["Count": 2], ["DeviceIDs": ["0"]]] {
            var r = selection
            r["Driver"] = "any"
            r["Capabilities"] = [["video"], ["compute", "gpu"]]
            #expect(try API.gpuDirectory(["DeviceRequests": [r]]) == TestEnv.home)
        }
        #expect(try API.gpuDirectory(["Devices": [["PathOnHost": "/dev/dri/renderD128"]]]) == TestEnv.home)
        let hc: [String: Any] = ["DeviceRequests": requests, "Devices": devices]
        _ = create("unit-gpu", ["Cmd": ["true"], "HostConfig": hc])
        defer { remove("unit-gpu") }
        let inspected = try #require(Wire.call("GET", "/containers/unit-gpu/json").json["HostConfig"] as? NSDictionary)
        #expect(inspected["Devices"] as? [[String: String]] == devices)
        #expect(inspected["DeviceRequests"] as? NSArray == requests as NSArray)
        let failed = Wire.call("POST", "/containers/unit-gpu/start")
        #expect(failed.status == 500 && failed.json["message"] as? String == "GPU renderer failed to start")
        try Data([1]).write(to: URL(fileURLWithPath: backend))
        #expect(Wire.call("POST", "/containers/unit-gpu/start").status == 204)
    }

    // HostConfig.Ulimits as the engine's --ulimit (its execs', made in it, too; -1 unlimited); a name Docker has
    // not, or a soft limit above its hard one, refused at the start
    @Test func ulimitsGoToTheEngine() throws {
        let ul: [[String: Any]] = [["Name": "nofile", "Soft": 2048, "Hard": 8192], ["Name": "memlock", "Soft": -1, "Hard": -1]]
        _ = create("unit-ulimits", ["Cmd": ["true"], "HostConfig": ["Ulimits": ul]])
        defer { remove("unit-ulimits") }
        API.lock.lock()
        defer { API.lock.unlock() }
        let c = try #require(API.container("unit-ulimits"))
        let want = ["--ulimit", "nofile=2048:8192", "--ulimit", "memlock=-1:-1"]
        #expect(try API.launch(c).args.joined(separator: " ").contains(want.joined(separator: " ")))
        #expect(throws: APIError.self) { try API.ulimits(["Ulimits": [["Name": "files", "Soft": 1, "Hard": 1]]]) }
        #expect(throws: APIError.self) { try API.ulimits(["Ulimits": [["Name": "nofile", "Soft": 9, "Hard": 8]]]) }
        #expect(try API.ulimits(["Ulimits": [["Name": "nofile", "Soft": 8, "Hard": -1]]]) == ["--ulimit", "nofile=8:-1"])
    }

    @Test func systemEndpoints() {
        let ping = Wire.call("GET", "/_ping")
        #expect(ping.status == 200 && ping.text == "OK" && ping.headers["api-version"] == API.version)
        #expect(Wire.call("HEAD", "/_ping").body.isEmpty)
        #expect(Wire.call("GET", "/version").json["ApiVersion"] as? String == API.version)
        let info = Wire.call("GET", "/info").json
        #expect(info["OSType"] as? String == "linux" && info["SystemTime"] != nil && info["NCPU"] as? Int ?? 0 > 0)
        #expect(Wire.call("GET", "/system/df").status == 200)
        #expect(Wire.call("GET", "/no/such/thing").status == 404)
        #expect(Wire.call("GET", "/distribution/x/json").status == 404)
    }

    @Test func requestsOnOneConnection() {
        // keep-alive: two requests, the second chunked, then a malformed line ends the connection
        let fd = Wire.connect()
        defer { close(fd) }
        Wire.send(fd, Wire.request("GET", "/_ping"))
        let chunked = Data("POST /v1.52/networks/create HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".utf8)
        let body = Data(#"{"Name":"keepalive-net"}"#.utf8)
        Wire.send(fd, chunked + Data(String(body.count, radix: 16).utf8) + Data("\r\n".utf8) + body + Data("\r\n0\r\n\r\n".utf8))
        Wire.send(fd, Data("garbage\r\n\r\n".utf8))
        shutdown(fd, SHUT_WR)
        let all = String(decoding: Wire.readAll(fd), as: UTF8.self)
        #expect(all.components(separatedBy: "HTTP/1.1 ").count == 3)  // the two answers, nothing for the garbage
        #expect(all.contains("201 Created"))
        #expect(Wire.call("DELETE", "/networks/keepalive-net").status == 204)
    }

    @Test func parsesRequests() {
        var fds: [Int32] = [0, 0]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &fds)
        defer { close(fds[1]) }
        let c = Conn(fds[0])
        Wire.send(fds[1], Data("GET /v1.41/containers/json?all=1&filters=%7B%22label%22%3A%7B%22a%3Db%22%3Atrue%7D%7D&x=a+b&=skip&flag HTTP/1.1\r\nX-Thing:  v \r\n\r\n".utf8))
        let r = c.readRequest()
        #expect(r?.path == "/containers/json" && r?.flag("all") == true && r?.q("x") == "a b" && r?.headers["x-thing"] == "v")
        #expect(r?.filters["label"] == ["a=b"] && r?.q("flag") == "" && r?.int("all") == 1)
        Wire.send(fds[1], Data("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n".utf8))  // a negative chunk
        #expect(c.readRequest()?.body.isEmpty ?? true)
        Wire.send(fds[1], Data("NOPATH\r\n\r\n".utf8))
        #expect(c.readRequest() == nil)
        // frames: stream, three zero bytes, the size big-endian
        #expect([UInt8](Conn.frame(2, Data("abc".utf8))) == [2, 0, 0, 0, 0, 0, 0, 3, 97, 98, 99])
    }

    @Test func streamsDropAClientThatStopsReading() {
        var fds: [Int32] = [0, 0]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &fds)
        defer { close(fds[1]) }
        let c = Conn(fds[0])
        var sent = 0
        while c.send(Data(count: 1 << 20)) { sent += 1 }  // nobody reads: the queue fills
        #expect(sent >= 1 && sent <= 9 && c.closed)
    }

    @Test func networks() {
        let r = Wire.call("POST", "/networks/create", ["Name": "unit-net", "Labels": ["k": "v"], "Internal": true])
        #expect(r.status == 201)
        let id = r.json["Id"] as? String ?? ""
        #expect(Wire.call("POST", "/networks/create", ["Name": "unit-net"]).status == 409)
        #expect(Wire.call("POST", "/networks/create", [String: Any]()).status == 400)
        let list = Wire.call("GET", "/networks?filters=\(Wire.q(#"{"label":["k=v"]}"#))").list
        #expect(list.map { $0["Name"] as? String } == ["unit-net"])
        #expect(Wire.call("GET", "/networks?filters=\(Wire.q(#"{"name":["bridge"]}"#))").list.count == 1)
        #expect(Wire.call("GET", "/networks/\(id.prefix(8))").json["Internal"] as? Bool == true)
        #expect(Wire.call("GET", "/networks/nope").status == 404)
        #expect(Wire.call("DELETE", "/networks/bridge").status == 403)

        // a container on it, another connected later: each sees the other by name and alias
        let a = create("unit-na", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "unit-net"], "NetworkingConfig": ["EndpointsConfig": ["unit-net": ["Aliases": ["alias-a"]]]]])
        let b = create("unit-nb", ["Cmd": ["true"], "HostConfig": ["ExtraHosts": ["mac:host-gateway", "other=1.2.3.4"]]])
        #expect(Wire.call("POST", "/networks/unit-net/connect", ["Container": "unit-nb", "EndpointConfig": ["Aliases": ["alias-b"]]]).status == 200)
        let hostsB = (try? String(contentsOfFile: "\(API.netDir)/hosts.\(b.prefix(12))", encoding: .utf8)) ?? ""
        #expect(hostsB.contains("unit-na alias-a") && hostsB.contains("10.89.255.254\tmac") && hostsB.contains("1.2.3.4\tother"))
        let inspect = Wire.call("GET", "/networks/unit-net").json
        #expect((inspect["Containers"] as? [String: Any])?.keys.sorted() == [a, b].sorted())
        #expect(Wire.call("DELETE", "/networks/unit-net").status == 403)  // in use
        #expect(Wire.call("POST", "/networks/unit-net/disconnect", ["Container": "unit-nb"]).status == 200)
        #expect(!((try? String(contentsOfFile: "\(API.netDir)/hosts.\(b.prefix(12))", encoding: .utf8)) ?? "").contains("alias-a"))
        remove("unit-na")
        remove("unit-nb")
        #expect(Wire.call("POST", "/networks/prune").json["NetworksDeleted"] as? [String] == ["unit-net"])
        #expect(Wire.call("GET", "/networks/unit-net").status == 404)
    }

    // --network none and --internal: the engine told to keep the container in, and whom it reaches
    @Test func keptInNetworks() throws {
        func reach(_ id: String) throws -> [String]? {
            let ip = try #require(API.containers[id]?.ip)
            return (try? String(contentsOfFile: "\(API.netDir)/reach/\(ip)", encoding: .utf8)).map { $0.split(separator: "\n").map(String.init) }
        }
        func args(_ id: String) throws -> [String] { try API.launch(try #require(API.containers[id])).args }
        func ip(_ id: String) -> String { API.containers[id]?.ip ?? "?" }
        for (n, inside) in [("unit-in", true), ("unit-out", false)] { #expect(Wire.call("POST", "/networks/create", ["Name": n, "Internal": inside]).status == 201) }
        let ports: [String: Any] = ["80/tcp": [["HostPort": ""]]]
        let none = create("unit-k0", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "none", "PortBindings": ports]])
        let a = create("unit-k1", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "unit-in", "PortBindings": ports]])
        let b = create("unit-k2", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "unit-in"]])
        let open = create("unit-k3", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "unit-out", "PortBindings": ports]])
        let shares = create("unit-k4", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "container:unit-k1"]])
        #expect(try reach(none) == [] && reach(a) == [ip(b)] && reach(b) == [ip(a)] && reach(open) == ["outside"])
        for id in [none, a, b, shares] { #expect(try args(id).contains("--no-outbound") && !args(id).contains("-p")) }
        #expect(try !args(open).contains("--no-outbound") && args(open).contains("-p"))

        let settings = Wire.call("GET", "/containers/unit-k0/json").json["NetworkSettings"] as? [String: Any]
        #expect((settings?["Networks"] as? [String: Any])?.keys.sorted() == ["none"] && settings?["IPAddress"] as? String == "")

        // on a network that leads outside too: out, and still met on the internal one
        #expect(Wire.call("POST", "/networks/unit-out/connect", ["Container": "unit-k2"]).status == 200)
        #expect(try reach(b) == ["outside"] + [ip(a), ip(open)].sorted() && reach(open) == ["outside", ip(b)] && reach(a) == [ip(b)] && !args(b).contains("--no-outbound"))
        #expect(Wire.call("POST", "/networks/unit-out/disconnect", ["Container": "unit-k2"]).status == 200)
        #expect(try reach(b) == [ip(a)] && args(b).contains("--no-outbound"))
        // off its last network: nobody
        #expect(Wire.call("POST", "/networks/unit-in/disconnect", ["Container": "unit-k2"]).status == 200)
        #expect(try reach(b) == [] && reach(a) == [])

        // none goes with no other
        #expect(Wire.call("POST", "/networks/unit-out/connect", ["Container": "unit-k0"]).status == 403)
        #expect(Wire.call("POST", "/networks/none/connect", ["Container": "unit-k1"]).status == 403)
        let both: [String: Any] = ["Image": "unit/base:1", "HostConfig": ["NetworkMode": "none"], "NetworkingConfig": ["EndpointsConfig": ["unit-in": [String: Any]()]]]
        #expect(Wire.call("POST", "/containers/create?name=unit-k5", both).status == 400)

        // a record of an older dockless, which had it on the bridge; one put there since by its user stays
        let record: [String: Any] = ["Id": "old", "Name": "old", "HostConfig": ["NetworkMode": "none"], "Networks": ["bridge": [String: Any]()]]
        #expect(Ctr.from(record)?.networks.keys.sorted() == ["none"])
        #expect(Ctr.from(record.merging(["NoneKept": true]) { $1 })?.networks.keys.sorted() == ["bridge"])

        // (by its id too)
        let noneID = Wire.call("GET", "/networks/none").json["Id"] as? String ?? ""
        for (mode, other) in [(noneID, "unit-in"), ("unit-in", String(noneID.prefix(12)))] {
            let byID: [String: Any] = ["Image": "unit/base:1", "HostConfig": ["NetworkMode": mode], "NetworkingConfig": ["EndpointsConfig": [other: [String: Any]()]]]
            #expect(Wire.call("POST", "/containers/create?name=unit-k5", byID).status == 400)
        }

        let gone = ip(none)
        for n in ["unit-k4", "unit-k0", "unit-k1", "unit-k2", "unit-k3"] { remove(n) }
        #expect(!FileManager.default.fileExists(atPath: "\(API.netDir)/reach/\(gone)"))
        for n in ["unit-in", "unit-out"] { #expect(Wire.call("DELETE", "/networks/\(n)").status == 204) }
    }

    // -o dockless.egress.allow: the list as the engine's helper reads it, what is wrong with one said
    @Test func egressLists() throws {
        let made = try Egress.rules("Example.com, *.npmjs.org:443\nhost.docker.internal:* 10.0.0.0/8:22,192.168.1.9 *:0443, dotted.example.")
        #expect(made == ["example.com web", "*.npmjs.org 443", "host.docker.internal *", "10.0.0.0/8 22", "192.168.1.9 web", "* 443", "dotted.example web"])
        #expect(try Egress.rules("") == [])
        for bad in [
            "https://example.com", "example.com:0", "example.com:65536", "example.com:http", "a.*.com", "*example.com", "::1", "[::1]:80", "1.2.3", "10.0.0.0/33", "example.com/8",
            "a..b",
            "日本.jp", ":80", ".", "a b:c",
        ] { #expect(throws: APIError.self, "\(bad)") { try Egress.rules(bad) } }

        #expect(Wire.call("POST", "/networks/create", ["Name": "unit-eb", "Options": ["dockless.egress.allow": "http://x"]]).status == 400)
        #expect(Wire.call("POST", "/networks/create", ["Name": "unit-eb", "Options": ["dockless.egress.alow": "x"]]).status == 400)
        #expect(Wire.call("POST", "/networks/create", ["Name": "unit-e1", "Options": ["dockless.egress.allow": "b.test,a.test:22", "com.docker.network.x": "y"]]).status == 201)
        #expect(Wire.call("POST", "/networks/create", ["Name": "unit-e2", "Internal": true, "Options": ["dockless.egress.allow": "c.test"]]).status == 201)
        let ports: [String: Any] = ["80/tcp": [["HostPort": ""]]]
        let a = create("unit-ea", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "unit-e1", "PortBindings": ports]])
        let s = create("unit-es", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "container:unit-ea"]])
        let i = create("unit-ei", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "unit-e2", "PortBindings": ports]])
        func rules(_ id: String) -> String? { try? String(contentsOfFile: "\(API.dir)/egress/\(id.prefix(12))", encoding: .utf8) }
        func args(_ id: String) throws -> [String] { try API.launch(try #require(API.containers[id])).args }
        #expect(rules(a) == "a.test 22\nb.test web\n" && rules(s) == rules(a) && rules(i) == "c.test web\n")
        for id in [a, s, i] { #expect(try args(id).contains("--no-outbound") && args(id).contains("--egress")) }
        #expect(try args(a).contains("-p") && !args(i).contains("-p"))
        // a network's list changed: its containers' at once, and kept
        func change(_ net: String, _ body: [String: Any]) -> Wire.Response { Wire.call("POST", "/networks/\(net)/egress", body) }
        #expect(change("unit-e2", ["Allow": ["d.test:*", "c.test"]]).json["Allow"] as? [String] == ["c.test", "d.test:*"])
        #expect(rules(i) == "c.test web\nd.test *\n")
        #expect(change("unit-e2", ["Remove": ["e.test"]]).status == 404 && change("unit-e2", ["Allow": ["http://x"]]).status == 400)
        #expect(change("unit-e2", ["Remove": ["d.test:*"]]).status == 200 && rules(i) == "c.test web\n")
        #expect(change("unit-e2", [:]).json["Allow"] as? [String] == ["c.test"])
        // only asked for: nothing written, however the list is spelled
        #expect(Wire.call("POST", "/networks/create", ["Name": "unit-e3", "Options": ["dockless.egress.allow": "C.test, *.d.test"]]).status == 201)
        #expect(change("unit-e3", [:]).json["Allow"] as? [String] == ["c.test", "*.d.test"])
        #expect((Wire.call("GET", "/networks/unit-e3").json["Options"] as? [String: String])?["dockless.egress.allow"] == "C.test, *.d.test")
        #expect(Wire.call("DELETE", "/networks/unit-e3").status == 204)
        #expect((Wire.call("GET", "/networks/unit-e2").json["Options"] as? [String: String])?["dockless.egress.allow"] == "c.test")
        // the rules not written: said, and the list as it was
        chmod("\(API.dir)/egress", 0o555)
        #expect(change("unit-e2", ["Remove": ["c.test"]]).status == 500 && change("unit-e2", [:]).json["Allow"] as? [String] == ["c.test"])
        #expect(Wire.call("POST", "/networks/unit-e1/connect", ["Container": "unit-ei"]).status == 500 && API.containers[i]?.networks["unit-e1"] == nil)
        // nor taken away, as the container leaves its last network with a list
        #expect(Wire.call("POST", "/networks/unit-e2/disconnect", ["Container": "unit-ei"]).status == 500 && API.containers[i]?.networks["unit-e2"] != nil)
        chmod("\(API.dir)/egress", 0o755)
        #expect(rules(i) == "c.test web\n")
        #expect(change("bridge", [:]).status == 409 && change("unit-nope", [:]).status == 404)
        #expect(Egress.shown("0.500\tconnected\ta.test\t443") == "1970-01-01T00:00:00.500Z  connected  a.test:443")
        #expect(Egress.shown("0\trefused\ta.test\t-")?.hasSuffix("  refused  a.test (lookup)") == true && Egress.shown("0\tref") == nil)

        // both lists together; none on a network that leads out freely
        #expect(Wire.call("POST", "/networks/unit-e2/connect", ["Container": "unit-ea"]).status == 200)
        #expect(rules(a) == "a.test 22\nb.test web\nc.test web\n")
        #expect(Wire.call("POST", "/networks/bridge/connect", ["Container": "unit-ea"]).status == 200)
        #expect(try rules(a) == nil && !args(a).contains("--no-outbound") && !args(a).contains("--egress"))
        for n in ["unit-es", "unit-ea", "unit-ei"] { remove(n) }
        #expect(rules(i) == nil)
        for n in ["unit-e1", "unit-e2"] { #expect(Wire.call("DELETE", "/networks/\(n)").status == 204) }
    }

    // --network container:NAME follows that container, not its name; and containers sharing an address, each
    // started its own way
    @Test func sharedNetworks() throws {
        for (n, list) in [("unit-s1", "a.test"), ("unit-s2", "b.test")] {
            #expect(Wire.call("POST", "/networks/create", ["Name": n, "Options": ["dockless.egress.allow": list]]).status == 201)
        }
        func made(_ name: String, _ mode: String) -> String { create(name, ["Cmd": ["true"], "HostConfig": ["NetworkMode": mode]]) }
        func rules(_ id: String) -> String? { try? String(contentsOfFile: "\(API.dir)/egress/\(id.prefix(12))", encoding: .utf8) }
        func reach(_ id: String) throws -> String? {
            let ip = try #require(API.containers[id]?.ip)
            return try? String(contentsOfFile: "\(API.netDir)/reach/\(ip)", encoding: .utf8)
        }
        let owner = made("unit-so", "unit-s1")
        let sidecar = made("unit-sc", "container:unit-so")
        let nested = made("unit-sn", "container:unit-sc")
        #expect(rules(owner) == "a.test web\n" && rules(sidecar) == rules(owner) && rules(nested) == rules(owner))
        let shown = Wire.call("GET", "/containers/unit-sc/json").json["HostConfig"] as? [String: Any]
        #expect(shown?[API.ownerKey] == nil)

        // its networks are the owner's: none of its own; and the endpoints it has stay as the owner joins another
        for what in ["connect", "disconnect"] { #expect(Wire.call("POST", "/networks/unit-s1/\(what)", ["Container": "unit-sc"]).status == 403) }
        let endpoint = API.containers[sidecar]?.networks["unit-s1"]?.endpoint
        #expect(Wire.call("POST", "/networks/unit-s2/connect", ["Container": "unit-so"]).status == 200)
        #expect(endpoint != nil && API.containers[sidecar]?.networks["unit-s1"]?.endpoint == endpoint && API.containers[sidecar]?.networks["unit-s2"] != nil)
        #expect(Wire.call("POST", "/networks/unit-s2/disconnect", ["Container": "unit-so"]).status == 200)

        // the owner renamed, and its name another's
        #expect(Wire.call("POST", "/containers/unit-so/rename?name=unit-so2").status == 204)
        let other = made("unit-so", "unit-s2")
        #expect(rules(other) == "b.test web\n" && rules(sidecar) == "a.test web\n")
        // nor is an owner a client's to name
        let forged = create("unit-sf", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "unit-s2", API.ownerKey: owner]])
        #expect(try API.networkOwner(#require(API.containers[forged])).id == forged && rules(forged) == "b.test web\n")
        remove("unit-sf")

        // on an ordinary network too: the way out for each, by the helper for the one that started with a list
        #expect(Wire.call("POST", "/networks/bridge/connect", ["Container": "unit-so2"]).status == 200)
        #expect(try reach(owner)?.hasPrefix("outside\n") == true)
        for id in [owner, sidecar] {
            do {
                API.lock.lock()
                defer { API.lock.unlock() }
                let c = try #require(API.containers[id])
                (c.helped, c.starting) = (true, true)
                try API.writeReach()
                #expect(try reach(owner)?.hasPrefix("outside\n") == true && rules(id)?.contains("* *\n") == true)
                (c.helped, c.starting) = (false, false)
                try API.writeReach()
            }
        }

        // the owner gone: those left go by its last networks, not the ones they were made with
        #expect(Wire.call("POST", "/networks/unit-s1/disconnect", ["Container": "unit-so2"]).status == 200)
        #expect(Wire.call("POST", "/networks/bridge/disconnect", ["Container": "unit-so2"]).status == 200)
        func record(_ id: String) throws -> [String: Any] {
            try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: "\(API.dir)/containers/\(id).json"))) as? [String: Any])
        }
        for id in [sidecar, nested] { #expect(try (record(id)["Networks"] as? [String: Any])?.isEmpty == true) }  // (kept at once)
        remove("unit-so2")
        let heir = try API.networkOwner(#require(API.containers[sidecar]))
        #expect(try rules(sidecar) == nil && reach(sidecar) == "" && API.networkOwner(#require(API.containers[nested])) === heir)
        #expect(heir.id == min(sidecar, nested))
        // and one made with those left, by the same; its networks go on as it is removed in turn
        let late = made("unit-sl", "container:" + (heir.id == sidecar ? "unit-sn" : "unit-sc"))
        #expect(try API.networkOwner(#require(API.containers[late])) === heir)
        #expect(Wire.call("POST", "/networks/unit-s2/connect", ["Container": heir.id]).status == 200)
        remove(heir.name)
        let two = [late, sidecar, nested].filter { $0 != heir.id }
        for id in two { #expect(try rules(id) == "b.test web\n" && (record(id)["HostConfig"] as? [String: Any])?[API.ownerKey] as? String == two.min()) }

        // read again by a server: an owner gone meanwhile (AutoRemove) is followed by one of those left
        do {
            API.lock.lock()
            defer { API.lock.unlock() }
            let second = try #require(two.max().flatMap { API.containers[$0] })
            second.hostConfig[API.ownerKey] = "gone"
            second.save()
            API.loadContainers()
            #expect(try (record(second.id)["HostConfig"] as? [String: Any])?[API.ownerKey] as? String == second.id)
        }
        for id in two { remove(id) }
        remove("unit-so")
        for n in ["unit-s1", "unit-s2"] { #expect(Wire.call("DELETE", "/networks/\(n)").status == 204) }
    }

    @Test func mountOptions() throws {
        let mounts: [[String: Any]] = [
            ["Type": "bind", "Source": "~/files", "Target": "/files", "ReadOnly": true],
            ["Type": "tmpfs", "Target": "/scratch", "ReadOnly": true],
            ["Type": "volume", "Source": "unit-data", "Target": "/data"],
            ["Type": "volume", "Source": "unused"],
        ]
        let hc: [String: Any] = [
            "Binds": ["~/src:/src:shared,rro", "./dir:/dir:ro,cached", "unit-cache:/cache:cached,ro"],
            "Mounts": mounts, "Tmpfs": ["/ram": "size=8m,ro"],
        ]
        _ = create("unit-options", ["Cmd": ["true"], "HostConfig": hc])
        defer {
            remove("unit-options")
            for name in ["unit-data", "unit-cache"] { #expect(Wire.call("DELETE", "/volumes/" + name).status == 204) }
        }
        do {
            API.lock.lock()
            defer { API.lock.unlock() }
            let c = try #require(API.container("unit-options"))
            let args = try API.mounts(c)
            let info = API.mountsInfo(c)
            #expect(info.count == 7 && args.count == 7)
            #expect(args.contains(NSHomeDirectory() + "/src:/src:caller"))
            #expect(args.contains(NSHomeDirectory() + "/files:/files:ro,caller"))
            #expect(args.contains("//./dir:/dir:ro,caller"))
            for dst in ["/ram", "/scratch"] { #expect(args.contains(API.tmpfsDir(c, dst) + ":" + dst + ":ro")) }
            #expect(args.contains(Store.volume("unit-cache") + ":/cache:ro"))
            for m in info {
                let dst = try #require(m["Destination"] as? String)
                let path = m["Type"] as? String == "tmpfs" ? API.tmpfsDir(c, dst) : m["Source"] as? String ?? ""
                let options = (m["RW"] as? Bool == true ? [] : ["ro"]) + (m["Type"] as? String == "bind" ? ["caller"] : [])
                let suffix = options.isEmpty ? "" : ":" + options.joined(separator: ",")
                #expect(args.contains("\(path):\(dst)\(suffix)"))
            }
            #expect(API.volumeUsers("~/src").isEmpty && API.volumeUsers("unused").isEmpty)
        }
        for name in ["unit-data", "unit-cache"] { #expect(Wire.call("DELETE", "/volumes/" + name).status == 409) }
    }

    @Test func mountParsingKeepsOrderAndErrors() throws {
        let config: [String: Any] = [
            "Binds": ["bad", "/src:/repeat:rro", "old:/repeat:cached,ro"],
            "Mounts": [
                ["Source": "named", "Target": "/repeat"],
                ["Type": "bind", "Source": "unresolved", "Target": "/invalid"],
                ["Type": "other", "Target": "/other"],
                ["Source": "ignored"],
            ],
        ]
        let c = Ctr(id: "mounts", name: "test", image: "", imageID: "", config: [:], hostConfig: config)
        let info = API.mountsInfo(c)
        #expect(info.compactMap { $0["Destination"] as? String } == ["/repeat", "/repeat", "/repeat", "/invalid", "/other"])
        #expect(info.compactMap { $0["RW"] as? Bool } == [true, false, true, true, true])
        try #require(info.count == 5)
        #expect(info[0]["Propagation"] as? String == "rprivate")
        #expect(info[1]["Mode"] as? String == "cached,ro")
        #expect(c.mounts.compactMap(\.volumeName) == ["old", "named"])
        #expect(throws: APIError.self) { try API.mounts(c) }
        let restored = try #require(Ctr.from(c.record))
        #expect(restored.mounts.compactMap(\.volumeName) == ["old", "named"])
    }

    @Test func volumes() {
        let v = Wire.call("POST", "/volumes/create", ["Name": "unit-vol", "Labels": ["k": "v"]])
        #expect(v.status == 201 && (v.json["Mountpoint"] as? String ?? "").hasSuffix("/store.noindex/v/unit-vol"))
        #expect(Wire.call("POST", "/volumes/create", ["Name": "../bad"]).status == 400)
        #expect(Wire.call("GET", "/volumes?filters=\(Wire.q(#"{"label":["k=v"]}"#))").json["Volumes"].map { ($0 as? [Any])?.count } == 1)
        #expect(Wire.call("GET", "/volumes/unit-vol").json["Name"] as? String == "unit-vol")
        #expect(Wire.call("GET", "/volumes/none-such").status == 404)
        // in use by a container (Binds), an anonymous one (Mounts without a source) named at create
        _ = create("unit-vc", ["Cmd": ["true"], "HostConfig": ["Binds": ["unit-vol:/data"], "Mounts": [["Type": "volume", "Target": "/anon"]]]])
        #expect(Wire.call("DELETE", "/volumes/unit-vol").status == 409)
        let hc = Wire.call("GET", "/containers/unit-vc/json").json["HostConfig"] as? [String: Any]
        let anon = (hc?["Mounts"] as? [[String: Any]])?.first?["Source"] as? String ?? ""
        #expect(anon.count == 64 && hc?["DklAnonymousVolumes"] == nil)  // the server's own note stays inside
        let mounts = Wire.call("GET", "/containers/unit-vc/json").json["Mounts"] as? [[String: Any]] ?? []
        #expect(Set(mounts.compactMap { $0["Destination"] as? String }) == ["/data", "/anon"])
        remove("unit-vc")
        _ = create("unit-cli-volume", ["Cmd": ["true"], "Volumes": ["/var/lib/buildkit": [:], "/data": [:]], "HostConfig": ["Binds": ["unit-vol:/data"]]])
        let cli = Wire.call("GET", "/containers/unit-cli-volume/json").json["Mounts"] as? [[String: Any]] ?? []
        #expect(cli.count == 2)
        #expect((cli.first { $0["Destination"] as? String == "/var/lib/buildkit" }?["Name"] as? String)?.count == 64)
        #expect(cli.first { $0["Destination"] as? String == "/data" }?["Name"] as? String == "unit-vol")
        remove("unit-cli-volume")
        // prune: anonymous ones only, unless all
        API.lock.lock()
        try? API.ensureVolume(anon, labels: [:], anonymous: true)
        API.lock.unlock()
        let pruned = Wire.call("POST", "/volumes/prune").json["VolumesDeleted"] as? [String] ?? []
        #expect(pruned.contains(anon) && !pruned.contains("unit-vol"))
        #expect(Wire.call("DELETE", "/volumes/unit-vol").status == 204)
    }

    @Test func images() {
        let id = TestEnv.image("unit/img:2", config: ["Labels": ["role": "test"]])
        #expect(Wire.call("GET", "/images/json").list.contains { ($0["RepoTags"] as? [String])?.contains("unit/img:2") == true })
        #expect(Wire.call("GET", "/images/json?filters=\(Wire.q(#"{"reference":["unit/img"]}"#))").list.count == 1)
        #expect(Wire.call("GET", "/images/json?filters=\(Wire.q(#"{"label":["role=test"]}"#))").list.count == 1)
        let inspect = Wire.call("GET", "/images/unit/img:2/json").json
        #expect(inspect["Id"] as? String == "sha256:\(id)" && inspect["Architecture"] as? String == "arm64")
        #expect(Wire.call("GET", "/images/sha256:\(id)/json").status == 200)
        // --platform: that platform's image under the name (none of amd64 here), a platform dockless has none of a 400
        #expect(Wire.call("GET", "/images/unit/img:2/json?platform=linux/arm64").json["Id"] as? String == "sha256:\(id)")
        #expect(Wire.call("GET", "/images/unit/img:2/json?platform=\(Wire.q(#"{"os":"linux","architecture":"amd64"}"#))").status == 404)
        #expect(Wire.call("GET", "/images/unit/img:2/json?platform=linux/s390x").status == 400)
        #expect(Wire.call("GET", "/images/\(id.prefix(10))/history").list.isEmpty)  // (no history in its config: none, as Docker's)
        #expect(inspect["Created"] as? String == "2026-01-02T03:04:05Z")
        #expect(Wire.call("GET", "/images/none:1/json").status == 404)
        #expect(Wire.call("POST", "/images/unit/img:2/tag?repo=unit/other&tag=3").status == 201)
        #expect(Wire.call("POST", "/images/unit/img:2/tag").status == 400)
        // a name of an image with two: just that name goes; then the image
        #expect(Wire.call("DELETE", "/images/unit/other:3").list.first?["Untagged"] as? String == "unit/other:3")
        #expect(Wire.call("GET", "/images/unit/img:2/json").status == 200)
        let gone = Wire.call("DELETE", "/images/unit/img:2").list
        #expect(gone.contains { $0["Deleted"] as? String == "sha256:\(id)" })
        #expect(Wire.call("DELETE", "/images/unit/img:2").status == 404)
        #expect(Wire.call("POST", "/images/create").status == 400)
        #expect(Wire.call("POST", "/images/create?fromImage=x&platform=linux/s390x").status == 400)
        #expect(Wire.call("POST", "/images/prune").status == 200)
        #expect(API.familiar("docker.io/library/redis:7") == "redis:7" && API.familiar("ghcr.io/o/r@sha256:abc") == "ghcr.io/o/r@sha256:abc")
    }

    // an image's times as Docker shows them: the config's, never the time of the question (issue #12)
    @Test func imageTimesAndHistory() throws {
        let base = TestEnv.image("unit/times-base:1")
        let diffs = (API.imageConfigJSON(base)["rootfs"] as? [String: Any])?["diff_ids"] as? [String] ?? []
        let history: [[String: Any]] = [
            ["created": "2026-03-04T05:06:07.5Z", "created_by": "COPY a / # buildkit", "comment": "buildkit.dockerfile.v0"],
            ["created": "2026-03-04T05:06:07.5Z", "created_by": "CMD [\"sh\"]", "comment": "buildkit.dockerfile.v0", "empty_layer": true],
        ]
        let cfg: [String: Any] = [
            "architecture": "arm64", "os": "linux", "created": "2026-03-04T05:06:07.5Z", "config": [String: Any](), "history": history,
            "rootfs": ["type": "layers", "diff_ids": diffs],
        ]
        let chain = Store.lower(ofImage: "\(Store.home)/i/\(base)")
        let built = try Store.registerLayers(chain: chain, config: JSONSerialization.data(withJSONObject: cfg, options: [.sortedKeys]), tag: "unit/times:1")
        defer {
            _ = Wire.call("DELETE", "/images/unit/times:1")
            _ = Wire.call("DELETE", "/images/unit/times-base:1")
        }
        let inspect = Wire.call("GET", "/images/unit/times:1/json").json
        #expect(inspect["Created"] as? String == "2026-03-04T05:06:07.5Z")
        #expect(inspect["Comment"] as? String == "buildkit.dockerfile.v0")
        let tagged = API.date((inspect["Metadata"] as? [String: Any])?["LastTagTime"] as? String ?? "")
        #expect(tagged.map { abs($0.timeIntervalSinceNow) < 600 } == true)
        let items = Wire.call("GET", "/images/unit/times:1/history").list
        #expect(items.map { $0["CreatedBy"] as? String } == ["CMD [\"sh\"]", "COPY a / # buildkit"])
        #expect(items.map { $0["Created"] as? Int } == [1_772_600_767, 1_772_600_767])
        #expect(items[0]["Id"] as? String == "sha256:\(built)" && items[0]["Tags"] as? [String] == ["unit/times:1"])
        #expect(items[1]["Id"] as? String == "<missing>" && items[1]["Tags"] is NSNull)
        #expect(items[0]["Size"] as? Int == 0 && (items[1]["Size"] as? Int ?? 0) > 0)
        #expect(Wire.call("GET", "/images/unit/times:1/history?platform=linux/arm64").list.count == 2)
        #expect(Wire.call("GET", "/images/unit/times:1/history?platform=linux/amd64").status == 404)
        // newest first; since= and before= by those times
        let list = Wire.call("GET", "/images/json").list.compactMap { $0["Id"] as? String }
        #expect((list.firstIndex(of: "sha256:\(built)") ?? .max) < (list.firstIndex(of: "sha256:\(base)") ?? -1))
        let since = Wire.call("GET", "/images/json?filters=\(Wire.q(#"{"since":["unit/times-base:1"]}"#))").list.compactMap { $0["Id"] as? String }
        #expect(since.contains("sha256:\(built)") && !since.contains("sha256:\(base)"))
        let before = Wire.call("GET", "/images/json?filters=\(Wire.q(#"{"before":["unit/times:1"]}"#))").list.compactMap { $0["Id"] as? String }
        #expect(before.contains("sha256:\(base)") && !before.contains("sha256:\(built)"))
        // within one second, by the fraction
        var later = cfg
        later["created"] = "2026-03-04T05:06:07.9Z"
        later["history"] = [[String: Any]]()
        let close = try Store.registerLayers(chain: chain, config: JSONSerialization.data(withJSONObject: later, options: [.sortedKeys]), tag: "unit/times-close:1")
        defer { _ = Wire.call("DELETE", "/images/unit/times-close:1") }
        let closer = Wire.call("GET", "/images/json?filters=\(Wire.q(#"{"since":["unit/times:1"]}"#))").list.compactMap { $0["Id"] as? String }
        #expect(closer.contains("sha256:\(close)") && !closer.contains("sha256:\(built)"))
        // a config from before 0.6 with more items with layers than layers: those over have none
        var old = cfg
        old["created"] = "2026-03-05T00:00:00Z"
        old["history"] = history + [["created_by": "RUN true # buildkit"]]
        _ = try Store.registerLayers(chain: chain, config: JSONSerialization.data(withJSONObject: old, options: [.sortedKeys]), tag: "unit/times-old:1")
        defer { _ = Wire.call("DELETE", "/images/unit/times-old:1") }
        let oldItems = Wire.call("GET", "/images/unit/times-old:1/history")
        #expect(oldItems.status == 200 && oldItems.list.first?["Size"] as? Int == 0 && oldItems.list.count == 3)
        // a config without a time: no Created, and 0 in the list, both the same each time asked
        let bare = try TestEnv.layerless("unit/times-bare:1")
        defer { _ = Wire.call("DELETE", "/images/unit/times-bare:1") }
        #expect(Wire.call("GET", "/images/unit/times-bare:1/json").json["Created"] == nil)
        let bareID = "sha256:" + (bare as NSString).lastPathComponent
        #expect(Wire.call("GET", "/images/json").list.first { $0["Id"] as? String == bareID }?["Created"] as? Int == 0)
    }

    // Size as Docker's classic store gives it (the layers' file bytes), RepoDigests from the digest a
    // pull or a push recorded (a tag carries it), and docker system df (issue #12)
    @Test func imageSizesDigestsAndDiskUsage() throws {
        let id = TestEnv.image("unit/size:1", files: ["data": String(repeating: "x", count: 5000)])
        defer {
            _ = Wire.call("DELETE", "/images/unit/size:1?force=1")
            _ = Wire.call("DELETE", "/images/unit/size2:1?force=1")
        }
        let passwd = "root:x:0:0:root:/root:/bin/sh\napp:x:1000:1000:app:/home/app:/bin/sh\n".utf8.count
        let group = "root:x:0:\napp:x:1000:\n".utf8.count
        let size = Wire.call("GET", "/images/unit/size:1/json").json["Size"] as? Int
        #expect(size == 5000 + passwd + group)
        let diff = try #require(Store.diffIDs(ofImage: "\(Store.home)/i/\(id)").first)
        #expect(API.layerSize(diff) == size)
        #expect(Wire.call("GET", "/images/unit/size:1/history").list.isEmpty)
        #expect(Wire.call("GET", "/images/unit/size:1/json").json["RepoDigests"] as? [String] == [])
        let digest = "sha256:" + String(repeating: "ab", count: 32)
        Store.setRef("unit/size:1", id, arch: "arm64", digest: digest)
        #expect(Store.refDigests(Store.refPath("unit/size:1")) == ["arm64": digest])
        #expect(Wire.call("GET", "/images/unit/size:1/json").json["RepoDigests"] as? [String] == ["unit/size@\(digest)"])
        // the reference by that digest names the image; another platform's pull keeps each its own digest
        #expect(Wire.call("GET", "/images/unit/size@\(digest)/json").json["Id"] as? String == "sha256:\(id)")
        let other = TestEnv.image("unit/size-other:1")
        defer { _ = Wire.call("DELETE", "/images/unit/size-other:1?force=1") }
        let moved = "sha256:" + String(repeating: "cd", count: 32)
        Store.setRef("unit/size:1", other, arch: "amd64", digest: moved)
        #expect(API.imageDigests()[id] == ["unit/size@\(digest)"] && API.imageDigests()[other] == ["unit/size@\(moved)"])
        #expect(Store.imageDir("unit/size@\(moved)", arch: "amd64") == "\(Store.home)/i/\(other)")
        #expect(Store.imageDir("unit/size@\(moved)", arch: "arm64") == nil)
        // a tag of a recorded digest takes its platforms and digest; removing it unnames, the images stay
        #expect(Wire.call("POST", "/images/unit/size@\(moved)/tag?repo=unit/size-moved&tag=1").status == 201)
        #expect(Store.namedImages("unit/size-moved:1").digests == ["amd64": moved])
        #expect(Wire.call("DELETE", "/images/unit/size-moved:1").status == 200)
        let untagged = Wire.call("DELETE", "/images/unit/size@\(moved)")
        #expect(untagged.status == 200 && untagged.list.allSatisfy { $0["Deleted"] == nil })
        #expect(Store.recordedImages("unit/size@\(moved)") == nil && Store.imageDir("unit/size:1", arch: "amd64") != nil)
        Store.untag("unit/size:1", ["amd64": other])
        #expect(Wire.call("POST", "/images/unit/size:1/tag?repo=unit/size2&tag=1").status == 201)
        let listed = Wire.call("GET", "/images/json").list.first { $0["Id"] as? String == "sha256:\(id)" }
        #expect(listed?["RepoDigests"] as? [String] == ["unit/size2@\(digest)", "unit/size@\(digest)"])
        #expect(listed?["Size"] as? Int == size)
        #expect(API.repoNames(["a:1", "a@\(digest)"], digests: ["a@\(digest)", "b@\(digest)"]) == (["a:1"], ["a@\(digest)", "b@\(digest)"]))
        // a digest with its own reference (amd64, pulled by it) and a platform recorded under a tag
        // (arm64): the default is among both; removing it takes the image only it names, the tag's stays
        let byDigest = TestEnv.image("unit/size-third:1")
        Store.setRef("unit/size@\(digest)", byDigest, arch: "amd64", digest: digest)
        _ = Wire.call("DELETE", "/images/unit/size-third:1")
        #expect(Store.imageDir("unit/size@\(digest)") == "\(Store.home)/i/\(id)")
        let mixed = Wire.call("DELETE", "/images/unit/size@\(digest)").list
        #expect(mixed.contains { $0["Deleted"] as? String == "sha256:\(byDigest)" } && !mixed.contains { $0["Deleted"] as? String == "sha256:\(id)" })
        #expect(Store.imageDir("unit/size:1") == "\(Store.home)/i/\(id)")

        // df: the legacy form up to 1.52 without verbose, the usage form from 1.52 (its items with verbose)
        let v = Wire.call("POST", "/volumes/create", ["Name": "unit-df"])
        #expect(v.status == 201)
        defer { _ = Wire.call("DELETE", "/volumes/unit-df") }
        _ = create("unit-dfc", ["Image": "unit/size:1", "Cmd": ["true"], "HostConfig": ["Binds": ["unit-df:/data"]]])
        defer { remove("unit-dfc") }
        let legacy = Wire.call("GET", "/v1.51/system/df").json
        #expect(legacy["ImageUsage"] == nil && (legacy["LayersSize"] as? Int ?? 0) >= size ?? 0)
        let image = (legacy["Images"] as? [[String: Any]])?.first { $0["Id"] as? String == "sha256:\(id)" }
        #expect(image?["Containers"] as? Int == 1 && image?["Size"] as? Int == size)
        let ctr = (legacy["Containers"] as? [[String: Any]])?.first { ($0["Names"] as? [String])?.contains("/unit-dfc") == true }
        #expect(ctr?["SizeRw"] as? Int == 0 && ctr?["SizeRootFs"] as? Int == size)
        #expect((ctr?["Mounts"] as? [[String: Any]])?.first?["Driver"] as? String == "local")
        let vol = (legacy["Volumes"] as? [[String: Any]])?.first { $0["Name"] as? String == "unit-df" }
        #expect((vol?["UsageData"] as? [String: Any])?["RefCount"] as? Int == 1)
        #expect(legacy["BuildCache"] is [Any])
        #expect(Wire.call("GET", "/v1.51/system/df?verbose=1").json["Images"] is [Any])  // (before 1.52 the legacy form, verbose or not)
        let both = Wire.call("GET", "/v1.52/system/df").json
        #expect(both["Images"] != nil && (both["ImageUsage"] as? [String: Any])?["Items"] == nil)
        let usage = Wire.call("GET", "/v1.52/system/df?verbose=1").json
        #expect(usage["Images"] == nil && usage["LayersSize"] == nil)
        let images = try #require(usage["ImageUsage"] as? [String: Any])
        #expect((images["TotalCount"] as? Int ?? 0) >= 1 && (images["ActiveCount"] as? Int ?? 0) >= 1)
        #expect((images["Items"] as? [[String: Any]])?.contains { $0["Id"] as? String == "sha256:\(id)" } == true)
        let volumes = try #require(usage["VolumeUsage"] as? [String: Any])
        #expect((volumes["Items"] as? [[String: Any]])?.contains { $0["Name"] as? String == "unit-df" } == true)
        #expect(usage["ContainerUsage"] != nil && usage["BuildCacheUsage"] != nil)
        let only = Wire.call("GET", "/v1.52/system/df?type=volume").json
        #expect(only["VolumeUsage"] != nil && only["ImageUsage"] == nil && only["ContainerUsage"] == nil && only["Images"] == nil)
    }

    // limits the engine does not hold a container to: a warning naming those asked for, at a create and an update
    @Test func limitsNotEnforcedAreWarnedOf() {
        defer { remove("unit-limits") }
        let none: [String: Any] = ["Memory": 0, "MemorySwap": -1, "PidsLimit": -1, "CpusetCpus": "", "NanoCpus": 0]
        let some: [String: Any] = ["Memory": 536_870_912, "MemorySwap": -1, "NanoCpus": 1_500_000_000, "CpusetCpus": "0-1", "PidsLimit": 100]
        let said = ["dockless does not enforce resource limits; ignored: --cpuset-cpus, --pids-limit"]
        for (limits, want) in [(none, []), (some, said)] {
            let r = Wire.call("POST", "/containers/create?name=unit-limits", ["Image": "unit/base:1", "HostConfig": limits])
            #expect(r.status == 201 && r.json["Warnings"] as? [String] == want, "\(r.text)")
            #expect(Wire.call("POST", "/containers/unit-limits/update", limits).json["Warnings"] as? [String] == want)
            remove("unit-limits")
        }
    }

    // Bad limit inputs (too small, negative, bool/string/fraction types, conflicting modes, quota under
    // 1000µs, bad period) reject create and update, and a rejected update leaves stored limits untouched.
    @Test func resourceLimitInputsAreValidatedTransactionally() throws {
        defer { remove("unit-lim") }
        let good: [String: Any] = ["Memory": 6_291_456, "NanoCpus": 1_000_000_000]
        #expect(Wire.call("POST", "/containers/create?name=unit-lim", ["Image": "unit/base:1", "HostConfig": good]).status == 201)
        let bad: [[String: Any]] = [
            ["Memory": 1_048_576], ["Memory": -1], ["Memory": true], ["Memory": "much"],  // <6MiB, negative, bool, string
            ["NanoCpus": 1.5], ["NanoCpus": 1_000_000_000, "CpuQuota": 50_000],  // fraction, conflicting modes
            ["CpuQuota": 999], ["CpuPeriod": -1], ["CpuPeriod": 999],
        ]
        for b in bad {
            #expect(Wire.call("POST", "/containers/create", ["Image": "unit/base:1", "HostConfig": b]).status == 400, "\(b)")
            #expect(Wire.call("POST", "/containers/unit-lim/update", b).status == 400, "\(b)")
        }
        func host() -> [String: Any] { Wire.call("GET", "/containers/unit-lim/json").json["HostConfig"] as? [String: Any] ?? [:] }
        let kept = try ResourceLimits.parse(host())
        #expect(kept.memory == 6_291_456 && kept.quota == 100_000 && kept.period == 100_000)  // transactional
        // partial update: memory changes; a zero NanoCpus is a placeholder meaning "leave the CPU limit be"
        #expect(Wire.call("POST", "/containers/unit-lim/update", ["Memory": 8_388_608, "NanoCpus": 0]).status == 200)
        let after = try ResourceLimits.parse(host())
        #expect(after.memory == 8_388_608 && after.quota == 100_000)
    }

    // Mode switches: a quota set over a NanoCpus replaces it (even -1, which means unlimited); a period-only
    // change against a live NanoCpus is refused so it cannot silently drop the CPU limit.
    @Test func resourceLimitModesSwitchWithoutSilentClearing() throws {
        defer { remove("unit-swap") }
        #expect(Wire.call("POST", "/containers/create?name=unit-swap", ["Image": "unit/base:1", "HostConfig": ["NanoCpus": 500_000_000]]).status == 201)
        #expect(Wire.call("POST", "/containers/unit-swap/update", ["CpuPeriod": 150_000]).status == 400)  // would orphan NanoCpus
        #expect(Wire.call("POST", "/containers/unit-swap/update", ["CpuQuota": 50_000]).status == 200)
        func host() -> [String: Any] { Wire.call("GET", "/containers/unit-swap/json").json["HostConfig"] as? [String: Any] ?? [:] }
        #expect(host()["NanoCpus"] as? Int == 0)  // cleared by the switch
        var l = try ResourceLimits.parse(host())
        #expect(l.quota == 50_000 && l.period == 100_000)  // period absent from HostConfig: default asserted here
        #expect(Wire.call("POST", "/containers/unit-swap/update", ["CpuQuota": -1]).status == 200)  // unlimited
        l = try ResourceLimits.parse(host())
        #expect(l.quota == 0 && l.period == 100_000)
    }

    @Test func createMergesTheImageAndChecksTheRequest() {
        #expect(Wire.call("POST", "/containers/create", ["Image": "missing:1"]).status == 404)
        #expect(Wire.call("POST", "/containers/create", [String: Any]()).status == 400)
        #expect(Wire.call("POST", "/containers/create?name=-bad", ["Image": "unit/base:1"]).status == 400)
        let id = create(
            "unit-merge",
            [
                "Env": ["FROM_IMAGE=2", "MINE=1"], "Labels": ["mine": "yes"], "Entrypoint": ["/bin/echo"], "Healthcheck": ["Test": ["NONE"]],
                "HostConfig": ["PortBindings": ["9000/tcp": [["HostPort": "19999"]]], "PublishAllPorts": true, "NetworkMode": "default"],
            ])
        #expect(Wire.call("POST", "/containers/create?name=unit-merge", ["Image": "unit/base:1"]).status == 409)
        let j = Wire.call("GET", "/containers/\(id.prefix(6))/json").json
        let cfg = j["Config"] as? [String: Any] ?? [:]
        #expect(cfg["Env"] as? [String] == ["PATH=/usr/bin:/bin", "FROM_IMAGE=2", "MINE=1"])
        #expect(cfg["Cmd"] as? [String] == [] && cfg["Entrypoint"] as? [String] == ["/bin/echo"])  // an entrypoint given drops the image's command
        #expect(cfg["Labels"] as? [String: String] == ["from": "image", "mine": "yes"] && cfg["Hostname"] as? String == String(id.prefix(12)))
        let ports = (j["NetworkSettings"] as? [String: Any])?["Ports"] as? [String: Any]
        #expect((ports?["9000/tcp"] as? [[String: String]])?.first?["HostPort"] == "19999")
        #expect((j["State"] as? [String: Any])?["Status"] as? String == "created" && j["Name"] as? String == "/unit-merge")
        let listed = Wire.call("GET", "/containers/json?all=1&filters=\(Wire.q(#"{"name":["unit-merge"]}"#))").list
        #expect(listed.first?["Status"] as? String == "Created" && (listed.first?["Ports"] as? [[String: Any]])?.first?["PublicPort"] as? Int == 19999)
        #expect(Wire.call("GET", "/containers/json").list.allSatisfy { ($0["Names"] as? [String]) != ["/unit-merge"] })  // not running
        for f in [#"{"label":["mine=yes"]}"#, #"{"id":["\#(id.prefix(5))"]}"#, #"{"status":["created"]}"#, #"{"ancestor":["unit/base:1"]}"#, #"{"network":["bridge"]}"#] {
            #expect(Wire.call("GET", "/containers/json?all=1&filters=\(Wire.q(f))").list.contains { $0["Id"] as? String == id }, "\(f)")
        }
        #expect(Wire.call("POST", "/containers/unit-merge/rename?name=unit-merged").status == 204)
        #expect(Wire.call("POST", "/containers/unit-merged/rename?name=!").status == 400)
        #expect(Wire.call("POST", "/containers/unit-merged/update", [String: Any]()).status == 200)
        #expect(Wire.call("GET", "/containers/unit-merged/top").status == 409)
        #expect(Wire.call("POST", "/containers/unit-merged/kill").status == 409)
        #expect(Wire.call("POST", "/containers/unit-merged/exec", ["Cmd": ["true"]]).status == 409)
        #expect(Wire.call("POST", "/containers/unit-merged/pause").status == 409)  // not running
        #expect(Wire.call("GET", "/containers/unit-merged/stats").json["name"] as? String == "/unit-merged")
        #expect(Wire.call("POST", "/containers/unit-merged/stop").status == 304)
        // sharing another's address
        let shared = create("unit-share", ["Cmd": ["true"], "HostConfig": ["NetworkMode": "container:unit-merged"]])
        API.lock.lock()
        #expect(API.containers[shared]?.ip == API.containers[id]?.ip)
        API.lock.unlock()
        #expect(Wire.call("POST", "/containers/create", ["Image": "unit/base:1", "HostConfig": ["NetworkMode": "nonet"]]).status == 404)
        remove("unit-share")
        remove("unit-merged")
        #expect(Wire.call("GET", "/containers/unit-merged/json").status == 404)
        #expect(Wire.call("DELETE", "/containers/unit-merged").status == 404)
    }

    @Test func unrelatedProcessSurvivesExit() throws {
        let dir = TestEnv.dir("unrelated")
        let path = dir + "/dockless"
        try FileManager.default.copyItem(atPath: "/bin/sleep", toPath: path)
        // macOS kills a copy of its own binary soon after the launch (a launch constraint) unless it is signed anew
        let sign = Process()
        sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["-f", "-s", "-", path]
        sign.standardError = FileHandle.nullDevice
        try sign.run()
        sign.waitUntilExit()
        try #require(sign.terminationStatus == 0)
        let argv = [strdup(dir), strdup("30"), nil]
        defer { argv.forEach { free($0) } }
        var pid: pid_t = 0
        try #require(posix_spawn(&pid, path, nil, nil, argv, environ) == 0)
        defer {
            kill(pid, SIGKILL)
            waitpid(pid, nil, 0)
        }
        var spec = MonitorSpec(args: [dir, "/usr/bin/true"], env: [], cwd: dir, log: dir + "/log", state: dir + "/state", socket: API.socketPath(UUID().uuidString))
        spec.rootfs = dir
        #expect(Monitor(spec).run() == 0)
        var status: Int32 = 0
        #expect(waitpid(pid, &status, WNOHANG) == 0, "wait status \(status)")
    }

    @Test func logResumesAtAnIncompleteRecord() throws {
        let path = TestEnv.dir("logs") + "/log"
        API.appendLog(path, 1, Data("out".utf8))
        API.appendLog(path, 2, Data("err".utf8))
        let url = URL(fileURLWithPath: path)
        let data = try Data(contentsOf: url)
        try data.dropLast().write(to: url)
        var streams: [UInt8] = []
        let offset = API.eachLogRecord(path) { stream, _, _ in
            streams.append(stream)
            return true
        }
        #expect(streams == [1])
        try data.write(to: url)
        let end = API.eachLogRecord(path, from: offset) { stream, _, bytes in
            streams.append(stream)
            #expect(bytes == Data("err".utf8))
            return true
        }
        #expect(streams == [1, 2])
        #expect(end == UInt64(data.count))
    }

    @Test func failedSpawnPublishesStartResult() throws {
        let dir = TestEnv.dir("failed-spawn")
        defer { Store.rmrf(dir) }
        var spec = MonitorSpec(
            args: [".", "true"], env: [], cwd: "\(dir)/missing", log: "\(dir)/log", state: "\(dir)/state.json", socket: API.socketPath("unit-failed-spawn"),
            removeOnExit: [dir])
        var previous = MonitorState()
        previous.generation = 3
        previous.restartCount = 1
        try JSONEncoder().encode(previous).write(to: URL(fileURLWithPath: spec.state))
        #expect(Monitor(spec).run() == 127)
        let state = try #require(MonitorState.read(spec.state))
        #expect(state.generation == 4 && state.state == "exited")
        #expect(state.startError?.contains(String(cString: strerror(ENOENT))) == true)
        spec.cwd = dir
        spec.removeOnExit = [spec.log]
        #expect(Monitor(spec).run() == 0)
        let retry = try #require(MonitorState.read(spec.state))
        #expect(retry.generation == 5 && retry.startError == nil && retry.exitCode == 0)
        #expect(!Store.exists(spec.log))
    }

    @Test func runsWaitsAndLogs() {
        _ = create(
            "unit-run",
            ["Cmd": ["sh", "-c", "echo one; echo two >&2; printf 'part'; sleep 0.05; echo ial; echo $MINE; exit 3"], "Env": ["MINE=from-env"], "Labels": ["case": "run"]])
        #expect(Wire.call("POST", "/containers/unit-run/start").status == 204)
        let w = Wire.call("POST", "/containers/unit-run/wait")
        #expect(w.json["StatusCode"] as? Int == 3)
        let logs = Wire.call("GET", "/containers/unit-run/logs?stdout=1&stderr=1")
        let fs = Wire.frames(logs.body)
        #expect(Wire.text(fs, 1) == "one\npartial\nfrom-env\n" && Wire.text(fs, 2) == "two\n")
        // tail counts whole lines, across the reads a line came in
        #expect(Wire.text(Wire.frames(Wire.call("GET", "/containers/unit-run/logs?stdout=1&tail=2").body)) == "partial\nfrom-env\n")
        #expect(Wire.text(Wire.frames(Wire.call("GET", "/containers/unit-run/logs?stderr=1&timestamps=1").body)).hasSuffix("Z two\n"))
        #expect(Wire.frames(Wire.call("GET", "/containers/unit-run/logs?stdout=1&since=9999999999").body).isEmpty)
        let j = Wire.call("GET", "/containers/unit-run/json").json["State"] as? [String: Any]
        #expect(j?["Status"] as? String == "exited" && j?["ExitCode"] as? Int == 3)
        #expect(Wire.call("GET", "/containers/json?all=1&filters=\(Wire.q(#"{"label":["case=run"]}"#))").list.first?["Status"] as? String ?? "" == "Exited (3) 1 seconds ago")
        // prune takes it, as it is not running
        #expect((Wire.call("POST", "/containers/prune?filters=\(Wire.q(#"{"label":["case=run"]}"#))").json["ContainersDeleted"] as? [String])?.count == 1)
    }

    @Test func execAttachAndStop() throws {
        _ = create("unit-svc", ["Cmd": ["sh", "-c", "trap 'echo bye; exit 0' TERM; echo up; while :; do sleep 0.05; done"], "StopSignal": "SIGTERM"])
        #expect(Wire.call("POST", "/containers/unit-svc/start").status == 204)
        #expect(Wire.call("POST", "/containers/unit-svc/start").status == 304)
        #expect(TestEnv.eventually { Wire.text(Wire.frames(Wire.call("GET", "/containers/unit-svc/logs?stdout=1").body)) == "up\n" })
        #expect(Wire.call("GET", "/containers/unit-svc/top").json["Titles"] as? [String] == ["PID", "CMD"])
        #expect(Wire.call("GET", "/containers/json").list.contains { ($0["Names"] as? [String]) == ["/unit-svc"] && ($0["Status"] as? String ?? "").hasPrefix("Up") })

        // exec: stdin in, stdout and stderr apart, the exit code; then a detached one
        let e = Wire.call(
            "POST", "/containers/unit-svc/exec",
            ["Cmd": ["sh", "-c", "cat; echo oops >&2; exit 5"], "AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Env": ["X=1"]])
        let eid = e.json["Id"] as? String ?? ""
        let out = Wire.hijack("/exec/\(eid)/start", ["Detach": false], stdin: "piped\n")
        #expect(out.head.hasPrefix("HTTP/1.1 101") && Wire.text(out.frames, 1) == "piped\n" && Wire.text(out.frames, 2) == "oops\n")
        #expect(Wire.call("GET", "/exec/\(eid)/json").json["ExitCode"] as? Int == 5)
        #expect(Wire.call("POST", "/exec/\(eid)/start", ["Detach": true]).status == 409)  // it has run
        #expect(Wire.call("POST", "/containers/unit-svc/exec", [String: Any]()).status == 400)
        let d = Wire.call("POST", "/containers/unit-svc/exec", ["Cmd": ["sh", "-c", "touch detached"]]).json["Id"] as? String ?? ""
        #expect(Wire.call("POST", "/exec/\(d)/start", ["Detach": true]).status == 200)
        #expect(TestEnv.eventually { Wire.call("GET", "/exec/\(d)/json").json["ExitCode"] as? Int == 0 })
        #expect(Wire.call("GET", "/exec/nope/json").status == 404)
        #expect(Wire.call("POST", "/exec/\(d)/resize?h=10&w=20").status == 200)

        // logs -f and attach end with the run; stop sends the stop signal, which the guest handles
        let follower = Thread.detached { Wire.call("GET", "/containers/unit-svc/logs?stdout=1&follow=1") }
        let attacher = Thread.detached { Wire.hijack("/containers/unit-svc/attach?stream=1&stdout=1&stderr=1", [String: Any](), upgrade: false) }
        usleep(300_000)
        #expect(Wire.call("POST", "/containers/unit-svc/kill?signal=SIGNOPE").status == 400)
        #expect(Wire.call("POST", "/containers/unit-svc/resize?h=30&w=100").status == 200)
        #expect(Wire.call("POST", "/containers/unit-svc/stop?t=5").status == 204)
        #expect(Wire.text(Wire.frames(follower.wait().body)) == "up\nbye\n")
        #expect(Wire.text(attacher.wait().frames) == "bye\n")
        #expect((Wire.call("GET", "/containers/unit-svc/json").json["State"] as? [String: Any])?["ExitCode"] as? Int == 0)
        // restart: stopped and started again; kill: KILL ends it at once
        #expect(Wire.call("POST", "/containers/unit-svc/restart?t=5").status == 204)
        #expect(TestEnv.eventually { Wire.call("GET", "/containers/unit-svc/logs?stdout=1").text.components(separatedBy: "up").count == 3 })
        #expect(Wire.call("POST", "/containers/unit-svc/kill").status == 204)
        #expect(Wire.call("POST", "/containers/unit-svc/wait?condition=not-running").json["StatusCode"] as? Int == 137)
        remove("unit-svc")
    }

    // any signal reaches the guest's first process (the engine's control fd); pause stops it whole
    @Test func signalsPauseAndStats() {
        _ = create("unit-sig", ["Cmd": ["sh", "-c", "trap 'echo usr1' USR1; trap 'echo winch' WINCH; while :; do echo t >> ticks; sleep 0.05; done"]])
        #expect(Wire.call("POST", "/containers/unit-sig/start").status == 204)
        usleep(200_000)
        func logs() -> String { Wire.text(Wire.frames(Wire.call("GET", "/containers/unit-sig/logs?stdout=1").body)) }
        #expect(Wire.call("POST", "/containers/unit-sig/kill?signal=SIGUSR1").status == 204)
        #expect(TestEnv.eventually { logs() == "usr1\n" })
        #expect(Wire.call("POST", "/containers/unit-sig/kill?signal=28").status == 204)  // WINCH by number
        #expect(TestEnv.eventually { logs() == "usr1\nwinch\n" })
        API.lock.lock()
        let rootfs = API.container("unit-sig")?.rootfs ?? ""
        API.lock.unlock()
        func ticks() -> Int { ((try? String(contentsOfFile: "\(rootfs)/ticks", encoding: .utf8)) ?? "").count }
        let early = Wire.call("POST", "/containers/unit-sig/exec", ["Cmd": ["true"]]).json["Id"] as? String ?? ""  // made before the pause
        #expect(Wire.call("POST", "/containers/unit-sig/pause").status == 204)
        #expect(Wire.call("POST", "/containers/unit-sig/pause").status == 409)
        #expect(Wire.call("POST", "/exec/\(early)/start", ["Detach": true]).status == 409)  // started during it: refused
        let paused = Wire.call("GET", "/containers/json?filters=\(Wire.q(#"{"status":["paused"]}"#))").list
        #expect(
            paused.count == 1 && Wire.call("GET", "/containers/json?filters=\(Wire.q(#"{"status":["running"]}"#))").list.allSatisfy { ($0["Names"] as? [String]) != ["/unit-sig"] })
        let j = Wire.call("GET", "/containers/unit-sig/json").json["State"] as? [String: Any]
        #expect(j?["Paused"] as? Bool == true && j?["Status"] as? String == "paused")
        #expect(Wire.call("GET", "/containers/json").list.contains { ($0["Status"] as? String ?? "").hasSuffix("(Paused)") })
        #expect(Wire.call("POST", "/containers/unit-sig/exec", ["Cmd": ["true"]]).status == 409)
        usleep(100_000)
        let frozen = ticks()
        usleep(300_000)
        #expect(ticks() == frozen)
        #expect(Wire.call("POST", "/containers/unit-sig/unpause").status == 204)
        #expect(TestEnv.eventually(3) { ticks() > frozen })
        // stats: the engine's CPU time and memory, one answer with the second before, or a stream
        let s = Wire.call("GET", "/containers/unit-sig/stats?stream=false").json
        let cpu = (s["cpu_stats"] as? [String: Any])?["cpu_usage"] as? [String: Any]
        let pre = (s["precpu_stats"] as? [String: Any])?["cpu_usage"] as? [String: Any]
        #expect((cpu?["total_usage"] as? Int ?? 0) > 0 && (cpu?["total_usage"] as? Int ?? 0) >= (pre?["total_usage"] as? Int ?? 0))
        #expect(((s["memory_stats"] as? [String: Any])?["usage"] as? Int ?? 0) > 0 && ((s["cpu_stats"] as? [String: Any])?["system_cpu_usage"] as? Int ?? 0) > 0)
        #expect(Wire.call("GET", "/containers/unit-sig/stats?stream=false&one-shot=true").json["preread"] as? String == "0001-01-01T00:00:00Z")
        // its engine's counters (sys/netcount.c's slots of 128 bytes) added up, and its disk I/O
        var slots = [UInt64](repeating: 0, count: 512)
        for (slot, base) in [(0, UInt64(1)), (31, 1000)] { for k in 0..<4 { slots[slot * 16 + k] = base * UInt64(k + 1) } }
        API.lock.lock()
        let counts = API.container("unit-sig").map(API.netCounts) ?? ""
        let engine = API.container("unit-sig")?.pid ?? 0
        API.lock.unlock()
        slots[4] = UInt64(engine)
        #expect(API.traffic("\(rootfs)/none", engine) == API.Traffic())
        #expect(FileManager.default.createFile(atPath: counts, contents: slots.withUnsafeBytes { Data($0) }))
        let n = Wire.call("GET", "/containers/unit-sig/stats?stream=false&one-shot=true").json
        let eth0 = (n["networks"] as? [String: Any])?["eth0"] as? [String: Any]
        #expect(["rx_bytes", "tx_bytes", "rx_packets", "tx_packets"].map { eth0?[$0] as? Int } == [1001, 2002, 3003, 4004])
        #expect(API.traffic(counts, engine + 1) == API.Traffic())  // (the last engine's, the next one just starting)
        let io = (n["blkio_stats"] as? [String: Any])?["io_service_bytes_recursive"] as? [[String: Any]]
        #expect(io?.map { $0["op"] as? String } == ["read", "write"] && io?.allSatisfy { ($0["value"] as? Int ?? -1) >= 0 } == true)
        let streamed = Thread.detached { Wire.call("GET", "/containers/unit-sig/stats", stay: true) }
        usleep(1_500_000)
        #expect(Wire.call("POST", "/containers/unit-sig/kill").status == 204)  // the stream ends with the container
        #expect(streamed.wait().text.split(separator: "\n").count >= 2)
        #expect(Wire.call("POST", "/containers/unit-sig/unpause").status == 409)
        remove("unit-sig")
    }

    @Test func stdinThroughAttachBeforeStart() {
        _ = create("unit-cat", ["Cmd": ["cat"], "OpenStdin": true, "StdinOnce": true, "AttachStdin": true])
        let attached = Thread.detached { Wire.hijack("/containers/unit-cat/attach?stream=1&stdin=1&stdout=1&stderr=1", [String: Any](), stdin: "typed before start\n") }
        usleep(200_000)
        #expect(Wire.call("POST", "/containers/unit-cat/start").status == 204)
        #expect(Wire.text(attached.wait().frames) == "typed before start\n")
        #expect(Wire.call("POST", "/containers/unit-cat/wait").json["StatusCode"] as? Int == 0)
        // logs=1 on a later attach replays it
        #expect(Wire.text(Wire.hijack("/containers/unit-cat/attach?logs=1&stdout=1", [String: Any]()).frames) == "typed before start\n")
        remove("unit-cat")
    }

    @Test func restartPolicyAndAutoRemove() {
        _ = create("unit-flaky", ["Cmd": ["sh", "-c", "echo run >> count; exit 1"], "HostConfig": ["RestartPolicy": ["Name": "on-failure", "MaximumRetryCount": 2]]])
        #expect(Wire.call("POST", "/containers/unit-flaky/start").status == 204)
        #expect(
            TestEnv.eventually {
                let j = Wire.call("GET", "/containers/unit-flaky/json").json
                return j["RestartCount"] as? Int == 2 && (j["State"] as? [String: Any])?["Status"] as? String == "exited"
            })
        API.lock.lock()
        let rootfs = API.container("unit-flaky")?.rootfs ?? ""
        API.lock.unlock()
        #expect(((try? String(contentsOfFile: "\(rootfs)/count", encoding: .utf8)) ?? "").split(separator: "\n").count == 3)
        remove("unit-flaky")
        _ = create("unit-rm", ["Cmd": ["true"], "HostConfig": ["AutoRemove": true]])
        let waiting = Thread.detached { Wire.call("POST", "/containers/unit-rm/wait?condition=removed") }  // first, as docker run --rm does
        usleep(100_000)
        let started = Wire.call("POST", "/containers/unit-rm/start")
        #expect(started.status == 204, "\(started.text)")
        #expect(waiting.wait().status == 200)
        #expect(TestEnv.eventually { Wire.call("GET", "/containers/unit-rm/json").status == 404 })
    }

    @Test func healthchecks() {
        let ns = 100_000_000
        _ = create(
            "unit-health",
            [
                "Cmd": ["sh", "-c", "sleep 0.3; touch ready; sleep 30"],
                "Healthcheck": ["Test": ["CMD-SHELL", "test -f ready"], "Interval": ns, "Timeout": 10 * ns, "StartInterval": ns, "Retries": 2],
            ])
        _ = create("unit-sick", ["Cmd": ["sh", "-c", "sleep 30"], "Healthcheck": ["Test": ["CMD", "false"], "Interval": ns, "StartInterval": ns, "Retries": 2]])
        #expect(Wire.call("POST", "/containers/unit-health/start").status == 204)
        #expect(Wire.call("POST", "/containers/unit-sick/start").status == 204)
        func health(_ n: String) -> String? { ((Wire.call("GET", "/containers/\(n)/json").json["State"] as? [String: Any])?["Health"] as? [String: Any])?["Status"] as? String }
        #expect(TestEnv.eventually { health("unit-health") == "healthy" })
        #expect(TestEnv.eventually { health("unit-sick") == "unhealthy" })
        #expect(Wire.call("GET", "/containers/json").list.contains { ($0["Status"] as? String ?? "").hasSuffix("(healthy)") })
        #expect(API.healthTest(["Test": ["NONE"]]) == nil && API.healthTest(["Test": ["CMD"]]) == nil && API.healthTest("x") == nil)
        remove("unit-health")
        remove("unit-sick")
        // past its timeout a failure, as Docker's, even if the probe then exits 0 (here on its SIGTERM; what it
        // left holding its output not waited for)
        _ = create(
            "unit-slow",
            [
                "Cmd": ["sh", "-c", "sleep 30"],
                "Healthcheck": ["Test": ["CMD-SHELL", "trap 'exit 0' TERM; sleep 5 & wait"], "Interval": ns, "Timeout": ns, "Retries": 1],
            ])
        #expect(Wire.call("POST", "/containers/unit-slow/start").status == 204)
        #expect(TestEnv.eventually { health("unit-slow") == "unhealthy" })
        let h = (Wire.call("GET", "/containers/unit-slow/json").json["State"] as? [String: Any])?["Health"] as? [String: Any]
        let last = (h?["Log"] as? [[String: Any]])?.last
        #expect(last?["ExitCode"] as? Int == -1 && last?["Output"] as? String == "Health check exceeded timeout (100ms)", "\(String(describing: last))")
        remove("unit-slow")
        #expect(Monitor.goDuration(30) == "30s" && Monitor.goDuration(90) == "1m30s" && Monitor.goDuration(3600) == "1h0m0s")
        #expect(Monitor.goDuration(1.5) == "1.5s" && Monitor.goDuration(0.25) == "250ms" && Monitor.goDuration(0) == "0s")
    }

    @Test func archiveCompletion() throws {
        func response(_ success: Bool, _ send: (Conn) throws -> Bool) throws -> Data {
            var fds: [Int32] = [0, 0]
            try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
            let client = fds[1]
            func startResponse() throws -> Thread.Result<Data> {
                let conn = Conn(fds[0])
                #expect(fcntl(conn.fd, F_GETFD) == FD_CLOEXEC)
                let reader = Thread.detached {
                    defer { close(client) }
                    return Wire.readAll(client)
                }
                let reusable = try send(conn)
                #expect(reusable == success)
                return reader
            }
            #expect(fcntl(client, F_SETFD, FD_CLOEXEC) == 0)
            let reader = try startResponse()  // Conn closes the writer before the wait
            try #require(reader.done.wait(timeout: .now() + 5) == .success)
            let raw = try #require(reader.value)
            #expect((raw.suffix(5) == Data("0\r\n\r\n".utf8)) == success)
            return Wire.parse(raw).body
        }
        let src = TestEnv.dir("archive")
        try "ok".write(toFile: src + "/file", atomically: true, encoding: .utf8)
        for success in [false, true] {
            let body = try response(success) { conn in
                try API.streamArchive(conn, stat: "") { fd in
                    #expect(fcntl(fd, F_GETFD) == FD_CLOEXEC)
                    Wire.send(fd, Data("part".utf8))
                    return success
                }
            }
            #expect(body == Data("part".utf8))
            let tar = Process()
            tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            tar.arguments = ["-cf", "-", "-C", src, "file"] + (success ? [] : ["missing"])
            let archive = try response(success) { try API.streamArchive($0, stat: "", process: tar) }
            #expect(!archive.isEmpty)
        }
        _ = try response(false) { $0.archiveChunks(from: -1, stat: "") }
    }

    @Test func archiveDisconnect() throws {
        var fds: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        close(fds[1])
        let conn = Conn(fds[0])
        let reusable = try API.streamArchive(conn, stat: "") { fd in
            let bytes = [UInt8](repeating: 1, count: 65536)
            while write(fd, bytes, bytes.count) > 0 {}
            return false
        }
        #expect(!reusable)
        let tar = Process()
        tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        tar.arguments = ["-cf", "-", "-C", TestEnv.dir("disconnect"), "."]
        #expect(try !API.streamArchive(conn, stat: "", process: tar))
        #expect(!tar.isRunning)
    }

    @Test func layerlessArchives() throws {
        _ = try TestEnv.layerless("unit/cp:bare")
        let id = create("unit-bare", ["Image": "unit/cp:bare", "Cmd": ["/A"]])
        defer { remove("unit-bare") }
        let dir = TestEnv.dir("bare")
        let archive = "/containers/unit-bare/archive?path=/"
        for name in ["A", "a"] {
            try name.write(toFile: "\(dir)/\(name)", atomically: true, encoding: .utf8)
            try #require(chmod("\(dir)/\(name)", 0o755) == 0)
            try #require(Store.run("/usr/bin/tar", ["--no-mac-metadata", "-cf", "\(dir).tar", "-C", dir, name]) == 0)
            let data = try Data(contentsOf: URL(fileURLWithPath: "\(dir).tar"))
            #expect(Wire.call("PUT", archive, raw: data).status == 200)
            unlink("\(dir)/\(name)")
        }
        for name in ["A", "a"] {
            let got = Wire.call("GET", archive + name)
            try got.body.write(to: URL(fileURLWithPath: "\(dir).tar"))
            #expect(Store.lines("/usr/bin/tar", ["-xOf", "\(dir).tar", name]).lines == [name])
        }
        let root = Store.storeRoot(String(id.prefix(12)))
        #expect(Store.exists(root))
        #expect(Wire.call("DELETE", "/containers/unit-bare").status == 204)
        #expect(!Store.exists(root))
    }

    @Test func partialArchive() throws {
        let id = create("unit-partial", ["Cmd": ["true"]])
        defer { remove("unit-partial") }
        let src = TestEnv.dir("partial")
        try "first".write(toFile: src + "/first", atomically: true, encoding: .utf8)
        try #require(Store.run("/usr/bin/tar", ["--no-mac-metadata", "--format=ustar", "-cf", src + ".tar", "-C", src, "first"]) == 0)
        var body = try Data(contentsOf: URL(fileURLWithPath: src + ".tar"))
        body[1024] = 1  // corrupt the header after the first file
        let root = Store.storeRoot(String(id.prefix(12)))
        let fd = dkl_test_root_open(root, 1, 1)
        defer { if fd >= 0 { close(fd) } }
        if fd >= 0 { try #require(ftruncate(fd, 4096) == 0) }
        let archive = "/containers/unit-partial/archive?path=/"
        #expect(Wire.call("PUT", archive, raw: body).status == 400)
        #expect(Wire.call("HEAD", archive + "first").status == 200)
        if fd < 0 {
            #expect(dkl_sandboxed() != 0)
            return
        }
        let page = mmap(nil, 4096, PROT_READ, MAP_SHARED, fd, 0)
        try #require(page != MAP_FAILED)
        defer { munmap(page, 4096) }
        #expect(page!.load(as: UInt32.self) == 1)
    }

    @Test func archivesInAndOut() throws {
        _ = create("unit-cp", ["Cmd": ["true"]])
        let src = TestEnv.dir("cp")
        try "copied\n".write(toFile: "\(src)/in.txt", atomically: true, encoding: .utf8)
        let tar = Store.lines("/usr/bin/tar", ["-cf", "\(src).tar", "-C", src, "in.txt"])
        #expect(tar.status == 0)
        let body = try Data(contentsOf: URL(fileURLWithPath: "\(src).tar"))
        #expect(Wire.call("PUT", "/containers/unit-cp/archive?path=/etc", raw: body).status == 200)
        #expect(Wire.call("PUT", "/containers/unit-cp/archive?path=/nowhere", raw: body).status == 404)
        #expect(Wire.call("PUT", "/containers/unit-cp/archive?path=relative", raw: body).status == 400)
        let head = Wire.call("HEAD", "/containers/unit-cp/archive?path=/etc/in.txt")
        let stat = (head.headers["x-docker-container-path-stat"]).flatMap { Data(base64Encoded: $0) }.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        #expect(stat?["name"] as? String == "in.txt" && stat?["size"] as? Int == 7)
        let got = Wire.call("GET", "/containers/unit-cp/archive?path=/etc/in.txt")
        try got.body.write(to: URL(fileURLWithPath: "\(src)/out.tar"))
        #expect(Store.lines("/usr/bin/tar", ["-xOf", "\(src)/out.tar", "in.txt"]).lines == ["copied"])
        #expect(Wire.call("GET", "/containers/unit-cp/archive?path=/no/such").status == 404)
        remove("unit-cp")
    }

    @Test func buildEndpoints() {
        #expect(Wire.call("POST", "/build").status == 404)
        #expect(Wire.call("POST", "/grpc").status == 400)
        #expect(Wire.call("POST", "/session").status == 400)
    }

    @Test func events() {
        let until = Int(Date().timeIntervalSince1970) + 2
        let since = Self.now()
        let watcher = Thread.detached { Wire.call("GET", "/events?since=\(since)&until=\(until)&filters=\(Wire.q(#"{"type":["network"],"event":["create"]}"#))", stay: true) }
        usleep(300_000)
        _ = Wire.call("POST", "/networks/create", ["Name": "unit-ev"])
        _ = Wire.call("DELETE", "/networks/unit-ev")
        let got = watcher.wait()
        let lines = got.text.split(separator: "\n").compactMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any] }
        #expect(
            lines.count == 1 && lines.first?["Action"] as? String == "create"
                && (lines.first?["Actor"] as? [String: Any]).map { ($0["Attributes"] as? [String: String])?["name"] } == "unit-ev")
        #expect(API.matches(["label": ["a=b"]], type: "container", action: "start", id: "x", attrs: ["a": "b"]))
        #expect(!API.matches(["label": ["a"]], type: "container", action: "start", id: "x", attrs: [:]))
        #expect(!API.matches(["container": ["y"]], type: "container", action: "start", id: "x", attrs: ["name": "z"]))
    }

    @Test func stateSurvivesARestartedServer() {
        let ports = ["9000/tcp": [["HostIp": "0.0.0.0", "HostPort": ""], ["HostIp": "127.0.0.1", "HostPort": "19998"], ["HostPort": ""]]]
        let id = create("unit-persist", ["Cmd": ["true"], "HostConfig": ["PortBindings": ports]])
        API.lock.lock()
        let c = API.containers[id]!
        API.containers[id] = nil
        API.loadContainers()
        let again = API.containers[id]
        API.lock.unlock()
        #expect(again?.ports.map { $0.any } == [true, false, false])  // (each its own address)
        #expect(again?.name == "unit-persist" && again?.created == c.created && again?.ports.first?.host == c.ports.first?.host && again?.ip == c.ip)
        #expect(API.linuxSignal("sigterm") == 15 && API.linuxSignal("9") == 9 && API.linuxSignal("WINCH") == 28 && API.linuxSignal("SIGRTMIN+3") == 37)
        #expect(API.linuxSignal("RTMAX-1") == 63 && API.linuxSignal("65") == nil && API.linuxSignal("RTMIN+40") == nil && API.linuxSignal("NOPE") == nil)
        #expect(API.linuxSignal("RTMIN+\(Int.max)") == nil && API.linuxSignal("RTMAX-\(Int.max)") == nil)  // no overflow
        remove("unit-persist")
    }
}

extension Thread {
    // a value computed on a thread of its own, waited for
    final class Result<T>: @unchecked Sendable {
        var value: T?
        let done = DispatchSemaphore(value: 0)
        func wait() -> T {
            done.wait()
            return value!
        }
    }
    static func detached<T>(_ f: @escaping @Sendable () -> T) -> Result<T> {
        let r = Result<T>()
        Thread.detachNewThread {
            r.value = f()
            r.done.signal()
        }
        return r
    }
}

@Suite struct ServiceTests {
    // launchd is given the path dockless was run by, not the versioned one Homebrew's symlink points into
    @Test func recordsTheInvokedPath() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("svc-\(getpid())").path
        defer { try? fm.removeItem(atPath: dir) }
        try fm.createDirectory(atPath: "\(dir)/Caskroom/1.0", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: "\(dir)/bin", withIntermediateDirectories: true)
        fm.createFile(atPath: "\(dir)/Caskroom/1.0/dockless", contents: Data())
        try fm.createSymbolicLink(atPath: "\(dir)/bin/dockless", withDestinationPath: "\(dir)/Caskroom/1.0/dockless")
        let real = try #require(
            realpath("\(dir)/Caskroom/1.0/dockless", nil).map { p in
                defer { free(p) }
                return String(cString: p)
            })
        #expect(Service.invokedPath(arg0: "dockless", path: "/nonexistent:\(dir)/bin", real: real) == "\(dir)/bin/dockless")
        #expect(Service.invokedPath(arg0: "\(dir)/bin/dockless", path: "", real: real) == "\(dir)/bin/dockless")
        #expect(Service.invokedPath(arg0: "dockless", path: "bin", real: real, cwd: dir) == "\(dir)/bin/dockless")
        #expect(Service.invokedPath(arg0: "bin/dockless", path: "", real: real, cwd: dir) == "\(dir)/bin/dockless")
        #expect(Service.invokedPath(arg0: "dockless", path: "/nonexistent", real: real) == real)
        #expect(Service.invokedPath(arg0: "/usr/bin/true", path: "", real: real) == real)
    }
}
