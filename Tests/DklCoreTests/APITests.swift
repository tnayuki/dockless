// The Docker Engine API server, in process: requests go through one end of a socket pair into the
// server's own connection loop; containers run on the stand-in engine (TestSupport.swift).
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
        var h = "\(method) /v1.52\(path) HTTP/1.1\r\nHost: d\r\nContent-Length: \(body.count)\r\n"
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

    // a container's engine makes its pid namespace, an exec and a healthcheck join it: not the namespace of
    // a container whose running engine did not make one (started by a dockless before it, the server since upgraded)
    @Test func execsJoinThePidNamespaceTheirContainerMade() throws {
        _ = create("unit-pidns", ["Cmd": ["true"]])
        defer { remove("unit-pidns") }
        API.lock.lock()
        defer { API.lock.unlock() }
        let c = try #require(API.container("unit-pidns"))
        func args(_ e: Exec?) throws -> [String] { try API.launch(c, exec: e).args }
        func running(_ a: [String]) throws {
            try JSONEncoder().encode(MonitorSpec(args: a, env: [], cwd: "/", log: "", state: "", socket: "")).write(to: URL(fileURLWithPath: c.specPath))
        }
        #expect(try args(nil).contains("--shared-pids"))
        let exec = Exec(id: "e1", ctr: c.id, body: ["Cmd": ["true"]])
        let probe = Exec(id: "", ctr: c.id, body: ["Cmd": ["true"]])
        try running(try args(nil))
        #expect(try args(exec).contains("--join-pids") && !args(exec).contains("--shared-pids"))
        try running(["--path-cache", "1"])  // an engine of a dockless before the namespace
        #expect(try !args(exec).contains("--join-pids"))
        try running(["--path-cache", "1", c.rootfs, "sh", "--shared-pids"])  // (the guest's argument, not the engine's option)
        #expect(try !args(exec).contains("--join-pids"))
        #expect(try args(probe).contains("--join-pids"))  // (made with the run it is for: a new one's)
    }

    // HostConfig.Ulimits as the engine's --ulimit, a container's and an exec's (-1 unlimited); a name Docker has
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
        let exec = Exec(id: "e1", ctr: c.id, body: ["Cmd": ["true"]])
        #expect(try API.launch(c, exec: exec).args.joined(separator: " ").contains(want.joined(separator: " ")))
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

    @Test func volumes() {
        let v = Wire.call("POST", "/volumes/create", ["Name": "unit-vol", "Labels": ["k": "v"]])
        #expect(v.status == 201 && (v.json["Mountpoint"] as? String ?? "").hasSuffix("/volumes/unit-vol"))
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
        #expect(Wire.call("GET", "/images/\(id.prefix(10))/history").list.count == 1)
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
        #expect(Wire.call("POST", "/containers/unit-rm/start").status == 204)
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

    @Test func buildsGoToDklBuild() throws {
        // the stand-in engine is not dockless build: the failure comes back in Docker's form
        let ctx = TestEnv.dir("ctx")
        try "FROM scratch\n".write(toFile: "\(ctx)/Dockerfile", atomically: true, encoding: .utf8)
        _ = Store.lines("/usr/bin/tar", ["-cf", "\(ctx).tar", "-C", ctx, "."])
        let r = Wire.call(
            "POST", "/build?t=unit/built:1&buildargs=\(Wire.q(#"{"A":"1"}"#))&target=t&nocache=1&dockerfile=Dockerfile",
            raw: try Data(contentsOf: URL(fileURLWithPath: "\(ctx).tar")))
        #expect(r.status == 200 && r.text.contains("errorDetail") && r.text.contains("not run"))
        #expect(Wire.call("POST", "/build", raw: Data("not a tar".utf8)).status == 400)
        // a context as the docker CLI sends one with a Dockerfile from outside it: the last entry
        // unpadded, no end-of-archive blocks
        let outside = TestEnv.dir("outside")
        try "FROM scratch\n".write(toFile: "\(outside)/.dockerfile.0123", atomically: true, encoding: .utf8)
        _ = Store.lines("/usr/bin/tar", ["--no-mac-metadata", "--no-xattrs", "--format", "ustar", "-cf", "\(outside).tar", "-C", outside, ".dockerfile.0123"])
        let cut = try Data(contentsOf: URL(fileURLWithPath: "\(outside).tar")).prefix(512 + 13)
        let o = Wire.call("POST", "/build?dockerfile=.dockerfile.0123", raw: cut)
        #expect(o.status == 200 && o.text.contains("not run"), "\(o.text)")
        // and gzipped, as compose's classic builder sends it
        try cut.write(to: URL(fileURLWithPath: "\(outside).cut"))
        _ = Store.run("/usr/bin/gzip", ["-f", "\(outside).cut"], quiet: true)
        let gz = Wire.call("POST", "/build?dockerfile=.dockerfile.0123", raw: try Data(contentsOf: URL(fileURLWithPath: "\(outside).cut.gz")))
        #expect(gz.status == 200 && gz.text.contains("not run"), "\(gz.text)")
        #expect(Wire.call("POST", "/build", raw: Data([0x1f, 0x8b, 1, 2, 3])).status == 400)  // no gzip after all
        // only the zeros it lacks are put on: a tar cut inside a file's data is still refused
        let whole = try Data(contentsOf: URL(fileURLWithPath: "\(outside).tar"))
        #expect(API.tarTail(whole) == 0 && API.tarTail(cut) == 499 + 1024 && API.tarTail(whole.prefix(1024)) == 1024)
        #expect(API.tarTail(whole.prefix(512 + 5)) == nil && API.tarTail(whole.prefix(100)) == nil && API.tarTail(Data("not a tar".utf8)) == nil)
        #expect(Wire.call("POST", "/build?dockerfile=.dockerfile.0123", raw: whole.prefix(512 + 5)).status == 400)
        var huge = whole
        huge.replaceSubrange(124..<136, with: [0x80, 0, 0, 0, 0x7f] + [UInt8](repeating: 0xff, count: 5) + [0xfe, 0xff])  // a base-256 size near Int.max
        #expect(API.tarTail(huge) == nil)
        // a PAX size for what follows: its headers' sizes are not the whole story, so it is left alone;
        // other PAX records (a long name) are no matter
        func header(_ name: String, _ type: Character, _ size: Int) -> Data {
            var h = [UInt8](repeating: 0, count: 512)
            func put(_ at: Int, _ s: String) { for (k, c) in s.utf8.enumerated() { h[at + k] = c } }
            put(0, name)
            put(100, "0000644")
            put(108, "0000000")
            put(116, "0000000")
            put(124, String(format: "%011o", size))
            put(136, "00000000000")
            put(148, "        ")
            h[156] = type.asciiValue!
            put(257, "ustar")
            put(263, "00")
            put(148, String(format: "%06o", h.reduce(0) { $0 + Int($1) }))
            h[154] = 0
            return Data(h)
        }
        func paxThen(_ record: String) -> Data {
            let r = Data(record.utf8)
            return header("PaxHeader/f", "x", r.count) + r + Data(count: 512 - r.count) + header("f", "0", 1) + Data("x".utf8)
        }
        #expect(API.tarTail(paxThen("12 size=100\n")) == nil)
        #expect(API.tarTail(paxThen("11 path=ff\n")) == 511 + 1024)
        #expect(API.tarTail(paxThen("22 path=a\n12 size=1\nb\n")) == 511 + 1024)  // (a name with a line like one in it)
        #expect(API.tarTail(paxThen("99 path=ff\n")) == nil)  // a record longer than the records: malformed
    }

    @Test func events() {
        let until = Int(Date().timeIntervalSince1970) + 2
        let watcher = Thread.detached { Wire.call("GET", "/events?until=\(until)&filters=\(Wire.q(#"{"type":["network"],"event":["create"]}"#))", stay: true) }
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
        let id = create("unit-persist", ["Cmd": ["true"], "HostConfig": ["PortBindings": ["9000/tcp": [["HostPort": ""]]]]])
        API.lock.lock()
        let c = API.containers[id]!
        API.containers[id] = nil
        API.loadContainers()
        let again = API.containers[id]
        API.lock.unlock()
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
