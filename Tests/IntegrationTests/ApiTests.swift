// dockless serve: the Docker Engine API on a unix socket, spoken to as Docker's clients do (a store of its
// own under .test-data; alpine pulled once, network access the first time).
import CDockless
import CryptoKit
import Darwin
import Foundation
import Testing

@Suite(.serialized) struct ApiTests {
    static let home = "\(Fixture.data)/api-home"

    // The engine hashes the bytes returned by realpath for shared memory.
    // Foundation can abbreviate a resolved path and change that hash.
    private static func resolvedHome() throws -> String {
        let path = try #require(realpath(home, nil))
        defer { free(path) }
        return String(cString: path)
    }

    // the test store as this dockless keeps one: one made by a dockless of another store format (a
    // checkout of another version run here) is made anew, its images pulled again; an older one this
    // dockless would only hide, a newer one it may not run at all
    static let storeOK: Void = {
        let chains = "\(home)/chains"
        let names = (try? FileManager.default.contentsOfDirectory(atPath: chains)) ?? []
        if names.contains(where: { !$0.hasPrefix(".") && !$0.contains(".tmp.") && dkl_chain_ok("\(chains)/\($0)") != 1 }) {
            try? FileManager.default.removeItem(atPath: home)
        }
    }()
    static let sock = "/tmp/dockless-api-test-\(getpid()).sock"  // short: a unix socket's path is capped at 104 bytes, a checkout's is not

    static func build(
        _ tag: String, _ text: String, options: [String] = [], files: [String: String] = [:], executable: URL? = nil, command: String = "build", stdin: Bool = false,
        prepare: ((URL) throws -> Void)? = nil
    ) throws {
        let tools = "\(Fixture.data)/tools"
        try Fixture.check(Fixture.run("/bin/sh", ["\(Fixture.repo)/scripts/fetch-docker-tools.sh", tools]), "fetching Docker clients")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let input = Data((text + "\n").utf8)
        if !stdin { try input.write(to: dir.appendingPathComponent("Dockerfile")) }
        let p = Process()
        for (path, contents) in files { try Data(contents.utf8).write(to: dir.appendingPathComponent(path)) }
        if let executable { try FileManager.default.copyItem(at: executable, to: dir.appendingPathComponent(executable.lastPathComponent)) }
        try prepare?(dir)
        p.executableURL = URL(fileURLWithPath: tools + "/docker")
        p.arguments = ["--host", "unix://" + sock, "buildx", command] + (tag.isEmpty ? [] : ["--load", "-t", tag]) + options + [dir.path]
        if stdin {
            let pipe = Pipe()
            p.standardInput = pipe
            try pipe.fileHandleForWriting.write(contentsOf: input)
            try pipe.fileHandleForWriting.close()
        }
        var env = ProcessInfo.processInfo.environment
        for k in ["DOCKER_CONTEXT", "DOCKER_HOST", "BUILDX_BUILDER"] { env.removeValue(forKey: k) }
        env["DOCKER_CONFIG"] = tools + "/config"
        env["BUILDX_CONFIG"] = home + "/buildx"
        p.environment = env
        try p.run()
        p.waitUntilExit()
        try #require(p.terminationStatus == 0)
    }

    // one request on a connection of its own: the status and the body (chunks joined)
    static func call(_ method: String, _ path: String, _ body: Any? = nil) throws -> (status: Int, body: Data) {
        let fd = try connect()
        defer { close(fd) }
        let b = try body.map { try JSONSerialization.data(withJSONObject: $0) } ?? Data()
        send(fd, "\(method) /v1.52\(path) HTTP/1.1\r\nHost: d\r\nContent-Type: application/json\r\nContent-Length: \(b.count)\r\n\r\n", b)
        shutdown(fd, SHUT_WR)  // the server ends the connection after this request
        let raw = readAll(fd)
        guard let end = raw.range(of: Data("\r\n\r\n".utf8)) else { throw Fixture.Failure("no response") }
        let head = String(decoding: raw[..<end.lowerBound], as: UTF8.self)
        let status = Int(head.split(separator: " ")[1]) ?? 0
        var rest = Data(raw[end.upperBound...])
        if head.lowercased().contains("transfer-encoding: chunked") {
            var out = Data()
            while let nl = rest.range(of: Data("\r\n".utf8)), let n = Int(String(decoding: rest[..<nl.lowerBound], as: UTF8.self), radix: 16), n > 0 {
                out += rest[nl.upperBound..<(nl.upperBound + n)]
                rest = Data(rest[(nl.upperBound + n + 2)...])
            }
            rest = out
        }
        return (status, rest)
    }
    static func json(_ method: String, _ path: String, _ body: Any? = nil) throws -> [String: Any] {
        let r = try call(method, path, body)
        return (try? JSONSerialization.jsonObject(with: r.body)) as? [String: Any] ?? [:]
    }
    // a hijacked stream (exec start): stdin sent, then the frames until the server ends it
    static func hijack(_ path: String, _ body: Any, stdin: String) throws -> [(UInt8, String)] {
        let fd = try connect()
        defer { close(fd) }
        let b = try JSONSerialization.data(withJSONObject: body)
        send(fd, "POST /v1.52\(path) HTTP/1.1\r\nHost: d\r\nContent-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: \(b.count)\r\n\r\n", b)
        var head = Data()
        var c: UInt8 = 0
        while !head.suffix(4).elementsEqual(Data("\r\n\r\n".utf8)) && read(fd, &c, 1) == 1 { head.append(c) }
        send(fd, stdin, Data())
        shutdown(fd, SHUT_WR)
        let d = [UInt8](readAll(fd))
        var out: [(UInt8, String)] = []
        var i = 0
        while i + 8 <= d.count {
            let n = Int(d[(i + 4)..<(i + 8)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
            out.append((d[i], String(decoding: d[(i + 8)..<min(d.count, i + 8 + n)], as: UTF8.self)))
            i += 8 + n
        }
        return out
    }
    static func connect() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &a.sun_path) { b in for (i, ch) in sock.utf8.enumerated() { b[i] = ch } }
        let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        if r != 0 {
            close(fd)
            throw Fixture.Failure("connect \(sock): \(errno)")
        }
        return fd
    }
    static func send(_ fd: Int32, _ s: String, _ d: Data) {
        let all = Data(s.utf8) + d
        _ = all.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) }
    }
    static func readAll(_ fd: Int32) -> Data {
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            out += buf[0..<n]
        }
        return out
    }
    static func words(_ d: Data) -> String { Fixture.words(String(decoding: d, as: UTF8.self)) }
    // a log's frames as text, stdout and stderr together
    static func text(_ d: Data) -> String {
        let b = [UInt8](d)
        var out = ""
        var i = 0
        while i + 8 <= b.count {
            let n = Int(b[(i + 4)..<(i + 8)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
            out += String(decoding: b[(i + 8)..<min(b.count, i + 8 + n)], as: UTF8.self)
            i += 8 + n
        }
        return out
    }

    // the running server's pid and the test process's, while a server runs: a test run ended from outside
    // (a timeout's SIGKILL) leaves its server running, holding the store, and every server after it would
    // end at once ("another dockless serve"). Gone when the server is stopped (stopServer).
    static var serverPid: String { "\(home)/test-server.pid" }
    // that server ended, if it is one a test process now dead left: the test process gone, the server's
    // command line this store's server's for that process's socket (a pid that came round, or the server
    // of another test run going on in this checkout, is left alone). True when it was: its run's tests
    // ended without their cleanup, what they made is still there.
    static func endLeftServer() -> Bool {
        guard let s = try? String(contentsOfFile: serverPid, encoding: .utf8) else { return false }
        let ids = s.split(separator: " ").compactMap { pid_t($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        guard ids.count == 2, ids[0] > 0, ids[1] > 0, ids[1] != getpid() else { return false }
        let (pid, runner) = (ids[0], ids[1])
        if kill(runner, 0) == 0 { return false }  // (its run goes on)
        let cmd = Fixture.run("/bin/ps", ["-o", "command=", "-p", "\(pid)"]).stdout
        guard cmd.contains("dockless serve --socket /tmp/dockless-api-test-\(runner).sock") else {
            try? FileManager.default.removeItem(atPath: serverPid)  // (gone, or another process now)
            return false
        }
        kill(pid, SIGTERM)
        for _ in 0..<50 where kill(pid, 0) == 0 { usleep(100_000) }
        if kill(pid, 0) == 0 { kill(pid, SIGKILL) }
        try? FileManager.default.removeItem(atPath: serverPid)
        return true
    }
    static func stopServer(_ server: Process) {
        // Signal this server directly and bound teardown even if it ignores SIGTERM.
        let pid = server.processIdentifier
        if server.isRunning && pid > 0 {
            kill(pid, SIGTERM)
            for _ in 0..<100 {
                if !server.isRunning { break }
                usleep(50_000)
            }
            if server.isRunning {
                Issue.record("Test server did not respond to SIGTERM within 5 seconds")
                kill(pid, SIGKILL)
                for _ in 0..<40 {
                    if !server.isRunning { break }
                    usleep(50_000)
                }
            }
            if server.isRunning {
                Issue.record("Test server \(pid) did not exit after SIGKILL")
                return
            }
        }
        // (the note this server's only: another run's, noted since, stays)
        if let s = try? String(contentsOfFile: serverPid, encoding: .utf8), s.split(separator: " ").first.map(String.init) == "\(server.processIdentifier)" {
            try? FileManager.default.removeItem(atPath: serverPid)
        }
    }
    // the containers and networks a run ended from outside left (its tests' cleanup never ran), removed
    static func removeLeft() {
        let cs = (try? JSONSerialization.jsonObject(with: (try? call("GET", "/containers/json?all=1").body) ?? Data())) as? [[String: Any]] ?? []
        for c in cs { if let id = c["Id"] as? String { _ = try? call("DELETE", "/containers/\(id)?force=1&v=1") } }
        let ns = (try? JSONSerialization.jsonObject(with: (try? call("GET", "/networks").body) ?? Data())) as? [[String: Any]] ?? []
        for n in ns { if let name = n["Name"] as? String, !["bridge", "host", "none"].contains(name) { _ = try? call("DELETE", "/networks/\(name)") } }
    }

    // a server on the test store, up until the returned process is ended
    static func startServer() throws -> Process {
        try Fixture.ready.get()
        _ = storeOK
        try FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
        let left = endLeftServer()
        let server = Process()
        server.executableURL = URL(fileURLWithPath: Fixture.binary)
        server.arguments = ["serve", "--socket", sock]
        server.environment = ProcessInfo.processInfo.environment.merging(["DOCKLESS_HOME": home]) { $1 }
        server.standardError = FileHandle.nullDevice
        try server.run()
        for _ in 0..<50 where (try? connect()).map({ close($0) }) == nil { usleep(100_000) }
        // noted once it serves (one that could not take the store, another run's server holding it, notes nothing)
        if server.isRunning, (try? connect()).map({ close($0) }) != nil {
            try? "\(server.processIdentifier) \(getpid())\n".write(toFile: serverPid, atomically: true, encoding: .utf8)
        }
        if left { removeLeft() }
        return server
    }

    @Test func containersNetworksExecAndStop() throws {
        let server = try Self.startServer()
        defer {
            for n in ["web", "client"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            _ = try? Self.call("DELETE", "/networks/app")
            Self.stopServer(server)
        }

        #expect(String(decoding: try Self.call("GET", "/_ping").body, as: UTF8.self) == "OK")
        #expect(try Self.json("GET", "/version")["ApiVersion"] as? String == "1.52")
        if let pulled = try Self.alpine() { #expect(pulled.contains("Downloaded newer image for alpine:3.22"), "\(pulled)") }  // (a pull's answer, when one was made)
        #expect(try Self.call("GET", "/images/alpine:3.22/json").status == 200)

        #expect(try Self.call("POST", "/networks/create", ["Name": "app"]).status == 201)
        let web: [String: Any] = [
            "Image": "alpine:3.22", "ExposedPorts": ["8080/tcp": [String: Any]()], "WorkingDir": "/usr/lib",
            "Cmd": ["sh", "-c", "trap 'echo bye; exit 0' TERM; while :; do echo hello-web | nc -l -p 8080; done & wait"],
            "HostConfig": ["NetworkMode": "app", "PortBindings": ["8080/tcp": [["HostPort": ""]]]],
            "NetworkingConfig": ["EndpointsConfig": ["app": ["Aliases": ["webby"]]]],
        ]
        #expect(try Self.call("POST", "/containers/create?name=web", web).status == 201)
        #expect(try Self.call("POST", "/containers/web/start").status == 204)
        let inspect = try Self.json("GET", "/containers/web/json")
        let id = inspect["Id"] as? String ?? ""
        #expect((inspect["State"] as? [String: Any])?["Running"] as? Bool == true)
        let ports = ((inspect["NetworkSettings"] as? [String: Any])?["Ports"] as? [String: Any])?["8080/tcp"] as? [[String: String]]
        let port = Int(ports?.first?["HostPort"] ?? "") ?? 0
        #expect(port > 0)
        for _ in 0..<50 where Fixture.run("/usr/bin/nc", ["-z", "127.0.0.1", "\(port)"], timeout: 5).status != 0 { usleep(100_000) }  // listening

        // by name and by alias from a container on the network; the published port from the Mac (the
        // server's nc takes one connection at a time: the client tries again)
        let client: [String: Any] = [
            "Image": "alpine:3.22",
            "Cmd": ["sh", "-c", "hostname; for h in webby web; do for i in 1 2 3 4 5 6 7 8 9 10; do nc $h 8080 </dev/null && break; sleep 0.2; done; done"],
            "HostConfig": ["NetworkMode": "app"],
        ]
        let cid = try Self.json("POST", "/containers/create?name=client", client)["Id"] as? String ?? ""
        #expect(try Self.call("POST", "/containers/client/start").status == 204)
        #expect(try Self.json("POST", "/containers/client/wait")["StatusCode"] as? Int == 0)
        #expect(Fixture.words(Self.text(try Self.call("GET", "/containers/client/logs?stdout=1&stderr=1").body)) == "\(cid.prefix(12)) hello-web hello-web")
        let fromMac = Fixture.run("/usr/bin/nc", ["127.0.0.1", "\(port)"], timeout: 10)
        #expect(Fixture.words(fromMac.stdout) == "hello-web")

        // A client still starting when another engine takes the same root.
        let root = try #require(((inspect["GraphDriver"] as? [String: Any])?["Data"] as? [String: String])?["MergedDir"])
        let stale = Fixture.run(Fixture.binary, ["run", "--engine-pid", String(getpid()), "--exec", root, "/bin/true"], timeout: 10, env: ["DOCKLESS_HOME": Self.home])
        #expect(stale.status == 137)

        // exec: stdin in, stdout and stderr apart, the exit code
        let eid =
            try Self.json("POST", "/containers/web/exec", ["Cmd": ["sh", "-c", "cat; echo oops >&2; exit 5"], "AttachStdin": true, "AttachStdout": true, "AttachStderr": true])[
                "Id"] as? String ?? ""
        let frames = try Self.hijack("/exec/\(eid)/start", ["Detach": false, "Tty": false], stdin: "piped\n")
        #expect(frames.filter { $0.0 == 1 }.map { $0.1 }.joined() == "piped\n")
        #expect(frames.filter { $0.0 == 2 }.map { $0.1 }.joined() == "oops\n")
        #expect(try Self.json("GET", "/exec/\(eid)/json")["ExitCode"] as? Int == 5)
        // an exec's working directory: the container's, or its own (the root a name store: guest paths through)
        for (dir, want) in [(nil, "/usr/lib"), ("/tmp", "/tmp")] as [(String?, String)] {
            var body: [String: Any] = ["Cmd": ["pwd"], "AttachStdout": true]
            if let dir { body["WorkingDir"] = dir }
            let pid = try Self.json("POST", "/containers/web/exec", body)["Id"] as? String ?? ""
            let out = try Self.hijack("/exec/\(pid)/start", ["Detach": false, "Tty": false], stdin: "")
            #expect(out.filter { $0.0 == 1 }.map { $0.1 }.joined() == "\(want)\n")
        }

        // stop: SIGTERM reaches the guest, which ends on its own
        #expect(try Self.call("POST", "/containers/web/stop?t=10").status == 204)
        #expect(Self.text(try Self.call("GET", "/containers/web/logs?stdout=1&tail=1").body) == "bye\n")
        let list = try JSONSerialization.jsonObject(with: try Self.call("GET", "/containers/json?all=1").body) as? [[String: Any]] ?? []
        #expect(Set(list.compactMap { $0["Id"] as? String }) == [id, cid])
        #expect(try Self.call("DELETE", "/containers/web").status == 204)
        #expect(try Self.call("GET", "/containers/web/json").status == 404)
    }

    // what happens while no server runs (launchd's ends when idle) is told by the next one, once
    @Test func eventsWhileNoServerRan() throws {
        var server = try Self.startServer()
        let names = ["ev-again", "ev-auto"]
        defer {
            for n in names { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        func now() -> String { String(format: "%.6f", Date().timeIntervalSince1970) }
        let since = now()
        let again: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sh", "-c", "sleep 2; exit 4"], "HostConfig": ["RestartPolicy": ["Name": "on-failure", "MaximumRetryCount": 1]],
            "Healthcheck": ["Test": ["CMD", "true"], "Interval": 500_000_000, "StartInterval": 500_000_000],
        ]
        let auto: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "sleep 2"], "HostConfig": ["AutoRemove": true]]
        for (n, body) in zip(names, [again, auto]) {
            #expect(try Self.call("POST", "/containers/create?name=\(n)", body).status == 201)
            #expect(try Self.call("POST", "/containers/\(n)/start").status == 204)
        }
        Self.stopServer(server)
        let stopped = now()
        usleep(7_000_000)  // (two runs of 2 s, health checks in them)
        let gone = now()
        server = try Self.startServer()
        for _ in 0..<100 where try Self.json("GET", "/containers/ev-again/json")["RestartCount"] as? Int != 1 { usleep(100_000) }
        #expect(try Self.json("POST", "/containers/ev-again/wait")["StatusCode"] as? Int == 4)

        func told(_ since: String, _ until: String) throws -> [(name: String, action: String, code: String?)] {
            // (its connection held open until the server ends the answer, as a client's is)
            let fd = try Self.connect()
            defer { close(fd) }
            let filters = try #require(#"{"type":["container"],"container":["ev-again","ev-auto"]}"#.addingPercentEncoding(withAllowedCharacters: .alphanumerics))
            Self.send(fd, "GET /v1.52/events?since=\(since)&until=\(until)&filters=\(filters) HTTP/1.1\r\nHost: d\r\n\r\n", Data())
            return String(decoding: Self.readAll(fd), as: UTF8.self).split(whereSeparator: \.isNewline).compactMap { line in
                guard let e = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], let action = e["Action"] as? String,
                    let attrs = (e["Actor"] as? [String: Any])?["Attributes"] as? [String: String]
                else { return nil }
                return (attrs["name"] ?? "", action, attrs["exitCode"])
            }
        }
        let all = try told(since, now())
        #expect(all.filter { $0.name == "ev-auto" }.map(\.action) == ["create", "start", "die", "destroy"])
        #expect(
            all.filter { $0.name == "ev-again" }.map(\.action)
                == ["create", "start", "health_status: healthy", "die", "start", "health_status: healthy", "die"])
        #expect(all.filter { $0.action == "die" }.map { "\($0.name) \($0.code ?? "")" }.sorted() == ["ev-again 4", "ev-again 4", "ev-auto 0"])
        #expect(try told(stopped, gone).contains { $0.name == "ev-auto" && $0.action == "destroy" })
    }

    // --network none and --internal: the containers of the same internal network are reached, nothing else is
    // (the Mac, one on another network, the outside), whichever end asks
    @Test func networksThatLeadNowhere() throws {
        let server = try Self.startServer()
        let names = ["in-web", "in-client", "out-web", "alone"]
        defer {
            for n in names { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            for n in ["inside", "outside"] { _ = try? Self.call("DELETE", "/networks/\(n)") }
            Self.stopServer(server)
        }
        try Self.alpine()
        for (n, inside) in [("inside", true), ("outside", false)] { #expect(try Self.call("POST", "/networks/create", ["Name": n, "Internal": inside]).status == 201) }
        // a server of the Mac's own
        let (mac, macPort) = Fixture.listener()
        defer { close(mac) }

        let serve = "while :; do nc -lu -p 5353 -e head -c 3; done & while :; do nc -lk -p 8080 -e echo hello; done"
        for (name, net, cmd) in [("in-web", "inside", serve), ("out-web", "outside", serve), ("in-client", "inside", "sleep 1000"), ("alone", "none", serve)] {
            #expect(
                try Self.call("POST", "/containers/create?name=\(name)", ["Image": "alpine:3.22", "Cmd": ["sh", "-c", cmd], "HostConfig": ["NetworkMode": net]]).status == 201)
            #expect(try Self.call("POST", "/containers/\(name)/start").status == 204)
        }
        func ip(_ name: String) throws -> String {
            let nets = (try Self.json("GET", "/containers/\(name)/json")["NetworkSettings"] as? [String: Any])?["Networks"] as? [String: [String: Any]]
            return nets?.values.first?["IPAddress"] as? String ?? ""
        }
        func reaches(_ name: String, _ host: String, _ port: Int) throws -> Bool {
            let id = try Self.json("POST", "/containers/\(name)/exec", ["Cmd": ["nc", "-z", "-w", "3", host, "\(port)"]])["Id"] as? String ?? ""
            _ = try Self.hijack("/exec/\(id)/start", ["Detach": false, "Tty": false], stdin: "")
            return try Self.json("GET", "/exec/\(id)/json")["ExitCode"] as? Int == 0
        }
        func soon(_ name: String, _ host: String) throws -> Bool {
            for _ in 0..<50 {
                if try reaches(name, host, 8080) { return true }
                usleep(100_000)
            }
            return false
        }
        #expect(try soon("in-client", "in-web"))
        #expect(try soon("out-web", "127.0.0.1"))
        #expect(try soon("alone", "127.0.0.1"))
        #expect(try reaches("out-web", "host.docker.internal", macPort))
        for name in ["in-client", "alone"] {
            #expect(try !reaches(name, "10.89.255.254", macPort), "\(name)")
            #expect(try !reaches(name, try ip("out-web"), 8080), "\(name)")
            #expect(try !reaches(name, "1.1.1.1", 443), "\(name)")
        }
        #expect(try !reaches("alone", try ip("in-web"), 8080))
        #expect(try !reaches("out-web", try ip("in-web"), 8080))
        // datagrams are answered, to a program that bound no port: its own, another container's, and one's that is on a
        // network leading outside too
        func answered(_ name: String, _ host: String) throws -> Bool {
            for _ in 0..<10 {
                let ask: [String: Any] = ["Cmd": ["sh", "-c", "echo hi | nc -u -w 1 \(host) 5353"], "AttachStdout": true]
                let id = try Self.json("POST", "/containers/\(name)/exec", ask)["Id"] as? String ?? ""
                if try Self.hijack("/exec/\(id)/start", ["Detach": false, "Tty": false], stdin: "").map({ $0.1 }).joined() == "hi\n" { return true }
            }
            return false
        }
        #expect(try answered("alone", "127.0.0.1"))
        #expect(try answered("in-client", try ip("in-web")))
        #expect(try Self.call("POST", "/networks/inside/connect", ["Container": "out-web"]).status == 200)
        #expect(try answered("out-web", try ip("in-web")))
        #expect(try Self.call("POST", "/networks/inside/disconnect", ["Container": "out-web"]).status == 200)
        // a network that leads outside, for one started without: refused while it runs
        #expect(try Self.call("POST", "/networks/outside/connect", ["Container": "in-client"]).status == 409)
        // and one taken off its own: kept in at once
        #expect(try Self.call("POST", "/networks/outside/disconnect", ["Container": "out-web"]).status == 200)
        #expect(try !reaches("out-web", "10.89.255.254", macPort))
    }

    // docker stats' network and disk numbers: a published port's and another container's traffic at both ends, a
    // container's own loopback not; from 0 again after a restart
    @Test func statsCountTrafficAndDisk() throws {
        let server = try Self.startServer()
        defer {
            for n in ["count-web", "count-client"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        let size = 3_000_000
        let serve = "dd if=/dev/zero of=/big bs=1000 count=\(size / 1000) conv=fsync; while :; do nc -l -p 8080 < /big; done"
        let web: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", serve], "HostConfig": ["PortBindings": ["8080/tcp": [["HostPort": ""]]]]]
        #expect(try Self.call("POST", "/containers/create?name=count-web", web).status == 201)
        #expect(try Self.call("POST", "/containers/create?name=count-client", ["Image": "alpine:3.22", "Cmd": ["sleep", "1000"]]).status == 201)
        for n in ["count-web", "count-client"] { #expect(try Self.call("POST", "/containers/\(n)/start").status == 204) }
        func sh(_ name: String, _ script: String) throws -> String {
            let id = try Self.json("POST", "/containers/\(name)/exec", ["Cmd": ["sh", "-c", script], "AttachStdout": true])["Id"] as? String ?? ""
            return Fixture.words(try Self.hijack("/exec/\(id)/start", ["Detach": false, "Tty": false], stdin: "").map { $0.1 }.joined())
        }
        struct Numbers { var rx = 0, rxPackets = 0, tx = 0, txPackets = 0, read = 0, written = 0 }
        func numbers(_ name: String) throws -> Numbers {
            let s = try Self.json("GET", "/containers/\(name)/stats?stream=false&one-shot=true")
            let e = (s["networks"] as? [String: Any])?["eth0"] as? [String: Any] ?? [:]
            let io = (s["blkio_stats"] as? [String: Any])?["io_service_bytes_recursive"] as? [[String: Any]] ?? []
            func op(_ name: String) -> Int { io.first { $0["op"] as? String == name }?["value"] as? Int ?? -1 }
            return Numbers(
                rx: e["rx_bytes"] as? Int ?? -1, rxPackets: e["rx_packets"] as? Int ?? -1, tx: e["tx_bytes"] as? Int ?? -1, txPackets: e["tx_packets"] as? Int ?? -1,
                read: op("read"), written: op("write"))
        }
        let ip = try #require(((try Self.json("GET", "/containers/count-web/json")["NetworkSettings"]) as? [String: Any])?["IPAddress"] as? String)
        func fetch(_ host: String, _ port: String) -> String {  // (once the server listens)
            "for i in $(seq 100); do n=$(nc \(host) \(port) </dev/null | wc -c); [ $n -gt 0 ] && break; sleep 0.1; done; echo $n"
        }
        #expect(try sh("count-client", fetch(ip, "8080")) == "\(size)")
        var w = try numbers("count-web")
        let c = try numbers("count-client")
        #expect(c.rx == size && c.tx == 0 && c.rxPackets >= size / 65536 && c.txPackets == 0, "\(c)")
        #expect(w.tx == size && w.rx == 0 && w.txPackets >= size / 65536 && w.written >= size && w.read >= 0, "\(w)")
        // its own loopback: nothing; a published port's client: counted
        #expect(try sh("count-web", fetch("127.0.0.1", "8080")) == "\(size)")
        #expect(try numbers("count-web").tx == size)
        let ports = ((try Self.json("GET", "/containers/count-web/json")["NetworkSettings"] as? [String: Any])?["Ports"] as? [String: Any])?["8080/tcp"] as? [[String: String]]
        let published = try #require(ports?.first?["HostPort"])
        let got = Fixture.run("/bin/sh", ["-c", fetch("127.0.0.1", published)], timeout: 30)
        #expect(Fixture.words(got.stdout) == "\(size)")
        w = try numbers("count-web")
        #expect(w.tx == 2 * size && w.rx == 0, "\(w)")
        // a datagram and its answer
        let before = try (numbers("count-web"), numbers("count-client"))
        let echo = try Self.json("POST", "/containers/count-web/exec", ["Cmd": ["nc", "-lu", "-p", "5353", "-e", "head", "-c", "3"]])["Id"] as? String ?? ""
        #expect(try Self.call("POST", "/exec/\(echo)/start", ["Detach": true]).status == 200)
        #expect(try sh("count-client", "sleep 1; echo hi | nc -u -w 1 \(ip) 5353") == "hi")
        let after = try (numbers("count-web"), numbers("count-client"))
        for (b, a) in [(before.0, after.0), (before.1, after.1)] { #expect(a.tx - b.tx == 3 && a.rx - b.rx == 3, "\(b) \(a)") }
        #expect(try Self.call("POST", "/containers/count-client/restart?t=0").status == 204)
        let again = try numbers("count-client")
        #expect(again.rx == 0 && again.rxPackets == 0, "\(again)")
        #expect(try Self.call("POST", "/containers/count-client/stop?t=0").status == 204)
        #expect(try numbers("count-client").read == -1)  // (not running: no numbers)
    }

    // a network with -o dockless.egress.allow: what it lists is reached, nothing else outside, its containers and
    // published ports as on any; another such network joined while it runs adds its list at once
    @Test func networkWithAListOfWhatItAllows() throws {
        let server = try Self.startServer()
        let (mac, macPort) = Fixture.listener()
        let (mac2, macPort2) = Fixture.listener()
        defer {
            close(mac)
            close(mac2)
            for n in ["eg-web", "eg-client", "eg-other"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            for n in ["eg-one", "eg-two", "eg-open"] { _ = try? Self.call("DELETE", "/networks/\(n)") }
            Self.stopServer(server)
        }
        try Self.alpine()
        for (n, port) in [("eg-one", macPort), ("eg-two", macPort2)] {
            let options = ["dockless.egress.allow": "example.com, host.docker.internal:\(port)"]
            #expect(try Self.call("POST", "/networks/create", ["Name": n, "Options": options]).status == 201)
        }
        #expect(try Self.call("POST", "/networks/create", ["Name": "eg-open"]).status == 201)
        let web: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["nc", "-lk", "-p", "8080", "-e", "echo", "hello"],
            "HostConfig": ["NetworkMode": "eg-one", "PortBindings": ["8080/tcp": [["HostPort": ""]]]],
        ]
        #expect(try Self.call("POST", "/containers/create?name=eg-web", web).status == 201)
        #expect(
            try Self.call("POST", "/containers/create?name=eg-client", ["Image": "alpine:3.22", "Cmd": ["sleep", "1000"], "HostConfig": ["NetworkMode": "eg-one"]]).status == 201)
        for n in ["eg-web", "eg-client"] { #expect(try Self.call("POST", "/containers/\(n)/start").status == 204) }
        func sh(_ script: String) throws -> Int? {
            let id = try Self.json("POST", "/containers/eg-client/exec", ["Cmd": ["sh", "-c", script]])["Id"] as? String ?? ""
            _ = try Self.hijack("/exec/\(id)/start", ["Detach": false, "Tty": false], stdin: "")
            return try Self.json("GET", "/exec/\(id)/json")["ExitCode"] as? Int
        }
        #expect(try sh("for i in $(seq 50); do nc -z eg-web 8080 && exit 0; sleep 0.1; done; exit 1") == 0)
        let ports = ((try Self.json("GET", "/containers/eg-web/json")["NetworkSettings"] as? [String: Any])?["Ports"] as? [String: Any])?["8080/tcp"] as? [[String: String]]
        let published = try #require(ports?.first?["HostPort"])
        #expect(Fixture.words(Fixture.run("/usr/bin/nc", ["127.0.0.1", published], timeout: 10).stdout) == "hello")

        #expect(try sh("nc -z -w 5 host.docker.internal \(macPort)") == 0)
        #expect(try sh("nc -z -w 5 host.docker.internal \(macPort2)") != 0)
        #expect(try sh("wget -T 20 -qO- http://example.com | grep -q 'Example Domain'") == 0)
        #expect(try sh("nc -z -w 5 1.1.1.1 443 || nslookup www.example.com") != 0)

        #expect(try Self.call("POST", "/networks/eg-two/connect", ["Container": "eg-client"]).status == 200)
        #expect(try sh("nc -z -w 5 host.docker.internal \(macPort2)") == 0)
        #expect(try Self.call("POST", "/networks/eg-two/disconnect", ["Container": "eg-client"]).status == 200)
        #expect(try sh("nc -z -w 5 host.docker.internal \(macPort2)") != 0)

        // its published ports stay the ones it started with, and are said to be
        #expect(try Self.call("POST", "/networks/eg-one/disconnect", ["Container": "eg-web"]).status == 200)
        let still = ((try Self.json("GET", "/containers/eg-web/json")["NetworkSettings"] as? [String: Any])?["Ports"] as? [String: Any])?["8080/tcp"] as? [[String: String]]
        #expect(still?.first?["HostPort"] == published)
        #expect(Fixture.words(Fixture.run("/usr/bin/nc", ["127.0.0.1", published], timeout: 10).stdout) == "hello")
        #expect(try Self.call("POST", "/networks/eg-one/connect", ["Container": "eg-web"]).status == 200)

        // the list changed by the command, while the container runs
        func command(_ args: String...) -> (status: Int32, stdout: String, stderr: String) {
            let r = Fixture.run(Fixture.binary, ["egress"] + args + ["--socket", Self.sock], timeout: 20, env: ["DOCKLESS_HOME": Self.home])
            return (r.status, r.stdout, r.stderr)
        }
        #expect(command("allow", "eg-one", "host.docker.internal:\(macPort2)").status == 0)
        #expect(try sh("nc -z -w 5 host.docker.internal \(macPort2)") == 0)
        #expect(command("list", "eg-one").stdout == "example.com\nhost.docker.internal:\(macPort)\nhost.docker.internal:\(macPort2)\n")
        #expect(command("remove", "eg-one", "host.docker.internal:\(macPort2)").status == 0)
        #expect(try sh("nc -z -w 5 host.docker.internal \(macPort2)") != 0)
        let missing = command("remove", "eg-one", "nope.test")
        #expect(missing.status == 1 && missing.stderr.contains("nope.test is not in the list"), "\(missing.stderr)")

        // what it asked for
        let log = command("log", "eg-client").stdout
        for want in ["connected  example.com:80", "connected  host.docker.internal:\(macPort)", "refused  1.1.1.1:443", "refused  www.example.com (lookup)"] {
            #expect(log.contains(want), "\(want)")
        }
        let refused = command("log", "--refused", "eg-client").stdout
        #expect(refused.contains("refused  1.1.1.1:443") && !refused.contains("connected"))

        // an ordinary network joined while it runs: out freely, to the Mac and to that network's containers; and
        // back to its list when it leaves
        let open: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["nc", "-lk", "-p", "8080", "-e", "echo", "hi"], "HostConfig": ["NetworkMode": "eg-open"]]
        #expect(try Self.call("POST", "/containers/create?name=eg-other", open).status == 201)
        #expect(try Self.call("POST", "/containers/eg-other/start").status == 204)
        let other = (try Self.json("GET", "/containers/eg-other/json")["NetworkSettings"] as? [String: Any])?["IPAddress"] as? String ?? ""
        #expect(try sh("nc -z -w 5 \(other) 8080") != 0)
        // nor by the Mac's port behind it, which the list allows
        let record = try "\(Self.resolvedHome())/net/api/ports/tcp-\(other)-8080"
        for _ in 0..<50 where !FileManager.default.fileExists(atPath: record) { usleep(100_000) }
        let behind = try String(contentsOfFile: record, encoding: .utf8).split(separator: " ")[0]
        #expect(command("allow", "eg-one", "host.docker.internal:\(behind)").status == 0)
        #expect(try sh("nc -w 5 host.docker.internal \(behind) | grep hi") != 0)
        #expect(command("remove", "eg-one", "host.docker.internal:\(behind)").status == 0)
        #expect(try Self.call("POST", "/networks/eg-open/connect", ["Container": "eg-client"]).status == 200)
        #expect(try sh("nc -z -w 5 1.1.1.1 443 && nc -z -w 5 host.docker.internal \(macPort2) && nc -z -w 5 www.example.com 443 && nc -z -w 5 eg-web 8080") == 0)
        #expect(try sh("for i in $(seq 50); do nc -z \(other) 8080 && exit 0; sleep 0.1; done; exit 1") == 0)
        #expect(try Self.call("POST", "/networks/eg-open/disconnect", ["Container": "eg-client"]).status == 200)
        #expect(try sh("nc -z -w 5 1.1.1.1 443 || nc -z -w 5 \(other) 8080") != 0)
        #expect(try sh("nc -z -w 5 host.docker.internal \(macPort)") == 0)
    }

    // containers on networks of their own do not reach each other, by address or by the Mac's port behind one; a
    // network shared, from then on, by the next connection. A published port is reached from any
    @Test func networksApart() throws {
        let server = try Self.startServer()
        defer {
            for n in ["ap-a", "ap-b"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            for n in ["ap-one", "ap-two"] { _ = try? Self.call("DELETE", "/networks/\(n)") }
            Self.stopServer(server)
        }
        try Self.alpine()
        for n in ["ap-one", "ap-two"] { #expect(try Self.call("POST", "/networks/create", ["Name": n]).status == 201) }
        let serve = "nc -lk -p 8080 -e echo hidden & nc -lk -p 8081 -e echo published & nc -u -l -p 8082 & wait"
        let a: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sh", "-c", serve],
            "HostConfig": ["NetworkMode": "ap-one", "PortBindings": ["8081/tcp": [["HostIp": "0.0.0.0", "HostPort": ""]]]],
        ]
        #expect(try Self.call("POST", "/containers/create?name=ap-a", a).status == 201)
        #expect(try Self.call("POST", "/containers/create?name=ap-b", ["Image": "alpine:3.22", "Cmd": ["sleep", "1000"], "HostConfig": ["NetworkMode": "ap-two"]]).status == 201)
        for n in ["ap-a", "ap-b"] { #expect(try Self.call("POST", "/containers/\(n)/start").status == 204) }
        func sh(_ name: String, _ script: String) throws -> String {
            let id = try Self.json("POST", "/containers/\(name)/exec", ["Cmd": ["sh", "-c", script], "AttachStdout": true])["Id"] as? String ?? ""
            return Fixture.words(try Self.hijack("/exec/\(id)/start", ["Detach": false, "Tty": false], stdin: "").map { $0.1 }.joined())
        }
        let settings = try #require(try Self.json("GET", "/containers/ap-a/json")["NetworkSettings"] as? [String: Any])
        let ip = try #require(settings["IPAddress"] as? String)
        let port = try #require(((settings["Ports"] as? [String: Any])?["8081/tcp"] as? [[String: String]])?.first?["HostPort"])
        #expect(try sh("ap-a", "for i in $(seq 50); do nc -z 127.0.0.1 8080 && nc -z 127.0.0.1 8081 && break; sleep 0.1; done; nc 127.0.0.1 8080") == "hidden")
        #expect(((settings["Ports"] as? [String: Any])?["8081/tcp"] as? [[String: String]])?.first?["HostIp"] == "0.0.0.0")
        let behind = try String(contentsOfFile: "\(Self.resolvedHome())/net/api/ports/tcp-\(ip)-8080", encoding: .utf8).split(separator: " ")[0]
        #expect(try sh("ap-b", "nc -w 3 \(ip) 8080 || echo no; nc -w 3 host.docker.internal \(behind) || echo no; nc -w 3 host.docker.internal \(port)") == "no no published")
        #expect(try Self.call("POST", "/networks/ap-one/connect", ["Container": "ap-b"]).status == 200)
        #expect(try sh("ap-b", "nc -w 3 \(ip) 8080") == "hidden")
        #expect(try Self.call("POST", "/networks/ap-one/disconnect", ["Container": "ap-b"]).status == 200)
        #expect(try sh("ap-b", "nc -w 3 \(ip) 8080 || echo no") == "no")

        // published with an address, 0.0.0.0: at the Mac's others too, and the container sees its own port
        #expect(Fixture.words(Fixture.run("/usr/bin/nc", ["127.0.0.1", port], timeout: 10).stdout) == "published")
        // (macOS's firewall takes seconds over each connection there on a busy Mac)
        if let lan = Fixture.lanAddress() { #expect(Fixture.words(Fixture.run("/usr/bin/nc", ["-w", "30", lan, port], timeout: 40).stdout) == "published") }
        #expect(try sh("ap-a", "netstat -ltn | grep -c '0.0.0.0:8081 \\|:::8081 '") == "1")
    }

    // --link on the default bridge: the alias (and the linked container's name) resolves to it from the
    // linker, inspect gives the link back as Docker does, and a link to no container is refused
    @Test func linkAliasResolvesAndConnects() throws {
        let server = try Self.startServer()
        defer {
            for n in ["linked-db", "linker"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            server.terminate()
            server.waitUntilExit()
        }
        try Self.alpine()
        let db: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "while :; do echo hello-db | nc -l -p 5432; done"]]
        #expect(try Self.call("POST", "/containers/create?name=linked-db", db).status == 201)
        #expect(try Self.call("POST", "/containers/linked-db/start").status == 204)

        let linker: [String: Any] = [
            "Image": "alpine:3.22",
            "Cmd": ["sh", "-c", "for h in db linked-db; do for i in $(seq 50); do nc $h 5432 </dev/null && break; sleep 0.2; done; done"],
            "HostConfig": ["Links": ["linked-db:db"]],
        ]
        #expect(try Self.call("POST", "/containers/create?name=linker", linker).status == 201)
        #expect((try Self.json("GET", "/containers/linker/json")["HostConfig"] as? [String: Any])?["Links"] as? [String] == ["/linked-db:/linker/db"])
        #expect(try Self.call("POST", "/containers/linker/start").status == 204)
        #expect(try Self.json("POST", "/containers/linker/wait")["StatusCode"] as? Int == 0)
        #expect(Fixture.words(Self.text(try Self.call("GET", "/containers/linker/logs?stdout=1&stderr=1").body)) == "hello-db hello-db")

        let bad = try Self.call("POST", "/containers/create", ["Image": "alpine:3.22", "HostConfig": ["Links": ["no-such-db:db"]]])
        #expect(bad.status == 400)
        let message = (try? JSONSerialization.jsonObject(with: bad.body) as? [String: Any])?["message"] as? String
        #expect(message == "could not get container for no-such-db: No such container: no-such-db")
    }

    // alpine:3.22 in the store, every test's image: pulled only when it is not there (a pull asks Docker
    // Hub each time, which answers 429 after many); what the pull answered, nil when there was none
    @discardableResult
    static func alpine() throws -> String? {
        if (try? call("GET", "/images/alpine:3.22/json"))?.status == 200 { return nil }
        return String(decoding: try call("POST", "/images/create?fromImage=alpine&tag=3.22").body, as: UTF8.self)
    }

    // the output bytes a container's log holds (its records: stream, time, length, then the bytes)
    static func logged(_ path: String) -> Int {
        guard let fh = FileHandle(forReadingAtPath: path) else { return 0 }
        defer { try? fh.close() }
        let end = (try? fh.seekToEnd()) ?? 0
        var total = 0
        var at: UInt64 = 0
        while true {
            try? fh.seek(toOffset: at)
            let h = fh.readData(ofLength: 13)
            if h.count < 13 { break }
            let n = Int(h[(h.startIndex + 9)..<(h.startIndex + 13)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
            if at + 13 + UInt64(n) > end { break }  // (a record being written: not yet)
            total += n
            at += 13 + UInt64(n)
        }
        return total
    }

    // POST /containers/NAME/attach?QUERY, its response's head read (the server has the attach by then: a
    // start after it waits for it); the connection, and the head
    static func attach(_ name: String, _ query: String) throws -> (Int32, Data) {
        let fd = try connect()
        send(fd, "POST /v1.52/containers/\(name)/attach?\(query) HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n", Data())
        var head = Data()
        var c: UInt8 = 0
        while !head.suffix(4).elementsEqual(Data("\r\n\r\n".utf8)) && read(fd, &c, 1) == 1 { head.append(c) }
        return (fd, head)
    }

    // the payload of a response's multiplexed frames (chunked or a hijacked stream's), in bytes; -1: no response
    static func payload(_ raw: Data, chunked: Bool) -> Int {
        var d = [UInt8](raw)
        guard let end = raw.range(of: Data("\r\n\r\n".utf8)) else { return -1 }
        d = Array(d[(end.upperBound - raw.startIndex)...])
        if chunked {
            var out: [UInt8] = []
            var i = 0
            while let nl = (i..<max(i, d.count - 1)).first(where: { d[$0] == 13 && d[$0 + 1] == 10 }),
                let n = Int(String(decoding: d[i..<nl], as: UTF8.self), radix: 16), n > 0, nl + 2 + n <= d.count
            {
                out += d[(nl + 2)..<(nl + 2 + n)]
                i = nl + 2 + n + 2
            }
            d = out
        }
        var total = 0
        var i = 0
        while i + 8 <= d.count {
            let n = Int(d[(i + 4)..<(i + 8)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
            total += min(n, d.count - i - 8)
            i += 8 + n
        }
        return total
    }

    // a client slower than the container's output (an attach, then logs) gets all of it, as Docker's does:
    // the output waits for it (it was dropped once 8 MB waited, the stream cut short)
    @Test func slowClientsGetAllTheOutput() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/big?force=1")
            Self.stopServer(server)
        }
        _ = try? Self.call("DELETE", "/containers/big?force=1")  // (one a run cut short left)
        try Self.alpine()
        let size = 20_000_000  // (the 8 MB that waited for a client, well past)
        #expect(try Self.call("POST", "/containers/create?name=big", ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "yes 0123456789abcdef | head -c \(size)"]]).status == 201)
        let (a, head) = try Self.attach("big", "stream=1&stdout=1&stderr=1")
        #expect(try Self.call("POST", "/containers/big/start").status == 204)
        sleep(2)
        let attached = Self.payload(head + Self.readAll(a), chunked: false)
        close(a)
        #expect(attached == size)
        let l = try Self.connect()
        Self.send(l, "GET /v1.52/containers/big/logs?stdout=1&stderr=1 HTTP/1.1\r\nHost: d\r\n\r\n", Data())
        shutdown(l, SHUT_WR)
        sleep(2)
        let logged = Self.payload(Self.readAll(l), chunked: true)
        close(l)
        #expect(logged == size)
    }

    // an AutoRemove container whose start fails is gone after the error, as Docker's: docker run --rm
    // waits for its removal after the error, and waited for ever
    @Test func autoRemoveStartFailure() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/norun?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["true"], "WorkingDir": "/etc/hostname", "HostConfig": ["AutoRemove": true]]
        #expect(try Self.call("POST", "/containers/create?name=norun", body).status == 201)
        let start = try Self.call("POST", "/containers/norun/start")
        #expect(start.status >= 400, "\(start.status) \(Self.text(start.body))")
        #expect(try Self.call("GET", "/containers/norun/json").status == 404)
    }

    // docker run --rm's requests: all the output, the exit code from a wait for the removal, then nothing left
    // of the container and its name free at once; the same when docker rm -f races the container's own end
    @Test func autoRemoveOutputExitCodeAndName() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/auto?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let home = try Self.resolvedHome()
        func round(_ script: String, _ during: (String) throws -> Void) throws -> (code: Int?, output: String) {
            let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", script], "HostConfig": ["AutoRemove": true]]
            let made = try Self.json("POST", "/containers/create?name=auto", body)
            let id = try #require(made["Id"] as? String, "\(made)")
            nonisolated(unsafe) var output = ""
            nonisolated(unsafe) var code: Int?
            let g = DispatchGroup()
            g.enter()
            Thread.detachNewThread {
                output = ((try? Self.hijack("/containers/\(id)/attach?stream=1&stdout=1&stderr=1", [String: Any](), stdin: "")) ?? []).map { $0.1 }.joined()
                g.leave()
            }
            g.enter()
            Thread.detachNewThread {
                code = (try? Self.json("POST", "/containers/\(id)/wait?condition=removed"))?["StatusCode"] as? Int
                g.leave()
            }
            usleep(50_000)  // (both there before the start, as the CLI's)
            #expect(try Self.call("POST", "/containers/\(id)/start").status == 204)
            try during(id)
            #expect(g.wait(timeout: .now() + 30) == .success, "the wait or the attach did not end")
            #expect(try Self.call("GET", "/containers/\(id)/json").status == 404)
            #expect(!FileManager.default.fileExists(atPath: "\(home)/store.noindex/c/\(id.prefix(12))"))
            return (code, output)
        }
        for k in 1...8 {
            let r = try round("seq 1 2000; exit \(k)") { _ in }
            #expect(r.code == k && r.output == (1...2000).map { "\($0)\n" }.joined(), "\(k): \(String(describing: r.code)) \(r.output.count) bytes")
        }
        for k in 0..<8 {
            let r = try round(k < 2 ? "sleep 60" : "exit 5") { id in
                usleep(UInt32(k) * 15_000)
                let s = try Self.call("DELETE", "/containers/\(id)?force=1").status
                #expect([204, 404, 409].contains(s), "\(s)")
            }
            #expect(r.code == 137 || (k >= 2 && r.code == 5), "\(k): \(String(describing: r.code))")
        }
    }

    // logs of output with no newline (one line, tens of MB): in time its size's, not its square's (each
    // 32 KB of it joined to all before it: 64 MB 53 times 8 MB's time)
    @Test func logsOfOneLongLineInLinearTime() throws {
        let server = try Self.startServer()
        let sizes = [8_000_000, 64_000_000]
        defer {
            for n in sizes { _ = try? Self.call("DELETE", "/containers/line\(n)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        var took: [Double] = []
        for n in sizes {
            _ = try? Self.call("DELETE", "/containers/line\(n)?force=1")  // (one a run cut short left)
            #expect(try Self.call("POST", "/containers/create?name=line\(n)", ["Image": "alpine:3.22", "Cmd": ["head", "-c", "\(n)", "/dev/zero"]]).status == 201)
            #expect(try Self.call("POST", "/containers/line\(n)/start").status == 204)
            #expect(try Self.json("POST", "/containers/line\(n)/wait")["StatusCode"] as? Int == 0)
            let fd = try Self.connect()
            var tv = timeval(tv_sec: 120, tv_usec: 0)  // (a read waiting longer: the old way, failed rather than waited for)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            let t0 = Date()
            Self.send(fd, "GET /v1.52/containers/line\(n)/logs?stdout=1&stderr=1 HTTP/1.1\r\nHost: d\r\n\r\n", Data())
            shutdown(fd, SHUT_WR)
            let got = Self.payload(Self.readAll(fd), chunked: true)
            took.append(Date().timeIntervalSince(t0))
            close(fd)
            #expect(got == n)
        }
        // 8 times the size: 8 times the time (64 the square's), slack for what is fixed and for a loaded machine
        #expect(took[1] < 24 * took[0] + 5, "\(took)")
    }

    // an attached client that does not read holds the output up, not the container's stop; and one
    // attached with the log (logs=1) while the output goes on gets each line once, the log's then the rest
    // an attach with the log (logs=1) by a client that does not read yet: the whole log, as Docker's, sent as
    // it reads (80 MB here: never held whole, nor the client dropped)
    @Test func attachWithALargeLog() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/biglog?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        _ = try? Self.call("DELETE", "/containers/biglog?force=1")  // (one a run cut short left)
        let size = 80_000_000
        // (running on after its output: the log sent by its monitor)
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "yes 0123456789abcdef | head -c \(size); sleep 60"]]
        #expect(try Self.call("POST", "/containers/create?name=biglog", body).status == 201)
        #expect(try Self.call("POST", "/containers/biglog/start").status == 204)
        // all of its output in the log (its records' bytes counted), the container running still
        let log = try #require(try Self.json("GET", "/containers/biglog/json")["LogPath"] as? String)
        var logged = 0
        for _ in 0..<600 where logged < size {
            logged = Self.logged(log)
            if logged < size { usleep(100_000) }
        }
        try #require(logged == size, "\(logged) of \(size) in the log")
        let state = try Self.json("GET", "/containers/biglog/json")["State"] as? [String: Any]
        try #require(state?["Running"] as? Bool == true)
        let (slow, h1) = try Self.attach("biglog", "logs=1&stream=0&stdout=1&stderr=1")
        sleep(3)  // (the log read a piece at a time, waiting for the client meanwhile)
        let late = Self.payload(h1 + Self.readAll(slow), chunked: false)
        close(slow)
        #expect(late == size, "\(late)")
        // one that reads at once: all of it too
        let (fast, h2) = try Self.attach("biglog", "logs=1&stream=0&stdout=1&stderr=1")
        let whole = Self.payload(h2 + Self.readAll(fast), chunked: false)
        close(fast)
        #expect(whole == size, "\(whole)")
    }

    @Test func stopWithAStuckClientAndAttachWithTheLog() throws {
        let server = try Self.startServer()
        defer {
            for n in ["stuck", "count"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        for n in ["stuck", "count"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }  // (ones a run cut short left)
        #expect(try Self.call("POST", "/containers/create?name=stuck", ["Image": "alpine:3.22", "Cmd": ["yes"]]).status == 201)
        let (s, _) = try Self.attach("stuck", "stream=1&stdout=1&stderr=1")
        #expect(try Self.call("POST", "/containers/stuck/start").status == 204)
        sleep(2)  // (the client's 8 MB and more waiting by now)
        let t0 = Date()
        let stop = try Self.connect()
        var tv = timeval(tv_sec: 60, tv_usec: 0)  // (a stop held up: failed, not waited for)
        setsockopt(stop, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        Self.send(stop, "POST /v1.52/containers/stuck/stop?t=1 HTTP/1.1\r\nHost: d\r\nContent-Length: 0\r\n\r\n", Data())
        shutdown(stop, SHUT_WR)
        let answer = String(decoding: Self.readAll(stop), as: UTF8.self)
        close(stop)
        close(s)
        #expect(answer.hasPrefix("HTTP/1.1 204") && Date().timeIntervalSince(t0) < 30, "\(answer.prefix(40)) \(Date().timeIntervalSince(t0))")

        let n = 20000
        let script = "i=0; while [ $i -lt \(n) ]; do i=$((i+1)); echo $i; [ $((i % 1000)) = 0 ] && sleep 0.2; done; true"
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", script]]
        #expect(try Self.call("POST", "/containers/create?name=count", body).status == 201)
        #expect(try Self.call("POST", "/containers/count/start").status == 204)
        usleep(500_000)  // (some of it in the log by now, the rest to come: 4 s of it)
        let (c, _) = try Self.attach("count", "logs=1&stream=1&stdout=1&stderr=1")
        let got = Self.text(Self.readAll(c))  // (the frames: the head read already)
        close(c)
        let want = (1...n).map { "\($0)\n" }.joined()
        #expect(got == want, "\(got.count) bytes of \(want.count), from \(got.prefix(12))")
    }

    // --security-opt seccomp=FILE: the profile on the container's processes and an exec's, as Docker on arm64 Linux
    // answers secprof.c's calls under secprof.json (each rule's errno, its tests of the arguments, its includes and
    // excludes, KILL_PROCESS); a profile Docker refuses, refused at the create; unconfined (and none): no filter
    // stdin with none given (no -i): /dev/null, read and write for the container's process and read only for an
    // exec's, as Docker 29's on Linux (O_LARGEFILE: opened by its path); stdout and stderr pipes; the image's
    // file, directory and O_PATH descriptor (O_LARGEFILE, O_PATH's aside)
    @Test func stdinWithoutInput() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/flags?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let bind = "\(Fixture.root)/tmp/dockless-tests/stdflags:/stdflags:ro"
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "/stdflags; sleep 30"], "HostConfig": ["Binds": [bind]]]
        #expect(try Self.call("POST", "/containers/create?name=flags", body).status == 201)
        #expect(try Self.call("POST", "/containers/flags/start").status == 204)
        func logs() throws -> String { Self.text(try Self.call("GET", "/containers/flags/logs?stdout=1").body) }
        for _ in 0..<100 where try !logs().contains("path=") { usleep(50_000) }
        #expect(try logs() == "0=0x20002 1=0x1 2=0x1 null-r=0x20000 null-w=0x20001\nfile=0x20000 dir=0x24000 path=0x200000\n")
        let eid = try Self.json("POST", "/containers/flags/exec", ["Cmd": ["/stdflags"], "AttachStdout": true, "AttachStderr": true])["Id"] as? String ?? ""
        let frames = try Self.hijack("/exec/\(eid)/start", ["Detach": false, "Tty": false], stdin: "")
        #expect(frames.filter { $0.0 == 1 }.map { $0.1 }.joined() == "0=0x20000 1=0x1 2=0x1 null-r=0x20000 null-w=0x20001\nfile=0x20000 dir=0x24000 path=0x200000\n", "\(frames)")
    }

    // docker run -v ~:/x:ro, dockless's own data under ~: the image's files and the container's keep their own places,
    // and the container stays writable
    @Test func aMountThatHoldsTheStore() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/holds?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let script = """
            readlink /proc/self/exe; cd /tmp; readlink /proc/self/cwd; exec 3</etc/passwd; readlink /proc/self/fd/3
            exec 4>/tmp/new; readlink /proc/self/fd/4; echo a >>/etc/passwd && chmod 600 /etc/group && echo wrote
            test -d /x/store.noindex && echo seen; (echo b >/x/none) 2>/dev/null || echo refused
            chmod 700 /x/store.noindex/c/$HOSTNAME*/data/ 2>/dev/null || echo refused
            """
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", script], "HostConfig": ["Binds": ["\(try Self.resolvedHome()):/x:ro"]]]
        try #require(Self.call("POST", "/containers/create?name=holds", body).status == 201)
        try #require(Self.call("POST", "/containers/holds/start").status == 204)
        #expect(try Self.json("POST", "/containers/holds/wait")["StatusCode"] as? Int == 0)
        let logs = Self.text(try Self.call("GET", "/containers/holds/logs?stdout=1&stderr=1").body)
        #expect(Fixture.words(logs) == "/bin/busybox /tmp /etc/passwd /tmp/new wrote seen refused refused", "\(logs)")
    }

    @Test func gpuDiscovery() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        func run(_ name: String, _ cmd: [String], _ hc: [String: Any]) throws {
            let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": cmd, "HostConfig": hc]
            try #require(Self.call("POST", "/containers/create?name=\(name)", body).status == 201)
            defer { _ = try? Self.call("DELETE", "/containers/\(name)?force=1") }
            try #require(Self.call("POST", "/containers/\(name)/start").status == 204)
            #expect(try Self.json("POST", "/containers/\(name)/wait")["StatusCode"] as? Int == 0)
        }
        try run("nogpu", ["sh", "-c", "test ! -e /dev/dri"], [:])
        let override = ProcessInfo.processInfo.environment["DOCKLESS_GPU"] ?? ""
        let dir = override.isEmpty ? URL(fileURLWithPath: Fixture.binary).resolvingSymlinksInPath().deletingLastPathComponent().path : override
        guard ["libgfxstream_backend.dylib", "libvulkan_kosmickrisp.dylib"].allSatisfy({ FileManager.default.isReadableFile(atPath: "\(dir)/\($0)") }) else { return }
        let bind = "\(Fixture.root)/tmp/dockless-tests/gpudiscovery:/gpudiscovery:ro"
        try run("gpu", ["sh", "-ec", "test -c /dev/dri/renderD128; /gpudiscovery"], ["Binds": [bind], "Devices": [["PathOnHost": "/dev/dri"]]])
    }

    // HostConfig.Init (docker run --init): docker-init (tini, make init's) the first process, read-only at /sbin/docker-init,
    // the command its child, which it reaps the orphans of (issue #6's program; the same on Docker); the command as it
    // was given in inspect, the exit a signal's as tini passes it on
    // (with make integration's bin/docker-init beside the dockless tested: not a DOCKLESS elsewhere without one)
    @Test(.enabled(if: FileManager.default.isExecutableFile(atPath: ((Fixture.binary as NSString).deletingLastPathComponent as NSString).appendingPathComponent("docker-init"))))
    func initReapsOrphans() throws {
        let server = try Self.startServer()
        defer {
            for n in ["init", "noinit", "initterm", "initexec"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        let bind = "\(Fixture.root)/tmp/dockless-tests/orphan:/orphan:ro"
        for (name, initGiven) in [("init", true), ("noinit", false)] {
            let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["/orphan"], "HostConfig": ["Binds": [bind], "Init": initGiven]]
            #expect(try Self.call("POST", "/containers/create?name=\(name)", body).status == 201)
            #expect(try Self.call("POST", "/containers/\(name)/start").status == 204)
            #expect(try Self.json("POST", "/containers/\(name)/wait")["StatusCode"] as? Int == 0)
        }
        #expect(Self.text(try Self.call("GET", "/containers/init/logs?stdout=1").body) == "PID 1: docker-init\norphan: gone\n")
        #expect(Self.text(try Self.call("GET", "/containers/noinit/logs?stdout=1").body) == "PID 1: orphan\norphan: state=Z ppid=1\n")
        let ins = try Self.json("GET", "/containers/init/json")
        #expect(ins["Path"] as? String == "/orphan")
        #expect((ins["HostConfig"] as? [String: Any])?["Init"] as? Bool == true)
        let body: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sh", "-c", "ls -l /sbin/docker-init; cat /proc/1/cmdline | tr '\\0' ' '; echo; kill -TERM $$"], "HostConfig": ["Init": true],
        ]
        #expect(try Self.call("POST", "/containers/create?name=initterm", body).status == 201)
        #expect(try Self.call("POST", "/containers/initterm/start").status == 204)
        #expect(try Self.json("POST", "/containers/initterm/wait")["StatusCode"] as? Int == 143)
        let out = Self.text(try Self.call("GET", "/containers/initterm/logs?stdout=1").body)
        #expect(
            out.hasPrefix("-rwxr-xr-x")
                && out.hasSuffix(" /sbin/docker-init\n/sbin/docker-init -- sh -c ls -l /sbin/docker-init; cat /proc/1/cmdline | tr '\\0' ' '; echo; kill -TERM $$ \n"), "\(out)")
        #expect(try Self.json("GET", "/info")["InitBinary"] as? String == "docker-init")
        // an exec's engine sees it there too, as the container's mounts
        // and a health check's, from its first run (made with it)
        let ns = 1_000_000_000
        let sleeper: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sleep", "30"], "HostConfig": ["Init": true],
            "Healthcheck": ["Test": ["CMD", "/sbin/docker-init", "--version"], "Interval": ns, "StartInterval": ns, "Retries": 1],
        ]
        #expect(try Self.call("POST", "/containers/create?name=initexec", sleeper).status == 201)
        #expect(try Self.call("POST", "/containers/initexec/start").status == 204)
        let eid = try Self.json("POST", "/containers/initexec/exec", ["Cmd": ["/sbin/docker-init", "--version"], "AttachStdout": true])["Id"] as? String ?? ""
        let frames = try Self.hijack("/exec/\(eid)/start", ["Detach": false, "Tty": false], stdin: "")
        #expect(frames.filter { $0.0 == 1 }.map { $0.1 }.joined() == "tini version 0.19.0 - git.de40ad0\n", "\(frames)")
        func health() throws -> String? { ((try Self.json("GET", "/containers/initexec/json")["State"] as? [String: Any])?["Health"] as? [String: Any])?["Status"] as? String }
        for _ in 0..<100 where try health() == "starting" { usleep(100_000) }
        #expect(try health() == "healthy")
    }

    @Test func seccompProfile() throws {
        let server = try Self.startServer()
        defer {
            for n in ["prof", "plain"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        let guest = "\(Fixture.repo)/Tests/IntegrationTests/Guest"
        let profile = try JSONSerialization.jsonObject(with: try Data(contentsOf: URL(fileURLWithPath: "\(guest)/secprof.json")))
        let opt = "seccomp=" + String(decoding: try JSONSerialization.data(withJSONObject: profile), as: UTF8.self)  // (as the CLI sends the file)
        let bind = "\(Fixture.root)/tmp/dockless-tests/secprof:/secprof:ro"
        let want =
            [
                "mkdirat -13", "unlinkat -30", "getpriority 0:0 99:-1", "setpriority 3:0 6:-22", "getpgid 0x1234:-11 0:0", "getsid 0:-12 4000000:-3",
                "sched_getscheduler 2^32:-9 2^32+1:0", "sched_getparam big:-10 0:0", "kill 0:0 99:-4", "getcwd 0", "uname 0", "fchmodat -2", "acct signal 31",
            ].joined(separator: "\n") + "\n"
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "/secprof; sleep 30"], "HostConfig": ["SecurityOpt": [opt], "Binds": [bind]]]
        #expect(try Self.call("POST", "/containers/create?name=prof", body).status == 201)
        #expect(try Self.call("POST", "/containers/prof/start").status == 204)
        func logs() throws -> String { Self.text(try Self.call("GET", "/containers/prof/logs?stdout=1&stderr=1").body) }
        for _ in 0..<100 where try !logs().contains("acct") { usleep(50_000) }
        let got = try logs()
        #expect(got == want, "\(got)")
        // an exec: the container's profile on it too
        let eid = try Self.json("POST", "/containers/prof/exec", ["Cmd": ["sh", "-c", "mkdir /tmp/x"], "AttachStdout": true, "AttachStderr": true])["Id"] as? String ?? ""
        let frames = try Self.hijack("/exec/\(eid)/start", ["Detach": false, "Tty": false], stdin: "")
        #expect(frames.filter { $0.0 == 2 }.map { $0.1 }.joined() == "mkdir: can't create directory '/tmp/x': Permission denied\n", "\(frames)")
        // refused: both architectures and archMap, a user notification, an op Docker has not
        for (bad, why) in [
            (#"{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_AARCH64"],"archMap":[]}"#, "'architectures' and 'archMap'"),
            (#"{"defaultAction":"SCMP_ACT_NOTIFY"}"#, "SCMP_ACT_NOTIFY"),
            (#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":1,"op":"SCMP_CMP_ODD"}]}]}"#, "SCMP_CMP_ODD"),
        ] {
            let r = try Self.call("POST", "/containers/create", ["Image": "alpine:3.22", "HostConfig": ["SecurityOpt": ["seccomp=" + bad]]])
            #expect(r.status == 400 && Self.text(r.body).contains("Decoding seccomp profile failed") && Self.text(r.body).contains(why), "\(Self.text(r.body))")
        }
        // unconfined: the calls as they are, none refused
        let plain: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sh", "-c", "grep ^Seccomp: /proc/self/status; mkdir /tmp/y && echo made"],
            "HostConfig": ["SecurityOpt": ["seccomp=unconfined"]],
        ]
        #expect(try Self.call("POST", "/containers/create?name=plain", plain).status == 201)
        #expect(try Self.call("POST", "/containers/plain/start").status == 204)
        #expect(try Self.json("POST", "/containers/plain/wait")["StatusCode"] as? Int == 0)
        #expect(Fixture.words(Self.text(try Self.call("GET", "/containers/plain/logs?stdout=1").body)) == "Seccomp: 0 made")
    }

    // any Linux signal reaches the guest (real-time ones too); pause freezes it; stats count it
    @Test func signalsPauseAndStats() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/sig?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let body: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sh", "-c", "trap 'echo usr2' USR2; trap 'echo rt40' 40; i=0; while :; do i=$((i+1)); echo $i > /n; sleep 0.05; done"],
        ]
        #expect(try Self.call("POST", "/containers/create?name=sig", body).status == 201)
        #expect(try Self.call("POST", "/containers/sig/start").status == 204)
        func logs() throws -> String { Self.text(try Self.call("GET", "/containers/sig/logs?stdout=1").body) }
        func wait(_ cond: () throws -> Bool) rethrows -> Bool {  // (up to 5 s; asked no more once it holds)
            for _ in 0..<100 {
                if try cond() { return true }
                usleep(50_000)
            }
            return try cond()
        }
        func counter() throws -> Int {
            let r = try Self.call("GET", "/containers/sig/archive?path=/n")
            let tar = "\(Fixture.data)/n.tar"
            try r.body.write(to: URL(fileURLWithPath: tar))
            return Int(Fixture.words(Fixture.run("/usr/bin/tar", ["-xOf", tar, "n"]).stdout)) ?? -1
        }
        // (the loop counting: its traps set, however long the start took under load; a USR2 before would end it)
        #expect(try wait { try counter() > 0 })
        #expect(try Self.call("POST", "/containers/sig/kill?signal=SIGUSR2").status == 204)
        #expect(try wait { try logs() == "usr2\n" })
        #expect(try Self.call("POST", "/containers/sig/kill?signal=SIGRTMIN%2B6").status == 204)
        #expect(try wait { try logs() == "usr2\nrt40\n" })
        // paused: the counter stands still; unpaused: it goes on
        #expect(try Self.call("POST", "/containers/sig/pause").status == 204)
        #expect(try Self.json("GET", "/containers/sig/json")["State"].map { ($0 as? [String: Any])?["Paused"] as? Bool } == true)
        let a = try counter()
        usleep(500_000)
        #expect(try counter() == a)
        #expect(try Self.call("POST", "/containers/sig/unpause").status == 204)
        let goes = try wait { try counter() > a }
        let state = goes ? "" : "\(try counter()) \(try Self.json("GET", "/containers/sig/json")["State"] ?? "") \(try logs())"
        #expect(goes, "paused at \(a), then \(state)")
        let st = try Self.json("GET", "/containers/sig/stats?stream=false&one-shot=true")
        #expect(((st["cpu_stats"] as? [String: Any])?["cpu_usage"] as? [String: Any])?["total_usage"] as? Int ?? 0 > 0)
        #expect((st["memory_stats"] as? [String: Any])?["usage"] as? Int ?? 0 > 1 << 20)
    }

    // a tar of entries (name, contents; a name ending in "/" a directory), as Linux's tar makes one: names
    // the Mac's file system would fold together kept apart
    static func tar(_ entries: [(String, String)]) -> Data {
        var out = Data()
        for (name, body) in entries {
            var h = [UInt8](repeating: 0, count: 512)
            func put(_ s: String, _ at: Int) { for (i, b) in s.utf8.enumerated() { h[at + i] = b } }
            let dir = name.hasSuffix("/")
            put(name, 0)
            put(dir ? "0000755" : "0000644", 100)
            put("0000000", 108)
            put("0000000", 116)
            put(String(format: "%011o", dir ? 0 : body.utf8.count), 124)
            put("00000000000", 136)
            h[156] = dir ? UInt8(ascii: "5") : UInt8(ascii: "0")
            put("ustar", 257)
            h[263] = UInt8(ascii: "0")
            h[264] = UInt8(ascii: "0")
            for i in 148..<156 { h[i] = 32 }
            put(String(format: "%06o", h.reduce(0) { $0 + Int($1) }), 148)
            h[154] = 0
            out += Data(h)
            if !dir {
                out += Data(body.utf8)
                out += Data(count: (512 - body.utf8.count % 512) % 512)
            }
        }
        return out + Data(count: 1024)
    }
    // the names in a tar (no PAX records in these)
    static func tarNames(_ d: Data) -> [String] {
        var names: [String] = []
        var at = 0
        let b = [UInt8](d)
        while at + 512 <= b.count, b[at] != 0 {
            names.append(String(decoding: b[at..<(at + 100)].prefix { $0 != 0 }, as: UTF8.self))
            let size = Int(String(decoding: b[(at + 124)..<(at + 135)].prefix { $0 != 0 }, as: UTF8.self), radix: 8) ?? 0
            at += 512 + (size + 511) / 512 * 512
        }
        return names
    }

    @Test func relativeCommandSearch() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/relative?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        for path in [".:bin", ":missing"] {
            let body: [String: Any] = [
                "Image": "alpine:3.22", "WorkingDir": "/bin", "Env": ["PATH=" + path],
                "Cmd": ["sh", "-c", "pwd; exec /bin/sleep 60"],
            ]
            try #require(try Self.call("POST", "/containers/create?name=relative", body).status == 201)
            try #require(try Self.call("POST", "/containers/relative/start").status == 204)
            for (dir, cmd) in [("/bin", ["sh", "-c", "pwd"]), ("/usr", ["env", "/bin/sh", "-c", "pwd"])] {
                let exec: [String: Any] = ["Cmd": cmd, "WorkingDir": dir, "Env": ["PATH=" + path + ":bin"], "AttachStdout": true]
                let id = try #require(try Self.json("POST", "/containers/relative/exec", exec)["Id"] as? String)
                let frames = try Self.hijack("/exec/\(id)/start", ["Detach": false, "Tty": false], stdin: "")
                #expect(frames.filter { $0.0 == 1 }.map { $0.1 }.joined() == dir + "\n")
            }
            #expect(Self.text(try Self.call("GET", "/containers/relative/logs?stdout=1").body) == "/bin\n")
            #expect(try Self.call("DELETE", "/containers/relative?force=1").status == 204)
        }
    }

    // names relative to a directory in /proc, and ".." out of it, where the container's names are the store's
    @Test func procDirectoryInNameStore() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/procdir?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let bind = "\(Fixture.root)/tmp/dockless-tests/procdir:/procdir:ro"
        let script = "/procdir; cd /proc; ls -d ../etc ../../bin 1/../../usr; cd /proc/1; ls ../.. | grep -c -e names.db -e data; pwd -P; cat /proc/1/../../etc/alpine-release"
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", script], "HostConfig": ["Binds": [bind]]]
        try #require(try Self.call("POST", "/containers/create?name=procdir", body).status == 201)
        try #require(try Self.call("POST", "/containers/procdir/start").status == 204)
        _ = try Self.call("POST", "/containers/procdir/wait")
        let log = Self.text(try Self.call("GET", "/containers/procdir/logs?stdout=1&stderr=1").body)
        #expect(log.hasPrefix(ContainerTests2.procDirectory + "../../bin\n../etc\n1/../../usr\n0\n/proc/1\n3.22"), "\(log)")
    }

    @Test func gnuTarExtractsNestedDirectoriesInNameStore() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/tar-round-trip?force=1")
            Self.stopServer(server)
        }
        let image = "ubuntu:24.04"
        if try Self.call("GET", "/images/\(image)/json").status != 200 {
            _ = try Self.call("POST", "/images/create?fromImage=ubuntu&tag=24.04")
        }
        let script = """
            set -e
            mkdir -p /build/a/b
            echo x > /build/a/b/f1
            cd /
            tar cf /t.tar build
            mkdir /x
            cd /x
            tar xf /t.tar
            cat build/a/b/f1
            perl -e 'syscall(262, 0, 0)' || true
            """
        let body: [String: Any] = ["Image": image, "Cmd": ["/bin/sh", "-c", script]]
        try #require(try Self.call("POST", "/containers/create?name=tar-round-trip", body).status == 201)
        try #require(try Self.call("POST", "/containers/tar-round-trip/start").status == 204)
        let status = try Self.json("POST", "/containers/tar-round-trip/wait")["StatusCode"] as? Int
        let log = Self.text(try Self.call("GET", "/containers/tar-round-trip/logs?stdout=1&stderr=1").body)
        #expect(status == 0, "\(log)")
        #expect(log == "x\n")
        let unsupported = Fixture.run(Fixture.binary, ["unsupported", "tar-round-trip"], env: ["DOCKLESS_HOME": Self.home])
        #expect(unsupported.status == 0, "\(unsupported.stderr)")
        #expect(unsupported.stdout.contains("syscall\tfanotify_init\tperl"))  // (a call the engine lacks, by name)
    }

    @Test func archiveIntoRunningLegacyRoot() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/livecp?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let script = """
            test ! -e /tmp/added && echo ready
            for i in $(seq 1 100); do
                if test -e /tmp/added; then cat /tmp/added; exit; fi
                sleep 0.05
            done
            exit 1
            """
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", script]]
        let made = try Self.json("POST", "/containers/create?name=livecp", body)
        let id = try #require(made["Id"] as? String).prefix(12)
        let home = try Self.resolvedHome()
        let root = "\(home)/c/\(id)/rootfs"
        try FileManager.default.removeItem(atPath: "\(home)/store.noindex/c/\(id)")
        try FileManager.default.createDirectory(atPath: root + "/dev/pts", withIntermediateDirectories: true)
        try #require(try Self.call("POST", "/containers/livecp/start").status == 204)
        func logs() throws -> String { Self.text(try Self.call("GET", "/containers/livecp/logs?stdout=1").body) }
        for _ in 0..<100 {
            if try logs().contains("ready") { break }
            usleep(20_000)
        }
        try #require(try logs().contains("ready"))
        let pages = [0, 1].map { dkl_test_root_open(root, Int32($0), 0) }
        defer { for fd in pages where fd >= 0 { close(fd) } }
        try #require(pages.allSatisfy { $0 >= 0 })
        let fd = try Self.connect()
        let t = Self.tar([("added", "visible\n")])
        Self.send(fd, "PUT /v1.52/containers/livecp/archive?path=/tmp HTTP/1.1\r\nHost: d\r\nContent-Type: application/x-tar\r\nContent-Length: \(t.count)\r\n\r\n", t)
        shutdown(fd, SHUT_WR)
        let resp = String(decoding: Self.readAll(fd), as: UTF8.self)
        close(fd)
        #expect(resp.hasPrefix("HTTP/1.1 200"), "\(resp)")
        #expect(try Self.json("POST", "/containers/livecp/wait")["StatusCode"] as? Int == 0)
        #expect(try logs().contains("visible"))
        for (i, old) in pages.enumerated() {
            let current = dkl_test_root_open(root, Int32(i), 0)
            try #require(current >= 0)
            defer { close(current) }
            let p = try #require(mmap(nil, 4096, PROT_READ, MAP_SHARED, old, 0))
            try #require(p != MAP_FAILED)
            defer { munmap(p, 4096) }
            let before = p.load(as: UInt32.self)
            #expect(root_touch_fd(current, 0) == 0)
            #expect(p.load(as: UInt32.self) == before &+ 1)
        }
    }

    @Test func layerlessContainer() throws {
        let server = try Self.startServer()
        defer {
            for name in ["bare", "tools"] { _ = try? Self.call("DELETE", "/containers/\(name)?force=1") }
            _ = try? Self.call("DELETE", "/images/bare:1")
            Self.stopServer(server)
        }
        func upload(_ request: String, _ data: Data) throws -> String {
            let fd = try Self.connect()
            defer { close(fd) }
            Self.send(fd, "\(request) HTTP/1.1\r\nHost: d\r\nContent-Type: application/x-tar\r\nContent-Length: \(data.count)\r\n\r\n", data)
            shutdown(fd, SHUT_WR)
            return String(decoding: Self.readAll(fd), as: UTF8.self)
        }
        try Self.alpine()
        try Self.build("bare:1", "FROM scratch\nCMD [\"/bin/sleep\", \"60\"]\n")
        try #require(Self.call("POST", "/containers/create?name=bare", ["Image": "bare:1"]).status == 201)
        try #require(Self.call("POST", "/containers/create?name=tools", ["Image": "alpine:3.22", "Cmd": ["true"]]).status == 201)
        let put = "PUT /v1.52/containers/bare/archive?path=/"
        for dir in ["bin", "lib"] {
            let files = try Self.call("GET", "/containers/tools/archive?path=/\(dir)")
            try #require(files.status == 200)
            try #require(upload(put, files.body).hasPrefix("HTTP/1.1 200"))
        }
        try #require(upload(put, Self.tar([("n/", ""), ("n/A", "one"), ("n/a", "two")])).hasPrefix("HTTP/1.1 200"))
        for action in ["start", "restart?t=1"] {
            try #require(Self.call("POST", "/containers/bare/\(action)").status == 204)
            let cmd: [String: Any] = ["Cmd": ["/bin/cat", "/n/A", "/n/a"], "AttachStdout": true]
            let id = try #require(Self.json("POST", "/containers/bare/exec", cmd)["Id"] as? String)
            let out = try Self.hijack("/exec/\(id)/start", ["Detach": false, "Tty": false], stdin: "")
            #expect(out.map { $0.1 }.joined() == "onetwo")
        }
        let got = try Self.call("GET", "/containers/bare/archive?path=/n")
        #expect(Self.tarNames(got.body).sorted() == ["n/", "n/A", "n/a"])
        #expect(try Self.call("DELETE", "/containers/bare?force=1").status == 204)
    }

    // docker cp into and out of a container: names that differ only in case, as Linux keeps them
    @Test func archivesKeepLinuxNames() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/cpn?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "cd /tmp/in && ls && cat Makefile makefile"]]
        #expect(try Self.call("POST", "/containers/create?name=cpn", body).status == 201)
        let fd = try Self.connect()
        let t = Self.tar([("in/", ""), ("in/Makefile", "upper\n"), ("in/makefile", "lower\n")])
        Self.send(fd, "PUT /v1.52/containers/cpn/archive?path=/tmp HTTP/1.1\r\nHost: d\r\nContent-Type: application/x-tar\r\nContent-Length: \(t.count)\r\n\r\n", t)
        shutdown(fd, SHUT_WR)
        let resp = String(decoding: Self.readAll(fd), as: UTF8.self)
        close(fd)
        #expect(resp.hasPrefix("HTTP/1.1 200"), "\(resp)")
        #expect(try Self.call("POST", "/containers/cpn/start").status == 204)
        #expect(try Self.json("POST", "/containers/cpn/wait")["StatusCode"] as? Int == 0)
        #expect(Fixture.words(Self.text(try Self.call("GET", "/containers/cpn/logs?stdout=1&stderr=1").body)) == "Makefile makefile upper lower")
        let got = try Self.call("GET", "/containers/cpn/archive?path=/tmp/in")
        #expect(got.status == 200)
        #expect(Self.tarNames(got.body).sorted() == ["in/", "in/Makefile", "in/makefile"])
    }

    // Adapt testBuild, testBuildAlias and testBuildStdin to our server and cached Alpine fixture.
    // https://github.com/docker/buildx/blob/v0.39.0/tests/build.go
    @Test func buildKitBuildx() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let recipe = """
            FROM alpine:3.22 AS stage
            COPY input /input
            RUN cp /input /output
            FROM scratch
            COPY --from=stage /output /output
            """
        let files = ["input": "payload"]
        try Self.build("", recipe, files: files)
        try Self.build("", recipe, files: files, command: "b")
        try Self.build("", recipe, options: ["--progress=quiet", "-f-"], files: files, stdin: true)
    }

    @Test func buildKitCopyOptionsAndWorkdir() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let recipe = """
            FROM alpine:3.22
            COPY --chown=1000:1001 --chmod=640 package*.json /app/
            COPY --chown=daemon:daemon --chmod=u=rw,go=r a.txt /owned
            COPY --exclude=b.txt . /selected/
            RUN set -e; test "$(stat -c %u:%g:%a /app/package.json)" = 1000:1001:640; \
                test "$(stat -c %u:%g:%a /app/package-lock.json)" = 1000:1001:640; \
                test "$(stat -c %u:%g:%a /owned)" = "$(id -u daemon):$(id -g daemon):644"; \
                grep payload /selected/a.txt; test ! -e /selected/b.txt
            USER 1000
            WORKDIR /tmp/work/sub
            RUN test -w . && test -w .. && test "$(stat -c %u /tmp)" = 0 && touch ok
            """
        try Self.build("", recipe, options: ["--no-cache"], files: ["package.json": "{}", "package-lock.json": "{}", "a.txt": "payload", "b.txt": "other"])
    }

    @Test func buildKitCopyStagePatterns() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let recipe = """
            FROM alpine:3.22 AS source
            RUN mkdir -p /src/one /src/two && echo upper >/src/one/Makefile && echo lower >/src/one/makefile && \
                echo hidden >/src/one/.hidden && echo omit >/src/two/omit && echo hello >/src/two/a.txt
            FROM alpine:3.22
            COPY --from=source --exclude=two/omit /src/ /selected/
            COPY --from=source /src/*/*.txt /matched/
            COPY --from=source /src/one/.* /hidden/
            COPY --from=source --parents /src/./two/a.txt /parents/
            RUN set -e; grep upper /selected/one/Makefile; grep lower /selected/one/makefile; \
                test ! -e /selected/two/omit; grep hello /matched/a.txt; grep hidden /hidden/.hidden; \
                grep hello /parents/two/a.txt; test ! -e /parents/two/omit; test ! -e /parents/one
            """
        try Self.build("", recipe, options: ["--no-cache"])
    }

    @Test func buildKitProxyEnvironment() throws {
        let server = try Self.startServer()
        let tag = "proxy-test:1"
        defer {
            _ = try? Self.call("DELETE", "/images/" + tag)
            Self.stopServer(server)
        }
        try Self.alpine()
        let recipe = """
            FROM alpine:3.22
            RUN test -n "$HTTP_PROXY" && test "$HTTP_PROXY" = "$http_proxy" && \
                test -n "$HTTPS_PROXY" && test "$HTTPS_PROXY" = "$https_proxy" && \
                test "$FTP_PROXY" = "$ftp_proxy" && test "$ALL_PROXY" = "$all_proxy" && \
                test "$no_proxy" = localhost && test "$NO_PROXY" = localhost && echo ok >/proof
            RUN test -n "$http_proxy" && grep ok /proof
            """
        let proxy = "http://proxy-test.invalid:3128"
        let args = ["HTTP_PROXY", "https_proxy", "FTP_PROXY", "ALL_PROXY"].map { "--build-arg=\($0)=\(proxy)" }
        try Self.build(tag, recipe, options: args + ["--build-arg=NO_PROXY=localhost", "--no-cache"])
        let inspect = try Self.json("GET", "/images/" + tag + "/json")
        let id = try #require(inspect["Id"] as? String)
        let config = try String(contentsOfFile: Self.home + "/i/" + id.dropFirst(7) + "/config.json", encoding: .utf8)
        #expect(!config.contains("proxy-test.invalid"))
        // Neither step would pass if the absence of a proxy invalidated its cache.
        try Self.build(tag, recipe)
    }

    @Test func buildKitInlineCache() throws {
        let server = try Self.startServer()
        let tag = "inline-test:1"
        defer {
            _ = try? Self.call("DELETE", "/images/" + tag)
            Self.stopServer(server)
        }
        let recipe = """
            FROM scratch AS stage
            COPY payload /input
            FROM scratch
            COPY --from=stage /input /file
            COPY payload /second
            """
        typealias JSON = [String: Any]
        func build(_ options: [String]) throws -> JSON {
            try Self.build(tag, recipe, options: options, files: ["payload": "contents"])
            let inspect = try Self.json("GET", "/images/" + tag + "/json")
            guard let id = inspect["Id"] as? String, id.hasPrefix("sha256:") else { throw Fixture.Failure("missing built image ID") }
            let config = try Data(contentsOf: URL(fileURLWithPath: Self.home + "/i/" + id.dropFirst(7) + "/config.json"))
            #expect("sha256:" + SHA256.hash(data: config).map { String(format: "%02x", $0) }.joined() == id)
            guard let doc = try JSONSerialization.jsonObject(with: config) as? JSON else { throw Fixture.Failure("invalid image config") }
            return doc
        }
        let plain = try build(["--build-arg", "BUILDKIT_INLINE_CACHE=0"])
        #expect(plain["moby.buildkit.cache.v0"] == nil)
        let image = try build(["--build-arg", "BUILDKIT_INLINE_CACHE=1"])
        let encoded = try #require(image["moby.buildkit.cache.v0"] as? String)
        let data = try #require(Data(base64Encoded: encoded))
        let records = try #require(JSONSerialization.jsonObject(with: data) as? [JSON])
        let indexes = records.compactMap { ($0["layers"] as? [[String: Int]])?.first?["layer"] }
        #expect(indexes.sorted() == [0, 1])
        #expect((plain["rootfs"] as? JSON)?["diff_ids"] as? [String] == (image["rootfs"] as? JSON)?["diff_ids"] as? [String])
        let both = try build(["--cache-to=type=inline", "--build-arg", "BUILDKIT_INLINE_CACHE=1"])
        #expect(both["moby.buildkit.cache.v0"] as? String == encoded)
    }

    @Test func buildKitFeatureMount() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let features = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let source = features.appendingPathComponent("example_0")
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: features) }
        try Data("echo installed > /proof\n".utf8).write(to: source.appendingPathComponent("install.sh"))
        try Self.build(
            "",
            """
            FROM alpine:3.22
            RUN --mount=type=bind,from=features,source=example_0,target=/mnt/feature sh /mnt/feature/install.sh
            RUN test "$(cat /proof)" = installed && test ! -e /mnt/feature/install.sh
            """, options: ["--build-arg", "BUILDKIT_INLINE_CACHE=1", "--build-context", "features=" + features.path])
    }

    // GNU grep drains a matching pipe with splice when stdout is /dev/null. BusyBox skips that path.
    @Test func buildKitGnuGrepToDevNull() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.build(
            "",
            """
            FROM ubuntu:24.04
            RUN printf '2.106.0\\n2.107.0\\n2.108.0\\n' | grep '^2\\.107\\.0$' >/dev/null 2>&1
            RUN seq 60000 | grep '^1$' >/dev/null
            RUN echo abc | grep xyz >/dev/null; test "$?" = 1
            """, options: ["--build-arg", "BUILDKIT_INLINE_CACHE=1", "--no-cache"])
    }

    @Test func buildKitUlimit() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        try Self.build(
            "",
            """
            FROM alpine:3.22
            RUN test "$(ulimit -Sn)" = 321 && test "$(ulimit -Hn)" = 654
            """, options: ["--ulimit=nofile=321:654", "--no-cache"])
    }

    // RUN --network=none and docker build --network none
    @Test func buildKitNetworkNone() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let refused = "wget -T 3 -O- http://1.1.1.1/ 2>&1 | grep -q 'Network unreachable'"
        try Self.build("", "FROM alpine:3.22\nRUN --network=none \(refused)\n", options: ["--no-cache"])
        try Self.build("", "FROM alpine:3.22\nRUN \(refused)\n", options: ["--network", "none", "--no-cache"])
    }

    @Test func buildKitShmSize() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let recipe = """
            FROM alpine:3.22
            RUN set -e; cd /dev/shm; grep ' /dev/shm .*size=8k' /proc/self/mounts; \
                dd if=/dev/zero of=a bs=4096 count=1; mkdir sub; truncate -s 4096 sub/b; \
                if dd if=/dev/zero of=c bs=1 count=1; then exit 11; fi; \
                if truncate -s 4097 sub/b; then exit 12; fi; \
                rm a; dd if=/dev/zero of=c bs=4096 count=1; test "$(wc -c <c)" -eq 4096
            RUN --mount=type=tmpfs,target=/work,size=4k set -e; \
                test ! -e /dev/shm/c && test ! -e /dev/shm/sub/b; \
                grep ' /work .*size=4k' /proc/self/mountinfo; \
                truncate -s 4096 /work/a; truncate -s 8192 /dev/shm/b; \
                if truncate -s 1 /work/c; then exit 13; fi; \
                dd if=/dev/zero of=/work/a bs=4096 count=1 conv=notrunc
            RUN test ! -e /work/a
            """
        try Self.build("", recipe, options: ["--shm-size=8k", "--no-cache"])
    }

    @Test func buildKitFileOutputs() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        let output = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: output, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: output) }
        let payload = String(repeating: "1234567890", count: 15000)
        let files = ["payload": payload, "empty": ""]
        let recipe = """
            FROM scratch
            COPY payload /sub/file
            COPY empty /sub/empty
            COPY payload /sub.txt
            """
        try Self.build("", recipe, options: ["-o", "type=local,dest=\(output.path)/local"], files: files)
        let archive = output.appendingPathComponent("files.tar")
        try Self.build("", recipe, options: ["-o", "type=tar,dest=\(archive.path)"], files: files)
        try Fixture.check(Fixture.run("/usr/bin/tar", ["-xf", archive.path, "-C", output.path]), "extracting BuildKit tar")
        for root in [output.appendingPathComponent("local"), output] {
            for file in ["sub/file", "sub.txt"] {
                #expect(try Data(contentsOf: root.appendingPathComponent(file)) == Data(payload.utf8))
            }
            #expect(try Data(contentsOf: root.appendingPathComponent("sub/empty")).isEmpty)
        }
    }

    static func run386(_ image: String, _ args: [String] = [], platform: String = "linux/386") throws -> String {
        let tools = "\(Fixture.data)/tools"
        let run = Fixture.run(
            "\(tools)/docker", ["--host", "unix://" + sock, "run", "--rm", "--pull=never", "--platform=\(platform)", image] + args,
            env: ["DOCKER_CONFIG": "\(tools)/config"])
        try Fixture.check(run, "running \(image) on \(platform)")
        return run.stdout
    }

    @Test func buildKitX86Run() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/images/amd64-run:1")
            _ = try? Self.call("DELETE", "/images/386-run:1")
            Self.stopServer(server)
        }
        for (arch, binary) in [("amd64", "x86"), ("386", "i386")] {
            let program = URL(fileURLWithPath: Fixture.root + "/tmp/dockless-tests/" + binary)
            let recipe = """
                FROM scratch
                COPY \(binary) /program
                RUN ["/program", "child"]
                """
            try Self.build("\(arch)-run:1", recipe, options: ["--platform=linux/\(arch)", "--no-cache"], executable: program)
            #expect(try Self.json("GET", "/images/\(arch)-run:1/json")["Architecture"] as? String == arch)
        }
        #expect(try Self.run386("386-run:1", ["/program"]) == "i686 renamed\ni386 ok\n")
        // the translations kept for the image (docs/x86.md): written by the first run, all found by the next
        let id = try #require((try Self.json("GET", "/images/amd64-run:1/json")["Id"] as? String)?.dropFirst(7))
        let chain = try String(contentsOfFile: "\(Self.home)/i/\(id)/chain", encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let cache = "\(Self.home)/cache.noindex/x86/\(chain)"
        let segments = { ((try? FileManager.default.contentsOfDirectory(atPath: cache)) ?? []).filter { $0.hasSuffix(".seg") }.sorted() }
        try? FileManager.default.removeItem(atPath: cache)  // (an earlier run's segments, perhaps another mode's)
        #expect(try Self.run386("amd64-run:1", ["/program", "child"], platform: "linux/amd64") == "child /program\n")
        let written = segments()
        #expect(!written.isEmpty)
        #expect(try Self.run386("amd64-run:1", ["/program", "child"], platform: "linux/amd64") == "child /program\n")
        #expect(segments() == written)
        // more than eight segments: the next run merges them into one, removing the inputs once it is in place
        let first = try #require(written.first)
        for i in 0..<8 {
            try FileManager.default.copyItem(atPath: "\(cache)/\(first)", toPath: "\(cache)/\(first.prefix(32))-0-copy\(i).seg")
        }
        #expect(try Self.run386("amd64-run:1", ["/program", "child"], platform: "linux/amd64") == "child /program\n")
        let merged = segments()
        #expect(merged.count == 1, "\(merged), from \(written)")
        #expect(Set(merged).isDisjoint(with: written))
        _ = try Self.call("DELETE", "/images/amd64-run:1")  // (its chain, and so its translations, kept while a build's cache names it)
        #expect(FileManager.default.fileExists(atPath: cache) == FileManager.default.fileExists(atPath: "\(Self.home)/chains/\(chain)"))
    }

    @Test func buildKitLinux386Image() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/images/386-alpine:1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let recipe = """
            FROM alpine:3.22
            ARG TARGETARCH
            RUN test "$TARGETARCH" = 386 && uname -m > /built && echo abc | grep abc >/dev/null
            CMD ["sh", "-ec", "cat /built && uname -m"]
            """
        try Self.build("386-alpine:1", recipe, options: ["--platform=linux/386", "--no-cache", "--build-arg", "BUILDKIT_INLINE_CACHE=1"])
        #expect(try Self.run386("386-alpine:1") == "i686\ni686\n")
        #expect(try Self.json("GET", "/images/alpine:3.22/json")["Architecture"] as? String == "arm64")
    }

    @Test func buildKitPlatformOutputs() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let recipe = "FROM scratch\nARG TARGETARCH\nCOPY $TARGETARCH /arch"
        let platforms = ["--platform", "linux/arm64,linux/amd64,linux/386", "-o"]
        let files = ["arm64": "arm64", "amd64": "amd64", "386": "386"]
        try Self.build("", recipe, options: platforms + ["type=local,dest=\(root.path)/local"], files: files)
        try Self.build("", recipe, options: platforms + ["type=tar,dest=\(root.path)/out.tar"], files: files)
        try Fixture.check(Fixture.run("/usr/bin/tar", ["-xf", root.path + "/out.tar", "-C", root.path]), "extracting multi-platform tar")
        for dir in [root, root.appendingPathComponent("local")] {
            for arch in files.keys {
                #expect(try Data(contentsOf: dir.appendingPathComponent("linux_\(arch)/arch")) == Data(arch.utf8))
            }
        }
    }

    @Test func buildKitMergedPlatformOutputs() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let recipe = "FROM scratch\nARG TARGETARCH\nCOPY $TARGETARCH /bin/$TARGETARCH"
        let platforms = ["--platform", "linux/arm64,linux/amd64", "-o"]
        let files = ["arm64": "arm64", "amd64": "amd64"]
        try Self.build("", recipe, options: platforms + ["type=local,platform-split=false,dest=\(root.path)/local"], files: files)
        try Self.build("", recipe, options: platforms + ["type=tar,platform-split=false,dest=\(root.path)/out.tar"], files: files)
        try Fixture.check(Fixture.run("/usr/bin/tar", ["-xf", root.path + "/out.tar", "-C", root.path]), "extracting merged tar")
        for dir in [root, root.appendingPathComponent("local")] {
            for arch in files.keys {
                #expect(try Data(contentsOf: dir.appendingPathComponent("bin/\(arch)")) == Data(arch.utf8))
            }
        }
    }

    @Test func buildKitSBOM() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try Self.build("", "FROM alpine:3.22", options: ["--sbom=true", "--provenance=false", "-o", "type=oci,tar=false,dest=\(root.path)"])
        let folder = root.appendingPathComponent("blobs/sha256")
        for file in try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) {
            let data = try Data(contentsOf: file, options: .mappedIfSafe)
            guard data.first == 123, let doc = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                doc["predicateType"] as? String == "https://spdx.dev/Document"
            else { continue }
            let spdx = try #require(doc["predicate"] as? [String: Any])
            let packages = try #require(spdx["packages"] as? [[String: Any]])
            #expect(packages.contains { $0["name"] as? String == "busybox" })
            return
        }
        Issue.record("Missing SPDX statement")
    }

    @Test func buildKitSBOMInputs() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        try Self.alpine()
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let recipe = """
            FROM alpine:3.22 AS build
            ARG BUILDKIT_SBOM_SCAN_STAGE=true
            RUN echo built >/proof
            FROM scratch
            ARG BUILDKIT_SBOM_SCAN_CONTEXT=true
            COPY --from=build /proof /proof
            """
        try Self.build("", recipe, options: ["--no-cache", "--sbom=true", "--provenance=false", "-o", "type=oci,tar=false,dest=\(root.path)"])
        let folder = root.appendingPathComponent("blobs/sha256")
        var names = Set<String>()
        for file in try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) {
            let data = try Data(contentsOf: file, options: .mappedIfSafe)
            guard data.first == 123, let doc = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                doc["predicateType"] as? String == "https://spdx.dev/Document"
            else { continue }
            let spdx = try #require(doc["predicate"] as? [String: Any])
            let name = try #require(spdx["name"] as? String)
            #expect(names.insert(name).inserted)
            let packages = try #require(spdx["packages"] as? [[String: Any]])
            #expect(packages.contains { $0["name"] as? String == "busybox" } == (name == "sbom-build"))
        }
        #expect(names == ["sbom", "sbom-context", "sbom-build"])
    }

    @Test func buildKitDockerArchive() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let archive = root.appendingPathComponent("image.tar")
        let tag = "archive-\(getpid()):test"
        try Self.build(
            "", "FROM scratch\nCOPY payload /file", options: ["-t", tag, "-o", "type=docker,dest=\(archive.path)"],
            files: ["payload": "contents"])
        #expect(try Self.call("GET", "/images/" + tag + "/json").status == 404)
        try Fixture.check(Fixture.run("/usr/bin/tar", ["-xf", archive.path, "-C", root.path]), "extracting docker archive")
        typealias JSON = [String: Any]
        func json(_ name: String) throws -> Any {
            try JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent(name)))
        }
        let entries = try #require(json("manifest.json") as? [JSON])
        let entry = try #require(entries.first)
        #expect(entry["RepoTags"] as? [String] == [tag])
        let configPath = try #require(entry["Config"] as? String)
        let config = try #require(json(configPath) as? JSON)
        #expect(config["os"] as? String == "linux")
        let layers = try #require(entry["Layers"] as? [String])
        let file = root.appendingPathComponent(try #require(layers.first))
        let result = Fixture.run("/usr/bin/tar", ["-xOf", file.path, "file"])
        #expect(result.status == 0 && result.stdout == "contents")
        let index = try #require(json("index.json") as? JSON)
        let manifests = try #require(index["manifests"] as? [JSON])
        let annotations = try #require(manifests.first?["annotations"] as? [String: String])
        #expect(annotations["io.containerd.image.name"] == "docker.io/library/" + tag)
    }

    // A built image keeps one time, its first build's, as Docker's does (issue #12): not the time of the
    // question, and the same again from the cache; SOURCE_DATE_EPOCH sets it.
    // a Dockerfile build, through a nested frontend too, registers its image and nothing else: the
    // solver's snapshot is no second, untagged image keeping the layers once the image is removed
    @Test func buildKitRegistersOneImage() throws {
        let server = try Self.startServer()
        let tag = "one-\(getpid())"
        defer {
            for t in ["plain", "nested"] { _ = try? Self.call("DELETE", "/images/\(tag):\(t)") }
            Self.stopServer(server)
        }
        try Self.alpine()
        let images = { Set((try? FileManager.default.contentsOfDirectory(atPath: Self.home + "/i")) ?? []).filter { !$0.contains(".") } }
        try Self.build("", "FROM alpine:3.22\nRUN true")  // (the frontend's own image, pulled once)
        for (name, syntax) in [("plain", ""), ("nested", "# syntax=docker/dockerfile:1\n")] {
            let before = images()
            try Self.build("\(tag):\(name)", syntax + "FROM alpine:3.22\nRUN echo \(UUID().uuidString) > /made")
            let id = try #require((try Self.json("GET", "/images/\(tag):\(name)/json")["Id"] as? String)?.dropFirst(7))
            #expect(images().subtracting(before) == [String(id)], "\(name)")
        }
    }

    // an output that changes the solve's image (rewrite-timestamp) registers its image and nothing
    // else: not the solve's own beside it, unless that was there before (outputs with epochs of their
    // own need several outputs, which Buildx does not send the docker driver: unit tests)
    @Test func buildKitOutputTimesRegisterTheirImagesOnly() throws {
        let server = try Self.startServer()
        let tag = "outtimes-\(getpid())"
        let names = ["rt", "pre", "pre-rt"]
        defer {
            for t in names { _ = try? Self.call("DELETE", "/images/\(tag):\(t)") }
            Self.stopServer(server)
        }
        try Self.alpine()
        let images = { Set((try? FileManager.default.contentsOfDirectory(atPath: Self.home + "/i")) ?? []).filter { !$0.contains(".") } }
        func id(_ name: String) throws -> String {
            String(try #require((try Self.json("GET", "/images/\(tag):\(name)/json")["Id"] as? String)?.dropFirst(7)))
        }
        let epoch = ["--build-arg", "SOURCE_DATE_EPOCH=1600000000"]
        let rewrite = { (name: String) in ["--output", "type=image,name=\(tag):\(name),rewrite-timestamp=true"] }
        try Self.build("", "FROM alpine:3.22\nRUN true")  // (the frontend's own image, pulled once)
        // rewrite-timestamp: the rewritten image alone
        var before = images()
        try Self.build("", "FROM alpine:3.22\nRUN echo \(UUID().uuidString) > /made", options: epoch + rewrite("rt"))
        #expect(images().subtracting(before) == [try id("rt")])
        // the solve's image there before (tagged): left as it is
        let recipe = "FROM alpine:3.22\nRUN echo \(UUID().uuidString) > /made"
        try Self.build("\(tag):pre", recipe, options: epoch)
        let pre = try id("pre")
        before = images()
        try Self.build("", recipe, options: epoch + rewrite("pre-rt"))
        #expect(images().subtracting(before) == [try id("pre-rt")] && images().contains(pre))
        #expect(try id("pre") == pre && pre != (try id("pre-rt")))
    }

    @Test func buildKitImageTimes() throws {
        let server = try Self.startServer()
        let tag = "times-\(getpid()):test"
        defer {
            for t in [tag, tag + "-epoch", tag + "-meta", tag + "-steps", tag + "-nested"] { _ = try? Self.call("DELETE", "/images/" + t) }
            Self.stopServer(server)
        }
        typealias JSON = [String: Any]
        let recipe = "FROM scratch\nCOPY hello.txt /\nCMD [\"/hello\"]"
        let files = ["hello.txt": "hello \(UUID().uuidString)"]
        try Self.build(tag, recipe, files: files)
        let first = try Self.json("GET", "/images/" + tag + "/json")
        let created = try #require(first["Created"] as? String)
        let date = try #require(ISO8601DateFormatter().date(from: String(created.prefix(19)) + "Z"))  // (built here: UTC)
        let seconds = Int(date.timeIntervalSince1970)
        #expect(abs(Double(seconds) - Date().timeIntervalSince1970) < 600)
        usleep(1_100_000)
        #expect(try Self.json("GET", "/images/" + tag + "/json")["Created"] as? String == created)
        let listed = try JSONSerialization.jsonObject(with: Self.call("GET", "/images/json").body) as? [JSON] ?? []
        #expect(listed.first { $0["Id"] as? String == first["Id"] as? String }?["Created"] as? Int == seconds)
        let history = try JSONSerialization.jsonObject(with: Self.call("GET", "/images/" + tag + "/history").body) as? [JSON] ?? []
        #expect(history.map { $0["Created"] as? Int } == [seconds, seconds])
        #expect((history.last?["CreatedBy"] as? String)?.hasPrefix("COPY hello.txt /") == true && (history.last?["Size"] as? Int ?? 0) > 0)
        // all from the cache: the same image, the same time
        try Self.build(tag, recipe, files: files)
        let again = try Self.json("GET", "/images/" + tag + "/json")
        #expect(again["Id"] as? String == first["Id"] as? String && again["Created"] as? String == created)
        // SOURCE_DATE_EPOCH: the image's time and every history item's
        try Self.build(tag + "-epoch", recipe, options: ["--build-arg", "SOURCE_DATE_EPOCH=1700000000"], files: files)
        let epoch = try Self.json("GET", "/images/" + tag + "-epoch/json")
        #expect(epoch["Created"] as? String == "2023-11-14T22:13:20Z")
        let id = try #require((epoch["Id"] as? String)?.dropFirst(7))
        let config = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: Self.home + "/i/" + id + "/config.json"))) as? JSON)
        #expect((config["history"] as? [JSON])?.map { $0["created"] as? String } == ["2023-11-14T22:13:20Z", "2023-11-14T22:13:20Z"])
        // metadata alone over a base image: the base's last time
        try Self.alpine()
        try Self.build(tag + "-meta", "FROM alpine:3.22\nENV TIMES=1")
        let base = try Self.json("GET", "/images/alpine:3.22/json")
        let baseID = try #require((base["Id"] as? String)?.dropFirst(7))
        let baseConfig = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: Self.home + "/i/" + baseID + "/config.json"))) as? JSON)
        let baseTime = (baseConfig["history"] as? [JSON])?.last?["created"] as? String
        let meta = try Self.json("GET", "/images/" + tag + "-meta/json")
        #expect(baseTime != nil && meta["Created"] as? String == baseTime)
        // a step that changes nothing makes no layer: its history item has none, the next its own
        // (and through the nested frontend `# syntax=` runs, which registers the result twice)
        for (suffix, syntax) in [("-steps", ""), ("-nested", "# syntax=docker/dockerfile:1\n")] {
            try Self.build(tag + suffix, syntax + "FROM alpine:3.22\nRUN true\nCOPY hello.txt /", files: files)
            let steps = try JSONSerialization.jsonObject(with: Self.call("GET", "/images/" + tag + suffix + "/history").body) as? [JSON] ?? []
            let copy = steps.first { ($0["CreatedBy"] as? String)?.hasPrefix("COPY hello.txt") == true }
            let run = steps.first { ($0["CreatedBy"] as? String)?.hasPrefix("RUN") == true }
            #expect((copy?["Size"] as? Int ?? 0) > 0 && run?["Size"] as? Int == 0, "\(suffix)")
        }
    }

    // each layer's own time; COPY keeps the context's file times; a file the build does not read
    // keeps the cache; rewrite-timestamp clamps the new layers' files
    @Test func buildKitLayerTimes() throws {
        let server = try Self.startServer()
        let tag = "layertimes-\(getpid()):test"
        let container = "layertimes-\(getpid())"
        defer {
            _ = try? Self.call("DELETE", "/containers/" + container + "?force=1")
            for t in [tag, tag + "-rt"] { _ = try? Self.call("DELETE", "/images/" + t) }
            Self.stopServer(server)
        }
        typealias JSON = [String: Any]
        let recipe = "FROM scratch\nCOPY old.txt /\nCOPY two.txt /\nCMD [\"/x\"]"
        let old = "old \(UUID().uuidString)"
        func context(two: String, unrelated: String, oldTime: Int = 1_577_923_200) -> (URL) throws -> Void {
            { dir in
                for (name, text) in [("old.txt", old), ("two.txt", two), ("unrelated.txt", unrelated)] {
                    try Data(text.utf8).write(to: dir.appendingPathComponent(name))
                }
                try FileManager.default.setAttributes(
                    [.modificationDate: Date(timeIntervalSince1970: TimeInterval(oldTime))], ofItemAtPath: dir.appendingPathComponent("old.txt").path)
            }
        }
        func history(_ ref: String) throws -> [Int] {
            let items = try JSONSerialization.jsonObject(with: Self.call("GET", "/images/" + ref + "/history").body) as? [JSON] ?? []
            return items.compactMap { $0["Created"] as? Int }
        }
        // the time of a file in the image, from its archive's header
        func fileTime(_ ref: String, _ path: String) throws -> Int64 {
            _ = try? Self.call("DELETE", "/containers/" + container + "?force=1")
            #expect(try Self.call("POST", "/containers/create?name=" + container, ["Image": ref]).status == 201)
            let tar = [UInt8](try Self.call("GET", "/containers/" + container + "/archive?path=" + path).body)
            try #require(tar.count >= 512)
            let field = String(decoding: tar[136..<148].prefix { $0 != 0 && $0 != 0x20 }, as: UTF8.self)
            return Int64(field, radix: 8) ?? -1
        }
        try Self.build(tag, recipe, prepare: context(two: "two 1", unrelated: "a"))
        let first = try Self.json("GET", "/images/" + tag + "/json")
        #expect(try fileTime(tag, "/old.txt") == 1_577_923_200)
        let times = try history(tag)
        #expect(times.count == 3)  // (newest first: CMD, COPY two.txt, COPY old.txt)
        // a change the build does not read: all from the cache, the same image
        try Self.build(tag, recipe, prepare: context(two: "two 1", unrelated: "b"))
        #expect(try Self.json("GET", "/images/" + tag + "/json")["Id"] as? String == first["Id"] as? String)
        // a changed second file: the first layer keeps its time, the second has a later one
        usleep(1_100_000)
        try Self.build(tag, recipe, prepare: context(two: "two 2", unrelated: "b"))
        let later = try history(tag)
        let third = try Self.json("GET", "/images/" + tag + "/json")["Id"] as? String
        #expect(later.count == 3 && times.count == 3 && later[2] == times[2] && later[1] > times[1], "\(times) \(later)")
        // rewrite-timestamp: a new file later than the epoch gets it, an older one keeps its own; the same image again
        let options = ["--build-arg", "SOURCE_DATE_EPOCH=1600000000", "--output", "type=image,name=\(tag)-rt,rewrite-timestamp=true"]
        try Self.build("", recipe, options: options, prepare: context(two: "two 2", unrelated: "b"))
        let rewritten = try Self.json("GET", "/images/" + tag + "-rt/json")
        #expect(rewritten["Created"] as? String == "2020-09-13T12:26:40Z")
        #expect(try fileTime(tag + "-rt", "/two.txt") == 1_600_000_000)
        #expect(try fileTime(tag + "-rt", "/old.txt") == 1_577_923_200)
        let rootfs = { (image: JSON) in (image["RootFS"] as? JSON)?["Layers"] as? [String] }
        let plain = try Self.json("GET", "/images/" + tag + "/json")
        #expect(rootfs(rewritten) != nil && rootfs(rewritten) != rootfs(plain))
        try Self.build("", recipe, options: options, prepare: context(two: "two 2", unrelated: "b"))
        #expect(try Self.json("GET", "/images/" + tag + "-rt/json")["Id"] as? String == rewritten["Id"] as? String)
        // over a base image: its layers left as they are, the build's own rewritten
        try Self.alpine()
        let overBase = ["--build-arg", "SOURCE_DATE_EPOCH=1600000000", "--output", "type=image,name=\(tag)-rt,rewrite-timestamp=1"]
        try Self.build("", "FROM alpine:3.22\nCOPY two.txt /", options: overBase, prepare: context(two: "two 2", unrelated: "b"))
        let baseLayers = rootfs(try Self.json("GET", "/images/alpine:3.22/json")) ?? []
        let builtLayers = rootfs(try Self.json("GET", "/images/" + tag + "-rt/json")) ?? []
        #expect(!baseLayers.isEmpty && builtLayers.count == baseLayers.count + 1 && Array(builtLayers.prefix(baseLayers.count)) == baseLayers)
        #expect(try fileTime(tag + "-rt", "/two.txt") == 1_600_000_000)
        // all from the cache after a --no-cache build over a touched first file: the chain the cache
        // restores, with the times that go with it (the same image as before)
        try Self.build(tag, recipe, options: ["--no-cache"], prepare: context(two: "two 3", unrelated: "b", oldTime: 1_600_000_000))
        try Self.build(tag, recipe, prepare: context(two: "two 2", unrelated: "b", oldTime: 1_600_000_000))
        let restored = try Self.json("GET", "/images/" + tag + "/json")["Id"] as? String
        #expect(third != nil && restored == third)
        // a wildcard COPY is keyed by its matches alone: a change to another file keeps it (and the
        // steps before the change) in the cache, a new match does not
        let wild = "FROM scratch\nCOPY p*.json /\nCOPY . /all/\nCMD [\"/x\"]"
        func files(_ extra: [String: String]) -> (URL) throws -> Void {
            { dir in
                for (name, text) in ["package.json": "{}", "main.c": "int main;"].merging(extra, uniquingKeysWith: { $1 }) {
                    try Data(text.utf8).write(to: dir.appendingPathComponent(name))
                }
            }
        }
        try Self.build(tag, wild, prepare: files([:]))
        let w1 = try history(tag)
        usleep(1_100_000)
        try Self.build(tag, wild, prepare: files(["main.c": "int main(void);"]))
        let w2 = try history(tag)
        #expect(w1.count == 3 && w2.count == 3 && w2[2] == w1[2] && w2[1] > w1[1], "\(w1) \(w2)")
        usleep(1_100_000)
        try Self.build(tag, wild, prepare: files(["main.c": "int main(void);", "pack.json": "[]"]))
        let w3 = try history(tag)
        #expect(w3.count == 3 && w3[2] > w2[2], "\(w2) \(w3)")
    }

    // a step that changes nothing still makes a layer (BuildKit's empty one); COPY follows links on the
    // way, and the source's own link, inside the root of each side, as BuildKit's copy does
    @Test func buildKitEmptyLayersAndLinks() throws {
        let server = try Self.startServer()
        let tag = "emptylinks-\(getpid()):test"
        defer {
            _ = try? Self.call("DELETE", "/images/" + tag)
            Self.stopServer(server)
        }
        typealias JSON = [String: Any]
        let pulled = try Self.alpine()
        // a pull records what it pulled: the name's digest (only when this test pulled it)
        let digests = try Self.json("GET", "/images/alpine:3.22/json")["RepoDigests"] as? [String]
        if pulled != nil { #expect(digests?.count == 1 && digests?.first?.hasPrefix("alpine@sha256:") == true, "\(digests ?? [])") }
        let recipe = """
            FROM alpine:3.22 AS src
            RUN mkdir -p /real/sub && echo from > /real/sub/f && ln -s real /link && ln -s sub/f /real/flink && ln -s /real/sub /abs
            FROM alpine:3.22
            RUN mkdir /tdir && ln -s /tdir /dl
            COPY --from=src /link/sub/f /a
            COPY --from=src /real/flink /abs/f /dl/
            COPY --from=src /lin*/sub/f /w
            COPY ctxlink/g /b
            RUN true
            """
        try Self.build(tag, recipe, options: ["--no-cache"]) { dir in
            try FileManager.default.createDirectory(at: dir.appendingPathComponent("real"), withIntermediateDirectories: false)
            try Data("ctx".utf8).write(to: dir.appendingPathComponent("real/g"))
            try FileManager.default.createSymbolicLink(atPath: dir.appendingPathComponent("ctxlink").path, withDestinationPath: "real")
        }
        let image = try Self.json("GET", "/images/" + tag + "/json")
        let layers = (image["RootFS"] as? JSON)?["Layers"] as? [String] ?? []
        let base = (try Self.json("GET", "/images/alpine:3.22/json")["RootFS"] as? JSON)?["Layers"] as? [String] ?? []
        #expect(layers.count == base.count + 6, "\(layers)")
        #expect(layers.last == "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef")
        let history = try JSONSerialization.jsonObject(with: Self.call("GET", "/images/" + tag + "/history").body) as? [JSON] ?? []
        #expect(history.first?["Size"] as? Int == 0 && (history.first?["CreatedBy"] as? String ?? "").contains("-c true"))
        let tools = "\(Fixture.data)/tools"
        let run = Fixture.run(
            "\(tools)/docker", ["--host", "unix://" + Self.sock, "run", "--rm", "--pull=never", tag, "sh", "-c", "cat /a /tdir/flink /tdir/f /w /b; test -L /dl"],
            env: ["DOCKER_CONFIG": "\(tools)/config"])
        try Fixture.check(run, "running \(tag)")
        #expect(run.stdout == "from\nfrom\nfrom\nfrom\nctx")
    }

    @Test func buildKitOCIArchive() throws {
        let server = try Self.startServer()
        defer { Self.stopServer(server) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let archive = root.appendingPathComponent("image.tar")
        try Self.build("", "FROM scratch\nCOPY payload /file\nCOPY payload /second", options: ["-o", "type=oci,dest=\(archive.path)"], files: ["payload": "contents"])
        try Fixture.check(Fixture.run("/usr/bin/tar", ["-xf", archive.path, "-C", root.path]), "extracting OCI archive")
        typealias JSON = [String: Any]
        func json(_ path: URL) throws -> JSON {
            let object = try JSONSerialization.jsonObject(with: Data(contentsOf: path))
            guard let value = object as? JSON else { throw Fixture.Failure("invalid OCI document") }
            return value
        }
        func blob(_ desc: JSON) throws -> URL {
            guard let digest = desc["digest"] as? String else { throw Fixture.Failure("missing OCI digest") }
            let url = root.appendingPathComponent("blobs/sha256/" + digest.dropFirst(7))
            let data = try Data(contentsOf: url)
            #expect(data.count == desc["size"] as? Int)
            #expect("sha256:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == digest)
            return url
        }
        let layout = try json(root.appendingPathComponent("oci-layout"))
        #expect(layout["imageLayoutVersion"] as? String == "1.0.0")
        let index = try json(root.appendingPathComponent("index.json"))
        let manifests = try #require(index["manifests"] as? [JSON])
        // The layout points to the exported root. With provenance, that is an
        // image index containing both the platform and its attestation.
        try #require(manifests.count == 1)
        let descriptor = try #require(manifests.first)
        let document = try json(blob(descriptor))
        let manifest: JSON
        if descriptor["mediaType"] as? String == "application/vnd.oci.image.index.v1+json" {
            let entries = try #require(document["manifests"] as? [JSON])
            let arm = try #require(entries.first { ($0["platform"] as? JSON)?["architecture"] as? String == "arm64" })
            let target = try #require(arm["digest"] as? String)
            let attestation = try #require(entries.first { ($0["annotations"] as? JSON)?["vnd.docker.reference.digest"] as? String == target })
            _ = try json(blob(attestation))
            manifest = try json(blob(arm))
        } else {
            #expect(descriptor["mediaType"] as? String == "application/vnd.oci.image.manifest.v1+json")
            manifest = document
        }
        let cfg = try json(blob(#require(manifest["config"] as? JSON)))
        let layers = try #require(manifest["layers"] as? [JSON])
        try #require(layers.count == 2)
        let rootfs = try #require(cfg["rootfs"] as? JSON)
        var diffs: [String] = []
        for (i, layer) in layers.enumerated() {
            #expect(layer["mediaType"] as? String == "application/vnd.oci.image.layer.v1.tar+gzip")
            let layerURL = try blob(layer)
            let packed = root.appendingPathComponent("layer-\(i).tar.gz")
            try FileManager.default.copyItem(at: layerURL, to: packed)
            try Fixture.check(Fixture.run("/usr/bin/gzip", ["-d", packed.path]), "decompressing OCI layer")
            let unpacked = try Data(contentsOf: packed.deletingPathExtension())
            diffs.append("sha256:" + SHA256.hash(data: unpacked).map { String(format: "%02x", $0) }.joined())
            let result = Fixture.run("/usr/bin/tar", ["-xOf", layerURL.path, i == 0 ? "file" : "second"])
            #expect(result.status == 0 && result.stdout == "contents")
        }
        #expect((rootfs["diff_ids"] as? [String]) == diffs)
    }

    @Test func buildKitSession() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/images/session-test:1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let secret = Self.home + "/session-test-secret"
        try Data("test-value".utf8).write(to: URL(fileURLWithPath: secret))
        defer { unlink(secret) }
        try Self.build(
            "session-test:1",
            """
            FROM alpine:3.22 AS base
            ARG MESSAGE
            WORKDIR /app
            COPY . .
            RUN --mount=type=secret,id=sample,required=true test "$(cat /run/secrets/sample)" = test-value
            RUN test ! -f excluded && test ! -f /run/secrets/sample && test "$MESSAGE" = hello && test "$(cat message)" = world
            FROM scratch
            COPY --from=base /app/message /result
            """, options: ["--no-cache", "--secret", "id=sample,src=" + secret, "--build-arg", "MESSAGE=hello"],
            files: [".dockerignore": "excluded\n", "excluded": "hidden", "message": "world"])
        #expect(try Self.call("GET", "/images/session-test:1/json").status == 200)
    }

    // a build's stages in name stores: names that differ only in case, made by a step and copied from a stage
    @Test func buildsKeepLinuxNames() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/bn?force=1")
            _ = try? Self.call("DELETE", "/images/bn:1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let df = """
            FROM alpine:3.22 AS a
            RUN mkdir /n && echo upper > /n/Makefile && echo lower > /n/makefile
            FROM alpine:3.22
            COPY --from=a /n /n
            COPY <<EOF /n/README
            readme
            EOF
            COPY <<EOF /n/readme
            small
            EOF
            RUN cat /n/Makefile /n/makefile /n/README /n/readme > /out
            """
        try Self.build("bn:1", df)
        #expect(try Self.call("POST", "/containers/create?name=bn", ["Image": "bn:1", "Cmd": ["cat", "/out"]]).status == 201)
        #expect(try Self.call("POST", "/containers/bn/start").status == 204)
        #expect(try Self.json("POST", "/containers/bn/wait")["StatusCode"] as? Int == 0)
        #expect(Fixture.words(Self.text(try Self.call("GET", "/containers/bn/logs?stdout=1&stderr=1").body)) == "upper lower readme small")
    }

    // extended attributes a RUN step set (file capabilities, user.* on a file and a directory) kept in its layer:
    // seen by a later stage built on it, carried by COPY --from, in the image's layer as SCHILY.xattr records (the
    // archive a push sends; a pull reads them back, LayerTests.extendedAttributes)
    @Test func buildsKeepExtendedAttributes() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/bx?force=1")
            _ = try? Self.call("DELETE", "/images/bx:1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let program = URL(fileURLWithPath: Fixture.root + "/tmp/dockless-tests/setfattr")
        let df = """
            FROM alpine:3.22 AS a
            COPY setfattr /s
            RUN cp /bin/busybox /bin/x && /s caps /bin/x 2000 1 && touch /f && /s set /f user.a b && mkdir /d && /s set /d user.dir 1
            FROM a AS later
            RUN /s dump /bin/x /f /d > /later
            FROM alpine:3.22
            COPY --from=a /s /s
            COPY --from=a /bin/x /bin/x
            COPY --from=a /f /f
            COPY --from=a /d /d
            COPY --from=later /later /later
            RUN /s dump /bin/x /f /d > /copied
            """
        try Self.build("bx:1", df, executable: program)
        let cmd = "cat /later /copied; /s dump /bin/x /f /d"
        #expect(try Self.call("POST", "/containers/create?name=bx", ["Image": "bx:1", "Cmd": ["sh", "-c", cmd]]).status == 201)
        #expect(try Self.call("POST", "/containers/bx/start").status == 204)
        #expect(try Self.json("POST", "/containers/bx/wait")["StatusCode"] as? Int == 0)
        let caps = "security.capability=\\001\\000\\000\\002\\000\\040\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000"
        let lines = "/bin/x: \(caps)\n/f: user.a=b\n/d: user.dir=1\n"
        #expect(Self.text(try Self.call("GET", "/containers/bx/logs?stdout=1&stderr=1").body) == lines + lines + lines)
        // the image's layers exported: the first stage's RUN layer has the records
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let archive = root.appendingPathComponent("image.tar")
        try Self.build("", df, options: ["--target", "a", "-o", "type=oci,dest=\(archive.path)"], executable: program)
        try Fixture.check(Fixture.run("/usr/bin/tar", ["-xf", archive.path, "-C", root.path]), "extracting OCI archive")
        var records = Set<String>()
        for blob in try FileManager.default.contentsOfDirectory(atPath: root.path + "/blobs/sha256") {
            let r = Fixture.run("/bin/sh", ["-c", "gzip -dc < '\(root.path)/blobs/sha256/\(blob)' 2>/dev/null | strings | grep -o 'SCHILY.xattr.[a-z.]*=[a-z0-9]*'"])
            records.formUnion(r.stdout.split(separator: "\n").map(String.init))
        }
        #expect(records == ["SCHILY.xattr.security.capability=", "SCHILY.xattr.user.a=b", "SCHILY.xattr.user.dir=1"], "\(records)")
    }

    // a named volume in a name store: a copy of the image's directory at first, names that differ only in case,
    // seen by the next container; read-only where mounted so; a build's cache mount keeps such names too
    @Test func volumesKeepLinuxNames() throws {
        let server = try Self.startServer()
        defer {
            for n in ["vn1", "vn2", "vn3"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            _ = try? Self.call("DELETE", "/volumes/vnames?force=1")
            _ = try? Self.call("DELETE", "/images/vc:1")
            Self.stopServer(server)
        }
        try Self.alpine()
        func run(_ name: String, _ binds: [String], _ cmd: String) throws -> String {
            let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", cmd], "HostConfig": ["Binds": binds]]
            #expect(try Self.call("POST", "/containers/create?name=\(name)", body).status == 201)
            #expect(try Self.call("POST", "/containers/\(name)/start").status == 204)
            #expect(try Self.json("POST", "/containers/\(name)/wait")["StatusCode"] as? Int == 0)
            return Fixture.words(Self.text(try Self.call("GET", "/containers/\(name)/logs?stdout=1&stderr=1").body))
        }
        #expect(try run("vn1", ["vnames:/etc/apk"], "cat /etc/apk/arch; echo upper > /etc/apk/Makefile; echo lower > /etc/apk/makefile") == "aarch64")
        let mp = try Self.json("GET", "/volumes/vnames")["Mountpoint"] as? String ?? ""
        #expect(mp.hasSuffix("/store.noindex/v/vnames"), "\(mp)")
        #expect(try run("vn2", ["vnames:/v"], "cat /v/Makefile /v/makefile") == "upper lower")
        #expect(try run("vn3", ["vnames:/v:ro"], "touch /v/x 2>&1 | sed 's/.*: //'; rmdir /v 2>&1 | sed 's/.*: //'") == "Read-only file system Resource busy")
        let df = """
            FROM alpine:3.22
            RUN --mount=type=cache,id=vc,target=/c echo upper > /c/Makefile && echo lower > /c/makefile
            RUN --mount=type=cache,id=vc,target=/c cat /c/Makefile /c/makefile > /out
            """
        try Self.build("vc:1", df)
        _ = try? Self.call("DELETE", "/containers/vn1?force=1")
        #expect(try Self.call("POST", "/containers/create?name=vn1", ["Image": "vc:1", "Cmd": ["cat", "/out"]]).status == 201)
        #expect(try Self.call("POST", "/containers/vn1/start").status == 204)
        #expect(try Self.json("POST", "/containers/vn1/wait")["StatusCode"] as? Int == 0)
        #expect(Fixture.words(Self.text(try Self.call("GET", "/containers/vn1/logs?stdout=1&stderr=1").body)) == "upper lower")
    }

    // --tmpfs (HostConfig.Tmpfs) and a tmpfs mount (Mounts' TmpfsOptions): the engine's tmpfs, its size= its own
    @Test func tmpfsMountsAreTmpfs() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/tm?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let body: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sh", "-c", "stat -f -c '%T %b' /a /b"],
            "HostConfig": ["Tmpfs": ["/a": "rw,exec,size=1m"], "Mounts": [["Type": "tmpfs", "Target": "/b", "TmpfsOptions": ["SizeBytes": 2_097_152]]]],
        ]
        #expect(try Self.call("POST", "/containers/create?name=tm", body).status == 201)
        #expect(try Self.call("POST", "/containers/tm/start").status == 204)
        #expect(try Self.json("POST", "/containers/tm/wait")["StatusCode"] as? Int == 0)
        #expect(Self.text(try Self.call("GET", "/containers/tm/logs?stdout=1&stderr=1").body) == "tmpfs 256\ntmpfs 512\n")
    }

    // Unlimited defaults and a mount covering /sys/fs/cgroup.
    @Test func cgroupShowsWhatIsEnforced() throws {
        let server = try Self.startServer()
        defer {
            for c in ["cg", "cgt"] { _ = try? Self.call("DELETE", "/containers/\(c)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        let bind = "\(Fixture.root)/tmp/dockless-tests/cgroups:/cgroups:ro"
        let script = "/cgroups; cd /sys/fs/cgroup; cat /proc/self/root/sys/fs/cgroup/memory.max cpu.max pids.max pids.current; ls ../cgroup | wc -l; stat -f -c %t ."
        let limits: [String: Any] = ["Binds": [bind]]
        for (name, host) in [("cg", limits), ("cgt", ["Tmpfs": ["/sys/fs/cgroup": ""]])] {
            let cmd = name == "cg" ? script : "stat -f -c %T /sys/fs/cgroup; ls /sys/fs/cgroup; grep -c cgroup2 /proc/mounts"
            #expect(try Self.call("POST", "/containers/create?name=\(name)", ["Image": "alpine:3.22", "Cmd": ["sh", "-c", cmd], "HostConfig": host]).status == 201)
            #expect(try Self.call("POST", "/containers/\(name)/start").status == 204)
            _ = try Self.call("POST", "/containers/\(name)/wait")
        }
        let log = Self.text(try Self.call("GET", "/containers/cg/logs?stdout=1&stderr=1").body)
        #expect(log == "cgroup ok\nmax\nmax 100000\nmax\n2\n31\n63677270\n", "\(log)")
        #expect(Self.text(try Self.call("GET", "/containers/cgt/logs?stdout=1&stderr=1").body) == "tmpfs\n0\n")
    }

    @Test func cgroupLimitsAreEnforced() throws {
        let server = try Self.startServer()
        defer {
            for c in ["cgl", "cgo"] { _ = try? Self.call("DELETE", "/containers/\(c)?force=1") }
            Self.stopServer(server)
        }
        try Self.alpine()
        let mi = 1 << 20
        let cglLimits: [String: Any] = ["Memory": 96 * mi, "NanoCpus": 250_000_000]  // 0.25 core
        let cglCreate: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "while :; do :; done"], "HostConfig": cglLimits]
        #expect(try Self.call("POST", "/containers/create?name=cgl", cglCreate).status == 201)
        #expect(try Self.call("POST", "/containers/cgl/start").status == 204)
        func sh(_ cmd: String) throws -> String {  // an exec's stdout (the main command spins meanwhile)
            let e = try Self.json("POST", "/containers/cgl/exec", ["Cmd": ["sh", "-c", cmd], "AttachStdout": true])
            let id = e["Id"] as? String ?? ""
            let frames = try Self.hijack("/exec/\(id)/start", ["Detach": false], stdin: "")
            return frames.filter { $0.0 == 1 }.map { $0.1 }.joined()
        }
        #expect(try sh("cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max") == "100663296\n25000 100000\n")
        // live update: memory and cpu quota change in place, the running container included
        #expect(try Self.call("POST", "/containers/cgl/update", ["Memory": 64 * mi, "NanoCpus": 500_000_000]).status == 200)
        #expect(try sh("cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max") == "67108864\n50000 100000\n")
        // the stats' memory limit follows memory.max
        let s0 = try Self.json("GET", "/containers/cgl/stats?stream=false&one-shot=true")
        #expect((s0["memory_stats"] as? [String: Any])?["limit"] as? Int == 67_108_864)
        // A busy shell at half a core should spend about a second of CPU time in two seconds.
        let t0 = Date()
        usleep(2_000_000)
        let wall = Date().timeIntervalSince(t0)
        let s1 = try Self.json("GET", "/containers/cgl/stats?stream=false&one-shot=true")
        let cpu0 = ((s0["cpu_stats"] as? [String: Any])?["cpu_usage"] as? [String: Any])?["total_usage"] as? Int ?? 0
        let cpu1 = ((s1["cpu_stats"] as? [String: Any])?["cpu_usage"] as? [String: Any])?["total_usage"] as? Int ?? 0
        let cpu = Double(cpu1 - cpu0) / 1e9
        #expect(cpu > wall * 0.2, "the loop used no cpu")
        #expect(cpu <= wall * 0.7, "cpu \(cpu) s in \(wall) s of wall: not throttled")
        let thr = ((s1["cpu_stats"] as? [String: Any])?["throttling_data"] as? [String: Any])?["throttled_periods"] as? Int ?? 0
        #expect(thr > 0, "no throttling recorded")
        // pause and unpause show in State
        #expect(try Self.call("POST", "/containers/cgl/pause").status == 204)
        var cglState = ((try Self.json("GET", "/containers/cgl/json"))["State"] as? [String: Any]) ?? [:]
        #expect(cglState["Paused"] as? Bool == true)
        // A fresh quota must not resume a user-paused engine.
        func currentCPU() throws -> Int {
            let stats = try Self.json("GET", "/containers/cgl/stats?stream=false&one-shot=true")
            let usage = (stats["cpu_stats"] as? [String: Any])?["cpu_usage"] as? [String: Any]
            return try #require(usage?["total_usage"] as? Int)
        }
        let pausedCPU = try currentCPU()
        #expect(try Self.call("POST", "/containers/cgl/update", ["CpuPeriod": 50_000, "CpuQuota": 75_000]).status == 200)
        usleep(250_000)
        #expect(try currentCPU() - pausedCPU < 10_000_000)
        #expect(try Self.call("POST", "/containers/cgl/unpause").status == 204)
        cglState = ((try Self.json("GET", "/containers/cgl/json"))["State"] as? [String: Any]) ?? [:]
        #expect(cglState["Paused"] as? Bool == false)
        #expect(try sh("cat /sys/fs/cgroup/cpu.max") == "75000 50000\n")
        #expect(try Self.call("POST", "/containers/cgl/restart?t=0").status == 204)
        #expect(try sh("cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max") == "67108864\n75000 50000\n")
        #expect(try Self.call("POST", "/containers/cgl/kill").status == 204)
        #expect(try Self.json("POST", "/containers/cgl/wait")["StatusCode"] as? Int == 137)
        #expect((try Self.json("GET", "/containers/cgl/json")["State"] as? [String: Any])?["OOMKilled"] as? Bool == false)

        // Bounded even if enforcement fails. No data or host mount is needed.
        let cgoLimits: [String: Any] = ["Memory": 96 * mi]
        let cgoCreate: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["awk", "BEGIN{s=\"x\";for(i=0;i<27;i++)s=s s}"], "HostConfig": cgoLimits]
        #expect(try Self.call("POST", "/containers/create?name=cgo", cgoCreate).status == 201)
        #expect(try Self.call("POST", "/containers/cgo/start").status == 204)
        var state: [String: Any] = [:]
        for _ in 0..<200 {
            state = ((try Self.json("GET", "/containers/cgo/json"))["State"] as? [String: Any]) ?? [:]
            if (state["Status"] as? String) != "running" { break }
            usleep(50_000)
        }
        #expect(state["OOMKilled"] as? Bool == true, "\(state)")
        #expect(state["ExitCode"] as? Int == 137, "\(state)")
    }

    // A quota given to a container that runs without one, its threads (more than there are vCPUs) in guest code and
    // never leaving it: they are taken out, all together held to it, and still end at once when stopped
    @Test func cpuQuotaReachesThreadsThatSpin() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/cgs?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let spin = "for i in $(seq 70); do (while :; do :; done) & done; while :; do :; done"
        #expect(try Self.call("POST", "/containers/create?name=cgs", ["Image": "alpine:3.22", "Cmd": ["sh", "-c", spin]]).status == 201)
        #expect(try Self.call("POST", "/containers/cgs/start").status == 204)
        func stats() throws -> (cpu: Double, periods: Int, throttled: Int) {
            let s = try Self.json("GET", "/containers/cgs/stats?stream=false&one-shot=true")["cpu_stats"] as? [String: Any] ?? [:]
            let t = s["throttling_data"] as? [String: Any] ?? [:]
            let used = (s["cpu_usage"] as? [String: Any])?["total_usage"] as? Int ?? 0
            return (Double(used) / 1e9, t["periods"] as? Int ?? 0, t["throttled_periods"] as? Int ?? 0)
        }
        usleep(500_000)
        #expect(try stats().periods == 0)
        #expect(try Self.call("POST", "/containers/cgs/update", ["NanoCpus": 200_000_000]).status == 200)
        usleep(300_000)
        let (s0, t0) = (try stats(), Date())
        usleep(2_000_000)
        let (s1, wall) = (try stats(), Date().timeIntervalSince(t0))
        #expect(s1.cpu - s0.cpu > wall * 0.1 && s1.cpu - s0.cpu < wall * 0.3, "\(s1.cpu - s0.cpu) s in \(wall) s")
        #expect(s1.throttled > s0.throttled)
        let asked = Date()
        #expect(try Self.call("POST", "/containers/cgs/stop?t=5").status == 204)
        #expect(Date().timeIntervalSince(asked) < 4)
    }

    // the calls of Guest/tmpcalls.c, memseals.c, nodecalls.c and fdcalls.c in a container with --tmpfs: its root a name store, their
    // answers those of a plain root (ContainerTests has what they are), i386's too
    @Test func tmpfsAndMemfdCallsInANameStore() throws {
        let server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/tc?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let programs = ["tmpcalls", "tmpcalls-i386", "memseals", "nodecalls /t", "nodecalls-i386 /t", "nodecalls /tmp", "fdcalls /t", "fdcalls-i386 /t"]
        let body: [String: Any] = [
            "Image": "alpine:3.22", "Cmd": ["sh", "-c", programs.map { "/p/\($0); rm -rf /t/*" }.joined(separator: "; ")],
            "HostConfig": ["Tmpfs": ["/t": "rw,exec,size=1m"], "CapAdd": ["SYS_ADMIN"], "Binds": ["\(Fixture.root)/tmp/dockless-tests:/p:ro"]],
        ]
        #expect(try Self.call("POST", "/containers/create?name=tc", body).status == 201)
        #expect(try Self.call("POST", "/containers/tc/start").status == 204)
        #expect(try Self.json("POST", "/containers/tc/wait")["StatusCode"] as? Int == 0)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let calls = try Fixture.dockless(["/tmp/dockless-tests/tmpcalls"], options: ["-v", "\(dir.path):/t:tmpfs=1048576"], timeout: 30).stdout
        let nodes = try Fixture.dockless(["/tmp/dockless-tests/nodecalls", "/t"], options: ["-v", "\(dir.path):/t:tmpfs=1048576"], timeout: 30).stdout
        let fds = try Fixture.dockless(["/tmp/dockless-tests/fdcalls", "/t"], options: ["-v", "\(dir.path):/t:tmpfs=1048576"], timeout: 30).stdout
        let want = try calls + calls + Fixture.dockless(["/tmp/dockless-tests/memseals"]).stdout + nodes + nodes + nodes + fds + fds
        let got = Self.text(try Self.call("GET", "/containers/tc/logs?stdout=1").body)
        #expect(got == want, "\(got)")
    }

    // inotify in a name store (the root, a volume): by inode, names' changes from the store's events, an open's,
    // a read's, a write's and a last close's from the engine; as Linux reports them
    @Test func watchesInNameStores() throws {
        let server = try Self.startServer()
        defer {
            for n in ["wr", "wv"] { _ = try? Self.call("DELETE", "/containers/\(n)?force=1") }
            _ = try? Self.call("DELETE", "/volumes/wvol?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let bind = "\(Fixture.root)/tmp/dockless-tests/watches:/watches:ro"
        for (name, dir, binds) in [("wr", "/w", [bind]), ("wv", "/v/w", [bind, "wvol:/v"])] {
            let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["/watches", dir], "HostConfig": ["Binds": binds]]
            #expect(try Self.call("POST", "/containers/create?name=\(name)", body).status == 201)
            #expect(try Self.call("POST", "/containers/\(name)/start").status == 204)
            #expect(try Self.json("POST", "/containers/\(name)/wait")["StatusCode"] as? Int == 0)
            let d = dir
            let want = """
                start:
                create: [\(d) CREATE Makefile]
                write: [\(d) MODIFY Makefile] [\(d) CLOSE_WRITE Makefile]
                create2: [\(d) CREATE makefile] [\(d) CLOSE_WRITE makefile]
                chmod: [\(d) ATTRIB Makefile]
                rename: [\(d) MOVED_FROM c1 Makefile] [\(d)/sub MOVED_TO c1 M]
                append: [\(d) MODIFY f] [\(d)/f MODIFY] [\(d) CLOSE_WRITE f] [\(d)/f CLOSE_WRITE]
                unlink: [\(d)/sub DELETE M]
                movefile: [\(d) MOVED_FROM c1 f] [\(d) MOVED_TO c1 f2] [\(d)/f MOVE_SELF]
                unlinkwatched: [\(d)/f ATTRIB] [\(d)/f DELETE_SELF] [\(d)/f IGNORED] [\(d) DELETE f2]
                rmdir: [\(d)/sub DELETE_SELF] [\(d)/sub IGNORED] [\(d) DELETE ISDIR sub]
                etc: [/etc CREATE newone] [/etc DELETE newone]
                rfile: [\(d) CREATE r] [\(d) MODIFY r] [\(d) CLOSE_WRITE r]
                read: [\(d) OPEN r] [\(d)/r OPEN] [\(d) ACCESS r] [\(d)/r ACCESS] [\(d) CLOSE_NOWRITE r] [\(d)/r CLOSE_NOWRITE]
                readdir: [\(d) OPEN ISDIR] [\(d) ACCESS ISDIR] [\(d) CLOSE_NOWRITE ISDIR]

                """
            let got = Self.text(try Self.call("GET", "/containers/\(name)/logs?stdout=1").body)
            #expect(got == want, "\(got)")
        }
    }

    // a container's monitor keeps it going without a server; the next server finds it as it is
    @Test func containersOutliveTheServer() throws {
        var server = try Self.startServer()
        defer {
            _ = try? Self.call("DELETE", "/containers/tick?force=1")
            Self.stopServer(server)
        }
        try Self.alpine()
        let body: [String: Any] = ["Image": "alpine:3.22", "Cmd": ["sh", "-c", "i=0; while :; do i=$((i+1)); echo $i; sleep 0.1; done"]]
        #expect(try Self.call("POST", "/containers/create?name=tick", body).status == 201)
        #expect(try Self.call("POST", "/containers/tick/start").status == 204)
        let log = try Self.json("GET", "/containers/tick/json")["LogPath"] as? String ?? ""
        for _ in 0..<100 where Self.logged(log) == 0 { usleep(100_000) }  // (its first line, however loaded the machine)
        Self.stopServer(server)
        // no server: the log grows on (seen in the file itself, between this server's end and the next's start)
        let before = Self.logged(log)
        var grew = false
        for _ in 0..<100 where !grew {
            usleep(100_000)
            grew = Self.logged(log) > before
        }
        server = try Self.startServer()
        let state = try Self.json("GET", "/containers/tick/json")["State"] as? [String: Any]
        #expect(state?["Running"] as? Bool == true)
        // and the next server reads on from it
        let n = Int(Self.text(try Self.call("GET", "/containers/tick/logs?stdout=1&tail=1").body).trimmingCharacters(in: .whitespacesAndNewlines)) ?? -1
        #expect(before > 0 && grew && n > 0, "\(before) \(grew) \(n)")  // it counted on while no server ran
        let e = try Self.json("POST", "/containers/tick/exec", ["Cmd": ["echo", "exec-ok"], "AttachStdout": true])["Id"] as? String ?? ""
        #expect(try Self.hijack("/exec/\(e)/start", ["Detach": false], stdin: "").map { $0.1 }.joined() == "exec-ok\n")
        #expect(try Self.call("POST", "/containers/tick/stop?t=2").status == 204)
        #expect((try Self.json("GET", "/containers/tick/json")["State"] as? [String: Any])?["Running"] as? Bool == false)
    }

    // Docker's own CLI and compose plugin (fetched once into .test-data/tools, checksums pinned)
    @Test func dockerCLIAndCompose() throws {
        let tools = "\(Fixture.data)/tools"
        try Fixture.check(Fixture.run("/bin/sh", ["\(Fixture.repo)/scripts/fetch-docker-tools.sh", tools]), "fetching the docker CLI")
        let server = try Self.startServer()
        defer {
            Self.stopServer(server)
        }
        let project = "\(Fixture.data)/api-project"
        try? FileManager.default.removeItem(atPath: project)
        try FileManager.default.createDirectory(atPath: project, withIntermediateDirectories: true)
        try """
        services:
          web:
            image: alpine:3.22
            command: sh -c 'while :; do echo hello-web | nc -l -p 8080; done'
            healthcheck: {test: ["CMD-SHELL", "nc -z localhost 8080"], interval: 1s, retries: 30}
          client:
            image: alpine:3.22
            depends_on: {web: {condition: service_healthy}}
            command: sh -c 'for i in 1 2 3 4 5 6 7 8 9 10; do nc web 8080 </dev/null && break; sleep 0.2; done'
        """.write(toFile: "\(project)/compose.yaml", atomically: true, encoding: .utf8)
        // the CLI and the plugin: DOCKER_HOST to the server, DOCKER_CONFIG to where the plugin is
        func docker(_ args: [String], timeout: TimeInterval = 120) -> Fixture.Output {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            p.arguments = ["DOCKER_HOST=unix://\(Self.sock)", "DOCKER_CONFIG=\(tools)/config", "\(tools)/docker"] + args
            p.currentDirectoryURL = URL(fileURLWithPath: project)
            let out = Pipe()
            p.standardOutput = out
            p.standardError = out
            p.standardInput = FileHandle.nullDevice
            guard (try? p.run()) != nil else { return Fixture.Output(stdout: "", stderr: "", status: -1) }
            let d = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            return Fixture.Output(stdout: String(decoding: d, as: UTF8.self), stderr: "", status: p.terminationStatus)
        }
        let run = docker(["run", "--rm", "alpine:3.22", "sh", "-c", "echo from-cli; exit 3"])
        #expect(run.stdout.contains("from-cli") && run.status == 3)
        // The root's path and overlay generations and its event ring go with the container.
        let home = try Self.resolvedHome()
        func store(_ cidfile: String) throws -> String {
            let id = try String(contentsOfFile: cidfile, encoding: .utf8)
            return "\(home)/store.noindex/c/\(id.prefix(12))"
        }
        func resources(_ root: String) -> [Int32] {
            (0...2).filter { kind in
                let fd = dkl_test_root_open(root, kind, 0)
                if fd < 0 {
                    #expect(errno == ENOENT)
                    return false
                }
                close(fd)
                return true
            }
        }
        let kept = "\(project)/kept.cid"
        let removed = "\(project)/removed.cid"
        unlink(kept)
        unlink(removed)
        #expect(docker(["run", "--cidfile", kept, "--name", "shm-kept", "-v", "shm-volume:/data", "alpine:3.22", "true"]).status == 0)
        let root = try store(kept)
        let volume = "\(home)/store.noindex/v/shm-volume"
        #expect(resources(root) == [0, 1, 2])
        #expect(resources(volume) == [1, 2])
        #expect(docker(["rm", "shm-kept"]).status == 0)
        #expect(resources(root).isEmpty)
        #expect(docker(["volume", "rm", "shm-volume"]).status == 0)
        #expect(resources(volume).isEmpty)
        #expect(docker(["run", "--rm", "--cidfile", removed, "alpine:3.22", "true"]).status == 0)
        // (its monitor removes it after docker run has its exit code: its directory, gone last)
        let rid = ((try? String(contentsOfFile: removed, encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        for _ in 0..<100 where FileManager.default.fileExists(atPath: "\(Self.home)/c/\(rid.prefix(12))") { usleep(50_000) }
        let gone = try store(removed)
        #expect(resources(gone).isEmpty)
        let up = docker(["compose", "up", "-d"])  // the client starts once web is healthy
        #expect(up.status == 0, "\(up.stdout)")
        let ps = docker(["compose", "ps", "--format", "{{.Service}} {{.Status}}"])
        #expect(ps.stdout.contains("web Up") && ps.stdout.contains("(healthy)"), "\(ps.stdout)")
        let wait = docker(["compose", "wait", "client"])
        #expect(wait.status == 0 && wait.stdout.contains("exited with status code 0"), "\(wait.stdout)")
        #expect(docker(["compose", "logs", "--no-log-prefix", "client"]).stdout.contains("hello-web"))
        #expect(docker(["compose", "down"]).status == 0)
        #expect(Fixture.words(docker(["ps", "-aq", "--filter", "label=com.docker.compose.project=api-project"]).stdout).isEmpty)
    }
}
