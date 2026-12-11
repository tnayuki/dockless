// dockless serve: the Docker Engine API on a unix socket, spoken to as Docker's clients do (a store of its
// own under .test-data; alpine pulled once, network access the first time).
import CDockless
import Darwin
import Foundation
import Testing

@Suite(.serialized) struct ApiTests {
    static let home = "\(Fixture.data)/api-home"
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
        server.terminate()
        server.waitUntilExit()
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
            "Image": "alpine:3.22", "ExposedPorts": ["8080/tcp": [String: Any]()],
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

        // exec: stdin in, stdout and stderr apart, the exit code
        let eid =
            try Self.json("POST", "/containers/web/exec", ["Cmd": ["sh", "-c", "cat; echo oops >&2; exit 5"], "AttachStdin": true, "AttachStdout": true, "AttachStderr": true])[
                "Id"] as? String ?? ""
        let frames = try Self.hijack("/exec/\(eid)/start", ["Detach": false, "Tty": false], stdin: "piped\n")
        #expect(frames.filter { $0.0 == 1 }.map { $0.1 }.joined() == "piped\n")
        #expect(frames.filter { $0.0 == 2 }.map { $0.1 }.joined() == "oops\n")
        #expect(try Self.json("GET", "/exec/\(eid)/json")["ExitCode"] as? Int == 5)

        // stop: SIGTERM reaches the guest, which ends on its own
        #expect(try Self.call("POST", "/containers/web/stop?t=10").status == 204)
        #expect(Self.text(try Self.call("GET", "/containers/web/logs?stdout=1&tail=1").body) == "bye\n")
        let list = try JSONSerialization.jsonObject(with: try Self.call("GET", "/containers/json?all=1").body) as? [[String: Any]] ?? []
        #expect(Set(list.compactMap { $0["Id"] as? String }) == [id, cid])
        #expect(try Self.call("DELETE", "/containers/web").status == 204)
        #expect(try Self.call("GET", "/containers/web/json").status == 404)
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
        // 8 times the size: 8 times the time (64 the square's), a second's slack for what is fixed
        #expect(took[1] < 24 * took[0] + 1, "\(took)")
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
        usleep(500_000)
        Self.stopServer(server)
        func last() throws -> Int { Int(Self.text(try Self.call("GET", "/containers/tick/logs?stdout=1&tail=1").body).trimmingCharacters(in: .whitespacesAndNewlines)) ?? -1 }
        usleep(1_000_000)  // no server: the log grows on
        server = try Self.startServer()
        let state = try Self.json("GET", "/containers/tick/json")["State"] as? [String: Any]
        #expect(state?["Running"] as? Bool == true)
        let n = try last()
        #expect(n >= 12)  // it counted on while no server ran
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
        // the engine's path-cache generation (POSIX shared memory named after the root: sys/path.c) goes with the
        // container: docker rm's, or --rm's when it ends
        func pathCache(_ cidfile: String) -> String {
            let id = ((try? String(contentsOfFile: cidfile, encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            // (named after the root resolved, as the engine and the server name it: a store under /tmp is /private/tmp's)
            var home = Self.home
            if let r = realpath(Self.home, nil) {
                home = String(cString: r)
                free(r)
            }
            var h: UInt64 = 1_469_598_103_934_665_603
            for b in "\(home)/c/\(id.prefix(12))/rootfs".utf8 { h = (h ^ UInt64(b)) &* 1_099_511_628_211 }
            return String(format: "/dkl.%016llx", h)
        }
        let kept = "\(project)/kept.cid"
        let removed = "\(project)/removed.cid"
        unlink(kept)
        unlink(removed)
        #expect(docker(["run", "--cidfile", kept, "--name", "shm-kept", "alpine:3.22", "true"]).status == 0)
        #expect(shm_unlink(pathCache(kept)) == 0)  // (there while the container is: the check's own control)
        #expect(docker(["rm", "shm-kept"]).status == 0)
        #expect(docker(["run", "--rm", "--cidfile", removed, "alpine:3.22", "true"]).status == 0)
        // (its monitor removes it after docker run has its exit code: its directory, gone last)
        let rid = ((try? String(contentsOfFile: removed, encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        for _ in 0..<100 where FileManager.default.fileExists(atPath: "\(Self.home)/c/\(rid.prefix(12))") { usleep(50_000) }
        #expect(shm_unlink(pathCache(removed)) != 0 && errno == ENOENT)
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
