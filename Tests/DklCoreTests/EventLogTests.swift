// Docker's event log (API/Events.swift): its writers, its files, its readers; and what /events makes of it.
import Darwin
import Foundation
import Testing

@testable import DklCore

@Suite struct EventLogTests {
    static func parse(_ line: Data) -> [String: Any]? { (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] }
    static func ids(_ r: EventLog.Reader) -> (ids: [String], whole: Bool) {
        var out: [String] = []
        let whole = r.read { if let id = parse($0)?["id"] as? String { out.append(id) } }
        return (out, whole)
    }
    func files(_ log: EventLog) throws -> [Int] { try FileManager.default.contentsOfDirectory(atPath: log.dir).compactMap { Int($0) }.sorted() }

    @Test func rotation() throws {
        let log = EventLog(dir: TestEnv.dir("events") + "/new", limit: 2000)  // (made by its first use)
        let follower = try #require(log.reader(fromStart: false))
        let slow = try #require(log.reader(fromStart: false))
        var followed: [String] = []
        let all = (0..<200).map { "e\($0)" }
        for id in all {
            log.append { API.message("volume", "create", id: id, attrs: [:]) }
            let r = Self.ids(follower)
            #expect(r.whole)
            followed += r.ids
        }
        #expect(followed == all)  // from one file to the next, each once
        let kept = try files(log)
        #expect(kept.count == 2 && kept[0] > 1 && kept[1] == kept[0] + 1)
        for n in kept { #expect((try FileManager.default.attributesOfItem(atPath: "\(log.dir)/\(n)")[.size] as? Int ?? .max) <= 2000) }
        let past = Self.ids(try #require(log.reader(fromStart: true)))
        #expect(past.whole && past.ids.count > 10 && past.ids == Array(all.suffix(past.ids.count)))
        #expect(!Self.ids(slow).whole)  // the files after its own gone before it read them: it is told
    }

    @Test func aLineLargerThanAFile() throws {
        let log = EventLog(dir: TestEnv.dir("events"), limit: 1000)
        for id in ["a", String(repeating: "b", count: 5000), "c"] { log.append { API.message("volume", "create", id: id, attrs: [:]) } }
        #expect(Self.ids(try #require(log.reader(fromStart: true))).ids.map(\.count) == [5000, 1])
        #expect(try files(log) == [2, 3])
    }

    // each writer opens the lock itself, as another process does; the files change under them too
    @Test func concurrentWriters() throws {
        let dir = TestEnv.dir("events")
        let reader = try #require(EventLog(dir: dir).reader(fromStart: true))
        DispatchQueue.concurrentPerform(iterations: 8) { w in
            for i in 0..<100 { EventLog(dir: dir).append { API.message("volume", "create", id: "\(w)-\(i)", attrs: ["pad": String(repeating: "x", count: 100 * w)]) } }
        }
        var lines: [[String: Any]] = []
        var broken = 0
        #expect(reader.read { if let e = Self.parse($0) { lines.append(e) } else { broken += 1 } })
        #expect(broken == 0 && lines.count == 800 && Set(lines.compactMap { $0["id"] as? String }).count == 800)
        let times = lines.compactMap { ($0["timeNano"] as? NSNumber)?.int64Value }
        #expect(times == times.sorted())
        for w in 0..<8 { #expect(lines.compactMap { $0["id"] as? String }.filter { $0.hasPrefix("\(w)-") } == (0..<100).map { "\(w)-\($0)" }) }
    }

    @Test func aLineCutOffIsSkipped() throws {
        let log = EventLog(dir: TestEnv.dir("events"))
        let live = try #require(log.reader(fromStart: true))
        log.append { API.message("volume", "create", id: "a", attrs: [:]) }
        let fd = open("\(log.dir)/1", O_WRONLY | O_APPEND)
        _ = "{\"Type\":\"volume\",\"id\":\"cut".withCString { write(fd, $0, strlen($0)) }
        close(fd)
        #expect(Self.ids(live).ids == ["a"])
        log.append { API.message("volume", "create", id: "b", attrs: [:]) }
        log.append { nil }  // (nothing to tell: no line)
        #expect(Self.ids(live).ids == ["b"])
        #expect(Self.ids(try #require(log.reader(fromStart: true))).ids == ["a", "b"])
    }

    @Test func times() throws {
        #expect(try API.nanos("1766650000.012345678") == 1_766_650_000_012_345_678)
        #expect(try API.nanos("1766650000.5") == 1_766_650_000_500_000_000 && API.nanos("7") == 7_000_000_000 && API.nanos(nil) == nil && API.nanos("") == nil)
        // (no overflow, here or in what is left until it)
        #expect(try API.nanos("\(Int64.min)") == 0 && API.nanos("-5") == 0 && API.nanos("\(Int64.max)") == (1 << 33) * 1_000_000_000)
        for bad in ["x", "1.x", "1.-5", ".5"] { #expect(throws: APIError.self) { try API.nanos(bad) } }
    }
}

extension APIServerTests {
    static func now(_ after: TimeInterval = 0) -> String { String(format: "%.6f", Date().timeIntervalSince1970 + after) }
    static func told(_ query: String, filters: String = "{}") -> [[String: Any]] {
        let r = Wire.call("GET", "/events?\(query)&filters=\(Wire.q(filters))", stay: true)
        #expect(r.status == 200, "\(r.text)")
        return r.text.split(separator: "\n").compactMap { EventLogTests.parse(Data($0.utf8)) }
    }
    static func actions(_ es: [[String: Any]]) -> [String] { es.compactMap { $0["Action"] as? String } }

    // what is past, with the filters live events have
    @Test func eventsSince() {
        let before = Self.now()
        _ = Wire.call("POST", "/volumes/create", ["Name": "unit-evs"])
        usleep(2000)
        let between = Self.now()
        usleep(2000)
        _ = Wire.call("DELETE", "/volumes/unit-evs")
        let mine = #"{"volume":["unit-evs"],"type":["volume"]}"#
        #expect(Self.actions(Self.told("since=\(before)&until=\(Self.now())", filters: mine)) == ["create", "destroy"])
        #expect(Self.actions(Self.told("since=\(between)&until=\(Self.now())", filters: mine)) == ["destroy"])
        #expect(Self.actions(Self.told("until=\(between)", filters: mine)) == ["create"])
        #expect(Self.actions(Self.told("since=\(before)&until=\(Self.now())", filters: #"{"volume":["unit-evs"],"type":["volume"],"event":["destroy"]}"#)) == ["destroy"])
        #expect(Wire.call("GET", "/events?since=\(Self.now())&until=\(before)").status == 400)
        #expect(Wire.call("GET", "/events?since=yesterday").status == 400)
        // one to come: nothing before it
        let (from, to) = (Self.now(2), Self.now(3))
        let early = Thread.detached { Self.told("since=\(from)&until=\(to)", filters: #"{"event":["early"]}"#) }
        usleep(500_000)
        API.event("volume", "early", id: "before", attrs: [:])
        #expect(early.wait().isEmpty)
    }

    // an exec's start and its end, a detached one's too; neither of one that was not launched
    @Test func anExecsEvents() throws {
        let before = Self.now()
        let id = create("unit-ev-exec", ["Cmd": ["sleep", "100"]])
        defer { remove(id) }
        #expect(Wire.call("POST", "/containers/\(id)/start").status == 204)
        let e = try #require(Wire.call("POST", "/containers/\(id)/exec", ["Cmd": ["true"]]).json["Id"] as? String)
        let launcher = API.monitorLauncher
        API.monitorLauncher = { _ in throw APIError(500, "not launched") }
        let failed = Wire.call("POST", "/exec/\(e)/start", ["Detach": true])
        API.monitorLauncher = launcher
        #expect(failed.status == 500)
        #expect(Wire.call("POST", "/exec/\(e)/start", ["Detach": true]).status == 200)
        func told() -> [[String: Any]] { Self.told("since=\(before)&until=\(Self.now())", filters: #"{"container":["unit-ev-exec"],"type":["container"]}"#) }
        #expect(TestEnv.eventually { Self.actions(told()).contains("exec_die") })
        #expect(Self.actions(told()).filter { $0.hasPrefix("exec_") } == ["exec_create: true", "exec_start: true", "exec_die"])
        let attrs = (told().last?["Actor"] as? [String: Any])?["Attributes"] as? [String: String]
        #expect(attrs?["execID"] == e && attrs?["name"] == "unit-ev-exec")
    }

    // clients that come while events are written: each one once, in order, whether it was there before them or not
    @Test func eventsAcrossTheSeam() {
        let before = Self.now()
        let until = Self.now(3)
        let writer = Thread.detached { for i in 0..<400 { API.event("volume", "seam", id: "\(i)", attrs: [:]) } }
        let clients = (0..<6).map { _ in
            usleep(5000)
            return Thread.detached { Self.told("since=\(before)&until=\(until)", filters: #"{"event":["seam"]}"#).compactMap { $0["id"] as? String } }
        }
        writer.wait()
        for c in clients { #expect(c.wait() == (0..<400).map { "\($0)" }) }
    }

    // a container's events, once each though its monitor and the server both see them: its own end, docker rm -f's,
    // AutoRemove's; the name it has by then
    @Test func aContainersEventsAreToldOnce() {
        let before = Self.now()
        let id = create("unit-ev-once", ["Cmd": ["sh", "-c", "exit 3"], "Labels": ["mine": "1"]])
        #expect(Wire.call("POST", "/containers/\(id)/start").status == 204)
        #expect(Wire.call("POST", "/containers/\(id)/wait").json["StatusCode"] as? Int == 3)
        let ended = Self.told("since=\(before)&until=\(Self.now())", filters: #"{"container":["unit-ev-once"],"type":["container"]}"#)
        #expect(Self.actions(ended) == ["create", "start", "die"])
        let attrs = (ended.last?["Actor"] as? [String: Any])?["Attributes"] as? [String: String]
        #expect(attrs?["exitCode"] == "3" && attrs?["name"] == "unit-ev-once" && attrs?["mine"] == "1" && attrs?["image"] == "unit/base:1")
        remove(id)

        let auto = create("unit-ev-auto", ["Cmd": ["sleep", "100"], "HostConfig": ["AutoRemove": true]])
        #expect(Wire.call("POST", "/containers/\(auto)/start").status == 204)
        #expect(Wire.call("POST", "/containers/\(auto)/rename?name=unit-ev-renamed").status == 204)
        remove(auto)
        let quick = create("unit-ev-quick", ["Cmd": ["true"], "HostConfig": ["AutoRemove": true]])
        #expect(Wire.call("POST", "/containers/\(quick)/start").status == 204)
        _ = Wire.call("POST", "/containers/\(quick)/wait?condition=removed")
        #expect(TestEnv.eventually { !Store.exists("\(API.dir)/containers/\(quick).json") })

        // written again by the server while its monitor takes it away: told once, by whichever of the two took the record
        let late = create("unit-ev-late", ["Cmd": ["true"], "HostConfig": ["AutoRemove": true]])
        API.lock.lock()
        let c = API.containers[late]!
        Store.rmrf(c.cdir)
        c.save()
        c.save()
        API.lock.unlock()
        #expect(!Store.exists("\(API.dir)/containers/\(late).json"))

        let told = Self.told("since=\(before)&until=\(Self.now())", filters: #"{"type":["container"]}"#)
        func of(_ id: String) -> [[String: Any]] { told.filter { $0["id"] as? String == id } }
        #expect(Self.actions(of(id)) == ["create", "start", "die", "destroy"])
        #expect(Self.actions(of(auto)) == ["create", "start", "rename", "die", "destroy"])
        #expect(((of(auto).last?["Actor"] as? [String: Any])?["Attributes"] as? [String: String])?["name"] == "unit-ev-renamed")
        #expect(Self.actions(of(quick)) == ["create", "start", "die", "destroy"])
        #expect(Self.actions(of(late)) == ["create", "destroy"])
        remove(late)
    }
}
