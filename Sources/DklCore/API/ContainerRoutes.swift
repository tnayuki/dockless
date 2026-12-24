import Darwin
import Foundation

extension API {
    // ---- containers
    static func containerRoute(_ r: Request, _ conn: Conn, _ p: [String]) throws -> Bool {
        let m = r.method
        if p.count == 2 && p[1] == "json" && m == "GET" {
            lock.lock()
            defer { lock.unlock() }
            conn.json(200, listContainers(r))
            return true
        }
        if p.count == 2 && p[1] == "create" && m == "POST" {
            let (id, warnings) = try create(r)
            conn.json(201, ["Id": id, "Warnings": warnings])
            return true
        }
        if p.count == 2 && p[1] == "prune" && m == "POST" {
            lock.lock()
            let gone = containers.values.filter { $0.state != "running" && $0.state != "restarting" && matchesLabels($0.labels, r.filters["label"]) }.map { $0.id }
            lock.unlock()
            for id in gone { try? remove(id, force: false, volumes: false) }
            conn.json(200, ["ContainersDeleted": gone, "SpaceReclaimed": 0])
            return true
        }
        guard p.count >= 2 else { throw APIError(404, "page not found") }
        let ref = p[1]
        let action = p.count > 2 ? p[2] : ""
        switch (m, action) {
        case ("GET", "json"):
            lock.lock()
            defer { lock.unlock() }
            conn.json(200, inspect(try mustContainer(ref)))
        case ("DELETE", ""):
            try remove(ref, force: r.flag("force"), volumes: r.flag("v"))
            conn.respond(204)
        case ("POST", "start"):
            lock.lock()
            let c: Ctr
            do { c = try mustContainer(ref) } catch {
                lock.unlock()
                throw error
            }
            if c.state == "running" {
                lock.unlock()
                conn.respond(304)
                return true
            }
            do { try start(c) } catch {
                // as Docker's: an AutoRemove container whose start failed goes (its anonymous volumes too), or a
                // client waiting for it to be removed (docker run --rm, after the error) waits for ever. Marked
                // as being removed before the lock is let go: no other start can run it meanwhile, to be
                // stopped and removed under it.
                let auto = c.hostConfig["AutoRemove"] as? Bool == true && !c.removing
                if auto { c.removing = true }
                lock.unlock()
                if auto { try? remove(c.id, force: true, volumes: true, marked: true) }
                throw error
            }
            lock.unlock()
            conn.respond(204)
        case ("POST", "stop"), ("POST", "restart"):
            lock.lock()
            let c = try { () throws -> Ctr in
                defer { lock.unlock() }
                return try mustContainer(ref)
            }()
            let wasRunning = c.state == "running"
            stop(c, timeout: r.int("t"), signal: r.q("signal"))
            if action == "restart" {
                lock.lock()
                defer { lock.unlock() }
                try start(c)
            } else if !wasRunning {
                conn.respond(304)
                return true
            }
            if action == "stop" {
                lock.lock()
                event("container", "stop", id: c.id, attrs: c.attrs)
                lock.unlock()
            }
            conn.respond(204)
        case ("POST", "kill"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard c.state == "running", c.pid > 0 else { throw APIError(409, "Container \(c.id) is not running") }
            let s = r.q("signal") ?? "KILL"
            guard let sig = linuxSignal(s) else { throw APIError(400, "Invalid signal: \(s)") }
            send(c, sig)  // (KILL: no restart policy brings it back)
            var a = c.attrs
            a["signal"] = s
            event("container", "kill", id: c.id, attrs: a)
            conn.respond(204)
        case ("POST", "wait"): return try wait(r, conn, ref)
        case ("GET", "logs"): return try logs(r, conn, ref)
        case ("POST", "attach"): return try attach(r, conn, ref)
        case ("POST", "resize"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            if c.tty, let h = r.int("h"), let w = r.int("w") { ask(c.socket, "resize \(h) \(w)") }
            conn.respond(200, Data(), type: "text/plain")
        case ("POST", "exec"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            if c.windows { throw APIError(501, "exec in a Windows container is not supported yet") }
            guard c.state == "running" else { throw APIError(409, "container \(c.id) is not running") }
            if c.paused { throw APIError(409, "Container \(c.id) is paused, unpause the container before exec") }
            let e = Exec(id: newID(), ctr: c.id, body: r.json)
            guard !e.cmd.isEmpty else { throw APIError(400, "No exec command specified") }
            e.statePath = "\(c.cdir)/exec-\(e.id).json"
            e.save("\(c.cdir)/exec-\(e.id).meta")
            execs[e.id] = e
            var a = c.attrs
            a["execID"] = e.id
            event("container", "exec_create: \(e.cmd.joined(separator: " "))", id: c.id, attrs: a)
            conn.json(201, ["Id": e.id])
        case ("POST", "rename"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard let n = r.q("name"), validName(n) else { throw APIError(400, "invalid container name") }
            if let o = container(n), o.id != c.id { throw APIError(409, "Conflict. The container name \"/\(n)\" is already in use by container \"\(o.id)\"") }
            c.name = n
            c.save()
            rewriteHostsAround(c)
            event("container", "rename", id: c.id, attrs: c.attrs)
            conn.respond(204)
        case ("POST", "update"): conn.json(200, ["Warnings": limitWarnings(r.json)])
        case ("GET", "top"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard c.state == "running" else { throw APIError(409, "Container \(c.id) is not running") }
            let argv = (c.config["Entrypoint"] as? [String] ?? []) + (c.config["Cmd"] as? [String] ?? [])
            conn.json(200, ["Titles": ["PID", "CMD"], "Processes": [["1", argv.joined(separator: " ")]]])
        case ("GET", "stats"): return try stats(r, conn, ref)
        case ("PUT", "archive"): return try putArchive(r, conn, ref)
        case ("GET", "archive"), ("HEAD", "archive"): return try getArchive(r, conn, ref)
        case ("POST", "pause"), ("POST", "unpause"):
            lock.lock()
            defer { lock.unlock() }
            let c = try mustContainer(ref)
            guard c.state == "running", c.pid > 0 else { throw APIError(409, "Container \(c.id) is not running") }
            let on = action == "pause"
            if c.paused == on { throw APIError(409, "Container \(c.id) is \(on ? "already paused" : "not paused")") }
            // (its run over meanwhile, or its monitor gone: not running, nothing paused)
            guard pause(c, on) else { throw APIError(409, "Container \(c.id) is not running") }
            event("container", action, id: c.id, attrs: c.attrs)
            conn.respond(204)
        default: throw APIError(404, "page not found: \(m) \(r.path)")
        }
        return true
    }

    // POST /containers/{id}/wait: the answer once the condition holds (the headers at once: clients
    // wait on the body)
    static func wait(_ r: Request, _ conn: Conn, _ ref: String) throws -> Bool {
        lock.lock()
        let c: Ctr
        do { c = try mustContainer(ref) } catch {
            lock.unlock()
            throw error
        }
        lock.unlock()
        // (its events wake this: the end its monitor tells, and its removal; looked at every 50 ms too, for what
        // no event says: a monitor killed, a container no monitor's events are followed of)
        let cond = r.q("condition") ?? "not-running"
        let before = c.ms
        var last = before.exitCode
        conn.startChunked()
        lock.lock()
        while !conn.closed {
            if container(c.id) == nil { break }
            let m = c.ms
            if MonitorState.read(c.statePath) != nil { last = m.exitCode } else if let e = exitRecord(c.id) ?? c.lastExit { last = e }
            if cond == "next-exit" ? m.finishedAt > before.finishedAt : cond != "removed" && m.state != "running" && m.state != "restarting" { break }
            lock.wait(until: Date().addingTimeInterval(0.05))
        }
        lock.unlock()
        if MonitorState.read(c.statePath) == nil, let e = exitRecord(c.id) ?? c.lastExit { last = e }  // (removed: what its monitor said)
        conn.chunkJSON(["StatusCode": last, "Error": NSNull()])
        conn.endChunked()
        return true
    }
}
