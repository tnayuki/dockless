import Darwin
import Foundation

extension API {
    // ---- execs: each a monitor of its own, for one run
    static func execRoute(_ r: Request, _ conn: Conn, _ p: [String]) throws -> Bool {
        guard p.count == 3 else { throw APIError(404, "page not found") }
        lock.lock()
        guard let e = execs[p[1]] else {
            lock.unlock()
            throw APIError(404, "No such exec instance: \(p[1])")
        }
        switch (r.method, p[2]) {
        case ("GET", "json"):
            defer { lock.unlock() }
            conn.json(
                200,
                [
                    "ID": e.id, "Running": e.running, "ExitCode": e.exitCode.map { $0 as Any } ?? NSNull(), "ContainerID": e.ctr, "Pid": Int(e.pid),
                    "OpenStdin": e.attachStdin, "OpenStdout": e.attachStdout, "OpenStderr": e.attachStderr, "CanRemove": false, "DetachKeys": "",
                    "ProcessConfig": ["entrypoint": e.cmd.first ?? "", "arguments": Array(e.cmd.dropFirst()), "tty": e.tty, "user": e.user ?? "", "privileged": false],
                ])
            return true
        case ("POST", "resize"):
            lock.unlock()
            if e.tty, let h = r.int("h"), let w = r.int("w") { ask(e.socket, "resize \(h) \(w)") }
            conn.respond(200, Data(), type: "text/plain")
            return true
        case ("POST", "start"):
            let b = r.json
            let detach = b["Detach"] as? Bool ?? false
            if let t = b["Tty"] as? Bool { e.tty = t }
            do {
                guard !e.started else { throw APIError(409, "exec \(e.id) has already run") }
                guard let c = containers[e.ctr] else { throw APIError(409, "container \(e.ctr) is not running") }
                let run = c.ms
                guard run.state == "running", run.pid > 0 else { throw APIError(409, "container \(e.ctr) is not running") }
                if run.paused { throw APIError(409, "Container \(c.id) is paused, unpause the container before exec") }
                let l = try launch(c, exec: e)
                let args = ["--engine-pid", String(run.pid)] + l.args
                var spec = MonitorSpec(args: args, env: l.env, cwd: l.cwd, log: "\(c.cdir)/exec-\(e.id).log", state: e.statePath, socket: e.socket)
                spec.exec = true
                spec.execID = e.id
                spec.record = "\(dir)/containers/\(c.id).json"
                spec.tty = e.tty
                spec.stdin = e.attachStdin && !detach
                spec.stdinOnce = true
                if let cs = b["ConsoleSize"] as? [Int], cs.count == 2 { (spec.rows, spec.cols) = (cs[0], cs[1]) }
                spec.waitAttach = detach ? 0 : 1
                let path = "\(c.cdir)/exec-\(e.id).spec"
                guard let d = try? JSONEncoder().encode(spec), (try? d.write(to: URL(fileURLWithPath: path), options: .atomic)) != nil else {
                    throw APIError(500, "\(path): cannot write")
                }
                var a = c.attrs
                a["execID"] = e.id
                // (launched under the log's lock: its monitor's exec_die comes after this, and one not launched has neither)
                try eventLog.append {
                    try monitorLauncher(path)
                    return message("container", "exec_start: \(e.cmd.joined(separator: " "))", id: c.id, attrs: a)
                }
                e.started = true
                e.save("\(c.cdir)/exec-\(e.id).meta")
            } catch {
                lock.unlock()
                throw error
            }
            lock.unlock()
            if detach {
                conn.respond(200, Data(), type: "text/plain")
                return true
            }
            conn.hijack(r, multiplexed: !e.tty)
            let deadline = Date().addingTimeInterval(15)
            if let fd = socketWait(e.socket, while: { Date() < deadline && !conn.closed }) {
                let cmd = "attach \(e.attachStdout ? 1 : 0) \(e.attachStderr ? 1 : 0) \(e.attachStdin ? 1 : 0) 0 1\n"
                _ = cmd.withCString { write(fd, $0, strlen($0)) }
                relay(conn, monitor: fd, raw: e.tty, input: e.attachStdin)
            }
            let end = Date().addingTimeInterval(5)  // its exit code, written as it ended
            while e.exitCode == nil && Date() < end { usleep(10_000) }
            shutdown(conn.fd, SHUT_RDWR)
            return false
        default:
            lock.unlock()
            throw APIError(404, "page not found")
        }
    }
}
