import Darwin
import DocklessKit
import Foundation

extension Build.Builder {
    // ---- RUN: dockless run [--ids ...] [-v HOST:GUEST[:ro]]... ROOT ARGV... in the stage's working directory
    func run(
        _ st: Stage, _ argv: [String], volumes: [String] = [], hosts: [String] = [], limits: [[String: Any]] = [], env extra: [String] = [], offline: Bool = false,
        step: BuildStep? = nil
    ) throws {
        var a = ["run", "--path-cache", "1"]  // a stage's root is dockless's own
        let network = sdir + "/net-" + UUID().uuidString
        let virtual = offline || !hosts.isEmpty  // (offline, RUN --network=none: loopback its own too)
        defer { if virtual { Store.rmrf(network) } }
        if virtual {
            try FileManager.default.createDirectory(atPath: network, withIntermediateDirectories: false)
            let lines = ["127.0.0.1 localhost", "::1 localhost ip6-localhost"] + hosts
            try (lines.joined(separator: "\n") + "\n").write(toFile: network + "/hosts", atomically: true, encoding: .utf8)
            a += ["--net", network, "--ip", "10.89.0.2"]
            if offline { a.append("--no-outbound") }
        }
        let accounts = Run.Accounts(st.root, lower: st.lower)
        let user = try st.user.isEmpty ? nil : accounts.lookupUser(st.user)
        let groups = try accounts.userGroups(st.user.isEmpty ? "root" : st.user, gid: user?.gid ?? 0)
        a += Engine.identityArguments(ids: user.map { ($0.uid, $0.gid) }, groups: groups)
        a += ["--caps", String(Run.capDefault, radix: 16)]
        a += try API.ulimits(["Ulimits": limits])
        for v in volumes { a += ["-v", v] }
        var env: [String] = []
        for k in st.env.keys { env.append("\(k)=\(st.env[k]!)") }
        env += extra
        a += ["--lower", st.lower]
        a.append(st.root)
        a += argv
        let wd = Self.cleanPath(st.workdir)
        _ = try Self.stageStore(st)
        let directory = try Run.workdir(st.root, wd, lower: st.lower)
        // what the step asked for that dockless lacks: said after it, the layer it made perhaps not Docker's
        let lacks = NSTemporaryDirectory() + "dockless-run-\(UUID().uuidString).unsupported"
        defer { unlink(lacks) }
        a.insert(contentsOf: ["--unsupported", lacks], at: 1)
        a.insert(contentsOf: directory.arguments, at: 1)
        let r: Int32
        if let step {
            r = try Run.spawnSelf(a, env: env, in: directory.host, stdin: false, output: step.write)
        } else {
            r = try spawn(a, env, directory.host)
        }
        let es = Unsupported.read(lacks)
        if !es.isEmpty { warn("dockless build:   unsupported here: \(Unsupported.summary(es))") }
        Unsupported.archive(lacks, image: "(build)", container: "RUN")  // (serve --unsupported-log's)
        if r != 0 { throw Failure("RUN failed (exit \(r))") }
    }
}
