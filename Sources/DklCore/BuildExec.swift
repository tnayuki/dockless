import CDockless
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
        let proxied = proxyNetwork && !offline
        if proxyNetwork && (getenv("DOCKLESS_NO_SANDBOX") != nil || dkl_sandboxed() != 0) {
            throw Failure("build network proxy requires the engine sandbox")
        }
        let virtual = offline || proxied || !hosts.isEmpty  // (offline, RUN --network=none: loopback its own too)
        defer { if virtual { Store.rmrf(network) } }
        if virtual {
            try FileManager.default.createDirectory(atPath: network, withIntermediateDirectories: false)
            let lines = ["127.0.0.1 localhost", "::1 localhost ip6-localhost"] + hosts
            try (lines.joined(separator: "\n") + "\n").write(toFile: network + "/hosts", atomically: true, encoding: .utf8)
            a += ["--net", network, "--ip", "10.89.0.2"]
            if offline || proxied { a.append("--no-outbound") }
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
        let proxyDirectory = dir + "/proxy-" + UUID().uuidString
        var proxy: NetworkProxy?
        defer {
            proxy?.stop()
            if proxied { Store.rmrf(proxyDirectory) }
        }
        var proxyStubs = [String]()
        if proxied {
            let listener = try NetworkProxy(authorize: NetworkProxy.authorization(networkSourcePolicy, arch: st.arch), step: step, capture: networkCapture)
            proxy = listener
            try FileManager.default.createDirectory(atPath: proxyDirectory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            let rules = proxyDirectory + "/rules"
            // The only TCP destination available through the existing egress
            // helper is this exec's policy-checking proxy. Its rule file is
            // outside the stage root, network directory and guest mounts.
            try "host.docker.internal \(listener.port)\n".write(toFile: rules, atomically: true, encoding: .utf8)
            a += ["--egress", rules]
            let trust = try Self.proxyTrust(st, volumes: volumes, ca: listener.pem, in: proxyDirectory)
            for v in trust.volumes { a += ["-v", v] }
            proxyStubs = trust.stubs
            let endpoint = "http://10.89.255.254:\(listener.port)"
            let variables = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY"]
            let caVariables = ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"]
            let overridden = Set(variables + caVariables)
            env.removeAll { overridden.contains($0.prefix { $0 != "=" }.uppercased()) }
            for key in variables {
                let value = key == "NO_PROXY" ? "localhost,127.0.0.1,::1" : endpoint
                env += [key + "=" + value, key.lowercased() + "=" + value]
            }
            env += caVariables.map { $0 + "=" + trust.path }
        }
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
        if !proxyStubs.isEmpty, try Self.removeStubs(st, proxyStubs) { Layers.touch(st.root) }
    }

    private static func proxyTrust(_ st: Stage, volumes: [String], ca: Data, in directory: String) throws -> (volumes: [String], stubs: [String], path: String) {
        let bundles = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"]
        let store = try stageStore(st)
        var bytes = Data()
        for path in bundles {
            if let original = Layers.readData(lower: st.lower, upper: st.root, path) {
                guard original.count <= 10 << 20 else { throw Failure("build proxy CA bundle exceeds 10 MiB") }
                bytes += original + Data([10])
                break
            }
        }
        bytes += ca
        let bundle = directory + "/ca.pem"
        try bytes.write(to: URL(fileURLWithPath: bundle), options: .atomic)
        // A separate temporary read-only mount supplies the environment paths.
        // Existing standard trust bundles are also visible to clients that do
        // not honor those variables. Do not mount over a user volume.
        let guest = "/.dockless-proxy-ca-" + UUID().uuidString + ".pem"
        let destinations = volumes.compactMap { $0.split(separator: ":", omittingEmptySubsequences: false).dropFirst().first }.map(String.init)
        var paths = [guest]
        for path in bundles where store.mode(path) & 0xF000 == 0x8000 {
            if !destinations.contains(where: { $0 == path || path.hasPrefix($0 + "/") || $0.hasPrefix(path + "/") }) { paths.append(path) }
        }
        let stubs = try paths.flatMap { try Self.stubs(st, $0) }
        return (paths.map { bundle + ":" + $0 + ":ro" }, stubs, guest)
    }
}
