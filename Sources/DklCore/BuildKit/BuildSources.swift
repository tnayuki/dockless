import CryptoKit
import Darwin
import Foundation
import SwiftProtobuf

// Keep one checkout per source for the lifetime of Solve. Policy lookup,
// Dockerfile loading and COPY must see the same tree even if a branch moves.
final class BuildSources: @unchecked Sendable {
    static let caps = [
        "source.image.resolvemode", "source.git", "source.git.fullurl", "source.git.subdir", "source.git.checksum", "source.git.httpauth", "source.git.keepgitdir",
        "source.git.skipsubmodules",
        "source.git.knownsshhosts", "source.git.mountsshsock",
    ]
    private let lock = NSLock()
    private var roots: [String: String] = [:]
    private let dir = NSTemporaryDirectory() + "dockless-inputs-" + UUID().uuidString
    private var images: [String: (id: String, dir: String, digest: String, manifest: String)] = [:]
    private var commits = [String: String]()
    private var gitMetadata: [String: Bk_PolicyGit] = [:]
    private var gitPreparation: [String: (path: String, remote: String)] = [:]
    private var gitFetched: [String: String] = [:]

    func materials(arch: String) throws -> [[String: Any]] {
        try lock.withLock {
            var records = [(uri: String, digest: [String: String])]()
            func add(_ uri: String, _ algorithm: String, _ hash: String) throws {
                if let url = URLComponents(string: uri), url.password != nil || (url.user != nil && url.scheme != "ssh") {
                    throw Failure("credential-bearing source URL cannot be attested")
                }
                records.append((uri, [algorithm: hash]))
            }
            for (url, download) in downloads {
                try add(url, "sha256", String(download.digest.dropFirst(7)))
            }
            for (url, commit) in commits { try add(url, commit.count == 40 ? "sha1" : "sha256", commit) }
            for (key, image) in images where key.hasPrefix(arch + "/") {
                let ref = Store.Ref(String(key.dropFirst(arch.count + 1)))
                let hub = ref.registry == "registry-1.docker.io"
                let repo = hub && ref.repo.hasPrefix("library/") ? String(ref.repo.dropFirst(8)) : ref.repo
                let prefix = hub ? "" : ref.registry + "/"
                let tag = ref.tag.hasPrefix("sha256:") ? "" : "@" + ref.tag
                try add("pkg:docker/" + prefix + repo + tag + "?platform=linux%2F" + arch, "sha256", String(image.digest.dropFirst(7)))
            }
            return records.sorted { $0.uri < $1.uri }.map { ["uri": $0.uri, "digest": $0.digest] }
        }
    }

    private var downloads: [String: (path: String, digest: String)] = [:]

    // The frontend, policy lookup and final solve can run in different builders.
    // Keep the same bytes even when the remote tag or URL changes mid-build.
    func policyImage(_ ref: String, arch: String, session: BuildStream? = nil) throws -> (id: String, dir: String, digest: String, manifest: String) {
        try lock.withLock {
            let key = arch + "/" + ref
            if let image = images[key] { return image }
            let image = try Registry.resolveImage(ref, arch: arch, session: session)
            images[key] = image
            return image
        }
    }

    // A force-pull resolves the tag once for this build. The config
    // requested by the frontend and the layers used by the solver must
    // still describe the same image if a tag moves between the two calls.
    func imageDirectory(_ ref: String, arch: String, mode: String, session: BuildStream?, checked: String?) throws -> String {
        guard ["", "default", "local", "pull"].contains(mode) else { throw Failure("unsupported image resolve mode") }
        if let checked { return Store.home + "/i/" + checked }
        if mode == "pull" { return try policyImage(ref, arch: arch, session: session).dir }
        return try Registry.image(ref, arch: arch, session: session)
    }

    func http(_ source: String, checksum: String?, fetch: () throws -> (path: String, digest: String)) throws -> String {
        try lock.withLock {
            if let download = downloads[source] {
                guard checksum == nil || checksum == download.digest else { throw Failure("HTTP source digest mismatch") }
                return download.path
            }
            let download = try fetch()
            guard checksum == nil || checksum == download.digest else { throw Failure("HTTP source digest mismatch") }
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let path = dir + "/" + UUID().uuidString
            try FileManager.default.copyItem(atPath: download.path, toPath: path)
            downloads[source] = (path, download.digest)
            return path
        }
    }

    func policyHTTP(_ source: Bk_SourceOp, request: Bk_PolicyHTTPRequest, session: BuildStream?) throws -> Bk_PolicyHTTP {
        guard let url = URL(string: source.identifier), ["http", "https"].contains(url.scheme ?? ""), url.host != nil,
            url.user == nil, url.password == nil, url.fragment == nil,
            source.attrs.keys.allSatisfy({ ["http.checksum", "http.filename", "http.perm", "http.uid", "http.gid"].contains($0) })
        else { throw Failure("invalid HTTP policy source") }
        if let checksum = source.attrs["http.checksum"], !Store.validDigest(checksum) { throw Failure("invalid HTTP checksum") }
        let tmp = NSTemporaryDirectory() + "dockless-policy-" + UUID().uuidString
        defer { Store.rmrf(tmp) }
        let path = try http(source.identifier, checksum: source.attrs["http.checksum"]) {
            if url.host?.lowercased() == "buildkit-session" {
                guard let session else { throw Failure("missing upload session") }
                return try SessionCall.upload(session, path: url.path, to: tmp)
            }
            return try Build.Builder.fetchHTTP(source.identifier, to: tmp)
        }
        guard let digest = lock.withLock({ downloads[source.identifier]?.digest }) else { throw Failure("missing HTTP policy checksum") }
        var response = try Bk_PolicyHTTP.with {
            $0.checksum = digest
            $0.filename = try Build.Builder.httpFileName(url, override: source.attrs["http.filename"])
        }
        if request.hasChecksumRequest {
            response.checksumResponse = try Self.checksum(path: path, request: request.checksumRequest)
        }
        return response
    }

    static func checksum(path: String, request: Bk_ChecksumRequest) throws -> Bk_ChecksumResponse {
        guard request.unknownFields.data.isEmpty, request.suffix.count <= 4096 else { throw Failure("invalid HTTP signature checksum request") }
        func hash<H: HashFunction>(_ initial: H, name: String) throws -> String {
            let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
            defer { try? handle.close() }
            var hasher = initial
            while let data = try handle.read(upToCount: 1 << 20), !data.isEmpty { hasher.update(data: data) }
            hasher.update(data: request.suffix)
            return name + ":" + Store.hex(hasher.finalize())
        }
        let digest: String
        switch request.algo {
        case 0: digest = try hash(SHA256(), name: "sha256")
        case 1: digest = try hash(SHA384(), name: "sha384")
        case 2: digest = try hash(SHA512(), name: "sha512")
        default: throw Failure("unsupported HTTP signature checksum algorithm")
        }
        return Bk_ChecksumResponse.with {
            $0.digest = digest
            $0.suffix = request.suffix
        }
    }

    private var retained: [String] = []
    func retainDirectory(_ path: String) { lock.withLock { retained.append(path) } }
    deinit {
        Store.rmrf(dir)
        for path in retained { Store.rmrf(path) }
    }

    func snapshot(_ id: String) throws -> String { try snapshot(lower: Store.lower(ofImage: Store.home + "/i/" + id)) }
    // (a chain's: a frontend's solve's result, not an image)
    func snapshot(lower: String?) throws -> String {
        try lock.withLock {
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            guard let lower else { return try Build.Builder.emptyRoot(in: dir) }
            return try Build.Builder.chainRoot(lower, in: dir)
        }
    }

    func resolve(_ source: LLBMessage, session: BuildStream) throws -> String {
        let name = try source.text(1)
        var attrs: [String: String] = [:]
        for bytes in source.all(2) {
            let pair = try LLBMessage(bytes)
            attrs[try pair.text(1)] = try pair.all(2).isEmpty ? "" : pair.text(2)
        }
        let op = Bk_SourceOp.with {
            $0.identifier = name
            $0.attrs = attrs
        }
        return try resolve(op, session: session).root
    }

    private func resolve(_ source: Bk_SourceOp, session: BuildStream, metadataOnly: Bool = false) throws -> (root: String, git: Bk_PolicyGit?) {
        let name = source.identifier
        let attrs = source.attrs
        return try lock.withLock {
            let key = name + "\n" + Store.sha256(try JSONEncoder().encode(attrs.keys.sorted().map { [$0, attrs[$0]!] }))
            if let path = roots[key] { return (path, gitMetadata[key]) }
            if metadataOnly, let git = gitMetadata[key] { return ("", git) }
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let path = dir + "/" + UUID().uuidString
            let root: String
            if name.hasPrefix("local://") {
                let local = String(name.dropFirst(8))
                guard !local.isEmpty, local.utf8.allSatisfy({ (33...126).contains($0) }) else { throw Failure("invalid local input") }
                let exclude = try attrs["local.excludepatterns"].map { try JSONDecoder().decode([String].self, from: Data($0.utf8)) } ?? []
                try FileSync.receive(session, name: local, into: path, exclude: exclude)
                root = path
            } else {
                guard let remote = attrs["git.fullurl"] else { throw Failure("missing Git remote") }
                // The frontend passes the branch and subdirectory in the LLB
                // identifier separately from git.fullurl. Record both for provenance.
                let base = String(remote.prefix { $0 != "#" })
                let uri = base + name.drop { $0 != "#" }
                let prepared = gitPreparation[key]
                let checkout = try Self.checkout(
                    name, attrs, prepared?.path ?? path, session, metadataOnly: metadataOnly, preparedRemote: prepared?.remote,
                    expectedFetched: gitFetched[uri], expectedCommit: commits[uri])
                commits[uri] = checkout.commit
                gitFetched[uri] = checkout.metadata.checksum
                gitMetadata[key] = checkout.metadata
                if metadataOnly {
                    gitPreparation[key] = (checkout.path, checkout.remote)
                    return ("", checkout.metadata)
                }
                gitPreparation.removeValue(forKey: key)
                root = checkout.path
            }
            roots[key] = root
            return (root, gitMetadata[key])
        }
    }

    func policyGit(_ source: Bk_SourceOp, request: Bk_PolicyGitRequest, session: BuildStream) throws -> Bk_PolicyGit {
        guard var metadata = try resolve(source, session: session, metadataOnly: true).git else { throw Failure("missing Git source metadata") }
        if request.returnObject {
            guard !metadata.commitObject.isEmpty, metadata.commitChecksum.isEmpty || !metadata.tagObject.isEmpty else {
                throw Failure("Git policy object unavailable or too large")
            }
        } else {
            metadata.commitObject = Data()
            metadata.tagObject = Data()
        }
        return metadata
    }

    static func gitAuthorization(_ authority: String, scopedOnly: Bool, secret: (String) throws -> Data?) throws -> String? {
        for suffix in scopedOnly ? ["." + authority] : ["." + authority, ""] {
            if let value = try secret("GIT_AUTH_TOKEN" + suffix), !value.isEmpty {
                return "Basic " + (Data("x-access-token:".utf8) + value).base64EncodedString()
            }
            if let value = try secret("GIT_AUTH_HEADER" + suffix) {
                guard !value.isEmpty, value.allSatisfy({ (32...126).contains($0) }) else { throw Failure("invalid Git authorization header") }
                return String(decoding: value, as: UTF8.self)
            }
        }
        return nil
    }

    private static func checkout(
        _ name: String, _ attrs: [String: String], _ path: String, _ session: BuildStream, metadataOnly: Bool,
        preparedRemote: String?, expectedFetched: String?, expectedCommit: String?
    ) throws -> (path: String, commit: String, metadata: Bk_PolicyGit, remote: String) {
        guard name.hasPrefix("git://"), var full = attrs["git.fullurl"] else { throw Failure("invalid Git source") }
        if !full.contains("://"), full.contains("@"), let colon = full.firstIndex(of: ":") {
            full = "ssh://" + full[..<colon] + "/" + full[full.index(after: colon)...]
        }
        guard var url = URLComponents(string: full), let host = url.host, !host.isEmpty, !host.hasPrefix("-"), url.password == nil else {
            throw Failure("invalid Git URL")
        }
        let ssh = url.scheme == "ssh"
        let localHTTP =
            url.scheme == "http" && ["localhost", "127.0.0.1", "[::1]", "::1"].contains(host)
            && ProcessInfo.processInfo.environment["DOCKLESS_TEST_LOCAL_GIT"] == "1"
        guard ssh || ((url.scheme == "https" || localHTTP) && url.user == nil) else {
            throw Failure("Git contexts require HTTPS or SSH")
        }
        for key in attrs.keys
        where ![
            "git.fullurl", "git.checksum", "git.keepgitdir", "git.authheadersecret", "git.authtokensecret", "git.advice",
            "git.skipsubmodules", "git.mountsshsock", "git.knownsshhosts",
        ].contains(key) {
            throw Failure("unsupported Git attribute " + key)
        }
        url.fragment = nil
        url.query = nil
        guard var remote = preparedRemote ?? url.string else { throw Failure("invalid Git URL") }
        let fragment = name.components(separatedBy: "#").dropFirst().first ?? ""
        let parts = fragment.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        let ref = parts.first.map(String.init) ?? ""
        guard !ref.hasPrefix("-"), !ref.contains(".."), ref.utf8.allSatisfy({ (33...126).contains($0) && !"~^:?*[\\".utf8.contains($0) }) else { throw Failure("invalid Git ref") }
        let fm = FileManager.default
        if preparedRemote == nil { try fm.createDirectory(atPath: path, withIntermediateDirectories: false) }
        var env = [
            "PATH": "/usr/bin:/bin", "HOME": "/var/empty", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": url.scheme!, "GIT_HTTP_LOW_SPEED_LIMIT": "1", "GIT_HTTP_LOW_SPEED_TIME": "30",
        ]
        var agent: SSHMount?
        defer { agent?.stop() }
        if ssh {
            guard let known = attrs["git.knownsshhosts"], !known.isEmpty, let id = attrs["git.mountsshsock"],
                host.utf8.allSatisfy({ (33...126).contains($0) && !"\\/%".utf8.contains($0) }),
                (url.user ?? "git").utf8.allSatisfy({ (33...126).contains($0) && !"\\/%".utf8.contains($0) })
            else { throw Failure("SSH Git contexts need a host key and an agent from the client") }
            let mount = Build.Mount(type: "ssh", id: id, mode: 0o600, required: true)
            guard let socket = try SSHMount.open(mount, session: session) else { throw Failure("missing SSH agent") }
            agent = socket
            let hosts = socket.path + ".known_hosts"
            try Data(known.utf8).write(to: URL(fileURLWithPath: hosts), options: .withoutOverwriting)
            env["SSH_AUTH_SOCK"] = socket.path
            env["GIT_SSH_VARIANT"] = "ssh"
            env["GIT_SSH_COMMAND"] =
                "/usr/bin/ssh -F /dev/null -oBatchMode=yes -oIdentityFile=none -oForwardAgent=no -oStrictHostKeyChecking=yes -oGlobalKnownHostsFile=/dev/null -oUserKnownHostsFile="
                + hosts
        }
        func gitData(_ args: [String]) throws -> Data {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            process.arguments = ["-c", "credential.helper=", "-c", "http.followRedirects=false", "-c", "core.hooksPath=/dev/null"] + args
            process.environment = env
            process.currentDirectoryURL = URL(fileURLWithPath: path)
            process.standardInput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            let pipe = Pipe()
            process.standardOutput = pipe
            try process.run()
            let out = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw Failure("Git " + args[0] + " failed for " + host) }
            return out
        }
        func git(_ args: [String]) throws -> String {
            String(decoding: try gitData(args), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let authority = host + (url.port.map { ":" + String($0) } ?? "")
        func credentials(scopedOnly: Bool) throws -> String? {
            try Self.gitAuthorization(authority, scopedOnly: scopedOnly) { try SessionCall.secret(session, $0) }
        }
        // Never put credentials on argv, in .git/config or in a stored remote.
        func authenticated(_ args: [String], scope: String, header: String) throws {
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "http." + scope + ".extraHeader"
            env["GIT_CONFIG_VALUE_0"] = "Authorization: " + header
            defer {
                for key in ["GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"] { env.removeValue(forKey: key) }
            }
            _ = try git(args)
        }
        func fetch() -> [String] {
            ["fetch", "-q", "--no-recurse-submodules", "--no-tags", remote, ref.isEmpty ? "HEAD" : ref]
        }
        if preparedRemote == nil {
            _ = try git(["init", "-q"])
            do {
                _ = try git(fetch())
            } catch {
                if ssh { throw error }
                let header = try credentials(scopedOnly: false)
                let canonical = try BuildHTTP.gitRemote(remote, authorization: header)
                guard header != nil || canonical != remote else { throw error }
                remote = canonical
                if let header {
                    try authenticated(fetch(), scope: remote, header: header)
                } else {
                    _ = try git(fetch())
                }
            }
        }
        let commit = try git(["rev-parse", "--verify", "FETCH_HEAD^{commit}"])
        let fetched = try git(["rev-parse", "--verify", "FETCH_HEAD"])
        guard expectedFetched == nil || expectedFetched == fetched, expectedCommit == nil || expectedCommit == commit else {
            throw Failure("Git source changed during build")
        }
        if let checksum = attrs["git.checksum"], checksum.count < 4 || (!commit.hasPrefix(checksum) && !fetched.hasPrefix(checksum)) {
            throw Failure("expected checksum to match \(checksum), got \(commit)")
        }
        var metadata = Bk_PolicyGit.with { $0.checksum = fetched }
        if fetched != commit { metadata.commitChecksum = commit }
        let note = try String(contentsOfFile: path + "/.git/FETCH_HEAD", encoding: .utf8)
        let short = ref.hasPrefix("refs/heads/") ? String(ref.dropFirst(11)) : (ref.hasPrefix("refs/tags/") ? String(ref.dropFirst(10)) : ref)
        if note.hasPrefix(fetched + "\t\tbranch '\(short)' of ") {
            metadata.ref = "refs/heads/" + short
        } else if note.hasPrefix(fetched + "\t\ttag '\(short)' of ") {
            metadata.ref = "refs/tags/" + short
        } else {
            metadata.ref = ref.isEmpty ? "HEAD" : ref
        }
        func object(_ type: String, digest: String) throws -> Data {
            guard let size = Int(try git(["cat-file", "-s", digest])), (0...Registry.maxDoc).contains(size) else { return Data() }
            let data = try gitData(["cat-file", type, digest])
            guard data.count == size else { throw Failure("Git policy object size mismatch") }
            try Self.verifyGitObject(data, type: type, digest: digest)
            return data
        }
        metadata.commitObject = try object("commit", digest: commit)
        if fetched != commit { metadata.tagObject = try object("tag", digest: fetched) }
        if metadataOnly { return (path, commit, metadata, remote) }
        _ = try git(["checkout", "-q", "--detach", commit])
        let modules = attrs["git.skipsubmodules"] != "true" && fm.fileExists(atPath: path + "/.gitmodules")
        if modules {
            // Relative URLs resolve against the final origin. Only an explicitly
            // host-scoped secret may be shared with sibling repositories. Git
            // applies that header by URL, including during recursive fetches.
            env.removeValue(forKey: "SSH_AUTH_SOCK")
            env.removeValue(forKey: "GIT_SSH_COMMAND")
            env["GIT_ALLOW_PROTOCOL"] = localHTTP ? "http" : "https"
            _ = try git(["remote", "add", "origin", remote])
            let update = ["submodule", "update", "--init", "--recursive", "--checkout"]
            if !ssh, let header = try credentials(scopedOnly: true) {
                try authenticated(update, scope: (localHTTP ? "http://" : "https://") + authority + "/", header: header)
            } else {
                _ = try git(update)
            }
        }
        if attrs["git.keepgitdir"] != "true" {
            try fm.removeItem(atPath: path + "/.git")
            if modules, let files = fm.enumerator(atPath: path) {
                for case let item as String in files where item.hasSuffix("/.git") {
                    files.skipDescendants()
                    try fm.removeItem(atPath: path + "/" + item)
                }
            }
        }
        return (try Build.Builder.inside(path, parts.count == 2 ? String(parts[1]) : "/"), commit, metadata, remote)
    }

    static func verifyGitObject(_ data: Data, type: String, digest: String) throws {
        let bytes = Data("\(type) \(data.count)\0".utf8) + data
        let actual: String
        switch digest.count {
        case 40: actual = Store.hex(Insecure.SHA1.hash(data: bytes))
        case 64: actual = Store.sha256(bytes)
        default: throw Failure("invalid Git object checksum")
        }
        guard actual == digest else { throw Failure("Git object checksum mismatch") }
    }

    static func statFile(_ request: Bk_Read, from root: String) throws -> Bk_StatResponse {
        let file = try Build.Builder.inside(root, request.path)
        var st = stat()
        guard lstat(file, &st) == 0 else { throw Failure("no such file: " + request.path) }
        return Bk_StatResponse.with {
            $0.stat.path = request.path
            $0.stat.size = st.st_size
            $0.stat.mode = UInt32(st.st_mode & 0o777) | (st.st_mode & S_IFMT == S_IFDIR ? 1 << 31 : 0)
        }
    }

    static func read(_ req: Bk_Read, from root: String) throws -> Bk_Content {
        let path = try Build.Builder.inside(root, req.path)
        var st = stat()
        guard lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { throw Failure("no such file: " + req.path) }
        let offset = req.range.offset
        let length = req.hasRange ? req.range.length : st.st_size
        guard offset >= 0, length >= 0, length <= 32 << 20 else { throw Failure("invalid file range") }
        let file = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? file.close() }
        try file.seek(toOffset: UInt64(offset))
        var result = Bk_Content()
        result.data = try file.read(upToCount: Int(length)) ?? Data()
        return result
    }
}

extension LLBGraph {
    var gitSource: LLBMessage? {
        get throws {
            guard vertices.count == 1, let v = vertices.first, v.kind == 3 else { return nil }
            let op = try v.op.message(3)
            return try op.text(1).hasPrefix("git://") ? op : nil
        }
    }
}

extension BuildSources {
    // Downstream targets have their own session and --no-cache setting. They
    // must consume the completed snapshot without replaying the producer.
    static func snapshotDefinition(_ id: String, arch: String, linked: Bool = false) throws -> Data {
        let op = try Bk_Op.with {
            $0.source.identifier = (linked ? "dockless-ref://" : "dockless-image://") + id
            $0.platform.os = "linux"
            $0.platform.arch = arch
        }.serializedData()
        let digest = "sha256:" + Store.sha256(op)
        let result = try Bk_Op.with {
            $0.inputs = [Bk_Input.with { $0.digest = digest }]
        }.serializedData()
        return try Bk_Definition.with {
            $0.ops = [op, result]
            // BuildKit treats definitions without metadata as nil.
            $0.metadata[digest] = Bk_OpMetadata.with { $0.description_p["llb.customname"] = "load completed build target" }
            $0.metadata["sha256:" + Store.sha256(result)] = Bk_OpMetadata()
        }.serializedData()
    }
}
