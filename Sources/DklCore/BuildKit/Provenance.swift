import Foundation

// Only explicit max-mode exports include build arguments and the operation
// graph. These values must never be copied to the history store.
struct BuildProvenance {
    typealias JSON = [String: Any]
    let options: [String: String]
    let definition: Data
    var network: NetworkProxyCapture? = nil

    static func requiresCompleteMaterials(_ options: [String: String]) -> Bool {
        options["attest:provenance"]?.split(separator: ",").contains("complete-materials=true") == true
    }

    func validateNetworkMaterials() throws {
        if Self.requiresCompleteMaterials(options) { try network?.validateMaterials() }
    }

    func predicate(record: Bk_HistoryRecord, arch: String, sources: BuildSources) throws -> JSON {
        let platform = "linux/" + arch
        let context = options["context"]
        var args = options.filter { key, _ in
            if key.hasPrefix("build-arg:"), Build.Builder.proxyKeys.contains(key.dropFirst("build-arg:".count).uppercased()) { return false }
            return ["context", "filename", "platform", "target", "no-cache", "image-resolve-mode", "force-network-mode"].contains(key)
                || ["context:", "build-arg:", "label:"].contains(where: key.hasPrefix)
        }
        args["platform"] = platform
        for (key, source) in args where key == "context" || key.hasPrefix("context:") {
            if let url = URLComponents(string: source), url.password != nil || (url.user != nil && url.scheme != "ssh") {
                throw Failure("credential-bearing context URL cannot be attested")
            }
        }
        var request: JSON = ["frontend": record.frontend, "args": args]
        var config: JSON = ["path": options["filename"] ?? "Dockerfile"]
        if let context { config["uri"] = context }
        var locals = Set<String>()
        if context == nil { locals.formUnion(["context", "dockerfile"]) }
        var secrets = [JSON]()
        var ssh = [JSON]()
        var steps = [JSON]()
        var mapping = [String: String]()
        let vertices = try definition.isEmpty ? [] : LLBGraph(definition).vertices
        for vertex in vertices {
            let name = "step\(steps.count)"
            let inputs = try vertex.inputs.map { digest -> String in
                guard let id = mapping[digest] else { throw Failure("missing provenance input") }
                return id + ":0"
            }
            mapping[vertex.digest] = name
            var op = try Self.encode(vertex.op, "Op")
            op.removeValue(forKey: "inputs")
            steps.append(["id": name, "inputs": inputs, "op": op])
            if vertex.kind == 3 {
                let id = try vertex.op.message(3).text(1)
                if id.hasPrefix("local://") { locals.insert(String(id.dropFirst(8))) }
            }
            if vertex.kind == 2 {
                let exec = try vertex.op.message(2)
                for raw in exec.all(2) {
                    let mount = try LLBMessage(raw)
                    for field in [21, 22] where !mount.all(field).isEmpty {
                        let opt = try mount.message(field)
                        let value: JSON = ["id": try opt.text(1), "optional": opt.int(5) != 0]
                        if field == 21 { secrets.append(value) } else { ssh.append(value) }
                    }
                }
                for raw in exec.all(5) {
                    let env = try LLBMessage(raw)
                    secrets.append(["id": try env.text(1), "optional": env.int(3) != 0])
                }
            }
        }
        request["locals"] = locals.sorted().map { ["name": $0] }
        request["secrets"] = secrets
        request["ssh"] = ssh
        let internalParams: JSON = [
            "builderPlatform": "linux/arm64", "targetPlatform": platform,
            "buildConfig": ["llbDefinition": steps, "digestMapping": mapping] as JSON,
        ]
        var materials = try sources.materials(arch: arch)
        let captured = network?.snapshot()
        materials += captured?.materials ?? []
        try validateNetworkMaterials()
        let build: JSON = [
            "buildType": "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
            "externalParameters": ["request": request, "configSource": config],
            "internalParameters": internalParams, "resolvedDependencies": materials,
        ]
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        func date(_ t: Bk_Timestamp) -> String {
            formatter.string(from: Date(timeIntervalSince1970: Double(t.seconds) + Double(t.nanos) / 1e9))
        }
        var metadata: JSON = ["invocationId": record.ref, "startedOn": date(record.created), "finishedOn": date(record.completed)]
        if let captured {
            metadata["hermetic"] = false
            metadata["completeness"] = ["request": !record.frontend.isEmpty, "resolvedDependencies": captured.incomplete.isEmpty]
            var networkMetadata: JSON = ["mode": "proxy"]
            if !captured.incomplete.isEmpty { networkMetadata["proxy"] = ["incomplete": captured.incomplete] }
            metadata["https://mobyproject.org/buildkit@v1#metadata"] = ["network": networkMetadata]
        }
        let details: JSON = ["builder": ["id": "https://github.com/tnayuki/dockless"], "metadata": metadata]
        return ["buildDefinition": build, "runDetails": details]
    }

    // BuildKit uses Go's encoding/json, including numeric enums and nested
    // oneof fields (solver/pb/json.go), rather than protobuf JSON.
    private static func encode(_ message: LLBMessage, _ kind: String) throws -> JSON {
        var result = JSON()
        var union = JSON()
        for (n, key, type, repeated) in fields[kind] ?? [] {
            let raw = message.all(n)
            var value: Any
            if type == "map" {
                var attrs = [String: String]()
                for item in raw {
                    let pair = try LLBMessage(item)
                    let k = try pair.text(1)
                    if ["local.session", "local.unique", "local.sharedkeyhint", "git.knownsshhosts"].contains(k) { continue }
                    attrs[k] = try pair.all(2).isEmpty ? "" : pair.text(2)
                }
                value = attrs
            } else if type == "bool" {
                value = message.int(n) != 0
            } else if type == "number" {
                value = message.int(n)
            } else {
                let values = try raw.map { data -> Any in
                    if type == "string" { return try LLBMessage.string(data) }
                    if type == "bytes" { return data.base64EncodedString() }
                    return try encode(LLBMessage(data), type)
                }
                guard let first = values.first else { continue }
                value = repeated ? values : first
            }
            if kind == "Op" && n < 10 || kind == "FileAction" && n >= 4 || kind == "UserOpt" {
                if kind == "UserOpt" && n == 2 && !message.all(1).isEmpty { continue }
                union[key] = value
            } else {
                result[key] = value
            }
        }
        if !union.isEmpty { result[kind == "Op" ? "Op" : kind == "FileAction" ? "Action" : "User"] = union }
        return result
    }

    // Field numbers, names and wire value kinds for supported LLB operations.
    private static let fields: [String: [(Int, String, String, Bool)]] = [
        "Op": [(2, "exec", "ExecOp", false), (3, "source", "SourceOp", false), (4, "file", "FileOp", false), (10, "platform", "Platform", false)],
        "ExecOp": [
            (1, "meta", "Meta", false), (2, "mounts", "Mount", true), (3, "network", "number", false), (4, "security", "number", false), (5, "secretenv", "SecretEnv", true),
            (6, "cdiDevices", "CDIDevice", true),
        ],
        "SourceOp": [(1, "identifier", "string", false), (2, "attrs", "map", false)],
        "FileOp": [(2, "actions", "FileAction", true)],
        "Platform": [
            (1, "Architecture", "string", false), (2, "OS", "string", false), (3, "Variant", "string", false), (4, "OSVersion", "string", false), (5, "OSFeatures", "string", true),
        ],
        "Meta": [
            (1, "args", "string", true), (2, "env", "string", true), (3, "cwd", "string", false), (4, "user", "string", false), (6, "extraHosts", "HostIP", true),
            (7, "hostname", "string", false), (9, "ulimit", "Ulimit", true), (10, "cgroupParent", "string", false), (11, "removeMountStubsRecursive", "bool", false),
        ],
        "Mount": [
            (1, "input", "number", false), (2, "selector", "string", false), (3, "dest", "string", false), (4, "output", "number", false), (5, "readonly", "bool", false),
            (6, "mountType", "number", false), (19, "TmpfsOpt", "TmpfsOpt", false), (20, "cacheOpt", "CacheOpt", false), (21, "secretOpt", "SecretOpt", false),
            (22, "SSHOpt", "SSHOpt", false), (23, "resultID", "string", false), (24, "contentCache", "number", false),
        ],
        "SecretEnv": [(1, "ID", "string", false), (2, "name", "string", false), (3, "optional", "bool", false)],
        "CDIDevice": [(1, "name", "string", false), (2, "optional", "bool", false)],
        "FileAction": [
            (1, "input", "number", false), (2, "secondaryInput", "number", false), (3, "output", "number", false), (4, "copy", "FileActionCopy", false),
            (5, "mkfile", "FileActionMkFile", false), (6, "mkdir", "FileActionMkDir", false), (7, "rm", "FileActionRm", false), (8, "symlink", "FileActionSymlink", false),
        ],
        "HostIP": [(1, "Host", "string", false), (2, "IP", "string", false)],
        "Ulimit": [(1, "Name", "string", false), (2, "Soft", "number", false), (3, "Hard", "number", false)],
        "TmpfsOpt": [(1, "size", "number", false)],
        "CacheOpt": [(1, "ID", "string", false), (2, "sharing", "number", false)],
        "SecretOpt": [(1, "ID", "string", false), (2, "uid", "number", false), (3, "gid", "number", false), (4, "mode", "number", false), (5, "optional", "bool", false)],
        "SSHOpt": [(1, "ID", "string", false), (2, "uid", "number", false), (3, "gid", "number", false), (4, "mode", "number", false), (5, "optional", "bool", false)],
        "FileActionCopy": [
            (1, "src", "string", false), (2, "dest", "string", false), (3, "owner", "ChownOpt", false), (4, "mode", "number", false), (5, "followSymlink", "bool", false),
            (6, "dirCopyContents", "bool", false), (7, "attemptUnpackDockerCompatibility", "bool", false), (8, "createDestPath", "bool", false),
            (9, "allowWildcard", "bool", false), (10, "allowEmptyWildcard", "bool", false), (11, "timestamp", "number", false), (12, "include_patterns", "string", true),
            (13, "exclude_patterns", "string", true), (14, "alwaysReplaceExistingDestPaths", "bool", false), (15, "modeStr", "string", false),
            (16, "required_paths", "string", true),
        ],
        "FileActionMkFile": [
            (1, "path", "string", false), (2, "mode", "number", false), (3, "data", "bytes", false), (4, "owner", "ChownOpt", false), (5, "timestamp", "number", false),
        ],
        "FileActionMkDir": [
            (1, "path", "string", false), (2, "mode", "number", false), (3, "makeParents", "bool", false), (4, "owner", "ChownOpt", false), (5, "timestamp", "number", false),
        ],
        "FileActionRm": [(1, "path", "string", false), (2, "allowNotFound", "bool", false), (3, "allowWildcard", "bool", false)],
        "FileActionSymlink": [(1, "oldpath", "string", false), (2, "newpath", "string", false), (3, "owner", "ChownOpt", false), (4, "timestamp", "number", false)],
        "ChownOpt": [(1, "user", "UserOpt", false), (2, "group", "UserOpt", false)],
        "UserOpt": [(1, "byName", "NamedUserOpt", false), (2, "byID", "number", false)],
        "NamedUserOpt": [(1, "name", "string", false), (2, "input", "number", false)],
    ]
}
