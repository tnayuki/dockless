import Darwin
import DocklessKit
import Foundation

// Run the scanner as a guest with the selected filesystems mounted read-only.
// Its bundle supplies predicates. The exporter binds them to the actual
// per-platform manifest, which does not exist yet at scan time.
struct SBOMScanner {
    let generator: String
    let parameters: [String: String]

    init(_ options: String) throws {
        var image = "docker/buildkit-syft-scanner:stable-1"
        var parameters = [String: String]()
        for item in options.split(separator: ",") {
            let pair = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2 else { throw Failure("invalid SBOM option") }
            let key = pair[0].uppercased()
            if key == "GENERATOR" {
                image = String(pair[1])
            } else {
                guard !key.isEmpty, !["SOURCE", "SOURCE_EXTRAS", "DESTINATION"].contains(key),
                    key.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) || $0 == 95 })
                else { throw Failure("unsupported SBOM option") }
                parameters[key] = String(pair[1])
            }
        }
        guard !image.isEmpty, image != "scratch", !image.contains("://") else { throw Failure("invalid SBOM generator") }
        generator = image
        self.parameters = parameters
    }

    func run(
        core: SBOMSnapshot, extras: [String: SBOMSnapshot], bundle: SBOMBundle, sources: BuildSources, policy: SourcePolicy?, session: BuildStream, step: BuildStep?,
        proxyNetwork: Bool = false, networkCapture: NetworkProxyCapture? = nil
    ) throws {
        let builder = Build.Builder()
        builder.buildSession = session
        builder.proxyNetwork = proxyNetwork
        builder.networkSourcePolicy = policy
        builder.networkCapture = networkCapture
        builder.sources = sources
        builder.beginSolve()
        defer { builder.endSolve() }
        let checked = try policy?.image(generator, arch: "arm64")
        var scanner = try builder.fromStage(checked?.id ?? checked?.ref ?? generator, arch: "arm64", snapshot: checked?.id != nil)
        scanner.user = ""
        let args = (scanner.entry ?? []) + (scanner.cmd ?? [])
        guard !args.isEmpty else { throw Failure("SBOM generator has no command") }
        func materialize(_ snapshot: SBOMSnapshot, to path: String) throws {
            if let chain = snapshot.chain {
                let lower = try Store.effectiveLower(chain)
                guard Layers.export(lower: lower, upper: nil, "/", to: path), Store.isDir(path) else {
                    throw Failure("could not read SBOM input snapshot")
                }
            } else {
                try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false)
            }
        }
        let root = builder.scratch("core")
        try materialize(core, to: root)
        let output = bundle.root
        let tmp = builder.scratch("tmp")
        try FileManager.default.createDirectory(atPath: tmp, withIntermediateDirectories: false)
        scanner.env["BUILDKIT_SCAN_SOURCE"] = "/run/src/core/sbom"
        scanner.env["BUILDKIT_SCAN_DESTINATION"] = "/run/out/"
        var volumes = [root + ":/run/src/core/sbom:ro", output + ":/run/out", tmp + ":/tmp"]
        scanner.env.keys.removeAll { $0 == "BUILDKIT_SCAN_SOURCE_EXTRAS" }
        scanner.env.values.removeValue(forKey: "BUILDKIT_SCAN_SOURCE_EXTRAS")
        if !extras.isEmpty {
            let path = builder.scratch("extras")
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false)
            for (name, snapshot) in extras {
                guard SBOMPlan.validName(name) else { throw Failure("invalid SBOM extra name") }
                try materialize(snapshot, to: path + "/" + name)
            }
            scanner.env["BUILDKIT_SCAN_SOURCE_EXTRAS"] = "/run/src/extras"
            volumes.append(path + ":/run/src/extras:ro")
        }
        for (key, value) in parameters { scanner.env["BUILDKIT_SCAN_" + key] = value }
        builder.stages.append(scanner)
        try builder.run(scanner, args, volumes: volumes, step: step)
    }

    static func predicates(_ bundle: SBOMBundle) throws -> [[String: Any]] {
        let output = bundle.root
        let directory = open(output, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw Failure("cannot open SBOM output directory") }
        defer { close(directory) }
        let files = try FileManager.default.contentsOfDirectory(atPath: output).sorted()
        guard !files.isEmpty, files.count <= 64 else { throw Failure("invalid SBOM bundle size") }
        guard bundle.expected.isSubset(of: Set(files)) else { throw Failure("SBOM scanner returned an incomplete bundle") }
        var remaining = 64 << 20
        return try files.map { file in
            let fd = openat(directory, file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { throw Failure("cannot read SBOM output") }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? handle.close() }
            var st = stat()
            guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_size > 0, st.st_size <= remaining,
                let bytes = try handle.read(upToCount: Int(st.st_size)), bytes.count == st.st_size,
                let statement = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
                statement["predicateType"] as? String == "https://spdx.dev/Document",
                let predicate = statement["predicate"] as? [String: Any], predicate["spdxVersion"] is String
            else { throw Failure("expected an in-toto SPDX document from SBOM generator") }
            remaining -= bytes.count
            return predicate
        }
    }
}

// The pinned Dockerfile frontend supplies the scan plan in the scanner's LLB
// ExecOp. No Dockerfile parsing or discovery of undeclared stages is needed.
struct SBOMPlan {
    struct Input {
        let name: String
        let digest: String?
    }
    let inputs: [Input]
    let definition: LLBMessage
    let resultDigest: String

    init?(_ bytes: Data) throws {
        guard bytes.count <= 64 << 20 else { throw Failure("SBOM definition exceeds 64 MiB") }
        let definition = try LLBMessage(bytes)
        let ops = definition.all(1)
        guard let last = ops.last, let edge = try? LLBMessage(last).message(1), edge.int(2) != 0 else { return nil }
        let resultDigest = try edge.text(1)
        guard ops.count <= 4096, let raw = ops.dropLast().first(where: { "sha256:" + Store.sha256($0) == resultDigest }) else {
            throw Failure("invalid SBOM scanner definition")
        }
        let op = try LLBMessage(raw)
        let exec = try op.message(2)
        let meta = try exec.message(1)
        let env = try meta.all(2).map(LLBMessage.string)
        guard env.contains("BUILDKIT_SCAN_SOURCE=/run/src/core/sbom"), env.contains("BUILDKIT_SCAN_DESTINATION=/run/out/") else { return nil }
        try exec.check([1, 2], [3, 4])
        guard exec.int(3) == 0, exec.int(4) == 0 else { throw Failure("unsupported SBOM scanner execution mode") }
        let edges = try op.all(1).map(LLBMessage.init)
        var names = Set<String>()
        var scanInputs: [Input] = []
        var destinations = Set<String>()
        for raw in exec.all(2) {
            let mount = try LLBMessage(raw)
            try mount.check([2, 3, 19], [1, 4, 5, 6, 24])
            let rawPath = try mount.text(3)
            let path = rawPath == "/run/out/" ? "/run/out" : rawPath
            guard destinations.insert(path).inserted, mount.all(2).isEmpty else { throw Failure("invalid SBOM scanner mount") }
            let index = mount.int(1)
            let digest: String?
            if index == -1 {
                digest = nil
            } else {
                guard edges.indices.contains(index), edges[index].int(2) == 0 else { throw Failure("unsupported SBOM input") }
                digest = try edges[index].text(1)
            }
            switch path {
            case "/":
                guard digest != nil, mount.int(6) == 0, mount.int(5) == 0 else { throw Failure("invalid scanner image mount") }
            case "/run/out":
                guard digest == nil, mount.int(6) == 0, mount.int(4) == edge.int(2), mount.int(5) == 0 else {
                    throw Failure("invalid SBOM bundle mount")
                }
            case "/tmp":
                guard digest == nil, mount.int(6) == 4, mount.int(5) == 0 else { throw Failure("invalid SBOM temporary mount") }
            default:
                let extraPrefix = "/run/src/extras/sbom-"
                let name = path == "/run/src/core/sbom" ? "sbom" : "sbom-" + String(path.dropFirst(extraPrefix.count))
                guard path == "/run/src/core/sbom" || path.hasPrefix(extraPrefix), Self.validName(name), name != "sbom-", names.insert(name).inserted,
                    mount.int(6) == 0, mount.int(5) != 0, mount.int(4) == -1
                else { throw Failure("unsupported SBOM scan mount") }
                scanInputs.append(Input(name: name, digest: digest))
            }
        }
        guard destinations.isSuperset(of: ["/", "/tmp", "/run/out", "/run/src/core/sbom"]), scanInputs.count <= 64 else {
            throw Failure("incomplete SBOM scanner definition")
        }
        self.definition = definition
        self.resultDigest = resultDigest
        inputs = scanInputs
    }

    static func validName(_ name: String) -> Bool {
        !name.isEmpty && name.utf8.count <= 128
            && name.utf8.allSatisfy {
                (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [45, 46, 95].contains($0)
            } && name != "." && name != ".."
    }

    func subDefinition(_ digest: String) throws -> Data {
        let name = Data(digest.utf8)
        // Both the Input digest and the wrapping Op are length-delimited; a
        // canonical sha256 digest is short enough for one-byte lengths.
        guard Store.validDigest(digest), name.count < 126 else { throw Failure("invalid SBOM input digest") }
        let edge = Data([10, UInt8(name.count)]) + name
        let terminal = Data([10, UInt8(edge.count)]) + edge
        return definition.replacing(1) { raw in
            if (try? LLBMessage(raw).message(1).text(1)) == resultDigest { return terminal }
            return raw
        }
    }
}

struct SBOMSnapshot {
    let chain: String?
}

// An actual output filesystem from the guest scanner; its lifetime is bounded
// by the frontend and it is never registered in the image store.
final class SBOMBundle {
    let directory = NSTemporaryDirectory() + "dockless-sbom-" + UUID().uuidString
    var root: String { directory + "/output" }
    let coreDigest: String?
    let expected: Set<String>
    init(coreDigest: String?, expected: Set<String>) throws {
        self.coreDigest = coreDigest
        self.expected = expected
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }
    deinit { Store.rmrf(directory) }
}
