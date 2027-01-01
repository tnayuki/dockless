// Per-solve state shared by the LLB operations.
import Darwin
import DocklessKit
import Foundation

struct BuildStep {
    let write: @Sendable (Int, Data) -> Void
    let finish: (Bool) -> Void
    func callAsFunction(cached: Bool = false) { finish(cached) }
}

enum Build {
    // ordered variables: a later set replaces the value in place
    struct Vars {
        var keys: [String] = [], values: [String: String] = [:]
        subscript(_ k: String) -> String? {
            get { values[k] }
            set {
                if values[k] == nil { keys.append(k) }
                values[k] = newValue
            }
        }
    }

    struct Stage {
        var arch = "arm64"
        var pin = "build"
        var root = ""
        var env = Vars()
        var workdir = "", user = ""
        var entry: [String]?, cmd: [String]?, shell: [String]?
        var exposed: [String] = []  // "80/tcp"
        var labels: [(String, String)] = []
        var volumes: [String] = []
        var healthcheck: [String: Any]?  // as the config has it: Test, Interval, ...
        var stopSignal = ""
        var key = ""  // cache key of the last step
        var snap = ""  // cache key of the last step that made the root (FROM, RUN, COPY, ADD): its snapshot
        var chain: String?  // the parent of the next layer, nil until the first commit
        var lower = ""  // the table under root, including chains/empty
        var diffs: [String] = []  // its layers' diff IDs, the base's first
        var steps: [String?] = []  // for each LLB operation since its image: when the layer it made was made (nil: none)
        var madeAt: String?  // when an external cache's layer restored for this step was made
        var cachedAt: String?  // when the build cache's entry for this step was made, read with it
        var local = false  // a local or git source's files (keyed by their contents)
        var notes: [String?] = []  // for each step, what BuildKit would describe its layer as (nil: no description)
        var baseLayers: [(created: String?, by: String)] = []  // its image's layers, as BuildKit's history of a raw LLB image tells them
    }

    static func architecture(_ platform: String) throws -> String {
        let fields = platform.lowercased().split(separator: "/", omittingEmptySubsequences: false)
        guard (2...3).contains(fields.count), !fields.contains(""), let arch = Registry.arch(platform: platform) else {
            throw Failure("unsupported build platform \(platform)")
        }
        return arch
    }

    // a solve's result image, not registered: its config, chain and steps' layer times (ImageTimes)
    struct Held {
        var config: Data
        var chain: String?
        var steps: [String?]
    }

    final class Builder {
        typealias Stage = Build.Stage
        var progress: ((String) -> BuildStep)?
        var targetArch = "arm64"
        var spawn: ([String], [String], String) throws -> Int32 = { try Run.spawnSelf($0, env: $1, in: $2) }
        var stages: [Stage] = []
        var secretProvider: ((String) throws -> Data?)?
        var downloads: [String: (path: String, digest: String)] = [:]  // ADD's URLs, fetched once a build
        var buildSession: BuildStream?
        var proxyNetwork = false
        var networkSourcePolicy: SourcePolicy?
        var networkCapture: NetworkProxyCapture?
        var sources = BuildSources()
        var checkedImages: [String: String] = [:]
        var result: Stage?  // the last solve's result
        // the config a solve's result is registered with (its stage, the inline cache records), when
        // not the solver's own (a raw LLB build's: BuildKit's exporter's, so no second image)
        var resultConfig: ((Stage, String?) throws -> Data)?
        // a frontend's solve: its result kept from a sweep under this pin instead of registered, only a
        // ref until the frontend's image is made of it (held), so no second image
        var holdResult: String?
        var held: Build.Held?
        var retainScanVertices = false
        // the build an image the solve registers is held by (Store.registerLayers): one its outputs may
        // replace (an exporter's times), let go once they are made
        var holdImage: String?
        var links: [String: BuildEvaluation] = [:]
        var externalCache: ExternalCache?
        var ctx = ""
        var sourceRoot: ((LLBMessage) throws -> String)?
        let pin = "build-" + UUID().uuidString
        var dir = ""
        var sdir = ""  // (the stages' roots: under store.noindex, which Spotlight leaves alone)
        var serial = 0  // names for the build's scratch files

        func beginSolve() {
            dir = "\(Store.home)/b/\(pin)"
            sdir = "\(Store.home)/store.noindex/b/\(pin)"
            Store.mkdirs(dir)
            Store.mkdirs(sdir)
        }

        func endSolve() {
            for st in stages { Store.destroyShared(st.root) }
            Store.rmrf(sdir)
            Store.rmrf(dir)
            Store.unpin(pin)
        }

        // ---- helpers
        static func keyNext(_ key: inout String, _ step: String) {  // key = sha256(key + "\n" + step)
            key = Store.sha256(Data((key + "\n" + step).utf8))
        }

    }
}
