// What dockless keeps on disk, under ~/.dockless (or $DOCKLESS_HOME), kept short because unix socket paths
// inside a container become host paths, and macOS caps those at 104 bytes:
//   blobs/sha256/<hex>   layers and configs as fetched (a layer goes once read in)
//   refs/<ref>           the image (config digest) a reference names, one per platform pulled under it
//   i/<id>/config.json   an image's config, and chain beside it (its top chain's ID; empty: no layers)
//   c/<id>/rootfs        a container's root filesystem: what it changed, over its image's chain (lower)
//   b/                   builds under way, and the build cache
//   layers/<diffID>      a layer's files' contents, once (CDockless's sys/index.c)
//   chains/<chainID>     the table of an image's tree up to a layer
// What dockless 0.1 left there (images as unpacked trees, containers as their clones) is not read, nor
// 0.2's images (their chains a table of the format before, their layers' contents packed).
//   volumes/<name>       named volumes
import CryptoKit
import Darwin
import Foundation

struct Failure: Error, CustomStringConvertible {
    let message: String
    init(_ message: String) { self.message = message }
    var description: String { message }
}

public func warn(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }

public enum Store {
    // ~/.dockless, made private on first use; refused unless it is a directory of ours others cannot write.
    // Unit tests point it at a directory of their own.
    nonisolated(unsafe) static var homeOverride: String?
    static var home: String { homeOverride ?? defaultHome }
    static let defaultHome: String = {
        let h = ProcessInfo.processInfo.environment["DOCKLESS_HOME"] ?? "\(NSHomeDirectory())/.dockless"
        mkdir(h, 0o700)
        guard let real = realpath(h, nil) else {
            warn("dockless: \(h): \(String(cString: strerror(errno)))")
            exit(125)
        }
        defer { free(real) }
        let abs = String(cString: real)  // mkdirs and the containers' paths want it absolute
        var st = stat()
        if lstat(h, &st) != 0 || (st.st_mode & S_IFMT) != S_IFDIR || st.st_uid != getuid() || (st.st_mode & 0o022) != 0 {
            warn("dockless: \(h) must be a directory owned by you and not writable by others")
            exit(125)
        }
        return abs
    }()

    static func mkdirs(_ path: String) {
        var p = ""
        for c in path.split(separator: "/", omittingEmptySubsequences: false).dropFirst() {
            p += "/" + c
            mkdir(p, 0o700)
        }
    }

    // a program's exit status (-1 if it could not start); stderr to /dev/null when quiet
    @discardableResult
    static func run(_ path: String, _ args: [String], quiet: Bool = false) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        if quiet { p.standardError = FileHandle.nullDevice }
        do { try p.run() } catch { return -1 }
        p.waitUntilExit()
        return p.terminationReason == .exit ? p.terminationStatus : -1
    }

    // a program's standard output, as lines, and its exit status
    static func lines(_ path: String, _ args: [String]) -> (lines: [String], status: Int32) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return ([], -1) }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let text = String(decoding: data, as: UTF8.self)
        return (text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init), p.terminationReason == .exit ? p.terminationStatus : -1)
    }

    // a tree that may hold directories nobody can write (an image's 0555 ones, before a pull made them
    // usable): what rm leaves is made writable and removed again
    static func rmrf(_ path: String) {
        run("/bin/rm", ["-rf", path], quiet: true)
        var st = stat()
        if lstat(path, &st) == 0 {
            // directories only, parents before what they hold (a file may live on elsewhere through a hard link)
            run("/usr/bin/find", [path, "-type", "d", "-exec", "/bin/chmod", "u+rwx", "{}", ";"], quiet: true)
            run("/bin/rm", ["-rf", path], quiet: true)
        }
    }

    static func exists(_ path: String) -> Bool {
        var st = stat()
        return stat(path, &st) == 0
    }
    public static func isDir(_ path: String) -> Bool {
        var st = stat()
        return stat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR
    }

    static func hex(_ d: some Sequence<UInt8>) -> String { d.map { String(format: "%02x", $0) }.joined() }
    static func sha256(_ data: Data) -> String { hex(SHA256.hash(data: data)) }

    // "sha256:" and 64 lowercase hex digits, nothing else: digests become file names
    static func validDigest(_ d: String?) -> Bool {
        guard let d, d.hasPrefix("sha256:"), d.utf8.count == 71 else { return false }
        return d.utf8.dropFirst(7).allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }
    static func isID(_ s: String) -> Bool { s.utf8.count == 64 && s.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) } }

    // rootfs/rel when rel stays beneath rootfs: no absolute path, no "..", and no symlink or file among
    // the directories on the way (a lower layer's symlink must not carry a deletion outside)
    static func beneath(_ rootfs: String, _ rel: String) -> String? {
        var r = Substring(rel)
        while r.hasPrefix("./") { r = r.dropFirst(2) }
        if r.hasPrefix("/") { return nil }
        let parts = r.split(separator: "/")
        var cur = rootfs
        for (k, c) in parts.enumerated() {
            if c == ".." { return nil }
            if c == "." { continue }
            cur += "/" + c
            var st = stat()
            if k + 1 < parts.count && lstat(cur, &st) == 0 && (st.st_mode & S_IFMT) != S_IFDIR { return nil }
        }
        return cur
    }

    // ---- references
    struct Ref {
        var registry, repo, tag: String
        init(_ s: String) {
            var rest = Substring(s)
            if let slash = rest.firstIndex(of: "/") {
                let first = rest[..<slash]
                if first.contains(".") || first.contains(":") || s.hasPrefix("localhost/") {
                    // docker.io is Docker Hub's name, registry-1.docker.io its address (Docker's clients send the former)
                    registry = first == "docker.io" || first == "index.docker.io" ? "registry-1.docker.io" : String(first)
                    rest = rest[rest.index(after: slash)...]
                } else {
                    registry = "registry-1.docker.io"
                }
            } else {
                registry = "registry-1.docker.io"
            }
            if let at = rest.firstIndex(of: "@") {
                tag = String(rest[rest.index(after: at)...])
                rest = rest[..<at]
            } else if let colon = rest.lastIndex(of: ":"), !rest[colon...].contains("/") {
                tag = String(rest[rest.index(after: colon)...])
                rest = rest[..<colon]
            } else {
                tag = "latest"
            }
            repo = registry == "registry-1.docker.io" && !rest.contains("/") ? "library/\(rest)" : String(rest)
        }
        // a registry on this Mac's loopback (localhost:5000, 127.0.0.1:5000) may be spoken to over plain
        // HTTP when it does not answer HTTPS, as Docker treats it (Registry.Client)
        var loopback: Bool { Ref.isLoopback(registry.hasPrefix("[") ? String(registry.prefix { $0 != "]" }.dropFirst()) : String(registry.split(separator: ":").first ?? "")) }
        static func isLoopback(_ host: String) -> Bool { host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]" }
        var base: String { "https://\(registry)" }
        // a file name for the reference
        var key: String { String("\(registry)/\(repo):\(tag)".map { $0 == "/" || $0 == ":" || $0 == "@" ? "_" : $0 }) }
    }

    // ---- images
    // A ref file: the image id the reference names by default, then the reference as it was given (for
    // names the API reports; files from before that hold the id alone), then, as containerd's image
    // store keeps a tag, the image of each platform pulled under it, a line each ("amd64 <id>"; a file
    // without such lines names one image, of its own platform). The default is this Mac's platform's
    // (arm64) when the reference has one.
    static func refPath(_ ref: String) -> String { "\(home)/refs/\(Ref(ref).key)" }
    static func refID(_ path: String) -> String {
        String(((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n").first ?? "").trimmingCharacters(in: .whitespaces)
    }
    static func refName(_ path: String) -> String? {
        let l = ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n")
        return l.count > 1 ? String(l[1]) : nil
    }

    // an image's directory, by reference or by id (a prefix of at least 6 hex digits naming one)
    static func imageDir(_ ref: String) -> String? {
        var id = refID("\(home)/refs/\(Ref(ref).key)")
        if !isID(id) {
            let p = ref.utf8
            guard p.count >= 6, p.count <= 64, p.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }) else { return nil }
            let all = ((try? FileManager.default.contentsOfDirectory(atPath: "\(home)/i")) ?? []).filter { isID($0) && $0.hasPrefix(ref) }
            guard all.count == 1 else { return nil }
            id = all[0]
        }
        let dir = "\(home)/i/\(id)"
        return isImage(dir) ? dir : nil
    }
    // an image's directory as this dockless keeps one (0.1's had rootfs instead of chain; 0.2's chain is
    // a table of the format before, and a later dockless's, in a store it left, of one after: not read)
    static func isImage(_ dir: String) -> Bool {
        guard exists("\(dir)/config.json"), exists("\(dir)/chain") else { return false }
        return lower(ofImage: dir).map(Layers.chainOK) ?? true
    }

    struct ImageConfig {
        var env: [String] = [], entrypoint: [String] = [], cmd: [String] = []
        var workdir = "", user = ""
        var healthcheck: [String: Any]?  // Test, Interval, Timeout, StartPeriod, StartInterval (ns), Retries: compose reads it
    }
    static func imageConfig(_ dir: String) -> ImageConfig? {
        guard let data = FileManager.default.contents(atPath: "\(dir)/config.json"),
            let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let c = j["config"] as? [String: Any]
        else { return nil }
        var out = ImageConfig()
        out.env = (c["Env"] as? [Any])?.compactMap { $0 as? String } ?? []
        out.entrypoint = (c["Entrypoint"] as? [Any])?.compactMap { $0 as? String } ?? []
        out.cmd = (c["Cmd"] as? [Any])?.compactMap { $0 as? String } ?? []
        out.workdir = c["WorkingDir"] as? String ?? ""
        out.user = c["User"] as? String ?? ""
        out.healthcheck = c["Healthcheck"] as? [String: Any]
        return out
    }

    // the images a ref file names, by architecture (those still here)
    static func refImages(_ path: String) -> [String: String] {
        let l = ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
        var out: [String: String] = [:]
        for line in l.dropFirst(2) {
            let p = line.split(separator: " ").map(String.init)
            if p.count == 2, isID(p[1]), isImage("\(home)/i/\(p[1])") { out[p[0]] = p[1] }
        }
        if out.isEmpty, let id = l.first, isID(id), isImage("\(home)/i/\(id)") { out[arch(ofImage: "\(home)/i/\(id)")] = id }
        return out
    }
    // a reference naming these images (none: the reference goes)
    static func writeRef(_ ref: String, _ images: [String: String]) {
        let path = refPath(ref)
        guard let def = images["arm64"] ?? images.keys.sorted().first.flatMap({ images[$0] }) else {
            unlink(path)
            return
        }
        mkdirs("\(home)/refs")
        let lines = images.keys.sorted().map { "\($0) \(images[$0]!)\n" }.joined()
        try? "\(def)\n\(ref)\n\(lines)".write(toFile: path, atomically: true, encoding: .utf8)
    }
    // (references are read, changed and written in one hold of locks/refs, never taken twice: a build's
    // pull is another process, and two pulls of one tag for two platforms each add theirs)
    // the reference names this image alone (a build, docker tag of an image by its id)
    static func setRef(_ ref: String, _ id: String) {
        withLock("refs") { writeRef(ref, [arch(ofImage: "\(home)/i/\(id)"): id]) }
    }
    // a pull's: the platform's image under the reference, the other platforms' pulled under it kept
    static func setRef(_ ref: String, _ id: String, arch: String) {
        withLock("refs") {
            var images = refImages(refPath(ref))
            images[arch] = id
            writeRef(ref, images)
        }
    }
    // docker tag of a reference: its every platform's image under the new one too; false: no such one
    static func copyRef(_ from: String, to: String) -> Bool {
        withLock("refs") {
            let images = refImages(refPath(from))
            guard !images.isEmpty else { return false }
            writeRef(to, images)
            return true
        }
    }
    // these platforms' images out of a reference (docker image rm --platform), the others kept
    // docker rmi of a reference: the platforms' images it named when looked at (gone) no more under it, in
    // one hold of the lock: a platform a pull put under it since, or one another image took, stays
    static func untag(_ ref: String, _ gone: [String: String]) {
        withLock("refs") {
            let path = refPath(ref)
            let images = refImages(path).filter { gone[$0.key] != $0.value }
            writeRef(refName(path) ?? ref, images)
        }
    }
    // the image a reference (or an id) names for an architecture, if it has one
    static func imageDir(_ ref: String, arch: String) -> String? {
        if let id = refImages(refPath(ref))[arch] { return "\(home)/i/\(id)" }
        if exists(refPath(ref)) { return nil }  // (a reference without that platform)
        guard let d = imageDir(ref), self.arch(ofImage: d) == arch else { return nil }  // an id
        return d
    }

    // A reference's images go (a tag's: every platform's), each with every reference to it; an id's,
    // that image. Whether one is in use or named otherwise is the caller's to judge (the API's DELETE).
    // The ids gone.
    @discardableResult public static func removeImages(_ ref: String) -> [String] {
        let images = refImages(refPath(ref))
        let ids = images.isEmpty ? (imageDir(ref).map { [($0 as NSString).lastPathComponent] } ?? []) : Array(Set(images.values)).sorted()
        guard !ids.isEmpty else { return [] }
        dropRefs(to: Set(ids))
        // gone, and their chains and layers swept, in one hold of the lock alone: a container being created
        // either finds an image whole and names its chain, or finds no image
        withLayersLock(exclusive: true) {
            for id in ids { rmrf("\(home)/i/\(id)") }
            sweepLayersLocked()
        }
        return ids
    }
    public static func removeImage(_ ref: String) -> Bool { !removeImages(ref).isEmpty }
    // every reference's entries for these images go; a reference left with none goes
    static func dropRefs(to ids: Set<String>) { withLock("refs") { dropRefsLocked(to: ids) } }
    static func dropRefsLocked(to ids: Set<String>) {
        for f in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/refs")) ?? [] where !f.hasPrefix(".") {
            let path = "\(home)/refs/\(f)"
            guard let name = refName(path) else {  // (from before names were kept: the id alone)
                if ids.contains(refID(path)) { unlink(path) }
                continue
            }
            let images = refImages(path)
            let kept = images.filter { !ids.contains($0.value) }
            if kept.count != images.count || (images.isEmpty && ids.contains(refID(path))) { writeRef(name, kept) }
        }
    }

    // ---- images as layers
    // the chain an image's containers read as their lower layer (nil: the image has no layers)
    // the image's architecture, as its config says (arm64 or amd64; arm64 when it does not say)
    public static func arch(ofImage dir: String) -> String {
        let data = FileManager.default.contents(atPath: "\(dir)/config.json") ?? Data()
        return ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any])?["architecture"] as? String ?? "arm64"
    }
    // the x86-64 runner, which the engine runs x86-64 programs with: dkl-amd64 beside dockless (the release's, in
    // the cask's staged directory, the symlink on PATH resolved; make fex's in bin/), so always the one built with
    // it; nil when none
    static let noRunner = "linux/amd64 images run with FEX's JIT, dkl-amd64 beside dockless (a build from source: make fex)"
    public static var amd64Runner: String? { runner(beside: Run.selfPath) }
    static func runner(beside exe: String, _ name: String = "dkl-amd64") -> String? {
        let r = "\((exe as NSString).deletingLastPathComponent)/\(name)"
        return FileManager.default.isExecutableFile(atPath: r) ? r : nil
    }
    // docker-init (tini), which docker run --init runs the container's command under, found as the runner is
    static let noInit = "--init runs the command under docker-init, beside dockless (a build from source: make init)"
    static var initBinary: String? { runner(beside: Run.selfPath, "docker-init") }
    static func lower(ofImage dir: String) -> String? {
        let id = ((try? String(contentsOfFile: "\(dir)/chain", encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return isID(id) ? "\(home)/chains/\(id)" : nil
    }
    // Docker's chain IDs: the first layer's diff ID, then each the digest of the one before and the next diff ID
    static func chainIDs(_ diffIDs: [String]) -> [String] {
        var out: [String] = []
        for d in diffIDs { out.append(out.last.map { "sha256:" + sha256(Data("\($0) \(d)".utf8)) } ?? d) }
        return out
    }
    static func diffIDs(ofImage dir: String) -> [String] {
        guard let data = FileManager.default.contents(atPath: "\(dir)/config.json"),
            let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let r = j["rootfs"] as? [String: Any]
        else { return [] }
        return (r["diff_ids"] as? [Any])?.compactMap { $0 as? String }.filter(validDigest) ?? []
    }
    // chains and layers a pull or a build under way makes or reads, kept from a sweep until it is done:
    // pins/<pid>-<op>, a line each ("chains/<id>", "layers/<id>"), gone with the operation or its process.
    // A sweep holds layers.lock alone while it looks and removes; pinning, and making a chain to pin, hold
    // it shared, so what a sweep removes was never pinned while it ran.
    // what one process does with a blob at a time, across processes (a pull's, a build's): locks/<name>,
    // held while body runs (a lock file stays: removing it would let a waiter lock one nobody else sees)
    static func withLock<T>(_ name: String, _ body: () throws -> T) rethrows -> T {
        mkdirs("\(home)/locks")
        let fd = open("\(home)/locks/\(name)", O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        if fd >= 0 { while flock(fd, LOCK_EX) != 0 && errno == EINTR {} }
        defer { if fd >= 0 { close(fd) } }
        return try body()
    }
    static func withLayersLock<T>(exclusive: Bool, _ body: () throws -> T) rethrows -> T {
        mkdirs(home)
        let fd = open("\(home)/layers.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        if fd >= 0 { while flock(fd, exclusive ? LOCK_EX : LOCK_SH) != 0 && errno == EINTR {} }
        defer { if fd >= 0 { close(fd) } }
        return try body()
    }
    static func pin(_ op: String, _ chains: [String], layers: [String] = []) {
        mkdirs("\(home)/pins")
        let path = "\(home)/pins/\(getpid())-\(op)"
        if !exists(path) { FileManager.default.createFile(atPath: path, contents: nil) }
        guard let h = FileHandle(forWritingAtPath: path) else { return }
        defer { try? h.close() }
        _ = try? h.seekToEnd()
        let text =
            chains.map { "chains/\(($0 as NSString).lastPathComponent)\n" }.joined() + layers.map { "layers/\($0.hasPrefix("sha256:") ? String($0.dropFirst(7)) : $0)\n" }.joined()
        try? h.write(contentsOf: Data(text.utf8))
    }
    static func unpin(_ op: String) { unlink("\(home)/pins/\(getpid())-\(op)") }

    // chains and layers no image or container reads any more. 0.2's images and containers, not read,
    // still keep theirs, not lost to a sweep that removing another image began: they go when the same
    // image is pulled again (its chains and layers' data written again in place).
    static func sweepLayers() { withLayersLock(exclusive: true) { sweepLayersLocked() } }
    private static func sweepLayersLocked() {
        var chains = Set<String>()
        var layerIDs = Set<String>()
        for f in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/pins")) ?? [] {  // under way
            guard let pid = pid_t(f.prefix { $0 != "-" }) else { continue }
            if kill(pid, 0) != 0 && errno == ESRCH {
                unlink("\(home)/pins/\(f)")
                continue
            }
            for l in ((try? String(contentsOfFile: "\(home)/pins/\(f)", encoding: .utf8)) ?? "").split(separator: "\n") {
                let p = l.split(separator: "/", maxSplits: 1).map(String.init)
                guard p.count == 2 else { continue }
                if p[0] == "chains" { chains.insert(p[1]) } else if p[0] == "layers" { layerIDs.insert(p[1]) }
            }
        }
        for id in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/i")) ?? [] where isID(id) {
            let dir = "\(home)/i/\(id)"
            // (an image of 0.2's or of a later dockless's too: not read here, its chains and layers kept all the same)
            guard exists("\(dir)/config.json"), exists("\(dir)/chain"), lower(ofImage: dir) != nil else { continue }
            let d = diffIDs(ofImage: dir)
            for c in chainIDs(d) { chains.insert(String(c.dropFirst(7))) }
            for x in d { layerIDs.insert(String(x.dropFirst(7))) }
        }
        for c in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/c")) ?? [] {
            let lw = ((try? String(contentsOfFile: "\(home)/c/\(c)/lower", encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !lw.isEmpty else { continue }
            chains.insert((lw as NSString).lastPathComponent)
            for b in Layers.blobs(lw) { layerIDs.insert(b) }
        }
        for k in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/b/lcache")) ?? [] {  // what builds' cache names
            let l = ((try? String(contentsOfFile: "\(home)/b/lcache/\(k)", encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
            guard let top = l.first else { continue }
            chains.insert(top)
            for d in l.dropFirst() { layerIDs.insert(String(d.dropFirst(7))) }
        }
        for (sub, keep) in [("chains", chains), ("layers", layerIDs)] {
            for f in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/\(sub)")) ?? [] where isID(f) && !keep.contains(f) {
                unlink("\(home)/\(sub)/\(f)")
            }
        }
    }

    // an image: its config (naming its diff IDs) and its chain (nil: none, no layers), stored as a pulled
    // one is and named by tag. One there already (a build all from the cache) is the same image and
    // stays as it is; a new one is made aside and renamed into place whole, never over one there
    static func registerLayers(chain: String?, config: Data, tag: String?) throws -> String {
        let id = sha256(config)
        let dir = "\(home)/i/\(id)"
        if !isImage(dir) {
            if exists(dir) { rmrf(dir) }  // (0.1's, an unpacked tree: not read, replaced)
            let tmp = "\(dir).tmp.\(getpid())"
            defer { rmrf(tmp) }
            rmrf(tmp)
            mkdirs(tmp)
            try "\(chain.map { ($0 as NSString).lastPathComponent } ?? "")\n".write(toFile: "\(tmp)/chain", atomically: true, encoding: .utf8)
            try config.write(to: URL(fileURLWithPath: "\(tmp)/config.json"))
            if renamex_np(tmp, dir, UInt32(RENAME_EXCL)) != 0 && !isImage(dir) { throw Failure("\(dir): \(String(cString: strerror(errno)))") }
        }
        if let tag, !tag.isEmpty { setRef(tag, id) }
        return id
    }

    // docker builder prune: every build's cache (its chains, and the image times kept with them) goes,
    // then the chains and layers nothing else reads (0.1's snapshots too, b/cache)
    static func pruneBuildCache() -> [String: Any] {
        func kb(_ paths: [String]) -> Int {
            let ex = paths.filter(exists)
            guard !ex.isEmpty else { return 0 }
            return lines("/usr/bin/du", ["-sk"] + ex).lines.reduce(0) { $0 + (Int($1.split(separator: "\t").first ?? "") ?? 0) }
        }
        var gone: [String] = []
        for sub in ["cache", "lcache"] {
            gone += ((try? FileManager.default.contentsOfDirectory(atPath: "\(home)/b/\(sub)")) ?? []).filter(isID)
        }
        let before = kb(["\(home)/b/cache", "\(home)/b/lcache", "\(home)/b/created", "\(home)/chains", "\(home)/layers"])
        for sub in ["cache", "lcache", "created"] { rmrf("\(home)/b/\(sub)") }
        sweepLayers()
        let after = kb(["\(home)/chains", "\(home)/layers"])
        return ["CachesDeleted": Array(Set(gone)).sorted(), "SpaceReclaimed": max(0, before - after) * 1024]
    }

    // ---- containers
    static func containerDir(_ id: String) -> String { "\(home)/c/\(id)" }

    // a container's root: empty, over its image's chain (lower names it); a random id unless one is given
    static func createContainer(image dir: String, id given: String?) throws -> (id: String, rootfs: String) {
        var id = given ?? ""
        if id.isEmpty {
            var b = [UInt8](repeating: 0, count: 6)
            arc4random_buf(&b, b.count)
            id = hex(b)
        }
        let cdir = containerDir(id)
        mkdirs(cdir)
        try "\(dir)\n".write(toFile: "\(cdir)/image", atomically: true, encoding: .utf8)  // first: one cut short is still a container to remove
        // made under another name and renamed when whole: a rootfs that exists is a complete one
        let rootfs = "\(cdir)/rootfs"
        let tmp = "\(cdir)/rootfs.tmp"
        rmrf(tmp)
        mkdirs(tmp)
        chmod(tmp, 0o755)
        // the image there still, and its chain named, in one hold of the lock a sweep takes alone (an image
        // removed meanwhile is gone, not taken for one without layers)
        try withLayersLock(exclusive: false) {
            guard isImage(dir), let chain = try? String(contentsOfFile: "\(dir)/chain", encoding: .utf8) else {
                throw Failure("\((dir as NSString).lastPathComponent.prefix(12)): no such image")
            }
            let id = chain.trimmingCharacters(in: .whitespacesAndNewlines)  // (empty: an image without layers)
            try "\(isID(id) ? "\(home)/chains/\(id)" : "")\n".write(toFile: "\(cdir)/lower", atomically: true, encoding: .utf8)
        }
        // /dev, /dev/shm, /dev/mqueue and /dev/pts with Docker's modes (POSIX shared memory lives in /dev/shm;
        // mkdirs makes them 0700)
        mkdirs("\(tmp)/dev/shm")
        chmod("\(tmp)/dev", 0o755)
        chmod("\(tmp)/dev/shm", 0o1777)
        mkdirs("\(tmp)/dev/mqueue")
        chmod("\(tmp)/dev/mqueue", 0o1777)
        mkdirs("\(tmp)/dev/pts")
        chmod("\(tmp)/dev/pts", 0o755)
        FileManager.default.createFile(atPath: "\(cdir)/dev-modes", contents: nil)  // (devModesOnce: none to change later)
        if rename(tmp, rootfs) != 0 { throw Failure("\(rootfs): \(String(cString: strerror(errno)))") }
        return (id, rootfs)
    }

    // /dev and /dev/pts 0755, as Docker's (a container made before 0.2.4 has them 0700)
    static func devModes(_ rootfs: String) {
        for d in ["/dev", "/dev/pts"] {
            var st = stat()
            if lstat("\(rootfs)\(d)", &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR && st.st_mode & 0o777 == 0o700 { chmod("\(rootfs)\(d)", 0o755) }
        }
    }
    // a container made before 0.2.4: its /dev and /dev/pts given Docker's modes once (a marker
    // beside its root says so), what its processes change them to after that left as they made it
    static func devModesOnce(_ rootfs: String) {
        let mark = "\((rootfs as NSString).deletingLastPathComponent)/dev-modes"
        if exists(mark) { return }
        devModes(rootfs)
        FileManager.default.createFile(atPath: mark, contents: nil)
    }

    public static func removeContainer(_ id: String) {
        dropPathCache(root: "\(containerDir(id))/rootfs")
        dropSharedPids(root: "\(containerDir(id))/rootfs")
        rmrf(containerDir(id))
    }

    // a root as the engine has it, resolved (realpath: a DOCKLESS_HOME under /tmp, or through a link, is where it
    // leads), its directory's if it is gone already
    static func realRoot(_ root: String) -> String {
        if let p = realpath(root, nil) {
            defer { free(p) }
            return String(cString: p)
        }
        let dir = (root as NSString).deletingLastPathComponent
        if let p = realpath(dir, nil) {
            defer { free(p) }
            return String(cString: p) + "/" + (root as NSString).lastPathComponent
        }
        return root
    }

    // the engines' shared path-cache generation for a root (CDockless's sys/path.c names it so, and sys/overlay.c
    // the layers' after it, both from the root resolved), gone with the root
    static func dropPathCache(root: String) {
        var h: UInt64 = 1_469_598_103_934_665_603
        for b in realRoot(root).utf8 { h = (h ^ UInt64(b)) &* 1_099_511_628_211 }
        shm_unlink(String(format: "/dkl.%016llx", h))
        shm_unlink(String(format: "/dklo.%016llx", h))  // (the layers' generation: sys/overlay.c)
    }

    // the pids a removed container's engines shared and the FIFOs a killed one left (CDockless's vm/peers.c
    // names them so, in dockless's private directory). Only once no engine runs: a running one's go on with it.
    static func dropSharedPids(root: String) {
        // named after the root as the engine has it, resolved
        var h: UInt64 = 1_469_598_103_934_665_603
        for b in realRoot(root).utf8 { h = (h ^ UInt64(b)) &* 1_099_511_628_211 }
        var tmp = [CChar](repeating: 0, count: 1024)
        guard confstr(_CS_DARWIN_USER_TEMP_DIR, &tmp, tmp.count) > 0 else { return }
        let dir = String(decoding: tmp.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) + "dockless"
        let name = String(format: "pids.%016llx", h)
        for f in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] where f == name || f.hasPrefix(name + ".") { unlink("\(dir)/\(f)") }
    }
}
