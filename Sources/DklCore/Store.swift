// What dockless keeps on disk, under ~/.dockless (or $DOCKLESS_HOME), kept short because unix socket paths
// inside a container become host paths, and macOS caps those at 104 bytes:
//   blobs/sha256/<hex>   layers and configs as fetched (a layer goes once read in)
//   refs/<ref>           the image (config digest) a reference names, one per platform pulled under it
//   i/<id>/config.json   an image's config, and chain beside it (its top chain's ID; empty: no layers)
//   c/<id>/rootfs        a container's root in the older layout
//   b/                   builds under way, and the build cache
//   layers/<diffID>      a layer's files' contents, once (CDockless's sys/index.c)
//   chains/<chainID>     the table of an image's tree up to a layer
//   cache.noindex/x86/<chainID>  x86 translations kept across runs of that image (docs/x86.md)
// What dockless 0.1 left there (images as unpacked trees, containers as their clones) is not read, nor
// 0.2's images (their chains a table of the format before, their layers' contents packed).
//   volumes/<name>       named volumes made before 0.4.0 (directories of the Mac's)
//   store.noindex/       the container file system (docs/storage.md): roots (c/<id>), stages (b/),
//                        named volumes (v/<name>), build cache mounts (m/<sha256>)
// On an APFS volume (refused otherwise: the store clones within itself). Kept out of Time Machine (a sticky
// exclusion on the directory, which a rename keeps): what can be fetched or made again (blobs, refs, i,
// layers, chains, b, tmp, cache.noindex) and each container's root, whole. Backed up: volumes (what a
// container keeps there may be nothing but that copy; `tmutil addexclusion` on volumes/ or on one of them
// leaves them out, and dockless never clears an exclusion), containers' records and logs, settings.
// Spotlight skips ~/.dockless, a hidden directory (.metadata_never_index is not heeded below a volume's
// root), and a directory named .noindex wherever the home is: store.noindex, cache.noindex.
import CDockless
import CryptoKit
import Darwin
import DocklessKit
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
        if !onAPFS(abs) {
            warn("dockless: \(h) must be on an APFS volume")
            exit(125)
        }
        keepOut(abs)
        return abs
    }()

    // the store's clones (copy-up, layers, volumes) need APFS: one APFS volume holds all of the store, so a
    // clone within it never falls back to a copy
    static func onAPFS(_ path: String) -> Bool {
        var fs = statfs()
        guard statfs(path, &fs) == 0 else { return false }
        return withUnsafeBytes(of: fs.f_fstypename) { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) } == "apfs"
    }

    // what a backup leaves out, whole, beneath the store's top (made now, so each is excluded from the start)
    static let rebuildable = ["blobs", "refs", "i", "layers", "chains", "b", "tmp", "cache.noindex"]

    // the store's re-creatable parts out of backups (they and the containers' roots, which may hold a
    // name store each: names.db and data/ backed up together or not at all), each excluded when made here
    // and not looked at again (so no call to Time Machine at a start once they are there)
    static func keepOut(_ home: String) {
        for d in rebuildable { makeExcluded("\(home)/\(d)") }
        mkdir("\(home)/store.noindex", 0o700)  // (name stores: Spotlight leaves a .noindex directory alone, wherever the home is)
        makeExcluded("\(home)/store.noindex/c")
        makeExcluded("\(home)/store.noindex/b")  // (builds' stage roots)
        makeExcluded("\(home)/store.noindex/m")  // (build cache mounts)
    }
    // (made under another name and put in place excluded: a start cut short before the exclusion leaves no
    // directory at path, so the next start makes it again)
    private static func makeExcluded(_ path: String) {
        if access(path, F_OK) == 0 { return }
        let making = "\(path).making"
        guard mkdir(making, 0o700) == 0 || errno == EEXIST else { return }
        excludeFromBackup(making)
        if rename(making, path) != 0 { rmdir(making) }  // (another process's in place first)
    }

    // Time Machine's sticky exclusion on path (tmutil addexclusion's: no admin, follows the item); never cleared
    static func excludeFromBackup(_ path: String) {
        var url = URL(fileURLWithPath: path)
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        do { try url.setResourceValues(v) } catch { warn("dockless: \(path): not excluded from backups: \(error.localizedDescription)") }
    }
    static func isExcludedFromBackup(_ path: String) -> Bool {
        (try? URL(fileURLWithPath: path).resourceValues(forKeys: [.isExcludedFromBackupKey]))?.isExcludedFromBackup == true
    }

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
    // usable): what is left is made writable and removed again. Here first, with no program started: a
    // container's end waits for it (docker run --rm), and Process sees a program's end tens of ms late
    static func rmrf(_ path: String) {
        if removefile(path, nil, removefile_flags_t(REMOVEFILE_RECURSIVE)) == 0 || errno == ENOENT && !linkExists(path) { return }
        run("/bin/rm", ["-rf", path], quiet: true)
        if linkExists(path) {
            // directories only, parents before what they hold (a file may live on elsewhere through a hard link)
            run("/usr/bin/find", [path, "-type", "d", "-exec", "/bin/chmod", "u+rwx", "{}", ";"], quiet: true)
            run("/bin/rm", ["-rf", path], quiet: true)
        }
    }

    // something is there, a link that leads nowhere too
    static func linkExists(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) == 0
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
                // A tag may precede the digest. Neither belongs in the repository path.
                if let colon = rest.lastIndex(of: ":"), !rest[colon...].contains("/") { rest = rest[..<colon] }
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
        // The old filename collapses repository separators, tag separators and
        // underscores. Keep reading named legacy files only for the exact ref.
        var storageKey: String { "ref-" + Store.sha256(Data((registry + "\0" + repo + "\0" + tag).utf8)) }
        var key: String { String("\(registry)/\(repo):\(tag)".map { $0 == "/" || $0 == ":" || $0 == "@" ? "_" : $0 }) }
    }

    // ---- images
    // A ref file: the image id the reference names by default, then the reference as it was given (for
    // names the API reports; files from before that hold the id alone), then, as containerd's image
    // store keeps a tag, the image of each platform pulled under it, a line each ("amd64 <id>"; a file
    // without such lines names one image, of its own platform). The default is this Mac's platform's
    // (arm64) when the reference has one. A line "digest amd64 sha256:..." gives the manifest (or index)
    // the pull or push of that platform's image named, for its RepoDigests (as containerd's image
    // record's target); the reference by that digest names the image too.
    static func refPath(_ ref: String) -> String {
        let want = Ref(ref)
        let path = "\(home)/refs/\(want.storageKey)"
        if exists(path) { return path }
        let legacy = "\(home)/refs/\(want.key)"
        if let name = refName(legacy), Ref(name).storageKey == want.storageKey { return legacy }
        return path
    }
    static func refID(_ path: String) -> String {
        String(((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n").first ?? "").trimmingCharacters(in: .whitespaces)
    }
    // a ref file read once: its reference, images by architecture (those still here) and digests
    struct RefFile {
        var name: String?
        var images: [String: String] = [:]
        var digests: [String: String] = [:]
    }
    static func readRef(_ path: String) -> RefFile {
        let l = ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
        var f = RefFile(name: l.count > 1 ? l[1] : nil)
        for line in l.dropFirst(2) {
            let p = line.split(separator: " ").map(String.init)
            if p.count == 2, isID(p[1]), isImage("\(home)/i/\(p[1])") { f.images[p[0]] = p[1] }
            if p.count == 3, p[0] == "digest", validDigest(p[2]) { f.digests[p[1]] = p[2] }
        }
        if f.images.isEmpty, let id = l.first, isID(id), isImage("\(home)/i/\(id)") { f.images[arch(ofImage: "\(home)/i/\(id)")] = id }
        return f
    }
    static func refDigests(_ path: String) -> [String: String] { readRef(path).digests }
    // the images a reference by digest names (repo@sha256:...) that a pull or push recorded under
    // another reference of the repository, by architecture (nil: none)
    static func recordedImages(_ ref: String) -> [String: String]? {
        guard ref.contains("@") else { return nil }
        let want = Ref(ref)
        guard validDigest(want.tag) else { return nil }
        var out: [String: String] = [:]
        let d = "\(home)/refs"
        for f in (try? FileManager.default.contentsOfDirectory(atPath: d)) ?? [] where !f.hasPrefix(".") {
            let file = readRef("\(d)/\(f)")
            guard file.digests.values.contains(want.tag), let n = file.name else { continue }
            let r = Ref(n)
            guard r.registry == want.registry, r.repo == want.repo else { continue }
            for (arch, id) in file.images where file.digests[arch] == want.tag { out[arch] = id }
        }
        return out.isEmpty ? nil : out
    }
    // the images a reference names and their digests: its file's, and for a reference by digest the
    // platforms recorded under the repository's other references too
    static func namedImages(_ ref: String) -> (images: [String: String], digests: [String: String]) {
        let file = readRef(refPath(ref))
        var images = file.images
        var digests = file.digests
        for (arch, id) in recordedImages(ref) ?? [:] where images[arch] == nil {
            images[arch] = id
            digests[arch] = Ref(ref).tag
        }
        return (images, digests)
    }
    static func refName(_ path: String) -> String? {
        let l = ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n")
        return l.count > 1 ? String(l[1]) : nil
    }

    // an image's directory, by reference or by id (a prefix of at least 6 hex digits naming one)
    static func imageDir(_ ref: String) -> String? {
        var id = refID(refPath(ref))
        // a reference by digest: the default among every platform it names, its own file's and those recorded
        if ref.contains("@"), let def = Registry.preferredImage(namedImages(ref).images) { id = def }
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

    // the images a ref file names, by architecture (those still here)
    static func refImages(_ path: String) -> [String: String] {
        readRef(path).images
    }
    // a reference naming these images (none: the reference goes)
    // (digests: the manifest each platform's image was pulled or pushed as)
    static func writeRef(_ ref: String, _ images: [String: String], digests: [String: String] = [:]) {
        let path = refPath(ref)
        guard let def = Registry.preferredImage(images) else {
            unlink(path)
            return
        }
        mkdirs("\(home)/refs")
        let lines =
            images.keys.sorted().map { "\($0) \(images[$0]!)\n" }.joined()
            + digests.keys.sorted().filter { images[$0] != nil }.map { "digest \($0) \(digests[$0]!)\n" }.joined()
        try? "\(def)\n\(ref)\n\(lines)".write(toFile: path, atomically: true, encoding: .utf8)
    }
    // (references are read, changed and written in one hold of locks/refs, never taken twice: a build's
    // pull is another process, and two pulls of one tag for two platforms each add theirs)
    // the reference names this image alone (a build, docker tag of an image by its id)
    static func setRef(_ ref: String, _ id: String) {
        withLock("refs") { writeRef(ref, [arch(ofImage: "\(home)/i/\(id)"): id]) }
    }
    // a pull's: the platform's image under the reference, the other platforms' pulled under it kept
    // (digest: the manifest or index pulled)
    static func setRef(_ ref: String, _ id: String, arch: String, digest: String? = nil) {
        withLock("refs") {
            var images = refImages(refPath(ref))
            var digests = refDigests(refPath(ref))
            images[arch] = id
            digests[arch] = digest
            writeRef(ref, images, digests: digests)
        }
    }
    // docker tag of a reference: its every platform's image under the new one too; false: no such one
    static func copyRef(_ from: String, to: String) -> Bool {
        withLock("refs") {
            let named = namedImages(from)
            guard !named.images.isEmpty else { return false }
            writeRef(to, named.images, digests: named.digests)
            return true
        }
    }
    // these platforms' images out of a reference (docker image rm --platform), the others kept
    // docker rmi of a reference: the platforms' images it named when looked at (gone) no more under it, in
    // one hold of the lock: a platform a pull put under it since, or one another image took, stays
    static func untag(_ ref: String, _ gone: [String: String]) {
        withLock("refs") {
            let path = refPath(ref)
            let file = readRef(path)
            writeRef(file.name ?? ref, file.images.filter { gone[$0.key] != $0.value }, digests: file.digests)
            // a reference by digest recorded under others: the digest no more theirs for those platforms
            guard ref.contains("@") else { return }
            let want = Ref(ref)
            let d = "\(home)/refs"
            for f in (try? FileManager.default.contentsOfDirectory(atPath: d)) ?? [] where !f.hasPrefix(".") {
                let other = readRef("\(d)/\(f)")
                guard let n = other.name, Ref(n).registry == want.registry, Ref(n).repo == want.repo else { continue }
                let kept = other.digests.filter { !($0.value == want.tag && gone[$0.key] != nil && gone[$0.key] == other.images[$0.key]) }
                if kept.count != other.digests.count { writeRef(n, other.images, digests: kept) }
            }
        }
    }
    // the image a reference (or an id) names for an architecture, if it has one
    static func imageDir(_ ref: String, arch: String) -> String? {
        let named = namedImages(ref)
        if let id = named.images[arch] { return "\(home)/i/\(id)" }
        if exists(refPath(ref)) || !named.images.isEmpty { return nil }  // (a reference without that platform)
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
            if kept.count != images.count || (images.isEmpty && ids.contains(refID(path))) { writeRef(name, kept, digests: refDigests(path)) }
        }
    }

    // ---- images as layers
    // the image's architecture, as its config says (arm64 when it does not say)
    public static func arch(ofImage dir: String) -> String {
        let data = FileManager.default.contents(atPath: "\(dir)/config.json") ?? Data()
        return ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any])?["architecture"] as? String ?? "arm64"
    }
    static func runner(beside exe: String, _ name: String) -> String? {
        let r = "\((exe as NSString).deletingLastPathComponent)/\(name)"
        return FileManager.default.isExecutableFile(atPath: r) ? r : nil
    }
    // docker-init (tini), which docker run --init runs the container's command under
    static let noInit = "--init runs the command under docker-init, beside dockless (a build from source: make init)"
    static var initBinary: String? { runner(beside: Run.selfPath, "docker-init") }
    static func effectiveLower(_ chain: String?) throws -> String {
        if let chain { return chain }
        let path = "\(home)/chains/empty"
        do { try Layers.emptyIndex(at: path) } catch let e as DocklessError { throw Failure(e.message) }
        return path
    }

    // The image chain alone (nil for an image without layers).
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
    static func pin(_ op: String, _ chains: [String], layers: [String] = [], cacheKeys: [String] = []) {
        mkdirs("\(home)/pins")
        let path = "\(home)/pins/\(getpid())-\(op)"
        if !exists(path) { FileManager.default.createFile(atPath: path, contents: nil) }
        guard let h = FileHandle(forWritingAtPath: path) else { return }
        defer { try? h.close() }
        _ = try? h.seekToEnd()
        let text =
            chains.map { "chains/\(($0 as NSString).lastPathComponent)\n" }.joined()
            + layers.map { "layers/\($0.hasPrefix("sha256:") ? String($0.dropFirst(7)) : $0)\n" }.joined()
            + cacheKeys.map { "lcache/\($0)\n" }.joined()
        try? h.write(contentsOf: Data(text.utf8))
    }
    static func unpin(_ op: String) { unlink("\(home)/pins/\(getpid())-\(op)") }
    // the layers (diff hex) the operations under way hold
    static func pinnedLayers() -> Set<String> { pinnedIDs("layers/") }
    static func pinnedCacheKeys() -> Set<String> { pinnedIDs("lcache/") }
    private static func pinnedIDs(_ prefix: String) -> Set<String> {
        var out = Set<String>()
        for f in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/pins")) ?? [] {
            guard let pid = pid_t(f.prefix { $0 != "-" }), kill(pid, 0) == 0 || errno != ESRCH else { continue }
            for l in ((try? String(contentsOfFile: "\(home)/pins/\(f)", encoding: .utf8)) ?? "").split(separator: "\n") where l.hasPrefix(prefix) {
                out.insert(String(l.dropFirst(prefix.count)))
            }
        }
        return out
    }

    // chains and layers no image or container reads any more. 0.2's images and containers, not read,
    // still keep theirs, not lost to a sweep that removing another image began: they go when the same
    // image is pulled again (its chains and layers' data written again in place).
    static func sweepLayers() { withLayersLock(exclusive: true) { sweepLayersLocked() } }
    static func sweepLayersLocked() {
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
        for k in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/b/lcache")) ?? [] where isID(k) {  // what builds' cache names
            let l = ((try? String(contentsOfFile: "\(home)/b/lcache/\(k)", encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
            guard let top = l.first else { continue }
            chains.insert(top)
            let diffs = l.dropFirst().filter(validDigest)
            for d in diffs { layerIDs.insert(String(d.dropFirst(7))) }
            for c in chainIDs(Array(diffs)) { chains.insert(String(c.dropFirst(7))) }
        }
        for (sub, keep) in [("chains", chains), ("layers", layerIDs), ("tar-metadata", layerIDs)] {
            for f in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/\(sub)")) ?? [] where isID(f) && !keep.contains(f) {
                unlink("\(home)/\(sub)/\(f)")
            }
        }
        for f in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/cache.noindex/x86")) ?? [] where isID(f) && !chains.contains(f) {
            rmrf("\(home)/cache.noindex/x86/\(f)")
        }
    }

    // an image: its config (naming its diff IDs) and its chain (nil: none, no layers), stored as a pulled
    // one is and named by tag. One there already (a build all from the cache) is the same image and
    // stays as it is; a new one is made aside and renamed into place whole, never over one there
    // hold: a build's, for an image it may only make on the way to its outputs (releaseImage)
    static func registerLayers(chain: String?, config: Data, tag: String?, hold: String? = nil) throws -> String {
        let id = sha256(config)
        let dir = "\(home)/i/\(id)"
        try withLock("held") {
            if !isImage(dir) {
                if exists(dir) { rmrf(dir) }  // (0.1's, an unpacked tree: not read, replaced)
                let tmp = "\(dir).tmp.\(UUID().uuidString)"
                defer { rmrf(tmp) }
                rmrf(tmp)
                mkdirs(tmp)
                try "\(chain.map { ($0 as NSString).lastPathComponent } ?? "")\n".write(toFile: "\(tmp)/chain", atomically: true, encoding: .utf8)
                try config.write(to: URL(fileURLWithPath: "\(tmp)/config.json"))
                if let hold { FileManager.default.createFile(atPath: "\(tmp)/\(heldMark(hold))", contents: nil) }
                if renamex_np(tmp, dir, UInt32(RENAME_EXCL)) == 0 { return }
                if !isImage(dir) { throw Failure("\(dir): \(String(cString: strerror(errno)))") }
            }
            // there already: held by another build under way, held by this one too; else (or registered
            // by anything else) kept
            if let hold {
                if !heldMarks(dir).isEmpty { FileManager.default.createFile(atPath: "\(dir)/\(heldMark(hold))", contents: nil) }
            } else {
                for mark in heldMarks(dir, live: false) { unlink("\(dir)/\(mark)") }
            }
        }
        if let tag, !tag.isEmpty { setRef(tag, id) }
        return id
    }

    // An image a build registered held (an exporter's on the way to another, or a solve's an output
    // replaced): i/<id>/held-<pid>-<op>, one for each build under way that made it or found it held.
    // One without a mark (there before, or registered by anything else since), or whose marks are all
    // of processes gone, is kept as any image is.
    static func heldMark(_ hold: String) -> String { "held-\(getpid())-\(hold)" }
    // the marks of processes still running (live: false, every mark; those of gone processes go)
    static func heldMarks(_ dir: String, live: Bool = true) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []).filter { name in
            guard name.hasPrefix("held-"), let pid = pid_t(name.dropFirst(5).prefix { $0 != "-" }) else { return false }
            if kill(pid, 0) != 0 && errno == ESRCH {
                unlink("\(dir)/\(name)")
                return !live
            }
            return true
        }
    }
    // an output's image: kept, held by no build any more
    static func keepImage(_ id: String) {
        let dir = "\(home)/i/\(id)"
        withLock("held") { for mark in heldMarks(dir, live: false) { unlink("\(dir)/\(mark)") } }
    }
    // a build done with an image it held: it goes, with the chains and layers only it kept, once no other
    // build under way holds it and no reference names it (an image not held by this build stays)
    static func releaseImage(_ id: String, hold: String) {
        let dir = "\(home)/i/\(id)"
        withLock("held") {
            let mine = "\(dir)/\(heldMark(hold))"
            guard exists(mine) else { return }
            unlink(mine)
            guard heldMarks(dir).isEmpty else { return }
            // (layers.lock before the refs lock, the order an image is made and named in)
            withLayersLock(exclusive: true) {
                withLock("refs") {
                    for f in (try? FileManager.default.contentsOfDirectory(atPath: "\(home)/refs")) ?? [] where !f.hasPrefix(".") {
                        let path = "\(home)/refs/\(f)"
                        if refImages(path).values.contains(id) || refID(path) == id { return }
                    }
                    rmrf(dir)
                    sweepLayersLocked()
                }
            }
        }
    }

    // A snapshot's lookup key and its metadata. Called under locks/lcache.
    static func removeBuildSnapshot(_ key: String) -> Bool {
        guard isID(key), unlink(Build.Builder.cachePath(key)) == 0 else { return false }
        unlink(Build.Builder.cacheStepsPath(key))
        unlink(Build.Builder.cacheUsagePath(key))
        rmrf(Build.Builder.createdDir(key))
        return true
    }

    // Obsolete snapshots and image timestamps without a snapshot lookup key.
    static func removeLegacyBuildCache(keeping active: Set<String>) -> [String] {
        var gone: [String] = []
        let fm = FileManager.default
        for key in (try? fm.contentsOfDirectory(atPath: home + "/b/cache")) ?? [] where isID(key) && !active.contains(key) {
            let path = "\(home)/b/cache/\(key)"
            rmrf(path)
            if !linkExists(path) { gone.append(key) }
        }
        for key in (try? fm.contentsOfDirectory(atPath: home + "/b/created")) ?? [] where isID(key) && !active.contains(key) {
            if !exists(Build.Builder.cachePath(key)) { rmrf(Build.Builder.createdDir(key)) }
        }
        return gone
    }

    // docker builder prune: remove non-active cache lookup keys, then sweep
    // the chains and layers no image, container, build or other key still reads.
    static func pruneBuildCache() -> [String: Any] {
        func kb(_ paths: [String]) -> Int {
            let ex = paths.filter(exists)
            guard !ex.isEmpty else { return 0 }
            return lines("/usr/bin/du", ["-sk"] + ex).lines.reduce(0) { $0 + (Int($1.split(separator: "\t").first ?? "") ?? 0) }
        }
        return withLock("lcache") {
            withLayersLock(exclusive: true) {
                let paths = ["b/cache", "b/lcache", "b/created", "chains", "layers", "tar-metadata"].map { "\(home)/\($0)" }
                let before = kb(paths)
                let active = pinnedCacheKeys()
                var gone = ((try? FileManager.default.contentsOfDirectory(atPath: home + "/b/lcache")) ?? []).filter { !active.contains($0) && removeBuildSnapshot($0) }
                gone += removeLegacyBuildCache(keeping: active)
                sweepLayersLocked()
                let after = kb(paths)
                return ["CachesDeleted": Array(Set(gone)).sorted(), "SpaceReclaimed": max(0, before - after) * 1024]
            }
        }
    }

    // ---- containers
    static func containerDir(_ id: String) -> String { "\(home)/c/\(id)" }
    // a container's root: store.noindex or the layout before 0.4.0 (docs/storage.md)
    static func storeRoot(_ id: String) -> String { "\(home)/store.noindex/c/\(id)" }
    static func cachePaths(_ id: String) -> (old: String, store: String) {
        let key = sha256(Data(id.utf8))
        return ("\(home)/b/mounts/\(key)", "\(home)/store.noindex/m/\(key)")
    }
    static func legacyVolume(_ name: String) -> String { "\(home)/volumes/\(name)" }
    // a named volume: the older directory when there is one, else its name store (made on first use)
    static func volume(_ name: String) -> String {
        let old = legacyVolume(name)
        return isDir(old) ? old : "\(home)/store.noindex/v/\(name)"
    }
    static func rootfs(_ id: String) -> String {
        let s = storeRoot(id)
        return isDir(s) ? s : "\(containerDir(id))/rootfs"
    }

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
        // the image there still, and its chain named, in one hold of the lock a sweep takes alone (an image
        // removed meanwhile is gone, not taken for one without layers)
        try withLayersLock(exclusive: false) {
            guard isImage(dir), let chain = try? String(contentsOfFile: "\(dir)/chain", encoding: .utf8) else {
                throw Failure("\((dir as NSString).lastPathComponent.prefix(12)): no such image")
            }
            let id = chain.trimmingCharacters(in: .whitespacesAndNewlines)
            let lower = try effectiveLower(isID(id) ? "\(home)/chains/\(id)" : nil)
            try "\(lower)\n".write(toFile: "\(cdir)/lower", atomically: true, encoding: .utf8)
        }
        // made under another name and renamed when whole: a root that exists is a complete one
        let root = storeRoot(id)
        let tmp = "\(root).tmp"
        mkdirs("\(home)/store.noindex/c")
        removeRoot(tmp)
        mkdirs(tmp)
        chmod(tmp, 0o755)
        guard Layers.createStore(tmp) else { throw Failure("\(tmp): cannot make a name store") }
        if rename(tmp, root) != 0 { throw Failure("\(root): \(String(cString: strerror(errno)))") }
        return (id, root)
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
        if Layers.isStore(rootfs) { return }  // (a name store: made with Docker's modes)
        let mark = "\((rootfs as NSString).deletingLastPathComponent)/dev-modes"
        if exists(mark) { return }
        devModes(rootfs)
        FileManager.default.createFile(atPath: mark, contents: nil)
    }

    public static func removeContainer(_ id: String) {
        for root in [storeRoot(id), "\(containerDir(id))/rootfs"] { destroyShared(root) }
        rmrf(storeRoot(id))
        removeRoot("\(storeRoot(id)).tmp")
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

    static func destroyShared(_ root: String) {
        dkl_root_destroy(realRoot(root))
    }

    static func removeRoot(_ root: String) {
        destroyShared(root)
        rmrf(root)
    }
}
