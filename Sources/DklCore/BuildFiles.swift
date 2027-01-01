import CryptoKit
import Darwin
import DocklessKit
import Foundation

extension Build.Builder {
    // FileSync supplies a host tree for a local or git SourceOp. Filter it
    // before committing the snapshot used for both the digest and the COPY.
    // including: the paths the build reads (an LLB local source's followpaths or includepatterns, as
    // fsutil filters what a client sends): those, what is under them and the directories on the way
    // only; nil: everything
    static func importContext(_ root: String, into store: Layers.Stage, excluding patterns: [Pattern], including: [[String]]? = nil) throws {
        let exceptions = patterns.contains { $0.negate }
        // whether a path is one of including's (or under one), or a directory on the way to one
        func selected(_ rel: String) -> (all: Bool, onTheWay: Bool) {
            guard let including else { return (true, false) }
            let parts = rel.split(separator: "/").map(String.init)
            var onTheWay = false
            for p in including {
                let m = Self.selects(p, parts)
                if m.all { return m }
                onTheWay = onTheWay || m.onTheWay
            }
            return (false, onTheWay)
        }
        func visit(_ src: String, _ rel: String, lazy: Bool, all: Bool = false) throws {
            var sb = stat()
            guard lstat(src, &sb) == 0 else { throw Failure("\(src): \(String(cString: strerror(errno)))") }
            let dst = "/" + rel
            var all = all
            if !all && !rel.isEmpty {
                let s = selected(rel)
                if !s.all && !(s.onTheWay && sb.st_mode & S_IFMT == S_IFDIR) { return }
                all = s.all
            } else if rel.isEmpty, including == nil {
                all = true
            }
            let skip = !rel.isEmpty && matches(patterns, rel)
            if skip && (!exceptions || sb.st_mode & S_IFMT != S_IFDIR) { return }
            func check(_ result: Int32) throws {
                if result != 0 { throw Failure("\(dst): \(String(cString: strerror(-result)))") }
            }
            if lazy && !skip { try check(store.mkdir((dst as NSString).deletingLastPathComponent, mode: 0o755)) }
            // its modification time kept, as BuildKit's context transfer keeps it (COPY gives it on);
            // one before 1970 is 1970, as a layer's tar headers carry no earlier time
            let mtime = max(0, Int64(sb.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(sb.st_mtimespec.tv_nsec))
            switch sb.st_mode & S_IFMT {
            case S_IFDIR:
                if !skip { try check(store.mkdir(dst, mode: GuestMetadata.mode(src, sb))) }
                let names = try FileManager.default.contentsOfDirectory(atPath: src).sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
                for name in names {
                    try visit("\(src)/\(name)", rel.isEmpty ? name : "\(rel)/\(name)", lazy: lazy || skip, all: all)
                }
                // (a directory kept only as one a match may be under: gone again if none was)
                if !skip && !all && !rel.isEmpty && store.removeEmpty(dst) { return }
                if !skip { try check(store.dirTime(dst, mtime)) }
            case S_IFLNK:
                let link = try FileManager.default.destinationOfSymbolicLink(atPath: src)
                try check(store.symlink(dst, link, uid: 0, gid: 0, mtime: mtime))
            case S_IFREG:
                let fd = open(src, O_RDONLY | O_CLOEXEC)
                guard fd >= 0 else { throw Failure("\(src): \(String(cString: strerror(errno)))") }
                defer { close(fd) }
                try check(store.file(dst, from: fd, mode: GuestMetadata.mode(src, sb), uid: 0, gid: 0, mtime: mtime))
            default: break
            }
        }
        try visit(root, "", lazy: false)
    }

    // a pattern's components over a path's: the path at (or under) a match, or a directory a match
    // may be under; a component "**" matches any number of them (as fsutil's include patterns)
    static func selects(_ pattern: [String], _ parts: [String]) -> (all: Bool, onTheWay: Bool) {
        func walk(_ p: Int, _ s: Int) -> (all: Bool, onTheWay: Bool) {
            if p == pattern.count { return (true, false) }
            if s == parts.count { return pattern[p...].allSatisfy { $0 == "**" } ? (true, false) : (false, true) }
            if pattern[p] == "**" {
                let here = walk(p + 1, s)
                if here.all { return here }
                let deeper = walk(p, s + 1)
                return (deeper.all, here.onTheWay || deeper.onTheWay)
            }
            guard fnmatch(pattern[p], parts[s], 0) == 0 || pattern[p] == parts[s] else { return (false, false) }
            return walk(p + 1, s + 1)
        }
        return walk(0, 0)
    }

    // fsutil's FollowLinks: the paths, with each symbolic link on the way and what it names (inside
    // the root) followed too, its target's components walked in order as the copy's resolver walks
    // them ("..", and links, as they come); a wildcard component kept as it is (matched when
    // imported), and what follows it walked under each match for the links there. A match, and a
    // link's target, are names, not patterns: walked as they are, kept escaped; under a match a path
    // is added only where a link or ".." takes the walk out of what the wildcard's pattern covers
    static func followPaths(_ root: String, _ paths: [String]) -> [[String]] {
        var out = Set<[String]>()
        let special: Set<Character> = ["*", "?", "[", "\\"]
        func wildcard(_ s: String) -> Bool { s.contains(where: special.contains) }
        func escaped(_ s: String) -> String { wildcard(s) ? String(s.flatMap { special.contains($0) ? ["\\", $0] : [$0] }) : s }
        typealias Part = (name: String, literal: Bool)
        // current: the names walked to; covered: whether the pattern of a wildcard this walk is under
        // covers where it goes
        func follow(_ start: [String], _ path: [Part], depth: Int, covered: Bool) {
            guard depth < 64 else { return }
            var current = start
            var covered = covered
            for (i, part) in path.enumerated() {
                let rest = Array(path.dropFirst(i + 1))
                if part.name.isEmpty || part.name == "." { continue }
                if part.name == ".." {
                    _ = current.popLast()
                    covered = false
                    continue
                }
                if !part.literal && wildcard(part.name) {
                    let dir = ([root] + current).joined(separator: "/")
                    for name in ((try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []) where fnmatch(part.name, name, 0) == 0 {
                        let linked = (try? FileManager.default.destinationOfSymbolicLink(atPath: dir + "/" + name)) != nil
                        if !rest.isEmpty || linked { follow(current, [(name, true)] + rest, depth: depth + 1, covered: true) }
                    }
                    if !covered { out.insert(current.map(escaped) + [part.name] + rest.map { $0.literal ? escaped($0.name) : $0.name }) }
                    return
                }
                current.append(part.name)
                if let link = try? FileManager.default.destinationOfSymbolicLink(atPath: root + "/" + current.joined(separator: "/")) {
                    out.insert(current.map(escaped))
                    let target = link.split(separator: "/").map { Part(String($0), true) }
                    follow(link.hasPrefix("/") ? [] : Array(current.dropLast()), target + rest, depth: depth + 1, covered: false)
                    return
                }
            }
            if !covered { out.insert(current.map(escaped)) }
        }
        for p in paths {
            let parts = cleanPath(p).split(separator: "/").map(String.init)
            if parts.isEmpty { return [[]] }  // (the whole root)
            follow([], parts.map { Part($0, false) }, depth: 0, covered: false)
        }
        return out.sorted { $0.joined(separator: "/") < $1.joined(separator: "/") }
    }

    static func httpFileName(_ url: URL, override: String?) throws -> String {
        let name = override ?? (url.path.isEmpty || url.path == "/" ? "download" : url.lastPathComponent)
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.utf8.contains(0) else {
            throw Failure("LLB: invalid HTTP file attributes")
        }
        return name
    }

    // ADD <url>: fetched (https, or http) into the build's directory, once a build; its digest checked
    // against --checksum and keyed on
    func download(_ url: String, checksum: String?) throws -> (path: String, digest: String) {
        if let c = checksum, !(c.hasPrefix("sha256:") && Store.validDigest(c)) { throw Failure("ADD --checksum=\(c): sha256:<64 hex digits>") }
        var got = downloads[url]
        if got == nil {
            let path = scratch("d")
            got = try Self.fetchHTTP(url, to: path) { warn("dockless: fetching HTTP source") }
            downloads[url] = got
        }
        if let c = checksum, c != got!.digest { throw Failure("ADD: checksum mismatch (got \(got!.digest))") }
        return got!
    }

    static func fetchHTTP(_ url: String, to path: String, warning: () -> Void = {}) throws -> (path: String, digest: String) {
        var g: Registry.Get? = nil
        for attempt in 0..<3 {  // a dropped connection or a server error: once more
            if attempt > 0 { sleep(UInt32(attempt * 2)) }
            let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw Failure("\(path): \(String(cString: strerror(errno)))") }
            let fh = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            g = Registry.Get(.file(fh))
            g!.plainHTTP = true
            warning()
            let st = g!.run(url, authorization: nil, accept: nil)
            try? fh.close()
            if st != 0 && st < 500 && st != 429 { break }
        }
        guard let g, (200..<300).contains(g.status) else { throw Failure("ADD: download failed (HTTP \(g?.status ?? 0))") }
        if let lm = g.lastModified {  // the file's time, as Docker sets it
            let f = DateFormatter()
            f.locale = Locale(identifier: "en_US_POSIX")
            f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
            if let d = f.date(from: lm) {
                var tv = [timeval(tv_sec: Int(d.timeIntervalSince1970), tv_usec: 0), timeval(tv_sec: Int(d.timeIntervalSince1970), tv_usec: 0)]
                utimes(path, &tv)
            }
        }
        return (path, "sha256:" + Store.hex(g.hasher.finalize()))
    }

    // Copy directly between name stores, preserving Linux filenames and links.
    func copyLayer(
        _ st: Stage, store: Layers.Stage, chain slw: String, path: String, isDir: Bool, to t: String,
        owner: (uid: Int, gid: Int)?, filter: Layers.CopyFilter? = nil
    ) throws {
        // Let the archive create a new directory with its own mode.
        let merge = isDir && (st.chain != nil || store.mode(t) != 0)
        let into = merge ? t : (t as NSString).deletingLastPathComponent
        if merge {
            let r = store.mkdir(t, mode: 0o755)
            if r != 0 { throw Failure("\(t): \(String(cString: strerror(-r)))") }
        }
        let tar = scratch("x")
        defer { unlink(tar) }
        let fd = open(tar, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw Failure("\(tar): \(String(cString: strerror(errno)))") }
        let top = merge ? "." : (t as NSString).lastPathComponent
        let ok = Layers.copyTar(slw, path, top: top, to: fd, firstLayer: st.chain == nil, filter: filter)
        close(fd)
        guard ok else { throw Failure("\(path): could not be read from its stage") }
        do {
            try Layers.put(
                lower: st.lower, upper: st.root, into, tar: tar, owner: owner,
                keepDirModes: st.chain == nil)
        } catch { throw Failure("COPY \(path): \(error)") }
    }
}
