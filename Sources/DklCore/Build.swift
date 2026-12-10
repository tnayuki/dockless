// dockless build: a Dockerfile into an image.
//
// Each stage works on a root filesystem under ~/.dockless/b/<build>/<stage>. FROM clones the base
// image's root; RUN runs in it through dockless itself; COPY and ADD copy from the context or another
// stage. After every step the root is cloned (APFS clonefile, so only what changed takes space)
// into a cache entry keyed by the previous key and the step, the files' contents included for
// COPY and ADD: an unchanged step is a clone of its cache entry.
//
// Supported: FROM [--platform=linux/arm64] image [AS name], ARG, ENV, WORKDIR, USER, RUN (shell and
// exec form, heredocs, --mount=type=bind|cache|tmpfs|secret, --network), COPY/ADD [--from=stage]
// [--chown=u:g] [--chmod=mode] [--parents] [--exclude=pattern] [--link] (heredocs; ADD unpacks local
// tar archives and fetches URLs, --checksum), ENTRYPOINT, CMD, SHELL, EXPOSE, LABEL, VOLUME,
// STOPSIGNAL, HEALTHCHECK, ONBUILD. Not: RUN --mount=type=ssh, ADD from git. The syntax's own
// parts (heredocs, flags, mounts, patterns) are in BuildSyntax.swift.
import CryptoKit
import Darwin
import Foundation

public enum Build {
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
        var name = ""
        var root = ""
        var env = Vars(), args = Vars()
        var workdir = "", user = ""
        var entry: [String]?, cmd: [String]?, shell: [String]?
        var exposed: [String] = []  // "80/tcp"
        var labels: [(String, String)] = []
        var volumes: [String] = []
        var healthcheck: [String: Any]?  // as the config has it: Test, Interval, ...
        var stopSignal = ""
        var onbuild: [String] = []  // this image's triggers
        var triggers: [String] = []  // the base's, run right after FROM and not passed on
        var key = ""  // cache key of the last step
        var snap = ""  // cache key of the last step that made the root (FROM, RUN, COPY, ADD): its snapshot
        // root holds only what the stage changed since its last layer, over lower (its chain; nil: nothing below)
        var lower: String?
        var diffs: [String] = []  // its layers' diff IDs, the base's first
    }

    // ARGs every build has: the platform (dockless builds linux/arm64 only), and the proxies, which a
    // stage sees without declaring them
    static let platformArgs = [
        ("TARGETPLATFORM", "linux/arm64"), ("TARGETOS", "linux"), ("TARGETARCH", "arm64"), ("TARGETVARIANT", ""),
        ("BUILDPLATFORM", "linux/arm64"), ("BUILDOS", "linux"), ("BUILDARCH", "arm64"), ("BUILDVARIANT", ""),
    ]
    static let proxyArgs = ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "FTP_PROXY", "ftp_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"]
    static func platformOK(_ p: String) -> Bool { ["linux/arm64", "linux/arm64/v8", "linux/aarch64"].contains(p.lowercased()) }

    final class Builder {
        var stages: [Stage] = []
        var buildArgs = Vars()  // --build-arg
        var globalArgs = Vars()  // ARG before the first FROM, --build-arg winning
        var ignore: [Pattern] = [], ignoreHasExceptions = false
        var secrets: [String: Secret] = [:]
        var downloads: [String: (path: String, digest: String)] = [:]  // ADD's URLs, fetched once a build
        var ctx = ""
        var dir = ""
        var serial = 0  // names for the build's scratch files
        let selfExe = Run.selfPath

        // ---- helpers
        static func keyNext(_ key: inout String, _ step: String) {  // key = sha256(key + "\n" + step)
            key = Store.sha256(Data((key + "\n" + step).utf8))
        }

        // $VAR and ${VAR} (with ${VAR:-default}) from the stage's ENV, then ARG
        static func expand(_ st: Stage, _ s: String) -> String {
            var out = ""
            let c = Array(s)
            var i = 0
            while i < c.count {
                if c[i] == "\\" && i + 1 < c.count && c[i + 1] == "$" {
                    out.append("$")
                    i += 2
                    continue
                }
                if c[i] != "$" {
                    out.append(c[i])
                    i += 1
                    continue
                }
                var name = ""
                var def: String? = nil
                if i + 1 < c.count && c[i + 1] == "{" {
                    guard let e = c[(i + 2)...].firstIndex(of: "}") else {
                        out.append(c[i])
                        i += 1
                        continue
                    }
                    var inner = String(c[(i + 2)..<e])
                    if let r = inner.range(of: ":-") {
                        def = String(inner[r.upperBound...])
                        inner = String(inner[..<r.lowerBound])
                    }
                    name = inner
                    i = e + 1
                } else {
                    var j = i + 1
                    while j < c.count && (c[j].isASCII && (c[j].isLetter || c[j].isNumber) || c[j] == "_") { j += 1 }
                    if j == i + 1 {
                        out.append(c[i])
                        i += 1
                        continue
                    }
                    name = String(c[(i + 1)..<j])
                    i = j
                }
                var v = st.env[name] ?? st.args[name]
                if v == nil || v!.isEmpty, let def { v = def }
                out += v ?? ""
            }
            return out
        }

        // exec form ["a", "b"]; nil when the text is not a JSON array of strings
        static func execForm(_ text: String) -> [String]? {
            let t = text.drop(while: { $0 == " " })
            guard t.hasPrefix("["), let a = try? JSONSerialization.jsonObject(with: Data(t.utf8)) as? [Any] else { return nil }
            let w = a.compactMap { $0 as? String }
            return w.isEmpty ? nil : w
        }

        static func shellForm(_ st: Stage, _ text: String) -> [String] { (st.shell ?? ["/bin/sh", "-c"]) + [text] }

        // whitespace-separated, honouring quotes
        static func words(_ s: String) -> [String] {
            var out: [String] = []
            let c = Array(s)
            var i = 0
            while i < c.count {
                while i < c.count && (c[i] == " " || c[i] == "\t") { i += 1 }
                if i >= c.count { break }
                var w = ""
                var q: Character? = nil
                while i < c.count && (q != nil || (c[i] != " " && c[i] != "\t")) {
                    if q == nil && (c[i] == "\"" || c[i] == "'") {
                        q = c[i]
                        i += 1
                        continue
                    }
                    if let qq = q, c[i] == qq {
                        q = nil
                        i += 1
                        continue
                    }
                    if c[i] == "\\" && i + 1 < c.count && q != "'" { i += 1 }
                    w.append(c[i])
                    i += 1
                }
                out.append(w)
            }
            return out
        }

        // an empty tree (the source an image with no layers gives)
        static func emptyRoot(in dir: String) -> String {
            Store.mkdirs("\(dir)/empty")
            return "\(dir)/empty"
        }
        // a chain's tree as a directory (a COPY --from's source), written out once per build
        static func chainRoot(_ lw: String, in dir: String) throws -> String {
            let out = "\(dir)/chain-\((lw as NSString).lastPathComponent.prefix(16))"
            if Store.exists("\(out)/.done") { return "\(out)/root" }
            Store.rmrf(out)
            Store.mkdirs("\(out)/root")
            guard Layers.export(lower: lw, upper: nil, "/", to: "\(out)/root") else { throw Failure("\(lw): could not be written out") }
            FileManager.default.createFile(atPath: "\(out)/.done", contents: nil)
            return "\(out)/root"
        }
        // a step's result, by its key: the stage's chain and diff IDs (lines: the chain's ID or "-", then the diff IDs)
        static func cachePath(_ key: String) -> String { "\(Store.home)/b/lcache/\(key)" }
        static func cacheHit(_ st: inout Stage) -> Bool {
            do {
                let l = ((try? String(contentsOfFile: cachePath(st.key), encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
                guard let top = l.first else { return false }
                let lower = top == "-" ? nil : "\(Store.home)/chains/\(top)"
                let diffs = Array(l.dropFirst())
                // (its chain and layers still here, pinned while the lock says no sweep runs: a prune may have taken them)
                let here = Store.withLayersLock(exclusive: false) { () -> Bool in
                    guard lower.map(Layers.chainOK) ?? true, diffs.allSatisfy({ Store.exists("\(Store.home)/layers/\($0.dropFirst(7))") }) else { return false }
                    Store.pin("build", lower.map { [$0] } ?? [], layers: diffs)
                    return true
                }
                guard here else { return false }
                resetRoot(st.root)
                st.lower = lower
                st.diffs = diffs
                st.snap = st.key
                return true
            }
        }
        // a new snapshot for the key: the image times kept for the old one go with it
        static func cacheStore(_ st: inout Stage) throws {
            Store.rmrf(createdDir(st.key))
            try commit(&st)
            Store.mkdirs("\(Store.home)/b/lcache")
            let top = st.lower.map { ($0 as NSString).lastPathComponent } ?? "-"
            try ([top] + st.diffs).joined(separator: "\n").appending("\n").write(toFile: cachePath(st.key), atomically: true, encoding: .utf8)
            st.snap = st.key
        }
        static func resetRoot(_ root: String) {
            Store.rmrf(root)
            Store.mkdirs(root)
            chmod(root, 0o755)
            Store.dropPathCache(root: root)
        }
        // what a stage changed (its root) made a layer on its chain, the root then empty
        static func commit(_ st: inout Stage) throws {
            guard !((try? FileManager.default.contentsOfDirectory(atPath: st.root)) ?? []).isEmpty else { return }
            let chains = "\(Store.home)/chains"
            Store.mkdirs(chains)
            Store.mkdirs("\(Store.home)/layers")
            // (made and pinned in one hold of the lock: a sweep never sees the chain unpinned)
            let w = try Store.withLayersLock(exclusive: false) { () throws -> (diff: String, chain: String) in
                let w = try Layers.commit(parent: st.lower, upper: st.root, chains: chains)
                Store.pin("build", [w.chain], layers: [w.diff])  // (until the build is done)
                return w
            }
            st.diffs.append("sha256:\(w.diff)")
            st.lower = "\(chains)/\(w.chain)"
            resetRoot(st.root)
        }
        // a directory of a stage made in its root, the image's on the way copied up; its host path
        static func layerDir(_ st: Stage, _ guest: String) -> String? {
            guard let lw = st.lower else {
                let h = st.root + (guest == "/" ? "" : guest)
                mkdirs(h)
                return h
            }
            return Layers.up(lower: lw, upper: st.root, guest.isEmpty ? "/" : guest, mkdirs: true)
        }
        static func createdDir(_ snap: String) -> String { "\(Store.home)/b/created/\(snap)" }

        static func passwdIDs(_ root: String, _ name: String, lower: String? = nil) -> (Int, Int)? {
            for line in Run.rootFile(root, lower: lower, "/etc/passwd").split(separator: "\n") {
                let f = line.split(separator: ":", omittingEmptySubsequences: false)
                if f.count > 3 && f[0] == name { return (Int(f[2]) ?? 0, Int(f[3]) ?? 0) }
            }
            return nil
        }
        static func groupID(_ root: String, _ name: String, lower: String? = nil) -> Int? {
            for line in Run.rootFile(root, lower: lower, "/etc/group").split(separator: "\n") {
                let f = line.split(separator: ":", omittingEmptySubsequences: false)
                if f.count > 2 && f[0] == name { return Int(f[2]) ?? 0 }
            }
            return nil
        }

        // directories a step makes in a stage's root: 0755, as Docker makes them (Store.mkdirs makes private ones)
        static func mkdirs(_ path: String) {
            var p = ""
            for c in path.split(separator: "/", omittingEmptySubsequences: false).dropFirst() {
                p += "/" + c
                if mkdir(p, 0o755) == 0 { chmod(p, 0o755) }  // (past the umask)
            }
        }

        func scratch(_ prefix: String) -> String {
            serial += 1
            return "\(dir)/\(prefix)\(serial)"
        }

        // a --from: an earlier stage (by name or number) or an image; its root, and what to key a step on
        func sourceRoot(_ from: String?) throws -> (root: String, key: String) {
            guard let from else { return (ctx, "") }
            if let s = stages.firstIndex(where: { $0.name == from.lowercased() }) ?? Int(from).flatMap({ $0 >= 0 && $0 < stages.count ? $0 : nil }) {
                try Builder.commit(&stages[s])  // (its tree written out from its chain)
                if let lw = stages[s].lower { return (try Builder.chainRoot(lw, in: dir), stages[s].key) }
                return (stages[s].root, stages[s].key)  // (nothing in it: an empty scratch stage)
            }
            let idir = try Registry.image(from, arch: "arm64")  // (builds are arm64 ones)
            guard let lw = Store.lower(ofImage: idir) else { return (Builder.emptyRoot(in: dir), (idir as NSString).lastPathComponent) }
            return (try Builder.chainRoot(lw, in: dir), (idir as NSString).lastPathComponent)
        }
        // a path inside such a root, refusing ".." and links on the way and at the end (a stage's link must
        // not mount or copy the Mac's files)
        static func inside(_ root: String, _ path: String) throws -> String {
            let rel = String(cleanPath(path).dropFirst())
            guard let p = Store.beneath(root, rel) else { throw Failure("\(path): leaves its root") }
            var sb = stat()
            if !rel.isEmpty && lstat(p, &sb) == 0 && (sb.st_mode & S_IFMT) == S_IFLNK { throw Failure("\(path): is a symbolic link") }
            return p
        }

        // ---- RUN: dockless run [--ids ...] [-v HOST:GUEST[:ro]]... ROOT ARGV... in the stage's working directory
        func run(_ st: Stage, _ argv: [String], volumes: [String] = [], env extra: [String] = []) throws {
            var a = ["run", "--path-cache", "1"]  // a stage's root is dockless's own
            var gid = 0
            if !st.user.isEmpty {  // its ids as a container's (Run.lookupUser: a uid's passwd group, a group's name)
                let u = try Run.lookupUser(st.root, st.user, lower: st.lower)
                gid = u.gid
                a += ["--ids", "\(u.uid):\(u.uid):\(u.uid):\(gid):\(gid):\(gid)"]
            }
            // its supplementary groups and its capabilities, as a container's (Run.userGroups, Docker's default)
            a += ["--caps", String(Run.capDefault, radix: 16)]
            a += ["--groups", try Run.userGroups(st.root, st.user.isEmpty ? "root" : st.user, gid: gid, lower: st.lower).map(String.init).joined(separator: ",")]
            for v in volumes { a += ["-v", v] }
            var env: [String] = []
            for k in st.args.keys where st.env[k] == nil { env.append("\(k)=\(st.args[k]!)") }  // ARG values are visible to RUN
            for k in st.env.keys { env.append("\(k)=\(st.env[k]!)") }
            env += extra
            if let lw = st.lower { a += ["--lower", lw] }  // its root over its chain
            a.append(st.root)
            a += argv
            guard let wd = Builder.layerDir(st, st.workdir.isEmpty ? "/" : st.workdir) else { throw Failure("WORKDIR \(st.workdir) is not a plain directory") }
            // what the step asked for that dockless lacks: said after it, the layer it made perhaps not Docker's
            let lacks = NSTemporaryDirectory() + "dockless-run-\(UUID().uuidString).unsupported"
            defer { unlink(lacks) }
            a.insert(contentsOf: ["--unsupported", lacks], at: 1)
            let r = try Run.spawnSelf(a, env: env, in: wd)
            let es = Unsupported.read(lacks)
            if !es.isEmpty { warn("dockless build:   unsupported here: \(Unsupported.summary(es))") }
            Unsupported.archive(lacks, image: "(build)", container: "RUN")  // (serve --unsupported-log's)
            if r != 0 { throw Failure("RUN failed (exit \(r))") }
        }

        // what a RUN with heredocs runs (BuildKit's rule): RUN <<EOF alone is the body as a script, through
        // the shell or, with a #!, as a file of its own (mounted at /dev/pipes); otherwise the shell gets the
        // line and the bodies back together and reads the heredocs itself (RUN python3 <<EOF, cat <<A >a)
        static func runArgv(_ st: Stage, _ cmd: String, _ docs: [Heredoc]) throws -> (argv: [String], script: Heredoc?) {
            if docs.isEmpty { return (execForm(cmd) ?? shellForm(st, cmd), nil) }
            if execForm(cmd) != nil { throw Failure("RUN: heredocs need the shell form") }
            let t = cmd.trimmingCharacters(in: .whitespaces)
            if docs.count == 1, rawWords(t).count == 1, heredocWord(t) != nil {
                if docs[0].body.hasPrefix("#!") { return (["/dev/pipes/\(docs[0].name)"], docs[0]) }
                return (shellForm(st, docs[0].content), nil)
            }
            var full = cmd
            for d in docs { full += "\n" + d.body + d.name }
            return (shellForm(st, full), nil)
        }

        // what a mount adds to the step's key: its spec, and for a bind the contents it shows (the context's
        // files, or the stage's key); a cache's contents and a secret's value never
        func mountKey(_ m: Mount) throws -> String {
            var k = "\(m.type)|\(m.target)|\(m.source)|\(m.from ?? "")|\(m.id)|\(m.sharing)|\(m.readonly)|\(m.mode.map { String($0, radix: 8) } ?? "")"
            k += "|\(m.uid.map(String.init) ?? "")|\(m.gid.map(String.init) ?? "")|\(m.required)|\(m.env ?? "")|\(m.targetGiven)"
            if m.type == "bind" {
                let (root, key) = try sourceRoot(m.from)
                if m.from == nil {
                    var h = SHA256()
                    let rel = String(Builder.cleanPath(m.source).dropFirst())
                    try copyTree(try Builder.inside(root, m.source), "", rel: rel, xrel: "", CopyOpts(fromContext: true), Stage(), &h, dry: true)
                    k += "|" + Store.hex(h.finalize())
                } else {
                    k += "|" + key
                }
            }
            return k
        }

        // the -v options and environment a RUN's mounts become, and what to undo after it
        func prepareMounts(_ st: Stage, _ mounts: [Mount], script: Heredoc?) throws -> (volumes: [String], env: [String], undo: [() -> Void]) {
            var vols: [String] = []
            var env: [String] = []
            var undo: [() -> Void] = []
            var ok = false
            defer { if !ok { undo.reversed().forEach { $0() } } }
            for m in mounts {
                guard !m.target.contains(":") else { throw Failure("--mount target=\(m.target): no colons") }
                if let o = mounts.first(where: { $0.target != m.target && m.target.hasPrefix($0.target + "/") }) {
                    throw Failure("--mount target=\(m.target) is inside another mount (\(o.target)): not supported")
                }
                switch m.type {
                case "bind":
                    let (root, _) = try sourceRoot(m.from)
                    let src = try Builder.inside(root, m.source)
                    guard Store.exists(src) else { throw Failure("--mount source=\(m.source): not found") }
                    if !m.readonly || (m.from == nil && !ignore.isEmpty) {
                        // writable (writes are discarded) or the context without what .dockerignore leaves out: a clone
                        let c = scratch("m")
                        if clonefile(src, c, UInt32(CLONE_NOOWNERCOPY)) != 0 && Store.run("/bin/cp", ["-R", "-p", src, c], quiet: true) != 0 {
                            throw Failure("--mount source=\(m.source): cannot copy")
                        }
                        undo.append { Store.rmrf(c) }
                        if m.from == nil { prune(c, rel: String(Builder.cleanPath(m.source).dropFirst())) }
                        vols.append("\(c):\(m.target)\(m.readonly ? ":ro" : "")")
                    } else {
                        vols.append("\(src):\(m.target):ro")
                    }
                case "cache":
                    // ~/.dockless/b/mounts/<sha256 of id>, kept from build to build; locked: one RUN at a time;
                    // private: a fresh directory when another has it
                    Store.mkdirs("\(Store.home)/b/mounts")
                    var host = "\(Store.home)/b/mounts/\(Store.sha256(Data(m.id.utf8)))"
                    if m.sharing != "shared" {
                        let fd = open(host + ".lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
                        if fd >= 0 && flock(fd, m.sharing == "locked" ? LOCK_EX : LOCK_EX | LOCK_NB) == 0 {
                            undo.append { close(fd) }
                        } else {
                            if fd >= 0 { close(fd) }
                            guard m.sharing == "private" else { throw Failure("--mount id=\(m.id): cannot lock") }
                            let tmp = scratch("c")
                            host = tmp
                            undo.append { Store.rmrf(tmp) }
                        }
                    }
                    if mkdir(host, 0o755) == 0 {
                        let mode = m.mode ?? 0o755
                        chmod(host, (mode & ~0o6000) | 0o700)
                        if mode & 0o700 != 0o700 || mode & 0o6000 != 0 {
                            let v = String(mode, radix: 8)
                            setxattr(host, "dev.tnayuki.dockless.mode", v, v.utf8.count, 0, XATTR_NOFOLLOW)
                        }
                        if (m.uid ?? 0) != 0 || (m.gid ?? 0) != 0 {
                            let v = "\(m.uid ?? 0):\(m.gid ?? 0)"
                            setxattr(host, "dev.tnayuki.dockless.owner", v, v.utf8.count, 0, XATTR_NOFOLLOW)
                        }
                        if let from = m.from {  // a new cache starts as a copy of from's source
                            let src = try Builder.inside(try sourceRoot(from).root, m.source)
                            if Store.isDir(src) { Store.run("/bin/cp", ["-c", "-R", "-p", "\(src)/.", "\(host)/"], quiet: true) }
                        }
                    }
                    vols.append("\(host):\(m.target)\(m.readonly ? ":ro" : "")")
                case "tmpfs":
                    let t = scratch("t")
                    mkdir(t, 0o755)
                    undo.append { Store.rmrf(t) }
                    vols.append("\(t):\(m.target)")
                case "secret":
                    // a private copy (mode 0600 on the Mac, the mount's mode for the guest) mounted read-only and
                    // removed after the step, or a variable for the step only: never in the root or the cache
                    guard let s = secrets[m.id] else {
                        if m.required { throw Failure("secret \(m.id) is required: dockless build --secret id=\(m.id),src=PATH") }
                        continue
                    }
                    var value: Data
                    switch s {
                    case .file(let p):
                        guard let d = FileManager.default.contents(atPath: p) else { throw Failure("secret \(m.id): cannot read \(p)") }
                        value = d
                    case .value(let v): value = Data(v.utf8)
                    }
                    if let e = m.env { env.append("\(e)=\(String(decoding: value, as: UTF8.self))") }
                    if m.env != nil && !m.targetGiven { continue }
                    mkdir("\(dir)/s", 0o700)
                    serial += 1
                    let f = "\(dir)/s/\(serial)"
                    let fd = open(f, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
                    guard fd >= 0 else { throw Failure("secret \(m.id): \(String(cString: strerror(errno)))") }
                    undo.append { unlink(f) }
                    let n = value.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
                    close(fd)
                    value.resetBytes(in: 0..<value.count)
                    guard n == value.count else { throw Failure("secret \(m.id): write failed") }
                    let mode = String(m.mode ?? 0o400, radix: 8)
                    setxattr(f, "dev.tnayuki.dockless.mode", mode, mode.utf8.count, 0, XATTR_NOFOLLOW)
                    if (m.uid ?? 0) != 0 || (m.gid ?? 0) != 0 {
                        let v = "\(m.uid ?? 0):\(m.gid ?? 0)"
                        setxattr(f, "dev.tnayuki.dockless.owner", v, v.utf8.count, 0, XATTR_NOFOLLOW)
                    }
                    vols.append("\(f):\(m.target):ro")
                default: throw Failure("--mount type=\(m.type) is not supported")
                }
            }
            if let script {  // RUN <<EOF with a #!: the body as a program
                let d = scratch("p")
                mkdir(d, 0o755)
                undo.append { Store.rmrf(d) }
                try script.content.write(toFile: "\(d)/\(script.name)", atomically: false, encoding: .utf8)
                chmod("\(d)/\(script.name)", 0o755)
                vols.append("\(d):/dev/pipes:ro")
            }
            guard vols.count <= 32 else { throw Failure("RUN: more than 32 mounts") }
            ok = true
            return (vols, env, undo)
        }

        // the places dockless makes in the root for mounts that land where nothing is (deepest first), so that
        // those still empty after the step can go: the layer keeps no mount points, as BuildKit's
        static func stubs(_ root: String, _ guest: String, lower: String? = nil) -> [String] {
            var out: [String] = []
            var cur = root
            var g = ""
            var missing = false
            for c in guest.split(separator: "/") {
                cur += "/" + c
                g += "/" + c
                var sb = stat()
                if missing || (lstat(cur, &sb) != 0 && !(lower.map { Layers.has(lower: $0, g) } ?? false)) {
                    missing = true
                    out.append(cur)
                }
            }
            return out.reversed()
        }
        static func removeStubs(_ paths: [String]) -> Bool {
            var removed = false
            for p in paths.sorted(by: { $0.count > $1.count }) {
                var sb = stat()
                guard lstat(p, &sb) == 0 else { continue }
                if (sb.st_mode & S_IFMT) == S_IFDIR {
                    if rmdir(p) == 0 { removed = true }
                } else if (sb.st_mode & S_IFMT) == S_IFREG && sb.st_size == 0 && unlink(p) == 0 {
                    removed = true
                }
            }
            return removed
        }

        // ---- COPY and ADD
        func loadIgnore(_ path: String) {
            for line in ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(whereSeparator: { $0 == "\n" || $0 == "\r\n" }) {
                let s = line.trimmingCharacters(in: CharacterSet(charactersIn: "\r")).trimmingCharacters(in: .whitespaces)
                if s.isEmpty || s.hasPrefix("#") { continue }
                if ignore.count < 4096, let p = Builder.pattern(s) { ignore.append(p) }
            }
            ignoreHasExceptions = ignore.contains { $0.negate }
        }
        func ignored(_ rel: String) -> Bool { Builder.matches(ignore, rel) }

        // what .dockerignore leaves out, taken from a clone of the context (rel: the clone's place in it)
        func prune(_ path: String, rel: String) {
            for n in (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? [] {
                let r = rel.isEmpty ? n : "\(rel)/\(n)"
                let p = "\(path)/\(n)"
                let isDir = Store.isDir(p) && !((try? FileManager.default.destinationOfSymbolicLink(atPath: p)) != nil)
                if ignored(r) && !(isDir && ignoreHasExceptions) {
                    Store.rmrf(p)
                } else if isDir {
                    prune(p, rel: r)
                }
            }
        }

        func setOwner(_ path: String, _ spec: String?, _ st: Stage) {
            guard let spec, !spec.isEmpty else { return }
            let parts = spec.split(separator: ":", maxSplits: 1).map(String.init)
            var uid = Int(parts[0]) ?? 0
            var gid = parts.count > 1 ? Int(parts[1]) ?? 0 : uid
            if Int(parts[0]) == nil, let ids = Builder.passwdIDs(st.root, parts[0], lower: st.lower) {  // names from the stage's passwd and group
                uid = ids.0
                if parts.count == 1 { gid = ids.1 }
            }
            if parts.count > 1, Int(parts[1]) == nil, let g = Builder.groupID(st.root, parts[1], lower: st.lower) { gid = g }
            if uid != 0 || gid != 0 {
                let v = "\(uid):\(gid)"
                setxattr(path, "dev.tnayuki.dockless.owner", v, v.utf8.count, 0, XATTR_NOFOLLOW)
            } else {
                removexattr(path, "dev.tnayuki.dockless.owner", XATTR_NOFOLLOW)
            }
        }
        func setMode(_ path: String, _ m: mode_t) {
            chmod(path, (m & ~0o6000) | 0o600)  // set-ID bits for the guest only (CDockless's sys/identity.c, host_mode)
            if (m & 0o600) != 0o600 || (m & 0o6000) != 0 {  // (setuid and setgid: a clone clears them)
                let v = String(m, radix: 8)
                setxattr(path, "dev.tnayuki.dockless.mode", v, v.utf8.count, 0, XATTR_NOFOLLOW)
            } else {
                removexattr(path, "dev.tnayuki.dockless.mode", XATTR_NOFOLLOW)
            }
        }

        struct CopyOpts {
            var fromContext = false
            var chown: String?, chmod: String?
            var exclude: [Pattern] = []
        }

        // src (a file or directory on the host) to dst, recording owner and mode; hashed into h. With dry
        // set, only hashed. rel: the path in the context (for .dockerignore); xrel: in what is copied (for
        // --exclude). An excluded directory is still walked when an exception may bring back what it holds,
        // made only when something is (lazy).
        func copyTree(
            _ src: String, _ dst: String, rel: String, xrel: String, _ o: CopyOpts, _ st: Stage, _ h: inout SHA256, dry: Bool, lazy: Bool = false
        ) throws {
            var sb = stat()
            guard lstat(src, &sb) == 0 else { throw Failure("\(src): \(String(cString: strerror(errno)))") }
            let isDir = (sb.st_mode & S_IFMT) == S_IFDIR
            let byIgnore = o.fromContext && !rel.isEmpty && ignored(rel)
            let byExclude = !xrel.isEmpty && Builder.matches(o.exclude, xrel)
            let skip = byIgnore || byExclude
            if skip && !(isDir && (!byIgnore || ignoreHasExceptions) && (!byExclude || o.exclude.contains { $0.negate })) { return }
            if !skip {
                h.update(data: Data(rel.utf8) + [0])
                h.update(data: Data("mode=\(Builder.recordedMode(src) ?? "-")".utf8) + [0])  // a mode only the guest has, in every entry's key
            }
            if !dry && lazy && !skip { Builder.mkdirs((dst as NSString).deletingLastPathComponent) }
            switch sb.st_mode & S_IFMT {
            case S_IFDIR:
                if !dry && !skip {
                    let m = Builder.guestMode(src, sb)
                    if mkdir(dst, (m & ~0o6000) | 0o700) == 0 {  // one made here (one already there keeps its mode)
                        chmod(dst, (m & ~0o6000) | 0o700)  // (past the umask)
                        if m & 0o700 != 0o700 || m & 0o6000 != 0 {
                            let v = String(m, radix: 8)
                            setxattr(dst, "dev.tnayuki.dockless.mode", v, v.utf8.count, 0, XATTR_NOFOLLOW)
                        }
                    }
                    setOwner(dst, o.chown, st)
                }
                let names = try FileManager.default.contentsOfDirectory(atPath: src).sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
                for n in names {
                    try copyTree(
                        "\(src)/\(n)", "\(dst)/\(n)", rel: rel.isEmpty ? n : "\(rel)/\(n)", xrel: xrel.isEmpty ? n : "\(xrel)/\(n)", o, st, &h, dry: dry,
                        lazy: lazy || skip)
                }
            case S_IFLNK:
                let t = try FileManager.default.destinationOfSymbolicLink(atPath: src)
                h.update(data: Data(t.utf8))
                if !dry {
                    unlink(dst)
                    if symlink(t, dst) != 0 { throw Failure("\(dst): \(String(cString: strerror(errno)))") }
                    setOwner(dst, o.chown, st)
                }
            case S_IFREG:
                let fd = open(src, O_RDONLY)
                guard fd >= 0 else { throw Failure("\(src): \(String(cString: strerror(errno)))") }
                defer { close(fd) }
                var out: Int32 = -1
                if !dry {
                    unlink(dst)
                    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
                    guard out >= 0 else { throw Failure("\(dst): \(String(cString: strerror(errno)))") }
                }
                defer { if out >= 0 { close(out) } }
                var buf = [UInt8](repeating: 0, count: 65536)
                while true {
                    let n = read(fd, &buf, buf.count)
                    if n <= 0 { break }
                    h.update(data: buf[0..<n])
                    if out >= 0 && write(out, buf, n) != n { throw Failure("\(dst): write failed") }
                }
                if !dry {
                    setMode(dst, o.chmod.flatMap { mode_t($0, radix: 8) } ?? Builder.guestMode(src, sb))
                    setOwner(dst, o.chown, st)
                }
            default: return
            }
        }

        // the mode a stage's file has for the guest: the recorded one (set-ID bits, modes the Mac user
        // cannot work with), else the Mac's
        static func guestMode(_ p: String, _ sb: stat) -> mode_t {
            recordedMode(p).flatMap { mode_t($0, radix: 8) }.map { $0 & 0o7777 } ?? sb.st_mode & 0o7777
        }
        static func recordedMode(_ p: String) -> String? {
            var b = [CChar](repeating: 0, count: 16)
            let n = getxattr(p, "dev.tnayuki.dockless.mode", &b, b.count - 1, 0, XATTR_NOFOLLOW)
            return n > 0 ? String(decoding: b.prefix(n).map { UInt8(bitPattern: $0) }, as: UTF8.self) : nil
        }

        static func isArchive(_ p: String) -> Bool { [".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar.zst"].contains { p.hasSuffix($0) && p.count > $0.count } }

        // ADD <url>: fetched (https, or http) into the build's directory, once a build; its digest checked
        // against --checksum and keyed on
        func download(_ url: String, checksum: String?) throws -> (path: String, digest: String) {
            if let c = checksum, !(c.hasPrefix("sha256:") && Store.validDigest(c)) { throw Failure("ADD --checksum=\(c): sha256:<64 hex digits>") }
            var got = downloads[url]
            if got == nil {
                let path = scratch("d")
                var g: Registry.Get? = nil
                for attempt in 0..<3 {  // a dropped connection or a server error: once more
                    if attempt > 0 { sleep(UInt32(attempt * 2)) }
                    let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0o600)
                    guard fd >= 0 else { throw Failure("\(path): \(String(cString: strerror(errno)))") }
                    let fh = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                    g = Registry.Get(.file(fh))
                    g!.plainHTTP = true
                    warn("dockless build:   fetching \(url)")
                    let st = g!.run(url, token: nil, accept: nil)
                    try? fh.close()
                    if st != 0 && st < 500 && st != 429 { break }
                }
                guard let g, (200..<300).contains(g.status) else { throw Failure("ADD \(url): download failed (HTTP \(g?.status ?? 0))") }
                if let lm = g.lastModified {  // the file's time, as Docker sets it
                    let f = DateFormatter()
                    f.locale = Locale(identifier: "en_US_POSIX")
                    f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
                    if let d = f.date(from: lm) {
                        var tv = [timeval(tv_sec: Int(d.timeIntervalSince1970), tv_usec: 0), timeval(tv_sec: Int(d.timeIntervalSince1970), tv_usec: 0)]
                        utimes(path, &tv)
                    }
                }
                got = (path, "sha256:" + Store.hex(g.hasher.finalize()))
                downloads[url] = got
            }
            if let c = checksum, c != got!.digest { throw Failure("ADD \(url): checksum mismatch (got \(got!.digest))") }
            return got!
        }

        // COPY/ADD [opts] src... dest; sources <<NAME are the instruction's heredocs, in order
        func copy(_ st: Stage, _ w: [String], add: Bool, dry: Bool, docs: [Heredoc] = [], _ h: inout SHA256) throws {
            var from: String?
            var o = CopyOpts()
            var parents = false
            var checksum: String?
            var i = 0
            while i < w.count && w[i].hasPrefix("--") {
                let kv = w[i].dropFirst(2).split(separator: "=", maxSplits: 1).map(String.init)
                let v = kv.count > 1 ? kv[1] : ""
                switch kv[0] {
                case "from": from = v
                case "chown": o.chown = v
                case "chmod":
                    guard mode_t(v, radix: 8) != nil else { throw Failure("--chmod=\(v): an octal mode") }
                    o.chmod = v
                case "parents": parents = v != "false"
                case "exclude": if let p = Builder.pattern(v) { o.exclude.append(p) }
                case "checksum": checksum = v
                case "link", "keep-git-dir", "unpack": break  // (--link: the same files, layered or not)
                default: throw Failure("\(add ? "ADD" : "COPY") --\(kv[0]) is not supported")
                }
                i += 1
            }
            guard w.count - i >= 2 else { throw Failure("COPY needs a source and a destination") }
            if from != nil && !docs.isEmpty { throw Failure("COPY --from takes no heredocs") }
            let dest = w[w.count - 1]
            let srcroot = try sourceRoot(from).root
            o.fromContext = from == nil
            // destination: relative to WORKDIR; a trailing slash (or several sources) means a directory
            let destabs = dest.hasPrefix("/") ? dest : "\(st.workdir)/\(dest)"
            var destDir = destabs.hasSuffix("/") || w.count - i > 2 || parents
            var dhost = ""
            if !dry {
                var parent = destabs
                if !destDir, let sl = parent.lastIndex(of: "/") { parent = String(parent[..<sl]) }
                // (the image's directories on the way copied up first; one there at the destination: into it)
                guard Builder.layerDir(st, parent.isEmpty ? "/" : parent) != nil else { throw Failure("destination \(destabs) is not a plain directory") }
                if let lw = st.lower { _ = Layers.up(lower: lw, upper: st.root, destabs) }
                guard let d = Store.beneath(st.root, String(parent.drop(while: { $0 == "/" }))) else { throw Failure("destination \(destabs) leaves the root") }
                dhost = d
                Builder.mkdirs(dhost)
            }
            // where a source named base goes: into the destination directory, or the destination itself (into
            // it when it is a directory already); the whole destination stays in the root, its last component no link
            func target(_ base: String, isDir: Bool) throws -> String {
                if destDir { return isDir ? dhost : "\(dhost)/\(base)" }
                guard let t = Store.beneath(st.root, String(destabs.drop(while: { $0 == "/" }))), t != st.root || isDir else {
                    throw Failure("destination \(destabs) leaves the root")
                }
                var ls = stat()
                if lstat(t, &ls) == 0 {
                    if (ls.st_mode & S_IFMT) == S_IFDIR && !isDir { return "\(t)/\(base)" }
                    if (ls.st_mode & S_IFMT) != S_IFDIR && isDir { throw Failure("destination \(destabs) is not a directory") }
                }
                return t
            }
            var di = 0
            for k in i..<(w.count - 1) {
                if w[k].hasPrefix("<<") && di < docs.count {  // an inline file: its name, its body (variables expanded unless quoted)
                    let d = docs[di]
                    di += 1
                    let body = d.expand ? Builder.expand(st, d.content) : d.content
                    h.update(data: Data("<<\(d.name)".utf8) + [0] + Data(body.utf8))
                    if dry { continue }
                    let t = try target(d.name, isDir: false)
                    unlink(t)
                    guard FileManager.default.createFile(atPath: t, contents: Data(body.utf8)) else { throw Failure("\(t): cannot write") }
                    setMode(t, o.chmod.flatMap { mode_t($0, radix: 8) } ?? 0o644)
                    setOwner(t, o.chown, st)
                    continue
                }
                if Builder.isGitSource(w[k]) { throw Failure("\(w[k]): ADD from a git repository is not supported") }
                if Builder.isURL(w[k]) {
                    guard add else { throw Failure("COPY cannot take a URL (\(w[k])); ADD can") }
                    let (path, digest) = try download(w[k], checksum: checksum)
                    let name = Builder.urlFileName(w[k])
                    h.update(data: Data("\(name)\0\(digest)".utf8))
                    if dry { continue }
                    let t = try target(name, isDir: false)
                    var h2 = SHA256()
                    try copyTree(path, t, rel: name, xrel: "", CopyOpts(chown: o.chown, chmod: o.chmod), st, &h2, dry: false)
                    continue
                }
                if checksum != nil { throw Failure("ADD --checksum is for URLs") }
                var rel = Substring(w[k])
                while rel.hasPrefix("./") { rel = rel.dropFirst(2) }
                rel = rel.drop(while: { $0 == "/" })  // from the source's root (the context's, or the stage's)
                if rel.split(separator: "/").contains("..") { throw Failure("\(w[k]) leaves the context") }
                // --parents keeps the source's directories (those after a /./ only)
                let pivot = rel.range(of: "/./").map { rel.distance(from: rel.startIndex, to: $0.upperBound) }
                var matches: [String] = []
                if rel.contains(where: { "*?[".contains($0) }) {  // * and ? against the directory's entries
                    let sl = rel.lastIndex(of: "/")
                    let dir = sl.map { String(rel[..<$0]) } ?? ""
                    let pat = sl.map { String(rel[rel.index(after: $0)...]) } ?? String(rel)
                    let entries = (try? FileManager.default.contentsOfDirectory(atPath: "\(srcroot)/\(dir)")) ?? []
                    for e in entries.sorted() where !e.hasPrefix(".") && fnmatch(pat, e, 0) == 0 { matches.append(dir.isEmpty ? e : "\(dir)/\(e)") }
                    if matches.isEmpty && !dir.contains(where: { "*?[".contains($0) }) { throw Failure("\(w[k]): no source files were specified") }
                    destDir = true
                } else {
                    matches.append(String(rel))
                }
                for m in matches {
                    // no link on the way: a stage's /x -> /Users/... must not copy the Mac's files
                    guard let src = Store.beneath(srcroot, m.isEmpty ? "." : m) else { throw Failure("\(m): leaves its root") }
                    var sb = stat()
                    guard lstat(src, &sb) == 0 else { throw Failure("\(m): not found") }
                    let base = m.split(separator: "/").last.map(String.init) ?? m
                    let isDir = (sb.st_mode & S_IFMT) == S_IFDIR
                    let crel = String(Builder.cleanPath(m).dropFirst())
                    if dry {
                        try copyTree(src, "", rel: crel, xrel: isDir ? "" : base, o, st, &h, dry: true)
                        continue
                    }
                    if add && (sb.st_mode & S_IFMT) == S_IFREG && Builder.isArchive(src) {  // ADD unpacks a local archive into the destination
                        if Store.run("/usr/bin/tar", ["-xf", src, "-C", dhost, "--no-same-owner"]) != 0 { throw Failure("ADD \(m): unpacking failed") }
                        continue
                    }
                    var t: String
                    if parents {
                        let kept = String(Builder.cleanPath(pivot.map { String(m.dropFirst($0)) } ?? m).dropFirst())
                        guard let p = Store.beneath(dhost, kept), p != dhost || isDir else { throw Failure("\(m): leaves the destination") }
                        Builder.mkdirs((p as NSString).deletingLastPathComponent)
                        t = p
                    } else {
                        // a directory's contents go into the destination itself (COPY dir /x makes /x, with the
                        // source's mode)
                        t = try target(base, isDir: isDir)
                    }
                    try copyTree(src, t, rel: isDir && (m.isEmpty || m == ".") ? "" : crel, xrel: isDir ? "" : base, o, st, &h, dry: false)
                }
            }
        }

        // ---- stages
        static func baseConfig(_ idir: String) -> [String: Any]? {
            guard let data = FileManager.default.contents(atPath: "\(idir)/config.json"),
                let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { return nil }
            return j["config"] as? [String: Any]
        }

        func fromStage(_ image: String, name: String?) throws -> Stage {
            var st = Stage()
            if let b = stages.first(where: { $0.name == image.lowercased() }) {  // an earlier stage: all it set
                st = b
                st.args = Vars()
                st.triggers = b.onbuild
                st.onbuild = []
                st.name = name?.lowercased() ?? ""
                st.root = "\(dir)/\(stages.count)"
                if let i = stages.firstIndex(where: { $0.name == image.lowercased() }) {  // its changes a layer first, then over the same chain
                    try Builder.commit(&stages[i])
                    st.lower = stages[i].lower
                    st.diffs = stages[i].diffs
                }
                Builder.resetRoot(st.root)
            } else if image == "scratch" {
                st.name = name?.lowercased() ?? ""
                st.root = "\(dir)/\(stages.count)"
                Store.mkdirs(st.root)
                chmod(st.root, 0o755)
                st.key = "scratch"
                Builder.keyNext(&st.key, "")
                st.snap = st.key
            } else {
                st.name = name?.lowercased() ?? ""
                st.root = "\(dir)/\(stages.count)"
                let idir = try Registry.image(image, arch: "arm64")  // (builds are arm64 ones)
                // the stage over the image's chain, found and pinned in one hold of the lock (an image removed
                // meanwhile is swept either before, and found gone, or after the pin)
                try Store.withLayersLock(exclusive: false) {
                    guard let lw = Store.lower(ofImage: idir) else { return }  // (no layers: nothing below)
                    let diffs = Store.diffIDs(ofImage: idir)
                    guard Store.exists(lw), diffs.allSatisfy({ Store.exists("\(Store.home)/layers/\($0.dropFirst(7))") }) else {
                        throw Failure("\(image): removed while the build began")
                    }
                    Store.pin("build", [lw], layers: diffs)
                    st.lower = lw
                    st.diffs = diffs
                }
                Builder.resetRoot(st.root)
                if let c = Builder.baseConfig(idir) {  // what the image's config sets carries on, but its ONBUILD
                    for e in (c["Env"] as? [Any])?.compactMap({ $0 as? String }) ?? [] {
                        let kv = e.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                        if kv.count == 2 { st.env[String(kv[0])] = String(kv[1]) }
                    }
                    st.workdir = c["WorkingDir"] as? String ?? ""
                    st.user = c["User"] as? String ?? ""
                    if let e = c["Entrypoint"] as? [String], !e.isEmpty { st.entry = e }
                    if let e = c["Cmd"] as? [String], !e.isEmpty { st.cmd = e }
                    if let e = c["Shell"] as? [String], !e.isEmpty { st.shell = e }
                    st.labels = ((c["Labels"] as? [String: Any]) ?? [:]).compactMap { k, v in (v as? String).map { (k, $0) } }.sorted { $0.0 < $1.0 }
                    st.exposed = ((c["ExposedPorts"] as? [String: Any]) ?? [:]).keys.sorted()
                    st.volumes = ((c["Volumes"] as? [String: Any]) ?? [:]).keys.sorted()
                    st.healthcheck = c["Healthcheck"] as? [String: Any]
                    st.stopSignal = c["StopSignal"] as? String ?? ""
                    st.triggers = (c["OnBuild"] as? [Any])?.compactMap { $0 as? String } ?? []
                }
                st.key = (idir as NSString).lastPathComponent
                st.snap = st.key
            }
            for k in Build.proxyArgs { if let v = buildArgs[k] { st.args[k] = v } }
            return st
        }

        static func config(_ st: Stage, created: String) throws -> Data {
            var exposed: [String: Any] = [:]
            for p in st.exposed { exposed[p] = [String: Any]() }
            var labels: [String: Any] = [:]
            for (k, v) in st.labels { labels[k] = v }
            var cfg: [String: Any] = [
                "Env": st.env.keys.map { "\($0)=\(st.env[$0]!)" },
                "Entrypoint": st.entry.map { $0 as Any } ?? NSNull(),
                "Cmd": st.cmd.map { $0 as Any } ?? NSNull(),
                "WorkingDir": st.workdir, "User": st.user, "ExposedPorts": exposed, "Labels": labels,
            ]
            if !st.volumes.isEmpty {
                var v: [String: Any] = [:]
                for p in st.volumes { v[p] = [String: Any]() }
                cfg["Volumes"] = v
            }
            if !st.stopSignal.isEmpty { cfg["StopSignal"] = st.stopSignal }
            if let hc = st.healthcheck { cfg["Healthcheck"] = hc }
            if !st.onbuild.isEmpty { cfg["OnBuild"] = st.onbuild }
            if let sh = st.shell { cfg["Shell"] = sh }
            let doc: [String: Any] = [
                "architecture": "arm64", "os": "linux", "created": created, "config": cfg,
                "rootfs": ["type": "layers", "diff_ids": st.diffs],
            ]
            return try JSONSerialization.data(withJSONObject: doc, options: [.sortedKeys, .withoutEscapingSlashes])
        }
        // the image's time, to the nanosecond as Docker's (images of different roots with the same
        // config are not made in the same one, and the id is the config's digest): when this result
        // (its root's snapshot, its last step's key and its config) was first built, kept with the
        // snapshot, so a build all from the cache gives the same image again, as Docker's does; a
        // new snapshot for the key, or --no-cache, a new time. Builds of the same at once: the first one's
        static func created(_ st: Stage, noCache: Bool) throws -> String {
            let path = "\(createdDir(st.snap))/\(Store.sha256(Data((st.key + "\n").utf8) + (try config(st, created: ""))))"
            if !noCache, let s = try? String(contentsOfFile: path, encoding: .utf8), s.hasSuffix("Z") { return s }
            let t = Date().timeIntervalSince1970
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime]
            let now = String(f.string(from: Date(timeIntervalSince1970: t.rounded(.down))).dropLast()) + String(format: ".%09dZ", Int((t - t.rounded(.down)) * 1e9))
            Store.mkdirs(createdDir(st.snap))
            let tmp = "\(path).\(getpid())"
            defer { unlink(tmp) }
            try? now.write(toFile: tmp, atomically: false, encoding: .utf8)
            if noCache {
                rename(tmp, path)  // (this build's time from now on)
            } else if link(tmp, path) != 0, let s = try? String(contentsOfFile: path, encoding: .utf8), s.hasSuffix("Z") {
                return s  // another build of the same got there first: its time
            }
            return now
        }

        // ARG NAME[=default]...: --build-arg's value, else the default here, else the one before FROM
        func declareArgs(_ st: inout Stage, _ text: String) throws {
            for a in Builder.words(text) {
                let kv = a.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
                guard let k = kv.first, !k.isEmpty else { throw Failure("ARG without a name") }
                let def = kv.count == 2 ? Builder.expand(st, kv[1]) : nil
                if let v = buildArgs[k] ?? def ?? globalArgs[k] { st.args[k] = v }
            }
        }

        func main(_ argv: [String]) throws -> Int32 {
            let usage =
                "usage: dockless build [-t TAG] [-f Dockerfile] [--build-arg K=V]... [--secret id=ID,src=PATH|env=VAR]... [--target STAGE] [--platform linux/arm64] [--no-cache] CONTEXT"
            var tag: String?
            var file: String?
            var target: String?
            var ctxArg: String?
            var noCache = false
            var secretSpecs: [String] = []
            var i = 0
            while i < argv.count {
                var a = argv[i]
                var inline: String?
                if a.hasPrefix("--"), let eq = a.firstIndex(of: "=") {  // --opt=value too
                    inline = String(a[a.index(after: eq)...])
                    a = String(a[..<eq])
                }
                func value() throws -> String {
                    if let inline { return inline }
                    i += 1
                    guard i < argv.count else { throw Failure(usage) }
                    return argv[i]
                }
                switch a {
                case "-t", "--tag": tag = try value()
                case "-f", "--file": file = try value()
                case "--target": target = try value().lowercased()
                case "--no-cache": noCache = true
                case "--secret": secretSpecs.append(try value())
                case "--platform":
                    let p = try value()
                    guard Build.platformOK(p) else { throw Failure("--platform \(p): dockless builds linux/arm64 images only") }
                case "--build-arg":
                    let kv = try value().split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
                    if kv.count == 2 { buildArgs[kv[0]] = kv[1] } else if let v = ProcessInfo.processInfo.environment[kv[0]] { buildArgs[kv[0]] = v }
                default:
                    if a.hasPrefix("-") { throw Failure(usage) }
                    ctxArg = a
                }
                i += 1
            }
            guard let ctxArg,
                let ctxreal = realpath(ctxArg, nil).map({ p in
                    defer { free(p) }
                    return String(cString: p)
                })
            else { throw Failure(usage) }
            ctx = ctxreal
            for s in secretSpecs {
                let (id, v) = try Builder.parseSecret(s, environment: ProcessInfo.processInfo.environment)
                secrets[id] = v
            }
            let df = file ?? "\(ctxreal)/Dockerfile"
            guard let text = try? String(contentsOfFile: df, encoding: .utf8) else { throw Failure("\(df): cannot read") }
            loadIgnore(Store.exists("\(df).dockerignore") ? "\(df).dockerignore" : "\(ctxreal)/.dockerignore")  // (Dockerfile.dockerignore first, as BuildKit)
            for (k, v) in Build.platformArgs { globalArgs[k] = v }
            for k in buildArgs.keys { globalArgs[k] = buildArgs[k] }
            dir = "\(Store.home)/b/\(getpid())"
            Store.mkdirs(dir)
            defer {
                for st in stages { Store.dropPathCache(root: st.root) }
                Store.rmrf(dir)
                Store.unpin("build")
            }

            var instrs = Builder.parse(text)
            var cur: Int? = nil  // the stage being built
            var k = 0
            while k < instrs.count {
                let ins = instrs[k]
                k += 1
                let sp = ins.text
                let opEnd = sp.firstIndex(where: { $0 == " " || $0 == "\t" }) ?? sp.endIndex
                let op = sp[..<opEnd].uppercased()
                let rest = String(sp[opEnd...].drop(while: { $0 == " " || $0 == "\t" }))
                warn("dockless build: [\(k)/\(instrs.count)] \(op) \(rest.prefix(100))")

                if op == "ARG" && cur == nil {  // before the first FROM: values for FROM lines, and defaults for stages
                    var tmp = Stage()
                    tmp.args = globalArgs
                    for a in Builder.words(rest) {
                        let kv = a.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
                        guard !kv[0].isEmpty else { throw Failure("ARG without a name") }
                        if buildArgs[kv[0]] == nil && kv.count == 2 {
                            globalArgs[kv[0]] = Builder.expand(tmp, kv[1])
                            tmp.args[kv[0]] = globalArgs[kv[0]]
                        }
                    }
                    continue
                }
                if op == "FROM" {
                    if let c = cur, let target, stages[c].name == target { break }
                    let (flags, r) = Builder.splitFlags(rest)
                    let w = Builder.words(r)
                    guard let first = w.first else { throw Failure("FROM without an image") }
                    var tmp = Stage()
                    tmp.args = globalArgs
                    for f in flags {
                        guard f.hasPrefix("--platform=") else { throw Failure("FROM \(f) is not supported") }
                        let p = Builder.expand(tmp, String(f.dropFirst(11)))
                        guard Build.platformOK(p) else { throw Failure("FROM --platform=\(p): dockless builds linux/arm64 images only") }
                    }
                    let image = Builder.expand(tmp, first)
                    let name = w.count >= 3 && w[1].lowercased() == "as" ? w[2] : nil
                    guard stages.count < 32 else { throw Failure("too many stages") }
                    stages.append(try fromStage(image, name: name))
                    cur = stages.count - 1
                    let trig = stages[cur!].triggers
                    if !trig.isEmpty {  // the base's ONBUILD, first thing in this stage
                        warn("dockless build:   \(trig.count) ONBUILD trigger\(trig.count == 1 ? "" : "s") from \(image)")
                        instrs.insert(contentsOf: trig.flatMap { Builder.parse($0) }, at: k)
                        stages[cur!].triggers = []
                    }
                    continue
                }
                guard let c = cur else { throw Failure("\(op) before FROM") }
                var st = stages[c]
                defer { stages[c] = st }
                // what runs later is expanded by its shell then, as Docker leaves it: RUN, CMD, ENTRYPOINT, SHELL,
                // HEALTHCHECK; and ONBUILD's instruction, in the build that runs it
                let exp = ["RUN", "CMD", "ENTRYPOINT", "SHELL", "HEALTHCHECK", "ONBUILD"].contains(op) ? rest : Builder.expand(st, rest)

                switch op {
                case "ARG":
                    try declareArgs(&st, rest)
                case "ENV":
                    let w = Builder.words(exp)
                    if w.count >= 2 && !w[0].contains("=") {
                        st.env[w[0]] = w.dropFirst().joined(separator: " ")  // ENV key value
                    } else {
                        for a in w {
                            let kv = a.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                            if kv.count == 2 { st.env[String(kv[0])] = String(kv[1]) }
                        }
                    }
                    Builder.keyNext(&st.key, sp)
                case "WORKDIR":
                    st.workdir = Builder.cleanPath(exp, base: st.workdir.isEmpty ? "/" : st.workdir)
                    guard Builder.layerDir(st, st.workdir) != nil else { throw Failure("WORKDIR \(st.workdir) is not a plain directory") }
                    Builder.keyNext(&st.key, "\(sp)|\(st.workdir)")  // (as expanded: it makes that directory in the root)
                case "USER":
                    st.user = exp
                    Builder.keyNext(&st.key, sp)
                case "ENTRYPOINT", "CMD", "SHELL":
                    let j = Builder.execForm(exp) ?? Builder.shellForm(st, exp)
                    if op == "ENTRYPOINT" {
                        st.entry = j
                        st.cmd = nil
                    } else if op == "CMD" {
                        st.cmd = j
                    } else {
                        guard Builder.execForm(exp) != nil else { throw Failure("SHELL needs the JSON form") }
                        st.shell = j
                    }
                    Builder.keyNext(&st.key, sp)
                case "EXPOSE":
                    for p in Builder.words(exp) {
                        let e = p.contains("/") ? p : "\(p)/tcp"
                        if !st.exposed.contains(e) { st.exposed.append(e) }
                    }
                case "LABEL":
                    for a in Builder.words(exp) {
                        let kv = a.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                        guard kv.count == 2 else { continue }
                        st.labels.removeAll { $0.0 == kv[0] }
                        st.labels.append((String(kv[0]), String(kv[1])))
                    }
                case "VOLUME":
                    for v in Builder.execForm(exp) ?? Builder.words(exp) where !v.isEmpty && !st.volumes.contains(v) { st.volumes.append(v) }
                case "STOPSIGNAL":
                    st.stopSignal = exp.trimmingCharacters(in: .whitespaces)
                case "HEALTHCHECK":
                    st.healthcheck = try Builder.healthcheck(exp)
                case "ONBUILD":
                    st.onbuild.append(try Builder.onbuildTrigger(exp))
                case "MAINTAINER":
                    break
                case "RUN":
                    let (flags, cmd) = Builder.splitFlags(rest)
                    var mounts: [Mount] = []
                    for f in flags {
                        let kv = f.dropFirst(2).split(separator: "=", maxSplits: 1).map(String.init)
                        let v = kv.count > 1 ? Builder.expand(st, kv[1]) : ""
                        switch kv[0] {
                        case "mount": mounts.append(try Builder.parseMount(v, workdir: st.workdir))
                        case "network":  // (none is not enforced: a build's RUN has no network of its own anyway)
                            guard ["default", "none", "host"].contains(v) else { throw Failure("RUN --network=\(v): default, none or host") }
                        case "security":
                            guard ["insecure", "sandbox"].contains(v) else { throw Failure("RUN --security=\(v): sandbox or insecure") }
                            if v == "insecure" { warn("dockless build:   --security=insecure: ignored, dockless has no privileged mode") }
                        default: throw Failure("RUN --\(kv[0]) is not supported")
                        }
                    }
                    let (argv, script) = try Builder.runArgv(st, cmd, ins.heredocs)
                    var step = "\(sp)|user=\(st.user)|wd=\(st.workdir)"
                    for d in ins.heredocs { step += "|<<\(d.name)\n\(d.body)" }
                    for key in st.env.keys { step += "|\(key)=\(st.env[key]!)" }
                    for key in st.args.keys { step += "|arg:\(key)=\(st.args[key]!)" }
                    for m in mounts { step += "|mount:" + (try mountKey(m)) }
                    Builder.keyNext(&st.key, step)
                    if !noCache && Builder.cacheHit(&st) {
                        warn("dockless build:   cached")
                        continue
                    }
                    let (vols, env, undo) = try prepareMounts(st, mounts, script: script)
                    let stubs = (mounts.map(\.target) + (script != nil ? ["/dev/pipes"] : [])).flatMap { Builder.stubs(st.root, $0, lower: st.lower) }
                    defer { undo.reversed().forEach { $0() } }
                    do {
                        try run(st, argv, volumes: vols, env: env)
                    } catch {
                        _ = Builder.removeStubs(stubs)
                        throw error
                    }
                    if Builder.removeStubs(stubs) { Store.dropPathCache(root: st.root) }  // (removed behind the engines' backs)
                    try Builder.cacheStore(&st)
                case "COPY", "ADD":
                    let w = Builder.execForm(exp) ?? Builder.words(exp)
                    var h = SHA256()
                    try copy(st, w, add: op == "ADD", dry: true, docs: ins.heredocs, &h)
                    Builder.keyNext(&st.key, "\(sp)|\(Store.hex(h.finalize()))")
                    if !noCache && Builder.cacheHit(&st) {
                        warn("dockless build:   cached")
                        continue
                    }
                    var h2 = SHA256()
                    try copy(st, w, add: op == "ADD", dry: false, docs: ins.heredocs, &h2)
                    try Builder.cacheStore(&st)
                default:
                    throw Failure("\(op) is not supported yet")
                }
            }
            guard var last = cur else { throw Failure("no FROM") }
            if let target {
                guard let t = stages.firstIndex(where: { $0.name == target }) else { throw Failure("--target \(target): no such stage") }
                last = t
            }
            try Builder.commit(&stages[last])  // (what it did since its last layer: one more)
            let cfgData = try Builder.config(stages[last], created: Builder.created(stages[last], noCache: noCache))
            let id = try Store.registerLayers(chain: stages[last].lower, config: cfgData, tag: tag)
            print(id.prefix(12))
            return 0
        }
    }

    public static func main(_ argv: [String]) throws -> Int32 { try Builder().main(argv) }
}
