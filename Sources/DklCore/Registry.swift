// Pulling an image from a registry (OCI Distribution) and reading in its layers (OCI Image Spec).
//
// Everything fetched is checked before it is used: manifests against the digest that named them,
// blobs against theirs, digests must be canonical SHA-256 ones (they become file names), only HTTPS
// is spoken (redirects included; a registry on this Mac's loopback that does not answer HTTPS is
// spoken to over HTTP, as Docker allows localhost ones, and only while it stays on loopback), and
// responses are capped. A layer's whiteouts must stay inside
// the root, device nodes are left out, and any extraction error fails the pull.
import CryptoKit
import Darwin
import Foundation

public enum Registry {
    static let maxDoc = 16 << 20  // manifests, configs, tokens
    static let maxBlob: UInt64 = 8 << 30  // one layer

    // the architectures dockless runs, in the order an index's are preferred: arm64 natively, amd64 with
    // FEX (CDockless's vm/elf.c, scripts/build-fex.sh)
    public static let arches = ["arm64", "amd64"]
    // a platform as Docker writes it (linux/amd64, linux/arm64/v8, linux/x86_64) as one of arches, or nil
    public static func arch(platform p: String) -> String? {
        let parts = p.lowercased().split(separator: "/").map(String.init)
        guard parts.count >= 2, parts[0] == "linux" else { return nil }
        switch parts[1] {
        case "arm64", "aarch64": return parts.count == 2 || parts[2] == "v8" ? "arm64" : nil
        case "amd64", "x86_64": return parts.count == 2 || parts[2] == "v1" ? "amd64" : nil  // (v1: the baseline; v2 and up need more of the CPU than FEX may give)
        default: return nil
        }
    }

    // ---- HTTP: one GET at a time, synchronously, into memory or a file
    final class Get: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        enum Sink {
            case memory
            case file(FileHandle)
        }
        private let sink: Sink
        private let limit: UInt64  // the size the manifest declared for what is fetched, or the general cap
        private let done = DispatchSemaphore(value: 0)
        private(set) var body = Data()
        private(set) var hasher = SHA256()
        private(set) var written: UInt64 = 0
        private(set) var status = 0
        private(set) var challenge = ""
        private(set) var lastModified: String?
        var plainHTTP = false  // http:// too (ADD's URLs), never from https to http
        var loopbackOnly = false  // a registry on loopback: plain HTTP only while it stays there
        private var redirects = 0
        private var failed = false

        init(_ sink: Sink, limit: UInt64? = nil) {
            self.sink = sink
            switch sink {
            case .memory: self.limit = min(limit ?? UInt64(Registry.maxDoc), UInt64(Registry.maxDoc))
            case .file: self.limit = min(limit ?? Registry.maxBlob, Registry.maxBlob)
            }
        }

        static let session: URLSession = {
            let c = URLSessionConfiguration.ephemeral
            c.timeoutIntervalForRequest = 60  // no data for a minute: give up (curl's low-speed limit before)
            c.timeoutIntervalForResource = 6 * 3600
            c.httpAdditionalHeaders = ["User-Agent": "dockless/0.1"]
            c.urlCache = nil
            c.httpCookieStorage = nil
            return URLSession(configuration: c, delegate: Router(), delegateQueue: nil)
        }()

        // the session's delegate hands each task's events to its Get
        final class Router: NSObject, URLSessionDataDelegate, @unchecked Sendable {
            private let lock = NSLock()
            private var gets: [Int: Get] = [:]
            func add(_ t: URLSessionTask, _ g: Get) { lock.withLock { gets[t.taskIdentifier] = g } }
            func get(_ t: URLSessionTask) -> Get? { lock.withLock { gets[t.taskIdentifier] } }
            func remove(_ t: URLSessionTask) { _ = lock.withLock { gets.removeValue(forKey: t.taskIdentifier) } }
            func urlSession(_ s: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void)
            {
                get(dataTask)?.response(response)
                completionHandler(.allow)
            }
            func urlSession(_ s: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) { get(dataTask)?.data(data, dataTask) }
            func urlSession(
                _ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                completionHandler: @escaping (URLRequest?) -> Void
            ) {
                completionHandler(get(task)?.redirect(from: task.currentRequest, to: request))
            }
            func urlSession(_ s: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
                let g = get(task)
                remove(task)
                g?.finish(error)
            }
        }

        func response(_ r: URLResponse) {
            guard let h = r as? HTTPURLResponse else { return }
            status = h.statusCode
            challenge = h.value(forHTTPHeaderField: "WWW-Authenticate") ?? ""
            lastModified = h.value(forHTTPHeaderField: "Last-Modified")
        }
        func data(_ d: Data, _ task: URLSessionTask) {
            if failed { return }
            if !(200..<300).contains(status) {  // an error's body (a 401's, say) is never the content: kept small, apart
                if body.count + d.count <= 65536 { body.append(d) }
                return
            }
            switch sink {
            case .memory:
                if UInt64(body.count + d.count) > limit {
                    failed = true
                    task.cancel()
                    return
                }
                body.append(d)
            case .file(let fh):
                written += UInt64(d.count)
                if written > limit {
                    failed = true
                    task.cancel()
                    return
                }
                hasher.update(data: d)
                do { try fh.write(contentsOf: d) } catch {
                    failed = true
                    task.cancel()
                }
            }
        }
        // HTTPS only, five hops at most, and the registry's token stays with the registry (a blob is
        // usually served from a storage host that would refuse, or keep, a second credential)
        func redirect(from old: URLRequest?, to new: URLRequest) -> URLRequest? {
            redirects += 1
            guard redirects <= 5, new.url?.scheme == "https" || (plainHTTP && new.url?.scheme == "http" && old?.url?.scheme == "http") else { return nil }
            if loopbackOnly && new.url?.scheme == "http" && !Store.Ref.isLoopback(new.url?.host ?? "") { return nil }
            var r = new
            if new.url?.host != old?.url?.host { r.setValue(nil, forHTTPHeaderField: "Authorization") }
            return r
        }
        func finish(_ error: Error?) {
            if error != nil || failed { status = 0 }
            done.signal()
        }

        // the status, 0 when the transfer failed
        func run(_ url: String, token: String?, accept: String?) -> Int {
            guard let u = URL(string: url), u.scheme == "https" || (plainHTTP && u.scheme == "http") else { return 0 }
            var req = URLRequest(url: u)
            if let token, !token.isEmpty { req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
            if let accept { req.setValue(accept, forHTTPHeaderField: "Accept") }
            let task = Get.session.dataTask(with: req)
            (Get.session.delegate as! Router).add(task, self)
            task.resume()
            done.wait()
            return status
        }
    }

    // Bearer realm="...",service="...",scope="..."
    static func fetchToken(_ challenge: String) -> String? {
        guard let b = challenge.range(of: "bearer", options: .caseInsensitive) else { return nil }
        var fields: [String: String] = [:]
        var s = challenge[b.upperBound...]
        while true {
            s = s.drop(while: { $0 == " " || $0 == "," })
            guard let eq = s.firstIndex(of: "="), s.index(after: eq) < s.endIndex, s[s.index(after: eq)] == "\"" else { break }
            let key = s[..<eq].lowercased()
            let vstart = s.index(eq, offsetBy: 2)
            guard let end = s[vstart...].firstIndex(of: "\"") else { break }
            fields[key] = String(s[vstart..<end])
            s = s[s.index(after: end)...]
        }
        guard let realm = fields["realm"], realm.hasPrefix("https://"), var u = URLComponents(string: realm) else { return nil }
        u.queryItems = [URLQueryItem(name: "service", value: fields["service"] ?? ""), URLQueryItem(name: "scope", value: fields["scope"] ?? "")]
        let g = Get(.memory)
        guard let url = u.url?.absoluteString, g.run(url, token: nil, accept: nil) == 200,
            let j = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any],
            let t = (j["token"] as? String) ?? (j["access_token"] as? String),
            t.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7e }), t.utf8.count < 8192  // it goes into a header
        else { return nil }
        return t
    }

    // GET with a token obtained on the first 401, retried when the connection fails or the server errs
    final class Client {
        let ref: Store.Ref
        var token = ""
        var plain = false  // a loopback registry that did not answer HTTPS: plain HTTP from then on
        init(_ ref: Store.Ref) { self.ref = ref }

        func get(_ url: String, accept: String?, limit: UInt64? = nil, file: (() throws -> FileHandle)? = nil) throws -> Get {
            var g = Get(.memory)
            // HTTPS first; a registry on loopback that does not speak it is tried over HTTP, as Docker does
            func fetch(_ u: String) throws -> Int {
                g = Get(try file.map { .file(try $0()) } ?? .memory, limit: limit)
                g.plainHTTP = ref.loopback
                g.loopbackOnly = ref.loopback
                return g.run(u, token: token, accept: accept)
            }
            func address(_ u: String) -> String { plain && u.hasPrefix("https://") ? "http://" + u.dropFirst(8) : u }
            for attempt in 0..<4 {
                if attempt > 0 { sleep(UInt32(attempt * 2)) }
                var st = try fetch(address(url))
                if st == 0 && ref.loopback && !plain {
                    plain = true
                    st = try fetch(address(url))
                }
                if st != 0 && st < 500 && st != 429 { break }  // (429: the registry's rate limit; waiting helps)
            }
            if g.status == 401, let t = Registry.fetchToken(g.challenge) {
                token = t
                _ = try fetch(address(url))
            }
            return g
        }

        // a blob into blobs/sha256/<hex>, verified; nothing cached is trusted unverified
        // size: what the manifest declared; more than that is not read
        func blob(_ digest: String, size: UInt64?) throws -> String {
            guard Store.validDigest(digest) else { throw Failure("refusing digest \(digest.prefix(80))") }
            let dir = "\(Store.home)/blobs/sha256"
            Store.mkdirs(dir)
            let path = "\(dir)/\(digest.dropFirst(7))"
            unlink(path)
            let tmp = "\(path).part.\(getpid())"
            var opened: [FileHandle] = []
            defer { for h in opened { try? h.close() } }
            let g = try get("\(ref.base)/v2/\(ref.repo)/blobs/\(digest)", accept: nil, limit: size) {
                unlink(tmp)
                let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
                if fd < 0 { throw Failure("\(tmp): \(String(cString: strerror(errno)))") }
                let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                opened.append(h)
                return h
            }
            let got = Store.hex(g.hasher.finalize())
            if g.status != 200 || got != digest.dropFirst(7) {
                unlink(tmp)
                throw Failure("blob \(digest.prefix(19)): \(g.status != 200 ? "download failed" : "digest mismatch")")
            }
            if rename(tmp, path) != 0 { throw Failure("\(path): \(String(cString: strerror(errno)))") }
            return path
        }
    }

    // a descriptor's declared size, when it has a sane one
    static func size(_ desc: [String: Any]?) -> UInt64? {
        guard let n = desc?["size"] as? NSNumber, n.int64Value > 0 else { return nil }
        return UInt64(n.int64Value)
    }

    // ---- pull
    static let acceptAny =
        "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
        + "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

    // the image id (its config digest's hex), stored under i/ and named by refs/
    // what pulls that were killed left: i/<id>.tmp.<pid> and blobs/sha256/<hex>.part.<pid> of pids gone
    static func sweep() {
        for (dir, mark) in [("\(Store.home)/i", ".tmp."), ("\(Store.home)/blobs/sha256", ".part.")] {
            for name in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] {
                guard let r = name.range(of: mark, options: .backwards), let pid = pid_t(name[r.upperBound...]) else { continue }
                if kill(pid, 0) != 0 && errno == ESRCH { Store.rmrf("\(dir)/\(name)") }
            }
        }
    }

    @discardableResult
    public static func pull(_ refstr: String, arch want: String? = nil) throws -> String {
        sweep()
        let ref = Store.Ref(refstr)
        let c = Client(ref)
        var g = try c.get("\(ref.base)/v2/\(ref.repo)/manifests/\(ref.tag)", accept: acceptAny)
        guard g.status == 200 else { throw Failure("\(refstr): manifest request failed (HTTP \(g.status))") }
        if ref.tag.hasPrefix("sha256:") && !(Store.validDigest(ref.tag) && Store.sha256(g.body) == ref.tag.dropFirst(7)) {
            throw Failure("\(refstr): manifest digest mismatch")
        }
        guard var m = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any] else { throw Failure("\(refstr): unreadable manifest") }
        var allowed = want.map { [$0] } ?? arches  // what the image's config may say it is
        if let list = m["manifests"] as? [[String: Any]] {  // an index: the architecture asked for, else arm64, else amd64
            let entry = allowed.lazy.compactMap { a in
                list.first { e in
                    let p = e["platform"] as? [String: Any]
                    let v = p?["variant"] as? String ?? ""
                    // arm64 whatever its variant, as before amd64 was; amd64's v2 and later need CPU features
                    // FEX may not give
                    return p?["os"] as? String == "linux" && p?["architecture"] as? String == a && (a == "arm64" || v.isEmpty || v == "v1")
                }
            }.first
            let pick = entry?["digest"] as? String
            guard let pick else {
                throw Failure("\(refstr) has no linux/\(want ?? "arm64 or linux/amd64") image")
            }
            allowed = [((entry?["platform"] as? [String: Any])?["architecture"] as? String) ?? ""]
            guard Store.validDigest(pick) else { throw Failure("\(refstr): bad manifest digest") }
            g = try c.get("\(ref.base)/v2/\(ref.repo)/manifests/\(pick)", accept: acceptAny, limit: Registry.size(entry))
            guard g.status == 200 else { throw Failure("\(refstr): manifest request failed (HTTP \(g.status))") }
            guard Store.sha256(g.body) == pick.dropFirst(7) else { throw Failure("\(refstr): manifest digest mismatch") }
            guard let mm = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any] else { throw Failure("\(refstr): unreadable manifest") }
            m = mm
        }
        // the image is named after its config digest: the same image from two references is one
        let cfgDesc = m["config"] as? [String: Any]
        let cfg = cfgDesc?["digest"] as? String
        guard let cfg, Store.validDigest(cfg), let layers = m["layers"] as? [[String: Any]] else {
            throw Failure("\(refstr): manifest without a valid config or layers")
        }
        let digests = layers.map { $0["digest"] as? String }
        let sizes = layers.map { Registry.size($0) }
        guard digests.allSatisfy(Store.validDigest) else { throw Failure("\(refstr): bad layer digest") }
        let id = String(cfg.dropFirst(7))
        let dir = "\(Store.home)/i/\(id)"
        // one pull of an image at a time (a build's pull is another process: its config's blob is the same
        // file), and one that waited finds it there
        try Store.withLock(id) {
            if Store.isImage(dir) {  // here already: still the architecture the pull is for
                try checkArch(FileManager.default.contents(atPath: "\(dir)/config.json") ?? Data(), allowed)
                return
            }  // (0.1's, an unpacked tree, is replaced)
            if digests.isEmpty {  // no layers: an empty chain
                let cfgBlob = try c.blob(cfg, size: Registry.size(cfgDesc))
                defer { unlink(cfgBlob) }
                let data = try Data(contentsOf: URL(fileURLWithPath: cfgBlob))
                try checkArch(data, allowed)
                _ = try Store.registerLayers(chain: nil, config: data, tag: nil)
            } else {
                try pullLayers(c, dir: dir, cfg: cfg, cfgSize: Registry.size(cfgDesc), digests: digests.map { $0! }, sizes: sizes, arches: allowed)
            }
        }
        Store.setRef(refstr, id, arch: Store.arch(ofImage: dir))  // (the platform's reference too)
        return id
    }

    // the image as layers (Layers, CDockless's sys/index.c): each layer read once as it is, its files'
    // contents kept at layers/<diffID>, the tree up to it at chains/<chainID>; layers whose chain is
    // here already (a base another image has) are neither fetched nor read
    // an image's config says it is linux and one of these architectures; amd64 of v1 or none said, as a
    // manifest list's entry is picked (a manifest pulled directly, by its digest or a tag naming it, too)
    static func checkArch(_ config: Data, _ allowed: [String]) throws {
        let j = (try? JSONSerialization.jsonObject(with: config)) as? [String: Any] ?? [:]
        let a = j["architecture"] as? String ?? ""
        let v = j["variant"] as? String ?? ""
        let said = "\(j["os"] as? String ?? "linux")/\(a)" + (v.isEmpty ? "" : "/\(v)")
        guard j["os"] as? String ?? "linux" == "linux", allowed.contains(a), a != "amd64" || v.isEmpty || arch(platform: said) != nil else {
            throw Failure("the image is \(said), not \(allowed.map { "linux/\($0)" }.joined(separator: " or "))")
        }
    }

    static func pullLayers(_ c: Client, dir: String, cfg: String, cfgSize: UInt64?, digests: [String], sizes: [UInt64?], arches: [String] = Registry.arches) throws {
        let cfgBlob = try c.blob(cfg, size: cfgSize)
        if let data = FileManager.default.contents(atPath: cfgBlob) { try checkArch(data, arches) }
        guard let data = FileManager.default.contents(atPath: cfgBlob), let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let diffs = ((j["rootfs"] as? [String: Any])?["diff_ids"] as? [Any])?.compactMap({ $0 as? String }), diffs.count == digests.count,
            diffs.allSatisfy(Store.validDigest)
        else { throw Failure("the image's config does not name its layers") }
        let chains = Store.chainIDs(diffs).map { String($0.dropFirst(7)) }
        let op = "pull.\(String(cfg.dropFirst(7).prefix(16)))"
        Store.withLayersLock(exclusive: false) { Store.pin(op, chains, layers: diffs) }  // (an image removed meanwhile does not sweep them away)
        defer { Store.unpin(op) }
        Store.mkdirs("\(Store.home)/chains")
        Store.mkdirs("\(Store.home)/layers")
        var parent = "-"
        for (i, d) in digests.enumerated() {
            let chain = "\(Store.home)/chains/\(chains[i])"
            // a layer's blob is one file however many pull it: fetched, read in and removed under its lock (one
            // that waited finds the chain made)
            try Store.withLock(String(d.dropFirst(7))) {
                if Layers.chainOK(chain) { return }  // (one of another format, 0.2's say, is made again)
                warn("dockless: layer \(i + 1)/\(digests.count) \(d.prefix(19))")
                let lb = try c.blob(d, size: sizes[i])
                defer { unlink(lb) }  // read: the compressed layer is not kept
                do { try Layers.importLayer(parent: parent == "-" ? nil : parent, blob: lb, diffID: diffs[i], out: chain) } catch { throw Failure("layer \(i + 1): \(error)") }
            }
            parent = chain
        }
        let tmp = "\(dir).tmp.\(getpid())"
        Store.rmrf(tmp)
        Store.mkdirs(tmp)
        try "\(chains.last ?? "")\n".write(toFile: "\(tmp)/chain", atomically: true, encoding: .utf8)
        try FileManager.default.copyItem(atPath: cfgBlob, toPath: "\(tmp)/config.json")
        Store.rmrf(dir)
        guard rename(tmp, dir) == 0 else {
            let e = String(cString: strerror(errno))
            Store.rmrf(tmp)
            throw Failure("\(dir): \(e)")
        }
    }

    // the image's directory, pulled first if it is not here
    static func image(_ ref: String, arch: String? = nil) throws -> String {
        // the tag's image, or, for an architecture, the one a pull for it left (the tag maybe moved to
        // another's since): none to pull then
        if let d = arch.map({ Store.imageDir(ref, arch: $0) }) ?? Store.imageDir(ref) { return d }
        // the image the pull checked, not what the tag names now (another pull may have moved it)
        let d = "\(Store.home)/i/\(try pull(ref, arch: arch))"
        guard Store.isImage(d) else { throw Failure("\(ref): no such image") }
        return d
    }
}
