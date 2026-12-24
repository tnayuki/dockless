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
import DocklessKit
import Foundation

public enum Registry {
    static let maxDoc = 16 << 20  // manifests, configs, tokens
    static let maxBlob: UInt64 = 8 << 30  // one layer

    // Prefer native arm64, then 64-bit and 32-bit x86 under FEX.
    public static let arches = ["arm64", "amd64", "386"]
    static let platforms = arches.map { "linux/\($0)" }.joined(separator: ", ")
    static func preferredImage(_ images: [String: String]) -> String? {
        arches.lazy.compactMap { images[$0] }.first ?? images.keys.sorted().first.flatMap { images[$0] }
    }
    // a platform as Docker writes it (linux/amd64, linux/arm64/v8, linux/x86_64) as one of arches, or nil
    public static func arch(platform p: String) -> String? {
        let parts = p.lowercased().split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard (2...3).contains(parts.count), parts[0] == "linux" else { return nil }
        switch parts[1] {
        case "arm64", "aarch64": return parts.count == 2 || parts[2] == "v8" ? "arm64" : nil
        case "amd64", "x86_64": return parts.count == 2 || parts[2] == "v1" ? "amd64" : nil  // (v1: the baseline; v2 and up need more of the CPU than FEX may give)
        case "386", "i386": return parts.count == 2 ? "386" : nil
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
        private let declared: UInt64?  // that size, when there is one
        private let done = DispatchSemaphore(value: 0)
        private(set) var body = Data()
        private(set) var hasher = SHA256()
        private(set) var written: UInt64 = 0
        private(set) var status = 0
        private(set) var challenge = ""
        private(set) var lastModified: String?
        var plainHTTP = false  // http:// too (ADD's URLs), never from https to http
        var loopbackOnly = false  // a registry on loopback: plain HTTP only while it stays there
        var followRedirects = true
        private var redirects = 0
        private var failed = false
        private let from: UInt64  // a file fetched on from here (Range), what is before it already in the file and hashed
        private(set) var rangeRefused = false  // a 416 to that Range: what the file has is no prefix of the content
        private(set) var more = false  // a 206 whose Content-Range says the content goes on past it

        init(_ sink: Sink, limit: UInt64? = nil, from: (offset: UInt64, hasher: SHA256)? = nil) {
            self.sink = sink
            self.declared = limit
            self.from = from?.offset ?? 0
            if let from {
                written = from.offset
                hasher = from.hasher
            }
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
                // (a response refused, a range not asked for: its body not read)
                completionHandler(get(dataTask)?.response(response) == false ? .cancel : .allow)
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

        // false: the body is not wanted
        func response(_ r: URLResponse) -> Bool {
            guard let h = r as? HTTPURLResponse else { return true }
            status = h.statusCode
            challenge = h.value(forHTTPHeaderField: "WWW-Authenticate") ?? ""
            lastModified = h.value(forHTTPHeaderField: "Last-Modified")
            if status == 206 && from == 0 {  // (part of it, not asked for: refused before its body)
                failed = true
                return false
            }
            guard from > 0, case .file(let fh) = sink else { return true }
            if status == 206 {  // the rest, from where the file ends (bytes <from>-<last>/<size or *>); else the whole of it
                guard let (first, last, total) = Get.contentRange(h.value(forHTTPHeaderField: "Content-Range")), first == from else {
                    rangeRefused = true  // (no range to go on with: like a 416, the whole content without one, at once)
                    failed = true
                    return false
                }
                if let size = total ?? declared, size > 0, last < size - 1 { more = true }  // (more of it after this part)
            } else if status == 416 {
                rangeRefused = true
                failed = true
                return false
            } else if (200..<300).contains(status) {  // the Range ignored: the whole content, from the start
                do {
                    try fh.truncate(atOffset: 0)
                    written = 0
                    hasher = SHA256()
                } catch {
                    failed = true
                    return false
                }
            }
            return true
        }
        // Content-Range's "bytes <first>-<last>/<size>" (or "/*"): first <= last, last < size; nil if it is not that
        static func contentRange(_ value: String?) -> (UInt64, UInt64, UInt64?)? {
            guard let v = value?.trimmingCharacters(in: .whitespaces).lowercased(), v.hasPrefix("bytes ") else { return nil }
            let parts = v.dropFirst(6).split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2 else { return nil }
            let span = parts[0].split(separator: "-", omittingEmptySubsequences: false)
            guard span.count == 2, let first = UInt64(span[0]), let last = UInt64(span[1]), first <= last else { return nil }
            if parts[1] == "*" { return (first, last, nil) }
            guard let size = UInt64(parts[1]), last < size else { return nil }
            return (first, last, size)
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
                // written counts only what is in the file: a fetch after this one goes on from there
                if written + UInt64(d.count) > limit {
                    failed = true
                    task.cancel()
                    return
                }
                do { try fh.write(contentsOf: d) } catch {
                    failed = true
                    task.cancel()
                    return
                }
                written += UInt64(d.count)
                hasher.update(data: d)
            }
        }
        // HTTPS only, five hops at most, and the registry's token stays with the registry (a blob is
        // usually served from a storage host that would refuse, or keep, a second credential)
        func redirect(from old: URLRequest?, to new: URLRequest) -> URLRequest? {
            redirects += 1
            guard followRedirects, redirects <= 5, new.url?.scheme == "https" || (plainHTTP && new.url?.scheme == "http" && old?.url?.scheme == "http") else { return nil }
            if loopbackOnly && new.url?.scheme == "http" && !Store.Ref.isLoopback(new.url?.host ?? "") { return nil }
            var r = new
            if new.url?.host != old?.url?.host || new.url?.port != old?.url?.port || new.url?.scheme != old?.url?.scheme {
                r.setValue(nil, forHTTPHeaderField: "Authorization")
            }
            return r
        }
        func finish(_ error: Error?) {
            if error != nil || failed { status = 0 }
            done.signal()
        }

        // the status, 0 when the transfer failed
        func run(_ url: String, authorization: String?, accept: String?) -> Int {
            guard let u = URL(string: url), u.scheme == "https" || (plainHTTP && u.scheme == "http") else { return 0 }
            var req = URLRequest(url: u)
            if let authorization { req.setValue(authorization, forHTTPHeaderField: "Authorization") }
            if let accept { req.setValue(accept, forHTTPHeaderField: "Accept") }
            if from > 0 { req.setValue("bytes=\(from)-", forHTTPHeaderField: "Range") }
            let task = Get.session.dataTask(with: req)
            (Get.session.delegate as! Router).add(task, self)
            task.resume()
            done.wait()
            return status
        }
    }

    // Bearer realm="...",service="...",scope="..."
    static func bearerFields(_ challenge: String) -> [String: String]? {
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
        return fields
    }

    static func fetchToken(_ challenge: String) -> String? {
        guard let fields = bearerFields(challenge), let realm = fields["realm"], realm.hasPrefix("https://"), var u = URLComponents(string: realm) else { return nil }
        u.queryItems = [URLQueryItem(name: "service", value: fields["service"] ?? ""), URLQueryItem(name: "scope", value: fields["scope"] ?? "")]
        let g = Get(.memory)
        guard let url = u.url?.absoluteString, g.run(url, authorization: nil, accept: nil) == 200,
            let j = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any],
            let t = (j["token"] as? String) ?? (j["access_token"] as? String),
            t.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7e }), t.utf8.count < 8192  // it goes into a header
        else { return nil }
        return t
    }

    // GET with a token obtained on the first 401, retried when the connection fails or the server errs
    final class Client {
        let ref: Store.Ref
        private var authorization: String?
        private let authorize: ((String) throws -> String)?
        var plain = false  // a loopback registry that did not answer HTTPS: plain HTTP from then on
        init(_ ref: Store.Ref, authorize: ((String) throws -> String)? = nil) {
            self.ref = ref
            self.authorize = authorize
        }

        // file: where the content goes, holding from.offset bytes of it already (hashed into from.hasher); a
        // fetch cut off is taken up again where the file ends, with a Range
        func get(_ url: String, accept: String?, limit: UInt64? = nil, file: FileHandle? = nil, from: (offset: UInt64, hasher: SHA256)? = nil) throws -> Get {
            var g: Get? = nil
            var whole = false  // a range refused once: the server's ranges are not gone back to, every fetch from the start
            // HTTPS first; a registry on loopback that does not speak it is tried over HTTP, as Docker does
            func fetch(_ u: String) throws -> Int {
                var have = from
                if let g, file != nil { have = whole ? nil : (g.written, g.hasher) }
                if let file { try file.truncate(atOffset: have?.offset ?? 0) }  // (a write cut short: the file ends where the hash does)
                let n = Get(file.map { .file($0) } ?? .memory, limit: limit, from: have.flatMap { $0.offset > 0 ? $0 : nil })
                n.plainHTTP = ref.loopback
                n.loopbackOnly = ref.loopback
                g = n
                return n.run(u, authorization: authorization, accept: accept)
            }
            func address(_ u: String) -> String { plain && u.hasPrefix("https://") ? "http://" + u.dropFirst(8) : u }
            // Four failures in a row end it. One that took a file further than it has been does not count (the
            // blob is so long: that ends too; a server that ignores the range and starts over gets no further).
            var failures = 0
            var furthest = from?.offset ?? 0
            var authorized = false
            while failures < 4 {
                if failures > 0 { sleep(UInt32(failures * 2)) }
                var st = try fetch(address(url))
                if st == 0 && g!.rangeRefused && !whole {  // (the file is no start of it: all of it, at once, measured from nothing)
                    whole = true
                    furthest = 0
                    st = try fetch(address(url))
                }
                if st == 0 && ref.loopback && !plain {
                    plain = true
                    st = try fetch(address(url))
                }
                if st == 401 && !authorized {  // a token on the first 401, then the same fetch again, its file as it is
                    authorized = true
                    if let authorize {
                        authorization = try authorize(g!.challenge)
                    } else if let token = Registry.fetchToken(g!.challenge) {
                        authorization = "Bearer " + token
                    } else {
                        return g!
                    }
                    continue
                }
                let further = file != nil && g!.written > furthest
                if further { furthest = g!.written }
                if st == 206 && g!.more {  // (the server sent part of the rest: the rest of it next)
                    failures = further ? 0 : failures + 1
                    continue
                }
                if st != 0 && st < 500 && st != 429 { break }  // (429: the registry's rate limit; waiting helps)
                failures = further ? 0 : failures + 1  // (one that got further: again at once)
            }
            return g!
        }

        // a blob into blobs/sha256/<hex>, verified; nothing cached is trusted unverified
        // size: what the manifest declared; more than that is not read
        // What a pull that was stopped left of it (blobs/sha256/<hex>.part.<pid> of a pid gone) is taken up:
        // read again for its hash, and fetched on from where it ends. directory: another store's blobs
        // (Windows archives, which are kept); a file already there stays until the verified one replaces it
        func blob(_ digest: String, size: UInt64?, directory: String? = nil) throws -> String {
            guard Store.validDigest(digest) else { throw Failure("refusing digest \(digest.prefix(80))") }
            let dir = directory ?? "\(Store.home)/blobs/sha256"
            Store.mkdirs(dir)
            let hex = String(digest.dropFirst(7))
            let path = "\(dir)/\(hex)"
            if directory == nil { unlink(path) }
            let tmp = "\(path).part.\(getpid())"
            unlink(tmp)
            Registry.adoptPart(dir: dir, hex: hex, to: tmp)
            let fd = open(tmp, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
            if fd < 0 { throw Failure("\(tmp): \(String(cString: strerror(errno)))") }
            let fh = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? fh.close() }
            let from = Registry.prefix(fh, limit: min(size ?? Registry.maxBlob, Registry.maxBlob))
            let url = "\(ref.base)/v2/\(ref.repo)/blobs/\(digest)"
            var g = try get(url, accept: nil, limit: size, file: fh, from: from)
            var got = Store.hex(g.hasher.finalize())
            if g.status == 206 && got != hex {  // what the file had was not the blob's start after all: the whole of it
                try fh.truncate(atOffset: 0)
                g = try get(url, accept: nil, limit: size, file: fh)
                got = Store.hex(g.hasher.finalize())
            }
            if (g.status != 200 && g.status != 206) || got != hex {
                unlink(tmp)
                throw Failure("blob \(digest.prefix(19)): \(g.status != 200 && g.status != 206 ? "download failed" : "digest mismatch")")
            }
            if rename(tmp, path) != 0 { throw Failure("\(path): \(String(cString: strerror(errno)))") }
            return path
        }
    }

    // a part of blob <hex> a pull that is gone left: renamed to tmp, the newest if several
    static func adoptPart(dir: String, hex: String, to tmp: String) {
        var best: (String, Int)? = nil
        for name in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] where name.hasPrefix("\(hex).part.") {
            guard let pid = pid_t(name.dropFirst(hex.count + 6)), kill(pid, 0) != 0 && errno == ESRCH else { continue }
            var st = stat()
            guard lstat("\(dir)/\(name)", &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { continue }
            if best.map({ st.st_mtimespec.tv_sec > $0.1 }) ?? true { best = (name, st.st_mtimespec.tv_sec) }
        }
        if let best { rename("\(dir)/\(best.0)", tmp) }
    }

    // what a file holds already, and its hash; one longer than the blob may be is emptied
    static func prefix(_ fh: FileHandle, limit: UInt64) -> (offset: UInt64, hasher: SHA256)? {
        var h = SHA256()
        var n: UInt64 = 0
        var buf = [UInt8](repeating: 0, count: 1 << 20)  // (one buffer: FileHandle's reads would pile up until the pool drains)
        let fd = fh.fileDescriptor
        if lseek(fd, 0, SEEK_SET) < 0 { n = limit + 1 }
        while n <= limit {
            let got = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if got < 0 && errno == EINTR { continue }
            if got < 0 { n = limit + 1 }
            if got <= 0 { break }
            n += UInt64(got)
            if n > limit { break }
            buf.withUnsafeBytes { h.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[0..<got])) }
        }
        if n == 0 || n > limit {
            try? fh.truncate(atOffset: 0)
            return nil
        }
        return (n, h)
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
    // what pulls that were killed left: i/<id>.tmp.<pid>, and blobs/sha256/<hex>.part.<pid> a day old, of pids gone
    static func sweep() {
        for (dir, mark) in [("\(Store.home)/i", ".tmp."), ("\(Store.home)/blobs/sha256", ".part.")] {
            for name in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] {
                guard let r = name.range(of: mark, options: .backwards), let pid = pid_t(name[r.upperBound...]) else { continue }
                guard kill(pid, 0) != 0 && errno == ESRCH else { continue }
                // a blob's part stays a day, for a pull of it again to take up
                var st = stat()
                if mark == ".part.", lstat("\(dir)/\(name)", &st) == 0, time(nil) - st.st_mtimespec.tv_sec < 86400 { continue }
                Store.rmrf("\(dir)/\(name)")
            }
        }
    }

    // An image of another OS (windows/amd64): its manifest and config, verified, without its layers.
    // The Linux store and its importer never see it.
    public static func inspectManifest(_ reference: String, os: String, arch: String, version: String? = nil) throws -> Data {
        let image = try metadata(reference, os: os, arch: arch, version: version)
        return try JSONSerialization.data(
            withJSONObject: ["platform": image.platform, "manifest": image.manifest] as [String: Any], options: [.prettyPrinted, .sortedKeys])
    }

    static func metadata(_ reference: String, os: String, arch: String, version: String? = nil) throws
        -> (client: Client, platform: [String: String], manifest: [String: Any], raw: Data, config: Data)
    {
        let c = Client(Store.Ref(reference))
        let selected = try foreignManifest(c, reference: reference, os: os, arch: arch, version: version)
        let desc = selected.document["config"] as? [String: Any]
        guard let digest = desc?["digest"] as? String, Store.validDigest(digest) else { throw Failure("\(reference): bad config digest") }
        let ref = c.ref
        let g = try c.get("\(ref.base)/v2/\(ref.repo)/blobs/\(digest)", accept: nil, limit: size(desc))
        guard g.status == 200, Store.sha256(g.body) == digest.dropFirst(7),
            let config = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any],
            config["os"] as? String == os, config["architecture"] as? String == arch
        else { throw Failure("\(reference): invalid config or platform mismatch") }
        let build = config["os.version"] as? String ?? selected.version
        if let expected = version ?? selected.version, build != expected { throw Failure("\(reference): OS version mismatch") }
        var platform = ["os": os, "architecture": arch]
        platform["os.version"] = build
        return (c, platform, selected.document, selected.raw, g.body)
    }

    // the manifest of os/arch (and os.version, when given), through an index when the reference names one
    private static func foreignManifest(_ c: Client, reference refstr: String, os: String, arch: String, version: String?)
        throws -> (document: [String: Any], version: String?, raw: Data)
    {
        let ref = c.ref
        var g = try c.get("\(ref.base)/v2/\(ref.repo)/manifests/\(ref.tag)", accept: acceptAny)
        guard g.status == 200 else { throw Failure("\(refstr): manifest request failed (HTTP \(g.status))") }
        if ref.tag.hasPrefix("sha256:") && !(Store.validDigest(ref.tag) && Store.sha256(g.body) == ref.tag.dropFirst(7)) {
            throw Failure("\(refstr): manifest digest mismatch")
        }
        guard let m = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any] else { throw Failure("\(refstr): unreadable manifest") }
        guard let list = m["manifests"] as? [[String: Any]] else { return (m, nil, g.body) }
        for entry in list {
            guard let p = entry["platform"] as? [String: Any], p["os"] as? String == os, p["architecture"] as? String == arch else { continue }
            let build = p["os.version"] as? String
            if let version, build != version { continue }
            let variant = p["variant"] as? String ?? ""
            if arch == "amd64" && !variant.isEmpty && variant != "v1" { continue }
            guard let pick = entry["digest"] as? String, Store.validDigest(pick) else { throw Failure("\(refstr): bad manifest digest") }
            g = try c.get("\(ref.base)/v2/\(ref.repo)/manifests/\(pick)", accept: acceptAny, limit: size(entry))
            guard g.status == 200 else { throw Failure("\(refstr): manifest request failed (HTTP \(g.status))") }
            guard Store.sha256(g.body) == pick.dropFirst(7) else { throw Failure("\(refstr): manifest digest mismatch") }
            guard let mm = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any] else { throw Failure("\(refstr): unreadable manifest") }
            return (mm, build, g.body)
        }
        throw Failure("\(refstr) has no \(os)/\(arch)\(version.map { " \($0)" } ?? "") image")
    }

    @discardableResult
    public static func pull(_ refstr: String, arch want: String? = nil) throws -> String {
        let resolved = try resolveImage(refstr, arch: want)
        Store.setRef(refstr, resolved.id, arch: Store.arch(ofImage: resolved.dir), digest: resolved.digest)
        return resolved.id
    }

    // Policy checks need the digest of the manifest (or index) named by the
    // client, and must not move a local tag before the decision is known.
    static func resolveImage(_ refstr: String, arch want: String?) throws -> (id: String, dir: String, digest: String) {
        sweep()
        var ref = Store.Ref(refstr)
        // The upstream integration mirror serves pinned Docker Hub tags. Keep
        // the local tag unchanged and verify the pinned manifest as usual.
        if ref.registry == "registry-1.docker.io", !ref.tag.hasPrefix("sha256:"),
            let json = ProcessInfo.processInfo.environment["DOCKLESS_TEST_IMAGE_PINS"]
        {
            let pins = try JSONDecoder().decode([String: String].self, from: Data(json.utf8))
            let key = "\(ref.repo):\(ref.tag)"
            if let pin = pins[want.map { "\($0)/" + key } ?? key] {
                let target = Store.Ref(pin)
                guard target.registry == ref.registry, Store.validDigest(target.tag) else { throw Failure("invalid test image pin") }
                ref = target
            }
        }
        let c = Client(ref)
        var g = try c.get("\(ref.base)/v2/\(ref.repo)/manifests/\(ref.tag)", accept: acceptAny)
        guard g.status == 200 else { throw Failure("\(refstr): manifest request failed (HTTP \(g.status))") }
        if ref.tag.hasPrefix("sha256:") && !(Store.validDigest(ref.tag) && Store.sha256(g.body) == ref.tag.dropFirst(7)) {
            throw Failure("\(refstr): manifest digest mismatch")
        }
        let digest = "sha256:" + Store.sha256(g.body)
        guard var m = try? JSONSerialization.jsonObject(with: g.body) as? [String: Any] else { throw Failure("\(refstr): unreadable manifest") }
        var allowed = want.map { [$0] } ?? arches  // what the image's config may say it is
        if let list = m["manifests"] as? [[String: Any]] {  // an index: the architecture asked for, else in preference order
            let entry = allowed.lazy.compactMap { a in
                list.first { e in
                    let p = e["platform"] as? [String: Any]
                    let v = p?["variant"] as? String ?? ""
                    // arm64 whatever its variant, as before amd64 was; amd64's v2 and later need CPU features
                    // FEX may not give
                    return p?["os"] as? String == "linux" && p?["architecture"] as? String == a && (a == "arm64" || v.isEmpty || (a == "amd64" && v == "v1"))
                }
            }.first
            let pick = entry?["digest"] as? String
            guard let pick else {
                throw Failure("\(refstr) has no image for \(allowed.map { "linux/\($0)" }.joined(separator: " or "))")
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
        return (id, dir, digest)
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
        guard j["os"] as? String ?? "linux" == "linux", allowed.contains(a), a == "arm64" || v.isEmpty || arch(platform: said) != nil else {
            throw Failure("the image is \(said), not \(allowed.map { "linux/\($0)" }.joined(separator: " or "))")
        }
    }

    static func pullLayers(_ c: Client, dir: String, cfg: String, cfgSize: UInt64?, digests: [String], sizes: [UInt64?], arches: [String] = Registry.arches) throws {
        let cfgBlob = try c.blob(cfg, size: cfgSize)
        try importBlobs(dir: dir, cfg: cfg, cfgBlob: cfgBlob, digests: digests, sizes: sizes, arches: arches) {
            try c.blob($0, size: $1)
        }
    }

    // The caller owns the config and supplies verified disposable layer blobs.
    static func importBlobs(
        dir: String, cfg: String, cfgBlob: String, digests: [String], sizes: [UInt64?], arches: [String],
        fetch: (String, UInt64?) throws -> String
    ) throws {
        guard sizes.count == digests.count, !digests.contains(cfg) else { throw Failure("invalid layer descriptors") }
        guard let data = FileManager.default.contents(atPath: cfgBlob), let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let diffs = ((j["rootfs"] as? [String: Any])?["diff_ids"] as? [Any])?.compactMap({ $0 as? String }), diffs.count == digests.count,
            diffs.allSatisfy(Store.validDigest)
        else { throw Failure("the image's config does not name its layers") }
        try checkArch(data, arches)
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
                if Layers.chainOK(chain) && Store.exists(Store.home + "/tar-metadata/" + diffs[i].dropFirst(7)) { return }  // (one of another format, 0.2's say, is made again)
                warn("dockless: layer \(i + 1)/\(digests.count) \(d.prefix(19))")
                let lb = try fetch(d, sizes[i])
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
