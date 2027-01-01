import CDockless
import CryptoKit
import Darwin
import Foundation
import Security

// Every guest connection terminates here, including CONNECT. The request URI
// (rather than a tunnel destination or the requested Host header) is what the
// source policy authorizes. Redirects go back to the guest for a new check.
final class NetworkProxy: @unchecked Sendable {
    typealias Authorize = (String, String) throws -> String
    private let ca: ProxyCertificate
    private let authorize: Authorize
    private let step: BuildStep?
    private let capture: NetworkProxyCapture?
    private let listener: Int32
    let port: UInt16
    var pem: Data { ca.pem }
    private let lock = NSLock()
    private var active = true
    private var clients = Set<Int32>()
    private let requests = DispatchGroup()
    private let tasks = DispatchGroup()
    private let http: URLSession

    private final class Redirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) { completionHandler(nil) }

        func urlSession(
            _ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            // Forward guest-supplied Authorization headers but never answer an
            // authentication challenge with a host credential or identity.
            let method = challenge.protectionSpace.authenticationMethod
            completionHandler(method == NSURLAuthenticationMethodServerTrust ? .performDefaultHandling : .rejectProtectionSpace, nil)
        }
    }

    init(authorize: @escaping Authorize, step: BuildStep?, capture: NetworkProxyCapture? = nil) throws {
        self.authorize = authorize
        self.step = step
        self.capture = capture
        ca = try ProxyCertificate()
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure("cannot open build network proxy") }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = in_addr_t(INADDR_LOOPBACK).bigEndian
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        guard bound == 0, named == 0, fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0, listen(fd, 32) == 0 else {
            close(fd)
            throw Failure("cannot listen for build network proxy")
        }
        listener = fd
        port = UInt16(bigEndian: addr.sin_port)
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0, "ProxyAutoConfigEnable": 0, "ProxyAutoDiscoveryEnable": 0]
        config.timeoutIntervalForRequest = 60
        config.timeoutIntervalForResource = 600
        http = URLSession(configuration: config, delegate: Redirects(), delegateQueue: nil)
        tasks.enter()
        DispatchQueue.global().async { [self] in
            defer { tasks.leave() }
            serve()
        }
    }

    func stop() {
        lock.withLock {
            if active {
                active = false
                for fd in clients { shutdown(fd, SHUT_RDWR) }
            }
        }
        http.invalidateAndCancel()
        tasks.wait()
        requests.wait()
    }

    private func serve() {
        defer { close(listener) }
        while lock.withLock({ active }) {
            var waiting = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            let ready = poll(&waiting, 1, 200)
            if ready == 0 || (ready < 0 && errno == EINTR) { continue }
            guard ready > 0 else { return }
            let fd = accept(listener, nil, nil)
            if fd < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                return
            }
            var yes: Int32 = 1
            var timeout = timeval(tv_sec: 60, tv_usec: 0)
            let ok =
                fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_SETFL, 0) == 0
                && setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size)) == 0
                && setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0
                && setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0
            let taking = lock.withLock {
                guard ok, active, clients.count < 32 else { return false }
                clients.insert(fd)
                return true
            }
            guard taking else {
                close(fd)
                continue
            }
            requests.enter()
            DispatchQueue.global().async { [self] in
                defer {
                    lock.withLock {
                        _ = clients.remove(fd)
                        close(fd)
                    }
                    requests.leave()
                }
                handle(Wire(fd))
            }
        }
    }

    // Forbid URL credentials and fragments and pass the canonical URL that is
    // sent to Foundation to the evaluator. No scheme can switch to a socket,
    // file, or other local resource.
    static func url(_ value: String) throws -> URL {
        guard value.utf8.count <= 16_384, value.utf8.allSatisfy({ (33...126).contains($0) && $0 != 92 }),
            let parts = URLComponents(string: value), ["http", "https"].contains(parts.scheme ?? ""), let host = parts.host, !host.isEmpty,
            host.lowercased() != "buildkit-session", parts.user == nil, parts.password == nil, parts.fragment == nil,
            parts.port.map({ (1...65535).contains($0) }) ?? true, let url = parts.url
        else { throw Failure("invalid build proxy URL") }
        return url
    }

    static func target(_ value: String, method: String, authorize: Authorize) throws -> URL {
        let original = try url(value)
        let evaluated = try authorize(method, original.absoluteString)
        guard method == "GET" || evaluated == original.absoluteString else { throw Failure("proxy URL conversion requires GET") }
        return try url(evaluated)
    }

    static func authorization(_ policy: SourcePolicy?, arch: String) -> Authorize {
        { _, url in
            guard let policy else { return url }
            let source = Bk_SourceOp.with { $0.identifier = url }
            let decision = try policy.resolve(source, arch: arch, allowMeta: false)
            guard decision.op.attrs.isEmpty else { throw Failure("proxy URL conversion does not support attributes") }
            return decision.op.identifier
        }
    }

    // A strict, bounded HTTP/1.x reader. One request per connection suffices;
    // independent requests always receive separate authorization decisions.
    struct Request {
        let method: String
        let target: String
        let headers: [String: String]
        let body: Data?

        private static func token(_ value: String) -> Bool {
            !value.isEmpty && value.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || "!#$%&'*+-.^_`|~".utf8.contains($0) }
        }

        init(_ wire: Wire) throws {
            let first = try wire.line().split(separator: " ", omittingEmptySubsequences: false).map(String.init)
            guard first.count == 3, Self.token(first[0]), !first[1].isEmpty, ["HTTP/1.0", "HTTP/1.1"].contains(first[2]) else {
                throw Failure("invalid proxy request line")
            }
            method = first[0]
            target = first[1]
            var headers = [String: String]()
            var total = 0
            while true {
                let line = try wire.line()
                if line.isEmpty { break }
                total += line.utf8.count
                guard total <= 64 << 10, let colon = line.firstIndex(of: ":") else { throw Failure("invalid proxy request headers") }
                let field = String(line[..<colon]).lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
                guard Self.token(field), value.utf8.allSatisfy({ $0 == 9 || (32...126).contains($0) }) else { throw Failure("invalid proxy request header") }
                if let before = headers[field] {
                    guard !["content-length", "transfer-encoding", "host", "authorization"].contains(field) else { throw Failure("duplicate proxy request header") }
                    headers[field] = before + ", " + value
                } else {
                    headers[field] = value
                }
            }
            self.headers = headers
            guard headers["upgrade"] == nil, headers["transfer-encoding"] == nil || headers["content-length"] == nil else {
                throw Failure("unsupported proxy request framing")
            }
            let limit = 16 << 20
            if method == "CONNECT" {
                guard headers["transfer-encoding"] == nil, headers["content-length"] == nil || headers["content-length"] == "0" else {
                    throw Failure("CONNECT request has a body")
                }
                body = nil
            } else if let encoding = headers["transfer-encoding"] {
                guard encoding.lowercased() == "chunked" else { throw Failure("unsupported proxy transfer encoding") }
                if headers["expect"]?.lowercased() == "100-continue" { try wire.write(Data("HTTP/1.1 100 Continue\r\n\r\n".utf8)) }
                var bytes = Data()
                while true {
                    let field = try wire.line().split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)[0]
                    guard !field.isEmpty, field.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
                        let count = Int(field, radix: 16), count <= limit - bytes.count
                    else { throw Failure("invalid proxy chunk size") }
                    if count == 0 {
                        guard try wire.line().isEmpty else { throw Failure("proxy request trailers unsupported") }
                        break
                    }
                    bytes += try wire.read(count)
                    guard try wire.line().isEmpty else { throw Failure("invalid proxy chunk terminator") }
                }
                body = bytes
            } else if let length = headers["content-length"] {
                guard !length.isEmpty, length.utf8.allSatisfy({ (48...57).contains($0) }), let count = Int(length), count <= limit else {
                    throw Failure("invalid proxy content length")
                }
                if count > 0 && headers["expect"]?.lowercased() == "100-continue" { try wire.write(Data("HTTP/1.1 100 Continue\r\n\r\n".utf8)) }
                body = try wire.read(count)
            } else {
                body = nil
            }
        }
    }

    final class Wire {
        private let fd: Int32
        private var tls: UnsafeMutableRawPointer?
        init(_ fd: Int32) { self.fd = fd }
        deinit { if let tls { dkl_proxy_tls_close(tls) } }
        func encrypt(_ identity: SecIdentity) throws {
            guard let context = dkl_proxy_tls_open(fd, Unmanaged.passUnretained(identity).toOpaque()) else { throw Failure("proxy TLS handshake failed") }
            tls = context
        }
        func read(_ size: Int) throws -> Data {
            var bytes = Data(count: size)
            try bytes.withUnsafeMutableBytes { raw in
                guard size > 0, let base = raw.baseAddress else { return }
                var position = 0
                while position < size {
                    let n =
                        tls.map { dkl_proxy_tls_read($0, base + position, size - position) }
                        ?? recv(fd, base + position, size - position, 0)
                    guard n > 0 else { throw Failure("build proxy disconnected") }
                    position += n
                }
            }
            return bytes
        }
        func line() throws -> String {
            var bytes = Data()
            while bytes.count < 16_384 {
                let b = try read(1)[0]
                if b == 10 {
                    guard bytes.last == 13 else { throw Failure("invalid proxy line ending") }
                    bytes.removeLast()
                    guard let text = String(data: bytes, encoding: .utf8) else { throw Failure("invalid proxy line") }
                    return text
                }
                bytes.append(b)
            }
            throw Failure("proxy request line too long")
        }
        func write(_ data: Data) throws {
            try data.withUnsafeBytes { bytes in
                guard let base = bytes.baseAddress else { return }
                var position = 0
                while position < bytes.count {
                    let n =
                        tls.map { dkl_proxy_tls_write($0, base + position, bytes.count - position) }
                        ?? send(fd, base + position, bytes.count - position, 0)
                    guard n > 0 else { throw Failure("build proxy client disconnected") }
                    position += n
                }
            }
        }
        func status(_ code: Int, _ reason: String) {
            let bytes = Data("HTTP/1.1 \(code) \(reason)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
            try? write(bytes)
        }
    }

    private func handle(_ wire: Wire) {
        do {
            var request = try Request(wire)
            let target: String
            if request.method == "CONNECT" {
                let authority = request.target
                let connect = try Self.url("https://" + authority)
                guard let parts = URLComponents(url: connect, resolvingAgainstBaseURL: false), let host = connect.host,
                    parts.port != nil, parts.path.isEmpty, parts.query == nil
                else { throw Failure("invalid proxy CONNECT destination") }
                let identity = try ca.identity(host: host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")))
                try wire.write(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                try wire.encrypt(identity)
                request = try Request(wire)
                guard request.target.hasPrefix("/"), request.method != "CONNECT" else { throw Failure("invalid TLS proxy request") }
                // Ignore a different Host header inside the tunnel. TLS is
                // for this authority only; the upstream URL fixes its host.
                target = "https://" + authority + request.target
            } else {
                guard request.target.hasPrefix("http://") || request.target.hasPrefix("https://") else { throw Failure("proxy request needs an absolute URL") }
                target = request.target
            }
            let authorized: URL
            do { authorized = try Self.target(target, method: request.method, authorize: authorize) } catch {
                wire.status(403, "Forbidden")
                return
            }
            forward(request, target: authorized, original: target, wire: wire)
        } catch {
            wire.status(502, "Bad Gateway")
        }
    }

    private static let hop = Set(["connection", "proxy-connection", "proxy-authenticate", "proxy-authorization", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade"])
    private static func connectionFields(_ value: String?) -> Set<String> {
        Set((value ?? "").lowercased().split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
    }

    // Resolve a server's relative Location against the actual upstream URL.
    // The guest follows it through a fresh proxy request and policy check.
    static func resolvedRedirect(_ location: String, from target: URL) throws -> (location: String, destination: URL) {
        guard let resolved = URL(string: location, relativeTo: target)?.absoluteURL, var parts = URLComponents(url: resolved, resolvingAgainstBaseURL: false)
        else { throw Failure("invalid proxy redirect") }
        parts.fragment = nil  // a fragment is not sent in the next HTTP request
        guard let value = parts.string else { throw Failure("invalid proxy redirect") }
        return (resolved.absoluteString, try url(value))
    }

    private func forward(_ request: Request, target: URL, original: String, wire: Wire) {
        var upstream = URLRequest(url: target)
        upstream.httpMethod = request.method
        upstream.httpBody = request.body
        let ignore = Self.hop.union(Self.connectionFields(request.headers["connection"])).union(["host", "content-length", "expect", "accept-encoding"])
        for (key, value) in request.headers where !ignore.contains(key) {
            // A converted URL must not receive the old origin's credentials.
            if target.absoluteString != original && ["authorization", "cookie"].contains(key) { continue }
            upstream.setValue(value, forHTTPHeaderField: key)
        }
        upstream.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        let result = Response()
        let completed = DispatchSemaphore(value: 0)
        let started = lock.withLock {
            guard active else { return false }
            let task = http.downloadTask(with: upstream) { file, response, error in
                defer { completed.signal() }
                guard error == nil, let file, let response = response as? HTTPURLResponse else { return }
                do { result.file = try FileHandle(forReadingFrom: file) } catch { return }
                result.response = response
            }
            task.resume()
            return true
        }
        guard started else { return }
        completed.wait()
        guard let response = result.response, let file = result.file else {
            capture?.incomplete(request.method, target, reason: "upstream_error")
            log(request.method, target, 502)
            wire.status(502, "Bad Gateway")
            return
        }
        defer { try? file.close() }
        // Foundation can decompress a response despite Accept-Encoding: identity
        // and leave its original Content-Encoding in the headers. We cannot
        // identify the original bytes reliably; do not forward mismatched data.
        if response.value(forHTTPHeaderField: "Content-Encoding").map({ $0.trimmingCharacters(in: .whitespaces).lowercased() != "identity" }) ?? false {
            capture?.incomplete(request.method, target, reason: "response_transformed")
            log(request.method, target, 502)
            wire.status(502, "Bad Gateway")
            return
        }
        let location = response.value(forHTTPHeaderField: "Location")
        let redirect = location.flatMap { try? Self.resolvedRedirect($0, from: target) }
        let rewriteLocation = target.absoluteString != original && (300..<400).contains(response.statusCode) && location != nil
        if rewriteLocation && redirect == nil {
            capture?.incomplete(request.method, target, reason: "invalid_redirect")
            wire.status(502, "Bad Gateway")
            return
        }
        let length: UInt64
        do {
            length = try file.seekToEnd()
            try file.seek(toOffset: 0)
        } catch {
            capture?.incomplete(request.method, target, reason: "body_read_failed")
            wire.status(502, "Bad Gateway")
            return
        }
        let ignored = Self.hop.union(Self.connectionFields(response.value(forHTTPHeaderField: "Connection"))).union(["content-length"])
        let body = request.method != "HEAD" && response.statusCode != 204 && response.statusCode != 304
        var header = "HTTP/1.1 \(response.statusCode) \(HTTPURLResponse.localizedString(forStatusCode: response.statusCode))\r\n"
        for (key, value) in response.allHeaderFields {
            guard let key = key as? String, let value = value as? String, !ignored.contains(key.lowercased()),
                key.utf8.allSatisfy({ (33...126).contains($0) && $0 != 58 })
            else { continue }
            let forwarded = key.lowercased() == "location" && rewriteLocation ? redirect?.location ?? value : value
            guard forwarded.utf8.allSatisfy({ $0 == 9 || (32...126).contains($0) }) else { continue }
            header += "\(key): \(forwarded)\r\n"
        }
        header += "Content-Length: \(body ? length : 0)\r\nConnection: close\r\n\r\n"
        log(request.method, target, response.statusCode)
        var hash = SHA256()
        do {
            try wire.write(Data(header.utf8))
            if body {
                while let bytes = try file.read(upToCount: 1 << 16), !bytes.isEmpty {
                    try wire.write(bytes)
                    hash.update(data: bytes)
                }
            }
        } catch {
            capture?.incomplete(request.method, target, reason: "body_read_failed")
            return
        }
        guard let capture else { return }
        if request.method != "GET" {
            capture.incomplete(request.method, target, reason: "method_not_materializable")
        } else if request.headers["range"] != nil || response.statusCode == 206 {
            capture.incomplete(request.method, target, reason: "partial_response")
        } else if response.statusCode >= 400 {
            capture.incomplete(request.method, target, reason: "unsuccessful_response")
        } else if (200..<300).contains(response.statusCode) {
            capture.material(target, digest: Store.hex(hash.finalize()))
        } else if let redirect {
            capture.redirect(target, to: redirect.destination)
        } else {
            capture.incomplete(request.method, target, reason: "unsuccessful_response")
        }
    }

    private final class Response: @unchecked Sendable {
        var file: FileHandle?
        var response: HTTPURLResponse?
    }

    private func log(_ method: String, _ url: URL, _ code: Int) {
        // Queries can contain credentials. Do not retain them in build history.
        var parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        parts?.query = nil
        if let text = parts?.string { step?.write(2, Data("proxy network requests:\n- \(method) \(text) -> \(code)\n".utf8)) }
    }
}
