import Foundation
import Synchronization

// Distribution v2 monolithic uploads. Only the final manifest PUT publishes
// the tag. Delegate registry challenges to the requesting Buildx session.
final class RegistryPush: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let base: URL
    private let tag: String
    private let reference: Store.Ref

    init(_ name: String) throws {
        let ref = Store.Ref(name)
        if ProcessInfo.processInfo.environment["DOCKLESS_TEST_LOCAL_PUSH"] == "1" && !ref.loopback {
            throw Failure("test registry must be on loopback")
        }
        let scheme = ref.loopback ? "http" : "https"
        guard !name.contains("@"), ref.repo.range(of: #"^[a-z0-9]+([._/-]+[a-z0-9]+)*$"#, options: .regularExpression) != nil,
            ref.tag.range(of: #"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"#, options: .regularExpression) != nil,
            let url = URL(string: scheme + "://" + ref.registry + "/v2/" + ref.repo + "/"),
            url.host != nil, url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
            url.path == "/v2/" + ref.repo
        else { throw Failure("invalid registry push reference") }
        base = url
        tag = ref.tag
        reference = ref
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func push(_ image: OCIOutput, using mux: BuildStream) throws {
        var auth: String?
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForResource = 600
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        @discardableResult
        func call(
            _ method: String, _ url: URL, _ blob: OCIOutput.Blob? = nil, expect: Int, retry: Bool = true, redirects: Int = 0
        ) throws -> HTTPURLResponse {
            guard BuildHTTP.sameOrigin(url, base) else { throw Failure("registry returned an upload URL outside its origin") }
            var req = URLRequest(url: url)
            req.httpMethod = method
            if let auth { req.setValue(auth, forHTTPHeaderField: "Authorization") }
            req.setValue(blob?.type ?? "application/octet-stream", forHTTPHeaderField: "Content-Type")
            let done = DispatchSemaphore(value: 0)
            let response = Mutex<HTTPURLResponse?>(nil)
            let complete: @Sendable (Data?, URLResponse?, Error?) -> Void = { _, reply, error in
                if error == nil { response.withLock { $0 = reply as? HTTPURLResponse } }
                done.signal()
            }
            let task: URLSessionTask
            if let blob {
                task = session.uploadTask(with: req, fromFile: blob.file, completionHandler: complete)
            } else {
                task = session.dataTask(with: req, completionHandler: complete)
            }
            task.resume()
            done.wait()
            guard let result = response.withLock({ $0 }) else { throw Failure("registry upload failed") }
            // Reopen the body for a 307/308. Letting URLSession redirect would
            // also permit changing a POST to a GET or crossing an origin.
            if [307, 308].contains(result.statusCode) {
                let next = try BuildHTTP.redirect(result.value(forHTTPHeaderField: "Location"), from: url, hops: redirects)
                return try call(method, next, blob, expect: expect, retry: retry, redirects: redirects + 1)
            }
            if retry, result.statusCode == 401, let challenge = result.value(forHTTPHeaderField: "WWW-Authenticate") {
                auth = try RegistrySessionAuth.authorization(challenge, reference: reference, origin: base, session: mux, pullOnly: false)
                return try call(method, url, blob, expect: expect, retry: false, redirects: redirects)
            }
            guard result.statusCode == expect else { throw Failure("registry push: HTTP " + String(result.statusCode)) }
            return result
        }

        for blob in image.blobs.values where ![OCIOutput.manifestType, OCIOutput.indexType].contains(blob.type) {
            let start = base.appendingPathComponent("blobs/uploads", isDirectory: true)
            let response = try call("POST", start, expect: 202)
            guard let location = response.value(forHTTPHeaderField: "Location"), let url = URL(string: location, relativeTo: response.url ?? start)?.absoluteURL,
                var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            else { throw Failure("missing registry upload location") }
            let prior = components.percentEncodedQuery
            components.percentEncodedQuery = (prior.map { $0 + "&" } ?? "") + "digest=" + blob.digest
            guard let destination = components.url else { throw Failure("invalid registry upload location") }
            let body = OCIOutput.Blob(file: blob.file, size: blob.size, digest: blob.digest, type: "application/octet-stream")
            try call("PUT", destination, body, expect: 201)
        }
        let manifests = base.appendingPathComponent("manifests", isDirectory: true)
        if image.root.type == OCIOutput.indexType {
            for manifest in image.manifests {
                try call("PUT", manifests.appendingPathComponent(manifest.digest), manifest, expect: 201)
            }
        }
        try call("PUT", manifests.appendingPathComponent(tag), image.root, expect: 201)
    }
}
