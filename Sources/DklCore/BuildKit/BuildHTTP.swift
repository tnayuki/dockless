import Foundation

// A registry may move an upload and Git hosting services may rename a repository.
// Keep client credentials, request bodies and protocol negotiation on their origin.
enum BuildHTTP {
    static func sameOrigin(_ url: URL, _ origin: URL) -> Bool {
        guard let host = origin.host, let scheme = origin.scheme?.lowercased(), ["https", "http"].contains(scheme) else { return false }
        let port = scheme == "https" ? 443 : 80
        return url.scheme?.lowercased() == scheme && url.host?.lowercased() == host.lowercased()
            && (url.port ?? port) == (origin.port ?? port) && url.user == nil && url.password == nil && url.fragment == nil
    }

    static func redirect(_ location: String?, from url: URL, hops: Int) throws -> URL {
        guard hops < 5, let location, !location.isEmpty, let next = URL(string: location, relativeTo: url)?.absoluteURL,
            next != url, sameOrigin(next, url)
        else { throw Failure("invalid or excessive build redirect") }
        return next
    }

    // Only on a failed smart HTTP fetch. Discover the canonical repository
    // without enabling git's automatic redirects for authenticated requests.
    static func gitRemote(_ remote: String, authorization: String? = nil) throws -> String {
        guard let base = URL(string: remote) else { throw Failure("invalid Git URL") }
        let suffix = "/info/refs"
        var request = base.appendingPathComponent("info/refs").appending(queryItems: [URLQueryItem(name: "service", value: "git-upload-pack")])
        for hop in 0...5 {
            let get = Registry.Get(.memory)
            get.followRedirects = false
            get.plainHTTP = base.scheme == "http"
            let status = get.run(request.absoluteString, authorization: authorization, accept: nil)
            if ![301, 302, 303, 307, 308].contains(status) {
                if hop == 0 { return remote }
                guard var target = URLComponents(url: request, resolvingAgainstBaseURL: false), target.percentEncodedPath.hasSuffix(suffix) else {
                    throw Failure("invalid Git redirect target")
                }
                target.percentEncodedPath.removeLast(suffix.count)
                target.query = nil
                guard let url = target.url, sameOrigin(url, base) else { throw Failure("invalid Git redirect target") }
                return url.absoluteString
            }
            request = try redirect(get.location, from: request, hops: hop)
        }
        throw Failure("too many Git redirects")
    }
}
