import Foundation
import SwiftProtobuf

// Registry credentials belong to the Buildx session, and to exactly one
// registry authority. Never ask the client for a token using a realm selected
// by an unrelated host.
enum RegistrySessionAuth {
    static func validateReference(_ name: String) throws {
        let ref = Store.Ref(name)
        let repo = #"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$"#
        let registry = #"^(?:[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*|\[[0-9a-fA-F:]+\])(?::[0-9]+)?$"#
        let tag = #"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$"#
        guard name.utf8.count <= 512,
            name.utf8.allSatisfy({ (33...126).contains($0) && !"\\?#%".utf8.contains($0) }),
            name.filter({ $0 == "@" }).count <= 1,
            ref.repo.range(of: repo, options: .regularExpression) != nil,
            ref.registry.range(of: registry, options: .regularExpression) != nil,
            name.contains("@") ? Store.validDigest(ref.tag) : ref.tag.range(of: tag, options: .regularExpression) != nil,
            let base = URL(string: ref.base), base.host != nil, base.user == nil, base.password == nil, base.path.isEmpty, base.query == nil, base.fragment == nil
        else { throw Failure("invalid registry build reference") }
        let named = name.prefix { $0 != "@" }.split(separator: "/").last ?? ""
        if let colon = named.lastIndex(of: ":"), named[named.index(after: colon)...].range(of: tag, options: .regularExpression) == nil {
            throw Failure("invalid registry build reference")
        }
    }

    static func basic(_ credentials: Bk_CredentialsResponse) throws -> String {
        guard !credentials.username.isEmpty, !credentials.username.contains(":"), !credentials.secret.isEmpty,
            credentials.username.utf8.count + credentials.secret.utf8.count <= 8192
        else { throw Failure("registry login required") }
        return "Basic " + Data((credentials.username + ":" + credentials.secret).utf8).base64EncodedString()
    }

    static func registryOrigin(_ origin: URL, reference: Store.Ref) -> Bool {
        guard let expected = URL(string: origin.scheme == "http" && reference.loopback ? "http://" + reference.registry : reference.base) else { return false }
        return BuildHTTP.sameOrigin(origin, expected)
    }

    // An operator may explicitly pair a registry with its external auth
    // service. The source of this mapping must never be the build client.
    static func permittedTokenService(_ url: URL, registry: String, mapping: String) -> Bool {
        mapping.split(separator: ",").contains { pair in
            let fields = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard fields.count == 2, fields[0].lowercased() == registry.lowercased(),
                let origin = URL(string: String(fields[1])), origin.scheme == "https", origin.user == nil, origin.password == nil,
                origin.query == nil, origin.fragment == nil, origin.path.isEmpty || origin.path == "/"
            else { return false }
            return BuildHTTP.sameOrigin(url, origin)
        }
    }

    static func tokenRequest(
        _ challenge: String, reference: Store.Ref, origin: URL, pullOnly: Bool,
        services: String = ProcessInfo.processInfo.environment["DOCKLESS_REGISTRY_TOKEN_ORIGINS"] ?? ""
    ) throws -> Bk_FetchTokenRequest {
        guard registryOrigin(origin, reference: reference), challenge.utf8.count <= 16384, challenge.lowercased().hasPrefix("bearer "),
            let fields = Registry.bearerFields(challenge), let realm = fields["realm"],
            let url = URL(string: realm),
            realm.utf8.allSatisfy({ (33...126).contains($0) && $0 != 92 }),
            BuildHTTP.sameOrigin(url, origin)
                || permittedTokenService(url, registry: reference.registry, mapping: services)
                || (reference.registry == "registry-1.docker.io" && BuildHTTP.sameOrigin(url, URL(string: "https://auth.docker.io")!))
        else { throw Failure("unsupported registry authentication realm") }
        return Bk_FetchTokenRequest.with {
            $0.host = reference.registry
            $0.clientID = "dockless"
            $0.realm = realm
            $0.service = fields["service"] ?? ""
            $0.scopes = ["repository:" + reference.repo + (pullOnly ? ":pull" : ":pull,push")]
        }
    }

    static func bearer(_ token: String) throws -> String {
        guard !token.isEmpty, token.utf8.count <= 16384, token.utf8.allSatisfy({ (33...126).contains($0) }) else {
            throw Failure("invalid registry token response")
        }
        return "Bearer " + token
    }

    static func authorization(_ challenge: String, reference: Store.Ref, origin: URL, session: BuildStream, pullOnly: Bool) throws -> String {
        guard registryOrigin(origin, reference: reference) else { throw Failure("invalid registry authentication origin") }
        let service = "/moby.filesync.v1.Auth/"
        if challenge.lowercased().hasPrefix("basic ") {
            let request = Bk_CredentialsRequest.with { $0.host = reference.registry }
            guard let data = try SessionCall.request(session, path: service + "Credentials", message: request) else {
                throw Failure("registry credentials unavailable")
            }
            return try basic(Bk_CredentialsResponse(serializedBytes: data))
        }
        let request = try tokenRequest(challenge, reference: reference, origin: origin, pullOnly: pullOnly)
        if let data = try SessionCall.request(session, path: service + "FetchToken", message: request) {
            return try bearer(Bk_FetchTokenResponse(serializedBytes: data).token)
        }
        // Clients without an auth provider can still read public registries.
        // Use the same bounded scope and refuse token endpoint redirects.
        if pullOnly, let token = Registry.fetchToken(challenge, scope: request.scopes[0], followRedirects: false) { return try bearer(token) }
        throw Failure("registry token unavailable")
    }
}
