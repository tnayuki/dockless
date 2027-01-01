import Foundation
import SwiftProtobuf
import Testing

@testable import DklCore

struct RegistrySessionAuthTests {
    @Test func validatesBuildImageReferences() throws {
        let digest = "sha256:" + String(repeating: "a", count: 64)
        for ref in ["alpine", "docker.io/library/alpine:3", "localhost:5000/example/tool:1", "ghcr.io/a/b:1@" + digest, "[::1]:5000/example/tool"] {
            try RegistrySessionAuth.validateReference(ref)
        }
        for ref in [
            "https://registry.example/repo", "user@registry.example/repo", "registry.example/a/../b", "registry.example/invalid?query", "registry.example/repo#frag",
            "registry.example/a%2Fb", "registry.example/repo@", "registry.example/repo:!@" + digest,
        ] {
            #expect(throws: Failure.self) { try RegistrySessionAuth.validateReference(ref) }
        }
    }

    @Test func scopesAuthenticationToSelectedRepository() throws {
        let ref = Store.Ref("registry.example:5000/team/image:latest")
        let origin = URL(string: "https://registry.example:5000")!
        let challenge = #"Bearer realm="https://registry.example:5000/token",service="registry",scope="repository:unrelated/image:pull,push""#
        let pull = try RegistrySessionAuth.tokenRequest(challenge, reference: ref, origin: origin, pullOnly: true)
        #expect(pull.host == "registry.example:5000")
        #expect(pull.realm == "https://registry.example:5000/token")
        #expect(pull.service == "registry")
        #expect(pull.scopes == ["repository:team/image:pull"])
        let push = try RegistrySessionAuth.tokenRequest(challenge, reference: ref, origin: origin, pullOnly: false)
        #expect(push.scopes == ["repository:team/image:pull,push"])

        for realm in [
            "http://registry.example:5000/token", "https://registry.example/token", "https://evil.example:5000/token",
            "https://user@registry.example:5000/token", "https://registry.example:5000/token#fragment", "https://auth.docker.io/token",
        ] {
            #expect(throws: Failure.self) {
                try RegistrySessionAuth.tokenRequest("Bearer realm=\"\(realm)\"", reference: ref, origin: origin, pullOnly: true)
            }
        }
        let foreign = URL(string: "https://evil.example:5000")!
        #expect(throws: Failure.self) {
            try RegistrySessionAuth.tokenRequest(#"Bearer realm="https://evil.example:5000/token""#, reference: ref, origin: foreign, pullOnly: true)
        }
    }

    @Test func trustsOnlyConfiguredTokenOrigins() throws {
        let ref = Store.Ref("registry.example/org/project")
        let mapping = "other.example=https://different.example,registry.example=https://tokens.example"
        func request(_ realm: String) throws -> Bk_FetchTokenRequest {
            try RegistrySessionAuth.tokenRequest(
                "Bearer realm=\"\(realm)\"", reference: ref, origin: URL(string: ref.base)!, pullOnly: true, services: mapping)
        }
        let allowed = try request("https://tokens.example/jwt/auth")
        #expect(allowed.scopes == ["repository:org/project:pull"])
        for url in ["https://different.example/token", "https://tokens.example:8443/token", "http://tokens.example/token", "https://user@tokens.example/token"] {
            #expect(throws: Failure.self) { try request(url) }
        }
    }

    @Test func dockerHubAndLoopbackRealms() throws {
        let hub = Store.Ref("alpine")
        let origin = URL(string: hub.base)!
        let request = try RegistrySessionAuth.tokenRequest(
            #"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#,
            reference: hub, origin: origin, pullOnly: true
        )
        #expect(request.host == "registry-1.docker.io")
        #expect(request.scopes == ["repository:library/alpine:pull"])
        let local = Store.Ref("localhost:5000/private")
        let http = URL(string: "http://localhost:5000")!
        #expect(
            try RegistrySessionAuth.tokenRequest(
                #"Bearer realm="http://localhost:5000/token""#, reference: local, origin: http, pullOnly: true
            ).host == "localhost:5000")
        #expect(throws: Failure.self) {
            try RegistrySessionAuth.tokenRequest(#"Bearer realm="http://127.0.0.1:5000/token""#, reference: local, origin: http, pullOnly: true)
        }
    }

    @Test func headersAndRedirects() throws {
        let credentials = Bk_CredentialsResponse.with {
            $0.username = "test-user"
            $0.secret = "test-password"
        }
        #expect(try RegistrySessionAuth.basic(credentials) == "Basic " + Data("test-user:test-password".utf8).base64EncodedString())
        #expect(try RegistrySessionAuth.bearer("valid-token") == "Bearer valid-token")
        #expect(throws: Failure.self) { try RegistrySessionAuth.bearer("bad\r\nheader") }

        let get = Registry.Get(.memory)
        get.protectAuthorization = true
        var original = URLRequest(url: URL(string: "https://registry.example/v2/repo/blobs/digest")!)
        original.setValue("Bearer dummy", forHTTPHeaderField: "Authorization")
        var same = original
        same.url = URL(string: "https://registry.example/new")
        #expect(get.redirect(from: original, to: same)?.value(forHTTPHeaderField: "Authorization") == "Bearer dummy")
        var foreign = original
        foreign.url = URL(string: "https://storage.example/blob")
        let redirected = try #require(get.redirect(from: original, to: foreign))
        #expect(redirected.value(forHTTPHeaderField: "Authorization") == nil)
        foreign.url = URL(string: "http://registry.example/blob")
        #expect(get.redirect(from: original, to: foreign) == nil)
        foreign.url = URL(string: "https://someone@registry.example/blob")
        #expect(get.redirect(from: original, to: foreign) == nil)
    }
}
