import Foundation
import SwiftProtobuf
import Testing

@testable import DklCore

struct SourceRulesTests {
    private let image = Bk_SourceOp.with { $0.identifier = "docker-image://example.org/a:1" }
    private func rule(_ source: String, _ action: Int32, _ target: String? = nil, match: Int32 = 0) -> Bk_Rule {
        Bk_Rule.with {
            $0.action = action
            $0.selector.identifier = source
            $0.selector.matchType = match
            if let target { $0.updates.identifier = target }
        }
    }

    private func policy(_ rules: [Bk_Rule]) throws -> SourceRules {
        try SourceRules(Bk_Policy.with { $0.rules = rules }.serializedData())
    }

    @Test func conversionChecksRewrittenSource() throws {
        let target = "docker-image://trusted.example/a:1"
        let convert = rule("docker-image://example.org/*:*", 2, "docker-image://trusted.example/${1}:$2")
        let deny = rule("docker-image://*", 1)
        let allow = rule(target, 0, match: 1)
        let permitted = try policy([convert, deny, allow])
        #expect(try SourceRules.apply([permitted], to: image).identifier == target)
        #expect(throws: Failure.self) { try SourceRules.apply([permitted, policy([deny])], to: image) }
        #expect(throws: Failure.self) { try SourceRules.apply([policy([deny, convert])], to: image) }
        #expect(throws: Failure.self) { try SourceRules.apply([policy([convert, rule(target, 2, image.identifier)])], to: image) }
    }

    @Test func sourceAttributesAndRegex() throws {
        var item = rule(#"^docker-image://example\.org/(.*)$"#, 2, "docker-image://mirror.test/${1}", match: 2)
        item.selector.constraints = [
            Bk_AttrConstraint.with {
                $0.key = "image.resolvemode"
                $0.value = "^pull"
                $0.condition = 2
            }
        ]
        let p = try policy([item])
        #expect(try SourceRules.apply([p], to: image) == image)
        var source = image
        source.attrs["image.resolvemode"] = "pull"
        #expect(try SourceRules.apply([p], to: source).identifier == "docker-image://mirror.test/a:1")
        var pin = rule("https://example.org/*", 2, "")
        pin.updates.attrs["http.checksum"] = "sha256:" + String(repeating: "a", count: 64)
        let remote = Bk_SourceOp.with { $0.identifier = "https://example.org/archive" }
        let pinned = try SourceRules.apply([policy([pin])], to: remote)
        #expect(pinned.identifier == remote.identifier && pinned.attrs == pin.updates.attrs)
    }

    @Test func invalidConversionsFailClosed() throws {
        for target in ["local://context", "dockless-image://id", "docker-image://", "docker-image://sha256:abc"] {
            #expect(throws: Failure.self) { try SourceRules.apply([policy([rule("*", 2, target)])], to: image) }
        }
        #expect(throws: Failure.self) { try policy([rule("*", 2)]) }
        #expect(throws: Failure.self) { try policy([rule("*", 9)]) }
        #expect(throws: Failure.self) { try policy([rule("*", 1, match: 9)]) }
        #expect(throws: (any Error).self) { try policy([rule("[", 0, match: 2)]) }
    }

    @Test func boundedRedirects() throws {
        let base = try #require(URL(string: "https://registry.example/repo/upload/"))
        #expect(try BuildHTTP.redirect("../alternate", from: base, hops: 0).path == "/repo/alternate")
        #expect(try BuildHTTP.redirect("https://REGISTRY.example:443/a", from: base, hops: 4).path == "/a")
        for location in [nil, "", "//other.example/upload", "http://registry.example/a", "//registry.example:444/a", "//user@registry.example/a", "/a#x"] {
            #expect(throws: Failure.self) { try BuildHTTP.redirect(location, from: base, hops: 0) }
        }
        #expect(throws: Failure.self) { try BuildHTTP.redirect("/a", from: base, hops: 5) }
    }

    @Test func gitCredentialsAreScopedToAuthority() throws {
        let headers = ["GIT_AUTH_HEADER.git.example:443": Data("Bearer scoped".utf8), "GIT_AUTH_TOKEN": Data("fallback".utf8)]
        #expect(try BuildSources.gitAuthorization("git.example:443", scopedOnly: true) { headers[$0] } == "Bearer scoped")
        #expect(try BuildSources.gitAuthorization("git.example", scopedOnly: true) { headers[$0] } == nil)
        #expect(try BuildSources.gitAuthorization("git.example", scopedOnly: false) { headers[$0] }?.hasPrefix("Basic ") == true)
        #expect(throws: Failure.self) {
            try BuildSources.gitAuthorization("git.example", scopedOnly: true) { $0.hasPrefix("GIT_AUTH_HEADER.") ? Data("a\nb".utf8) : nil }
        }
    }
}
