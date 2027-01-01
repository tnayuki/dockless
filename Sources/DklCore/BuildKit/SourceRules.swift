import Foundation
import SwiftProtobuf

// BuildKit's inline source policies travel on Control.Solve and gateway requests.
// Validate every rule before opening a source, even rules that would not match.
struct SourceRules {
    private struct Rule {
        let rule: Bk_Rule
        let regex: NSRegularExpression?
        let constraints: [(Bk_AttrConstraint, NSRegularExpression?)]

        init(_ value: Bk_Rule) throws {
            let selector = value.selector
            guard value.hasSelector, !selector.identifier.isEmpty, (0...2).contains(value.action),
                value.action != 2 || value.hasUpdates, value.unknownFields.data.isEmpty, selector.unknownFields.data.isEmpty,
                value.updates.unknownFields.data.isEmpty
            else { throw Failure("invalid source policy rule") }
            rule = value
            switch selector.matchType {
            case 0:
                let parts = selector.identifier.components(separatedBy: "*")
                guard parts.count <= 64, !selector.identifier.contains("**") else { throw Failure("invalid source wildcard") }
                let pattern = parts.map(NSRegularExpression.escapedPattern(for:)).joined(separator: "(.*)")
                regex = try NSRegularExpression(pattern: "\\A" + pattern + "\\z")
            case 1: regex = nil
            case 2: regex = try NSRegularExpression(pattern: selector.identifier)
            default: throw Failure("invalid source policy match type")
            }
            constraints = try selector.constraints.map {
                guard (0...2).contains($0.condition), !$0.key.isEmpty, $0.unknownFields.data.isEmpty else { throw Failure("invalid source constraint") }
                return ($0, $0.condition == 2 ? try NSRegularExpression(pattern: $0.value) : nil)
            }
        }

        func matches(_ source: Bk_SourceOp) -> Bool {
            for (constraint, expression) in constraints {
                let value = source.attrs[constraint.key] ?? ""
                if let expression {
                    if expression.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) == nil { return false }
                } else if (constraint.condition == 0) != value.utf8.elementsEqual(constraint.value.utf8) {
                    return false
                }
            }
            let name = source.identifier
            return name.utf8.elementsEqual(rule.selector.identifier.utf8) || regex?.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil
        }

        func convert(_ source: Bk_SourceOp) throws -> Bk_SourceOp {
            var next = source
            let template = rule.updates.identifier
            if !template.isEmpty {
                if let regex {
                    // BuildKit uses both $1 and ${1} for numbered capture groups.
                    let format = template.replacingOccurrences(of: #"\$\{([0-9]+)\}"#, with: #"\$$1"#, options: .regularExpression)
                    let name = source.identifier
                    next.identifier = regex.stringByReplacingMatches(in: name, range: NSRange(name.startIndex..., in: name), withTemplate: format)
                } else {
                    next.identifier = template
                }
            }
            next.attrs.merge(rule.updates.attrs) { _, value in value }
            return next
        }
    }

    private let rules: [Rule]

    init(_ bytes: Data) throws {
        let policy = try Bk_Policy(serializedBytes: bytes)
        guard (0...1).contains(policy.version), policy.unknownFields.data.isEmpty else { throw Failure("unsupported source policy version or field") }
        rules = try policy.rules.map(Rule.init)
    }

    // Conversions restart evaluation from the first policy. Within one policy
    // the last matching allow/deny wins. Separate policies must all allow.
    static func apply(_ policies: [SourceRules], to original: Bk_SourceOp) throws -> Bk_SourceOp {
        var source = original
        evaluate: for _ in 0...20 {
            for policy in policies {
                var denied = false
                for item in policy.rules where item.matches(source) {
                    if item.rule.action == 2 {
                        let next = try item.convert(source)
                        if next != source {
                            try validate(next, replacing: source)
                            source = next
                            continue evaluate
                        }
                    } else {
                        denied = item.rule.action == 1
                    }
                }
                if denied { throw Failure("source denied by policy") }
            }
            return source
        }
        throw Failure("too many source policy conversions")
    }

    // A rewrite must not turn a remote identifier into an internal store ID,
    // a local session input or an agent request.
    static func validate(_ next: Bk_SourceOp, replacing source: Bk_SourceOp) throws {
        let old = source.identifier
        let name = next.identifier
        guard !name.utf8.contains(0), name.utf8.count <= 16384, !next.attrs.contains(where: { $0.key.utf8.contains(0) || $0.value.utf8.contains(0) }) else {
            throw Failure("invalid converted source")
        }
        if old.hasPrefix("docker-image://"), name.hasPrefix("docker-image://") {
            let ref = String(name.dropFirst("docker-image://".count))
            guard !ref.isEmpty, !Store.isID(ref), !ref.contains("://"), !ref.hasPrefix("sha256:") else { throw Failure("invalid converted image") }
            try RegistrySessionAuth.validateReference(ref)
            if let checksum = next.attrs["image.checksum"], !Store.validDigest(checksum) || Store.Ref(ref).tag != checksum {
                throw Failure("converted source image checksum is not pinned")
            }
            return
        }
        if old.hasPrefix("http://") || old.hasPrefix("https://"),
            let url = URL(string: name), url.host != nil, url.user == nil, url.password == nil, url.host?.lowercased() != "buildkit-session",
            URL(string: old)?.host?.lowercased() != "buildkit-session", url.scheme == "https" || (old.hasPrefix("http://") && url.scheme == "http")
        {
            return
        }
        if old.hasPrefix("git://"), name == old, next.attrs["git.fullurl"] == source.attrs["git.fullurl"],
            next.attrs.filter({ $0.key != "git.checksum" }) == source.attrs.filter({ $0.key != "git.checksum" })
        {
            return
        }
        throw Failure("unsupported source policy conversion")
    }
}
