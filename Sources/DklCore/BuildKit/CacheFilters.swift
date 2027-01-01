import Foundation

// BuildKit's Control requests use durations in nanoseconds and containerd's filter
// syntax (a comma inside one filter means AND; multiple filter strings mean OR).
struct CacheFilter {
    private var groups: [[(Bk_Usage) -> Bool]] = []
    let cutoff: Date?

    init(_ raw: [String] = [], age: Int = 0, now: Date = Date()) throws {
        guard age >= 0 else { throw Failure("invalid cache age limit") }
        cutoff = age == 0 ? nil : now.addingTimeInterval(-Double(age) / 1e9)
        for group in raw {
            // Buildx sends a single empty filter string for no filter.
            if group.isEmpty && raw.count == 1 { continue }
            groups.append(try Self.selectors(group).map(Self.selector))
        }
    }

    var unrestricted: Bool { groups.isEmpty && cutoff == nil }

    func matches(_ record: Bk_Usage) -> Bool {
        if let cutoff, record.hasLastUsed, Self.date(record.lastUsed) > cutoff { return false }
        return groups.isEmpty || groups.contains { $0.allSatisfy { $0(record) } }
    }

    static func date(_ timestamp: Bk_Timestamp) -> Date {
        Date(timeIntervalSince1970: Double(timestamp.seconds) + Double(timestamp.nanos) / 1e9)
    }

    static func timestamp(_ date: Date) -> Bk_Timestamp {
        let seconds = floor(date.timeIntervalSince1970)
        return Bk_Timestamp.with {
            $0.seconds = Int64(seconds)
            $0.nanos = Int32(min(999_999_999, (date.timeIntervalSince1970 - seconds) * 1e9))
        }
    }

    private static func selectors(_ group: String) throws -> [String] {
        var parts: [String] = []
        var start = group.startIndex
        var quoted = false
        var escaped = false
        for i in group.indices {
            let c = group[i]
            if escaped {
                escaped = false
            } else if c == "\\" && quoted {
                escaped = true
            } else if c == "\"" {
                quoted.toggle()
            } else if c == "," && !quoted {
                parts.append(String(group[start..<i]))
                start = group.index(after: i)
            }
        }
        guard !quoted, !escaped else { throw Failure("unterminated cache filter value") }
        parts.append(String(group[start...]))
        return parts
    }

    private static func selector(_ raw: String) throws -> (Bk_Usage) -> Bool {
        let text = raw.trimmingCharacters(in: .whitespaces)
        let end = text.firstIndex { "=!~".contains($0) } ?? text.endIndex
        let key = String(text[..<end]).trimmingCharacters(in: .whitespaces)
        let suffix = text[end...]
        let boolean: ((Bk_Usage) -> Bool)?
        switch key {
        case "inuse": boolean = { $0.inUse }
        case "mutable": boolean = { $0.mutable }
        case "immutable": boolean = { !$0.mutable }
        case "shared": boolean = { $0.shared }
        case "private": boolean = { !$0.shared }
        default: boolean = nil
        }
        if suffix.isEmpty, let boolean { return boolean }
        guard let op = ["==", "!=", "~="].first(where: { suffix.hasPrefix($0) }) else { throw Failure("invalid cache filter \(key)") }
        let rawValue = suffix.dropFirst(op.count).trimmingCharacters(in: .whitespaces)
        let value: String
        if rawValue.hasPrefix("\"") {
            do { value = try JSONDecoder().decode(String.self, from: Data(rawValue.utf8)) } catch { throw Failure("invalid quoted cache filter value") }
        } else {
            guard !rawValue.contains("\"") else { throw Failure("invalid cache filter value") }
            value = rawValue
        }
        guard !value.isEmpty else { throw Failure("empty cache filter value") }
        if let boolean {
            guard op != "~=", ["true", "false"].contains(value) else { throw Failure("invalid Boolean cache filter \(key)") }
            return { boolean($0) == ((value == "true") == (op == "==")) }
        }
        let field: (Bk_Usage) -> String
        switch key {
        case "id": field = { $0.id }
        case "parents": field = { $0.parents.joined(separator: ";") }
        case "description": field = { $0.detail }
        case "type": field = { $0.kind }
        default: throw Failure("unsupported cache filter \(key)")
        }
        switch op {
        case "==": return { field($0) == value }
        case "!=": return { field($0) != value }
        default:
            let regex = try NSRegularExpression(pattern: value)
            return {
                let text = field($0)
                return regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil
            }
        }
    }
}

struct CachePruneRequest {
    let filter: CacheFilter
    let all: Bool
    let reserved: Int64
    let maximum: Int64
    let minimumFree: Int64

    init(all: Bool) {
        filter = try! CacheFilter()
        self.all = all
        reserved = 0
        maximum = 0
        minimumFree = 0
    }

    init(_ wire: LLBMessage) throws {
        try wire.check([1], [2, 3, 4, 5, 6])
        guard (0...1).contains(wire.int(2)), (3...6).allSatisfy({ wire.int($0) >= 0 }) else {
            throw Failure("invalid cache prune limits")
        }
        filter = try CacheFilter(wire.all(1).map(LLBMessage.string), age: wire.int(3))
        all = wire.int(2) == 1
        reserved = Int64(wire.int(4))
        maximum = Int64(wire.int(5))
        minimumFree = Int64(wire.int(6))
    }

    func target(total: Int64, free: Int64) -> Int64? {
        guard reserved != 0 || maximum != 0 || minimumFree != 0 else { return nil }
        var target = maximum == 0 ? (minimumFree == 0 ? reserved : total) : maximum
        if minimumFree > free { target = min(target, max(0, total - (minimumFree - free))) }
        return max(target, reserved)
    }
}
