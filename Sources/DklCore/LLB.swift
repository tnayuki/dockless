// BuildKit solver/pb/ops.proto. Keep the original serialized Op as its identity,
// including fields omitted by a re-encoding. Reject unsupported wire types.
import Foundation

struct LLBMessage {
    private let data: Data
    private var bytes: [Int: [(start: Int, value: Range<Int>)]] = [:]
    private var numbers: [Int: Int] = [:]

    init(_ data: Data) throws {
        self.data = data
        var offset = data.startIndex
        func varint() throws -> UInt64 {
            var n: UInt64 = 0
            for shift in stride(from: 0, through: 63, by: 7) {
                guard offset < data.endIndex else { throw Failure("LLB: truncated varint") }
                let b = data[offset]
                offset += 1
                guard shift < 63 || b <= 1 else { throw Failure("LLB: varint overflow") }
                n |= UInt64(b & 127) << shift
                if b < 128 { return n }
            }
            throw Failure("LLB: invalid varint")
        }
        var count = 0
        while offset < data.endIndex {
            let start = offset
            let tag = try varint()
            count += 1
            guard tag >= 8, tag <= UInt32.max, count <= 65536 else { throw Failure("LLB: invalid or oversized message") }
            let field = Int(tag >> 3)
            switch tag & 7 {
            case 0:
                guard numbers[field] == nil, bytes[field] == nil else { throw Failure("LLB: repeated scalar") }
                numbers[field] = Int(truncatingIfNeeded: try varint())
            case 2:
                let size = try varint()
                guard numbers[field] == nil, size <= UInt64(data.endIndex - offset) else { throw Failure("LLB: bad field length") }
                bytes[field, default: []].append((start, offset..<(offset + Int(size))))
                offset += Int(size)
            default: throw Failure("LLB: unsupported wire type")
            }
        }
    }

    func check(_ strings: Set<Int>, _ scalars: Set<Int> = [], file: String = #fileID, line: Int = #line) throws {
        guard strings.isSuperset(of: bytes.keys), scalars.isSuperset(of: numbers.keys) else {
            throw Failure("LLB: unsupported fields \(Set(bytes.keys).subtracting(strings)) / \(Set(numbers.keys).subtracting(scalars)) at \(file):\(line)")
        }
    }

    func int(_ field: Int) -> Int { numbers[field] ?? 0 }
    func hasInt(_ field: Int) -> Bool { numbers[field] != nil }
    func all(_ field: Int) -> [Data] { bytes[field]?.map { data[$0.value] } ?? [] }

    // Preserve every other field byte-for-byte, including its wire order.
    func replacing(_ field: Int, _ transform: (Data) throws -> Data?) rethrows -> Data {
        guard let spans = bytes[field] else { return data }
        var result = Data()
        func append(_ value: Int) {
            var n = value
            while n >= 128 {
                result.append(UInt8(n & 127) | 128)
                n >>= 7
            }
            result.append(UInt8(n))
        }
        var start = data.startIndex
        for span in spans {
            result.append(data[start..<span.start])
            if let value = try transform(data[span.value]) {
                append(field << 3 | 2)
                append(value.count)
                result.append(value)
            }
            start = span.value.upperBound
        }
        result.append(data[start...])
        return result
    }
    func one(_ field: Int) throws -> Data {
        let values = all(field)
        guard values.count == 1 else { throw Failure("LLB: expected one field \(field)") }
        return values[0]
    }
    func message(_ field: Int) throws -> Self { try Self(one(field)) }
    static func string(_ data: Data) throws -> String {
        guard !data.contains(0), let s = String(data: data, encoding: .utf8) else { throw Failure("LLB: invalid string") }
        return s
    }
    func text(_ field: Int) throws -> String { try Self.string(one(field)) }
}

struct LLBGraph {
    struct Vertex {
        let digest: String
        let op: LLBMessage
        let inputs: [String]
        let kind: Int
    }
    var vertices: [Vertex]
    var rewritten: [String: String] = [:]
    var names: [String: String] = [:]
    var uncached = Set<String>()

    init(_ data: Data) throws {
        guard data.count <= 64 << 20 else { throw Failure("LLB: definition exceeds 64 MiB") }
        let definition = try LLBMessage(data)
        try definition.check([1, 2, 3])
        for raw in definition.all(2) {
            let entry = try LLBMessage(raw)
            let metadata = try entry.message(2)
            try metadata.check([2, 4, 5, 6], [1])
            for raw in metadata.all(2) {
                let pair = try LLBMessage(raw)
                if try pair.text(1) == "llb.customname" { names[try entry.text(1)] = try pair.text(2) }
            }
            if metadata.int(1) != 0 { uncached.insert(try entry.text(1)) }
        }
        let ops = definition.all(1)
        guard let result = ops.last, ops.count <= 4096 else { throw Failure("LLB: empty or oversized definition") }
        var byDigest: [String: Data] = [:]
        for op in ops.dropLast() { byDigest["sha256:" + Store.sha256(op)] = op }
        func inputs(_ op: LLBMessage) throws -> [String] {
            try op.all(1).map {
                let input = try LLBMessage($0)
                try input.check([1], [2])
                let digest = try input.text(1)
                guard input.int(2) == 0, byDigest[digest] != nil else { throw Failure("LLB: missing input or unsupported output index") }
                return digest
            }
        }
        let output = try LLBMessage(result)
        try output.check([1])
        var pending = try inputs(output)
        guard pending.count == 1 else { throw Failure("LLB: expected one result") }
        var ordered: [Vertex] = []
        var visited = Set<String>()
        var visiting: [String: Vertex] = [:]
        while let digest = pending.last {
            if visited.contains(digest) {
                pending.removeLast()
                continue
            }
            if let v = visiting.removeValue(forKey: digest) {
                guard v.inputs.allSatisfy(visited.contains) else { throw Failure("LLB: dependency cycle") }
                ordered.append(v)
                visited.insert(digest)
                pending.removeLast()
                continue
            }
            let op = try LLBMessage(byDigest[digest]!)
            try op.check([1, 2, 3, 4, 10, 11])
            let kinds = (2...4).filter { !op.all($0).isEmpty }
            guard kinds.count == 1 else { throw Failure("LLB: expected ExecOp, SourceOp or FileOp") }
            if !op.all(11).isEmpty { try op.message(11).check([]) }
            let deps = try inputs(op)
            visiting[digest] = Vertex(digest: digest, op: op, inputs: deps, kind: kinds[0])
            pending += deps.reversed()
        }
        vertices = ordered
    }
}
