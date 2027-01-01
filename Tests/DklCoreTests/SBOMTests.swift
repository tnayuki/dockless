import Foundation
import Testing

@testable import DklCore

struct SBOMTests {
    private func field(_ index: UInt8, _ text: String) -> Data { field(index, Data(text.utf8)) }
    private func field(_ index: UInt8, _ bytes: Data) -> Data {
        var size = bytes.count
        var data = Data([index << 3 | 2])
        while size >= 128 {
            data.append(UInt8(size & 127) | 128)
            size >>= 7
        }
        data.append(UInt8(size))
        data.append(bytes)
        return data
    }
    private func scalar(_ index: UInt8, _ value: Int) -> Data {
        var number = UInt64(bitPattern: Int64(value))
        var data = Data([index << 3])
        while number >= 128 {
            data.append(UInt8(number & 127) | 128)
            number >>= 7
        }
        data.append(UInt8(number))
        return data
    }
    private func plan(extra: String) throws -> (SBOMPlan?, String) {
        let source = field(3, field(1, "local://context"))
        let digest = "sha256:" + Store.sha256(source)
        func mount(_ input: Int, _ dest: String, _ output: Int, _ type: Int = 0, readonly: Bool = false) -> Data {
            field(2, scalar(1, input) + field(3, dest) + scalar(4, output) + scalar(5, readonly ? 1 : 0) + scalar(6, type))
        }
        let meta = field(1, field(2, "BUILDKIT_SCAN_SOURCE=/run/src/core/sbom") + field(2, "BUILDKIT_SCAN_DESTINATION=/run/out/"))
        let exec =
            meta + mount(0, "/", 0) + mount(0, "/run/src/core/sbom", -1, readonly: true)
            + mount(0, extra, -1, readonly: true) + mount(-1, "/run/out/", 1) + mount(-1, "/tmp", -1, 4)
        let scanner = field(1, field(1, digest)) + field(2, exec)
        let terminal = field(1, field(1, "sha256:" + Store.sha256(scanner)) + scalar(2, 1))
        return (try SBOMPlan(field(1, source) + field(1, scanner) + field(1, terminal)), digest)
    }

    @Test func namedExtrasAndExactContextDefinition() throws {
        let (parsed, digest) = try plan(extra: "/run/src/extras/sbom-context")
        let plan = try #require(parsed)
        #expect(plan.inputs.map(\.name) == ["sbom", "sbom-context"])
        #expect(plan.inputs.allSatisfy { $0.digest == digest })
        let graph = try LLBGraph(plan.subDefinition(digest))
        #expect(graph.vertices.map(\.digest) == [digest])
        #expect(throws: Failure.self) { try self.plan(extra: "/run/src/extras/sbom-../secret") }
        #expect(throws: Failure.self) { try self.plan(extra: "/run/src/core/sbom") }
    }

    @Test func incompleteScannerBundleFails() throws {
        let bundle = try SBOMBundle(coreDigest: nil, expected: ["sbom.spdx.json", "sbom-build.spdx.json"])
        let statement: [String: Any] = ["predicateType": "https://spdx.dev/Document", "predicate": ["spdxVersion": "SPDX-2.3"]]
        let bytes = try JSONSerialization.data(withJSONObject: statement)
        try bytes.write(to: URL(fileURLWithPath: bundle.root + "/sbom.spdx.json"))
        #expect(throws: Failure.self) { try SBOMScanner.predicates(bundle) }
        try bytes.write(to: URL(fileURLWithPath: bundle.root + "/sbom-build.spdx.json"))
        #expect(try SBOMScanner.predicates(bundle).count == 2)
    }
}
