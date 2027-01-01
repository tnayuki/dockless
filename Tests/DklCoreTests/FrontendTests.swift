import Foundation
import SwiftProtobuf
import Testing

@testable import DklCore

struct FrontendTests {
    @Test func gatewaySourceSelection() throws {
        for alias in ["docker/dockerfile:1", "docker.io/docker/dockerfile:1", "index.docker.io/docker/dockerfile:1"] {
            #expect(try DockerfileFrontend.selectImage("gateway.v0", options: ["source": alias]) == DockerfileFrontend.image)
        }
        let digest = "sha256:" + String(repeating: "a", count: 64)
        for ref in ["docker/dockerfile:1.9", "localhost:5000/custom:1", "custom", "ghcr.io/example/frontend:1@" + digest] {
            #expect(try DockerfileFrontend.selectImage("gateway.v0", options: ["source": ref]) == ref)
        }
        for invalid in ["", "http://localhost/frontend", "../frontend", "repo@sha256:abc", "repo:!@" + digest, "repo?malformed"] {
            #expect(throws: Failure.self) { try DockerfileFrontend.selectImage("gateway.v0", options: ["source": invalid]) }
        }
        #expect(throws: Failure.self) { try DockerfileFrontend.selectImage("gateway.v0", options: [:]) }
        #expect(throws: Failure.self) { try DockerfileFrontend.selectImage("gateway.v0", options: ["source": "custom", "devel": "1"]) }
        #expect(throws: Failure.self) { try DockerfileFrontend.selectImage("unknown", options: ["source": "custom"]) }
    }

    @Test func explicitGatewaySelectionAndNestedGuard() throws {
        var request = Bk_GatewaySolve()
        request.frontend = "gateway.v0"
        request.options = ["source": "custom:1", "cmdline": "custom:1"]
        let image = DockerfileFrontend.image
        #expect(try DockerfileFrontend.nestedImage(parent: image, depth: 0, options: [:], request: request) == "custom:1")
        #expect(throws: Failure.self) { try DockerfileFrontend.nestedImage(parent: "another:1", depth: 0, options: [:], request: request) }
        #expect(throws: Failure.self) { try DockerfileFrontend.nestedImage(parent: image, depth: 1, options: [:], request: request) }
        #expect(throws: Failure.self) { try DockerfileFrontend.nestedImage(parent: image, depth: 0, options: ["cmdline": "already"], request: request) }
        request.options.removeValue(forKey: "cmdline")
        #expect(throws: Failure.self) { try DockerfileFrontend.nestedImage(parent: image, depth: 0, options: [:], request: request) }
        request.frontend = "dockerfile.v0"
        #expect(try DockerfileFrontend.nestedImage(parent: "custom:1", depth: 0, options: [:], request: request) == image)
        request.definition = Data([1])
        #expect(throws: Failure.self) { try DockerfileFrontend.nestedImage(parent: "custom:1", depth: 0, options: [:], request: request) }
    }

    @Test func gatewaySessionAndWorkerEnvironment() throws {
        var worker = Bk_Worker()
        worker.id = "worker"
        worker.labels = ["label": "value"]
        worker.platforms = [
            Bk_Platform.with {
                $0.arch = "arm64"
                $0.os = "linux"
            }
        ]
        let env = try DockerfileFrontend.environment(options: ["key": "value=other"], sessionID: "session-id", worker: worker)
        #expect(env.contains("BUILDKIT_SESSION_ID=session-id"))
        #expect(env.contains("BUILDKIT_FRONTEND_OPT_0=key=value=other"))
        let json = try #require(env.first { $0.hasPrefix("BUILDKIT_WORKERS=") })
        let workers = try #require(JSONSerialization.jsonObject(with: Data(json.dropFirst("BUILDKIT_WORKERS=".count).utf8)) as? [[String: Any]])
        #expect(workers.first?["ID"] as? String == "worker")
        #expect(workers.first?["Labels"] as? [String: String] == ["label": "value"])
        #expect(workers.first?["Platforms"] as? [[String: String]] == [["os": "linux", "architecture": "arm64"]])
    }

    @Test func frontendTagStaysPinnedForEachSolve() throws {
        let tag = "test/gateway-image-" + UUID().uuidString.lowercased() + ":1"
        let first = TestEnv.image(tag, config: ["Entrypoint": ["/first"]])
        let images = FrontendImages()
        let sources = BuildSources()
        #expect(try images.resolve(tag, explicit: true, policy: nil, sources: sources, capture: false) == first)
        let second = TestEnv.image(tag, config: ["Entrypoint": ["/second"]])
        defer {
            _ = Store.removeImage(first)
            _ = Store.removeImage(second)
        }
        #expect(first != second)
        #expect(try images.resolve(tag, explicit: true, policy: nil, sources: sources, capture: false) == first)
        #expect(try FrontendImages().resolve(tag, explicit: true, policy: nil, sources: sources, capture: false) == second)
    }
}
