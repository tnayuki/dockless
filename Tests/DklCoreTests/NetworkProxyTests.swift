import Darwin
import Foundation
import SwiftProtobuf
import Testing

@testable import DklCore

struct NetworkProxyTests {
    @Test func validatesAndConvertsTheActualURL() throws {
        let origin = "http://example.test/a?x=1"
        let target = "https://mirror.test/b"
        #expect(try NetworkProxy.target(origin, method: "GET") { _, value in value == origin ? target : value }.absoluteString == target)
        #expect(throws: Failure.self) { try NetworkProxy.target(origin, method: "POST") { _, _ in target } }
        for invalid in ["file:///etc/passwd", "http://user:pass@host.test/a", "http://host.test/a#fragment", "http://buildkit-session/file", "http://host.test:0/a"] {
            #expect(throws: Failure.self) { try NetworkProxy.target(invalid, method: "GET") { _, value in value } }
        }
        #expect(throws: Failure.self) { try NetworkProxy.target(origin, method: "GET") { _, _ in "file:///etc/passwd" } }
    }

    @Test func capturesRedirectsConservatively() throws {
        let capture = NetworkProxyCapture()
        let source = try NetworkProxy.url("https://example.test/a")
        let dest = try NetworkProxy.url("https://mirror.test/b")
        let privateURL = try NetworkProxy.url("https://mirror.test/c?token=private")
        capture.redirect(source, to: dest)
        capture.material(dest, digest: String(repeating: "a", count: 64))
        capture.material(privateURL, digest: String(repeating: "b", count: 64))
        let snapshot = capture.snapshot()
        #expect(snapshot.materials.compactMap { $0["uri"] as? String } == [source.absoluteString, dest.absoluteString])
        #expect(snapshot.incomplete.count == 1)
        #expect(snapshot.incomplete[0]["uri"] == "https://mirror.test/c")
    }

    @Test func redirectAlternativesAndCyclesRemainIncomplete() throws {
        let capture = NetworkProxyCapture()
        let source = try NetworkProxy.url("https://example.test/a")
        let missing = try NetworkProxy.url("https://example.test/missing")
        let complete = try NetworkProxy.url("https://example.test/complete")
        capture.redirect(source, to: missing)
        capture.redirect(source, to: complete)
        capture.material(complete, digest: String(repeating: "a", count: 64))
        var snapshot = capture.snapshot()
        #expect(snapshot.incomplete.count == 1)
        #expect(snapshot.incomplete.first?["finalUri"] == missing.absoluteString)
        #expect(throws: Failure.self) { try capture.validateMaterials() }

        capture.redirect(missing, to: source)
        snapshot = capture.snapshot()
        #expect(snapshot.incomplete.count == 2)
        #expect(snapshot.incomplete.allSatisfy { $0["reason"] == "redirect_cycle" })
        #expect(throws: Failure.self) { try capture.validateMaterials() }

        let loop = NetworkProxyCapture()
        loop.redirect(source, to: source)
        #expect(loop.snapshot().materials.isEmpty)
        #expect(loop.snapshot().incomplete.first?["reason"] == "redirect_cycle")
    }

    @Test func selectsTheCaptureForTheReturnedGatewayReference() throws {
        let coordinator = BuildCoordinator()
        let job = BuildCoordinator.Job(Bk_Solve.with { $0.proxyNetwork = true })
        let complete = NetworkProxyCapture()
        let incomplete = NetworkProxyCapture()
        let allowed = try NetworkProxy.url("https://example.test/allowed")
        let refused = try NetworkProxy.url("https://example.test/missing")
        complete.material(allowed, digest: String(repeating: "a", count: 64))
        incomplete.incomplete("GET", refused, reason: "unsuccessful_response")
        let strict = ["attest:provenance": "mode=max,complete-materials=true"]
        var first = BuildCoordinator.Output(id: "same-image", names: [], images: ["arm64": "same-image"])
        first.network["arm64"] = complete
        first.provenance["arm64"] = BuildProvenance(options: strict, definition: Data(), network: complete)
        first.completeMaterials = true
        var second = first
        second.network["arm64"] = incomplete
        second.provenance["arm64"] = BuildProvenance(options: strict, definition: Data(), network: incomplete)
        let ref = coordinator.storePending(first, in: job)
        let otherRef = coordinator.storePending(second, in: job)
        #expect(ref != otherRef)
        coordinator.receiveResult(job, Bk_Return.with { $0.result.ref.id = ref })
        let selection = try #require(try job.result?.get())
        #expect(selection.id == "same-image")
        #expect(selection.provenance["arm64"]?.network === complete)
        try selection.validateNetworkMaterials()
        #expect(throws: Failure.self) { try second.validateNetworkMaterials() }
        // A strict Control.Solve option applies even if the gateway doesn't
        // repeat it on the selected sub-solve.
        second.completeMaterials = false
        try second.validateNetworkMaterials()
        #expect(throws: Failure.self) { try second.validateNetworkMaterials(required: true) }
    }

    @Test func deferredEvaluationKeepsItsOwnCapture() throws {
        let capture = NetworkProxyCapture()
        let source = try NetworkProxy.url("https://example.test/unavailable")
        var output = BuildCoordinator.Output(id: "lazy-ref", names: [], images: ["arm64": "lazy-ref"])
        output.network["arm64"] = capture
        output.completeMaterials = true
        output.evaluation = BuildEvaluation {
            capture.incomplete("GET", source, reason: "upstream_error")
            return "resolved-image"
        }
        let resolved = try output.resolved()
        #expect(resolved.id == "resolved-image")
        #expect(resolved.network["arm64"] === capture)
        #expect(throws: Failure.self) { try resolved.validateNetworkMaterials() }
    }

    @Test func convertedRelativeRedirectIsAuthorizedAtItsActualDestination() throws {
        let origin = try Origin(Data("HTTP/1.1 302 Found\r\nLocation: next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
        defer { origin.finish() }
        let target = "http://127.0.0.1:\(origin.port)/nested/a"
        let redirect = "http://127.0.0.1:\(origin.port)/nested/next"
        let requested = "http://proxy-test.invalid/a"
        let asked = Checked()
        let proxy = try NetworkProxy(
            authorize: { _, value in
                asked.add(value)
                guard value == requested else { throw Failure("denied by test policy") }
                return target
            }, step: nil)
        defer { proxy.stop() }
        let response = try curl(proxy: proxy, url: requested, options: ["--location"])
        #expect(response.contains("403 Forbidden"), "\(response)")
        #expect(response.lowercased().contains("location: " + redirect), "\(response)")
        #expect(asked.snapshot == [requested, redirect])
    }

    @Test func encodedResponseDoesNotPublishMismatchedHeadersOrDigest() throws {
        // gzip("hello\n"). Foundation may transparently decode the bytes
        // while keeping the header, so the proxy must close with an error.
        let gzip = Data([31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 203, 72, 205, 201, 201, 231, 2, 0, 32, 48, 58, 54, 6, 0, 0, 0])
        let header = Data("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: \(gzip.count)\r\nConnection: close\r\n\r\n".utf8)
        let origin = try Origin(header + gzip)
        defer { origin.finish() }
        let capture = NetworkProxyCapture()
        let proxy = try NetworkProxy(authorize: { _, url in url }, step: nil, capture: capture)
        let url = "http://127.0.0.1:\(origin.port)/encoded"
        let response: String
        do { response = try curl(proxy: proxy, url: url) } catch {
            proxy.stop()
            throw error
        }
        proxy.stop()
        #expect(response.contains("502 Bad Gateway"), "\(response)")
        #expect(capture.snapshot().materials.isEmpty)
        #expect(capture.snapshot().incomplete.first?["reason"] == "response_transformed")
    }

    private func curl(proxy: NetworkProxy, url: String, options: [String] = []) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments =
            ["--disable", "--max-time", "10", "--silent", "--show-error", "--include", "--noproxy", "", "--proxy", "http://127.0.0.1:\(proxy.port)"] + options + [url]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        let response = String(decoding: try pipe.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self)
        guard process.terminationStatus == 0 else { throw Failure(response) }
        return response
    }

    private final class Origin: @unchecked Sendable {
        let port: UInt16
        private let done = DispatchGroup()

        init(_ response: Data) throws {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw Failure("cannot open fixture socket") }
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = in_addr_t(INADDR_LOOPBACK).bigEndian
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let ok = withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0 }
            }
            guard ok, listen(fd, 1) == 0, fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
                close(fd)
                throw Failure("cannot listen on fixture socket")
            }
            port = UInt16(bigEndian: address.sin_port)
            done.enter()
            DispatchQueue.global().async { [self] in
                defer {
                    close(fd)
                    done.leave()
                }
                var waiting = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                guard poll(&waiting, 1, 10_000) > 0 else { return }
                let client = accept(fd, nil, nil)
                guard client >= 0 else { return }
                defer { close(client) }
                var yes: Int32 = 1
                var timeout = timeval(tv_sec: 5, tv_usec: 0)
                _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
                _ = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                let wire = NetworkProxy.Wire(client)
                if (try? NetworkProxy.Request(wire)) != nil { try? wire.write(response) }
            }
        }

        func finish() { done.wait() }
    }

    @Test func deniesHTTPSAfterInspectingTheInterception() throws {
        let privateDir = NSTemporaryDirectory() + "dkl-proxy-test-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: privateDir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(atPath: privateDir) }
        let asked = Checked()
        let proxy = try NetworkProxy(
            authorize: { method, url in
                asked.add(method + " " + url)
                throw Failure("denied by test policy")
            }, step: nil)
        defer { proxy.stop() }
        let ca = privateDir + "/ca.pem"
        try proxy.pem.write(to: URL(fileURLWithPath: ca))
        let endpoint = "http://127.0.0.1:\(proxy.port)"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = [
            "--disable", "--max-time", "10", "--silent", "--show-error", "--include", "--noproxy", "", "--proxy", endpoint, "--cacert", ca, "https://proxy-test.invalid/denied",
        ]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        let result = String(decoding: try pipe.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self)
        #expect(process.terminationStatus == 0, "\(result)")
        #expect(result.contains("403 Forbidden"), "\(result)")
        #expect(asked.snapshot == ["GET https://proxy-test.invalid:443/denied"])
    }

    private final class Checked: @unchecked Sendable {
        private let lock = NSLock()
        private var values = [String]()
        func add(_ value: String) { lock.withLock { values.append(value) } }
        var snapshot: [String] { lock.withLock { values } }
    }
}
