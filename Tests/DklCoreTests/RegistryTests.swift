// Pulling from a registry served on loopback (plain HTTP, as Docker allows localhost registries), and
// unpacking layers: whiteouts, opaque directories, modes the Mac user could not work with.
import CryptoKit
import Darwin
import DocklessKit
import Foundation
import Testing

@testable import DklCore

// A registry that answers GETs from a table of path -> (content type, body); anything else is a 404.
final class FakeRegistry: @unchecked Sendable {
    let fd: Int32
    let port: Int
    var routes: [String: (String, Data)] = [:]
    var hits: [String] = []
    var ranges: [String] = []  // the Range headers asked with, by path ("path bytes=N-")
    var cut: [String: Int] = [:]  // a path's next answer: its whole length said, this much sent, the connection closed
    var ignoreRange = false  // a server without ranges: the whole body (200) whatever is asked
    var rangeChunk: Int? = nil  // a range answered with at most this much of the rest (206, its Content-Range saying so)
    var unknownTotal = false  // a range's Content-Range without the size ("/*")
    var badContentRange = false  // a range answered with a 206 whose Content-Range is no use
    var partialUnasked = false  // a request without a range answered with a 206
    let lock = NSLock()

    init() {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        var on: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        var l = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, l) } }
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &l) } }
        listen(s, 16)
        fd = s
        port = Int(UInt16(bigEndian: a.sin_port))
        Thread.detachNewThread { [self] in
            while true {
                let c = accept(fd, nil, nil)
                if c < 0 { return }
                Thread.detachNewThread { self.serve(c) }
            }
        }
    }
    deinit { close(fd) }

    func serve(_ c: Int32) {
        defer { close(c) }
        var req = Data()
        var b = [UInt8](repeating: 0, count: 4096)
        while req.range(of: Data("\r\n\r\n".utf8)) == nil {
            let n = Darwin.read(c, &b, b.count)
            if n <= 0 { return }
            req += b[0..<n]
            if req.first == 0x16 { return }  // a TLS handshake: dropped, as a plain HTTP server would
        }
        let text = String(decoding: req, as: UTF8.self)
        let path = String(text.split(separator: " ")[1])
        let range = text.split(separator: "\r\n").first { $0.lowercased().hasPrefix("range:") }.map { $0.dropFirst(6).trimmingCharacters(in: .whitespaces) }
        lock.lock()
        hits.append(path)
        if let range { ranges.append("\(path) \(range)") }
        let r = routes[path]
        let cutAt = cut.removeValue(forKey: path)
        let whole = ignoreRange
        let chunk = rangeChunk
        let star = unknownTotal
        let bad = badContentRange
        let unasked = partialUnasked
        lock.unlock()
        var body = r?.1 ?? Data("{}".utf8)
        var status = r == nil ? "404 Not Found" : "200 OK"
        var extra = ""
        if let r, !whole, let range, range.hasPrefix("bytes="), range.hasSuffix("-"), let from = Int(range.dropFirst(6).dropLast()) {
            if from >= r.1.count {
                status = "416 Range Not Satisfiable"
                body = Data()
                extra = "Content-Range: bytes */\(r.1.count)\r\n"
            } else {
                status = "206 Partial Content"
                let to = min(r.1.count, from + (chunk ?? r.1.count))
                body = r.1.subdata(in: from..<to)
                extra =
                    bad
                    ? "Content-Range: bytes 0-18446744073709551615/18446744073709551615\r\n"
                    : "Content-Range: bytes \(from)-\(to - 1)/\(star ? "*" : String(r.1.count))\r\n"
            }
        }
        if let r, range == nil, unasked {
            status = "206 Partial Content"
            extra = "Content-Range: bytes 0-\(r.1.count - 1)/\(r.1.count)\r\n"
        }
        let head = "HTTP/1.1 \(status)\r\nContent-Type: \(r?.0 ?? "application/json")\r\nContent-Length: \(body.count)\r\n\(extra)Connection: close\r\n\r\n"
        let all = Data(head.utf8) + body.prefix(cutAt ?? body.count)
        _ = all.withUnsafeBytes { Darwin.write(c, $0.baseAddress!, $0.count) }
        if cutAt != nil {  // (closed after the client has all that was sent: a FIN, never a reset that could drop it)
            shutdown(c, SHUT_WR)
            while Darwin.read(c, &b, b.count) > 0 {}
        }
    }

    // a blob by its digest
    @discardableResult
    func blob(_ repo: String, _ d: Data, type: String = "application/octet-stream") -> String {
        let digest = "sha256:" + Store.sha256(d)
        routes["/v2/\(repo)/blobs/\(digest)"] = (type, d)
        return digest
    }
}

@Suite(.serialized) struct RegistryTests {
    // a layer: a gzipped tar of these entries (a nil body is a directory), made by the Mac's tar
    func layer(_ entries: [(String, String?)], modes: [String: mode_t] = [:]) -> Data {
        let d = TestEnv.dir("layer")
        for (rel, body) in entries {
            if let body {
                Store.mkdirs(("\(d)/\(rel)" as NSString).deletingLastPathComponent)
                try! body.write(toFile: "\(d)/\(rel)", atomically: true, encoding: .utf8)
            } else {
                Store.mkdirs("\(d)/\(rel)")
            }
        }
        for (rel, m) in modes { chmod("\(d)/\(rel)", m) }
        let out = "\(d).tar.gz"
        _ = Store.lines("/usr/bin/tar", ["-czf", out, "-C", d] + entries.map { $0.0 })
        for (rel, _) in modes { chmod("\(d)/\(rel)", 0o755) }  // so the test's directory can go
        return try! Data(contentsOf: URL(fileURLWithPath: out))
    }

    @Test func platformsAsDockerWritesThem() {
        #expect(Registry.arch(platform: "linux/amd64") == "amd64" && Registry.arch(platform: "linux/x86_64") == "amd64" && Registry.arch(platform: "linux/amd64/v1") == "amd64")
        #expect(Registry.arch(platform: "linux/arm64") == "arm64" && Registry.arch(platform: "linux/arm64/v8") == "arm64" && Registry.arch(platform: "Linux/AArch64") == "arm64")
        #expect(Registry.arch(platform: "linux/arm/v7") == nil && Registry.arch(platform: "linux/amd64/v3") == nil && Registry.arch(platform: "windows/amd64") == nil)
        #expect(Registry.arch(platform: "linux") == nil && Registry.arch(platform: "linux/s390x") == nil)
        // an image's config (a manifest pulled directly): amd64 of v1 or none said; arm64 whatever its variant
        func config(_ j: [String: String]) -> Data { try! JSONSerialization.data(withJSONObject: j) }
        let all = Registry.arches
        #expect(all == ["arm64", "amd64", "386"])
        #expect(Registry.preferredImage(["amd64": "x64", "386": "x32"]) == "x64")
        #expect(Registry.preferredImage(["386": "x32", "arm64": "native", "amd64": "x64"]) == "native")
        #expect(Registry.preferredImage(["386": "x32"]) == "x32")
        #expect(Registry.arch(platform: "linux/386") == "386" && Registry.arch(platform: "linux/i386") == "386")
        #expect(Registry.arch(platform: "linux/386/v1") == nil && Registry.arch(platform: "windows/386") == nil)
        #expect((try? Registry.checkArch(config(["os": "linux", "architecture": "386"]), all)) != nil)
        #expect((try? Registry.checkArch(config(["os": "linux", "architecture": "386"]), ["amd64"])) == nil)
        #expect((try? Registry.checkArch(config(["os": "linux", "architecture": "amd64"]), all)) != nil)
        #expect((try? Registry.checkArch(config(["os": "linux", "architecture": "amd64", "variant": "v1"]), all)) != nil)
        #expect((try? Registry.checkArch(config(["os": "linux", "architecture": "amd64", "variant": "v3"]), all)) == nil)
        #expect((try? Registry.checkArch(config(["os": "linux", "architecture": "arm64", "variant": "v8.2"]), all)) != nil)
    }

    @Test func descriptorSizes() {
        #expect(Registry.size(["size": 12]) == 12 && Registry.size(["size": -1]) == nil && Registry.size(nil) == nil)
    }

    @Test func inspectWindowsManifest() throws {
        let reg = FakeRegistry()
        let ref = "127.0.0.1:\(reg.port)/team/iis"
        let root = "/v2/team/iis/manifests/"
        let build = "10.0.20348.1"
        let platform = ["os": "windows", "architecture": "amd64", "os.version": build]
        let cfg = reg.blob("team/iis", try JSONSerialization.data(withJSONObject: platform))
        let missing = "sha256:" + String(repeating: "b", count: 64)
        let manifest = try JSONSerialization.data(withJSONObject: [
            "schemaVersion": 2, "config": ["digest": cfg], "layers": [["digest": missing]],
        ])
        let digest = "sha256:" + Store.sha256(manifest)
        reg.routes[root + digest] = ("application/json", manifest)
        let entries: [[String: Any]] = [
            ["digest": missing, "platform": ["os": "linux", "architecture": "amd64"]],
            ["digest": missing, "platform": ["os": "windows", "architecture": "amd64", "os.version": "10.0.17763.1"]],
            ["digest": digest, "platform": platform],
        ]
        reg.routes[root + "latest"] = ("application/json", try JSONSerialization.data(withJSONObject: ["manifests": entries]))
        let data = try Registry.inspectManifest(ref, os: "windows", arch: "amd64", version: build)
        let result = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        #expect(result?["platform"] as? [String: String] == platform)
        #expect(!reg.hits.contains("/v2/team/iis/blobs/" + missing))
        #expect(throws: (any Error).self) { try Registry.inspectManifest(ref, os: "windows", arch: "arm64") }
        #expect(throws: (any Error).self) { try Registry.inspectManifest(ref + "@" + digest, os: "linux", arch: "amd64") }
    }

    @Test func windowsArchives() throws {
        _ = TestEnv.home
        let reg = FakeRegistry()
        let repo = "team/win"
        let name = "127.0.0.1:\(reg.port)/\(repo):test"
        let data = self.layer([("Files/Windows/hello.txt", "hello"), ("UtilityVM/vm.sys", "vm")])
        let gz = TestEnv.dir("wgz") + "/l.tar.gz"
        try data.write(to: URL(fileURLWithPath: gz))
        let sum: String = Store.lines("/bin/sh", ["-c", "/usr/bin/gzip -dc '\(gz)' | /usr/bin/shasum -a 256"]).lines.first ?? ""
        let layer = reg.blob(repo, data)
        let config = reg.blob(
            repo,
            try JSONSerialization.data(withJSONObject: [
                "os": "windows", "architecture": "amd64", "rootfs": ["type": "layers", "diff_ids": ["sha256:" + sum.prefix(64)]] as [String: Any],
            ]))
        let doc = try JSONSerialization.data(withJSONObject: [
            "schemaVersion": 2, "config": ["digest": config], "layers": [["digest": layer, "size": data.count] as [String: Any]],
        ])
        reg.routes["/v2/\(repo)/manifests/test"] = ("application/json", doc)
        let url = "/v2/\(repo)/blobs/\(layer)"
        reg.routes[url] = ("application/octet-stream", Data("bad".utf8))
        #expect(throws: (any Error).self) { try WindowsImage.pull(name) { _, _ in } }
        #expect(WindowsImage.inspect(name) == nil)
        reg.routes[url] = ("application/octet-stream", data)
        let digest = try WindowsImage.pull(name) { _, _ in }
        #expect(digest == Store.sha256(doc))
        #expect(WindowsImage.inspect(name)?["Os"] as? String == "windows")
        #expect(Store.imageDir(name) == nil)
        let chain = try #require(WindowsImage.topChain(["sha256:" + sum.prefix(64)]))
        #expect(Layers.read(lower: chain, upper: TestEnv.dir("wupper"), "/Windows/hello.txt") == "hello")
        #expect(!Layers.has(lower: chain, "/UtilityVM") && !Layers.has(lower: chain, "/Files"))
        let count = reg.hits.filter { $0 == url }.count
        _ = try WindowsImage.pull(name) { _, _ in }
        #expect(reg.hits.filter { $0 == url }.count == count)
    }

    @Test func pullsFromARegistry() throws {
        _ = TestEnv.home
        let reg = FakeRegistry()
        let repo = "team/app"
        let l1 = layer([("hello.txt", "hello from a layer")])
        // the diff ID: the uncompressed tar's digest
        let gz = TestEnv.dir("gz") + "/l.tar.gz"
        try l1.write(to: URL(fileURLWithPath: gz))
        let sum: String = Store.lines("/bin/sh", ["-c", "/usr/bin/gzip -dc '\(gz)' | /usr/bin/shasum -a 256"]).lines.first ?? ""
        let diff = "sha256:" + String(sum.prefix(64))
        let config = try JSONSerialization.data(withJSONObject: [
            "architecture": "arm64", "os": "linux", "config": ["Cmd": ["sh"]], "rootfs": ["type": "layers", "diff_ids": [diff]],
        ])
        let cfgDigest = reg.blob(repo, config)
        let layerDigest = reg.blob(repo, l1)
        let manifest = try JSONSerialization.data(withJSONObject: [
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": ["mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": config.count],
            "layers": [["mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": l1.count]],
        ])
        let mDigest = "sha256:" + Store.sha256(manifest)
        reg.routes["/v2/\(repo)/manifests/\(mDigest)"] = ("application/vnd.oci.image.manifest.v1+json", manifest)
        let index = try JSONSerialization.data(withJSONObject: [
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                ["digest": "sha256:" + String(repeating: "b", count: 64), "size": 10, "platform": ["os": "linux", "architecture": "amd64"]],
                ["digest": mDigest, "size": manifest.count, "platform": ["os": "linux", "architecture": "arm64"]],
            ],
        ])
        reg.routes["/v2/\(repo)/manifests/1.0"] = ("application/vnd.oci.image.index.v1+json", index)
        // an index without arm64; a manifest that is not what its digest says
        reg.routes["/v2/\(repo)/manifests/amd64-only"] = (
            "application/vnd.oci.image.index.v1+json",
            try JSONSerialization.data(withJSONObject: ["manifests": [["digest": mDigest, "platform": ["os": "linux", "architecture": "amd64"]]]])
        )
        let wrong = "sha256:" + String(repeating: "c", count: 64)
        reg.routes["/v2/\(repo)/manifests/\(wrong)"] = ("application/json", manifest)

        let ref = "127.0.0.1:\(reg.port)/\(repo)"
        #expect(Store.Ref(ref).loopback && !Store.Ref("ghcr.io/x").loopback && Store.Ref("[::1]:5000/x").loopback)
        let id = try Registry.pull("\(ref):1.0")
        #expect(id == String(cfgDigest.dropFirst(7)))
        // read in as a layer: its chain the image's, its contents read from it, no tree unpacked
        let lower = Store.lower(ofImage: "\(Store.home)/i/\(id)")
        #expect(lower == "\(Store.home)/chains/\(diff.dropFirst(7))" && !Store.exists("\(Store.home)/i/\(id)/rootfs"))
        #expect(Layers.read(lower: lower ?? "", upper: "", "/hello.txt") == "hello from a layer")
        #expect(Store.exists("\(Store.home)/layers/\(diff.dropFirst(7))"))
        #expect(!(((try? FileManager.default.contentsOfDirectory(atPath: "\(Store.home)/pins")) ?? []).contains { $0.contains("-pull.") }))  // (the pull's own: gone with it)
        #expect(Store.imageDir("\(ref):1.0") == "\(Store.home)/i/\(id)")
        #expect(try Registry.image("\(ref):1.0") == "\(Store.home)/i/\(id)")  // there already: no pull
        #expect(throws: (any Error).self) { try Registry.pull("\(ref):amd64-only") }  // (its config says arm64)
        #expect(throws: (any Error).self) { try Registry.pull("\(ref):1.0", arch: "amd64") }  // (the amd64 manifest is not there)
        // an amd64 image: picked when it is the only one, or when asked for; refused when arm64 is asked for
        let config64 = try JSONSerialization.data(withJSONObject: [
            "architecture": "amd64", "os": "linux", "config": ["Cmd": ["sh"]], "rootfs": ["type": "layers", "diff_ids": [diff]],
        ])
        let cfg64 = reg.blob(repo, config64)
        let manifest64 = try JSONSerialization.data(withJSONObject: [
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": ["mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg64, "size": config64.count],
            "layers": [["mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": l1.count]],
        ])
        let m64 = "sha256:" + Store.sha256(manifest64)
        reg.routes["/v2/\(repo)/manifests/\(m64)"] = ("application/vnd.oci.image.manifest.v1+json", manifest64)
        reg.routes["/v2/\(repo)/manifests/x86"] = (
            "application/vnd.oci.image.index.v1+json",
            try JSONSerialization.data(withJSONObject: [
                "manifests": [
                    ["digest": m64, "size": manifest64.count, "platform": ["os": "linux", "architecture": "amd64"]],
                    ["digest": "sha256:" + String(repeating: "d", count: 64), "size": 10, "platform": ["os": "linux", "architecture": "amd64", "variant": "v3"]],
                ]
            ])
        )
        reg.routes["/v2/\(repo)/manifests/x86-single"] = ("application/vnd.oci.image.manifest.v1+json", manifest64)
        let id64 = try Registry.pull("\(ref):x86")
        #expect(id64 == String(cfg64.dropFirst(7)) && Store.arch(ofImage: "\(Store.home)/i/\(id64)") == "amd64")
        #expect(throws: (any Error).self) { try Registry.pull("\(ref):x86", arch: "arm64") }
        #expect(throws: (any Error).self) { try Registry.pull("\(ref):x86-single", arch: "arm64") }
        #expect(try Registry.pull("\(ref):x86-single", arch: "amd64") == id64)
        #expect(Store.arch(ofImage: "\(Store.home)/i/\(id)") == "arm64")
        // arm64 whatever its variant says (v8.2 here), not passed over for amd64
        reg.routes["/v2/\(repo)/manifests/v82"] = (
            "application/vnd.oci.image.index.v1+json",
            try JSONSerialization.data(withJSONObject: [
                "manifests": [
                    ["digest": m64, "size": manifest64.count, "platform": ["os": "linux", "architecture": "amd64"]],
                    ["digest": mDigest, "size": manifest.count, "platform": ["os": "linux", "architecture": "arm64", "variant": "v8.2"]],
                ]
            ])
        )
        #expect(try Registry.pull("\(ref):v82") == id)
        // one tag, both platforms pulled, as containerd's store keeps them: the tag names each platform's
        // image (arm64's by default), each found for its platform with no pull; a tag copied has both
        reg.routes["/v2/\(repo)/manifests/both"] = reg.routes["/v2/\(repo)/manifests/v82"]
        #expect(try Registry.pull("\(ref):both", arch: "amd64") == id64)
        #expect(try Registry.pull("\(ref):both") == id)
        #expect(Store.imageDir("\(ref):both") == "\(Store.home)/i/\(id)")
        #expect(Store.imageDir("\(ref):both", arch: "arm64") == "\(Store.home)/i/\(id)")
        #expect(Store.imageDir("\(ref):both", arch: "amd64") == "\(Store.home)/i/\(id64)")
        let hits = reg.hits.count
        #expect(try Registry.image("\(ref):both", arch: "amd64") == "\(Store.home)/i/\(id64)" && reg.hits.count == hits)
        #expect(Store.copyRef("\(ref):both", to: "\(ref):both2") && Store.imageDir("\(ref):both2", arch: "amd64") == "\(Store.home)/i/\(id64)")
        #expect(Store.refImages(Store.refPath("\(ref):both2")) == ["arm64": id, "amd64": id64])
        // docker rmi of a tag as it was looked at (arm64's only, amd64's pulled under it since): that one goes
        #expect(Store.copyRef("\(ref):both", to: "\(ref):both3"))
        Store.untag("\(ref):both3", ["arm64": id])
        #expect(Store.refImages(Store.refPath("\(ref):both3")) == ["amd64": id64])
        Store.untag("\(ref):both3", ["amd64": id64])
        #expect(!Store.exists(Store.refPath("\(ref):both3")))
        // a build's (one image) replaces them all
        Store.setRef("\(ref):both2", id)
        #expect(Store.refImages(Store.refPath("\(ref):both2")) == ["arm64": id] && Store.imageDir("\(ref):both2", arch: "amd64") == nil)
        #expect(Store.removeImage("\(ref):x86") && Store.imageDir("\(ref):x86-single") == nil)  // (one image, both its names)
        #expect(Store.refImages(Store.refPath("\(ref):both")) == ["arm64": id])  // (a tag keeps its other platforms)
        #expect(throws: (any Error).self) { try Registry.pull("\(ref)@\(wrong)") }
        #expect(throws: (any Error).self) { try Registry.pull("\(ref):missing") }
        // the same image again: its layers are not fetched twice
        let before = reg.hits.filter { $0.contains("/blobs/") }.count
        _ = try Registry.pull("\(ref)@\(mDigest)")
        #expect(reg.hits.filter { $0.contains("/blobs/") }.count == before)
        #expect(Store.removeImage("\(ref):1.0"))
        #expect(!Store.exists("\(Store.home)/chains/\(diff.dropFirst(7))") && !Store.exists("\(Store.home)/layers/\(diff.dropFirst(7))"))  // swept
        // what killed pulls left behind (a pid that is gone) is swept
        Store.mkdirs("\(Store.home)/i/x.tmp.999999")
        Registry.sweep()
        #expect(!FileManager.default.fileExists(atPath: "\(Store.home)/i/x.tmp.999999"))
    }

    // two pulls at once of images sharing a layer (two builds, a build and the server): the layer's blob is
    // one file, fetched, read in and removed by one of them while the other waits; both images whole
    @Test func pullsAtOnceShareALayer() throws {
        _ = TestEnv.home
        let reg = FakeRegistry()
        let repo = "team/shared"
        func diffID(_ gz: Data) throws -> String {
            let f = TestEnv.dir("gz") + "/l.tar.gz"
            try gz.write(to: URL(fileURLWithPath: f))
            return "sha256:" + String((Store.lines("/bin/sh", ["-c", "/usr/bin/gzip -dc '\(f)' | /usr/bin/shasum -a 256"]).lines.first ?? "").prefix(64))
        }
        let shared = layer([("base.txt", "shared base")])
        var refs: [String] = []
        for name in ["one", "two"] {
            let own = layer([("\(name).txt", name)])
            let config = try JSONSerialization.data(withJSONObject: [
                "architecture": "arm64", "os": "linux", "config": ["Cmd": [name]], "rootfs": ["type": "layers", "diff_ids": [try diffID(shared), try diffID(own)]],
            ])
            let manifest = try JSONSerialization.data(withJSONObject: [
                "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": ["mediaType": "application/vnd.oci.image.config.v1+json", "digest": reg.blob(repo, config), "size": config.count],
                "layers": [
                    ["mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": reg.blob(repo, shared), "size": shared.count],
                    ["mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": reg.blob(repo, own), "size": own.count],
                ],
            ])
            reg.routes["/v2/\(repo)/manifests/\(name)"] = ("application/vnd.oci.image.manifest.v1+json", manifest)
            refs.append("127.0.0.1:\(reg.port)/\(repo):\(name)")
        }
        final class Out: @unchecked Sendable {
            let lock = NSLock()
            var ids: [String: String] = [:]
            var errors: [String] = []
        }
        let out = Out()
        DispatchQueue.concurrentPerform(iterations: 2) { [refs] k in
            do {
                let id = try Registry.pull(refs[k])
                out.lock.lock()
                out.ids[refs[k]] = id
                out.lock.unlock()
            } catch {
                out.lock.lock()
                out.errors.append("\(error)")
                out.lock.unlock()
            }
        }
        #expect(out.errors.isEmpty, "\(out.errors)")
        for (k, name) in ["one", "two"].enumerated() {
            let lower = Store.lower(ofImage: "\(Store.home)/i/\(out.ids[refs[k]] ?? "")") ?? ""
            #expect(Layers.read(lower: lower, upper: "", "/base.txt") == "shared base" && Layers.read(lower: lower, upper: "", "/\(name).txt") == name)
        }
    }

    // a blob whose transfer is cut off is fetched on from where it stopped (Range), and what a pull that was
    // stopped left is taken up by the next; a server that ignores ranges sends it whole, and a leftover that
    // is not the blob's start is fetched again from nothing
    @Test func blobsAreFetchedOnFromWhereTheyStopped() throws {
        _ = TestEnv.home
        let reg = FakeRegistry()
        let repo = "team/big"
        var bytes = [UInt8](repeating: 0, count: 300_000)
        for i in bytes.indices { bytes[i] = UInt8(truncatingIfNeeded: i &* 2_654_435_761 >> 13) }
        let data = Data(bytes)
        let digest = reg.blob(repo, data)
        let hex = String(digest.dropFirst(7))
        let url = "/v2/\(repo)/blobs/\(digest)"
        let c = Registry.Client(Store.Ref("127.0.0.1:\(reg.port)/\(repo)"))
        let dir = "\(Store.home)/blobs/sha256"
        func fetch() throws -> Data {
            let p = try c.blob(digest, size: UInt64(data.count))
            defer { unlink(p) }
            return try Data(contentsOf: URL(fileURLWithPath: p))
        }
        var dead: pid_t = 999_999
        while kill(dead, 0) == 0 || errno != ESRCH { dead -= 1 }
        Store.mkdirs(dir)
        // what a pull that is gone left: the blob's first n bytes (no transfer's timing in it)
        func leave(_ n: Int) throws { try data.prefix(n).write(to: URL(fileURLWithPath: "\(dir)/\(hex).part.\(dead)")) }
        // cut off once: the rest asked for with a Range, from as far as the client had it (none, when the
        // reset reached the client before any of the bytes did: then the blob is fetched again whole)
        reg.cut[url] = 100_000
        #expect(try fetch() == data)
        let from = reg.ranges.first.flatMap { Int($0.dropFirst(url.count + 7).dropLast()) } ?? 0
        #expect(reg.ranges.isEmpty || (reg.ranges.count == 1 && from > 0 && from <= 100_000), "\(reg.ranges)")
        // a pull that is gone left the first 120000 bytes: the next asks for the rest only
        try leave(120_000)
        reg.ranges = []
        #expect(try fetch() == data)
        #expect(reg.ranges == ["\(url) bytes=120000-"])
        #expect(!FileManager.default.fileExists(atPath: "\(dir)/\(hex).part.\(dead)"))
        // a ranged transfer cut off as well: what the file had is kept, the next range from no earlier
        try leave(120_000)
        reg.ranges = []
        reg.cut[url] = 50_000
        #expect(try fetch() == data)
        let again = reg.ranges.dropFirst().first.flatMap { Int($0.dropFirst(url.count + 7).dropLast()) } ?? 0
        #expect(reg.ranges.count == 2 && reg.ranges[0] == "\(url) bytes=120000-" && again >= 120_000 && again <= 170_000, "\(reg.ranges)")
        // a server that answers a range with part of the rest: the rest asked for again until it is all there
        reg.rangeChunk = 70_000
        try leave(10_000)
        reg.ranges = []
        #expect(try fetch() == data)
        #expect(reg.ranges == ["\(url) bytes=10000-", "\(url) bytes=80000-", "\(url) bytes=150000-", "\(url) bytes=220000-", "\(url) bytes=290000-"])
        // the same with the size left out ("/*"): the size the manifest declared
        reg.unknownTotal = true
        try leave(10_000)
        reg.ranges = []
        #expect(try fetch() == data)
        #expect(reg.ranges.count == 5)
        reg.unknownTotal = false
        reg.rangeChunk = nil
        // a 206 whose Content-Range is no use (and would overflow): the whole blob again, without a range
        reg.badContentRange = true
        try leave(10_000)
        reg.ranges = []
        #expect(try fetch() == data)
        #expect(reg.ranges == ["\(url) bytes=10000-"])
        reg.badContentRange = false
        #expect(Registry.Get.contentRange("bytes 5-4/9") == nil && Registry.Get.contentRange("bytes 0-9/9") == nil)
        #expect(Registry.Get.contentRange("bytes 3-4/*").map { [$0.0, $0.1] } == [3, 4])
        // a 206 to a request that asked for no range: refused before its body
        reg.partialUnasked = true
        let fh = FileHandle(forWritingAtPath: "/dev/null")!
        let g = Registry.Get(.file(fh))
        g.plainHTTP = true
        #expect(g.run("http://127.0.0.1:\(reg.port)\(url)", authorization: nil, accept: nil) == 0 && g.written == 0)
        reg.partialUnasked = false
        // the server sends the whole of it anyway: kept from its start, not appended
        reg.ignoreRange = true
        reg.cut[url] = 50_000
        #expect(try fetch() == data)
        reg.ignoreRange = false
        // a leftover that is something else: the whole blob again
        try Data(repeating: 7, count: 1000).write(to: URL(fileURLWithPath: "\(dir)/\(hex).part.\(dead)"))
        #expect(try fetch() == data)
        // a leftover as long as the blob but wrong: a 416, then from nothing
        try Data(repeating: 7, count: data.count).write(to: URL(fileURLWithPath: "\(dir)/\(hex).part.\(dead)"))
        #expect(try fetch() == data)
        #expect(!(((try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []).contains { $0.contains(".part.") }))
        // the sweep leaves a blob's part a day (for a pull to take it up), an image's leftovers not
        try Data(count: 10).write(to: URL(fileURLWithPath: "\(dir)/\(hex).part.\(dead)"))
        Registry.sweep()
        #expect(FileManager.default.fileExists(atPath: "\(dir)/\(hex).part.\(dead)"))
        var old = [timeval(tv_sec: time(nil) - 2 * 86400, tv_usec: 0), timeval(tv_sec: time(nil) - 2 * 86400, tv_usec: 0)]
        utimes("\(dir)/\(hex).part.\(dead)", &old)
        Registry.sweep()
        #expect(!FileManager.default.fileExists(atPath: "\(dir)/\(hex).part.\(dead)"))
    }

    @Test func plainHTTPStaysOnLoopback() {
        let g = Registry.Get(.memory)
        g.plainHTTP = true
        g.loopbackOnly = true
        let from = URLRequest(url: URL(string: "http://127.0.0.1:5000/v2/x")!)
        #expect(g.redirect(from: from, to: URLRequest(url: URL(string: "http://localhost:5000/b")!)) != nil)
        #expect(g.redirect(from: from, to: URLRequest(url: URL(string: "http://example.com/b")!)) == nil)
        #expect(g.redirect(from: from, to: URLRequest(url: URL(string: "https://example.com/b")!)) != nil)
    }

    @Test func tokens() {
        // a challenge with no https realm gets no token (nothing is asked of a plain-HTTP realm)
        #expect(Registry.fetchToken(#"Bearer realm="http://example.invalid/token",service="s""#) == nil)
        #expect(Registry.fetchToken("Basic realm=x") == nil)
    }
}
