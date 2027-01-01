import Darwin
import DocklessKit
import Foundation
import Testing

@testable import DklCore

@Suite(.serialized) struct ImageLoadTests {
    private typealias Entry = (name: String, data: Data, type: UInt8)
    private func archive(_ entries: [Entry]) -> Data {
        var result = Data()
        for entry in entries {
            var header = [UInt8](repeating: 0, count: 512)
            func field(_ text: String, at index: Int) {
                header.replaceSubrange(index..<(index + text.utf8.count), with: text.utf8)
            }
            field(entry.name, at: 0)
            field("0000644", at: 100)
            field("0000000", at: 108)
            field("0000000", at: 116)
            field(String(format: "%011o", entry.data.count), at: 124)
            field("00000000000", at: 136)
            field("        ", at: 148)
            header[156] = entry.type
            field("ustar", at: 257)
            field("00", at: 263)
            field(String(format: "%06o", header.map(Int.init).reduce(0, +)), at: 148)
            header[154] = 0
            result.append(contentsOf: header)
            result.append(entry.data)
            result.append(Data(repeating: 0, count: (512 - entry.data.count % 512) % 512))
        }
        result.append(Data(repeating: 0, count: 1024))
        return result
    }

    private func image(_ tag: String, layer: Data, claimedDiff: String? = nil, blobName: String? = nil, arch: String = "arm64") throws -> [Entry] {
        let diff = claimedDiff ?? "sha256:" + Store.sha256(layer)
        let config = try JSONSerialization.data(
            withJSONObject: [
                "architecture": arch, "os": "linux", "config": ["Cmd": ["/bin/hello"]],
                "rootfs": ["type": "layers", "diff_ids": [diff]] as [String: Any],
            ], options: [.sortedKeys])
        let configName = "blobs/sha256/" + Store.sha256(config)
        let layerName = "blobs/sha256/" + (blobName ?? Store.sha256(layer))
        let manifest = try JSONSerialization.data(withJSONObject: [["Config": configName, "RepoTags": [tag], "Layers": [layerName]]])
        return [("manifest.json", manifest, 48), (configName, config, 48), (layerName, layer, 48)]
    }

    private typealias JSON = [String: Any]

    private func ociArchive(_ tags: [String], bad: String? = nil) throws -> (entries: [Entry], digest: String, images: [String: String]) {
        var blobs = [String: Data]()
        func json(_ value: JSON) throws -> Data { try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) }
        func blob(_ payload: Data, type: String) -> JSON {
            let hash = Store.sha256(payload)
            blobs[hash] = payload
            return ["mediaType": type, "size": payload.count, "digest": "sha256:" + hash]
        }
        func doc(_ value: JSON, type: String) throws -> JSON { blob(try json(value), type: type) }
        var images = [String: String]()
        var manifests = [JSON]()
        for arch in ["arm64", "amd64"] {
            let layer = archive([("architecture.txt", Data(arch.utf8), 48)])
            let diff = "sha256:" + Store.sha256(layer)
            let cfg = try json([
                "architecture": arch, "os": "linux", "config": ["Cmd": ["/bin/hello"]], "rootfs": ["type": "layers", "diff_ids": [diff]] as JSON,
            ])
            let config = blob(cfg, type: "application/vnd.oci.image.config.v1+json")
            images[arch] = Store.sha256(cfg)
            var layerDesc = blob(layer, type: "application/vnd.oci.image.layer.v1.tar")
            if bad == "size" && arch == "amd64" { layerDesc["size"] = layer.count + 1 }
            var manifest = try doc(["schemaVersion": 2, "config": config, "layers": [layerDesc]], type: OCIOutput.manifestType)
            manifest["platform"] = ["os": "linux", "architecture": bad == "platform" && arch == "amd64" ? "arm64" : arch]
            manifests.append(manifest)
        }
        let subject = manifests[0]
        let proof = try doc(["predicateType": "example"], type: "application/vnd.in-toto+json")
        let empty = try doc([:], type: "application/vnd.oci.empty.v1+json")
        var attestation = try doc(
            ["schemaVersion": 2, "artifactType": "application/vnd.docker.attestation.manifest.v1+json", "config": empty, "layers": [proof], "subject": subject],
            type: OCIOutput.manifestType)
        attestation["platform"] = ["os": "unknown", "architecture": "unknown"]
        attestation["annotations"] = [
            "vnd.docker.reference.type": "attestation-manifest",
            "vnd.docker.reference.digest": bad == "subject" ? "sha256:" + String(repeating: "0", count: 64) : (subject["digest"] as! String),
        ]
        manifests.append(attestation)
        let index = try doc(["schemaVersion": 2, "manifests": manifests], type: OCIOutput.indexType)
        let digest = index["digest"] as! String
        let named = tags.map { tag -> JSON in
            var desc = index
            desc["annotations"] = ["io.containerd.image.name": "docker.io/" + tag, "org.opencontainers.image.ref.name": "1"]
            return desc
        }
        let top = try json(["schemaVersion": 2, "manifests": tags.isEmpty ? [index] : named])
        var entries: [Entry] = [("oci-layout", Data(#"{"imageLayoutVersion":"1.0.0"}"#.utf8), 48), ("index.json", top, 48)]
        entries += blobs.keys.sorted().map { ("blobs/sha256/" + $0, blobs[$0]!, 48) }
        return (entries, digest, images)
    }

    @Test func loadsNamedOCIIndexAndAllPlatforms() throws {
        let tag = freshTag()
        let alias = freshTag()
        let fixture = try ociArchive([tag, alias])
        let response = Wire.call("POST", "/images/load", raw: archive(fixture.entries))
        #expect(response.status == 200)
        #expect(response.text.contains("Loaded image: " + tag))
        #expect(response.text.contains("Loaded image: " + alias))
        for name in [tag, alias] {
            #expect(Store.refImages(Store.refPath(name)) == fixture.images)
            #expect(Store.refDigests(Store.refPath(name)) == fixture.images.mapValues { _ in fixture.digest })
            #expect(API.imageID(name) == fixture.images["arm64"])
            for arch in fixture.images.keys {
                let image = try #require(Store.imageDir(name, arch: arch))
                let lower = try #require(Store.lower(ofImage: image))
                #expect(Layers.read(lower: lower, upper: "", "/architecture.txt") == arch)
                let inspect = Wire.call("GET", "/images/" + name + "/json?platform=linux%2F" + arch)
                #expect(inspect.status == 200)
                #expect(inspect.text.contains("sha256:" + fixture.images[arch]!))
            }
        }
    }

    @Test func loadsUnnamedOCIIndexAndRejectsBadDescriptors() throws {
        let fixture = try ociArchive([])
        let response = Wire.call("POST", "/images/load", raw: archive(fixture.entries))
        #expect(response.status == 200)
        for id in fixture.images.values { #expect(response.text.contains("Loaded image ID: sha256:" + id)) }
        let tag = freshTag()
        let valid = try ociArchive([tag])
        #expect(Wire.call("POST", "/images/load", raw: archive(valid.entries)).status == 200)
        for problem in ["size", "platform", "subject"] {
            let invalid = try ociArchive([tag], bad: problem)
            #expect(Wire.call("POST", "/images/load", raw: archive(invalid.entries)).status == 400)
            #expect(Store.refImages(Store.refPath(tag)) == valid.images)
            #expect(Store.refDigests(Store.refPath(tag)) == valid.images.mapValues { _ in valid.digest })
        }
    }

    @Test func selectsPlatformsFromOCIAndDockerArchives() throws {
        let arm64 = "/images/load?platform=%7B%22os%22%3A%22linux%22%2C%22architecture%22%3A%22arm64%22%7D"
        let amd64 = "/images/load?platform=linux%2Famd64"
        let tag = freshTag()
        let fixture = try ociArchive([tag])
        let body = archive(fixture.entries)
        #expect(Wire.call("POST", arm64, raw: body).status == 200)
        #expect(Store.refImages(Store.refPath(tag)) == ["arm64": fixture.images["arm64"]!])
        #expect(Wire.call("POST", amd64, raw: body).status == 200)
        #expect(Store.refImages(Store.refPath(tag)) == fixture.images)
        #expect(Wire.call("POST", "/images/load?platform=linux%2F386", raw: body).status == 400)
        #expect(Store.refImages(Store.refPath(tag)) == fixture.images)
        let dockerTag = freshTag()
        let arm = try image(dockerTag, layer: archive([("arch", Data("arm64".utf8), 48)]))
        let x86 = try image(dockerTag, layer: archive([("arch", Data("amd64".utf8), 48)]), arch: "amd64")
        let armManifest = try #require(JSONSerialization.jsonObject(with: arm[0].data) as? [JSON])
        let x86Manifest = try #require(JSONSerialization.jsonObject(with: x86[0].data) as? [JSON])
        let combined = try JSONSerialization.data(withJSONObject: armManifest + x86Manifest)
        let dockerBody = archive([("manifest.json", combined, 48)] + arm.dropFirst() + x86.dropFirst())
        #expect(Wire.call("POST", amd64, raw: dockerBody).status == 200)
        #expect(Store.imageDir(dockerTag, arch: "arm64") == nil)
        let x86Image = try #require(Store.imageDir(dockerTag, arch: "amd64"))
        let lower = try #require(Store.lower(ofImage: x86Image))
        #expect(Layers.read(lower: lower, upper: "", "/arch") == "amd64")
        #expect(Wire.call("POST", arm64, raw: dockerBody).status == 200)
        #expect(Store.refImages(Store.refPath(dockerTag)).count == 2)
    }

    private func freshTag() -> String { "unit-load/" + UUID().uuidString.lowercased() + ":1" }

    @Test func contentLengthAndChunkedLoad() throws {
        let tag = freshTag()
        let layer = archive([("hello.txt", Data("hello from archive\n".utf8), 48)])
        // libarchive can include binary SCHILY.xattr values in a local PAX
        // header. They describe the outer file and are ignored by the loader.
        let paxValue = Data(" SCHILY.xattr.com.apple.provenance=".utf8) + Data([1, 2, 0, 0xfe, 10])
        let pax = Data(String(paxValue.count + 2).utf8) + paxValue
        let body = archive([("PaxHeader/manifest.json", pax, 120)] + (try image(tag, layer: layer)))
        let response = Wire.call("POST", "/images/load?quiet=0", raw: body)
        #expect(response.status == 200)
        #expect(response.text.contains("Loaded image: " + tag))
        let dir = try #require(Store.imageDir(tag))
        let lower = try #require(Store.lower(ofImage: dir))
        #expect(Layers.read(lower: lower, upper: "", "/hello.txt") == "hello from archive\n")
        let id = (dir as NSString).lastPathComponent

        let second = freshTag()
        let chunked = archive(try image(second, layer: layer))
        let fd = Wire.connect()
        defer { close(fd) }
        var request = Data("POST /v1.52/images/load HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\n\r\n".utf8)
        for offset in stride(from: 0, to: chunked.count, by: 333) {
            let bytes = chunked[offset..<min(offset + 333, chunked.count)]
            request.append(Data("\(String(bytes.count, radix: 16))\r\n".utf8))
            request.append(bytes)
            request.append(Data("\r\n".utf8))
        }
        request.append(Data("0\r\n\r\n".utf8))
        Wire.send(fd, request)
        shutdown(fd, SHUT_WR)
        let loaded = Wire.parse(Wire.readAll(fd))
        #expect(loaded.status == 200)
        #expect(API.imageID(second) == id)
    }

    @Test func refusesInvalidAndIncompleteArchives() throws {
        let base = freshTag()
        let layer = archive([("old.txt", Data("before".utf8), 48)])
        let different = archive([("new.txt", Data("after".utf8), 48)])
        #expect(Wire.call("POST", "/images/load", raw: archive(try image(base, layer: layer))).status == 200)
        let before = try #require(API.imageID(base))

        // The declared diff ID is already in the store, but the new blob does
        // not match it. Do not silently use the cached chain.
        let badDiff = try image(base, layer: different, claimedDiff: "sha256:" + Store.sha256(layer))
        #expect(Wire.call("POST", "/images/load", raw: archive(badDiff)).status == 400)
        #expect(API.imageID(base) == before)

        let tag = freshTag()
        let invalid = try image(tag, layer: layer, blobName: String(repeating: "0", count: 64))
        #expect(Wire.call("POST", "/images/load", raw: archive(invalid)).status == 400)
        #expect(API.imageID(tag) == nil)

        let valid = try image(tag, layer: layer)
        for unsafe in [("../outside", Data(), UInt8(48)), ("link", Data(), UInt8(50)), valid[0]] {
            #expect(Wire.call("POST", "/images/load", raw: archive(valid + [unsafe])).status == 400)
            #expect(API.imageID(tag) == nil)
        }
        let body = archive(valid)
        #expect(Wire.call("POST", "/images/load", raw: Data(body.dropLast())).status == 400)
        #expect(API.imageID(tag) == nil)

        let fd = Wire.connect()
        defer { close(fd) }
        let header = "POST /v1.52/images/load HTTP/1.1\r\nHost: d\r\nContent-Length: \(body.count + 1)\r\n\r\n"
        Wire.send(fd, Data(header.utf8) + body)
        shutdown(fd, SHUT_WR)
        #expect(Wire.parse(Wire.readAll(fd)).status == 400)
        #expect(API.imageID(tag) == nil)
    }
}
