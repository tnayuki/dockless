import CryptoKit
import Foundation
import SwiftProtobuf
import Testing

@testable import DklCore

struct PolicyMetadataTests {
    private typealias Descriptor = PolicyAttestations.Descriptor

    private func descriptor(_ bytes: Data, _ mediaType: String) -> Descriptor {
        Descriptor(mediaType: mediaType, digest: "sha256:" + Store.sha256(bytes), size: Int64(bytes.count))
    }

    private func dictionary(_ d: Descriptor, extra: [String: Any] = [:]) -> [String: Any] {
        ["mediaType": d.mediaType, "digest": d.digest, "size": d.size].merging(extra) { _, rhs in rhs }
    }

    private func json(_ data: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: data, options: [.sortedKeys])
    }

    @Test func resolvesCheckedAttestationChain() throws {
        let manifest = descriptor(Data("image manifest".utf8), PolicyAttestations.manifestType)
        let provenance = Data("provenance".utf8)
        let prov = descriptor(provenance, PolicyAttestations.inTotoType)
        let attestationData = try json([
            "schemaVersion": 2,
            "layers": [dictionary(prov, extra: ["annotations": [PolicyAttestations.predicateKey: PolicyAttestations.provenanceTypes[1]]])],
        ])
        let attestation = descriptor(attestationData, PolicyAttestations.manifestType)
        let signatureData = Data("sigstore bundle bytes".utf8)
        let signature = descriptor(signatureData, PolicyAttestations.bundleType)
        let signatureManifestData = try json(["schemaVersion": 2, "layers": [dictionary(signature)]])
        var signatureManifest = descriptor(signatureManifestData, PolicyAttestations.manifestType)
        signatureManifest.artifactType = PolicyAttestations.bundleType
        var legacy = descriptor(Data("legacy".utf8), PolicyAttestations.manifestType)
        legacy.artifactType = PolicyAttestations.cosignType
        let imageEntry = dictionary(manifest, extra: ["platform": ["os": "linux", "architecture": "arm64"]])
        let attestationEntry = dictionary(
            attestation,
            extra: [
                "annotations": ["vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": manifest.digest]
            ])
        let rootBytes = try json(["schemaVersion": 2, "manifests": [imageEntry, attestationEntry]])
        let root = descriptor(rootBytes, PolicyAttestations.indexType)
        let data = [attestation.digest: attestationData, signature.digest: signatureData, signatureManifest.digest: signatureManifestData, prov.digest: provenance]
        let chain = try PolicyAttestations.resolve(
            root: root, rootBytes: rootBytes, manifest: manifest.digest, arch: "arm64", predicates: [PolicyAttestations.provenanceTypes[1]],
            fetch: { try #require(data[$0.digest]) },
            referrers: { digest, _ in
                #expect(digest == attestation.digest)
                return [legacy, signatureManifest]
            })
        #expect(chain.root == root.digest && chain.imageManifest == manifest.digest)
        #expect(chain.attestationManifest == attestation.digest)
        #expect(chain.signatureManifests == [signatureManifest.digest])
        #expect(chain.blobs.count == 5)
        #expect(chain.blobs[signature.digest]?.data == signatureData)
        #expect(chain.blobs[prov.digest]?.data == provenance)
        let encoded = try chain.serializedData()
        #expect(try Bk_AttestationChain(serializedBytes: encoded) == chain)
        #expect(throws: Failure.self) {
            try PolicyAttestations.resolve(
                root: root, rootBytes: rootBytes, manifest: manifest.digest, arch: "arm64", predicates: [],
                fetch: { $0.digest == signature.digest ? Data("wrong".utf8) : try #require(data[$0.digest]) }, referrers: { _, _ in [signatureManifest] })
        }
        #expect(throws: Failure.self) {
            try PolicyAttestations.resolve(
                root: root, rootBytes: rootBytes, manifest: manifest.digest, arch: "amd64", predicates: [],
                fetch: { _ in Data() }, referrers: { _, _ in [] })
        }
        let unsigned = try PolicyAttestations.resolve(
            root: root, rootBytes: rootBytes, manifest: manifest.digest, arch: "arm64", predicates: [],
            fetch: { try #require(data[$0.digest]) }, referrers: { _, _ in [] })
        #expect(unsigned.signatureManifests.isEmpty && unsigned.blobs.count == 2)
    }

    @Test func computesHTTPChecksumWithExactBinarySuffix() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let data = Data([0, 255, 13, 10])
        let suffix = Data([128, 0, 10])
        try data.write(to: url)
        let expected = [
            "sha256:" + Store.hex(SHA256.hash(data: data + suffix)),
            "sha384:" + Store.hex(SHA384.hash(data: data + suffix)),
            "sha512:" + Store.hex(SHA512.hash(data: data + suffix)),
        ]
        for (algo, digest) in expected.enumerated() {
            let response = try BuildSources.checksum(
                path: url.path,
                request: Bk_ChecksumRequest.with {
                    $0.algo = Int32(algo)
                    $0.suffix = suffix
                })
            #expect(response.digest == digest && response.suffix == suffix)
        }
        #expect(throws: Failure.self) {
            try BuildSources.checksum(path: url.path, request: Bk_ChecksumRequest.with { $0.algo = 3 })
        }
        #expect(throws: Failure.self) {
            try BuildSources.checksum(path: url.path, request: Bk_ChecksumRequest.with { $0.suffix = Data(repeating: 0, count: 4097) })
        }
    }

    @Test func verifiesUnmodifiedGitObjectBytes() throws {
        let commit = Data("tree 0000000000000000000000000000000000000000\n\nmessage\n".utf8)
        let encoded = Data("commit \(commit.count)\0".utf8) + commit
        let sha1 = Store.hex(Insecure.SHA1.hash(data: encoded))
        let sha256 = Store.sha256(encoded)
        try BuildSources.verifyGitObject(commit, type: "commit", digest: sha1)
        try BuildSources.verifyGitObject(commit, type: "commit", digest: sha256)
        #expect(throws: Failure.self) { try BuildSources.verifyGitObject(Data(commit.dropLast()), type: "commit", digest: sha1) }
        #expect(throws: Failure.self) { try BuildSources.verifyGitObject(commit, type: "tag", digest: sha256) }
    }

    @Test func accumulatesMetadataForSeparatePolicyCallbacks() throws {
        let op = try Bk_SourceOp.with { $0.identifier = "docker-image://example.org/a:latest" }.serializedData()
        let digest = "sha256:" + String(repeating: "a", count: 64)
        let config = Bk_PolicySource.with {
            $0.op = op
            $0.image.digest = digest
            $0.image.config = Data("config".utf8)
        }
        var attestation = Bk_PolicySource.with {
            $0.op = op
            $0.image.digest = digest
            $0.image.attestationChain.root = digest
        }
        let joined = try config.adding(attestation)
        #expect(joined.image.config == config.image.config)
        #expect(joined.image.attestationChain == attestation.image.attestationChain)
        #expect(try joined.adding(config) == joined)
        attestation.image.digest = "sha256:" + String(repeating: "b", count: 64)
        #expect(throws: Failure.self) { try joined.adding(attestation) }
    }

    @Test func rejectsUnpinnedImageChecksum() throws {
        var original = Bk_SourceOp.with { $0.identifier = "docker-image://example.org/a:latest" }
        let digest = "sha256:" + String(repeating: "a", count: 64)
        var pinned = original
        pinned.attrs["image.checksum"] = digest
        #expect(throws: Failure.self) { try SourceRules.validate(pinned, replacing: original) }
        pinned.identifier += "@" + digest
        try SourceRules.validate(pinned, replacing: original)
        original.identifier = "docker-image://example.org/a@" + digest
        try SourceRules.validate(pinned, replacing: original)
    }
}
