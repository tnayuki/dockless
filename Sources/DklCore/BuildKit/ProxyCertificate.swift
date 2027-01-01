import Darwin
import Foundation
import Security

// A CA used only for the lifetime of a proxied exec. The private key and
// certificates are created in memory; no certificate is installed on macOS.
struct ProxyCertificate {
    private let key: SecKey
    let certificate: SecCertificate
    private let name: Data

    init() throws {
        name = Self.name("Dockless BuildKit exec proxy")
        key = try Self.key()
        certificate = try Self.certificate(subject: name, publicKey: key, issuer: name, signer: key, host: nil)
    }

    var pem: Data {
        Data(
            ("-----BEGIN CERTIFICATE-----\n" + (SecCertificateCopyData(certificate) as Data).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
                + "\n-----END CERTIFICATE-----\n").utf8)
    }

    func identity(host: String) throws -> SecIdentity {
        let leafKey = try Self.key()
        let leaf = try Self.certificate(subject: Self.name(String(host.prefix(64))), publicKey: leafKey, issuer: name, signer: key, host: host)
        guard let identity = SecIdentityCreate(nil, leaf, leafKey) else { throw Failure("cannot create proxy TLS identity") }
        return identity
    }

    private static func key() throws -> SecKey {
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048, kSecAttrIsPermanent as String: false]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else { throw Failure("cannot generate proxy TLS key") }
        return key
    }

    private static func name(_ text: String) -> Data { sequence(der(0x31, sequence(oid([0x55, 4, 3]) + der(0x0C, Data(text.utf8))))) }

    private static func der(_ tag: UInt8, _ body: Data) -> Data {
        var result = Data([tag])
        if body.count < 128 {
            result.append(UInt8(body.count))
        } else {
            var size = body.count
            var bytes = [UInt8]()
            while size > 0 {
                bytes.insert(UInt8(size & 255), at: 0)
                size >>= 8
            }
            result.append(0x80 | UInt8(bytes.count))
            result.append(contentsOf: bytes)
        }
        return result + body
    }

    private static func oid(_ bytes: [UInt8]) -> Data { der(6, Data(bytes)) }
    private static func sequence(_ data: Data) -> Data { der(0x30, data) }
    private static func bitString(_ data: Data) -> Data { der(3, Data([0]) + data) }
    private static func int(_ data: Data) -> Data { der(2, data) }

    private static let rsa = sequence(oid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]) + der(5, Data()))
    private static let signature = sequence(oid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]) + der(5, Data()))
    private static func extensionValue(_ type: UInt8, _ value: Data, critical: Bool = false) -> Data {
        sequence(oid([0x55, 0x1d, type]) + (critical ? der(1, Data([255])) : Data()) + der(4, value))
    }

    private static func certificate(subject: Data, publicKey: SecKey, issuer: Data, signer: SecKey, host: String?) throws -> SecCertificate {
        guard let publicPart = SecKeyCopyPublicKey(publicKey), let publicData = SecKeyCopyExternalRepresentation(publicPart, nil) else {
            throw Failure("cannot export proxy TLS public key")
        }
        let spki = sequence(rsa + bitString(publicData as Data))
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        let now = Date()
        func time(_ offset: Double) -> Data { der(0x17, Data(formatter.string(from: now.addingTimeInterval(offset)).utf8)) }
        var serial = UUID().uuid
        var serialBytes = withUnsafeBytes(of: &serial) { Array($0) }
        while serialBytes.count > 1 && serialBytes.first == 0 { serialBytes.removeFirst() }
        if let first = serialBytes.first, first & 0x80 != 0 { serialBytes.insert(0, at: 0) }
        let serialData = Data(serialBytes)
        var extensions: Data
        if let host {
            var ip = in_addr()
            var ip6 = in6_addr()
            let san: Data
            if inet_pton(AF_INET, host, &ip) == 1 {
                san = withUnsafeBytes(of: &ip) { der(0x87, Data($0)) }
            } else if inet_pton(AF_INET6, host, &ip6) == 1 {
                san = withUnsafeBytes(of: &ip6) { der(0x87, Data($0)) }
            } else {
                guard !host.isEmpty, host.utf8.count <= 253, host.utf8.allSatisfy({ (33...126).contains($0) }) else { throw Failure("invalid TLS proxy host") }
                san = der(0x82, Data(host.utf8))
            }
            extensions = extensionValue(17, sequence(san))
            extensions += extensionValue(19, sequence(Data()), critical: true)
            extensions += extensionValue(15, der(3, Data([5, 0xa0])), critical: true)
            extensions += extensionValue(37, sequence(oid([0x2b, 6, 1, 5, 5, 7, 3, 1])))
        } else {
            extensions = extensionValue(19, sequence(der(1, Data([255]))), critical: true)
            extensions += extensionValue(15, der(3, Data([2, 0x84])), critical: true)
        }
        let tbs = sequence(
            der(0xa0, int(Data([2]))) + int(serialData) + signature + issuer + sequence(time(-3600) + time(86400))
                + subject + spki + der(0xa3, sequence(extensions)))
        guard let signed = SecKeyCreateSignature(signer, .rsaSignatureMessagePKCS1v15SHA256, tbs as CFData, nil),
            let cert = SecCertificateCreateWithData(nil, sequence(tbs + signature + bitString(signed as Data)) as CFData)
        else { throw Failure("cannot create proxy TLS certificate") }
        return cert
    }
}
