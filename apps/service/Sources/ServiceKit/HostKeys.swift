import CryptoKit
import Foundation
import Security

/// A server's host key, as SSH writes it. Relocker never trusts a server's name: a server is its
/// host key, and this is where a signature made with one is checked.
public enum HostKey {
    /// The fingerprint OpenSSH prints: "SHA256:" and the unpadded base64 of the key's SHA-256.
    public static func fingerprint(_ blob: [UInt8]) -> String {
        let digest = Data(SHA256.hash(data: Data(blob))).base64EncodedString()
        return "SHA256:" + digest.trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }

    /// The kinds of host key Relocker knows a server by: P-384, P-521 and RSA.
    public static let acceptedTypes = ["ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"]
    /// Host keys on a 256-bit curve. Relocker reads their type only to say why it won't use them.
    public static let refusedTypes = ["ssh-ed25519", "ecdsa-sha2-nistp256"]
    /// What `ssh` is told to accept from a server, so that it holds to the same rule.
    public static let acceptedAlgorithms = ["ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"]

    private static func type(of blob: [UInt8]) -> String? {
        var reader = SSHReader(blob)
        guard let type = try? reader.text(), reader.remaining > 0 else { return nil }
        return type
    }

    /// Whether the blob is a host key of a kind Relocker knows a server by.
    public static func isKnownType(_ blob: [UInt8]) -> Bool {
        type(of: blob).map(acceptedTypes.contains) ?? false
    }

    /// Whether the blob is a host key on a 256-bit curve, which Relocker won't know a server by.
    public static func isOn256BitCurve(_ blob: [UInt8]) -> Bool {
        type(of: blob).map(refusedTypes.contains) ?? false
    }

    /// Whether `signature`, an SSH signature blob, is this key's signature over `data`. Anything
    /// that doesn't parse exactly, uses SHA-1, or uses a key type Relocker doesn't know is false.
    /// A key on a 256-bit curve is one of those: its signature is never even checked.
    public static func verify(keyBlob: [UInt8], signature: [UInt8], data: [UInt8]) -> Bool {
        (try? verifyThrowing(keyBlob: keyBlob, signature: signature, data: data)) ?? false
    }

    private static func verifyThrowing(keyBlob: [UInt8], signature: [UInt8], data: [UInt8]) throws -> Bool {
        var key = SSHReader(keyBlob)
        var sig = SSHReader(signature)
        let type = try key.text()
        let algorithm = try sig.text()
        switch type {
        case "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            let curve = try key.text()
            let point = try key.string()
            try key.finish()
            var inner = SSHReader(try sig.string())
            try sig.finish()
            guard algorithm == type, "ecdsa-sha2-" + curve == type else { return false }
            let size = type == "ecdsa-sha2-nistp384" ? 48 : 66
            let r = try inner.unsignedMpint(size: size)
            let s = try inner.unsignedMpint(size: size)
            try inner.finish()
            let raw = Data(r + s)
            // CryptoKit hashes with the curve's own digest: SHA-384 and SHA-512, as SSH does.
            if size == 48 {
                return try P384.Signing.PublicKey(x963Representation: Data(point)).isValidSignature(.init(rawRepresentation: raw), for: Data(data))
            }
            return try P521.Signing.PublicKey(x963Representation: Data(point)).isValidSignature(.init(rawRepresentation: raw), for: Data(data))

        case "ssh-rsa":
            let exponent = try key.unsignedMpint()
            let modulus = try key.unsignedMpint()
            try key.finish()
            let raw = try sig.string()
            try sig.finish()
            // "ssh-rsa" as a signature algorithm means SHA-1, which is refused.
            let hash: SecKeyAlgorithm
            switch algorithm {
            case "rsa-sha2-256": hash = .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512": hash = .rsaSignatureMessagePKCS1v15SHA512
            default: return false
            }
            guard (256...2048).contains(modulus.count), !exponent.isEmpty, exponent.count <= 8, raw.count <= modulus.count else { return false }
            let der = DER.sequence(DER.integer(modulus) + DER.integer(exponent))
            let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
            guard let secKey = SecKeyCreateWithData(Data(der) as CFData, attributes as CFDictionary, nil) else { return false }
            // SSH may drop a signature's leading zero bytes; PKCS#1 wants the modulus's length.
            let padded = [UInt8](repeating: 0, count: modulus.count - raw.count) + raw
            return SecKeyVerifySignature(secKey, hash, Data(data) as CFData, Data(padded) as CFData, nil)

        default:
            return false
        }
    }
}

extension SSHReader {
    /// A non-negative mpint, as its magnitude with no leading zeros. A negative number, or one
    /// with zero bytes it doesn't need, is refused: there is one way to write each number.
    public mutating func unsignedMpint() throws -> [UInt8] {
        var bytes = try string()
        guard let first = bytes.first else { return [] }
        guard first & 0x80 == 0 else { throw SSHWireError("A number is negative.") }
        if first == 0 {
            guard bytes.count > 1, bytes[1] & 0x80 != 0 else { throw SSHWireError("A number has a zero byte it doesn't need.") }
            bytes.removeFirst()
        }
        return bytes
    }

    /// The same, padded on the left to `size` bytes. Zero, and anything wider, is refused.
    public mutating func unsignedMpint(size: Int) throws -> [UInt8] {
        let magnitude = try unsignedMpint()
        guard size > 0, !magnitude.isEmpty, magnitude.count <= size else { throw SSHWireError("A number is out of range for its key.") }
        return [UInt8](repeating: 0, count: size - magnitude.count) + magnitude
    }
}

/// Just enough DER to hand an RSA public key to the Security framework.
enum DER {
    static func length(_ count: Int) -> [UInt8] {
        if count < 0x80 { return [UInt8(count)] }
        var bytes: [UInt8] = []
        var rest = count
        while rest > 0 {
            bytes.insert(UInt8(rest & 0xff), at: 0)
            rest >>= 8
        }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    static func integer(_ magnitude: [UInt8]) -> [UInt8] {
        let body = (magnitude.first ?? 0) & 0x80 != 0 ? [0] + magnitude : magnitude
        return [0x02] + length(body.count) + body
    }

    static func sequence(_ contents: [UInt8]) -> [UInt8] {
        [0x30] + length(contents.count) + contents
    }
}
