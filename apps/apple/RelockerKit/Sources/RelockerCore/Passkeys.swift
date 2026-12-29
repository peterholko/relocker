import CryptoKit
import Foundation
import Security

// WebAuthn for passkeys the Apple apps create and use: "none" attestation, and
// authenticator data as the AutoFill provider must return it. Passkeys sync,
// so they are flagged backup eligible and backed up.
//
// A site lists the key types it accepts, and Relocker makes the strongest of
// them: ES384 (ECDSA on P-384), then RS256 (RSA with PKCS#1 v1.5 and SHA-256,
// on a 3072-bit key). It makes no ES256 passkey (ECDSA on P-256, a 256-bit
// curve): one made before still signs in, until it is made again at its site.

/// The few CBOR shapes WebAuthn needs (RFC 8949): definite lengths, canonical order.
public enum CBOR {
    public static func head(_ major: UInt8, _ length: Int) -> Bytes {
        switch length {
        case ..<24: return [major << 5 | UInt8(length)]
        case ..<0x100: return [major << 5 | 24, UInt8(length)]
        case ..<0x10000: return [major << 5 | 25, UInt8(length >> 8), UInt8(length & 0xFF)]
        default: return [major << 5 | 26] + withUnsafeBytes(of: UInt32(length).bigEndian) { Bytes($0) }
        }
    }

    public static func int(_ value: Int) -> Bytes {
        value >= 0 ? head(0, value) : head(1, -1 - value)
    }

    public static func bytes(_ value: Bytes) -> Bytes {
        head(2, value.count) + value
    }

    public static func text(_ value: String) -> Bytes {
        let utf8 = Encoding.utf8(value)
        return head(3, utf8.count) + utf8
    }

    /// A map whose entries are already encoded, in the given (canonical) order.
    public static func map(_ entries: [(Bytes, Bytes)]) -> Bytes {
        entries.reduce(head(5, entries.count)) { $0 + $1.0 + $1.1 }
    }
}

/// A passkey's key type, by its WebAuthn name.
public enum PasskeyAlgorithm: String, CaseIterable, Sendable {
    case es256 = "ES256"
    case es384 = "ES384"
    case rs256 = "RS256"

    /// Its number in the IANA COSE Algorithms registry, which is how a site lists it.
    public var coseIdentifier: Int {
        switch self {
        case .es256: return -7
        case .es384: return -35
        case .rs256: return -257
        }
    }

    /// The types Relocker makes for a new passkey, strongest first. ES256 isn't one of them.
    public static let preference: [PasskeyAlgorithm] = [.es384, .rs256]

    /// Whether Relocker makes new passkeys of this type. A type it doesn't make is still read
    /// and still signs in.
    public var isMade: Bool { PasskeyAlgorithm.preference.contains(self) }

    /// The strongest type Relocker makes among the COSE identifiers a site accepts, whatever
    /// order it lists them in. A list with none of them gets nil: one that is empty, or one that
    /// offers only ES256 or types Relocker doesn't know.
    public static func strongest(among offered: [Int]) -> PasskeyAlgorithm? {
        preference.first { offered.contains($0.coseIdentifier) }
    }
}

/// The little DER that RSA keys need (X.690). CryptoKit has no RSA, and the Security framework
/// reads and writes PKCS#1, while the vault stores every passkey's private key as PKCS#8.
enum DER {
    static let malformed = RelockerError.invalidFormat("The passkey's private key is malformed.")

    static func element(_ tag: UInt8, _ content: Bytes) -> Bytes {
        var length = Bytes()
        if content.count < 0x80 {
            length = [UInt8(content.count)]
        } else {
            var rest = content.count
            while rest > 0 {
                length.insert(UInt8(rest & 0xFF), at: 0)
                rest >>= 8
            }
            length.insert(0x80 | UInt8(length.count), at: 0)
        }
        return [tag] + length + content
    }

    /// Takes one element with this tag off the front: its content, and what follows it.
    /// Lengths must be in DER's one shortest form.
    static func read(_ tag: UInt8, from bytes: ArraySlice<UInt8>) throws -> (content: ArraySlice<UInt8>, rest: ArraySlice<UInt8>) {
        guard bytes.count >= 2, bytes.first == tag else { throw malformed }
        var index = bytes.startIndex + 1
        var count = Int(bytes[index])
        index += 1
        if count >= 0x80 {
            let octets = count & 0x7F
            guard (1...4).contains(octets), bytes.endIndex - index >= octets, bytes[index] != 0 else { throw malformed }
            count = bytes[index..<(index + octets)].reduce(0) { $0 << 8 | Int($1) }
            index += octets
            guard count >= 0x80 else { throw malformed }
        }
        guard bytes.endIndex - index >= count else { throw malformed }
        return (bytes[index..<(index + count)], bytes[(index + count)...])
    }

    /// An INTEGER's content as an unsigned big-endian number: no sign byte, no leading zeros.
    static func unsigned(_ integer: ArraySlice<UInt8>) -> Bytes {
        Bytes(integer.drop { $0 == 0 })
    }

    /// AlgorithmIdentifier { rsaEncryption (1.2.840.113549.1.1.1), NULL }, without its SEQUENCE header.
    static let rsaEncryption: Bytes = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00]

    /// PKCS#8 PrivateKeyInfo around a PKCS#1 RSAPrivateKey (RFC 5208 §5, RFC 8017 A.1.2).
    static func rsaPKCS8(pkcs1: Bytes) -> Bytes {
        element(0x30, [0x02, 0x01, 0x00] + element(0x30, rsaEncryption) + element(0x04, pkcs1))
    }

    /// The PKCS#1 RSAPrivateKey inside a PKCS#8 PrivateKeyInfo. Anything else, or anything extra, is refused.
    static func rsaPKCS1(pkcs8: Bytes) throws -> Bytes {
        let (info, afterInfo) = try read(0x30, from: pkcs8[...])
        let (version, afterVersion) = try read(0x02, from: info)
        let (algorithm, afterAlgorithm) = try read(0x30, from: afterVersion)
        let (key, afterKey) = try read(0x04, from: afterAlgorithm)
        guard afterInfo.isEmpty, Bytes(version) == [0], Bytes(algorithm) == rsaEncryption, afterKey.isEmpty else {
            throw malformed
        }
        return Bytes(key)
    }

    /// The modulus and public exponent in a PKCS#1 RSAPublicKey (RFC 8017 A.1.1).
    static func rsaPublicNumbers(pkcs1: Bytes) throws -> (modulus: Bytes, exponent: Bytes) {
        let (key, afterKey) = try read(0x30, from: pkcs1[...])
        let (modulus, afterModulus) = try read(0x02, from: key)
        let (exponent, afterExponent) = try read(0x02, from: afterModulus)
        guard afterKey.isEmpty, afterExponent.isEmpty else { throw malformed }
        return (unsigned(modulus), unsigned(exponent))
    }
}

/// A passkey's private key, of any of the three types.
public struct PasskeyKey {
    /// The size of the RSA keys Relocker makes for RS256, and the smallest it signs with.
    public static let rsaBits = 3072

    private enum Material {
        case p256(P256.Signing.PrivateKey)
        case p384(P384.Signing.PrivateKey)
        case rsa(SecKey)
    }

    public let algorithm: PasskeyAlgorithm
    private let material: Material

    private init(algorithm: PasskeyAlgorithm, material: Material) {
        self.algorithm = algorithm
        self.material = material
    }

    private static func failure(_ what: String, _ error: Unmanaged<CFError>?) -> RelockerError {
        let reason = error.map { ($0.takeRetainedValue() as Error).localizedDescription } ?? "no reason given"
        return .invalidFormat("\(what): \(reason)")
    }

    /// A new key. An RSA key takes a moment to make, so this is worth keeping off the main thread.
    public static func generate(_ algorithm: PasskeyAlgorithm) throws -> PasskeyKey {
        switch algorithm {
        case .es256:
            // A P-256 key is only ever read, from a passkey made before. None is made.
            throw RelockerError.invalidFormat("Relocker doesn't make P-256 (ES256) passkeys.")
        case .es384:
            return PasskeyKey(algorithm: algorithm, material: .p384(P384.Signing.PrivateKey()))
        case .rs256:
            // Not permanent, so it is made in memory and never becomes a Keychain item.
            let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: rsaBits]
            var error: Unmanaged<CFError>?
            guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
                throw failure("The RSA key couldn't be made", error)
            }
            return PasskeyKey(algorithm: algorithm, material: .rsa(key))
        }
    }

    /// The key a passkey item holds: PKCS#8, of the type the item names.
    public init(algorithm: PasskeyAlgorithm, pkcs8: Bytes) throws {
        self.algorithm = algorithm
        do {
            switch algorithm {
            case .es256:
                material = .p256(try P256.Signing.PrivateKey(derRepresentation: pkcs8))
            case .es384:
                material = .p384(try P384.Signing.PrivateKey(derRepresentation: pkcs8))
            case .rs256:
                let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
                var error: Unmanaged<CFError>?
                guard let key = SecKeyCreateWithData(Data(try DER.rsaPKCS1(pkcs8: pkcs8)) as CFData, attributes as CFDictionary, &error) else {
                    throw PasskeyKey.failure("The passkey's RSA key couldn't be read", error)
                }
                guard SecKeyGetBlockSize(key) * 8 >= PasskeyKey.rsaBits else {
                    throw RelockerError.invalidFormat("The passkey's RSA key is under \(PasskeyKey.rsaBits) bits.")
                }
                material = .rsa(key)
            }
        } catch let error as RelockerError {
            throw error
        } catch {
            throw DER.malformed
        }
    }

    private static func external(_ key: SecKey) throws -> Bytes {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &error) else {
            throw failure("The RSA key couldn't be exported", error)
        }
        return Bytes(data as Data)
    }

    private static func publicKey(of key: SecKey) throws -> SecKey {
        guard let publicKey = SecKeyCopyPublicKey(key) else {
            throw RelockerError.invalidFormat("The RSA key has no public half.")
        }
        return publicKey
    }

    /// PKCS#8 (PrivateKeyInfo), as the passkey item stores it.
    public func pkcs8() throws -> Bytes {
        switch material {
        // CryptoKit's DER form of a private key is PKCS#8.
        case let .p256(key): return Bytes(key.derRepresentation)
        case let .p384(key): return Bytes(key.derRepresentation)
        // The Security framework exports PKCS#1.
        case let .rsa(key): return DER.rsaPKCS8(pkcs1: try PasskeyKey.external(key))
        }
    }

    /// The public key as a COSE_Key, in CTAP2's canonical order.
    public func coseKey() throws -> Bytes {
        switch material {
        // kty EC2, alg, crv, x, y (RFC 9053 §7.1.1): crv 1 is P-256 and 2 is P-384.
        case let .p256(key): return PasskeyKey.ellipticCurve(crv: 1, point: Bytes(key.publicKey.x963Representation), alg: algorithm)
        case let .p384(key): return PasskeyKey.ellipticCurve(crv: 2, point: Bytes(key.publicKey.x963Representation), alg: algorithm)
        // kty RSA, alg, n, e (RFC 8230 §4).
        case let .rsa(key):
            let numbers = try DER.rsaPublicNumbers(pkcs1: try PasskeyKey.external(try PasskeyKey.publicKey(of: key)))
            return CBOR.map([
                (CBOR.int(1), CBOR.int(3)),
                (CBOR.int(3), CBOR.int(algorithm.coseIdentifier)),
                (CBOR.int(-1), CBOR.bytes(numbers.modulus)),
                (CBOR.int(-2), CBOR.bytes(numbers.exponent))
            ])
        }
    }

    /// `point` is the uncompressed X9.63 form: 0x04, then x and y, each the curve's field size.
    private static func ellipticCurve(crv: Int, point: Bytes, alg: PasskeyAlgorithm) -> Bytes {
        let size = (point.count - 1) / 2
        return CBOR.map([
            (CBOR.int(1), CBOR.int(2)),
            (CBOR.int(3), CBOR.int(alg.coseIdentifier)),
            (CBOR.int(-1), CBOR.int(crv)),
            (CBOR.int(-2), CBOR.bytes(Array(point[1..<(1 + size)]))),
            (CBOR.int(-3), CBOR.bytes(Array(point[(1 + size)...])))
        ])
    }

    /// A WebAuthn assertion signature (WebAuthn §6.5.5): ECDSA signatures are DER, over SHA-256
    /// for ES256 and SHA-384 for ES384. An RS256 signature is the bare PKCS#1 v1.5 value.
    public func signature(for message: Bytes) throws -> Bytes {
        switch material {
        case let .p256(key): return Bytes(try key.signature(for: Data(message)).derRepresentation)
        case let .p384(key): return Bytes(try key.signature(for: Data(message)).derRepresentation)
        case let .rsa(key):
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, Data(message) as CFData, &error) else {
                throw PasskeyKey.failure("The passkey couldn't sign", error)
            }
            return Bytes(signature as Data)
        }
    }

    /// Whether a signature is this key's over the message, as a site would check it.
    public func isValidSignature(_ signature: Bytes, for message: Bytes) -> Bool {
        switch material {
        case let .p256(key):
            guard let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            return key.publicKey.isValidSignature(parsed, for: Data(message))
        case let .p384(key):
            guard let parsed = try? P384.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            return key.publicKey.isValidSignature(parsed, for: Data(message))
        case let .rsa(key):
            guard let publicKey = try? PasskeyKey.publicKey(of: key) else { return false }
            return SecKeyVerifySignature(publicKey, .rsaSignatureMessagePKCS1v15SHA256, Data(message) as CFData, Data(signature) as CFData, nil)
        }
    }
}

public enum Passkeys {
    /// User present, user verified, backup eligible, backed up.
    static let assertionFlags: UInt8 = 0x01 | 0x04 | 0x08 | 0x10
    /// The same, plus attested credential data.
    static let registrationFlags: UInt8 = assertionFlags | 0x40
    /// All zeros: no attestation, so no claim about which authenticator made it.
    static let aaguid = Bytes(repeating: 0, count: 16)

    public static func authenticatorData(rpId: String, flags: UInt8, attested: (credentialId: Bytes, coseKey: Bytes)? = nil) -> Bytes {
        var data = Primitives.sha256(Encoding.utf8(rpId))
        data.append(flags)
        data += [0, 0, 0, 0] // Sign count: always zero for a synced passkey.
        if let attested {
            data += aaguid
            data += [UInt8(attested.credentialId.count >> 8), UInt8(attested.credentialId.count & 0xFF)]
            data += attested.credentialId
            data += attested.coseKey
        }
        return data
    }

    /// Values only, so it may cross threads: the key is made off the main one.
    public struct NewPasskey: @unchecked Sendable {
        /// The item payload to encrypt into the `passkeys` collection.
        public var payload: JSONValue
        public var credentialId: Bytes
        /// What the AutoFill provider returns to the system for the registration.
        public var attestationObject: Bytes
    }

    /// A new passkey for a registration request, of the type chosen from what the site accepts.
    public static func create(
        algorithm: PasskeyAlgorithm,
        rpId: String,
        userName: String,
        userDisplayName: String,
        userHandle: Bytes,
        title: String? = nil
    ) throws -> NewPasskey {
        try create(key: try PasskeyKey.generate(algorithm), rpId: rpId, userName: userName, userDisplayName: userDisplayName, userHandle: userHandle, title: title)
    }

    /// The same, around a key that already exists. A registration goes through
    /// `create(algorithm:)`, which makes the key; this is its second half.
    public static func create(
        key: PasskeyKey,
        rpId: String,
        userName: String,
        userDisplayName: String,
        userHandle: Bytes,
        title: String? = nil
    ) throws -> NewPasskey {
        let algorithm = key.algorithm
        let credentialId = Encoding.randomBytes(32)
        let cose = try key.coseKey()
        let authData = authenticatorData(rpId: rpId, flags: registrationFlags, attested: (credentialId, cose))
        let attestation = CBOR.map([
            (CBOR.text("fmt"), CBOR.text("none")),
            (CBOR.text("attStmt"), CBOR.map([])),
            (CBOR.text("authData"), CBOR.bytes(authData))
        ])
        let payload: JSONValue = .object([
            ("v", 1),
            ("type", "passkey"),
            ("title", .string(title ?? (userName.isEmpty ? rpId : "\(userName) on \(rpId)"))),
            ("favorite", false),
            ("archived", false),
            ("rpId", .string(rpId)),
            ("credentialId", .string(Encoding.base64URL(credentialId))),
            ("userHandle", .string(Encoding.base64URL(userHandle))),
            ("userName", .string(userName)),
            ("userDisplayName", .string(userDisplayName)),
            ("publicKeyCose", .string(Encoding.base64URL(cose))),
            ("privateKeyPkcs8", .string(Encoding.base64URL(try key.pkcs8()))),
            ("algorithm", .string(algorithm.rawValue))
        ])
        return NewPasskey(payload: payload, credentialId: credentialId, attestationObject: attestation)
    }

    public struct Assertion {
        public var authenticatorData: Bytes
        /// The signature over authenticatorData || clientDataHash, in the form its key type uses.
        public var signature: Bytes
    }

    public static func assert(_ passkey: PasskeyEntry, clientDataHash: Bytes) throws -> Assertion {
        guard clientDataHash.count == 32 else {
            throw RelockerError.invalidParameters("The clientDataHash must be 32 bytes.")
        }
        let key = try PasskeyKey(algorithm: passkey.algorithm, pkcs8: passkey.privateKeyPkcs8)
        let authData = authenticatorData(rpId: passkey.rpId, flags: assertionFlags)
        return Assertion(authenticatorData: authData, signature: try key.signature(for: authData + clientDataHash))
    }
}
