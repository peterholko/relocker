import Foundation

// The key schedule (design.md: Key schedule), as packages/crypto/src/account-keys.ts,
// master-password.ts and secret-key.ts implement it.

public struct KdfParams: Equatable, Codable {
    public static let algorithm = "pbkdf2-sha256"
    public static let minIterations = 600_000
    public static let maxIterations = 10_000_000
    public static let saltLength = 16

    public var algorithm: String
    public var iterations: Int
    public var salt: Bytes

    public init(algorithm: String = KdfParams.algorithm, iterations: Int, salt: Bytes) {
        self.algorithm = algorithm
        self.iterations = iterations
        self.salt = salt
    }

    /// Applied whatever the server sends, so a server can't talk a client into a cheap derivation.
    public func validate() throws {
        guard algorithm == KdfParams.algorithm else {
            throw RelockerError.invalidParameters("Unsupported key derivation algorithm.")
        }
        guard iterations >= KdfParams.minIterations, iterations <= KdfParams.maxIterations else {
            throw RelockerError.invalidParameters(
                "Key derivation iterations must be between \(KdfParams.minIterations) and \(KdfParams.maxIterations)."
            )
        }
        guard salt.count == KdfParams.saltLength else {
            throw RelockerError.invalidParameters("The key derivation salt must be \(KdfParams.saltLength) bytes.")
        }
    }
}

public struct AccountKeys {
    /// Unwraps the collection keys. Never leaves the device.
    public var muk: Bytes
    /// Sent to the server at sign-in; reveals nothing about `muk`.
    public var authKey: Bytes

    public mutating func wipe() {
        Encoding.wipe(&muk)
        Encoding.wipe(&authKey)
    }
}

public enum KeySchedule {
    /// The exact bytes PBKDF2 receives: NFKD, then UTF-8.
    public static func masterPasswordBytes(_ password: String) throws -> Bytes {
        guard !password.isEmpty else {
            throw RelockerError.invalidParameters("The master password is empty.")
        }
        return Encoding.utf8(try nfkd(password))
    }

    /// Standard NFKD, as JavaScript's `normalize("NFKD")` gives it. ICU's transform, not Foundation's
    /// `decomposedStringWithCompatibilityMapping`: that one skips the reordering standard NFKD does
    /// after some compatibility mappings (a Greek spacing accent before a combining mark, doubled
    /// Tibetan vowel signs), so a password the web app accepted would open nothing here. Nil from
    /// ICU fails closed rather than falling back to the other spelling.
    public static func nfkd(_ text: String) throws -> String {
        guard let normalized = text.applyingTransform(StringTransform(rawValue: "Any-NFKD"), reverse: false) else {
            throw RelockerError.invalidParameters("The master password couldn't be normalized.")
        }
        return normalized
    }

    public static func stretch(_ password: String, kdf: KdfParams) throws -> Bytes {
        try kdf.validate()
        return try Primitives.pbkdf2SHA256(
            password: masterPasswordBytes(password),
            salt: kdf.salt,
            iterations: kdf.iterations
        )
    }

    public static func rootKey(stretched: Bytes, secretKey: Bytes, keysetId: String) throws -> Bytes {
        try Encoding.requireUUIDv4(keysetId, "keysetId")
        guard stretched.count == Primitives.keyLength, secretKey.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("Root key inputs must be 32 bytes each.")
        }
        return Primitives.hkdfSHA256(
            stretched + secretKey,
            salt: Encoding.utf8(keysetId),
            info: Encoding.utf8("relocker/v1/root")
        )
    }

    public static func accountKeys(rootKey: Bytes) throws -> AccountKeys {
        guard rootKey.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("A root key is 32 bytes.")
        }
        return AccountKeys(
            muk: Primitives.hkdfSHA256(rootKey, salt: [], info: Encoding.utf8("relocker/v1/muk")),
            authKey: Primitives.hkdfSHA256(rootKey, salt: [], info: Encoding.utf8("relocker/v1/auth"))
        )
    }

    public static func accountKeys(masterPassword: String, secretKey: Bytes, keysetId: String, kdf: KdfParams) throws -> AccountKeys {
        try Encoding.requireUUIDv4(keysetId, "keysetId")
        var stretched = try stretch(masterPassword, kdf: kdf)
        var root = try rootKey(stretched: stretched, secretKey: secretKey, keysetId: keysetId)
        defer {
            Encoding.wipe(&stretched)
            Encoding.wipe(&root)
        }
        return try accountKeys(rootKey: root)
    }

    /// What the server stores and compares: base64url(SHA-256(authKey)).
    public static func authVerifier(_ authKey: Bytes) throws -> String {
        guard authKey.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("An auth key is 32 bytes.")
        }
        return Encoding.base64URL(Primitives.sha256(authKey))
    }
}

/// A 256-bit key written as `PREFIX-` plus Base32 of `key || checksum`, in groups of five.
public struct PrintableKeyFormat {
    public let prefix: String
    public let checksumLabel: String
    public let name: String

    public static let secretKey = PrintableKeyFormat(prefix: "RLSK", checksumLabel: "relocker/secret-key/v1", name: "Secret Key")
    /// Relocker OTP's backup key, which opens its exported backups.
    public static let authenticatorBackupKey = PrintableKeyFormat(
        prefix: "RLAB", checksumLabel: "relocker/authenticator-backup-key/v1", name: "backup key"
    )

    private static let checksumLength = 4
    private static var encodedLength: Int { Int((Double((Primitives.keyLength + checksumLength) * 8) / 5).rounded(.up)) }

    private func checksum(_ key: Bytes) -> Bytes {
        Array(Primitives.sha256(Encoding.utf8(checksumLabel) + key).prefix(PrintableKeyFormat.checksumLength))
    }

    public func format(_ key: Bytes) throws -> String {
        guard key.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("A \(name) is \(Primitives.keyLength) bytes.")
        }
        let encoded = Array(Encoding.base32(key + checksum(key)))
        let groups = stride(from: 0, to: encoded.count, by: 5).map { String(encoded[$0..<min($0 + 5, encoded.count)]) }
        return "\(prefix)-\(groups.joined(separator: "-"))"
    }

    /// Accepts any case, ASCII spaces and hyphens; refuses a wrong prefix, length or checksum, and
    /// anything outside ASCII. It works on bytes: Swift compares strings by canonical equivalence,
    /// which let `RLS` and a Kelvin sign pass as `RLSK`, and its idea of whitespace includes U+0085.
    /// The TypeScript parser reads the same spellings.
    public func parse(_ text: String) throws -> Bytes {
        let invalid = RelockerError.invalidFormat("That is not a valid \(name).")
        var compact: Bytes = []
        for byte in text.utf8 {
            switch byte {
            // Space, tab, line feed, vertical tab, form feed, carriage return (JavaScript's ASCII \s), and the hyphen.
            case 0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x2D:
                continue
            case 0x61...0x7A:
                compact.append(byte - 0x20)
            case 0x21...0x7E:
                compact.append(byte)
            default:
                throw invalid
            }
        }
        let prefixBytes = Encoding.utf8(prefix)
        guard compact.starts(with: prefixBytes) else { throw invalid }
        let body = String(decoding: compact.dropFirst(prefixBytes.count), as: UTF8.self)
        guard body.utf8.count == PrintableKeyFormat.encodedLength, let decoded = try? Encoding.fromBase32(body),
              decoded.count == Primitives.keyLength + PrintableKeyFormat.checksumLength else {
            throw invalid
        }
        let key = Array(decoded.prefix(Primitives.keyLength))
        guard Encoding.constantTimeEqual(Array(decoded.suffix(PrintableKeyFormat.checksumLength)), checksum(key)) else {
            throw invalid
        }
        return key
    }
}
