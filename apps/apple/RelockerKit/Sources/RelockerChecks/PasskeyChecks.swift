import CryptoKit
import Foundation
import RelockerCore
import Security

enum PasskeyChecks {
    /// What each key type must look like once encoded.
    private struct Shape {
        /// PrivateKeyInfo after its outer SEQUENCE header: version 0, then the AlgorithmIdentifier.
        let pkcs8Start: Bytes
        /// The COSE_Key up to its first key value.
        let coseStart: Bytes
        let coseLength: Int
    }

    private static func shape(_ algorithm: PasskeyAlgorithm) -> Shape {
        switch algorithm {
        case .es256:
            return Shape(
                // AlgorithmIdentifier { id-ecPublicKey, prime256v1 }
                pkcs8Start: [0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
                // kty 2, alg -7, crv 1, x (32 bytes)
                coseStart: [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
                coseLength: 77
            )
        case .es384:
            return Shape(
                // AlgorithmIdentifier { id-ecPublicKey, secp384r1 }
                pkcs8Start: [0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22],
                // kty 2, alg -35, crv 2, x (48 bytes)
                coseStart: [0xA5, 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21, 0x58, 0x30],
                coseLength: 110
            )
        case .rs256:
            return Shape(
                // AlgorithmIdentifier { rsaEncryption, NULL }
                pkcs8Start: [0x02, 0x01, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00],
                // kty 3, alg -257, n (384 bytes)
                coseStart: [0xA4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, 0x01, 0x80],
                coseLength: 400
            )
        }
    }

    /// A DER element, written apart from the code under test.
    private static func der(_ tag: UInt8, _ content: Bytes) -> Bytes {
        switch content.count {
        case ..<0x80: return [tag, UInt8(content.count)] + content
        case ..<0x100: return [tag, 0x81, UInt8(content.count)] + content
        default: return [tag, 0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)] + content
        }
    }

    /// A fresh RSA key of any size as PKCS#8, to offer sizes Relocker doesn't make.
    private static func rsaPKCS8(bits: Int) throws -> Bytes {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: bits]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
              let pkcs1 = SecKeyCopyExternalRepresentation(key, nil) else {
            throw CheckFailure(description: "couldn't make a \(bits)-bit RSA key")
        }
        return der(0x30, shape(.rs256).pkcs8Start + der(0x04, Bytes(pkcs1 as Data)))
    }

    /// A passkey of the given type. Relocker makes no ES256 passkey any more, so that one is
    /// built the way one from before is held: around a P-256 key, made here by CryptoKit.
    static func passkey(
        _ algorithm: PasskeyAlgorithm, rpId: String = "example.com", userName: String = "owner@example.com", userDisplayName: String = "Owner",
        userHandle: Bytes = [1, 2, 3], title: String? = nil
    ) throws -> Passkeys.NewPasskey {
        guard !algorithm.isMade else {
            return try Passkeys.create(algorithm: algorithm, rpId: rpId, userName: userName, userDisplayName: userDisplayName, userHandle: userHandle, title: title)
        }
        let old = try PasskeyKey(algorithm: .es256, pkcs8: Bytes(P256.Signing.PrivateKey().derRepresentation))
        return try Passkeys.create(key: old, rpId: rpId, userName: userName, userDisplayName: userDisplayName, userHandle: userHandle, title: title)
    }

    static func run(_ run: CheckRun) {
        run.check("no P-256 passkey is made: not by asking for one, and not for a site that offers nothing else") {
            try expectEqual(PasskeyAlgorithm.preference, [.es384, .rs256])
            try expect(!PasskeyAlgorithm.es256.isMade && PasskeyAlgorithm.es384.isMade && PasskeyAlgorithm.rs256.isMade, "which types are made")
            try expectThrows("making a P-256 key") { _ = try PasskeyKey.generate(.es256) }
            try expectThrows("creating an ES256 passkey") {
                _ = try Passkeys.create(algorithm: .es256, rpId: "example.com", userName: "owner@example.com", userDisplayName: "", userHandle: [9, 9])
            }
            try expectEqual(PasskeyAlgorithm.strongest(among: [-7]), nil, "a site that offers only ES256")
        }

        for algorithm in PasskeyAlgorithm.allCases {
            run.check("\(algorithm.rawValue) passkey\(algorithm.isMade ? "" : " from before"): a valid item, a PKCS#8 key of its type, and WebAuthn registration data") {
                let expected = shape(algorithm)
                let made = try passkey(algorithm, userDisplayName: "", userHandle: [9, 9])
                try PayloadValidation.validate(made.payload, collection: .passkeys)
                try expectEqual(made.payload["algorithm"]?.stringValue, algorithm.rawValue)
                let pkcs8 = try Encoding.fromBase64URL(made.payload["privateKeyPkcs8"]?.stringValue ?? "")
                let start = pkcs8[1] < 0x80 ? 2 : 2 + Int(pkcs8[1] & 0x7F)
                try expect(pkcs8.first == 0x30 && Array(pkcs8[start..<(start + expected.pkcs8Start.count)]) == expected.pkcs8Start, "PKCS#8 PrivateKeyInfo for \(algorithm.rawValue)")

                // attestationObject = {"fmt": "none", "attStmt": {}, "authData": bytes}
                let attestation = made.attestationObject
                try expectEqual(attestation.first, 0xA3, "a 3-entry map")
                let rpIdHash = Primitives.sha256(Encoding.utf8("example.com"))
                guard let hash = (0..<attestation.count - 32).first(where: { Array(attestation[$0..<$0 + 32]) == rpIdHash }) else {
                    throw CheckFailure(description: "rpIdHash not found")
                }
                try expectEqual(attestation[hash + 32], 0x5D, "flags: UP, UV, BE, BS, AT")
                try expectEqual(Array(attestation[(hash + 33)..<(hash + 37)]), [0, 0, 0, 0], "sign count")
                try expectEqual(Array(attestation[(hash + 37)..<(hash + 53)]), Bytes(repeating: 0, count: 16), "AAGUID")
                try expectEqual(Array(attestation[(hash + 53)..<(hash + 55)]), [0, 32], "credential ID length")
                try expectEqual(Array(attestation[(hash + 55)..<(hash + 87)]), made.credentialId)
                let cose = try Encoding.fromBase64URL(made.payload["publicKeyCose"]?.stringValue ?? "")
                try expectEqual(Array(attestation[(hash + 87)...]), cose, "COSE key ends the authenticator data")
                try expectEqual(Array(cose.prefix(expected.coseStart.count)), expected.coseStart, "COSE key type, algorithm and curve")
                try expectEqual(cose.count, expected.coseLength, "COSE key length")

                // The stored key gives the same public key back, and signs what that key verifies.
                let key = try PasskeyKey(algorithm: algorithm, pkcs8: pkcs8)
                try expectEqual(try key.coseKey(), cose, "the public key of the stored private key")
                let message = Encoding.randomBytes(69)
                let signature = try key.signature(for: message)
                try expect(key.isValidSignature(signature, for: message), "its own signature verifies")
                try expect(!key.isValidSignature(signature, for: message + [0]), "another message doesn't")

                // CryptoKit checks the signature again from the COSE key's own numbers.
                let first = expected.coseStart.count
                switch algorithm {
                case .es256:
                    let publicKey = try P256.Signing.PublicKey(rawRepresentation: Array(cose[first..<(first + 32)]) + Array(cose[(first + 35)...]))
                    try expect(publicKey.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: signature), for: Data(message)), "the COSE x and y verify it")
                case .es384:
                    let publicKey = try P384.Signing.PublicKey(rawRepresentation: Array(cose[first..<(first + 48)]) + Array(cose[(first + 51)...]))
                    try expect(publicKey.isValidSignature(try P384.Signing.ECDSASignature(derRepresentation: signature), for: Data(message)), "the COSE x and y verify it")
                case .rs256:
                    try expect(cose[first] & 0x80 != 0, "the modulus is a full \(PasskeyKey.rsaBits) bits")
                    try expectEqual(Array(cose[(first + 384)...]), [0x21, 0x43, 0x01, 0x00, 0x01], "the public exponent is 65537")
                    try expectEqual(signature.count, 384, "a bare PKCS#1 v1.5 signature, the size of the modulus")
                }
            }
        }

        run.check("the strongest key type a site accepts is chosen, whatever order it lists them in") {
            // COSE identifiers: -7 ES256, -35 ES384, -257 RS256; -8 EdDSA, -36 ES512, -37 PS256.
            try expectEqual(PasskeyAlgorithm.strongest(among: [-7, -257]), .rs256, "the usual list")
            try expectEqual(PasskeyAlgorithm.strongest(among: [-7, -35, -257]), .es384)
            try expectEqual(PasskeyAlgorithm.strongest(among: [-257, -7, -35]), .es384, "listed last")
            try expectEqual(PasskeyAlgorithm.strongest(among: [-7]), nil, "only ES256 offered, which isn't made")
            try expectEqual(PasskeyAlgorithm.strongest(among: [-8, -257]), .rs256, "past a type Relocker doesn't make")
            try expectEqual(PasskeyAlgorithm.strongest(among: []), nil, "no list")
            try expectEqual(PasskeyAlgorithm.strongest(among: [-7, -8]), nil, "only 256-bit curves offered")
            try expectEqual(PasskeyAlgorithm.strongest(among: [-8, -36, -37]), nil, "nothing Relocker makes")
            try expectEqual(PasskeyAlgorithm.allCases.map(\.coseIdentifier), [-7, -35, -257])
        }

        run.check("a passkey's key is refused when it isn't the type its item names, is too small, or is malformed") {
            let p256 = Bytes(P256.Signing.PrivateKey().derRepresentation)
            _ = try PasskeyKey(algorithm: .es256, pkcs8: p256)
            let p384 = try PasskeyKey.generate(.es384).pkcs8()
            let rsa = try PasskeyKey.generate(.rs256).pkcs8()
            try expectThrows("a P-256 key as ES384") { _ = try PasskeyKey(algorithm: .es384, pkcs8: p256) }
            try expectThrows("a P-384 key as ES256") { _ = try PasskeyKey(algorithm: .es256, pkcs8: p384) }
            try expectThrows("a P-256 key as RS256") { _ = try PasskeyKey(algorithm: .rs256, pkcs8: p256) }
            try expectThrows("an RSA key as ES256") { _ = try PasskeyKey(algorithm: .es256, pkcs8: rsa) }
            try expectThrows("a 2048-bit RSA key") { _ = try PasskeyKey(algorithm: .rs256, pkcs8: try rsaPKCS8(bits: 2048)) }
            _ = try PasskeyKey(algorithm: .rs256, pkcs8: try rsaPKCS8(bits: 4096))
            try expectThrows("a truncated RSA key") { _ = try PasskeyKey(algorithm: .rs256, pkcs8: Array(rsa.dropLast())) }
            try expectThrows("an RSA key with a byte after it") { _ = try PasskeyKey(algorithm: .rs256, pkcs8: rsa + [0]) }
            try expectThrows("a length not in its shortest form") {
                // 0x82 0x06 0xNN becomes 0x83 0x00 0x06 0xNN: the same length, written longer.
                _ = try PasskeyKey(algorithm: .rs256, pkcs8: [0x30, 0x83, 0x00] + Array(rsa[2...]))
            }
            for algorithm in PasskeyAlgorithm.allCases {
                try expectThrows("no key at all, as \(algorithm.rawValue)") { _ = try PasskeyKey(algorithm: algorithm, pkcs8: []) }
            }
        }

        run.check("CBOR lengths across the size boundaries") {
            try expectEqual(CBOR.head(2, 23), [0x57])
            try expectEqual(CBOR.head(2, 24), [0x58, 24])
            try expectEqual(CBOR.head(2, 300), [0x59, 0x01, 0x2C])
            try expectEqual(CBOR.int(-7), [0x26])
            try expectEqual(CBOR.int(-1), [0x20])
            try expectEqual(CBOR.int(-35), [0x38, 0x22])
            try expectEqual(CBOR.int(-257), [0x39, 0x01, 0x00])
        }
    }
}
