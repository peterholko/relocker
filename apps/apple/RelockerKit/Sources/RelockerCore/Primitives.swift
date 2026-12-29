import CommonCrypto
import CryptoKit
import Foundation

/// The primitives packages/crypto/src/primitives.ts uses, on CryptoKit and CommonCrypto.
public enum Primitives {
    public static let keyLength = 32
    public static let nonceLength = 12
    public static let tagLength = 16

    public static func sha256(_ data: Bytes) -> Bytes {
        Bytes(SHA256.hash(data: data))
    }

    /// HKDF-SHA256 (RFC 5869), extract and expand. An empty salt means HashLen zero bytes.
    public static func hkdfSHA256(_ ikm: Bytes, salt: Bytes, info: Bytes, length: Int = keyLength) -> Bytes {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt,
            info: info,
            outputByteCount: length
        )
        return key.withUnsafeBytes { Bytes($0) }
    }

    public static func pbkdf2SHA256(password: Bytes, salt: Bytes, iterations: Int, length: Int = keyLength) throws -> Bytes {
        var output = Bytes(repeating: 0, count: length)
        let status = password.withUnsafeBufferPointer { passwordBuffer in
            passwordBuffer.withMemoryRebound(to: Int8.self) { passwordPointer in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordPointer.baseAddress,
                    password.count,
                    salt,
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &output,
                    length
                )
            }
        }
        guard status == kCCSuccess else {
            throw RelockerError.invalidParameters("PBKDF2 failed.")
        }
        return output
    }

    private static func requireKey(_ key: Bytes) throws {
        guard key.count == keyLength else {
            throw RelockerError.invalidParameters("An AES-256 key is 32 bytes.")
        }
    }

    /// AES-256-GCM with a fresh random nonce. Returns `nonce || ciphertext || tag`.
    public static func aesGCMSeal(key: Bytes, plaintext: Bytes, aad: Bytes) throws -> Bytes {
        try seal(key: key, plaintext: plaintext, aad: aad, nonce: Encoding.randomBytes(nonceLength))
    }

    /// The same with a given nonce, which only the test vectors may choose: reusing one under a key
    /// breaks AES-GCM. It's SPI, so code that doesn't `@_spi(TestVectors) import RelockerCore`
    /// (everything but RelockerChecks) can't call it.
    @_spi(TestVectors)
    public static func aesGCMSeal(key: Bytes, plaintext: Bytes, aad: Bytes, nonce: Bytes) throws -> Bytes {
        try seal(key: key, plaintext: plaintext, aad: aad, nonce: nonce)
    }

    private static func seal(key: Bytes, plaintext: Bytes, aad: Bytes, nonce bytes: Bytes) throws -> Bytes {
        try requireKey(key)
        let nonce = try AES.GCM.Nonce(data: bytes)
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce, authenticating: aad)
        guard let combined = sealed.combined else {
            throw RelockerError.invalidParameters("AES-GCM sealing failed.")
        }
        return Bytes(combined)
    }

    /// Opens `nonce || ciphertext || tag`. Any mismatch throws `decryptFailed`.
    public static func aesGCMOpen(key: Bytes, sealed: Bytes, aad: Bytes) throws -> Bytes {
        try requireKey(key)
        guard sealed.count >= nonceLength + tagLength else {
            throw RelockerError.decryptFailed("The ciphertext is too short.")
        }
        do {
            let box = try AES.GCM.SealedBox(combined: sealed)
            return Bytes(try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad))
        } catch {
            throw RelockerError.decryptFailed("The ciphertext didn't authenticate.")
        }
    }

    public static func hmacSHA1(key: Bytes, message: Bytes) -> Bytes {
        Bytes(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }
}
