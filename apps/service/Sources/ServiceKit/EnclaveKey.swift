import CryptoKit
import Foundation
import LocalAuthentication
import Security

public struct EnclaveKeyError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) {
        self.description = description
    }
}

/// A P-384 signing key inside this Mac's Secure Enclave, held by its handle. SSH keys are this
/// kind: of the key types that OpenSSH and GitHub take, it is the one the Secure Enclave makes
/// that isn't on a 256-bit curve.
///
/// CryptoKit has no type for it, so this goes through the Security framework. Apple's
/// documentation names only P-256 for the Secure Enclave, so nothing here takes the system's word
/// for what it made: a new key is checked to be on the Secure Enclave's token, to be 384 bits, to
/// have a P-384 public key and to keep its private half in, and anything else is refused.
///
/// The handle is not the key: it is an opaque blob that only this Mac's chip can use. Both modes
/// keep keys this way, inside the sealed state; in Full mode only apps signed by the owner's team
/// can open that state. An agent key also needs its application password, which comes from the
/// service's own key.
public struct EnclaveKey {
    public let handle: Data
    /// The public key as a 97-byte uncompressed point.
    public let publicPoint: [UInt8]

    public static let pointLength = 97
    /// A signature as r and s, 48 bytes each.
    public static let signatureLength = 96
    /// The attribute under which the Security framework gives a token key's handle, and takes it
    /// back (`kSecAttrTokenOID`, which the public headers leave out).
    private static let handleAttribute = "toid"

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    public init(handle: Data, publicPoint: [UInt8]) {
        self.handle = handle
        self.publicPoint = publicPoint
    }

    /// Creates a key. `flags` adds requirements to every use: `.userPresence` for a system prompt,
    /// `.applicationPassword` for a secret the caller must supply through `context`. Making a key
    /// shows nothing: unless the caller brings a context of its own, it is made under one that
    /// forbids prompts, never under none. The key is never a keychain item: its handle is all
    /// that is kept.
    public static func create(
        flags: SecAccessControlCreateFlags = [],
        accessible: CFString = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        context: LAContext = EnclaveKey.silent()
    ) throws -> EnclaveKey {
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, accessible, flags.union(.privateKeyUsage), &error) else {
            throw EnclaveKeyError("The access control couldn't be made: \(describe(error))")
        }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 384,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecUseAuthenticationContext: context,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: false, kSecAttrAccessControl: control] as [CFString: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw EnclaveKeyError("The Secure Enclave didn't make a P-384 key. Relocker's SSH keys need a Mac whose Secure Enclave makes them. (\(describe(error)))")
        }
        return try checked(key)
    }

    /// What the system says it made, held against what was asked for.
    private static func checked(_ key: SecKey) throws -> EnclaveKey {
        guard
            let attributes = SecKeyCopyAttributes(key) as? [String: Any],
            attributes[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
            attributes[kSecAttrKeySizeInBits as String] as? Int == 384,
            let handle = attributes[handleAttribute] as? Data, !handle.isEmpty
        else { throw EnclaveKeyError("The key that was made isn't a 384-bit key in the Secure Enclave. It is refused.") }
        // A key in the chip doesn't give its private half out. One that does is a software key.
        guard SecKeyCopyExternalRepresentation(key, nil) == nil else {
            throw EnclaveKeyError("The key that was made can be copied out, so it isn't in the Secure Enclave. It is refused.")
        }
        guard
            let publicKey = SecKeyCopyPublicKey(key),
            let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
            point.count == pointLength,
            (try? P384.Signing.PublicKey(x963Representation: point)) != nil
        else { throw EnclaveKeyError("The key that was made doesn't have a P-384 public key. It is refused.") }
        return EnclaveKey(handle: handle, publicPoint: Array(point))
    }

    private static func describe(_ error: Unmanaged<CFError>?) -> String {
        guard let error = error?.takeRetainedValue() else { return "no reason given" }
        return "\(CFErrorGetDomain(error) as String) \(CFErrorGetCode(error))"
    }

    /// The system's own error where it gave one, so that what it refused for stays readable.
    private static func failure(_ error: Unmanaged<CFError>?, _ otherwise: String) -> Error {
        if let error = error?.takeRetainedValue() { return error as Error }
        return EnclaveKeyError(otherwise)
    }

    /// A context under which nothing is ever shown: a key that would need a prompt refuses.
    public static func silent() -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    /// Signs with SHA-384, returning r and s, 48 bytes each. The context is required, with no
    /// default: left out, macOS raises a system prompt for a key that needs one, and whether a
    /// prompt may appear has to be the caller's decision every time. Pass `silent()` for none.
    public func sign(_ message: Data, context: LAContext) throws -> [UInt8] {
        var error: Unmanaged<CFError>?
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            Self.handleAttribute as CFString: handle,
            kSecUseAuthenticationContext: context,
        ]
        guard let key = SecKeyCreateWithData(Data() as CFData, attributes as CFDictionary, &error) else {
            throw Self.failure(error, "The Secure Enclave didn't take the key's handle.")
        }
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA384, message as CFData, &error) as Data? else {
            throw Self.failure(error, "The Secure Enclave didn't sign.")
        }
        let raw = Array(try P384.Signing.ECDSASignature(derRepresentation: signature).rawRepresentation)
        guard raw.count == Self.signatureLength else { throw EnclaveKeyError("The Secure Enclave's signature isn't a P-384 one.") }
        return raw
    }

    public func verifies(_ rawSignature: [UInt8], for message: Data) -> Bool {
        guard
            let key = try? P384.Signing.PublicKey(x963Representation: Data(publicPoint)),
            let signature = try? P384.Signing.ECDSASignature(rawRepresentation: Data(rawSignature))
        else { return false }
        return key.isValidSignature(signature, for: message)
    }
}

/// An ML-DSA-87 signing key inside this Mac's Secure Enclave, held by its handle. The approval
/// keys are this kind: nothing outside Relocker has to read their signatures, so they use the
/// post-quantum type the chip offers.
public struct EnclaveApprovalKey {
    public let handle: Data
    /// The public key: 2,592 bytes.
    public let publicKey: [UInt8]

    public init(handle: Data, publicKey: [UInt8]) {
        self.handle = handle
        self.publicKey = publicKey
    }

    /// Creates a key. `flags` adds requirements to every use, such as the system prompt. Making
    /// a key shows nothing: it is made under a context that forbids it.
    public static func create(flags: SecAccessControlCreateFlags = [], accessible: CFString = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly) throws -> EnclaveApprovalKey {
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, accessible, flags.union(.privateKeyUsage), &error) else {
            throw EnclaveKeyError("The access control couldn't be made: \(String(describing: error?.takeRetainedValue()))")
        }
        let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: control, authenticationContext: EnclaveKey.silent())
        return EnclaveApprovalKey(handle: key.dataRepresentation, publicKey: Array(key.publicKey.rawRepresentation))
    }

    /// Signs, returning the signature's 4,627 bytes. As with `EnclaveKey.sign`, the context is
    /// required: pass `EnclaveKey.silent()` for a use that must never show a prompt.
    public func sign(_ message: Data, context: LAContext) throws -> [UInt8] {
        let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: handle, authenticationContext: context)
        return Array(try key.signature(for: message))
    }
}
