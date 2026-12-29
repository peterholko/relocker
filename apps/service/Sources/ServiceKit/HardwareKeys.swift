import CryptoKit
import Foundation
import LocalAuthentication
import RelockerLeases
import Security

/// What it takes to use a key in the Secure Enclave. Set when the key is made, enforced by the
/// chip and macOS from then on: the service can't loosen it afterwards.
public enum KeyAccess: String, Codable {
    /// No prompt, but the application password must be supplied. Agent keys.
    case applicationPassword
    /// The system prompt on every use: the Mac password, or a Watch where one is set up.
    /// Personal keys, and the approval key for leases up to a day.
    case presence
    /// The system prompt on every use, answered only by the Mac password. The approval key for
    /// long leases and for enrolling an iPhone.
    case password
    /// Nothing at all. Only for tests.
    case open

    var flags: SecAccessControlCreateFlags {
        switch self {
        case .applicationPassword: return [.applicationPassword]
        case .presence: return [.userPresence]
        case .password: return [.devicePasscode]
        case .open: return []
        }
    }

    var raisesPrompt: Bool { self == .presence || self == .password }
}

/// The kind of key a handle names. What a key is for decides its kind.
public enum KeyAlgorithm: String, Codable {
    /// ECDSA on P-384. SSH keys: of the types OpenSSH takes, it is the one the Secure Enclave
    /// makes that isn't on a 256-bit curve.
    case p384
    /// ML-DSA-87. The approval keys, whose signatures only Relocker reads.
    case mldsa87
}

/// A key's private half as this Mac keeps it: the Secure Enclave's handle for it. The handle is
/// not the key, and works only on this Mac's chip, but whoever holds it can ask the chip to use
/// the key. So it lives only in the service's memory and its sealed state.
public struct StoredKey: Codable, Equatable {
    public let handle: Data
    public let algorithm: KeyAlgorithm
    /// The public half: a 97-byte uncompressed point for P-384, 2,592 bytes for ML-DSA-87.
    public let publicKey: [UInt8]
    public let access: KeyAccess

    public init(handle: Data, algorithm: KeyAlgorithm, publicKey: [UInt8], access: KeyAccess) {
        self.handle = handle
        self.algorithm = algorithm
        self.publicKey = publicKey
        self.access = access
    }
}

public struct HardwareKeyError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) {
        self.description = description
    }
}

/// The Secure Enclave behind the service's two hardware seams: signing with a key, and asking
/// an approval key to sign. Each prompt it raises is the key's own access control at work, so a
/// signature exists only if the owner answered it.
public final class HardwareKeys: KeySigner, MacApprover {
    private let lock = NSLock()
    private var keys: [String: StoredKey]
    private var approval: (watchOrPassword: StoredKey, password: StoredKey)?
    private let applicationPassword: Data
    private let allowsPrompts: Bool
    private let promptTimeout: TimeInterval
    private let personalAccess: KeyAccess
    private let approvalAccess: (watchOrPassword: KeyAccess, password: KeyAccess)
    private let calls: EnclaveCalls

    /// `applicationPassword` is derived from the unlocked service key, so agent keys work only
    /// while the service is unlocked. With `allowsPrompts` false nothing is ever shown, and
    /// whatever would have needed a prompt is refused: for tests. It has no default, so that
    /// whether a prompt may appear is said at every place one could.
    public init(
        keys: [String: StoredKey], approval: (watchOrPassword: StoredKey, password: StoredKey)?, applicationPassword: Data,
        allowsPrompts: Bool, promptTimeout: TimeInterval = 60, personalAccess: KeyAccess = .presence,
        approvalAccess: (watchOrPassword: KeyAccess, password: KeyAccess) = (.presence, .password), calls: EnclaveCalls = .shared
    ) {
        self.calls = calls
        self.personalAccess = personalAccess
        self.approvalAccess = approvalAccess
        self.keys = keys
        self.approval = approval
        self.applicationPassword = applicationPassword
        self.allowsPrompts = allowsPrompts
        self.promptTimeout = promptTimeout
    }

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Makes an SSH key. Making one never prompts, whatever using it will take.
    public static func create(access: KeyAccess, applicationPassword: Data, calls: EnclaveCalls = .shared) throws -> StoredKey {
        // Making a key shows nothing, and this context makes sure of it.
        let context = EnclaveKey.silent()
        if access == .applicationPassword {
            guard context.setCredential(applicationPassword, type: .applicationPassword) else {
                throw HardwareKeyError("The application password couldn't be set.")
            }
        }
        let key = try calls.run("making a key", limit: EnclaveCalls.silentLimit) { try EnclaveKey.create(flags: access.flags, context: context) }
        return StoredKey(handle: key.handle, algorithm: .p384, publicKey: key.publicPoint, access: access)
    }

    /// Makes an approval key. An approval is the system prompt being answered, so a key that
    /// would sign with no prompt is only for tests.
    public static func createApprovalKey(access: KeyAccess, calls: EnclaveCalls = .shared) throws -> StoredKey {
        guard access != .applicationPassword else { throw HardwareKeyError("An approval key is used behind the system prompt, not a password of Relocker's.") }
        let key = try calls.run("making an approval key", limit: EnclaveCalls.silentLimit) { try EnclaveApprovalKey.create(flags: access.flags) }
        return StoredKey(handle: key.handle, algorithm: .mldsa87, publicKey: key.publicKey, access: access)
    }

    public func add(_ key: StoredKey, id: String) {
        lock.withLock { keys[id] = key }
    }

    public func remove(id: String) {
        lock.withLock { _ = keys.removeValue(forKey: id) }
    }

    public func setApproval(watchOrPassword: StoredKey, password: StoredKey) {
        lock.withLock { approval = (watchOrPassword, password) }
    }

    /// A context for one use of one key: the application password for an agent key, the words of
    /// the prompt for a key that raises one. It is never reused, so one approval is one signature.
    private func context(for access: KeyAccess, reason: String?) throws -> LAContext {
        let context = LAContext()
        switch access {
        case .applicationPassword:
            guard context.setCredential(applicationPassword, type: .applicationPassword) else {
                throw HardwareKeyError("The application password couldn't be set.")
            }
            // An agent key never shows anything: if it can't sign silently, it doesn't sign.
            context.interactionNotAllowed = true
        case .presence, .password:
            guard let reason, !reason.isEmpty else { throw HardwareKeyError("A prompt needs to say what it is for.") }
            context.localizedReason = reason
            context.interactionNotAllowed = !allowsPrompts
        case .open:
            context.interactionNotAllowed = true
        }
        return context
    }

    private func sign(_ data: Data, with key: StoredKey, reason: String?) throws -> [UInt8] {
        let context = try context(for: key.access, reason: reason)
        let prompts = key.access.raisesPrompt && allowsPrompts
        if prompts {
            // A prompt nobody answers goes away by itself, so that the next one can be raised.
            DispatchQueue.global().asyncAfter(deadline: .now() + promptTimeout) { context.invalidate() }
        }
        // And a call that never comes back is given up on, so that it can't hold up the rest.
        let signature = try calls.run(
            prompts ? "waiting for a prompt" : "signing", limit: prompts ? promptTimeout + EnclaveCalls.promptGrace : EnclaveCalls.silentLimit,
            giveUp: { context.invalidate() }
        ) { () throws -> [UInt8] in
            switch key.algorithm {
            case .p384: return try EnclaveKey(handle: key.handle, publicPoint: key.publicKey).sign(data, context: context)
            case .mldsa87: return try EnclaveApprovalKey(handle: key.handle, publicKey: key.publicKey).sign(data, context: context)
            }
        }
        // The chip signed with the key the handle names. Check it is the key that was asked for.
        let verifies: Bool
        switch key.algorithm {
        case .p384: verifies = Signatures.p384Verifies(signature, over: data, publicPoint: key.publicKey)
        case .mldsa87: verifies = ApprovalSignature.verifies(signature, over: Array(data), publicKey: key.publicKey)
        }
        guard verifies else { throw HardwareKeyError("The Secure Enclave's signature doesn't match the key.") }
        return signature
    }

    // MARK: KeySigner

    public func sign(with record: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] {
        guard let key = lock.withLock({ keys[record.id] }) else { throw HardwareKeyError("\(record.name) isn't on this Mac.") }
        guard key.algorithm == .p384, (try? SSHPublicKey.p384Blob(x963: key.publicKey)) == record.publicBlob else {
            throw HardwareKeyError("\(record.name)'s record doesn't match the key this Mac holds for it.")
        }
        // The kind of key decides what using it takes, whatever the stored handle says.
        let expected: KeyAccess = record.kind == .personal ? personalAccess : .applicationPassword
        guard key.access == expected else { throw HardwareKeyError("\(record.name) was made with the wrong protection for its kind.") }
        return try sign(Data(data), with: key, reason: reason)
    }

    // MARK: MacApprover

    public func approve(_ bytes: Data, with approver: LeaseApprover, reason: String) throws -> [UInt8] {
        guard let approval = lock.withLock({ approval }) else { throw HardwareKeyError("The approval keys haven't been made yet.") }
        let key: StoredKey
        switch approver {
        case .macWatchOrPassword: key = approval.watchOrPassword
        case .macPassword: key = approval.password
        case .phone: throw HardwareKeyError("The iPhone's approvals aren't made on the Mac.")
        }
        // What a key is for decides its kind, whatever the stored handle says.
        guard key.algorithm == .mldsa87 else { throw HardwareKeyError("An approval key is of the wrong kind.") }
        let expectedAccess = approver == .macPassword ? approvalAccess.password : approvalAccess.watchOrPassword
        guard key.access == expectedAccess else { throw HardwareKeyError("An approval key has the wrong protection for its kind.") }
        return try sign(bytes, with: key, reason: reason)
    }
}

/// The service's key at rest (Limited mode): sealed so that opening it takes both this Mac's
/// Secure Enclave, behind the system prompt, and the binding secret that only this build of
/// Relocker can read from the login keychain. A copy of the file is useless without both.
///
/// The Secure Enclave's part is an ML-KEM-1024 key. Sealing sends it a secret that only it can
/// read back (`encapsulated`); the key that wraps the service's key is made from that secret and
/// the binding secret together.
public struct UnlockEnvelope: Codable, Equatable {
    /// 1 was a P-256 key agreement. No release ever wrote one.
    public static let version = 2

    public var version: Int
    /// The handle of a Secure Enclave ML-KEM-1024 key whose every use raises the system prompt.
    public var enclaveKey: Data
    public var enclavePublic: [UInt8]
    /// What sealing sent to that key. Only the key turns it back into the secret it stands for.
    public var encapsulated: [UInt8]
    public var sealedKey: [UInt8]
    /// Where the binding secret and the generation number are: the login keychain (Limited
    /// mode) or your team's keychain group (Full mode). A file from before it existed is Limited.
    public var storage: ServiceStorage = .loginKeychain
    /// Names this setup's own keychain items, so that a new setup never meets, replaces or is
    /// refused by those of the one before it, which is kept with its build. Nil in a file from
    /// before it existed: its items are named by the state folder alone.
    public var setupID: String?

    public init(
        version: Int, enclaveKey: Data, enclavePublic: [UInt8], encapsulated: [UInt8], sealedKey: [UInt8], storage: ServiceStorage = .loginKeychain,
        setupID: String? = nil
    ) {
        self.setupID = setupID
        self.version = version
        self.enclaveKey = enclaveKey
        self.enclavePublic = enclavePublic
        self.encapsulated = encapsulated
        self.sealedKey = sealedKey
        self.storage = storage
    }

    /// A file written in another version's form. It is named as that, not as a damaged file.
    public struct OtherVersion: Error, Equatable, CustomStringConvertible {
        public let found: Int
        public var isOlder: Bool { found < UnlockEnvelope.version }
        public var description: String {
            isOlder
                ? "This Mac's Relocker service was set up by an older build, which sealed its key another way."
                : "This Mac's Relocker service was set up by a newer version of Relocker."
        }
    }

    /// Reads the version first, and nothing else from a file in another version's form.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        version = try values.decode(Int.self, forKey: .version)
        guard version == Self.version else { throw OtherVersion(found: version) }
        enclaveKey = try values.decode(Data.self, forKey: .enclaveKey)
        enclavePublic = try values.decode([UInt8].self, forKey: .enclavePublic)
        encapsulated = try values.decode([UInt8].self, forKey: .encapsulated)
        sealedKey = try values.decode([UInt8].self, forKey: .sealedKey)
        storage = try values.decodeIfPresent(ServiceStorage.self, forKey: .storage) ?? .loginKeychain
        setupID = try values.decodeIfPresent(String.self, forKey: .setupID)
    }
}

public enum LocalUnlock {
    private static let label = Array("relocker-local-unlock-v2".utf8)

    private static func wrappingKey(_ shared: SymmetricKey, bindingSecret: [UInt8], enclavePublic: [UInt8], encapsulated: [UInt8]) -> SymmetricKey {
        HKDF<SHA512>.deriveKey(
            inputKeyMaterial: shared, salt: Data(bindingSecret), info: Data(label + enclavePublic + encapsulated), outputByteCount: 32)
    }

    /// Seals the service key. This raises no prompt: sealing needs only the Secure Enclave key's
    /// public half. `access` is `.presence` outside tests. The Secure Enclave key works only
    /// while the screen is unlocked, and can't even be made while it is locked; tests, which also
    /// run with nobody at the Mac, pass false for `screenUnlockedOnly`.
    public static func seal(
        serviceKey: [UInt8], bindingSecret: [UInt8], access: KeyAccess = .presence, screenUnlockedOnly: Bool = true, calls: EnclaveCalls = .shared
    ) throws -> UnlockEnvelope {
        guard serviceKey.count == 32, bindingSecret.count == 32 else { throw HardwareKeyError("The keys to seal have the wrong length.") }
        var error: Unmanaged<CFError>?
        let accessible = screenUnlockedOnly ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard let control = SecAccessControlCreateWithFlags(nil, accessible, access.flags.union(.privateKeyUsage), &error) else {
            throw HardwareKeyError("The access control couldn't be made.")
        }
        let enclave: SecureEnclave.MLKEM1024.PrivateKey
        do {
            // Made under a context that forbids prompts: making a key shows nothing.
            enclave = try calls.run("making the unlock key", limit: EnclaveCalls.silentLimit) {
                try SecureEnclave.MLKEM1024.PrivateKey(accessControl: control, authenticationContext: EnclaveKey.silent())
            }
        } catch let timeout as EnclaveTimeout {
            throw timeout
        } catch {
            throw HardwareKeyError(
                "The Secure Enclave didn't make the unlock key. It needs the Mac's screen unlocked, and a Mac whose Secure Enclave makes ML-KEM keys. (\(error.localizedDescription))")
        }
        let enclavePublic = Array(enclave.publicKey.rawRepresentation)
        let sent = try enclave.publicKey.encapsulate()
        let encapsulated = Array(sent.encapsulated)
        let key = wrappingKey(sent.sharedSecret, bindingSecret: bindingSecret, enclavePublic: enclavePublic, encapsulated: encapsulated)
        let sealed = try AES.GCM.seal(Data(serviceKey), using: key, authenticating: Data(label))
        guard let combined = sealed.combined else { throw HardwareKeyError("The key couldn't be sealed.") }
        return UnlockEnvelope(
            version: UnlockEnvelope.version, enclaveKey: enclave.dataRepresentation, enclavePublic: enclavePublic, encapsulated: encapsulated,
            sealedKey: Array(combined))
    }

    /// Opens the envelope. The Secure Enclave key raises the system prompt, showing `reason`.
    public static func open(
        _ envelope: UnlockEnvelope, bindingSecret: [UInt8], reason: String, allowsPrompts: Bool, timeout: TimeInterval = 60, calls: EnclaveCalls = .shared
    ) throws -> [UInt8] {
        guard envelope.version == UnlockEnvelope.version else { throw HardwareKeyError(UnlockEnvelope.OtherVersion(found: envelope.version).description) }
        let context = LAContext()
        context.localizedReason = reason
        context.interactionNotAllowed = !allowsPrompts
        if allowsPrompts { DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { context.invalidate() } }
        // The prompt is raised in here. A call that never comes back is given up on.
        let shared = try calls.run(
            allowsPrompts ? "waiting for the unlock prompt" : "opening the service's key",
            limit: allowsPrompts ? timeout + EnclaveCalls.promptGrace : EnclaveCalls.silentLimit, giveUp: { context.invalidate() }
        ) { () throws -> SymmetricKey in
            let enclave = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: envelope.enclaveKey, authenticationContext: context)
            guard Array(enclave.publicKey.rawRepresentation) == envelope.enclavePublic else { throw HardwareKeyError("The unlock key doesn't match its record.") }
            return try enclave.decapsulate(Data(envelope.encapsulated))
        }
        let key = wrappingKey(shared, bindingSecret: bindingSecret, enclavePublic: envelope.enclavePublic, encapsulated: envelope.encapsulated)
        do {
            return Array(try AES.GCM.open(try AES.GCM.SealedBox(combined: Data(envelope.sealedKey)), using: key, authenticating: Data(label)))
        } catch {
            throw HardwareKeyError("The service's key didn't open. Its file, or this build's secret in your keychain, isn't the one it was sealed with.")
        }
    }
}
