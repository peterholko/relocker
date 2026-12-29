#if os(iOS)
import Foundation
import LocalAuthentication
import RelockerCore
import RelockerLeases
import Security

/// The key that approves leases for the owner's Mac: an ML-DSA-87 key, made inside this iPhone's
/// Secure Enclave, which it never leaves. It signs only after Face ID, with the faces enrolled when
/// it was made: once a face is added it no longer signs, and it doesn't move to another iPhone. It
/// has nothing to do with the keys that open the vault.
///
/// The Keychain has no item type for an ML-DSA key. So the app keeps the Secure Enclave's handle
/// for it, as a Keychain password that stays on this iPhone. The handle is not the key: only this
/// iPhone's chip can use it, and only after Face ID.
///
/// Beside it, in the same item, is the key that opens requests the owner's server carried: a software
/// ML-KEM-1024 key. It asks for nothing and approves nothing. It keeps names private for the minutes
/// a request lasts.
///
/// `accessGroup` is the Keychain group both items go in. Relocker passes its own group, which
/// its AutoFill extension can't open: the extension shares another group with the app, and that
/// one would be the default. Nil means the app's default group, for an app that shares none.
struct ApprovalKeychain: Sendable {
    private static let service = "relocker.lease-approval"
    private static let keyAccount = "key.ml-dsa-87"
    private static let lastApprovedAccount = "last-approved-lease"
    private static let needsNewerSystem = ApprovalKeyFailure(errorDescription: "Approving leases needs iOS 26 or later.")

    let accessGroup: String?

    /// What the Keychain item holds.
    private struct Record: Codable {
        enum Kind: String, Codable {
            /// `key` is the Secure Enclave's handle.
            case enclave
            /// `key` is a whole private key. Only the simulator makes or uses one.
            case software
        }

        var kind: Kind
        var publicKey: Data
        var key: Data
        /// The vault link the key was made under (`RelockerDevice.linkName`). The key is of no use
        /// under another. Nil in a record from before this was kept.
        var link: String?
        /// The sealing key's private half, and its public one. Nil in a record from before requests
        /// were carried, until it is next read.
        var sealingSeed: Data?
        var sealingPublicKey: Data?

        /// Adds a new sealing key.
        @available(iOS 26.0, *)
        mutating func addSealingKey() throws {
            let made = try LeaseRelay.makeSealingKey()
            sealingSeed = made.seed
            sealingPublicKey = Data(made.publicKey)
        }

        func held(in keychain: ApprovalKeychain) -> HeldApprovalKey {
            let publicKey = Bytes(publicKey)
            var sealing: HeldApprovalKey.Sealing?
            if let seed = sealingSeed, let half = sealingPublicKey, let offer = try? PhoneOffer(approvalKey: publicKey, sealingKey: Bytes(half)) {
                sealing = HeldApprovalKey.Sealing(offer: offer, seed: seed)
            }
            return HeldApprovalKey(signer: KeychainSigner(publicKey: publicKey, keychain: keychain), sealing: sealing)
        }
    }

    private func query(_ account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }

    private func data(_ account: String) throws -> Data? {
        var read = query(account)
        read[kSecReturnData as String] = true
        read[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw ApprovalKeyFailure.keychain(status) }
        return data
    }

    /// Replaces whatever the account held. The item stays on this iPhone, and is gone if the
    /// passcode is turned off, as the key itself is.
    private func store(_ data: Data, _ account: String) throws {
        SecItemDelete(query(account) as CFDictionary)
        var add = query(account)
        add[kSecValueData as String] = data
        #if targetEnvironment(simulator)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        #else
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        #endif
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw ApprovalKeyFailure.keychain(status) }
    }

    private func delete(_ account: String) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw ApprovalKeyFailure.keychain(status) }
    }

    /// Reading the item never asks for Face ID: only signing does. A record this build can't use
    /// counts as none, so that Set Up can replace it: one that doesn't read, one whose public half
    /// isn't an approval key, and on an iPhone, a software key.
    private func read() throws -> Record? {
        guard let data = try data(Self.keyAccount) else { return nil }
        guard let record = try? JSONDecoder().decode(Record.self, from: data), ApprovalSignature.isPublicKey(Bytes(record.publicKey)) else {
            return nil
        }
        #if !targetEnvironment(simulator)
        guard record.kind == .enclave else { return nil }
        #endif
        return record
    }

    /// Nil when there is no key: none was set up, or this is another iPhone than the one it was made on.
    func load() throws -> HeldApprovalKey? {
        guard #available(iOS 26.0, *) else { throw Self.needsNewerSystem }
        guard var record = try read() else { return nil }
        if record.sealingSeed == nil {
            // Made before requests were carried. The approval key stays as it is, and so does what
            // the Mac enrolled. In place, so that a failure leaves the record as it was, and the
            // iPhone then approves by copy and paste, as before.
            var added = record
            let made = (try? added.addSealingKey()) != nil
            if made, let data = try? JSONEncoder().encode(added),
                SecItemUpdate(query(Self.keyAccount) as CFDictionary, [kSecValueData as String: data] as CFDictionary) == errSecSuccess {
                record = added
            }
        }
        return record.held(in: self)
    }

    /// `link` names the vault link the key belongs to, and is kept in the same item as the key, so
    /// that neither is ever there without the other.
    func create(link: String) throws -> HeldApprovalKey {
        guard #available(iOS 26.0, *) else { throw Self.needsNewerSystem }
        var record: Record
        do {
            #if targetEnvironment(simulator)
            // The simulator has no Secure Enclave, so the UI test runs on a software key that asks
            // for no Face ID. This isn't compiled into a build for an iPhone.
            let made = try ApprovalKeyOperations.makeSoftwareKey()
            record = Record(kind: .software, publicKey: Data(made.publicKey), key: made.seed, link: link)
            #else
            // The key an iPhone gets: made in the Secure Enclave, usable only on this iPhone while
            // it has a passcode, and only after Face ID with the faces enrolled now.
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error
            ) else {
                throw ApprovalKeyFailure.creating(error?.takeRetainedValue())
            }
            let made = try ApprovalKeyOperations.makeEnclaveKey(access: access)
            record = Record(kind: .enclave, publicKey: Data(made.publicKey), key: made.handle, link: link)
            #endif
            try record.addSealingKey()
        } catch let failure as ApprovalKeyFailure {
            throw failure
        } catch {
            throw ApprovalKeyFailure.creating(error)
        }
        // Only one key is kept. Set Up is offered only when none was found. A new key starts
        // with nothing approved.
        try store(try JSONEncoder().encode(record), Self.keyAccount)
        try delete(Self.lastApprovedAccount)
        return record.held(in: self)
    }

    /// Removes the keys, and with them the memory of what was approved. Throws if either may be
    /// left, after trying both.
    func removeKey() throws {
        let key = Result { try delete(Self.keyAccount) }
        try delete(Self.lastApprovedAccount)
        try key.get()
    }

    /// The last lease this iPhone approved. One that doesn't read counts as none, which marks
    /// everything in the next request as new.
    func lastApproved() throws -> ApprovedLease? {
        guard let data = try data(Self.lastApprovedAccount) else { return nil }
        return try? JSONDecoder().decode(ApprovedLease.self, from: data)
    }

    func saveLastApproved(_ lease: ApprovedLease) throws {
        try store(try JSONEncoder().encode(lease), Self.lastApprovedAccount)
    }

    /// Signs with the key whose public half is `publicKey`. The key's own access control raises
    /// Face ID as it signs. The context is there only to give that prompt its words: it is never
    /// evaluated beforehand, because a real iPhone refuses an approval obtained separately and then
    /// handed on (errSecAuthFailed). A new context each time, so no approval is reused.
    /// This waits for Face ID, so it must not run on the main thread.
    fileprivate func sign(_ message: Bytes, publicKey: Bytes) throws -> Bytes {
        guard #available(iOS 26.0, *) else { throw Self.needsNewerSystem }
        guard let record = try read() else {
            throw ApprovalKeyFailure(errorDescription: "This iPhone's approval key is gone. Close this screen and open it again to set up a new key, then enroll it at your Mac.")
        }
        // The key on the screen is the one the Mac enrolled. Another one must not sign in its place.
        guard Bytes(record.publicKey) == publicKey else {
            throw ApprovalKeyFailure(errorDescription: "This iPhone's approval key changed. Close this screen and open it again.")
        }
        do {
            switch record.kind {
            case .enclave:
                let context = LAContext()
                context.localizedReason = "Approve this lease for your Mac."
                return try ApprovalKeyOperations.sign(message, enclaveKey: record.key, publicKey: publicKey, context: context)
            case .software:
                #if targetEnvironment(simulator)
                return try ApprovalKeyOperations.sign(message, softwareKey: record.key, publicKey: publicKey)
                #else
                throw ApprovalKeyFailure(errorDescription: "This approval key isn't one an iPhone can use. Remove it, then set up and enroll again.")
                #endif
            }
        } catch let error as LeaseApprovalError {
            throw error
        } catch let failure as ApprovalKeyFailure {
            throw failure
        } catch {
            throw ApprovalKeyFailure.signing(error)
        }
    }
}

extension ApprovalKeychain: ApprovalKeyStore {
    func keptKey() throws -> KeptApprovalKey? {
        // Whatever the item holds counts, even a record this build can't use: it is still there.
        guard let data = try data(Self.keyAccount) else { return nil }
        return KeptApprovalKey(link: (try? JSONDecoder().decode(Record.self, from: data))?.link)
    }
}

extension LeaseApprovalsModel {
    /// `keychainGroup` is the Keychain group for the keys and their record: the app's own, where it
    /// shares another with an extension.
    public convenience init(
        keychainGroup: String?, unavailable: String? = nil, currentLink: @escaping () throws -> String?,
        relay: RelayCall? = nil, stayAwake: @escaping @MainActor () -> @MainActor () -> Void = { {} }
    ) {
        self.init(
            store: ApprovalKeychain(accessGroup: keychainGroup), unavailable: unavailable, currentLink: currentLink, relay: relay, stayAwake: stayAwake)
    }
}

/// Signs with the Keychain's key. It holds the public half only: the private half stays in the
/// Secure Enclave and is used, behind Face ID, for each signature.
struct KeychainSigner: ApprovalSigner {
    let publicKey: Bytes
    let keychain: ApprovalKeychain

    func sign(_ message: Bytes) async throws -> Bytes {
        let publicKey = publicKey, keychain = keychain
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try keychain.sign(message, publicKey: publicKey) })
            }
        }
    }
}

/// Why the approval key couldn't be made or used, with the system's code so a report says exactly
/// which step failed.
struct ApprovalKeyFailure: Error, LocalizedError {
    let errorDescription: String?

    static func keychain(_ status: OSStatus) -> ApprovalKeyFailure {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error"
        return ApprovalKeyFailure(errorDescription: "The approval key couldn't be reached: \(message) (\(status)).")
    }

    static func creating(_ error: Error?) -> ApprovalKeyFailure {
        let code = error.map { $0 as NSError }.map { " (\($0.domain) \($0.code))" } ?? ""
        return ApprovalKeyFailure(
            errorDescription: "The key couldn't be made. It needs a passcode and Face ID turned on, and an iPhone whose Secure Enclave makes this kind of key. Check the first two in Settings, then try again\(code)."
        )
    }

    static func signing(_ error: Error) -> ApprovalKeyFailure {
        // The system's reason may come wrapped in another error. The first one that says why wins.
        var chain: [NSError] = []
        var next: NSError? = error as NSError
        while let current = next, chain.count < 4 {
            chain.append(current)
            next = current.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        let outer = chain[0]
        // Every code on the way down, so that a report says exactly what the system gave.
        let code = "(" + chain.map { "\($0.domain) \($0.code)" }.joined(separator: ", from ") + ")"
        let facesChanged = "If the faces in Face ID changed since the key was made, the key no longer works: remove it, then set up and enroll again."
        for error in chain {
            if let known = reason(for: error, code: code, facesChanged: facesChanged) { return known }
        }
        return ApprovalKeyFailure(errorDescription: "The key didn't sign, so nothing was approved: \(outer.localizedDescription) \(code). \(facesChanged)")
    }

    private static func reason(for error: NSError, code: String, facesChanged: String) -> ApprovalKeyFailure? {
        let cancelled = "Face ID was cancelled. Nothing was approved \(code)."
        let noMatch = "Face ID didn't recognize you, so nothing was approved \(code). \(facesChanged)"
        if error.domain == LAError.errorDomain, let reason = LAError.Code(rawValue: error.code) {
            switch reason {
            case .userCancel, .systemCancel, .appCancel:
                return ApprovalKeyFailure(errorDescription: cancelled)
            case .authenticationFailed:
                return ApprovalKeyFailure(errorDescription: noMatch)
            case .biometryLockout:
                return ApprovalKeyFailure(
                    errorDescription: "Face ID is locked after too many tries. Lock this iPhone, unlock it with your passcode, then try again \(code)."
                )
            case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
                return ApprovalKeyFailure(errorDescription: "Face ID or the passcode is turned off on this iPhone. Nothing was approved \(code).")
            default:
                break
            }
        }
        if error.domain == NSOSStatusErrorDomain {
            switch OSStatus(truncatingIfNeeded: error.code) {
            case errSecUserCanceled:
                return ApprovalKeyFailure(errorDescription: cancelled)
            case errSecAuthFailed:
                return ApprovalKeyFailure(errorDescription: noMatch)
            default:
                break
            }
        }
        return nil
    }
}
#endif
