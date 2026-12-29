import Foundation
import LocalAuthentication
import Security

public enum KeychainError: Error, LocalizedError {
    case status(OSStatus)
    case accessControl
    case corrupt

    public var errorDescription: String? {
        switch self {
        case let .status(status):
            if status == errSecUserCanceled {
                return "Unlocking was cancelled."
            }
            if status == errSecAuthFailed {
                return "Face ID, Touch ID or the passcode didn't match. Try again."
            }
            return (SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error \(status)."
        case .accessControl:
            return "This device can't protect keys with Face ID, Touch ID or a passcode. Set a passcode first."
        case .corrupt:
            return "A Keychain item was unreadable."
        }
    }
}

/// What a device keeps in the Keychain: the collection keys, its link, and the pins that outlive a
/// revocation. KeychainStore is the real one; the checks use one in memory.
public protocol DeviceKeychain: Sendable {
    func saveKeys(_ keys: VaultKeys) throws
    func loadKeys(reason: String) async throws -> VaultKeys?
    func hasKeys() -> Bool
    func saveDevice(_ device: DeviceRecord) throws
    func loadDevice() -> DeviceRecord?
    /// The link again, throwing when it couldn't be read: that isn't "not linked".
    func readDevice() throws -> DeviceRecord?
    func savePins(_ pins: VaultPins) throws
    /// Nil when none were saved. Throws when they couldn't be read: that isn't "none".
    func loadPins() throws -> VaultPins?
    /// The keys and the link: what a revocation deletes. The pins stay. Throws if any of it may be
    /// left, after trying all of it.
    func deleteSecrets() throws
    /// Everything this device keeps here: what Forget deletes. Throws as `deleteSecrets` does.
    func deleteAll() throws
}

/// The data protection Keychain, in the access group the app and its AutoFill
/// extension share (design.md: Client storage).
public struct KeychainStore: DeviceKeychain {
    let service = "dev.relocker"
    let accessGroup: String?

    public init(accessGroup: String?) {
        self.accessGroup = accessGroup
    }

    private func query(_ account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    /// Deletes, then adds: for the collection keys, whose access control can't be changed in place.
    private func replace(_ data: Data, account: String, protection: [String: Any]) throws {
        SecItemDelete(query(account) as CFDictionary)
        try add(data, account: account, protection: protection)
    }

    private func add(_ data: Data, account: String, protection: [String: Any]) throws {
        var item = query(account)
        item[kSecValueData as String] = data
        item.merge(protection) { $1 }
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    /// Changes an item in place, adding it only when there's none. A failure leaves the old value,
    /// never no value: deleting first, as `replace` does, would lose the item if the add then failed.
    private func update(_ data: Data, account: String, protection: [String: Any]) throws {
        // Existing items from older builds must also gain the stricter accessibility. Updating
        // only their data would leave their old AfterFirstUnlock setting in place forever.
        var changes = protection
        changes[kSecValueData as String] = data
        let status = SecItemUpdate(query(account) as CFDictionary, changes as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw KeychainError.status(status) }
        do {
            try add(data, account: account, protection: protection)
        } catch KeychainError.status(errSecDuplicateItem) {
            // The other process (app or extension) added it just now.
            let again = SecItemUpdate(query(account) as CFDictionary, changes as CFDictionary)
            guard again == errSecSuccess else { throw KeychainError.status(again) }
        }
    }

    private func read(account: String, context: LAContext? = nil, protection: [String: Any]? = nil) throws -> Data? {
        var request = query(account)
        request[kSecReturnData as String] = true
        if protection != nil { request[kSecReturnAttributes as String] = true }
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        if let context {
            request[kSecUseAuthenticationContext as String] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        guard let protection else {
            guard let data = result as? Data else { throw KeychainError.corrupt }
            return data
        }
        guard let item = result as? [String: Any], let data = item[kSecValueData as String] as? Data else {
            throw KeychainError.corrupt
        }
        // An old item may never be saved again (notably the device link and cache salt).
        // Migrate on read without deleting or re-adding it, so a concurrent wipe can't restore it.
        guard (item[kSecAttrAccessible as String] as? String) != (protection[kSecAttrAccessible as String] as? String) else {
            return data
        }
        let updated = SecItemUpdate(query(account) as CFDictionary, protection as CFDictionary)
        if updated == errSecItemNotFound { return nil }
        guard updated == errSecSuccess else { throw KeychainError.status(updated) }
        // The item could have been replaced by a new link while it was being upgraded.
        return try read(account: account, context: context)
    }

    private static let unlockedNoPrompt: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
    private static let passcodeNoPrompt: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly]

    // MARK: Collection keys: behind user presence, this device only, only while a passcode is set.

    public func saveKeys(_ keys: VaultKeys) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, &error) else {
            throw KeychainError.accessControl
        }
        try replace(JSONEncoder().encode(keys), account: "collection-keys", protection: [kSecAttrAccessControl as String: access])
    }

    /// Reads the keys behind one system prompt (Face ID, Touch ID, the passcode or Mac password, or
    /// an Apple Watch) that the Keychain asks for itself. A separate LocalAuthentication approval
    /// handed to the Keychain isn't accepted for these items on a real device (errSecAuthFailed),
    /// though the simulator accepts it. Off the main thread: the read waits for the prompt.
    public func loadKeys(reason: String) async throws -> VaultKeys? {
        let data: Data? = try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let context = LAContext()
                context.localizedReason = reason
                do {
                    continuation.resume(returning: try read(account: "collection-keys", context: context))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
        guard let data else { return nil }
        guard let keys = try? JSONDecoder().decode(VaultKeys.self, from: data) else { throw KeychainError.corrupt }
        return keys
    }

    public func hasKeys() -> Bool {
        var request = query("collection-keys")
        let context = LAContext()
        context.interactionNotAllowed = true
        request[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(request as CFDictionary, nil)
        // Present but needing a prompt still counts as present.
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    // MARK: The device token: readable only while unlocked and a passcode is set, this device only.

    public func saveDevice(_ device: DeviceRecord) throws {
        try update(JSONEncoder().encode(device), account: "device", protection: Self.passcodeNoPrompt)
    }

    public func loadDevice() -> DeviceRecord? { try? readDevice() }

    public func readDevice() throws -> DeviceRecord? {
        guard let data = try read(account: "device", protection: Self.passcodeNoPrompt) else { return nil }
        guard let device = try? JSONDecoder().decode(DeviceRecord.self, from: data) else { throw KeychainError.corrupt }
        return device
    }

    // MARK: The pins: no prompt, this device only, kept through a revocation (see VaultPins).

    public func savePins(_ pins: VaultPins) throws {
        try update(JSONEncoder().encode(pins), account: "pins", protection: Self.unlockedNoPrompt)
    }

    public func loadPins() throws -> VaultPins? {
        guard let data = try read(account: "pins", protection: Self.unlockedNoPrompt) else { return nil }
        guard let pins = try? JSONDecoder().decode(VaultPins.self, from: data) else { throw KeychainError.corrupt }
        return pins
    }

    // MARK: The cache's latest generation and this device's cache salt: no prompt, this device only (see CacheStore).

    public func saveCacheGeneration(_ generation: Int) throws {
        try update(Data(String(generation).utf8), account: "cache-generation", protection: Self.unlockedNoPrompt)
    }

    /// Nil only when none was ever saved. A read that fails throws: treated as "none", it would let
    /// an older copy of the cache through unchecked.
    public func loadCacheGeneration() throws -> Int? {
        guard let data = try read(account: "cache-generation", protection: Self.unlockedNoPrompt) else { return nil }
        guard let generation = Int(String(decoding: data, as: UTF8.self)) else { throw KeychainError.corrupt }
        return generation
    }

    /// This device's own random value for the cache key, made the first time it's asked for.
    public func cacheSalt(creating: Bool) throws -> Bytes? {
        if let data = try read(account: "cache-salt", protection: Self.passcodeNoPrompt) {
            guard data.count == Primitives.keyLength else { throw KeychainError.corrupt }
            return Bytes(data)
        }
        guard creating else { return nil }
        do {
            let salt = Encoding.randomBytes(Primitives.keyLength)
            try add(Data(salt), account: "cache-salt", protection: Self.passcodeNoPrompt)
            return salt
        } catch KeychainError.status(errSecDuplicateItem) {
            // The other process made one just now: use that one.
            return try cacheSalt(creating: false)
        }
    }

    public func deleteCacheAnchor() throws { try delete(["cache-generation", "cache-salt"]) }

    public func deleteSecrets() throws { try delete(["collection-keys", "device"]) }

    public func deleteAll() throws { try delete(["collection-keys", "device", "pins", "cache-generation", "cache-salt"]) }

    /// Tries every account, whatever happens to the others, then throws the first failure.
    private func delete(_ accounts: [String]) throws {
        var failure: OSStatus?
        for account in accounts {
            let status = SecItemDelete(query(account) as CFDictionary)
            if status != errSecSuccess, status != errSecItemNotFound { failure = failure ?? status }
        }
        if let failure { throw KeychainError.status(failure) }
    }
}
