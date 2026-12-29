import CryptoKit
import Foundation
import Security

/// Limited mode's two small secrets, kept in the login keychain: the binding secret and the
/// state's newest generation number. macOS lets the build that made a login keychain item read
/// it silently, and asks before letting any other program. This never lets that dialog appear:
/// if the item isn't this build's to read, the read simply fails.
public struct LoginKeychain: BindingSecretStore, GenerationAnchor {
    private static let service = "Relocker service"
    private let binding: String
    private let generation: String

    /// `statePath` keeps installs with different state folders apart (a test folder, say), and
    /// `setupID` keeps one setup's items apart from those of the setup it replaced.
    public init(statePath: String, setupID: String?) {
        // Process-wide, and meant to be: the service and its commands never want a keychain dialog.
        SecKeychainSetUserInteractionAllowed(false)
        let tag = ServiceStorage.itemTag(statePath: statePath, setupID: setupID)
        binding = "binding secret \(tag)"
        generation = "state generation \(tag)"
    }

    private func item(_ account: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: Self.service, kSecAttrAccount: account]
    }

    private func value(_ account: String) throws -> Data? {
        var query = item(account)
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw StateStoreError(description: "The keychain refused Relocker its own item (\(status)). It was made by another build of Relocker.")
        }
        return data
    }

    private func set(_ account: String, _ data: Data) throws {
        var status = SecItemUpdate(item(account) as CFDictionary, [kSecValueData: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = item(account)
            add[kSecValueData] = data
            add[kSecAttrLabel] = "Relocker service: \(account)"
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw StateStoreError(description: "The keychain didn't take Relocker's item (\(status)).") }
    }

    // MARK: BindingSecretStore

    public func read() throws -> [UInt8]? {
        guard let data = try value(binding) else { return nil }
        guard data.count == 32 else { throw StateStoreError(description: "Relocker's secret in the keychain has the wrong length.") }
        return Array(data)
    }

    public func create() throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw StateStoreError(description: "No random bytes were available.")
        }
        try set(binding, Data(bytes))
        return bytes
    }

    // MARK: GenerationAnchor

    public func load() throws -> Int? {
        guard let data = try value(generation) else { return nil }
        guard let number = Int(String(decoding: data, as: UTF8.self)) else { throw StateStoreError(description: "Relocker's generation number in the keychain isn't a number.") }
        return number
    }

    public func save(_ generation: Int) throws {
        try set(self.generation, Data(String(generation).utf8))
    }
}
