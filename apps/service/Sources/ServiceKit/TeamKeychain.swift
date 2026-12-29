import CryptoKit
import Foundation
import RelockerCore
import Security

/// Full mode's two small secrets, the binding secret and the state's newest generation number,
/// kept in the data protection keychain under your team's keychain access group. Only apps
/// signed by your team, with a provisioning profile that grants the group, can read them. Every
/// build you sign carries the same team and group, so an update reads what the last build wrote,
/// with no hand-over and no new keys.
///
/// It never raises a dialog: every query forbids authentication UI, and an item it may not read
/// is an error, not a prompt. Neither item ever leaves this Mac: not synchronizable, and "this
/// device only".
///
/// The tests never touch the real keychain: they check the queries this builds and the choice of
/// store (`ServiceStorage`). Reading and writing happen only in a build you signed.
public struct TeamKeychain: BindingSecretStore, GenerationAnchor {
    static let service = "Relocker service"
    /// The access group, "<team ID>.<bundle ID>", from this build's own entitlements.
    public let group: String
    let binding: String
    let generation: String

    /// `statePath` and `setupID` keep installs and setups apart, as `LoginKeychain` does.
    public init(group: String, statePath: String, setupID: String?) {
        self.group = group
        let tag = ServiceStorage.itemTag(statePath: statePath, setupID: setupID)
        binding = "binding secret \(tag)"
        generation = "state generation \(tag)"
    }

    /// The query that finds one item. Data protection keychain, this group only, never synced,
    /// never a dialog.
    func item(_ account: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: Self.service, kSecAttrAccount: account, kSecAttrAccessGroup: group,
            kSecUseDataProtectionKeychain: true, kSecAttrSynchronizable: false, kSecUseAuthenticationUI: kSecUseAuthenticationUIFail
        ]
    }

    /// The binding secret opens the service's key, which only happens at `relocker unlock`, with
    /// the screen unlocked: so it is readable only then. The generation number is written on
    /// every save, which can happen during a lease with the screen locked.
    func accessibility(_ account: String) -> CFString {
        account == binding ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    }

    func addition(_ account: String, _ data: Data) -> [CFString: Any] {
        var add = item(account)
        add[kSecValueData] = data
        add[kSecAttrAccessible] = accessibility(account)
        add[kSecAttrLabel] = "Relocker service: \(account)"
        return add
    }

    private func value(_ account: String) throws -> Data? {
        var query = item(account)
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw StateStoreError(description: "Your team's keychain group refused Relocker its own item (\(status)). \(Self.explain(status))")
        }
        return data
    }

    private func set(_ account: String, _ data: Data) throws {
        var status = SecItemUpdate(item(account) as CFDictionary, [kSecValueData: data] as CFDictionary)
        if status == errSecItemNotFound { status = SecItemAdd(addition(account, data) as CFDictionary, nil) }
        guard status == errSecSuccess else {
            throw StateStoreError(description: "Your team's keychain group didn't take Relocker's item (\(status)). \(Self.explain(status))")
        }
    }

    /// What a refusal usually means, in words.
    static func explain(_ status: OSStatus) -> String {
        switch status {
        case errSecMissingEntitlement:
            return "This build isn't entitled to the group: it needs your team's signature and a provisioning profile that grants it."
        case errSecInteractionNotAllowed:
            return "The keychain is locked: the Mac hasn't been unlocked since it started, or the item is readable only while the screen is unlocked."
        default:
            return "`relocker doctor` says how this build is signed."
        }
    }

    /// Proves the group works before anything relies on it: writes a throwaway item, reads it
    /// back, and deletes it. This is how a build earns Full mode; a signature alone doesn't.
    public func probe() -> Result<Void, StateStoreError> {
        let account = "probe \(UUID().uuidString)"
        let written = Data(Encoding.randomBytes(16))
        defer { SecItemDelete(item(account) as CFDictionary) }
        let added = SecItemAdd(addition(account, written) as CFDictionary, nil)
        guard added == errSecSuccess else {
            return .failure(StateStoreError(description: "Writing a test item to \(group) failed (\(added)). \(Self.explain(added))"))
        }
        do {
            guard try value(account) == written else { return .failure(StateStoreError(description: "A test item in \(group) read back different.")) }
        } catch let error as StateStoreError {
            return .failure(error)
        } catch {
            return .failure(StateStoreError(description: "\(error)"))
        }
        let deleted = SecItemDelete(item(account) as CFDictionary)
        guard deleted == errSecSuccess else {
            return .failure(StateStoreError(description: "A test item in \(group) couldn't be deleted (\(deleted))."))
        }
        return .success(())
    }

    // MARK: BindingSecretStore

    public func read() throws -> [UInt8]? {
        guard let data = try value(binding) else { return nil }
        guard data.count == 32 else { throw StateStoreError(description: "Relocker's secret in your team's keychain group has the wrong length.") }
        return Array(data)
    }

    public func create() throws -> [UInt8] {
        let bytes = Encoding.randomBytes(32)
        try set(binding, Data(bytes))
        return bytes
    }

    // MARK: GenerationAnchor

    public func load() throws -> Int? {
        guard let data = try value(generation) else { return nil }
        guard let number = Int(String(decoding: data, as: UTF8.self)) else {
            throw StateStoreError(description: "Relocker's generation number in your team's keychain group isn't a number.")
        }
        return number
    }

    public func save(_ generation: Int) throws {
        try set(self.generation, Data(String(generation).utf8))
    }
}

/// Where the service keeps its binding secret and generation number, as the setup chose and its
/// envelope records. A setup never moves from one to the other by itself: a build that can't use
/// the recorded one refuses to run, rather than quietly falling back.
public enum ServiceStorage: String, Codable, Equatable, Sendable {
    /// Limited mode: the login keychain, readable by this exact build only.
    case loginKeychain = "login-keychain"
    /// Full mode's storage: the data protection keychain, readable by your team's signed apps.
    case teamKeychain = "team-keychain"

    /// What tells one setup's keychain items from another's. A setup from before `setupID` existed
    /// is named by its state folder alone.
    static func itemTag(statePath: String, setupID: String?) -> String {
        let folder = SHA256.hash(data: Data(statePath.utf8)).prefix(4).map { String(format: "%02x", $0) }.joined()
        return setupID.map { "\(folder) \($0)" } ?? folder
    }

    /// A name for a new setup's items: random, so that it is never one already used.
    public static func newSetupID() -> String {
        Encoding.randomBytes(8).map { String(format: "%02x", $0) }.joined()
    }

    /// The keychain access group this build is entitled to, when it is signed by a team and not
    /// ad hoc. Nil means the build can only use the login keychain.
    public static func entitledGroup(_ identity: CodeIdentity?) -> String? {
        guard let identity, let team = identity.teamID, !team.isEmpty, !identity.isAdHoc else { return nil }
        return (identity.entitlements["keychain-access-groups"] as? [String])?.first { $0.hasPrefix(team + ".") }
    }

    /// The store a new setup uses. A build entitled to a team group must prove the group works:
    /// if it doesn't, setting up is refused rather than done in Limited mode behind your back.
    public static func forNewSetup(group: String?, probe: (String) -> Result<Void, StateStoreError>) throws -> ServiceStorage {
        guard let group else { return .loginKeychain }
        switch probe(group) {
        case .success: return .teamKeychain
        case let .failure(error):
            throw LeaseError(
                "This build is signed for your team's keychain group, \(group), but the group didn't work: \(error) Nothing was set up. Check the provisioning profile, or install a Limited mode build instead.")
        }
    }

    /// Checks that this build can use the storage a setup recorded. Never a silent change of mode.
    public static func check(recorded: ServiceStorage, group: String?) throws {
        switch (recorded, group) {
        case (.teamKeychain, nil):
            throw LeaseError(
                "This Mac's Relocker service was set up in Full mode, with its secrets in your team's keychain group, and this build isn't signed for that group. "
                    + "Nothing was changed. Run the build you signed, or sign this one with your team's identity and profile.")
        default:
            return
        }
    }
}

/// The store a setup recorded, looked up each time it is used: the service may start before
/// `relocker setup` runs, and must then use whatever that setup chose. It remembers which
/// storage last worked, so the service can say it has really used it.
public final class RecordedStore: BindingSecretStore, GenerationAnchor {
    private let paths: ServicePaths
    private let group: String?
    private let lock = NSLock()
    private var worked: ServiceStorage?

    /// `group` is this build's entitled keychain group (`ServiceStorage.entitledGroup`), or nil.
    public init(paths: ServicePaths, group: String?) {
        self.paths = paths
        self.group = group
    }

    /// The storage that answered a read or a write since the service started, if any.
    public var lastWorked: ServiceStorage? { lock.withLock { worked } }

    private func resolved() throws -> (ServiceStorage, BindingSecretStore & GenerationAnchor) {
        let (recorded, setupID) = try ServiceRuntime.recordedSetup(paths)
        try ServiceStorage.check(recorded: recorded, group: group)
        switch recorded {
        case .loginKeychain: return (recorded, LoginKeychain(statePath: paths.state.path, setupID: setupID))
        case .teamKeychain: return (recorded, TeamKeychain(group: group ?? "", statePath: paths.state.path, setupID: setupID))
        }
    }

    private func using<T>(_ body: (BindingSecretStore & GenerationAnchor) throws -> T) throws -> T {
        let (storage, store) = try resolved()
        let result = try body(store)
        lock.withLock { worked = storage }
        return result
    }

    public func read() throws -> [UInt8]? { try using { try $0.read() } }
    public func create() throws -> [UInt8] { try using { try $0.create() } }
    public func load() throws -> Int? { try using { try $0.load() } }
    public func save(_ generation: Int) throws { try using { try $0.save(generation) } }
}

/// Which mode the running service is in, and what Full mode still lacks. Full mode is earned:
/// the setup's secrets are in your team's keychain group, the service has really read or written
/// them since it started, and its program, its launch file and every folder above them are known
/// to be root's alone.
public struct ModeSummary: Equatable {
    public var storage: ServiceStorage?
    public var group: String?
    public var storageProven: Bool
    public var installLocked: Bool

    public init(storage: ServiceStorage?, group: String?, storageProven: Bool, installLocked: Bool) {
        self.storage = storage
        self.group = group
        self.storageProven = storageProven
        self.installLocked = installLocked
    }

    public var isFull: Bool { storage == .teamKeychain && storageProven && installLocked }

    /// What stands between this service and Full mode, in words. Empty in Full mode.
    public var missing: [String] {
        var missing: [String] = []
        if group == nil { missing.append("a build signed by your team, with a provisioning profile for its keychain group") }
        switch storage {
        case nil: missing.append("a setup (`relocker setup`)")
        case .loginKeychain?: missing.append("a setup made by a team-signed build: this one keeps its secrets in the login keychain, and moving means setting up again with new keys")
        case .teamKeychain?: if !storageProven { missing.append("an unlock, which proves the keychain group works") }
        }
        if !installLocked { missing.append("an install only root can change (`scripts/install.sh --system`)") }
        return missing
    }

    var json: [String: Any] {
        var object: [String: Any] = ["full": isFull, "storageProven": storageProven, "installLocked": installLocked, "missing": missing]
        if let storage { object["storage"] = storage.rawValue }
        if let group { object["group"] = group }
        return object
    }

    public init?(json: [String: Any]) {
        guard let proven = json["storageProven"] as? Bool, let locked = json["installLocked"] as? Bool else { return nil }
        self.init(storage: (json["storage"] as? String).flatMap(ServiceStorage.init(rawValue:)), group: json["group"] as? String, storageProven: proven, installLocked: locked)
    }
}
