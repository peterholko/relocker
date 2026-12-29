import CryptoKit
import Foundation

/// A key the service holds: what it is for, and the Secure Enclave's handle for it.
public struct HeldKey: Codable, Equatable {
    public var record: KeyRecord
    public var stored: StoredKey

    public init(record: KeyRecord, stored: StoredKey) {
        self.record = record
        self.stored = stored
    }
}

/// Everything the service keeps between runs. It is written sealed under the service's key, so
/// it opens only once the service is unlocked.
public struct ServiceState: Codable, Equatable {
    /// Raised by one on every save. An older copy put back in place is refused.
    public var generation = 0
    public var keys: [HeldKey] = []
    public var approvalWatchOrPassword: StoredKey?
    public var approvalPassword: StoredKey?
    public var phone: PhoneEnrollment?
    /// The repositories a lease may name. They come from the GitHub App.
    public var repositories: [String] = []
    /// Where each server is, for `ssh`.
    public var servers: [ServerEntry] = []
    /// The GitHub App whose key mints tokens for agents, if one was imported.
    public var githubApp: GitHubApp?
    /// This Mac's link to your Relocker server, if it was linked.
    public var link: VaultLink?

    public init() {}

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        generation = try values.decode(Int.self, forKey: .generation)
        keys = try values.decode([HeldKey].self, forKey: .keys)
        approvalWatchOrPassword = try values.decodeIfPresent(StoredKey.self, forKey: .approvalWatchOrPassword)
        approvalPassword = try values.decodeIfPresent(StoredKey.self, forKey: .approvalPassword)
        phone = try values.decodeIfPresent(PhoneEnrollment.self, forKey: .phone)
        repositories = try values.decode([String].self, forKey: .repositories)
        // Added after the first states were written, so an older file may not have it.
        servers = try values.decodeIfPresent([ServerEntry].self, forKey: .servers) ?? []
        githubApp = try values.decodeIfPresent(GitHubApp.self, forKey: .githubApp)
        link = try values.decodeIfPresent(VaultLink.self, forKey: .link)
    }

    public var approvalKeys: MacApprovalKeys? {
        guard let watch = approvalWatchOrPassword, let password = approvalPassword else { return nil }
        return MacApprovalKeys(watchOrPassword: watch.publicKey, password: password.publicKey)
    }
}

/// Where the newest generation number is kept, apart from the state file itself: the keychain,
/// outside tests. Whoever can replace the file can't also set this back.
public protocol GenerationAnchor {
    func load() throws -> Int?
    func save(_ generation: Int) throws
}

public struct StateStoreError: Error, Equatable, CustomStringConvertible {
    public let description: String
}

/// The sealed state file. It refuses an older copy of itself, and a file that has gone missing,
/// so that a program running as you can't undo a key's settings by restoring yesterday's folder.
public struct StateStore {
    private static let label = Data("relocker-service-state-v1".utf8)

    public let url: URL
    private let anchor: GenerationAnchor

    public init(url: URL, anchor: GenerationAnchor) {
        self.url = url
        self.anchor = anchor
    }

    private func key(_ serviceKey: [UInt8]) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: serviceKey), info: Self.label, outputByteCount: 32)
    }

    /// Nil when nothing was ever saved.
    public func load(serviceKey: [UInt8]) throws -> ServiceState? {
        let newest = try anchor.load()
        guard let sealed = try? Data(contentsOf: url) else {
            guard newest == nil else { throw StateStoreError(description: "Relocker's state file is missing, though one was saved before.") }
            return nil
        }
        let state: ServiceState
        do {
            let opened = try AES.GCM.open(try AES.GCM.SealedBox(combined: sealed), using: key(serviceKey), authenticating: Self.label)
            state = try JSONDecoder().decode(ServiceState.self, from: opened)
        } catch {
            throw StateStoreError(description: "Relocker's state file doesn't open: it was changed, or sealed under another key.")
        }
        guard let newest else {
            throw StateStoreError(description: "Relocker's generation record is missing while its state file exists. It is refused.")
        }
        if state.generation < newest {
            throw StateStoreError(description: "Relocker's state file is an older copy (\(state.generation), and \(newest) was saved since). It is refused.")
        }
        // The file can be one ahead if the last save was cut short after writing it. Catch up.
        if newest != state.generation { try anchor.save(state.generation) }
        return state
    }

    /// Saves, raising the generation. The file is written first: if the anchor's save is then
    /// lost, the next load accepts the newer file, where the other order would refuse it for good.
    ///
    /// It refuses when something else has saved since `state` was read: two copies of Relocker
    /// writing the same file would otherwise undo each other's changes without a word. `fresh` is
    /// for setting up, where whatever an earlier install left in the anchor no longer counts.
    public func save(_ state: inout ServiceState, serviceKey: [UInt8], fresh: Bool = false) throws {
        if !fresh, let newest = try anchor.load(), newest > state.generation {
            throw StateStoreError(description: "Relocker's state was changed by another copy of Relocker since this one read it. Lock and unlock the service.")
        }
        state.generation += 1
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let sealed = try AES.GCM.seal(try encoder.encode(state), using: key(serviceKey), authenticating: Self.label).combined else {
            throw StateStoreError(description: "Relocker's state couldn't be sealed.")
        }
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let temporary = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: temporary.path, contents: sealed, attributes: [.posixPermissions: 0o600]) else {
            throw StateStoreError(description: "Relocker's state couldn't be written.")
        }
        guard rename(temporary.path, url.path) == 0 else {
            try? FileManager.default.removeItem(at: temporary)
            throw StateStoreError(description: "Relocker's state couldn't be put in place.")
        }
        try anchor.save(state.generation)
    }

    /// Advances the external generation anchor past `generation` without modifying the sealed file.
    /// Used when a security-sensitive revocation cannot be persisted to disk, so restarting the
    /// service refuses the stale sealed file instead of restoring revoked authority.
    public func advanceAnchorPast(_ generation: Int) throws {
        let newest = (try? anchor.load()) ?? 0
        try anchor.save(max(newest, generation) + 1)
    }
}
