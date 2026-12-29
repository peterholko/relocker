import Darwin
import Foundation

/// Kept somewhere whatever can write the cache file can't: the latest save's generation, so an
/// older sealed copy put back in its place, or the copy deleted, is noticed; and a random value of
/// this device's own, mixed into the cache key. The apps use the Keychain.
public protocol CacheAnchor: Sendable {
    /// The latest saved generation, or nil when none was recorded. Throws when it couldn't be read:
    /// that isn't "none", and treating it as none would let an older copy through.
    func load() throws -> Int?
    /// Throws when the generation couldn't be recorded; the save then fails too.
    func save(_ generation: Int) throws
    /// This device's salt for the cache key, made on first use when `creating`; nil when there's none yet.
    func salt(creating: Bool) throws -> Bytes?
    /// Removes the generation and the salt, so the next copy starts afresh. Throws if either may be left.
    func delete() throws
}

public struct KeychainCacheAnchor: CacheAnchor {
    let keychain: KeychainStore

    public init(keychain: KeychainStore) {
        self.keychain = keychain
    }

    public func load() throws -> Int? { try keychain.loadCacheGeneration() }
    public func save(_ generation: Int) throws { try keychain.saveCacheGeneration(generation) }
    public func salt(creating: Bool) throws -> Bytes? { try keychain.cacheSalt(creating: creating) }
    public func delete() throws { try keychain.deleteCacheAnchor() }
}

/// The device's copy of the vault: ciphertext, version marks, the cursor and
/// the pinned key check values, sealed under a key derived from the logins
/// key so neither its contents nor its pins can be read or changed without
/// the owner unlocking (design.md: Client storage, "Pins"). Sealing alone
/// can't stop an older sealed copy being put back, or the copy being deleted;
/// the anchor's generation catches both.
public struct CacheStore: Sendable {
    public let fileURL: URL
    public let anchor: any CacheAnchor

    /// Why a copy on disk wasn't used. Either way it's fetched again from the server.
    public enum Problem: Error, Equatable, LocalizedError {
        case missing
        case rolledBack
        /// The anchor couldn't be read, so the copy can't be checked against the last save.
        case unverifiable
        /// Sealed by an earlier version of Relocker, before this device had a salt of its own.
        case earlierVersion

        public var errorDescription: String? {
            switch self {
            case .missing:
                return "This device's copy of the vault was missing, so it's being fetched again. If you didn't reinstall Relocker, something removed it."
            case .rolledBack:
                return "This device's copy of the vault was older than the last one it saved, so it wasn't used. Something put back an old copy."
            case .unverifiable:
                return "This device couldn't check its copy of the vault against the last one it saved, so it's being fetched again."
            case .earlierVersion:
                return "This device's copy of the vault was made by an earlier version of Relocker, so it's being fetched again."
            }
        }
    }

    public init(fileURL: URL, anchor: any CacheAnchor) {
        self.fileURL = fileURL
        self.anchor = anchor
    }

    /// The App Group container when there is one (the app and its AutoFill extension share it).
    public static func standard(appGroup: String?, anchor: any CacheAnchor) -> CacheStore {
        let directory = appGroup.flatMap { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0) }
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Relocker")
        return CacheStore(fileURL: directory.appendingPathComponent("vault-cache.sealed"), anchor: anchor)
    }

    /// The device's salt makes the key its own: every device of a vault holds the same logins key,
    /// so without it a copy from the owner's other device would open here, and pass the generation
    /// check if it had been saved more often, however old its contents.
    private static func key(_ keys: VaultKeys, salt: Bytes) throws -> Bytes {
        Primitives.hkdfSHA256(try keys.key(.logins), salt: salt, info: Encoding.utf8("relocker/v1/apple-cache/\(keys.keysetId)"))
    }

    private static func aad(_ keys: VaultKeys) -> Bytes {
        Encoding.utf8("relocker/v1/apple-cache/\(keys.keysetId)")
    }

    /// The app and its AutoFill extension share a cache and Keychain pins. Keep the lock file
    /// separate from the atomically replaced cache file, and never remove the lock file: doing so
    /// could let two processes lock different inodes and write concurrently.
    private func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let descriptor = open(fileURL.appendingPathExtension("lock").path, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR)
        guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(descriptor) }
        guard flock(descriptor, LOCK_EX) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { flock(descriptor, LOCK_UN) }
        return try body()
    }

    /// Writes the copy at the next generation, then records that generation. In
    /// that order, an interrupted save leaves the file ahead of the anchor, never behind.
    /// A generation that couldn't be recorded fails the save.
    public func save(_ state: VaultState, keys: VaultKeys, beforeWrite: (() throws -> Void)? = nil) throws {
        try withExclusiveLock {
            guard let salt = try anchor.salt(creating: true) else { throw Problem.unverifiable }
            var state = state
            state.generation = max(state.generation, try anchor.load() ?? 0) + 1
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let sealed = try Primitives.aesGCMSeal(key: Self.key(keys, salt: salt), plaintext: Bytes(encoder.encode(state)), aad: Self.aad(keys))
            // The caller checks and advances Keychain pins under this same lock, before the
            // cache changes. If the file write fails, stronger pins may reduce availability but
            // cannot let an older item or deletion through.
            try beforeWrite?()
            #if os(iOS)
            try Data(sealed).write(to: fileURL, options: [.atomic, .completeFileProtection])
            #else
            try Data(sealed).write(to: fileURL, options: [.atomic])
            chmod(fileURL.path, 0o600)
            #endif
            // It opens only on this device, so a backup copy is no use anywhere. Set after every write:
            // an atomic write is a new file.
            var excluded = URLResourceValues()
            excluded.isExcludedFromBackup = true
            var url = fileURL
            try? url.setResourceValues(excluded)
            try anchor.save(state.generation)
        }
    }

    /// Nil when there's no copy yet. A copy that doesn't open under these keys,
    /// is older than the anchor, or is gone while the anchor says one was saved, throws.
    public func load(keys: VaultKeys) throws -> VaultState? {
        try withExclusiveLock { try loadLocked(keys: keys) }
    }

    private func loadLocked(keys: VaultKeys) throws -> VaultState? {
        let anchored: Int?
        let salt: Bytes?
        do {
            anchored = try anchor.load()
            salt = try anchor.salt(creating: false)
        } catch {
            throw Problem.unverifiable
        }
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            if anchored != nil { throw Problem.missing }
            return nil
        }
        guard let salt else { throw Problem.earlierVersion }
        let data = try Data(contentsOf: fileURL)
        let plaintext = try Primitives.aesGCMOpen(key: Self.key(keys, salt: salt), sealed: Bytes(data), aad: Self.aad(keys))
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let state = try decoder.decode(VaultState.self, from: Data(plaintext))
        guard state.keysetId == keys.keysetId else {
            throw RelockerError.invalidPayload("The cache belongs to another vault.")
        }
        if let anchored, state.generation < anchored {
            throw Problem.rolledBack
        }
        return state
    }

    /// Forget: the copy, its generation and the salt. Throws if any of it may be left.
    public func delete() throws {
        try withExclusiveLock {
            var failure: Error?
            do { try removeFile() } catch { failure = error }
            do { try anchor.delete() } catch { failure = failure ?? error }
            if let failure { throw failure }
        }
    }

    /// A revocation: the copy only. The generation and salt stay with the pins, so a copy saved
    /// after the owner links the device again still can't be swapped for one from before.
    public func deleteCopy() throws {
        try withExclusiveLock { try removeFile() }
    }

    private func removeFile() throws {
        guard unlink(fileURL.path) == 0 || errno == ENOENT else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }
}
