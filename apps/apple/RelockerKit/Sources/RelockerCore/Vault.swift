import Foundation

// The Apple apps' vault: a linked device that syncs `logins` and `passkeys`.
// It mirrors the Chrome extension's rules (apps/extension/src/core/vault.ts):
// pinned key check values, a version mark per item and a cursor that never
// goes backwards, so a compromised server can't replay old ciphertext, swap
// a key or hide a delete.

public let appleCollections: [Collection] = [.logins, .passkeys]

/// The unwrapped collection keys this device holds. Stored only in the
/// Keychain behind user presence; never in the cache, never sent anywhere.
public struct VaultKeys: Codable, Equatable {
    public var keysetId: String
    public var keys: [String: String]

    public init(keysetId: String, keys: [Collection: Bytes]) {
        self.keysetId = keysetId
        self.keys = Dictionary(uniqueKeysWithValues: keys.map { ($0.key.rawValue, Encoding.base64URL($0.value)) })
    }

    public func key(_ collection: Collection) throws -> Bytes {
        guard let text = keys[collection.rawValue] else {
            throw RelockerError.invalidParameters("This device doesn't hold the \(collection.rawValue) key.")
        }
        return try Encoding.fromBase64URL(text)
    }
}

public struct CachedRow: Codable, Equatable {
    public var collection: Collection
    public var rowVersion: Int
    public var ciphertext: String
}

/// Everything the device keeps between launches: ciphertext and the pins
/// that protect it. The app stores it encrypted (RelockerApple.CacheStore).
public struct VaultState: Codable, Equatable {
    /// Canonical server origin this cached vault belongs to (nil only in legacy caches).
    public var origin: String?
    public var keysetId: String
    /// Each collection key's check value (its write verifier), pinned at first unlock.
    public var checkValues: [String: String]
    public var cursor: Int = 0
    public var marks: [String: Int] = [:]
    public var rows: [String: CachedRow] = [:]
    public var warnings: [String] = []
    public var lastSyncAt: Date?
    /// Only a complete, authenticated sync with no warning renews offline AutoFill permission.
    public var lastVerifiedSyncAt: Date?
    /// Raised by every save of the device's copy and recorded outside it (see CacheStore),
    /// so an older copy put back in its place is recognized.
    public var generation: Int = 0

    public init(keysetId: String, checkValues: [String: String]) {
        self.keysetId = keysetId
        self.checkValues = checkValues
    }

    /// A fresh state for keys this device already holds: their own check values
    /// become the pins, since the keys themselves are the trusted copy.
    public init(keys: VaultKeys) {
        var checks: [String: String] = [:]
        for collection in appleCollections {
            if let key = try? keys.key(collection), let verifier = try? CollectionKeys.writeVerifier(key) {
                checks[collection.rawValue] = verifier
            }
        }
        self.init(keysetId: keys.keysetId, checkValues: checks)
    }

    public mutating func warn(_ message: String) {
        if !warnings.contains(message) {
            warnings.append(message)
        }
    }
}

/// The part of a device's state that lets it refuse replayed ciphertext: which keys it pinned, how
/// far it has synced, and the newest version it has seen of each item. Nothing here is secret, so
/// it outlives a revocation, which deletes the keys and the copy: after the owner links the device
/// to the same vault again, it carries on from these instead of trusting whatever the server
/// sends (design.md: "Rollback signal: its limit").
public struct VaultPins: Codable, Equatable {
    /// Canonical server origin these pins belong to (nil only in legacy records).
    public var origin: String?
    public var keysetId: String
    public var checkValues: [String: String]
    public var cursor: Int
    public var marks: [String: Int]

    public init(_ state: VaultState) {
        origin = state.origin
        keysetId = state.keysetId
        checkValues = state.checkValues
        cursor = state.cursor
        marks = state.marks
    }

    /// A stale app or AutoFill process must not replace a newer device copy or its deletion
    /// marks. A lower sync cursor can be legitimate after a server rollback, but item versions
    /// and the collection-key pins must never move backwards.
    public func covers(_ previous: VaultPins) -> Bool {
        guard origin == previous.origin, keysetId == previous.keysetId, checkValues == previous.checkValues else { return false }
        return previous.marks.allSatisfy { id, version in (marks[id] ?? 0) >= version }
    }

    /// Keep the highest cursor as a warning floor when a rebuild starts fetching from zero.
    public func keepingCursorFloor(_ previous: VaultPins) -> VaultPins {
        var next = self
        next.cursor = max(cursor, previous.cursor)
        return next
    }

    /// A fresh state for the same vault, pinned as before: the check values pinned then are still
    /// the pins (so a server now describing other keys is refused, as at any sync), and the marks
    /// refuse any version older than one seen before. The rows went with the revocation, so the
    /// next sync starts again from 0; the cursor is returned as a floor, to compare with the
    /// server's once that sync is done. Nil for another vault or server: its record doesn't apply.
    public func resume(_ fresh: VaultState) -> (state: VaultState, cursor: Int)? {
        guard origin == fresh.origin, keysetId == fresh.keysetId else { return nil }
        var state = fresh
        state.checkValues = checkValues
        state.marks = marks
        return (state, cursor)
    }
}

public struct LoginEntry: Identifiable, Equatable {
    public var id: String
    public var title: String
    public var username: String
    public var password: String
    public var hosts: [HostRule]
    public var totpSeed: String?
    public var notes: String?
    public var favorite: Bool
    public var archived: Bool

    public var hasTotp: Bool {
        totpSeed.flatMap(TOTP.parseSiteSeed) != nil
    }

    public func totpCode(at date: Date = Date()) -> String? {
        guard let seed = totpSeed.flatMap(TOTP.parseSiteSeed) else { return nil }
        return TOTP.code(seed: seed, step: TOTP.step(date))
    }
}

public struct PasskeyEntry: Identifiable, Equatable {
    public var id: String
    public var title: String
    public var rpId: String
    public var credentialId: Bytes
    public var userHandle: Bytes
    public var userName: String
    public var userDisplayName: String
    public var algorithm: PasskeyAlgorithm
    public var privateKeyPkcs8: Bytes
    public var favorite: Bool
    public var archived: Bool
}

public struct VaultContents: Equatable {
    public var logins: [LoginEntry] = []
    public var passkeys: [PasskeyEntry] = []
    /// Items that failed to decrypt or validate: shown as damaged, never used.
    public var unreadable: [String] = []

    public init() {}
}

public enum VaultEngine {
    public enum Failure: Error, Equatable, LocalizedError {
        case wrongCredentials
        case keysetReplaced
        case keyMismatch(String)
        case unexpectedVersion

        public var errorDescription: String? {
            switch self {
            case .wrongCredentials:
                return "The master password or Secret Key is wrong."
            case .keysetReplaced:
                return "The vault on the server was replaced. Forget this device and link it again."
            case let .keyMismatch(collection):
                return "The server sent a different \(collection) key than this device knows. It was refused."
            case .unexpectedVersion:
                return "The server answered with an unexpected version for the item it saved. Sync and check it in the web app."
            }
        }
    }

    /// First unlock after linking: the master password and Secret Key open
    /// the logins and passkeys keys, then both are discarded.
    public static func firstUnlock(service: RelockerService, masterPassword: String, secretKey: Bytes) async throws -> (VaultKeys, VaultState) {
        let keyset = try await service.keyset()
        try Encoding.requireUUIDv4(keyset.keysetId, "keysetId")
        let kdf = KdfParams(algorithm: keyset.kdf.algorithm, iterations: keyset.kdf.iterations, salt: try Encoding.fromBase64URL(keyset.kdf.salt))
        var account = try KeySchedule.accountKeys(masterPassword: masterPassword, secretKey: secretKey, keysetId: keyset.keysetId, kdf: kdf)
        defer { account.wipe() }
        var keys: [Collection: Bytes] = [:]
        var checks: [String: String] = [:]
        for collection in appleCollections {
            guard let entry = keyset.collections[collection.rawValue] else {
                throw RelockerError.invalidParameters("The server didn't send the \(collection.rawValue) key.")
            }
            let key: Bytes
            do {
                key = try CollectionKeys.unwrap(muk: account.muk, keysetId: keyset.keysetId, collection: collection, wrappedKey: entry.wrappedKey)
            } catch {
                throw Failure.wrongCredentials
            }
            let check = try CollectionKeys.writeVerifier(key)
            guard check == entry.writeVerifier else {
                throw Failure.keyMismatch(collection.rawValue)
            }
            keys[collection] = key
            checks[collection.rawValue] = check
        }
        return (VaultKeys(keysetId: keyset.keysetId, keys: keys), VaultState(keysetId: keyset.keysetId, checkValues: checks))
    }

    /// The largest integer a JavaScript number holds exactly. The server counts in those, so no
    /// honest cursor or version is larger.
    public static let maxSafeInteger = 9_007_199_254_740_991
    /// Pages one sync reads at most (the server sends up to 200 rows a page). A server that never
    /// stops saying there's more can't keep a sync running; a real backlog carries on next time.
    public static let maxPagesPerSync = 1_000
    /// Rows one sync page may carry at most (the honest server caps pages at 200).
    public static let maxRowsPerPage = 1_000
    /// How far past the version this device holds a delete may be before it's suspect. Each edit
    /// adds one, and deletes are final, so an honest delete is a few versions on.
    public static let tombstoneJumpLimit = 1_000

    /// Fetches changes since the cursor. Also checks that the server still describes the same keys
    /// this device pinned. With `keys`, a row raises its item's version mark only if its ciphertext
    /// authenticates at that version, so a forged row can't make the item's real versions look old.
    public struct SyncOutcome: @unchecked Sendable {
        public var state: VaultState
        public var complete: Bool
        public var trusted: Bool

        /// True only if all pages were read and every row and key check was trusted.
        public var completeAndTrusted: Bool { complete && trusted }
    }

    public static func sync(service: RelockerService, state initial: VaultState, keys: VaultKeys? = nil) async throws -> VaultState {
        try await syncWithOutcome(service: service, state: initial, keys: keys).state
    }

    public static func syncWithOutcome(
        service: RelockerService, state initial: VaultState, keys: VaultKeys? = nil,
        maxPages: Int = maxPagesPerSync, onPage: (@Sendable () -> Void)? = nil
    ) async throws -> SyncOutcome {
        var state = initial
        let keyset = try await service.keyset()
        guard keyset.keysetId == state.keysetId else {
            throw Failure.keysetReplaced
        }
        for collection in appleCollections {
            guard let entry = keyset.collections[collection.rawValue], entry.writeVerifier == state.checkValues[collection.rawValue] else {
                state.warn("The server describes a different \(collection.rawValue) key than this device pinned. Its data was not trusted.")
                state.lastVerifiedSyncAt = nil
                return SyncOutcome(state: state, complete: false, trusted: false)
            }
        }
        var cursor = state.cursor
        var restarted = false
        var trusted = true
        var complete = false
        // Authenticated baseline for tombstone jump checks: starts at pre-sync marks and advances
        // only when a live row authenticates under `keys`, never from unauthenticated tombstones.
        var trustedMarks = initial.marks
        var tombstonedInSync: [String: Int] = [:]
        for _ in 0..<maxPages {
            try Task.checkCancellation()
            let page = try await service.sync(since: cursor)
            onPage?()
            if page.keysetId != state.keysetId {
                state.warn("The vault's keys changed on the server. Forget this device and link it again.")
                trusted = false
                break
            }
            guard page.cursor >= 0, page.cursor <= maxSafeInteger else {
                state.warn("The server sent a sync position no real server reaches. Nothing in that answer was used.")
                trusted = false
                break
            }
            if page.items.count > maxRowsPerPage {
                state.warn("The server sent more items in one sync page than allowed. Nothing in that answer was used.")
                trusted = false
                break
            }
            if page.cursor < cursor {
                state.warn("The server's data went backwards (a restore or tampering). This device kept its newer copy.")
                trusted = false
                // Fetch everything again, once. The version marks still refuse every older copy, so
                // this is safe, and it frees a device a server once sent too high a position: kept,
                // that position would make every later answer look like a rollback, for good.
                if restarted { break }
                restarted = true
                cursor = 0
                continue
            }
            if page.hasMore, page.cursor == cursor {
                state.warn("The server kept saying there was more without moving on, so this sync stopped.")
                trusted = false
                break
            }
            var seenInPage: Set<String> = []
            for row in page.items {
                if !apply(
                    row, to: &state, keys: keys,
                    trustedMarks: &trustedMarks, tombstonedInSync: &tombstonedInSync, seenInPage: &seenInPage
                ) {
                    trusted = false
                }
            }
            cursor = page.cursor
            if !page.hasMore {
                complete = true
                break
            }
        }
        // A warning about a row must not be hidden by advancing past that row. Fetch it again on
        // the next attempt, so a later clean answer can actually renew the verified timestamp.
        state.cursor = trusted ? cursor : restarted ? 0 : initial.cursor
        state.lastSyncAt = Date()
        if trusted && complete { state.lastVerifiedSyncAt = state.lastSyncAt }
        else if !trusted { state.lastVerifiedSyncAt = nil }
        return SyncOutcome(state: state, complete: complete, trusted: trusted)
    }

    @discardableResult
    private static func apply(
        _ row: SyncRow, to state: inout VaultState, keys: VaultKeys?,
        trustedMarks: inout [String: Int], tombstonedInSync: inout [String: Int], seenInPage: inout Set<String>
    ) -> Bool {
        guard let collection = Collection(rawValue: row.collection), appleCollections.contains(collection),
              row.keysetId == state.keysetId, Encoding.isUUIDv4(row.id), row.rowVersion >= 1 else {
            return false
        }
        guard row.rowVersion <= maxSafeInteger else {
            state.warn("The server sent an item with a version no real server reaches. It was ignored.")
            return false
        }
        guard seenInPage.insert(row.id).inserted else {
            state.warn("The server sent the same item twice in one sync page. The duplicate was ignored.")
            return false
        }
        let mark = state.marks[row.id]
        if let mark, row.rowVersion < mark {
            state.warn("The server sent an older copy of an item than this device already had. It was ignored.")
            return false
        }
        if row.deletedAt != nil {
            if let previousTombstone = tombstonedInSync[row.id] {
                if row.rowVersion == previousTombstone {
                    state.rows[row.id] = nil
                    return true
                }
                state.warn("The server sent conflicting deletes for an item in the same sync. The extra delete was ignored.")
                return false
            }
            // A delete carries nothing to authenticate in v1. Compare against the pre-sync (or
            // authenticated in-sync) baseline so a server cannot step tombstones across rows or
            // pages within one sync to inflate version marks past the jump limit.
            let base = trustedMarks[row.id] ?? 0
            let unusualJump = row.rowVersion > base + tombstoneJumpLimit
            let applied: Int
            if unusualJump {
                state.warn("The server deleted an item at a version far beyond the one this device had. It was removed here, and newer copies of it will still be accepted.")
                applied = max(mark ?? 0, base + 1)
            } else {
                applied = row.rowVersion
            }
            state.marks[row.id] = applied
            tombstonedInSync[row.id] = applied
            state.rows[row.id] = nil
            return !unusualJump
        }
        guard let ciphertext = row.ciphertext else {
            state.warn("The server sent a live item without ciphertext. It was ignored.")
            return false
        }
        if let keys {
            let locator = ItemLocator(keysetId: state.keysetId, collection: collection, itemId: row.id, rowVersion: row.rowVersion)
            guard let key = try? keys.key(collection), Items.authenticates(ciphertext, locator: locator, collectionKey: key) else {
                state.warn("The server sent an item that doesn't decrypt with this vault's keys. It was ignored.")
                return false
            }
            trustedMarks[row.id] = row.rowVersion
        }
        state.marks[row.id] = row.rowVersion
        state.rows[row.id] = CachedRow(collection: collection, rowVersion: row.rowVersion, ciphertext: ciphertext)
        return true
    }

    public static func contents(state: VaultState, keys: VaultKeys) -> VaultContents {
        var contents = VaultContents()
        for (id, row) in state.rows {
            do {
                let payload = try Items.decrypt(
                    row.ciphertext,
                    locator: ItemLocator(keysetId: state.keysetId, collection: row.collection, itemId: id, rowVersion: row.rowVersion),
                    collectionKey: try keys.key(row.collection)
                )
                switch row.collection {
                case .logins:
                    contents.logins.append(try login(id: id, payload))
                case .passkeys:
                    contents.passkeys.append(try passkey(id: id, payload))
                default:
                    break
                }
            } catch {
                contents.unreadable.append(id)
            }
        }
        contents.logins.sort { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        contents.passkeys.sort { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        return contents
    }

    static func login(id: String, _ payload: JSONValue) throws -> LoginEntry {
        LoginEntry(
            id: id,
            title: payload["title"]?.stringValue ?? "",
            username: payload["username"]?.stringValue ?? "",
            password: payload["password"]?.stringValue ?? "",
            hosts: (payload["hosts"]?.arrayValue ?? []).compactMap { rule in
                guard let host = rule["host"]?.stringValue, let match = rule["match"]?.stringValue else { return nil }
                return HostRule(host: host, match: match)
            },
            totpSeed: payload["totpSeed"]?.stringValue,
            notes: payload["notes"]?.stringValue,
            favorite: payload["favorite"]?.boolValue ?? false,
            archived: payload["archived"]?.boolValue ?? false
        )
    }

    static func passkey(id: String, _ payload: JSONValue) throws -> PasskeyEntry {
        guard let algorithm = PasskeyAlgorithm(rawValue: payload["algorithm"]?.stringValue ?? "") else {
            throw RelockerError.invalidPayload("Unsupported passkey algorithm.")
        }
        return PasskeyEntry(
            id: id,
            title: payload["title"]?.stringValue ?? "",
            rpId: payload["rpId"]?.stringValue ?? "",
            credentialId: try Encoding.fromBase64URL(payload["credentialId"]?.stringValue ?? ""),
            userHandle: try Encoding.fromBase64URL(payload["userHandle"]?.stringValue ?? ""),
            userName: payload["userName"]?.stringValue ?? "",
            userDisplayName: payload["userDisplayName"]?.stringValue ?? "",
            algorithm: algorithm,
            privateKeyPkcs8: try Encoding.fromBase64URL(payload["privateKeyPkcs8"]?.stringValue ?? ""),
            favorite: payload["favorite"]?.boolValue ?? false,
            archived: payload["archived"]?.boolValue ?? false
        )
    }

    /// Encrypts and uploads a new item, then records it locally with its version mark.
    public static func create(service: RelockerService, state initial: VaultState, keys: VaultKeys, payload: JSONValue) async throws -> (VaultState, String) {
        guard let type = payload["type"]?.stringValue, let collection = Collection.forType(type), appleCollections.contains(collection) else {
            throw RelockerError.invalidPayload("The Apple apps create logins and passkeys only.")
        }
        var state = initial
        let id = Encoding.newUUID()
        let key = try keys.key(collection)
        let ciphertext = try Items.encrypt(
            payload,
            locator: ItemLocator(keysetId: state.keysetId, collection: collection, itemId: id, rowVersion: 1),
            collectionKey: key
        )
        let rowVersion = try await service.createItem(
            id: id,
            keysetId: state.keysetId,
            collection: collection,
            ciphertext: ciphertext,
            writeProof: Encoding.base64URL(try CollectionKeys.writeProof(key))
        )
        // The ciphertext is sealed for version 1; any other answer would leave it unreadable here.
        guard rowVersion == 1 else {
            throw Failure.unexpectedVersion
        }
        state.rows[id] = CachedRow(collection: collection, rowVersion: rowVersion, ciphertext: ciphertext)
        state.marks[id] = rowVersion
        return (state, id)
    }

    /// Changes an item this device holds: opens it, applies `change`, seals the result for the next
    /// version and uploads it. The server takes it only if the item is still at the version it was
    /// read at, so a change made elsewhere meanwhile is refused, never overwritten.
    public static func update(
        service: RelockerService, state initial: VaultState, keys: VaultKeys, id: String,
        change: (JSONValue) throws -> JSONValue
    ) async throws -> VaultState {
        guard let row = initial.rows[id], appleCollections.contains(row.collection), row.rowVersion < maxSafeInteger else {
            throw RelockerError.invalidParameters("This device doesn't have that item.")
        }
        let key = try keys.key(row.collection)
        var locator = ItemLocator(keysetId: initial.keysetId, collection: row.collection, itemId: id, rowVersion: row.rowVersion)
        let payload = try change(try Items.decrypt(row.ciphertext, locator: locator, collectionKey: key))
        locator.rowVersion += 1
        let ciphertext = try Items.encrypt(payload, locator: locator, collectionKey: key)
        let rowVersion = try await service.updateItem(
            id: id,
            keysetId: initial.keysetId,
            collection: row.collection,
            expectedRowVersion: row.rowVersion,
            ciphertext: ciphertext,
            writeProof: Encoding.base64URL(try CollectionKeys.writeProof(key))
        )
        // As for a new item: sealed for exactly this version.
        guard rowVersion == locator.rowVersion else {
            throw Failure.unexpectedVersion
        }
        var state = initial
        state.rows[id] = CachedRow(collection: row.collection, rowVersion: rowVersion, ciphertext: ciphertext)
        state.marks[id] = rowVersion
        return state
    }
}
