import Foundation
import RelockerCore

/// Everything the Authenticator keeps, sealed as one file.
public struct AuthenticatorState: Codable, Equatable, Sendable {
    public var version = 1
    public var accounts: [OTPAccount] = []
    /// The `RLAB-` backup key, kept only inside this sealed state. Exports need it confirmed.
    public var backupKey: String?
    public var backupKeyConfirmed = false
    public var lastBackup: Date?
    /// Set by every change to the accounts, cleared by a backup.
    public var changedSinceBackup = false
    /// Every group's name, in the order they show.
    public internal(set) var groups = AuthenticatorState.startingGroups
    /// The group the list shows, or nil for every account.
    public internal(set) var selectedGroup: String?

    public init() {}

    /// A store saved before there were groups has none listed. It must still open: one that doesn't
    /// decode is reported as unreadable.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        version = try values.decode(Int.self, forKey: .version)
        accounts = try values.decode([OTPAccount].self, forKey: .accounts)
        backupKey = try values.decodeIfPresent(String.self, forKey: .backupKey)
        backupKeyConfirmed = try values.decode(Bool.self, forKey: .backupKeyConfirmed)
        lastBackup = try values.decodeIfPresent(Date.self, forKey: .lastBackup)
        changedSinceBackup = try values.decode(Bool.self, forKey: .changedSinceBackup)
        groups = try values.decodeIfPresent([String].self, forKey: .groups) ?? Self.startingGroups
        selectedGroup = try values.decodeIfPresent(String.self, forKey: .selectedGroup)
    }

    public mutating func add(_ account: OTPAccount) throws {
        try account.validate()
        if let existing = accounts.first(where: { $0.makesSameCodes(as: account) }) {
            let place = existing.group.map { ", in \($0)" } ?? ""
            throw AuthenticatorError.invalidSetup("That account is already here, as \(existing.title)\(place).")
        }
        accounts.append(account)
        changedSinceBackup = true
    }

    /// Changes an account's names and group. The seed and code settings can't be edited: add the account again instead.
    public mutating func edit(_ id: UUID, issuer: String, name: String, group: String?) throws {
        guard group.map(groups.contains) ?? true else {
            throw AuthenticatorError.invalidSetup("That group isn't here any more.")
        }
        guard let index = accounts.firstIndex(where: { $0.id == id }) else { return }
        var account = accounts[index]
        account.issuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        account.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        account.group = group
        try account.validate()
        accounts[index] = account
        changedSinceBackup = true
    }

    public mutating func delete(_ id: UUID) {
        accounts.removeAll { $0.id == id }
        changedSinceBackup = true
    }

    /// Adds a backup's accounts and the groups they're in, skipping any that already make the same codes.
    @discardableResult
    public mutating func restore(_ incoming: [OTPAccount]) -> (added: Int, skipped: Int) {
        struct CodeKey: Hashable {
            let seed: Bytes
            let algorithm: OTPAlgorithm
            let digits: Int
            let period: Int
        }
        var seen = Set(accounts.map { CodeKey(seed: $0.seed, algorithm: $0.algorithm, digits: $0.digits, period: $0.period) })
        var added = 0
        var skipped = 0
        for var account in incoming {
            let key = CodeKey(seed: account.seed, algorithm: account.algorithm, digits: account.digits, period: account.period)
            if !seen.insert(key).inserted {
                skipped += 1
                continue
            }
            account.id = UUID()
            account.group = groupForRestored(account.group)
            accounts.append(account)
            added += 1
        }
        if added > 0 { changedSinceBackup = true }
        return (added, skipped)
    }

    public var sortedAccounts: [OTPAccount] {
        accounts.sorted {
            let left = ($0.title.localizedLowercase, $0.subtitle.localizedLowercase)
            let right = ($1.title.localizedLowercase, $1.subtitle.localizedLowercase)
            return left < right
        }
    }
}

/// The sealed state file: `RLAUTHL1` then AES-256-GCM `nonce || ciphertext || tag`. Its key is a
/// separate random key the app keeps in the Keychain behind Face ID or the passcode.
public struct LocalStore: Sendable {
    static let magic = Encoding.utf8("RLAUTHL1")
    static let aad = Encoding.utf8("relocker/authenticator-local/v1")

    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    /// Application Support/Relocker Authenticator/accounts.sealed, created on first use. The folder keeps
    /// the app's first name, so accounts saved before it became Relocker OTP are still found.
    public static func standard() throws -> LocalStore {
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let folder = base.appendingPathComponent("Relocker Authenticator", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return LocalStore(url: folder.appendingPathComponent("accounts.sealed"))
    }

    public var exists: Bool { FileManager.default.fileExists(atPath: url.path) }

    /// No file means no accounts yet. A file that's there but couldn't be read is an error, never
    /// "no accounts": the next save would write an empty list over every account in it. It's a
    /// different error from a file that was read but doesn't open, which this key can never open.
    public func load(key: Bytes) throws -> AuthenticatorState {
        guard exists else { return AuthenticatorState() }
        guard let data = try? Data(contentsOf: url) else { throw AuthenticatorError.storeNotRead }
        let bytes = Bytes(data)
        guard bytes.count > Self.magic.count, Array(bytes.prefix(Self.magic.count)) == Self.magic,
              let plaintext = try? Primitives.aesGCMOpen(key: key, sealed: Array(bytes.dropFirst(Self.magic.count)), aad: Self.aad),
              let state = try? JSONDecoder.authenticator.decode(AuthenticatorState.self, from: Data(plaintext)),
              state.version == 1 else {
            throw AuthenticatorError.unreadableStore
        }
        return state
    }

    public func save(_ state: AuthenticatorState, key: Bytes) throws {
        let plaintext = try JSONEncoder.authenticator.encode(state)
        let sealed = try Primitives.aesGCMSeal(key: key, plaintext: Bytes(plaintext), aad: Self.aad)
        #if os(iOS)
        try Data(Self.magic + sealed).write(to: url, options: [.atomic, .completeFileProtection])
        #else
        try Data(Self.magic + sealed).write(to: url, options: [.atomic])
        #endif
        // A new iPhone gets the accounts from an encrypted backup, never from an iCloud or Mac backup.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var excluded = url
        try excluded.setResourceValues(values)
    }

    /// Moves an unreadable file aside (never deletes it) so the app can start empty.
    public func setAside(now: Date = Date()) throws {
        guard exists else { return }
        let stamp = ISO8601DateFormatter().string(from: now).replacingOccurrences(of: ":", with: "-")
        let target = url.deletingLastPathComponent().appendingPathComponent("accounts-unreadable-\(stamp).sealed")
        try FileManager.default.moveItem(at: url, to: target)
    }
}

extension JSONEncoder {
    static var authenticator: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}

extension JSONDecoder {
    static var authenticator: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}
