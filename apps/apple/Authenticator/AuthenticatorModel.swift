import AuthenticatorCore
import Foundation
import RelockerCore
import SwiftUI

/// The app's one source of truth. Accounts are in memory only while unlocked; every change is
/// sealed to disk before it shows.
@MainActor
final class AuthenticatorModel: ObservableObject {
    enum Phase: Equatable {
        case locked
        case unlocked
        /// The file exists but its key is gone (the passcode was turned off) or it won't open.
        case unreadable
    }

    @Published private(set) var phase: Phase = .locked
    @Published private(set) var state = AuthenticatorState()
    @Published private(set) var busy = false
    /// An unlock is on its way or waiting for Face ID. The locked screen keeps the privacy cover's
    /// look meanwhile, so opening the app doesn't flash its Unlock button first.
    @Published private(set) var unlocking = false
    /// A prompt that asks the owner again is up (`confirmOwner`).
    @Published private(set) var confirming = false
    @Published var error: String?
    /// A short confirmation, such as "Copied", shown at the bottom for a moment.
    @Published private(set) var notice: String?
    private var store: LocalStore?
    private let keychain = LocalKeychain()
    private var key: Bytes?
    /// Bumped by every lock, so an unlock that finishes after a lock doesn't open the app.
    private var lockGeneration = 0
    /// Face ID is offered by itself at launch and on return from the background, never after
    /// a manual lock or a cancelled prompt.
    private var autoUnlockAllowed = true
    private var noticeTask: Task<Void, Never>?
    static let idleLockInterval: TimeInterval = 5 * 60
    private var lastActivity = Date()
    private var idleTimer: Timer?

    init() {
        do {
            store = try LocalStore.standard()
        } catch {
            self.error = "The app's storage isn't available: \(error.localizedDescription)"
        }
        idleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.phase == .unlocked,
                      Date().timeIntervalSince(self.lastActivity) > Self.idleLockInterval else { return }
                self.lock()
            }
        }
    }

    func touch() {
        lastActivity = Date()
    }

    // MARK: Locking

    /// Asks for Face ID without a tap, if that's due. `unlocking` is set before this returns, so
    /// called before the privacy cover lifts, the next frame drawn already knows.
    func offerUnlock() {
        guard autoUnlockAllowed, phase == .locked, !busy, !unlocking else { return }
        unlocking = true
        Task { await unlock() }
    }

    func unlock() async {
        // One already under way clears the mark when it ends.
        guard !busy else { return }
        busy = true
        unlocking = true
        defer {
            busy = false
            unlocking = false
        }
        guard phase == .locked, let store else { return }
        error = nil
        let generation = lockGeneration
        do {
            let stored = try await keychain.loadKey(reason: "Show your sign-in codes.")
            guard generation == lockGeneration else { return }
            if let key = stored {
                self.key = key
                state = try store.load(key: key)
                phase = .unlocked
                touch()
            } else if store.exists {
                phase = .unreadable
            } else {
                key = try keychain.createKey()
                state = AuthenticatorState()
                phase = .unlocked
                touch()
            }
        } catch AuthenticatorError.unreadableStore {
            phase = .unreadable
        } catch {
            // Still locked, with nothing decrypted kept: this includes a file that couldn't be read just now.
            if var oldKey = key { Encoding.wipe(&oldKey) }
            key = nil
            state = AuthenticatorState()
            autoUnlockAllowed = false
            self.error = error.localizedDescription
        }
    }

    /// Clears everything decrypted from memory. A manual lock also clears a copied code.
    func lock(offerUnlockOnReturn: Bool = false) {
        lockGeneration += 1
        if !offerUnlockOnReturn { Clipboard.clearIfOurs() }
        if var oldKey = key { Encoding.wipe(&oldKey) }
        key = nil
        state = AuthenticatorState()
        phase = .locked
        autoUnlockAllowed = offerUnlockOnReturn
    }

    /// Keeps the unreadable file (renamed, never deleted) and starts empty.
    func startOver() async {
        guard !busy, phase == .unreadable, let store else { return }
        busy = true
        error = nil
        defer { busy = false }
        let generation = lockGeneration
        do {
            // Authenticate and resolve the Keychain key before moving the unreadable store aside:
            // cancelling Face ID or locking mid-prompt leaves the original store intact.
            var newKey = key
            if newKey == nil { newKey = try await keychain.loadKey(reason: "Start over with no accounts.") }
            // A lock that came in while the prompt was up wins, as it does for unlocking.
            guard generation == lockGeneration else { return }
            let resolvedKey = try newKey ?? keychain.createKey()
            try store.setAside()
            key = resolvedKey
            state = AuthenticatorState()
            try store.save(state, key: resolvedKey)
            phase = .unlocked
            touch()
        } catch {
            self.error = error.localizedDescription
        }
    }

    // MARK: Accounts

    private func commit(_ change: (inout AuthenticatorState) throws -> Void) throws {
        guard phase == .unlocked, let key, let store else {
            throw AuthenticatorError.invalidSetup("Unlock the app first.")
        }
        var next = state
        try change(&next)
        try store.save(next, key: key)
        state = next
    }

    /// Saves a new account in the group on screen, and returns it as saved.
    func add(_ account: OTPAccount) throws -> OTPAccount {
        var account = account
        account.group = state.selectedGroup
        try commit { try $0.add(account) }
        show("Added \(account.title)")
        return account
    }

    func edit(_ account: OTPAccount, issuer: String, name: String, group: String?) throws {
        try commit { try $0.edit(account.id, issuer: issuer, name: name, group: group) }
    }

    func delete(_ account: OTPAccount) {
        do {
            try commit { $0.delete(account.id) }
            show("Deleted \(account.title)")
        } catch {
            self.error = error.localizedDescription
        }
    }

    func copyCode(_ account: OTPAccount) {
        Clipboard.copy(account.code(at: Date()))
        show("Copied. It clears in \(Int(Clipboard.lifetime)) seconds.")
    }

    // MARK: Groups

    func select(group: String?) {
        do {
            try commit { $0.select(group) }
        } catch {
            self.error = error.localizedDescription
        }
    }

    func move(_ account: OTPAccount, to group: String?) {
        do {
            try edit(account, issuer: account.issuer, name: account.name, group: group)
            show(group.map { "Moved \(account.title) to \($0)" } ?? "\(account.title) is in no group")
        } catch {
            self.error = error.localizedDescription
        }
    }

    func saveGroup(_ existing: String?, name: String, members: Set<UUID>) throws {
        try commit { try $0.saveGroup(existing, name: name, members: members) }
    }

    func deleteGroup(_ name: String) {
        do {
            try commit { $0.deleteGroup(name) }
        } catch {
            self.error = error.localizedDescription
        }
    }

    // MARK: Backups

    var backupKey: BackupKey? { state.backupKey.flatMap { try? BackupKey(text: $0) } }
    var canExport: Bool { backupKey != nil && state.backupKeyConfirmed && !state.accounts.isEmpty }

    /// Makes the first key. Exports wait until it's typed back from where it was written down.
    func createBackupKey() throws {
        guard state.backupKey == nil else {
            throw AuthenticatorError.invalidBackup("There's a backup key already. Replace it instead.")
        }
        try makeBackupKey()
    }

    /// Makes a new key in place of the one there is, after Face ID: an iPhone picked up unlocked
    /// isn't enough to put in a key its owner doesn't have. False when that was cancelled.
    func replaceBackupKey() async throws -> Bool {
        guard await confirmOwner(reason: "Replace your backup key.") else { return false }
        try makeBackupKey()
        return true
    }

    private func makeBackupKey() throws {
        try commit {
            $0.backupKey = BackupKey.generate().text
            $0.backupKeyConfirmed = false
        }
    }

    func confirmBackupKey(_ typed: String) throws {
        let entered = try BackupKey(text: typed)
        guard let backupKey, entered == backupKey else {
            throw AuthenticatorError.invalidBackup("That isn't the backup key shown. Check each group of five.")
        }
        try commit { $0.backupKeyConfirmed = true }
    }

    /// Encodes every account into one or more validated, restorable backups, each within
    /// `BackupArchive.maxAccounts` and `BackupArchive.maxBytes`. Asks for Face ID first: the file
    /// is every account there is. Nil when that was cancelled.
    func exportBackupParts() async throws -> [Data]? {
        guard backupKey != nil, state.backupKeyConfirmed else {
            throw AuthenticatorError.invalidBackup("Confirm your backup key first.")
        }
        guard await confirmOwner(reason: "Export every account.") else { return nil }
        // Read after the prompt: the app may have locked, and opened again, while it was up.
        guard let backupKey, state.backupKeyConfirmed else {
            throw AuthenticatorError.invalidBackup("Confirm your backup key first.")
        }
        let parts = try BackupArchive.sealParts(state.accounts, key: backupKey)
        for part in parts {
            _ = try BackupArchive.header(part)
        }
        return parts
    }

    func markBackedUp() {
        do {
            try commit {
                $0.lastBackup = Date()
                $0.changedSinceBackup = false
            }
            show("Backup saved")
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// The key that opens a backup made with this app's own key, if it is one.
    func ownKey(for header: BackupArchive.Header) -> BackupKey? {
        guard let backupKey, state.backupKeyConfirmed, backupKey.id == header.keyId else { return nil }
        return backupKey
    }

    /// Adds a backup's missing accounts. On a new iPhone, the backup's key becomes this app's key,
    /// so the key already written down keeps working.
    func restore(_ accounts: [OTPAccount], key: BackupKey) throws -> (added: Int, skipped: Int) {
        var result = (added: 0, skipped: 0)
        try commit {
            result = $0.restore(accounts)
            if $0.backupKey == nil {
                $0.backupKey = key.text
                $0.backupKeyConfirmed = true
            }
        }
        return result
    }

    /// Asks for Face ID or the passcode again: for showing or replacing the backup key, and for an
    /// export. One prompt at a time, and a lock while it's up wins.
    func confirmOwner(reason: String) async -> Bool {
        guard !confirming else { return false }
        confirming = true
        defer { confirming = false }
        let generation = lockGeneration
        do {
            _ = try await LocalAuth.authenticate(reason: reason)
            return phase == .unlocked && generation == lockGeneration
        } catch {
            return false
        }
    }

    // MARK: Notices

    func show(_ message: String) {
        noticeTask?.cancel()
        notice = message
        noticeTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.5))
            guard !Task.isCancelled else { return }
            self?.notice = nil
        }
    }
}
