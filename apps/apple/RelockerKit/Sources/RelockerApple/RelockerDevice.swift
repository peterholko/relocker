import AuthenticationServices
import Foundation
import LocalAuthentication
import Security

/// An unlocked vault: the keys, the cached ciphertext and what it decrypts to.
public struct UnlockedVault: Sendable {
    public var keys: VaultKeys
    public var state: VaultState
    public var contents: VaultContents

    init(keys: VaultKeys, state: VaultState) {
        self.keys = keys
        self.state = state
        contents = VaultEngine.contents(state: state, keys: keys)
    }
}

public enum AutoFillRefresh: Sendable {
    /// The online copy is current through a complete, checked sync.
    case fresh(UnlockedVault)
    /// The server could not answer; the owner must explicitly approve the recent cached copy.
    case offline(UnlockedVault)
}

public enum AutoFillRefreshProblem: Error, LocalizedError {
    case untrusted
    case cacheTooOld

    public var errorDescription: String? {
        switch self {
        case .untrusted:
            return "Relocker couldn't verify every current login and site rule. Open the app and sync before using AutoFill."
        case .cacheTooOld:
            return "Relocker hasn't verified this device's copy in the last seven days. Reconnect and sync before using AutoFill."
        }
    }
}

extension VaultKeys: @unchecked Sendable {}
extension VaultState: @unchecked Sendable {}
extension VaultContents: @unchecked Sendable {}

/// What the app and its extension leave each other outside the Keychain: why the link stopped
/// working, and a one-time notice. UserDefaults in the App Group; the checks use memory.
public protocol DeviceNotes: AnyObject {
    func string(forKey defaultName: String) -> String?
    func set(_ value: Any?, forKey defaultName: String)
    func removeObject(forKey defaultName: String)
}

extension UserDefaults: DeviceNotes {}

/// Everything the app and the AutoFill extension do with the server, the
/// Keychain and the cache. Neither the master password nor the Secret Key is
/// kept: they open the collection keys once, which the Keychain then guards
/// behind Face ID, Touch ID, the passcode or an Apple Watch.
// The Keychain, UserDefaults and the identity store are thread-safe; `writing` orders the rest.
public final class RelockerDevice: @unchecked Sendable {
    public let configuration: RelockerConfiguration
    let keychain: any DeviceKeychain
    let cache: CacheStore
    private let notes: any DeviceNotes
    private let transport: any HTTPTransport
    private let identities: any CredentialIdentityList
    /// Held while a write checks that the link it started under still stands and makes the write,
    /// while a new link is installed, and while forgetting or a revocation wipes that link: so a
    /// late response for an old link never erases a newer link, and work that was under way when
    /// the owner forgot the device writes nothing after it.
    private let writing = NSLock()
    /// Bumped whenever a link is installed or wiped, so an older wipe never clears a newer link's AutoFill list.
    private var linkGeneration: UInt64 = 0
    /// Called after this device deleted what it held: forgotten here, or removed in the web app.
    /// It is for whatever else an app keeps for the owner and should delete along with it. The
    /// vault uses it for nothing. Set it once, at launch, before anything else runs. It says only
    /// what this process did: the AutoFill extension may have wiped the device while the app wasn't
    /// running, so what must not outlive a link checks `linkName` as well.
    public var onWipe: (@Sendable () -> Void)?
    private var wipeObservers: [@Sendable () -> Void] = []

    /// Adds a listener notified after any local wipe (for example, so an open app drops its in-memory vault).
    public func addWipeObserver(_ observer: @escaping @Sendable () -> Void) {
        writing.withLock { wipeObservers.append(observer) }
    }

    /// Waits this long at most, on unlocking, for the server to say whether this device is still
    /// linked. With no answer by then it opens from its copy, as it would offline.
    public static let linkCheckLimit: Duration = .seconds(5)
    public static let autoFillRefreshLimit: Duration = .seconds(5)
    public static let autoFillOfflineMaxAge: TimeInterval = 7 * 24 * 60 * 60

    public convenience init(configuration: RelockerConfiguration = .fromBundle()) {
        let keychain = KeychainStore(accessGroup: configuration.keychainGroup)
        self.init(
            configuration: configuration,
            keychain: keychain,
            cache: .standard(appGroup: configuration.appGroup, anchor: KeychainCacheAnchor(keychain: keychain)),
            notes: configuration.appGroup.flatMap(UserDefaults.init(suiteName:)) ?? .standard,
            transport: URLSessionTransport(),
            identities: SystemCredentialIdentities()
        )
    }

    /// Every store and the network given: the checks run a device against fakes.
    public init(
        configuration: RelockerConfiguration,
        keychain: any DeviceKeychain,
        cache: CacheStore,
        notes: any DeviceNotes,
        transport: any HTTPTransport,
        identities: any CredentialIdentityList
    ) {
        self.configuration = configuration
        self.keychain = keychain
        self.cache = cache
        self.notes = notes
        self.transport = transport
        self.identities = identities
    }

    // MARK: State

    private static let incompleteNotice =
        "This device is no longer linked, but some of its copy couldn't be deleted. Relocker doesn't use what is left, and tries again each time it opens. If this message comes back, restart the device and open Relocker once more."
    private static let originMismatchNotice =
        "This device was linked to another server or an older version without a saved server address, so its local copy was cleared. Link it again to use this vault."

    public var isLinked: Bool {
        installedLink().map { $0.matches(origin: configuration.canonicalOrigin) } ?? false
    }

    /// The name of the link this device holds, or nil when it holds none: never linked, forgotten,
    /// or removed, by the app or by its AutoFill extension. Throws when the Keychain can't say,
    /// which isn't "none". Whatever else an app keeps for the owner can record the name it was made
    /// under, and is out of date as soon as this gives another. That holds across processes and
    /// restarts, which `onWipe` doesn't.
    public func linkName() throws -> String? {
        try writing.withLock {
            guard !wipeIncomplete, let device = try keychain.readDevice(), !isRemoved(device),
                  device.matches(origin: configuration.canonicalOrigin) else { return nil }
            return device.linkName
        }
    }

    // MARK: Wiping

    private static let wipeNote = "relocker.wipe"
    private enum WipeScope: String {
        /// A revocation: the pins stay.
        case secrets
        /// Forgotten: nothing stays.
        case everything
    }

    /// Whether a wipe began and some of what it covers may still be here. The app and its AutoFill
    /// extension both see it, and neither uses what is left: it counts as not linked. Every way in
    /// tries to finish it first, and linking again waits until it has.
    public var wipeIncomplete: Bool { notes.string(forKey: Self.wipeNote) != nil }

    /// Names a link the server removed while the Keychain couldn't say whether it's still the one
    /// here: an answer that arrives as the iPhone locks. The link counts as gone from then on, and
    /// it's wiped as soon as it can be read (`settleRemoval`). Any other link is left alone.
    private static let removalNote = "relocker.removed"
    private static let removedNotice = "This device was removed from your vault, so its copy was deleted. Link it again to keep using it."

    private func isRemoved(_ device: DeviceRecord) -> Bool { notes.string(forKey: Self.removalNote) == device.linkName }

    /// The stored link, unless a wipe of it is still under way or due.
    private func installedLink() -> DeviceRecord? {
        guard !wipeIncomplete, let device = keychain.loadDevice(), !isRemoved(device) else { return nil }
        return device
    }

    /// Carries out a removal that couldn't be when it was learned of, or drops the note when the
    /// link it names is no longer the one here. A Keychain that still can't say changes nothing.
    private func settleRemoval() async {
        guard let name = notes.string(forKey: Self.removalNote) else { return }
        let due: DeviceRecord? = writing.withLock {
            do {
                if let stored = try keychain.readDevice(), stored.linkName == name { return stored }
                notes.removeObject(forKey: Self.removalNote)
            } catch {}
            return nil
        }
        if let due { await wipe(keepingPins: true, notice: Self.removedNotice, matching: due) }
    }

    /// Deletes what the noted wipe covers, and drops the note only once all of it is gone. Called
    /// with `writing` held. The note is written first, so a wipe cut short by a crash is finished
    /// by whichever process opens next.
    private func finishWipe() throws {
        guard let note = notes.string(forKey: Self.wipeNote) else { return }
        // A note that doesn't read is taken to mean everything.
        let scope = WipeScope(rawValue: note) ?? .everything
        let attempts: [() throws -> Void] = scope == .secrets
            ? [keychain.deleteSecrets, cache.deleteCopy] : [keychain.deleteAll, cache.delete]
        var failure: Error?
        for attempt in attempts {
            do { try attempt() } catch { failure = failure ?? error }
        }
        if let failure { throw failure }
        // The Keychain's own answer, not the deletion's.
        guard try keychain.readDevice() == nil, !keychain.hasKeys() else { throw DeviceWipeIncomplete() }
        notes.removeObject(forKey: Self.wipeNote)
    }
    public var hasKeys: Bool { isLinked && keychain.hasKeys() }

    public var linkProblem: LinkProblem? {
        notes.string(forKey: "relocker.linkProblem").flatMap(LinkProblem.init(rawValue:))
    }

    private func setLinkProblem(_ problem: LinkProblem?) {
        notes.set(problem?.rawValue, forKey: "relocker.linkProblem")
    }

    private func setLinkProblem(_ problem: LinkProblem?, ifMatching link: DeviceRecord?) {
        writing.withLock {
            if let link, keychain.loadDevice() != link { return }
            setLinkProblem(problem)
        }
    }

    /// A one-time message for the next screen, such as "this device was removed".
    /// Whether the owner has dismissed the Mac's first-run checklist. Kept beside the notice, in
    /// the App Group's defaults. Wiping the device clears it, so a new link shows it again.
    public var checklistDismissed: Bool {
        get { notes.string(forKey: "relocker.checklistDismissed") != nil }
        set { notes.set(newValue ? "dismissed" : nil, forKey: "relocker.checklistDismissed") }
    }

    public func takeNotice() -> String? {
        defer { notes.removeObject(forKey: "relocker.notice") }
        return notes.string(forKey: "relocker.notice")
    }

    /// Clears a stored link (and its cached vault) if it belongs to another origin or is a legacy
    /// record with no issuing origin, before any bearer token can be sent or cached keys opened.
    private func enforceOriginScope() async -> (device: DeviceRecord?, clearedMismatch: Bool) {
        await settleRemoval()
        if wipeIncomplete, writing.withLock({ (try? finishWipe()) != nil }) { await identities.removeAll() }
        guard let device = installedLink() else { return (nil, false) }
        guard device.matches(origin: configuration.canonicalOrigin) else {
            let cleared = await wipe(keepingPins: false, notice: Self.originMismatchNotice, matching: device)
            return (nil, cleared)
        }
        return (device, false)
    }

    /// Cleans up a legacy or mismatched-origin device link even when the UI already treats it as unlinked.
    @discardableResult
    public func cleanUpOriginMismatch() async -> Bool {
        await enforceOriginScope().clearedMismatch
    }

    private func authenticatedAPI() throws -> (api: RelockerAPI, link: DeviceRecord) {
        guard let device = installedLink(), device.matches(origin: configuration.canonicalOrigin) else {
            throw APIError.server(status: 401, code: "NOT_LINKED", message: "This device isn't linked to Relocker.")
        }
        return (RelockerAPI(origin: configuration.origin, token: device.token, transport: transport), device)
    }

    /// The error a removed device answers with, whichever call found out.
    public static let removed = APIError.server(status: 401, code: "DEVICE_REVOKED", message: "This device was removed from your vault.")

    /// Classifies a server error for the specific link that sent the request: a revocation wipes
    /// only if that link is still installed; a lapsed link is remembered only for that link.
    @discardableResult
    private func handle(_ error: Error, for link: DeviceRecord?) async -> (error: Error, applied: Bool) {
        guard case let APIError.server(status, code, _) = error, status == 401 else { return (error, false) }
        if code == "DEVICE_REVOKED" {
            let wiped = await wipe(
                keepingPins: true,
                notice: Self.removedNotice,
                matching: link
            )
            return (error, wiped)
        } else if code == "TOKEN_EXPIRED" || code == "TOKEN_UNKNOWN" {
            let problem: LinkProblem = code == "TOKEN_EXPIRED" ? .expired : .unknown
            let updated: Bool = writing.withLock {
                if let link, keychain.loadDevice() != link { return false }
                setLinkProblem(problem)
                return true
            }
            return (error, updated)
        }
        return (error, false)
    }

    // MARK: Linking

    @MainActor
    public func link(label: String, anchor: (@MainActor () -> ASPresentationAnchor)? = nil) async throws {
        let (url, pending) = Linking.begin(origin: configuration.origin, client: configuration.client, label: label)
        let callback = try await WebAuthorization(anchor: anchor).authorize(url: url, callback: URL(string: pending.redirectURI)!)
        let code = try Linking.code(from: callback, pending: pending)
        let token = try await RelockerAPI(origin: configuration.origin, token: nil, transport: transport)
            .exchangeCode(client: configuration.client, code: code, redirectURI: pending.redirectURI, verifier: pending.verifier)
        try await saveDevice(token)
    }

    /// Links with a code the web app showed as a QR code: no sign-in on this device. The code was
    /// approved in advance by a fresh web session, and works once.
    public func link(with linkCode: LinkCode) async throws {
        let token = try await RelockerAPI(origin: configuration.origin, token: nil, transport: transport).exchangeCode(
            client: configuration.client,
            code: linkCode.code,
            redirectURI: Linking.redirectURI(origin: configuration.origin, client: configuration.client),
            verifier: linkCode.verifier
        )
        try await saveDevice(token)
    }

    private func saveDevice(_ token: TokenResponse) async throws {
        let record = DeviceRecord(
            token: token.access_token,
            deviceId: token.device_id,
            expiresAt: Date().addingTimeInterval(TimeInterval(token.expires_in)),
            origin: configuration.canonicalOrigin,
            linkId: Encoding.newUUID()
        )
        await settleRemoval()
        let clearedEarlier: Bool = try writing.withLock {
            // What an earlier link left behind must be gone before a new one takes its place. A
            // removal can still be due when the Keychain won't say which link is here: whichever it
            // is, the new one replaces it.
            var cleared = false
            if notes.string(forKey: Self.removalNote) != nil {
                if !wipeIncomplete { notes.set(WipeScope.secrets.rawValue, forKey: Self.wipeNote) }
                notes.removeObject(forKey: Self.removalNote)
                cleared = true
            }
            do { try finishWipe() } catch { throw DeviceWipeIncomplete() }
            if let existing = keychain.loadDevice(), !existing.matches(origin: configuration.canonicalOrigin) {
                try keychain.deleteAll()
                try cache.delete()
                notes.removeObject(forKey: "relocker.checklistDismissed")
                cleared = true
            } else if let pins = try? keychain.loadPins(), pins.origin != configuration.canonicalOrigin {
                try keychain.deleteAll()
                try cache.delete()
                cleared = true
            }
            try keychain.saveDevice(record)
            setLinkProblem(nil)
            linkGeneration &+= 1
            return cleared
        }
        if clearedEarlier {
            await identities.removeAll()
        }
    }

    /// What the server said about this device's link.
    public enum LinkStatus: Equatable, Sendable {
        case linked
        /// Revoked on the web: this device has wiped itself.
        case removed
        /// Expired or unknown: the copy keeps working until the owner links again.
        case lapsed
        /// No answer: offline, outside the vault's network, or slower than the limit.
        case unknown
    }

    /// Asks the server whether this device is still linked, with no prompt: one authenticated call
    /// with no side effects. A revocation wipes the device, as it does at a sync. This is how the
    /// locked app and the AutoFill extension, which never sync, learn of one. Offline, the copy keeps
    /// working, as the design allows: going offline first is the one way round this.
    public func checkLink(within limit: Duration = RelockerDevice.linkCheckLimit) async -> LinkStatus {
        await Self.first(within: limit, otherwise: .unknown) { await self.askServer() }
    }

    private func askServer() async -> LinkStatus {
        let scope = await enforceOriginScope()
        if scope.clearedMismatch { return .removed }
        guard let (api, link) = try? authenticatedAPI() else { return .unknown }
        do {
            _ = try await api.session()
            return .linked
        } catch {
            let outcome = await handle(error, for: link)
            switch (outcome.error as? APIError)?.code {
            case "DEVICE_REVOKED": return outcome.applied ? .removed : .unknown
            case "TOKEN_EXPIRED", "TOKEN_UNKNOWN": return outcome.applied ? .lapsed : .unknown
            default: return .unknown
            }
        }
    }

    /// `work`'s answer, or `fallback` once `limit` has passed, whichever comes first. The work isn't
    /// cancelled at the limit, so what it does (wiping a revoked device) still happens.
    static func first<T: Sendable>(within limit: Duration, otherwise fallback: T, _ work: @escaping @Sendable () async -> T) async -> T {
        await withCheckedContinuation { continuation in
            let answer = FirstAnswer(continuation)
            Task { answer.give(await work()) }
            Task {
                try? await Task.sleep(for: limit)
                answer.give(fallback)
            }
        }
    }

    // MARK: Unlocking

    /// The first unlock after linking: the master password and Secret Key open the keys once. If
    /// this device was removed from the same vault before, it carries on from the pins that outlived
    /// the wipe, so the server can't use the revocation to replay older copies to it.
    public func firstUnlock(masterPassword: String, secretKeyText: String) async throws -> UnlockedVault {
        let secretKey = try PrintableKeyFormat.secretKey.parse(secretKeyText)
        _ = await enforceOriginScope()
        let (api, link) = try authenticatedAPI()
        do {
            let (keys, rawFresh) = try await VaultEngine.firstUnlock(service: api, masterPassword: masterPassword, secretKey: secretKey)
            var fresh = rawFresh
            fresh.origin = configuration.canonicalOrigin
            let (initial, cursorSeen) = try resume(fresh)
            var state = try await VaultEngine.sync(service: api, state: initial, keys: keys)
            state.origin = configuration.canonicalOrigin
            if state.cursor < cursorSeen {
                state.warn("The server's data went backwards (a restore or tampering) since this device last synced.")
                state.lastVerifiedSyncAt = nil
            }
            try write(under: link) {
                try keychain.saveKeys(keys)
                try saveCopy(state, keys: keys)
            }
            let vault = UnlockedVault(keys: keys, state: state)
            try await publish(vault.contents, under: link)
            return vault
        } catch {
            throw await handle(error, for: link).error
        }
    }

    /// The pins this device kept, applied to a fresh state if they're for the same server, vault and keys.
    private func resume(_ fresh: VaultState) throws -> (VaultState, Int) {
        // A Keychain read failure is not an absent record: starting with empty marks would let
        // a server replay an item that this device had already changed or deleted.
        let pins = try keychain.loadPins()
        var scoped = fresh
        scoped.origin = configuration.canonicalOrigin
        // Another vault's or another server's record doesn't apply; the first save replaces it.
        return pins.flatMap { $0.resume(scoped) } ?? (scoped, 0)
    }

    /// Daily unlock: one system prompt opens the keys, then the cached copy. While the prompt is up,
    /// it asks the server whether this device is still linked (`checkingLink`); a removed device
    /// wipes itself and doesn't open. No answer is no reason to refuse: the copy works offline.
    public func unlock(reason: String = "Unlock your Relocker vault", checkingLink: Bool = true) async throws -> UnlockedVault {
        let scope = await enforceOriginScope()
        guard scope.device != nil else {
            throw APIError.server(status: 401, code: "NOT_LINKED", message: "This device isn't linked to Relocker.")
        }
        let link: Task<LinkStatus, Never>? = checkingLink ? Task { await self.checkLink() } : nil
        let keys: VaultKeys
        do {
            guard let loaded = try await keychain.loadKeys(reason: reason) else {
                throw KeychainError.status(errSecItemNotFound)
            }
            keys = loaded
        } catch {
            // Keys gone in the middle of the prompt: the revocation deleted them. Say so.
            if case KeychainError.status(errSecItemNotFound) = error, await link?.value == .removed {
                throw Self.removed
            }
            throw error
        }
        if await link?.value == .removed {
            throw Self.removed
        }
        var state: VaultState
        do {
            if let cached = try cache.load(keys: keys) {
                if cached.origin != configuration.canonicalOrigin {
                    throw RelockerError.invalidPayload("This device's cached copy belongs to another server.")
                }
                // If a save advanced the Keychain pins but failed before its generation was
                // recorded, an older sealed file can still match the anchor. The pins settle it.
                if let pins = try keychain.loadPins(), pins.origin == configuration.canonicalOrigin,
                   pins.keysetId == cached.keysetId, !VaultPins(cached).covers(pins) {
                    throw CacheStore.Problem.rolledBack
                }
                state = cached
            } else {
                state = try resume(VaultState(keys: keys)).0
            }
        } catch let problem as CacheStore.Problem {
            // The copy is unusable, but its version marks survive in the Keychain. Starting with
            // empty marks would let an older server snapshot restore a deleted or changed item.
            state = try resume(VaultState(keys: keys)).0
            state.warnings.append(problem.localizedDescription)
        } catch {
            // A copy that won't open is never trusted; preserve the trusted marks while rebuilding.
            state = try resume(VaultState(keys: keys)).0
            state.warnings.append("This device's copy couldn't be opened, so it's being fetched again.")
        }
        return UnlockedVault(keys: keys, state: state)
    }

    // MARK: Sync and writes

    public func sync(_ vault: UnlockedVault) async throws -> UnlockedVault {
        _ = await enforceOriginScope()
        let (api, link) = try authenticatedAPI()
        do {
            var state = try await VaultEngine.sync(service: api, state: vault.state, keys: vault.keys)
            state.origin = configuration.canonicalOrigin
            if let pins = try keychain.loadPins(), pins.origin == configuration.canonicalOrigin,
               pins.keysetId == state.keysetId, state.cursor < pins.cursor {
                state.warn("The server's data went backwards (a restore or tampering) since this device last synced.")
                state.lastVerifiedSyncAt = nil
            }
            try write(under: link) {
                try saveCopy(state, keys: vault.keys)
            }
            setLinkProblem(nil, ifMatching: link)
            let synced = UnlockedVault(keys: vault.keys, state: state)
            try await publish(synced.contents, under: link)
            return synced
        } catch VaultEngine.Failure.keysetReplaced {
            setLinkProblem(.replaced, ifMatching: link)
            throw VaultEngine.Failure.keysetReplaced
        } catch {
            throw await handle(error, for: link).error
        }
    }

    /// AutoFill must not release a password from a stale host rule while the server can answer.
    /// A partial, malformed or inconsistent answer is a refusal, not an offline result. Only a
    /// transport outage, timeout, server failure or lapsed link offers an explicit cached choice.
    public func refreshForAutoFill(
        _ vault: UnlockedVault, within limit: Duration = RelockerDevice.autoFillRefreshLimit,
        maxPages: Int = 50
    ) async throws -> AutoFillRefresh {
        _ = await enforceOriginScope()
        let (api, link) = try authenticatedAPI()
        let progress = RefreshProgress()
        let attempt = Task { () -> RefreshAttempt in
            do {
                let result = try await VaultEngine.syncWithOutcome(
                    service: api, state: vault.state, keys: vault.keys, maxPages: maxPages,
                    onPage: { progress.markPage() }
                )
                return .result(result)
            } catch {
                return .failure(error)
            }
        }
        let answer: RefreshAttempt? = await Self.first(within: limit, otherwise: nil) {
            await attempt.value
        }
        guard let answer else {
            // Do not cancel an already-dispatched request: if the server answers DEVICE_REVOKED
            // just after the timeout, the device must still wipe itself (as checkLink does).
            Task {
                if case let .failure(error) = await attempt.value,
                   case let APIError.server(status, code, _) = error,
                   status == 401, code == "DEVICE_REVOKED" {
                    _ = await self.handle(error, for: link)
                }
            }
            if progress.closeAndSawPage() {
                try quarantineAutoFill(vault, under: link)
                throw AutoFillRefreshProblem.untrusted
            }
            return try offlineAutoFill(vault, under: link)
        }
        let sawPage = progress.closeAndSawPage()
        switch answer {
        case let .failure(error):
            // A revocation on any page (including page 2+) must wipe this device immediately rather
            // than exiting early as a partial-sync error.
            if case let APIError.server(status, code, _) = error, status == 401, code == "DEVICE_REVOKED" {
                throw await handle(error, for: link).error
            }
            if sawPage {
                _ = await handle(error, for: link)
                try quarantineAutoFill(vault, under: link)
                throw AutoFillRefreshProblem.untrusted
            }
            if Self.offlineAutoFillAllowed(after: error) {
                _ = await handle(error, for: link)
                return try offlineAutoFill(vault, under: link)
            }
            if case VaultEngine.Failure.keysetReplaced = error {
                setLinkProblem(.replaced, ifMatching: link)
                try quarantineAutoFill(vault, under: link)
            }
            throw await handle(error, for: link).error
        case let .result(result):
            guard result.completeAndTrusted else {
                try quarantineAutoFill(vault, under: link)
                throw AutoFillRefreshProblem.untrusted
            }
            var refreshedState = result.state
            refreshedState.origin = configuration.canonicalOrigin
            let pins = try keychain.loadPins()
            let previousCursor = (pins?.origin == configuration.canonicalOrigin && pins?.keysetId == refreshedState.keysetId) ? (pins?.cursor ?? 0) : 0
            guard refreshedState.cursor >= previousCursor else {
                try quarantineAutoFill(vault, under: link)
                throw AutoFillRefreshProblem.untrusted
            }
            try write(under: link) { try saveCopy(refreshedState, keys: vault.keys) }
            let refreshed = UnlockedVault(keys: vault.keys, state: refreshedState)
            try await publish(refreshed.contents, under: link)
            return .fresh(refreshed)
        }
    }

    private enum RefreshAttempt: @unchecked Sendable {
        case result(VaultEngine.SyncOutcome)
        case failure(Error)
    }

    private final class RefreshProgress: @unchecked Sendable {
        private let lock = NSLock()
        private var sawPage = false
        private var closed = false

        func markPage() {
            lock.withLock { if !closed { sawPage = true } }
        }

        func closeAndSawPage() -> Bool {
            lock.withLock {
                closed = true
                return sawPage
            }
        }
    }

    private static func offlineAutoFillAllowed(after error: Error) -> Bool {
        if case APIError.offline = error { return true }
        if case let APIError.server(status, code, _) = error {
            return status >= 500 || (status == 401 && (code == "TOKEN_EXPIRED" || code == "TOKEN_UNKNOWN"))
        }
        return false
    }

    private func offlineAutoFill(_ vault: UnlockedVault, under link: DeviceRecord?) throws -> AutoFillRefresh {
        guard let link, installedLink() == link, keychain.hasKeys() else { throw DeviceForgotten() }
        let age = vault.state.lastVerifiedSyncAt.map { Date().timeIntervalSince($0) }
        guard let age, age >= 0, age <= Self.autoFillOfflineMaxAge else {
            throw AutoFillRefreshProblem.cacheTooOld
        }
        return .offline(vault)
    }

    private func quarantineAutoFill(_ vault: UnlockedVault, under link: DeviceRecord?) throws {
        var state = vault.state
        state.lastVerifiedSyncAt = nil
        try write(under: link) { try saveCopy(state, keys: vault.keys) }
    }

    /// Saves a passkey the AutoFill extension just created. It must reach the
    /// server: a passkey kept only here would be lost with the device.
    public func savePasskey(_ passkey: Passkeys.NewPasskey, in vault: UnlockedVault) async throws -> UnlockedVault {
        try await saving(in: vault) { api in
            try await VaultEngine.create(service: api, state: vault.state, keys: vault.keys, payload: passkey.payload).0
        }
    }

    /// Saves a password iOS offered as a new login, or as the password of the login `id`. Like a
    /// passkey it must reach the server, and if it can't the owner is told that it wasn't saved.
    public func saveLogin(_ offer: PasswordOffer, username: String, updating id: String? = nil, in vault: UnlockedVault) async throws -> UnlockedVault {
        try await saving(in: vault) { api in
            guard let id else {
                return try await VaultEngine.create(service: api, state: vault.state, keys: vault.keys, payload: offer.payload(username: username)).0
            }
            // Only a login for the same site and username. The version check on the server makes
            // this hold for what is written too: the login can't have changed since.
            guard offer.updatable(in: vault.contents).contains(where: { $0.id == id }) else {
                throw RelockerError.invalidParameters("That login isn't for this site.")
            }
            return try await VaultEngine.update(service: api, state: vault.state, keys: vault.keys, id: id) { login in
                offer.updating(login, username: username)
            }
        }
    }

    /// Sends one item, then keeps the state that follows as this device's copy.
    private func saving(in vault: UnlockedVault, _ send: (RelockerAPI) async throws -> VaultState) async throws -> UnlockedVault {
        _ = await enforceOriginScope()
        let (api, link) = try authenticatedAPI()
        do {
            var state = try await send(api)
            state.origin = configuration.canonicalOrigin
            try write(under: link) {
                try saveCopy(state, keys: vault.keys)
            }
            let saved = UnlockedVault(keys: vault.keys, state: state)
            try await publish(saved.contents, under: link)
            return saved
        } catch {
            throw await handle(error, for: link).error
        }
    }

    /// Reports a fill or copy for the activity log: the event and item ID only. Best effort, but a
    /// revocation it learns of still wipes the device.
    public func record(_ event: String, itemId: String) async {
        _ = await enforceOriginScope()
        guard let (api, link) = try? authenticatedAPI() else { return }
        do {
            try await api.audit(event: event, itemId: itemId)
        } catch {
            _ = await handle(error, for: link)
        }
    }

    /// One call to the server as this device, for an optional part of an app that nothing here knows
    /// about. It needs no unlocked vault. What the server says of the link counts as it does
    /// anywhere else: a removal wipes this device. `link` is the link (`linkName`) the caller's
    /// business belongs to. Under any other, nothing is sent.
    public func call(_ method: String, _ path: String, json: Data? = nil, under link: String, timeout: TimeInterval = 8) async throws -> Data {
        _ = await enforceOriginScope()
        let (api, device) = try authenticatedAPI()
        guard device.linkName == link else {
            throw APIError.server(status: 401, code: "NOT_LINKED", message: "This device was linked again.")
        }
        do {
            return try await api.send(method, path, json: json, timeout: timeout)
        } catch {
            throw await handle(error, for: device).error
        }
    }

    private func saveCopy(_ state: VaultState, keys: VaultKeys) throws {
        var scoped = state
        scoped.origin = configuration.canonicalOrigin
        // CacheStore holds a file lock through this check, the Keychain update, and the cache
        // write. The app and AutoFill extension can otherwise race, with the older one restoring
        // stale rows or an older set of pins after the newer one finishes.
        try cache.save(scoped, keys: keys) {
            var pins = VaultPins(scoped)
            if let previous = try self.keychain.loadPins(), previous.origin == pins.origin, previous.keysetId == pins.keysetId {
                guard pins.covers(previous) else { throw DeviceStaleState() }
                pins = pins.keepingCursorFloor(previous)
            }
            try self.keychain.savePins(pins)
        }
    }

    /// Writes only while the link the work started under still stands. Forget deletes the link while
    /// holding the same lock, so a write either lands before it (and is deleted by it) or not at all.
    /// The link is in the Keychain, so a forget in the other process (app or extension) counts too.
    private func write(under link: DeviceRecord?, _ body: () throws -> Void) throws {
        try writing.withLock {
            guard let link, installedLink() == link else { throw DeviceForgotten() }
            try body()
        }
    }

    /// Writes the AutoFill list, then takes it back if a forget came in meanwhile: that forget's
    /// clearing may have reached the system before this list did. Never clears a newer link's list.
    private func publish(_ contents: VaultContents, under link: DeviceRecord?) async throws {
        let startGeneration: UInt64? = writing.withLock {
            guard let link, installedLink() == link else { return nil }
            return linkGeneration
        }
        guard let startGeneration else { throw DeviceForgotten() }
        await identities.replace(with: contents)
        let outcome: (stillCurrent: Bool, removeGeneration: UInt64?) = writing.withLock {
            if installedLink() == link, linkGeneration == startGeneration {
                return (true, nil)
            }
            // Only removeAll if no newer link has been installed since this wipe/forget.
            return (false, installedLink() == nil ? linkGeneration : nil)
        }
        guard outcome.stillCurrent else {
            if let removeGeneration = outcome.removeGeneration,
               writing.withLock({ installedLink() == nil && linkGeneration == removeGeneration }) {
                await identities.removeAll()
            }
            throw DeviceForgotten()
        }
    }

    /// Whether the owner has turned this app on under AutoFill & Passwords.
    public func autoFillEnabled() async -> Bool {
        await identities.isEnabled()
    }

    /// Deletes everything this device holds. The device stays listed on the web until revoked there.
    public func forget(notice: String? = nil) async {
        await wipe(keepingPins: false, notice: notice)
    }

    /// A revocation keeps the pins, the cache generation and the cache salt, none of them secret,
    /// and deletes the keys, the link and the copy. Forget deletes everything. When `expectedLink`
    /// is provided, the wipe applies only if that exact link is still installed, so a late response
    /// for an old link never erases a newer link.
    ///
    /// What is to go is noted before any of it does, where the app and its extension both see it.
    /// From then on this device isn't linked, even if the Keychain or the disk refuses a deletion:
    /// the note stays, the owner is told, and each later opening tries again (`finishWipe`).
    ///
    /// When the Keychain can't say which link is installed, a revocation is noted instead of carried
    /// out or dropped (`removalNote`): that link isn't used again, and goes once it can be read. True
    /// when the wipe was made or noted.
    @discardableResult
    private func wipe(keepingPins: Bool, notice: String?, matching expectedLink: DeviceRecord? = nil) async -> Bool {
        var noted = false
        let generation: UInt64? = writing.withLock {
            if let expectedLink {
                do {
                    guard try keychain.readDevice() == expectedLink else { return nil }
                } catch {
                    if keepingPins {
                        notes.set(expectedLink.linkName, forKey: Self.removalNote)
                        noted = true
                    }
                    return nil
                }
            }
            // Forgetting covers more than a revocation that is still unfinished, never the reverse.
            let earlier = notes.string(forKey: Self.wipeNote).flatMap(WipeScope.init(rawValue:))
            let scope = keepingPins && earlier != .everything ? WipeScope.secrets : .everything
            notes.set(scope.rawValue, forKey: Self.wipeNote)
            notes.removeObject(forKey: Self.removalNote)
            var told = notice
            do { try finishWipe() } catch { told = Self.incompleteNotice }
            setLinkProblem(nil)
            notes.removeObject(forKey: "relocker.checklistDismissed")
            if let told { notes.set(told, forKey: "relocker.notice") }
            linkGeneration &+= 1
            return linkGeneration
        }
        guard let generation else { return noted }
        let observers = writing.withLock { wipeObservers }
        if writing.withLock({ linkGeneration == generation }) {
            await identities.removeAll()
        }
        onWipe?()
        for observer in observers {
            observer()
        }
        return true
    }
}

/// A write skipped because this device was forgotten, or removed, while the work was under way.
public struct DeviceForgotten: Error, LocalizedError {
    public var errorDescription: String? {
        "This device was forgotten while that was under way, so nothing from it was kept."
    }
}

/// Linking again has to wait: some of what the last link left couldn't be deleted.
public struct DeviceWipeIncomplete: Error, LocalizedError {
    public var errorDescription: String? {
        "Some of this device's earlier copy couldn't be deleted yet, so it can't be linked again. Restart the device, open Relocker, and try again."
    }
}

/// Another Relocker process saved newer item versions while this operation was in flight.
public struct DeviceStaleState: Error, LocalizedError {
    public var errorDescription: String? {
        "This device received newer changes while that was under way. Sync and try again."
    }
}

/// Hands over one answer, the first given; later ones are dropped.
private final class FirstAnswer<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?

    init(_ continuation: CheckedContinuation<T, Never>) {
        self.continuation = continuation
    }

    func give(_ value: T) {
        let waiting: CheckedContinuation<T, Never>? = lock.withLock {
            defer { continuation = nil }
            return continuation
        }
        waiting?.resume(returning: value)
    }
}
