import AuthenticationServices
import Foundation
import RelockerApple
import SwiftUI
#if os(iOS)
import UIKit
import UniformTypeIdentifiers
#else
import AppKit
#endif

/// The app's state: linked or not, locked or not, and the decrypted vault
/// while unlocked. Decrypted items live only here, in memory.
@MainActor
public final class AppModel: ObservableObject {
    public enum Screen: Equatable {
        case notLinked, firstUnlock, locked, unlocked
    }

    @Published public private(set) var screen: Screen = .notLinked
    @Published public private(set) var vault: UnlockedVault?
    @Published public private(set) var linkProblem: LinkProblem?
    @Published public var busy = false
    /// The system's prompt to open the vault is up, or about to be. Until it's answered, the
    /// iPhone's locked screen keeps the privacy cover's look (`CoverFace`), so opening the app doesn't
    /// flash a page with an Unlock button that nobody has time to press. `unlock` always clears it.
    @Published public private(set) var unlocking = false
    @Published public var error: String?
    @Published public var notice: String?
    @Published public var copied: String?
    /// When `copied` was copied. The Mac's notice counts down from it to the clipboard's clearing.
    @Published public internal(set) var copiedAt: Date?
    /// A sync is under way.
    @Published public private(set) var syncing = false
    /// The last sync couldn't reach the server, so the vault shown is this device's copy.
    @Published public internal(set) var offline = false
    /// Whether the owner has turned Relocker on under AutoFill & Passwords; nil until asked.
    @Published public internal(set) var autoFillEnabled: Bool?
    /// The Mac's first-run checklist shows above the list until the owner dismisses it.
    @Published public internal(set) var showsChecklist = false
    /// A Secret Key that came with a scanned link code, offered on the first unlock screen. Memory
    /// only, and only until the first unlock has stored this device's keys, or for ten minutes: a
    /// timer clears it then, and it's checked again whenever it's about to be used.
    @Published public var scannedSecretKey: String? {
        didSet {
            guard scannedSecretKey != oldValue else { return }
            scannedSecretKeyDeadline = scannedSecretKey == nil ? nil : Date().addingTimeInterval(scannedSecretKeyLifetime)
            scannedSecretKeyExpiry?.cancel()
            scannedSecretKeyExpiry = nil
            guard scannedSecretKey != nil else { return }
            let lifetime = scannedSecretKeyLifetime
            scannedSecretKeyExpiry = Task { [weak self] in
                try? await Task.sleep(for: .seconds(lifetime))
                guard !Task.isCancelled else { return }
                self?.dropSpentSecretKey()
            }
        }
    }
    /// Long enough to type the master password, even after a look at another app. A variable only
    /// so the checks can shorten it.
    public var scannedSecretKeyLifetime: TimeInterval = 10 * 60
    private var scannedSecretKeyDeadline: Date?
    private var scannedSecretKeyExpiry: Task<Void, Never>?

    public let device: RelockerDevice
    /// Rows the app adds to Settings, each with the screen it opens (see `SettingsExtra`).
    public var settingsExtras: [SettingsExtra] = []
    /// The window linking presents over. The iPhone app sets it (see iOS/App); the Mac finds its key window itself.
    public static var presentationAnchor: (@MainActor () -> ASPresentationAnchor)?
    /// The app locks itself after this long without use.
    public static let idleLockInterval: TimeInterval = 15 * 60
    private var lastActivity = Date()
    private var idleTimer: Timer?
    /// Bumped by every lock. Unlocking and syncing apply their result only if no
    /// lock came in while they were waiting, so a lock is never undone.
    private var lockGeneration = 0
    /// Whether the locked screen may raise Face ID by itself: at launch and on
    /// coming back to the app, never right after Lock or the idle timer.
    private var autoUnlockAllowed = true

    #if os(macOS)
    /// What the Mac posts, to every app, when its screen locks.
    public nonisolated static let screenLocked = Notification.Name("com.apple.screenIsLocked")
    private var screenLockWatch: NotificationWatch?
    private var sleepWatch: NotificationWatch?
    private var sessionResignWatch: NotificationWatch?
    #endif

    /// `screenLocks` is where the Mac's screen-lock notification arrives (the distributed center
    /// unless given; the checks give their own). The iPhone app locks on going to the background
    /// instead, and ignores it.
    public init(device: RelockerDevice = RelockerDevice(), screenLocks: NotificationCenter? = nil) {
        self.device = device
        showsChecklist = !device.checklistDismissed
        refresh()
        device.addWipeObserver { [weak self] in
            Task { @MainActor in
                guard let self else { return }
                self.lock()
            }
        }
        idleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.vault != nil, Date().timeIntervalSince(self.lastActivity) > Self.idleLockInterval else { return }
                self.lock()
            }
        }
        #if os(macOS)
        // Watched here, for as long as the app runs, not by a window: a Mac app stays open with
        // every window closed, and its vault must still lock with the screen, sleep or user switch.
        screenLockWatch = NotificationWatch(screenLocks ?? DistributedNotificationCenter.default(), Self.screenLocked) { [weak self] in
            Task { @MainActor in self?.lock() }
        }
        let workspaceCenter = NSWorkspace.shared.notificationCenter
        sleepWatch = NotificationWatch(workspaceCenter, NSWorkspace.willSleepNotification) { [weak self] in
            Task { @MainActor in self?.lock() }
        }
        sessionResignWatch = NotificationWatch(workspaceCenter, NSWorkspace.sessionDidResignActiveNotification) { [weak self] in
            Task { @MainActor in self?.lock() }
        }
        #endif
    }

    public var contents: VaultContents { vault?.contents ?? VaultContents() }
    public var origin: String { device.configuration.origin.host ?? device.configuration.origin.absoluteString }
    /// Relocker on the web, where items are added and edited.
    public var webURL: URL { device.configuration.origin }

    public func touch() {
        lastActivity = Date()
    }

    public func refresh() {
        if let message = device.takeNotice() {
            notice = message
        }
        linkProblem = device.linkProblem
        if vault != nil {
            screen = .unlocked
        } else if !device.isLinked {
            screen = .notLinked
            // Forgetting or a revocation cleared the dismissal, so linking again starts with the checklist.
            showsChecklist = !device.checklistDismissed
        } else if !device.hasKeys {
            screen = .firstUnlock
        } else {
            screen = .locked
        }
    }

    private func run(_ work: () async throws -> Void) async {
        busy = true
        error = nil
        defer {
            busy = false
            refresh()
        }
        do {
            try await work()
        } catch is DeviceForgotten {
            // The owner forgot this device meanwhile: the work was dropped on purpose.
        } catch {
            self.error = error.localizedDescription
        }
    }

    public func link() async {
        await run {
            #if os(iOS)
            let label = "iPhone"
            #else
            let label = Host.current().localizedName.map { "Mac (\($0))" } ?? "Mac"
            #endif
            try await device.link(label: label, anchor: Self.presentationAnchor)
        }
    }

    /// Checks a scanned QR code; nil when it's a link code for this app's server, else why not.
    public func checkLinkCode(_ text: String) -> String? {
        do {
            _ = try LinkCode.parse(text, origin: device.configuration.origin)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// Drops a scanned Secret Key that has done its job (this device has its keys) or waited too long.
    private func dropSpentSecretKey() {
        guard scannedSecretKey != nil else { return }
        if device.hasKeys || (scannedSecretKeyDeadline.map { Date() >= $0 } ?? true) {
            scannedSecretKey = nil
        }
    }

    /// Links with a code scanned from the web app's Devices page: no sign-in on this device.
    public func link(scanned text: String) async {
        // The camera can report one code twice; the second exchange would fail on a code already used.
        guard !busy else { return }
        await run {
            let linkCode = try LinkCode.parse(text, origin: device.configuration.origin)
            try await device.link(with: linkCode)
            scannedSecretKey = linkCode.secretKey
        }
    }

    /// The first unlock, with the scanned Secret Key if there is one, else the one typed.
    public func firstUnlock(masterPassword: String, typedSecretKey: String) async {
        let generation = lockGeneration
        let hadScannedKey = scannedSecretKey != nil
        dropSpentSecretKey()
        if hadScannedKey, scannedSecretKey == nil {
            error = "The scanned Secret Key was cleared after \(Int(scannedSecretKeyLifetime / 60)) minutes. Scan it again, or type it."
            return
        }
        let secretKey = scannedSecretKey ?? typedSecretKey
        await run {
            let opened = try await device.firstUnlock(masterPassword: masterPassword, secretKeyText: secretKey)
            // The keys are in the Keychain now, so the Secret Key has done its job even if a lock came in.
            scannedSecretKey = nil
            guard generation == lockGeneration else { return }
            vault = opened
            touch()
        }
    }

    /// One system prompt; meanwhile the device asks the server whether it's still linked, and a
    /// removed device wipes itself instead of opening (RelockerDevice.unlock).
    public func unlock() async {
        let generation = lockGeneration
        unlocking = true
        await run {
            let opened = try await device.unlock()
            guard generation == lockGeneration else { return }
            vault = opened
            touch()
        }
        unlocking = false
        if vault != nil {
            await sync()
        }
    }

    /// The system prompt, unasked, once: at launch, or on coming back after the app locked in the background.
    /// `unlocking` is set before this returns, so the next frame drawn already knows. Nil when there
    /// is nothing to offer.
    @discardableResult
    public func offerUnlock() -> Task<Void, Never>? {
        guard autoUnlockAllowed, screen == .locked, !busy, !unlocking else { return nil }
        autoUnlockAllowed = false
        unlocking = true
        return Task { await unlock() }
    }

    /// The app is in front again: offer to unlock if it locked in the background, otherwise pick up
    /// changes, or, while locked, ask whether this device is still linked. Call it before the privacy
    /// cover is lifted: what the cover gives way to is decided by the time this returns.
    @discardableResult
    public func cameToFront() -> Task<Void, Never> {
        dropSpentSecretKey()
        return offerUnlock() ?? Task { await checkIn() }
    }

    /// Picks up changes while unlocked. While locked, asks the server whether this device is still
    /// linked, so a device revoked on the web wipes itself before anyone can unlock it. Even when
    /// unlinked, cleans up any mismatched-origin or legacy link left in the Keychain or cache.
    public func checkIn() async {
        if vault != nil {
            await sync()
        } else if screen == .locked {
            _ = await device.checkLink()
            refresh()
        } else {
            await device.cleanUpOriginMismatch()
            refresh()
        }
    }

    /// Puts the first-run checklist away for good, or until this device is forgotten.
    public func dismissChecklist() {
        device.checklistDismissed = true
        showsChecklist = false
        touch()
    }

    /// Asks the system whether Relocker is on under AutoFill & Passwords. Nothing is shown.
    public func checkAutoFill() async {
        autoFillEnabled = await device.autoFillEnabled()
    }

    /// Picks up changes. Failing to reach the server isn't an error worth a banner: the copy still works.
    public func sync() async {
        guard let current = vault else { return }
        let generation = lockGeneration
        syncing = true
        defer { syncing = false }
        do {
            let updated = try await device.sync(current)
            if generation == lockGeneration {
                vault = updated
                offline = false
            }
        } catch APIError.offline {
            // Offline: keep working from the cached copy.
            if generation == lockGeneration { offline = true }
        } catch {
            self.error = error.localizedDescription
            if !device.isLinked {
                vault = nil
            }
        }
        refresh()
    }

    /// Locks now. `offerUnlockOnReturn` is for locking on the way to the background:
    /// coming back then raises the system prompt by itself, as opening the app does.
    /// A lock on the way to the background keeps a copied password, which is on its way to another
    /// app; every other lock clears it, if it's still the clipboard's.
    public func lock(offerUnlockOnReturn: Bool = false) {
        lockGeneration &+= 1
        autoUnlockAllowed = offerUnlockOnReturn
        vault = nil
        copied = nil
        copiedAt = nil
        offline = false
        if !offerUnlockOnReturn { Clipboard.clearIfOurs() }
        dropSpentSecretKey()
        refresh()
    }

    /// Wins over anything under way: a sync or first unlock still waiting on the server writes
    /// nothing after this (RelockerDevice.forget).
    public func forget() async {
        lockGeneration &+= 1
        vault = nil
        copied = nil
        copiedAt = nil
        offline = false
        scannedSecretKey = nil
        Clipboard.clearIfOurs()
        await device.forget()
        error = nil
        refresh()
    }

    /// How long the copy notice stays: on the Mac, until the clipboard clears and a moment
    /// after, to say so; on iPhone, a moment, since iOS lets the copy expire by itself.
    #if os(macOS)
    public static let copyNoticeLifetime = Clipboard.lifetime + 3
    #else
    public static let copyNoticeLifetime: TimeInterval = 2
    #endif

    public func copy(_ value: String, label: String, itemId: String, event: String) {
        guard vault != nil, device.isLinked else { return }
        Clipboard.copy(value)
        let when = Date()
        copied = label
        copiedAt = when
        touch()
        Task { await device.record(event, itemId: itemId) }
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(Self.copyNoticeLifetime))
            // A later copy has a notice of its own.
            guard let self, self.copiedAt == when else { return }
            self.copied = nil
            self.copiedAt = nil
        }
    }
}

/// An observer that stops observing when it goes, with the model that holds it.
final class NotificationWatch {
    private let center: NotificationCenter
    private let token: NSObjectProtocol

    init(_ center: NotificationCenter, _ name: Notification.Name, _ action: @escaping @Sendable () -> Void) {
        self.center = center
        token = center.addObserver(forName: name, object: nil, queue: nil) { _ in action() }
    }

    deinit {
        center.removeObserver(token)
    }
}

/// Copies a secret so it doesn't outlive its use. It stays on this device (no Universal Clipboard)
/// and goes after a minute: on iPhone it expires; on the Mac it's marked concealed and cleared.
/// A lock (and quitting, on the Mac) clears it sooner, if the clipboard still holds it.
public enum Clipboard {
    public static let lifetime: TimeInterval = 60

    #if os(iOS)
    /// The clipboard's change count just after this app's last copy.
    private static var ours: Int?

    public static func copy(_ value: String) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(lifetime)]
        )
        ours = UIPasteboard.general.changeCount
    }

    /// Clears the clipboard only if it still holds what this app put there.
    public static func clearIfOurs() {
        guard let ours, UIPasteboard.general.changeCount == ours else { return }
        UIPasteboard.general.items = []
        self.ours = nil
    }
    #else
    /// The pasteboard and its change count just after this app's last copy.
    private static var ours: (board: NSPasteboard.Name, change: Int)?

    public static func copy(_ value: String, to board: NSPasteboard = .general) {
        // This Mac only. Without it, Universal Clipboard offers the password to the owner's other devices.
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(value, forType: .string)
        board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let change = board.changeCount
        ours = (board.name, change)
        DispatchQueue.main.asyncAfter(deadline: .now() + lifetime) {
            if board.changeCount == change { board.clearContents() }
        }
    }

    /// Clears the pasteboard only if it still holds what this app put there.
    public static func clearIfOurs(_ board: NSPasteboard = .general) {
        guard let ours, ours.board == board.name, board.changeCount == ours.change else { return }
        board.clearContents()
        self.ours = nil
    }
    #endif
}
