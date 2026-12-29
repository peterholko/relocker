import AuthenticationServices
import RelockerLeasesUI
import RelockerUI
import SwiftUI
import UIKit

@main
struct RelockerApp: App {
    @UIApplicationDelegateAdaptor(RelockerAppDelegate.self) private var appDelegate
    @StateObject private var model: AppModel
    @StateObject private var approvals: LeaseApprovalsModel
    @Environment(\.scenePhase) private var phase
    @State private var captured = false
    @State private var shield = PrivacyShield()
    @State private var requests = LeaseRequestWindow()
    /// Face ID is up for a request from the Mac, or was until a moment ago: iOS takes up to a second
    /// more to count the app as in front. What is being approved stays in view meanwhile. The
    /// request has a window of its own, which hides the vault.
    @State private var approvalPrompt = false

    init() {
        let model = AppModel(), device = model.device
        _model = StateObject(wrappedValue: model)
        _approvals = StateObject(wrappedValue: LeaseApprovalSetup.model(
            currentLink: { try device.linkName() },
            relay: { method, path, json, link in try await device.call(method, path, json: json, under: link) }))
        // Linking presents over the key window; only the app (not its AutoFill extension) can reach it.
        AppModel.presentationAnchor = {
            UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap(\.windows)
                .first(where: \.isKeyWindow) ?? ASPresentationAnchor()
        }
    }

    var body: some Scene {
        WindowGroup {
            RootView(model: model)
                // Covers the app in the app switcher, under system prompts and while the screen is
                // recorded or mirrored. The shield's window does the same above sheets, which this
                // overlay sits behind. Locking in the background also drops the items from memory.
                .overlay {
                    // An open vault is also hidden while linking again, which holds the shield back: the
                    // sign-in sheet is drawn above this, and the app switcher would show the list.
                    if covers(phase, captured: captured) || (phase != .active && model.vault != nil) {
                        PrivacyCover(captured: captured)
                    }
                }
                .onAppear {
                    cover(phase)
                    addLeaseApprovals()
                }
                // A request from the Mac shows over everything else, whether or not the vault is
                // unlocked, but not while the vault's own prompt is up or on its way.
                .onChange(of: approvals.arrival != nil) { showRequest(phase) }
                .onChange(of: model.unlocking) { showRequest(phase) }
                .onChange(of: approvals.isSigningArrival) { _, signing in
                    if signing || phase == .active { approvalPrompt = signing }
                    cover(phase)
                }
                .onChange(of: phase) { _, newPhase in
                    if newPhase == .background {
                        model.lock(offerUnlockOnReturn: true)
                        // Drops an approval that was still waiting for Face ID too.
                        approvals.close()
                    }
                    if newPhase == .active {
                        // First what the AutoFill extension may have wiped meanwhile, then what
                        // asking the server turns up.
                        approvals.cameToFront()
                        // Before the cover lifts, so the locked screen's button doesn't show under it.
                        let opening = model.cameToFront()
                        Task {
                            await opening.value
                            approvals.settle()
                        }
                    }
                    if newPhase == .background || (newPhase == .active && !approvals.isSigningArrival) { approvalPrompt = false }
                    cover(newPhase)
                    showRequest(newPhase)
                }
                .onChange(of: model.busy) { cover(phase) }
                // Posted as the app leaves the foreground or resigns active, so the cover is up
                // before iOS takes its snapshot, whenever SwiftUI next reports the phase.
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
                    let capturedNow = PrivacyShield.screenCaptured
                    captured = capturedNow
                    if capturedNow || !(model.busy || approvalPrompt) {
                        shield.set(covering: true, captured: capturedNow)
                    }
                }
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
                    shield.set(covering: true, captured: captured)
                }
                .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
                    cover(phase)
                }
        }
    }

    /// Always in the background or while the screen is captured/mirrored (even while busy).
    /// Otherwise, while the app isn't in front, except while it's busy: a sign-in sheet or the
    /// Face ID prompt for unlocking may take the app out of the active state, and the cover
    /// would hide the sheet itself.
    private func covers(_ phase: ScenePhase, captured: Bool) -> Bool {
        phase == .background || captured || (phase != .active && !(model.busy || approvalPrompt))
    }

    private func showRequest(_ phase: ScenePhase) {
        requests.update(approvals, allowed: phase == .active && !model.unlocking)
    }

    /// Approving leases for Relocker's optional Mac service. It is added from here and nowhere
    /// else: without this function, the import above and the package product in project.yml, the
    /// app has no trace of it. The AutoFill extension never links it.
    private func addLeaseApprovals() {
        guard model.settingsExtras.isEmpty else { return }
        let approvals = approvals
        model.settingsExtras = [
            SettingsExtra(
                id: "lease-approvals", title: "Approve Leases for a Mac", systemImage: "checkmark.shield",
                footer: "Optional, for Relocker's Mac service. Approve or renew an agent lease from this iPhone while you're away from the Mac."
            ) { AnyView(ApprovalsView(model: approvals)) }
        ]
        // Forgetting this device, or its removal in the web app, deletes the approval key too. This
        // covers a wipe this process does, at once. One the AutoFill extension did is found by
        // `settle`, here and whenever the app comes to the front.
        model.device.onWipe = { Task { @MainActor in approvals.forget() } }
        approvals.settle()
    }

    private func cover(_ phase: ScenePhase) {
        let capturedNow = PrivacyShield.screenCaptured
        captured = capturedNow
        shield.set(covering: covers(phase, captured: capturedNow), captured: capturedNow)
    }
}

private enum LeaseApprovalSetup {
    /// The approval key is kept in the app's own Keychain group. The group the app shares with its
    /// AutoFill extension would be the default, and the extension has no business reaching the key.
    /// A build that doesn't name its own group offers no approvals.
    @MainActor static func model(currentLink: @escaping () throws -> String?, relay: @escaping LeaseApprovalsModel.RelayCall) -> LeaseApprovalsModel {
        let named = Bundle.main.object(forInfoDictionaryKey: "RelockerPrivateKeychainGroup") as? String
        let group = named.flatMap { $0.isEmpty || $0.hasPrefix("$(") ? nil : $0 }
        return LeaseApprovalsModel(
            keychainGroup: group,
            unavailable: group == nil ? "This build doesn't name the app's own Keychain group, so it can't keep an approval key apart from AutoFill." : nil,
            currentLink: currentLink, relay: relay, stayAwake: LeaseBackgroundTime.begin)
    }
}
