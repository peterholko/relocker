import SwiftUI
import UIKit

@main
struct RelockerAuthenticatorApp: App {
    @UIApplicationDelegateAdaptor(AuthenticatorAppDelegate.self) private var appDelegate
    @StateObject private var model = AuthenticatorModel()
    @Environment(\.scenePhase) private var phase
    @State private var captured = false
    @State private var shield = PrivacyShield()

    var body: some Scene {
        WindowGroup {
            RootView(model: model)
                // Covers the codes in the app switcher, under the Face ID prompt and while the screen
                // is recorded or mirrored. Locking in the background also drops them from memory.
                // The shield's window does the same above sheets, which this overlay sits behind.
                .overlay {
                    if phase != .active || captured {
                        PrivacyCover(captured: captured)
                    }
                }
                .onAppear { cover(phase) }
                .onChange(of: phase) { _, newPhase in
                    if newPhase == .background { model.lock(offerUnlockOnReturn: true) }
                    // Before the cover lifts, so the locked screen's button doesn't show under it.
                    if newPhase == .active { model.offerUnlock() }
                    cover(newPhase)
                }
                .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
                    cover(phase)
                }
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
                    shield.set(covering: true, captured: Self.screenCaptured)
                }
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
                    model.lock(offerUnlockOnReturn: true)
                    shield.set(covering: true, captured: Self.screenCaptured)
                }
                .tint(Color("AccentColor"))
        }
    }

    /// Brings both covers in line with whether the app is in front and whether the screen is being captured.
    private func cover(_ phase: ScenePhase) {
        let capturedNow = Self.screenCaptured
        captured = capturedNow
        shield.set(covering: phase != .active || capturedNow, captured: capturedNow)
    }

    private static var screenCaptured: Bool {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .contains { $0.screen.isCaptured }
    }
}

/// Refuses other companies' keyboards throughout the app. iOS keeps them off secure fields only,
/// and a site's setup key and the backup key are typed in plain ones; a keyboard with Full Access
/// would see them, though nothing else here ever leaves the phone.
final class AuthenticatorAppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        extensionPointIdentifier != .keyboard
    }
}

struct RootView: View {
    @ObservedObject var model: AuthenticatorModel

    var body: some View {
        switch model.phase {
        case .locked:
            LockedView(model: model)
        case .unreadable:
            UnreadableView(model: model)
        case .unlocked:
            NavigationStack {
                AccountsView(model: model)
            }
        }
    }
}

/// The privacy cover in a window of its own, above everything the app presents. An overlay on the
/// root view sits behind sheets, and the sheets are where the backup key and a new account's code
/// are shown.
@MainActor
final class PrivacyShield {
    private var window: UIWindow?

    func set(covering: Bool, captured: Bool) {
        guard covering else {
            window?.isHidden = true
            window = nil
            return
        }
        guard let scene = window?.windowScene
            ?? UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first else { return }
        let window = self.window ?? ShieldWindow(windowScene: scene)
        // Above alerts and sheets. It never becomes the key window, so a text field keeps its place.
        window.windowLevel = .alert + 1
        let cover = PrivacyCover(captured: captured)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("privacyShield")
        let host = UIHostingController(rootView: cover)
        window.rootViewController = host
        window.isHidden = false
        self.window = window
    }
}

private final class ShieldWindow: UIWindow {
    override var canBecomeKey: Bool { false }
}

struct PrivacyCover: View {
    let captured: Bool

    var body: some View {
        ZStack {
            Color(.systemBackground).ignoresSafeArea()
            VStack(spacing: 12) {
                AppMark(size: 72)
                if captured {
                    Text("Codes are hidden while the screen is recorded or mirrored.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)
                }
            }
        }
    }
}

/// The app's icon. Apps can't show the icon itself at this size, so the catalog has a copy of it,
/// which a check keeps the same.
struct AppMark: View {
    let size: CGFloat

    var body: some View {
        Image("Logo")
            .resizable()
            .interpolation(.high)
            .frame(width: size, height: size)
            .clipShape(RoundedRectangle(cornerRadius: size * 0.225, style: .continuous))
            .accessibilityHidden(true)
    }
}

struct LockedView: View {
    @ObservedObject var model: AuthenticatorModel
    @Environment(\.scenePhase) private var phase

    var body: some View {
        ZStack {
            if model.unlocking {
                // The same picture as the privacy cover that was up until now, so nothing moves
                // before Face ID. Cancelling or failing it brings the Unlock button.
                PrivacyCover(captured: false)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Unlocking Relocker OTP")
            } else {
                unlockScreen
            }
        }
        .onAppear {
            // Only while in front: a prompt raised from the background fails.
            if phase == .active { model.offerUnlock() }
        }
    }

    private var unlockScreen: some View {
        VStack(spacing: 20) {
            Spacer()
            AppMark(size: 88)
            Text("Relocker OTP")
                .font(.title2.bold())
            Text("Your sign-in codes stay on this iPhone, behind Face ID or your passcode.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Spacer()
            if let error = model.error {
                Text(error)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
            }
            Button {
                Task { await model.unlock() }
            } label: {
                Label("Unlock", systemImage: "faceid")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.busy)
        }
        .padding(24)
    }
}

struct UnreadableView: View {
    @ObservedObject var model: AuthenticatorModel
    @State private var confirming = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Spacer()
            Image(systemName: "exclamationmark.lock.fill")
                .font(.system(size: 44))
                .foregroundStyle(.orange)
            Text("Your accounts can't be opened")
                .font(.title2.bold())
            Text("Their key is kept only while this iPhone has a passcode, so turning the passcode off erases it. The accounts file is still here, but nothing can open it.")
            Text("Start over to use the app again. The old file is kept, renamed. Then add your accounts back from your latest encrypted backup, under Backups.")
                .foregroundStyle(.secondary)
            Spacer()
            if let error = model.error {
                Text(error).font(.callout).foregroundStyle(.red)
            }
            Button("Start Over") { confirming = true }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .frame(maxWidth: .infinity)
            Button("Lock") { model.lock() }
                .frame(maxWidth: .infinity)
        }
        .padding(24)
        .confirmationDialog("Start over with no accounts?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Start Over", role: .destructive) { Task { await model.startOver() } }
        } message: {
            Text("You'll need your encrypted backup and its backup key to get your accounts back.")
        }
    }
}
