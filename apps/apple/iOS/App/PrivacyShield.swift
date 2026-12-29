import RelockerUI
import SwiftUI
import UIKit

/// The privacy cover in a window of its own, above everything the app presents (sheets included),
/// as Relocker OTP has it. It keeps a typed Secret Key and a revealed password out of
/// the app switcher's snapshot, which is taken after the app goes to the background: locking then
/// relies on SwiftUI redrawing in time, which isn't promised.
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
        let host = UIHostingController(rootView: PrivacyCover(captured: captured).accessibilityElement(children: .combine))
        window.rootViewController = host
        window.isHidden = false
        self.window = window
    }

    static var screenCaptured: Bool {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .contains { $0.screen.isCaptured }
    }
}

private final class ShieldWindow: UIWindow {
    override var canBecomeKey: Bool { false }
}

struct PrivacyCover: View {
    let captured: Bool

    var body: some View {
        CoverFace(note: captured ? "Relocker is hidden while the screen is recorded or mirrored." : nil)
    }
}

/// Refuses other companies' keyboards throughout the app. iOS keeps them off secure fields only,
/// and the Secret Key is typed in a plain one; a keyboard with Full Access would see it.
final class RelockerAppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        extensionPointIdentifier != .keyboard
    }
}
