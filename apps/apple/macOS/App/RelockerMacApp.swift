import AppKit
import RelockerUI
import SwiftUI

@main
struct RelockerMacApp: App {
    @NSApplicationDelegateAdaptor(RelockerMacDelegate.self) private var appDelegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView(model: model)
                // Room for the vault's three columns; the screens before it are centred cards.
                .frame(minWidth: 720, minHeight: 480)
                // The model itself locks when the screen locks, with or without a window open.
                // Picks up changes, or, while locked, asks whether this Mac is still linked, so one
                // revoked on the web wipes itself before anyone unlocks it.
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    Task { await model.checkIn() }
                }
        }
        .defaultSize(width: 960, height: 620)
        .windowResizability(.contentMinSize)
        .commands {
            // Lock, Sync Now, Search, the sidebar's groups, and the Item menu (RelockerUI).
            RelockerCommands(model: model)
        }

        // Relocker → Settings… (⌘,). Its tabs show only while the vault is unlocked.
        Settings {
            RelockerSettings(model: model)
        }
    }
}

final class RelockerMacDelegate: NSObject, NSApplicationDelegate {
    private var windowObservers: [NSObjectProtocol] = []

    /// Prevents Relocker's windows (vault and Settings) from appearing in screen sharing,
    /// screenshots, Mission Control thumbnails, or Screen Recording captures.
    func applicationDidFinishLaunching(_ notification: Notification) {
        for window in NSApplication.shared.windows {
            window.sharingType = .none
        }
        let center = NotificationCenter.default
        for name in [NSWindow.didBecomeKeyNotification, NSWindow.didBecomeMainNotification] {
            let observer = center.addObserver(forName: name, object: nil, queue: .main) { note in
                (note.object as? NSWindow)?.sharingType = .none
            }
            windowObservers.append(observer)
        }
    }

    /// A copied password is cleared after a minute by a timer in this process, which quitting
    /// stops: clear it now, if the clipboard still holds it.
    func applicationWillTerminate(_ notification: Notification) {
        for observer in windowObservers {
            NotificationCenter.default.removeObserver(observer)
        }
        windowObservers.removeAll()
        Clipboard.clearIfOurs()
    }
}
