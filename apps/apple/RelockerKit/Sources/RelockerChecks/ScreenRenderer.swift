#if os(macOS)
import AppKit
import Foundation
import PDFKit
import RelockerApple
import RelockerCore
import RelockerUI
import SwiftUI

/// Draws the Mac app's screens into PNGs, from a sample vault on the in-memory device the other
/// checks use: `relocker-checks render-ui --out <folder>`. It is how a screen is looked at
/// without a signed build or a screenshot. No window is shown: the views are drawn in one that is
/// never ordered front, by a process that can't have a Dock icon. Nothing touches the Keychain,
/// the clipboard or the network.
public enum ScreenRenderer {
    /// The Mac window's size for the pictures, in points.
    public static let size = CGSize(width: 960, height: 620)

    /// Writes every state in ScreenGallery, light and dark, plus the vault with no items and
    /// Settings while locked. Returns the files written.
    @MainActor
    public static func renderAll(to directory: URL) async throws -> [URL] {
        prepare()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let (full, fullDevice) = try await sampleModel(empty: false)
        defer { fullDevice.cleanUp() }
        let (empty, emptyDevice) = try await sampleModel(empty: true)
        defer { emptyDevice.cleanUp() }
        let (locked, lockedDevice) = try await lockedModel()
        defer { lockedDevice.cleanUp() }

        var pages: [(String, AppModel, String)] = ScreenGallery.names.map { ($0, full, $0) }
        pages.append(("vault-empty", empty, "vault"))
        pages.append(("settings-locked", locked, "settings-general"))
        var written: [URL] = []
        for (file, model, state) in pages {
            for dark in [false, true] {
                ScreenGallery.prepare(file, model: model)
                guard let view = ScreenGallery.view(state, model: model) else {
                    throw CheckFailure(description: "ScreenGallery has no state named \(state)")
                }
                let url = directory.appendingPathComponent("\(file)-\(dark ? "dark" : "light").png")
                try png(view, dark: dark).write(to: url)
                written.append(url)
            }
        }
        ScreenGallery.prepare("", model: full)
        return written
    }

    /// Draws one state and reports whether anything was drawn: for the checks, which keep no file.
    @MainActor
    static func drawsSomething(_ state: String, model: AppModel) throws -> Bool {
        prepare()
        ScreenGallery.prepare(state, model: model)
        defer { ScreenGallery.prepare("", model: model) }
        guard let view = ScreenGallery.view(state, model: model) else { return false }
        let image = try bitmap(view, dark: false, scale: 1)
        // A screen that failed to draw is one flat colour.
        var colours = Set<UInt32>()
        let step = max(1, image.pixelsWide / 40)
        for y in stride(from: 0, to: image.pixelsHigh, by: step) {
            for x in stride(from: 0, to: image.pixelsWide, by: step) {
                guard let colour = image.colorAt(x: x, y: y)?.usingColorSpace(.sRGB) else { continue }
                colours.insert(UInt32(colour.redComponent * 255) << 16 | UInt32(colour.greenComponent * 255) << 8 | UInt32(colour.blueComponent * 255))
                if colours.count > 2 { return true }
            }
        }
        return false
    }

    /// An unlocked app model over a sample vault. `empty` gives one whose vault has no items.
    /// The device under test goes with it: clean it up when done.
    @MainActor
    static func sampleModel(empty: Bool) async throws -> (AppModel, DeviceUnderTest) {
        let test = try DeviceUnderTest()
        if !empty {
            try sampleRows(test.vault).forEach(test.service.put)
        }
        try test.link()
        _ = try await test.firstUnlock()
        // A center of its own, so nothing waits on the real screen lock.
        let model = AppModel(device: test.device, screenLocks: NotificationCenter())
        await model.unlock()
        guard model.vault != nil else {
            test.cleanUp()
            throw CheckFailure(description: "the sample vault didn't open: \(model.error ?? "no reason given")")
        }
        return (model, test)
    }

    /// A sample vault, opened and then locked, as after Lock or the idle timer.
    @MainActor
    static func lockedModel() async throws -> (AppModel, DeviceUnderTest) {
        let (model, test) = try await sampleModel(empty: false)
        model.lock()
        return (model, test)
    }

    /// Logins and passkeys of every kind the screens show differently. Made-up sites and people.
    static func sampleRows(_ vault: FakeVault) throws -> [SyncRow] {
        func login(
            _ title: String, _ hosts: [(String, String)], user: String,
            code: Bool = false, notes: String? = nil, favorite: Bool = false, archived: Bool = false
        ) throws -> SyncRow {
            var payload = JSONValue.object([
                ("v", 1), ("type", "login"), ("title", .string(title)), ("favorite", .bool(favorite)), ("archived", .bool(archived)),
                ("hosts", .array(hosts.map { .object([("host", .string($0.0)), ("match", .string($0.1))]) })),
                ("username", .string(user)), ("password", .string("sample-\(title.count)-Kp9vR2wq"))
            ])
            if code { payload = payload.setting("totpSeed", "JBSWY3DPEHPK3PXP") }
            if let notes { payload = payload.setting("notes", .string(notes)) }
            return try vault.row(Encoding.newUUID(), payload)
        }
        func passkey(_ algorithm: PasskeyAlgorithm, _ rpId: String, user: String) throws -> SyncRow {
            let made = try PasskeyChecks.passkey(algorithm, rpId: rpId, userName: user, userDisplayName: "Alex Example", title: rpId)
            return try vault.row(Encoding.newUUID(), made.payload, collection: .passkeys)
        }
        return [
            try login("GitHub", [("github.com", "domain")], user: "alex-example", code: true,
                      notes: "Recovery codes are in the Emergency Kit folder.", favorite: true),
            try login("Fastmail", [("fastmail.com", "domain")], user: "alex@example.com", favorite: true),
            try login("Hetzner", [("accounts.hetzner.com", "exact"), ("console.hetzner.cloud", "exact")], user: "alex@example.com", code: true),
            try login("Example Bank", [("online.example-bank.com", "exact")], user: "40021187"),
            try login("Cloudflare", [("dash.cloudflare.com", "exact")], user: "alex@example.com", code: true),
            try login("Home router", [("192.168.1.1", "exact")], user: "admin"),
            try login("Wikipedia", [("wikipedia.org", "domain")], user: "AlexExample"),
            try login("Old forum", [("forum.example.net", "domain")], user: "alex", archived: true),
            try passkey(.es384, "example.com", user: "alex@example.com"),
            try passkey(.rs256, "webauthn.io", user: "alex-example"),
            try passkey(.es256, "shop.example.org", user: "alex@example.com")
        ]
    }

    /// AppKit needs its application object before it draws. The policy keeps this process out of
    /// the Dock and the menu bar, and lets it bring nothing forward.
    @MainActor
    private static func prepare() {
        NSApplication.shared.setActivationPolicy(.prohibited)
    }

    @MainActor
    private static func png(_ view: AnyView, dark: Bool) throws -> Data {
        guard let data = try bitmap(view, dark: dark, scale: 2).representation(using: .png, properties: [:]) else {
            throw CheckFailure(description: "the screen couldn't be encoded as PNG")
        }
        return data
    }

    /// Lists, forms and text fields are AppKit views underneath, which `ImageRenderer` leaves
    /// out, so the view is hosted in a window and drawn from there. The window is never ordered
    /// front, so it never appears.
    @MainActor
    private static func bitmap(_ view: AnyView, dark: Bool, scale: CGFloat) throws -> NSBitmapImageRep {
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let (hosting, window) = host(view, appearance: appearance)
        defer { window.contentView = nil }
        guard let image = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: Int(size.width * scale), pixelsHigh: Int(size.height * scale),
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
            colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
        ) else {
            throw CheckFailure(description: "no bitmap for the screen")
        }
        image.size = size
        appearance?.performAsCurrentDrawingAppearance {
            hosting.cacheDisplay(in: hosting.bounds, to: image)
        }
        return image
    }

    /// The view in a borderless window that is never ordered front, laid out and given a few
    /// turns of the run loop, which SwiftUI takes to fill its lists. Clear the window's content
    /// view when done.
    @MainActor
    private static func host(_ view: AnyView, appearance: NSAppearance?) -> (NSView, NSWindow) {
        let frame = CGRect(origin: .zero, size: size)
        // The window's own background, which the view sits on in the app but isn't part of the view.
        let hosting = NSHostingView(rootView: view.frame(width: size.width, height: size.height).background(Color(nsColor: .windowBackgroundColor)))
        hosting.frame = frame
        let window = NSWindow(contentRect: frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = appearance
        window.contentView = hosting
        for _ in 0..<5 {
            hosting.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        return (hosting, window)
    }

    /// Whether this process draws SwiftUI's own content off screen. `relocker-checks` does. XCTest's
    /// process didn't: it drew only AppKit's parts (a list's lines), which a screen check could pass
    /// on. So the checks that look at a screen require this first.
    @MainActor
    static func drawsSwiftUI() -> Bool {
        drawnText(AnyView(Text("Relocker draws 4821"))).contains("4821")
    }

    /// The words a view draws: drawn into a PDF, which keeps text as text, and read back with
    /// PDFKit. For the checks, which can't read words in a picture.
    @MainActor
    static func drawnText(_ view: AnyView) -> String {
        prepare()
        let (hosting, window) = host(view, appearance: NSAppearance(named: .aqua))
        defer { window.contentView = nil }
        let data = hosting.dataWithPDF(inside: hosting.bounds)
        return PDFDocument(data: data)?.string ?? ""
    }
}
#endif
