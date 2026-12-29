import AppKit
import CryptoKit
import Darwin
import Foundation
import ServiceKit
import SwiftUI

/// `relocker prompt-window`: Relocker's window beside a system prompt. The service starts it for
/// each prompt, writes it one line of JSON, and closes the pipe when the prompt ends.
///
/// The window explains and approves nothing. It has no buttons and no text fields, and it never
/// takes the keyboard: the owner is about to type their Mac password into the macOS box. It says
/// on itself that the macOS box is the one that counts, because anything can draw a window that
/// looks like this one.
///
/// Two more forms, for looking at it without a prompt. Neither touches a key or raises anything:
///   relocker prompt-window --render <kind> --out <file.png> [--dark] [--long] [--height <points>]
///   relocker prompt-window --preview <kind> [--long]     (shows the real window for 20 seconds)
@MainActor
enum PromptWindow {
    /// How long the program waits for its line before leaving.
    static let readLimit: UInt32 = 10
    /// A request can't keep the window up for longer than this, whatever it says.
    static let longestPrompt = 600
    static let previewSeconds = 20

    static func run(_ arguments: [String]) -> Int32 {
        if let kind = CLIOptions.option("--render", in: arguments) {
            guard let out = CLIOptions.option("--out", in: arguments) else { return usage() }
            return render(kind, out: out, dark: arguments.contains("--dark"), long: arguments.contains("--long"), height: CLIOptions.option("--height", in: arguments).flatMap(Double.init))
        }
        if let kind = CLIOptions.option("--preview", in: arguments) {
            guard let sample = sample(kind, long: arguments.contains("--long")) else { return usage() }
            return show(PromptWindowContent(sample), for: previewSeconds)
        }
        guard arguments.isEmpty else { return usage() }
        return serve()
    }

    private static func usage() -> Int32 {
        let kinds = PromptRequest.Kind.allCases.map(\.rawValue).joined(separator: " | ")
        FileHandle.standardError.write(Data("""
            relocker prompt-window --render <kind> --out <file.png> [--dark] [--long] [--height <points>]
            relocker prompt-window --preview <kind> [--long]
              <kind> is \(kinds)

            """.utf8))
        return 64
    }

    // MARK: For the service

    /// One line of JSON on standard input, then the window until the input ends.
    private static func serve() -> Int32 {
        // The service ignores some signals, and a program it starts inherits that. This one must
        // end when its time is up, or when it is told to.
        for number in [SIGALRM, SIGTERM, SIGINT, SIGHUP] { signal(number, SIG_DFL) }
        // A program that is never told anything doesn't stay.
        alarm(readLimit)
        guard let line = readLine(strippingNewline: true), let message = try? JSONDecoder().decode(PromptWindowMessage.self, from: Data(line.utf8)),
            message.seconds > 0
        else { return 1 }
        // Nor does one whose service has died without closing the pipe: the signal ends it
        // whatever the window is doing.
        alarm(UInt32(min(message.seconds, longestPrompt) + 5))
        // The prompt has ended when the service closes the pipe. The program ends there and then.
        Thread.detachNewThread {
            var buffer = [UInt8](repeating: 0, count: 256)
            while read(0, &buffer, buffer.count) > 0 {}
            _exit(0)
        }
        return show(PromptWindowContent(message.request), for: nil)
    }

    /// Shows the panel until the program ends. Never activates: the panel can't become key, and
    /// the app is never brought forward, so the keyboard stays where it was.
    private static func show(_ content: PromptWindowContent, for seconds: Int?) -> Int32 {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let panel = PromptPanel(content: content)
        panel.orderFrontRegardless()
        if let seconds {
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(seconds)) { exit(0) }
        }
        app.run()
        return 0
    }

    // MARK: Looking at it without a prompt

    /// Draws the window's content off screen into a PNG. No window appears.
    private static func render(_ kind: String, out: String, dark: Bool, long: Bool, height: Double?) -> Int32 {
        guard let sample = sample(kind, long: long) else { return usage() }
        // The icon comes from the app, which needs to exist. It is never brought forward.
        NSApplication.shared.setActivationPolicy(.prohibited)
        let content = PromptWindowContent(sample)
        let view: AnyView
        if let height {
            view = AnyView(PromptWindowFitting(content: content).frame(height: height))
        } else {
            view = AnyView(PromptWindowView(content: content, density: .full))
        }
        let renderer = ImageRenderer(content: view.environment(\.colorScheme, dark ? .dark : .light))
        renderer.scale = 2
        var image: CGImage?
        NSAppearance(named: dark ? .darkAqua : .aqua)?.performAsCurrentDrawingAppearance { image = renderer.cgImage }
        guard let image, let png = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else {
            FileHandle.standardError.write(Data("The window couldn't be drawn.\n".utf8))
            return 1
        }
        do {
            try png.write(to: URL(fileURLWithPath: out))
        } catch {
            FileHandle.standardError.write(Data("\(error)\n".utf8))
            return 1
        }
        print("\(out): \(image.width / 2) by \(image.height / 2) points")
        return 0
    }

    /// Sample content for each kind, made by the same functions the service uses. `long` gives
    /// the hard cases: many repositories and notes, a long address, a request from an AI agent.
    static func sample(_ name: String, long: Bool) -> PromptRequest? {
        guard let kind = PromptRequest.Kind(rawValue: name) else { return nil }
        let terminal = Caller(description: "relocker (pid 4242), run from iTerm2", asked: "Asked from iTerm2")
        let agent = Caller(
            description: "ssh (pid 4242), run by the AI agent claude (pid 4100)", asked: "Asked by the AI agent claude, through ssh",
            agent: ProcessStep(pid: 4100, name: "claude"))
        let caller = long ? agent : terminal
        let until = Date(timeIntervalSinceNow: long ? 86_400 : 3_600).formatted(date: .abbreviated, time: .shortened)
        switch kind {
        case .unlock:
            return .unlock(code: "434771", caller: caller)
        case .link:
            return .link(host: long ? "relocker.build-and-release.eu-central.an-organisation-with-a-long-name.example.com" : "vault.example.com", code: "602118")
        case .change:
            let address = long ? "build-runner-07.eu-central-2.internal.an-organisation-with-a-long-name.example.com port 2222" : "203.0.113.7"
            return .change(
                title: "Add a server", summary: "let \"trial\" sign in to the server \"vps\"",
                fields: [("address", address), ("host key", "SHA256:3vYk0n8qJ2a9Lr1c7XpQe5tWm4ZbHf6gUoAsDdKiNyE")], code: "120045", caller: caller)
        case .lease:
            let repositories = long ? (1...10).map { "octo/service-\($0)" } : ["octo/app"]
            let notes = long ? [
                "octo/service-1, branch main, by its rulesets: the latest push needs no approval; force pushes aren't blocked.",
                "octo/service-4: its rules couldn't be read (GitHub answered 404).",
                "This lease mixes private and public repositories: an agent could copy from a private one into a public one."
            ] : []
            return .lease(
                length: long ? "1 day" : "1 hour", until: until, repositories: repositories, servers: long ? ["vps", "staging"] : ["vps"], notes: notes, code: "008912",
                caller: caller)
        case .phone:
            return .phone(fingerprint: "3f2a-9c41-0be7-55d2-a810", name: "Peter\u{2019}s iPhone", code: "555123", caller: caller)
        case .keyUse:
            let blob = (try? SSHPublicKey.p384Blob(x963: Array(P384.Signing.PrivateKey().publicKey.x963Representation))) ?? []
            guard let key = try? KeyRecord(id: "sample", name: "mine", kind: .personal, purposes: [.login, .gitSigning], publicBlob: blob) else { return nil }
            let action = SignGrant.Action.login(user: "peter", hostFingerprint: "SHA256:3vYk0n8qJ2a9Lr1c7XpQe5tWm4ZbHf6gUoAsDdKiNyE", hostName: "vps", forwarded: false)
            return .keyUse(SignGrant(key: key, needsPresence: true, action: action), caller: long ? agent : Caller(
                description: "ssh (pid 4242), run from iTerm2", asked: "Asked by ssh, from iTerm2"))
        }
    }
}

// MARK: The panel

/// Where the panel goes and how big it is. The macOS password box appears centred in the upper
/// part of the screen, so the panel sits to the left of the centre line. These are judged by eye.
enum PromptWindowPlacement {
    static let width: CGFloat = 420
    /// The most of the screen's height the panel may take.
    static let heightShare: CGFloat = 0.8
    /// The panel's right edge, this far left of the screen's centre line.
    static let rightEdgeLeftOfCentre: CGFloat = 170
    /// The panel's top, this share of the way down the screen.
    static let topShare: CGFloat = 0.2
    /// From the screen's edges, when the screen is too narrow for the place above.
    static let margin: CGFloat = 24

    static func frame(height: CGFloat, in visible: NSRect) -> NSRect {
        var x = visible.midX - rightEdgeLeftOfCentre - width
        var top = visible.maxY - visible.height * topShare
        if x < visible.minX + margin {
            x = visible.minX + margin
            top = visible.maxY - margin
        }
        let y = max(visible.minY + margin, top - height)
        return NSRect(x: x, y: y, width: width, height: height)
    }
}

/// A panel that can't become key or main, floats, stays when other apps are used, and has no
/// buttons. It can be moved by dragging its background.
final class PromptPanel: NSPanel {
    init(content: PromptWindowContent) {
        super.init(contentRect: .zero, styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel], backing: .buffered, defer: false)
        title = "Relocker"
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] { standardWindowButton(button)?.isHidden = true }
        level = .floating
        isFloatingPanel = true
        hidesOnDeactivate = false
        becomesKeyOnlyIfNeeded = true
        isMovableByWindowBackground = true
        isReleasedWhenClosed = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        backgroundColor = .windowBackgroundColor

        let visible = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        // As tall as its content, up to a share of the screen. Past that, the content is drawn
        // denser; the window is never shorter than the densest form, so the code and the last
        // line stay in view, short of a screen too small to hold even that.
        let ideal = NSHostingView(rootView: PromptWindowView(content: content, density: .full)).fittingSize.height
        let least = NSHostingView(rootView: PromptWindowFitting.minimal(content)).fittingSize.height
        let share = (visible.height * PromptWindowPlacement.heightShare).rounded(.down)
        let height = min(min(ideal, max(share, least)), visible.height - 2 * PromptWindowPlacement.margin)
        let hosting = NSHostingView(rootView: PromptWindowFitting(content: content))
        hosting.sizingOptions = []
        contentView = hosting
        setFrame(PromptWindowPlacement.frame(height: height, in: visible), display: true)
    }

    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

// MARK: What it shows

/// How much room the content gets. With little, fewer lines and fewer rows. In the densest
/// form, the parts that must stay in view (the title, the code, who asked and the last line) are
/// laid out first, and the rest are cut to what is left.
struct PromptWindowDensity {
    let actionLines: Int
    let valueLines: Int
    let noteLines: Int
    let otherLines: Int
    /// Whether the cut parts take all the lines they need. When false they shrink to fit.
    let takesItsLines: Bool

    static let full = PromptWindowDensity(actionLines: 6, valueLines: 3, noteLines: 3, otherLines: 2, takesItsLines: true)
    static let compact = PromptWindowDensity(actionLines: 3, valueLines: 1, noteLines: 1, otherLines: 1, takesItsLines: true)
    static let minimal = PromptWindowDensity(actionLines: 2, valueLines: 1, noteLines: 1, otherLines: 1, takesItsLines: false)
}

/// The fullest form that fits the window's height.
struct PromptWindowFitting: View {
    let content: PromptWindowContent

    static func minimal(_ content: PromptWindowContent) -> PromptWindowView {
        PromptWindowView(content: content.trimmed(rows: 2, notes: 1), density: .minimal)
    }

    var body: some View {
        ViewThatFits(in: .vertical) {
            PromptWindowView(content: content, density: .full)
            PromptWindowView(content: content.trimmed(rows: 6, notes: 3), density: .compact)
            Self.minimal(content)
        }
        .frame(minHeight: 0, maxHeight: .infinity, alignment: .top)
        .clipped()
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

extension View {
    /// In the densest form, a part that gives up its room before the code and the last line do.
    @ViewBuilder func givesWay(_ density: PromptWindowDensity) -> some View {
        if density.takesItsLines {
            self
        } else {
            frame(minHeight: 0, alignment: .top).clipped()
        }
    }
}

/// A string as it is drawn: verbatim, never read as Markdown or a link, with places to break.
private func drawn(_ text: String) -> Text {
    Text(verbatim: PromptWindowContent.breakable(text))
}

struct PromptWindowView: View {
    let content: PromptWindowContent
    let density: PromptWindowDensity

    static let footer = "This window only explains the request. Approve it in the macOS password box, and only if that box says the same."

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            header.layoutPriority(1)
            section("What you are approving") {
                drawn(content.action)
                    .font(.title3)
                    .lineLimit(density.actionLines)
                    .truncationMode(.middle)
                    .fixedSize(horizontal: false, vertical: density.takesItsLines)
            }
            .givesWay(density)
            if !content.rows.isEmpty { details.givesWay(density) }
            if let code = content.code {
                section("Code") {
                    Text(verbatim: code)
                        .font(.system(size: 38, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(verbatim: "It must match the code in your terminal")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .fixedSize(horizontal: false, vertical: true)
                .layoutPriority(1)
            }
            if let asked = content.asked {
                section("Who asked") {
                    if content.fromAgent {
                        Label {
                            drawn(asked).lineLimit(density.otherLines).truncationMode(.middle)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                        }
                        .foregroundStyle(.orange)
                        .fontWeight(.medium)
                    } else {
                        drawn(asked).lineLimit(density.otherLines).truncationMode(.middle)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .layoutPriority(1)
            }
            if !content.notes.isEmpty {
                section("Check first") {
                    ForEach(Array(content.notes.enumerated()), id: \.offset) { _, note in
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text(verbatim: "\u{2022}")
                            drawn(note).lineLimit(density.noteLines).truncationMode(.middle).fixedSize(horizontal: false, vertical: density.takesItsLines)
                        }
                    }
                    if let more = content.moreNotes { Text(verbatim: more).foregroundStyle(.secondary) }
                }
                .givesWay(density)
            }
            if let trailing = content.trailing {
                drawn(trailing).lineLimit(density.otherLines).truncationMode(.middle).fixedSize(horizontal: false, vertical: density.takesItsLines)
                    .givesWay(density)
            }
            VStack(alignment: .leading, spacing: 16) {
                Divider()
                Text(verbatim: Self.footer)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: false, vertical: true)
            .layoutPriority(1)
        }
        .padding(.horizontal, 24)
        .padding(.top, 26)
        .padding(.bottom, 20)
        .frame(width: PromptWindowPlacement.width, alignment: .leading)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 14) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .interpolation(.high)
                .frame(width: 64, height: 64)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                drawn(content.title)
                    .font(.title.weight(.semibold))
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .fixedSize(horizontal: false, vertical: true)
                Text(verbatim: "Relocker is asking for your Mac password")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var details: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
            ForEach(Array(content.rows.enumerated()), id: \.offset) { _, row in
                GridRow {
                    drawn(row.label)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .frame(maxWidth: 110, alignment: .leading)
                    drawn(row.value)
                        .font(row.isFingerprint ? .system(.body, design: .monospaced) : .body)
                        .lineLimit(density.valueLines)
                        .truncationMode(.middle)
                        .fixedSize(horizontal: false, vertical: density.takesItsLines)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if let more = content.moreRows {
                GridRow {
                    Color.clear.frame(width: 1, height: 1)
                    Text(verbatim: more).foregroundStyle(.secondary)
                }
            }
        }
    }

    private func section<Body: View>(_ heading: String, @ViewBuilder _ body: () -> Body) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: heading)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            body()
        }
    }
}
