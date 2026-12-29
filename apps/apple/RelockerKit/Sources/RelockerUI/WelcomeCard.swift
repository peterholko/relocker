import SwiftUI
#if os(macOS)
import LocalAuthentication
#endif

/// A message that needs attention: an error, or a warning such as a lapsed link, with an icon
/// and a tinted background, and room for a button or two under the words.
struct Callout<Actions: View>: View {
    enum Kind {
        case error, warning
    }

    let kind: Kind
    let message: String
    @ViewBuilder var actions: Actions

    private var tint: Color { kind == .error ? .red : .orange }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: kind == .error ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 8) {
                Text(message).fixedSize(horizontal: false, vertical: true)
                actions
            }
            Spacer(minLength: 0)
        }
        .font(.callout)
        .padding(12)
        .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(tint.opacity(0.35)))
        .accessibilityElement(children: .combine)
    }
}

extension Callout where Actions == EmptyView {
    init(kind: Kind, message: String) {
        self.init(kind: kind, message: message) { EmptyView() }
    }
}

/// A button's words, with a spinner before them while its work is under way.
struct BusyLabel: View {
    let title: String
    let busy: Bool

    var body: some View {
        HStack(spacing: 8) {
            if busy {
                ProgressView().controlSize(.small)
            }
            Text(title)
        }
        .frame(maxWidth: .infinity)
    }
}

#if os(macOS)
/// The Mac's screens before the vault: the logo, a title and a few lines, then the screen's own
/// fields and buttons, on a card in the middle of the window. Anything secondary goes under the card.
struct WelcomeCard<Content: View, Footer: View>: View {
    let title: String
    let subtitle: String?
    @ViewBuilder var content: Content
    @ViewBuilder var footer: Footer
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        GeometryReader { window in
            ScrollView {
                VStack(spacing: 18) {
                    VStack(spacing: 22) {
                        RelockerLogo(size: 72)
                        VStack(spacing: 8) {
                            Text(title).font(.title.weight(.semibold))
                            if let subtitle {
                                Text(subtitle)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        VStack(alignment: .leading, spacing: 16) {
                            content
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(28)
                    .frame(width: 420)
                    .background(cardColour, in: RoundedRectangle(cornerRadius: 14))
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.primary.opacity(0.08)))
                    .shadow(color: .black.opacity(scheme == .dark ? 0.3 : 0.08), radius: 12, y: 4)
                    footer
                }
                .padding(24)
                // In the middle of the window when it fits, and scrolling when it doesn't.
                .frame(maxWidth: .infinity, minHeight: window.size.height)
            }
        }
    }

    /// White on the light window; a little lighter than the dark one.
    private var cardColour: Color {
        scheme == .dark ? Color.white.opacity(0.06) : Color(nsColor: .controlBackgroundColor)
    }
}

extension WelcomeCard where Footer == EmptyView {
    init(title: String, subtitle: String?, @ViewBuilder content: () -> Content) {
        self.init(title: title, subtitle: subtitle, content: content) { EmptyView() }
    }
}

/// One step of a short sequence, its number in a circle.
struct NumberedStep: View {
    let number: Int
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text("\(number)")
                .font(.caption.weight(.bold))
                .foregroundStyle(.white)
                .frame(width: 20, height: 20)
                .background(Circle().fill(Color.accentColor))
                .accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A field's name above it, the Mac's own rounded field, and an optional line of help below.
struct MacField<Field: View>: View {
    let label: String
    var help: String?
    @ViewBuilder var field: Field

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(.callout.weight(.semibold))
            field
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
            if let help {
                Text(help).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

/// What the system asks for when the keys are opened, so the Unlock button can say so. The
/// keys need the owner present (`.userPresence`), which macOS answers with Touch ID first, then
/// an Apple Watch, then the Mac's password.
public enum UnlockMethod: Equatable, Sendable {
    case touchID, watch, password

    var buttonTitle: String {
        switch self {
        case .touchID: return "Unlock with Touch ID"
        case .watch: return "Unlock with Apple Watch"
        case .password: return "Unlock with your Mac password"
        }
    }

    /// What this Mac offers. Asking raises nothing.
    static func onThisMac() -> UnlockMethod {
        let context = LAContext()
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil), context.biometryType == .touchID {
            return .touchID
        }
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithWatch, error: nil) {
            return .watch
        }
        return .password
    }
}
#endif
