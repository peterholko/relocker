import RelockerApple
import RelockerCore
import SwiftUI

/// The whole app: one screen for each state the device can be in.
public struct RootView: View {
    @ObservedObject var model: AppModel

    public init(model: AppModel) {
        self.model = model
    }

    public var body: some View {
        Group {
            switch model.screen {
            case .notLinked: LinkScreen(model: model)
            case .firstUnlock: FirstUnlockScreen(model: model)
            case .locked: LockedScreen(model: model)
            case .unlocked:
                #if os(macOS)
                MacVaultScreen(model: model)
                #else
                OpenedVault(model: model)
                #endif
            }
        }
        .alert("Relocker", isPresented: Binding(get: { model.notice != nil }, set: { if !$0 { model.notice = nil } })) {
            Button("OK") { model.notice = nil }
        } message: {
            Text(model.notice ?? "")
        }
    }
}

struct Panel<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(title).font(.largeTitle.bold())
                content
            }
            .frame(maxWidth: 480, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
    }
}

/// A text field with its name above it, in a box of its own. A bare iOS text field is only gray
/// placeholder text on the page, which doesn't read as somewhere to type.
struct LabeledField<Field: View>: View {
    let label: String
    @ViewBuilder var field: Field

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(.subheadline.weight(.semibold))
            field
                .textFieldStyle(.plain)
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
                .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.secondary.opacity(0.45)))
        }
    }
}

struct ErrorLine: View {
    let message: String?

    var body: some View {
        if let message {
            Text(message).foregroundStyle(.red).font(.callout)
        }
    }
}

struct LinkScreen: View {
    @ObservedObject var model: AppModel
    @State private var scanning = false

    var body: some View {
        #if os(macOS)
        WelcomeCard(
            title: "Link this Mac",
            subtitle: "Relocker keeps your logins and passkeys on this Mac, encrypted, and fills them in for you in Safari and in apps."
        ) {
            VStack(alignment: .leading, spacing: 10) {
                NumberedStep(number: 1, text: "A sign-in window opens at \(model.origin).")
                NumberedStep(number: 2, text: "Sign in, and approve this Mac with your authenticator code.")
                NumberedStep(number: 3, text: "Back here, unlock once with your master password and Secret Key.")
            }
            Button {
                Task { await model.link() }
            } label: {
                BusyLabel(title: model.busy ? "Waiting for approval…" : "Link this Mac", busy: model.busy)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .disabled(model.busy)
            if let error = model.error {
                Callout(kind: .error, message: error)
            }
        } footer: {
            Text("This Mac receives only your logins and passkeys, and decrypts them here.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        #else
        Panel(title: "Relocker") {
            Text("On your computer, open Relocker at \(model.origin), go to Devices and choose Show a link code. Then scan it here.")
            Button {
                scanning = true
            } label: {
                Text(model.busy ? "Linking…" : "Scan a code from your computer").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.busy || !CodeScanner.isSupported)
            Button("Sign in on this iPhone instead") {
                Task { await model.link() }
            }
            .disabled(model.busy)
            Text("This device then receives only your encrypted logins and passkeys, and decrypts them here.")
                .foregroundStyle(.secondary)
            ErrorLine(message: model.error)
        }
        .sheet(isPresented: $scanning) {
            CodeScannerSheet(title: "Scan the Link Code", prompt: "Point the camera at the QR code on your computer's Devices page.") { text in
                if let problem = model.checkLinkCode(text) { return problem }
                scanning = false
                Task { await model.link(scanned: text) }
                return nil
            }
        }
        #endif
    }
}

struct FirstUnlockScreen: View {
    @ObservedObject var model: AppModel
    @State private var password = ""
    @State private var typedSecretKey = ""
    @State private var scanning = false
    @FocusState private var passwordFocused: Bool

    /// The Secret Key from the link code, or one scanned from the Emergency Kit, is used without being shown.
    private var secretKey: String { model.scannedSecretKey ?? typedSecretKey }
    private var ready: Bool { !model.busy && !password.isEmpty && !secretKey.isEmpty }

    private func unlock() {
        guard ready else { return }
        let typedPassword = password
        let typedKey = typedSecretKey
        // Emptied while unlocking, so neither field holds anything when this screen goes: iOS and
        // macOS offer to save a password from a sign-in form that closes with one still in it, and
        // neither secret is ever to be stored.
        password = ""
        typedSecretKey = ""
        Task {
            await model.firstUnlock(masterPassword: typedPassword, typedSecretKey: typedKey)
            if model.vault == nil, model.screen == .firstUnlock {
                // It didn't open (a mistyped password, no network): put them back to try again.
                password = typedPassword
                typedSecretKey = typedKey
            }
        }
    }

    private var explanation: String {
        model.scannedSecretKey == nil
            ? "The first time, Relocker needs your master password and the Secret Key from your Emergency Kit. Neither is kept: after this, \(Self.biometry) unlocks it."
            : "The first time, Relocker needs your master password. It isn't kept: after this, \(Self.biometry) unlocks it."
    }

    var body: some View {
        #if os(macOS)
        macBody
            // Straight into the password box, so it's plain where to type.
            .task { passwordFocused = true }
        #else
        Panel(title: "Unlock") {
            Text(explanation)
                .foregroundStyle(.secondary)
            LabeledField(label: "Master password") {
                // No `.password` content type: with the app associated with the vault's domain for
                // web credentials, that marks this as a sign-in form whose password the system offers
                // to save, and the master password must never be stored.
                SecureField("Enter your master password", text: $password)
                    .focused($passwordFocused)
                    .submitLabel(.go)
                    .onSubmit(unlock)
            }
            if model.scannedSecretKey != nil {
                HStack {
                    Label("Secret Key received", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                    Spacer()
                    Button("Type it instead") { model.scannedSecretKey = nil }
                        .font(.callout)
                }
            } else {
                LabeledField(label: "Secret Key") {
                    TextField("RLSK-…", text: $typedSecretKey)
                        .font(.body.monospaced())
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.characters)
                        #endif
                }
                #if os(iOS)
                if CodeScanner.isSupported {
                    Button("Scan it from your Emergency Kit") { scanning = true }
                        .font(.callout)
                }
                #endif
            }
            Button(action: unlock) {
                Text(model.busy ? "Unlocking…" : "Unlock").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(!ready)
            ErrorLine(message: model.error)
            ForgetButton(model: model)
        }
        // Straight into the password box, with the keyboard up, so it's plain where to type.
        .task { passwordFocused = true }
        .sheet(isPresented: $scanning) {
            CodeScannerSheet(title: "Scan Your Secret Key", prompt: "Point the camera at the Secret Key QR code on your Emergency Kit.") { text in
                guard let bytes = try? PrintableKeyFormat.secretKey.parse(text),
                      let formatted = try? PrintableKeyFormat.secretKey.format(bytes) else {
                    return "That isn't a Secret Key QR code. It's the one on your Emergency Kit."
                }
                model.scannedSecretKey = formatted
                scanning = false
                return nil
            }
        }
        #endif
    }

    #if os(macOS)
    private var macBody: some View {
        WelcomeCard(title: "Unlock Relocker", subtitle: explanation) {
            MacField(label: "Master password") {
                // No `.password` content type: with the app associated with the vault's domain for
                // web credentials, that marks this as a sign-in form whose password the system
                // offers to save, and the master password must never be stored.
                SecureField("Master password", text: $password)
                    .focused($passwordFocused)
                    .onSubmit(unlock)
            }
            if model.scannedSecretKey != nil {
                HStack {
                    Label("Secret Key received", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                    Spacer()
                    Button("Type it instead") { model.scannedSecretKey = nil }
                        .buttonStyle(.link)
                }
            } else {
                MacField(label: "Secret Key", help: "It's on your Emergency Kit, and starts with RLSK.") {
                    TextField("RLSK-…", text: $typedSecretKey)
                        .font(.body.monospaced())
                        .autocorrectionDisabled()
                        .onSubmit(unlock)
                }
            }
            Button(action: unlock) {
                BusyLabel(title: model.busy ? "Unlocking…" : "Unlock", busy: model.busy)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .disabled(!ready)
            if let error = model.error {
                Callout(kind: .error, message: error)
            }
        } footer: {
            ForgetButton(model: model)
                .buttonStyle(.plain)
                .font(.callout)
                .foregroundStyle(.red)
        }
    }
    #endif

    static var biometry: String {
        #if os(iOS)
        "Face ID or your passcode"
        #else
        "Touch ID, your Mac password or your Apple Watch"
        #endif
    }
}

struct LockedScreen: View {
    @ObservedObject var model: AppModel
    @Environment(\.scenePhase) private var phase
    #if os(macOS)
    /// What the system will ask for, so the button can say so. Found when the screen appears,
    /// unless given: ScreenGallery gives one, so drawing the screen asks LocalAuthentication nothing.
    @State private var method: UnlockMethod?

    init(model: AppModel, method: UnlockMethod? = nil) {
        self.model = model
        _method = State(initialValue: method)
    }
    #endif

    private var lapsed: Bool {
        model.linkProblem == .expired || model.linkProblem == .unknown
    }

    var body: some View {
        #if os(macOS)
        WelcomeCard(
            title: "Relocker is locked",
            subtitle: "Your logins and passkeys from \(model.origin) are on this Mac, encrypted."
        ) {
            if lapsed {
                Callout(kind: .warning, message: "This Mac's link to Relocker lapsed. AutoFill still works from its copy; link it again to get new changes.") {
                    Button("Link again") { Task { await model.link() } }
                        .disabled(model.busy)
                }
            }
            Button {
                Task { await model.unlock() }
            } label: {
                BusyLabel(title: method?.buttonTitle ?? "Unlock", busy: model.busy)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .disabled(model.busy)
            if let error = model.error {
                Callout(kind: .error, message: error)
            }
        }
        .task {
            if method == nil { method = UnlockMethod.onThisMac() }
        }
        #else
        Group {
            if model.unlocking {
                // The same picture as the privacy cover that was up until now, so nothing moves
                // before Face ID. Cancelling or failing it brings the Unlock button.
                CoverFace()
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Unlocking Relocker")
            } else {
                Panel(title: "Relocker is locked") {
                    if lapsed {
                        LapsedNotice(model: model)
                    }
                    Button {
                        Task { await model.unlock() }
                    } label: {
                        Text("Unlock").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.busy)
                    ErrorLine(message: model.error)
                }
            }
        }
        .onAppear {
            // Only while in front: a prompt raised from the background fails. Coming back calls cameToFront.
            if phase == .active { model.offerUnlock() }
        }
        #endif
    }
}

#if os(iOS)
/// The vault, once the app is in front. Face ID's answer arrives up to a second before iOS counts the
/// app as active again, and the privacy cover is up until then. Drawing the list in between showed
/// it, covered it and showed it again. Once shown it stays, so leaving for a moment loses nothing.
private struct OpenedVault: View {
    @ObservedObject var model: AppModel
    @Environment(\.scenePhase) private var phase
    @State private var shown = false

    var body: some View {
        Group {
            if shown || phase == .active {
                VaultScreen(model: model)
            } else {
                CoverFace()
            }
        }
        .onAppear { if phase == .active { shown = true } }
        .onChange(of: phase) { _, newPhase in if newPhase == .active { shown = true } }
    }
}

/// What the iPhone app shows when there's nothing to show yet: the privacy cover's picture, and the
/// locked screen's while Face ID is asked for. One view for both, so one gives way to the other unseen.
public struct CoverFace: View {
    let note: String?

    public init(note: String? = nil) {
        self.note = note
    }

    public var body: some View {
        ZStack {
            Color(.systemBackground).ignoresSafeArea()
            VStack(spacing: 12) {
                RelockerLogo(size: 72)
                    // The name under it says the same.
                    .accessibilityHidden(true)
                Text("Relocker").font(.title2.bold())
                if let note {
                    Text(note)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)
                }
            }
        }
    }
}
#endif

struct LapsedNotice: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("This device's link to Relocker lapsed. AutoFill still works from its copy; link it again to get new changes.")
            Button("Link again") { Task { await model.link() } }
                .disabled(model.busy)
        }
        .padding(12)
        .background(.yellow.opacity(0.15), in: RoundedRectangle(cornerRadius: 10))
    }
}

struct ForgetButton: View {
    @ObservedObject var model: AppModel
    @State private var confirming = false

    var body: some View {
        Button("Forget this device", role: .destructive) { confirming = true }
            .confirmationDialog("Forget this device?", isPresented: $confirming) {
                Button("Delete this device's copy", role: .destructive) { Task { await model.forget() } }
            } message: {
                Text("This deletes the encrypted copy and the keys on this device. Revoke it under Devices in Relocker too.")
            }
    }
}
