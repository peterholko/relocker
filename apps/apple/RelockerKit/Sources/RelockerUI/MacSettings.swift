#if os(macOS)
import AppKit
import AuthenticationServices
import RelockerCore
import SwiftUI

enum SettingsTab: Hashable {
    case general, account, about
}

/// The Mac's Settings window (Relocker → Settings…, ⌘,). Its tabs show only while the vault is
/// unlocked, as the iPhone's sheet does: locked, it says so and offers to unlock.
public struct RelockerSettings: View {
    @ObservedObject var model: AppModel
    @State private var tab: SettingsTab

    public init(model: AppModel) {
        self.init(model: model, tab: .general)
    }

    /// ScreenGallery opens it at a given tab, to draw each.
    init(model: AppModel, tab: SettingsTab) {
        self.model = model
        _tab = State(initialValue: tab)
    }

    public var body: some View {
        switch model.screen {
        case .unlocked:
            TabView(selection: $tab) {
                GeneralSettings(model: model)
                    .tabItem { Label("General", systemImage: "gearshape") }
                    .tag(SettingsTab.general)
                AccountSettings(model: model)
                    .tabItem { Label("Account", systemImage: "person.crop.circle") }
                    .tag(SettingsTab.account)
                AboutSettings(model: model)
                    .tabItem { Label("About", systemImage: "info.circle") }
                    .tag(SettingsTab.about)
            }
        case .locked:
            SettingsLocked(model: model)
        case .notLinked, .firstUnlock:
            SettingsMessage(
                systemImage: "link",
                title: "Relocker isn't set up yet",
                detail: "Link this Mac and unlock it in Relocker's window. Its settings appear here after that."
            )
            .padding(32)
            .frame(width: 520, height: 260)
        }
    }
}

// MARK: - General

struct GeneralSettings: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Form {
            Section("AutoFill") {
                AutoFillStatus(model: model)
            }
            Section {
                SettingsFact(systemImage: "timer", text: "After \(Int(AppModel.idleLockInterval / 60)) minutes without use.")
                SettingsFact(systemImage: "lock.display", text: "When your Mac's screen locks.")
                SettingsFact(systemImage: "lock", text: "When you choose Lock Relocker (\(MacShortcut.lock.symbols)).")
                SettingsFact(systemImage: "doc.on.clipboard", text: "A copied password or code is cleared from the clipboard after \(Int(Clipboard.lifetime)) seconds, and when Relocker locks or quits.")
            } header: {
                Text("Relocker locks")
            } footer: {
                SettingsFooter("Unlocking asks for Touch ID, your Apple Watch or your Mac's password, whichever this Mac has.")
            }
        }
        .formStyle(.grouped)
        .frame(width: 520, height: 440)
    }
}

/// Whether Relocker is on under AutoFill & Passwords, and a way there when it isn't. Asked when
/// shown, and again on coming back to the app, which is how the owner returns from System Settings.
struct AutoFillStatus: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Group {
            switch model.autoFillEnabled {
            case true?:
                SettingsFact(
                    systemImage: "checkmark.circle.fill", tint: .green, text: "AutoFill is on",
                    detail: "Safari and other apps offer your logins and passkeys from Relocker."
                )
            case false?:
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    SettingsFact(
                        systemImage: "exclamationmark.circle.fill", tint: .orange, text: "AutoFill is off",
                        detail: "Turn on Relocker under AutoFill & Passwords, so Safari and other apps can offer your logins and passkeys."
                    )
                    OpenAutoFillSettingsButton(model: model)
                }
            case nil:
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Checking AutoFill…").foregroundStyle(.secondary)
                }
            }
        }
        .modifier(KeepsAutoFillCurrent(model: model))
    }
}

/// Asks whether AutoFill is on when first shown, and again on coming back to the app, which is
/// how the owner returns from System Settings.
struct KeepsAutoFillCurrent: ViewModifier {
    @ObservedObject var model: AppModel

    func body(content: Content) -> some View {
        content
            .task {
                if model.autoFillEnabled == nil { await model.checkAutoFill() }
            }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                Task { await model.checkAutoFill() }
            }
    }
}

/// Opens System Settings at AutoFill & Passwords, where Relocker is turned on.
struct OpenAutoFillSettingsButton: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Button("Open AutoFill Settings…") {
            model.touch()
            Task { try? await ASSettingsHelper.openCredentialProviderAppSettings() }
        }
    }
}

/// A line with a symbol, and a second line under it if there's more to say.
struct SettingsFact: View {
    let systemImage: String
    var tint: Color = .secondary
    let text: String
    var detail: String?

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(text)
                if let detail {
                    Text(detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
        } icon: {
            Image(systemName: systemImage).foregroundStyle(tint)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A section's note, under it on the left, as System Settings has them.
struct SettingsFooter: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - Account

struct AccountSettings: View {
    @ObservedObject var model: AppModel
    @State private var opened: SettingsExtra?

    private var lastSync: String {
        guard let date = model.vault?.state.lastSyncAt else { return "Not yet" }
        return date.formatted(date: .abbreviated, time: .shortened)
    }

    var body: some View {
        Form {
            Section("Vault") {
                LabeledContent("Server", value: model.origin)
                LabeledContent("Last synced") {
                    HStack(spacing: 6) {
                        if model.offline {
                            Image(systemName: "wifi.slash").help("The server couldn't be reached")
                        }
                        Text(lastSync)
                    }
                }
                HStack {
                    if model.syncing {
                        ProgressView().controlSize(.small)
                    }
                    Spacer()
                    Button(MacShortcut.syncNow.title) {
                        model.touch()
                        Task { await model.sync() }
                    }
                    .disabled(model.syncing)
                }
            }
            ForEach(model.settingsExtras) { extra in
                Section {
                    Button(extra.title, systemImage: extra.systemImage) { opened = extra }
                } footer: {
                    SettingsFooter(extra.footer)
                }
            }
            Section {
                HStack {
                    Spacer()
                    ForgetButton(model: model)
                }
            } footer: {
                SettingsFooter("Forgetting deletes this Mac's encrypted copy and its keys. Revoke the Mac under Devices in Relocker on the web too.")
            }
            if let error = model.error {
                Callout(kind: .warning, message: error)
            }
        }
        .formStyle(.grouped)
        .frame(width: 520, height: 310)
        .sheet(item: $opened) { $0.screen() }
    }
}

// MARK: - About

struct AboutSettings: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(spacing: 12) {
            RelockerLogo(size: 96)
            Text("Relocker").font(.title.weight(.semibold))
            if let build = BuildStamp.current {
                VStack(spacing: 2) {
                    Text("Version \(build.label)")
                    if let built = build.built {
                        Text("Built \(built.formatted(date: .abbreviated, time: .shortened))")
                    }
                }
                .foregroundStyle(.secondary)
            }
            Text("Your logins and passkeys from \(model.origin), encrypted on this Mac.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Link("Open Relocker on the web", destination: model.webURL)
                .padding(.top, 4)
        }
        .padding(32)
        .frame(width: 520, height: 340)
    }
}

// MARK: - Locked and not set up

/// Nothing from the vault while it's locked: only how to open it.
struct SettingsLocked: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(spacing: 14) {
            SettingsMessage(systemImage: "lock.fill", title: "Relocker is locked", detail: "Unlock Relocker to see its settings.")
            Button {
                Task { await model.unlock() }
            } label: {
                BusyLabel(title: "Unlock", busy: model.busy).frame(width: 140)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .disabled(model.busy)
            if let error = model.error {
                Callout(kind: .error, message: error).frame(maxWidth: 400)
            }
        }
        .padding(32)
        .frame(width: 520, height: 300)
    }
}

struct SettingsMessage: View {
    let systemImage: String
    let title: String
    let detail: String

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: systemImage)
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text(title).font(.title2.weight(.semibold))
            Text(detail)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
#endif
