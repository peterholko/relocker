import RelockerApple
import RelockerCore
import SwiftUI

enum VaultEntry: Hashable, Identifiable {
    case login(String)
    case passkey(String)

    var id: String {
        switch self {
        case let .login(id), let .passkey(id): return id
        }
    }
}

#if os(iOS)
/// The iPhone's vault: logins and passkeys in one list, and the chosen one's details. The Mac has
/// its own window, MacVaultScreen.
struct VaultScreen: View {
    @ObservedObject var model: AppModel
    @State private var query: String
    @State private var selection: VaultEntry?
    @State private var showingSettings = false

    /// The app starts with nothing selected and no search. ScreenGallery starts elsewhere, to draw those states.
    init(model: AppModel, selection: VaultEntry? = nil, query: String = "") {
        self.model = model
        _selection = State(initialValue: selection)
        _query = State(initialValue: query)
    }

    private var logins: [LoginEntry] {
        model.contents.logins.filter { !$0.archived && matches("\($0.title) \($0.username) \($0.hosts.map(\.host).joined(separator: " "))") }
    }

    private var passkeys: [PasskeyEntry] {
        model.contents.passkeys.filter { !$0.archived && matches("\($0.title) \($0.rpId) \($0.userName)") }
    }

    private func matches(_ text: String) -> Bool {
        query.isEmpty || text.localizedCaseInsensitiveContains(query)
    }

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                if model.linkProblem == .expired || model.linkProblem == .unknown {
                    LapsedNotice(model: model)
                }
                if model.linkProblem == .replaced {
                    // After a restore on the server: this copy is stale and can't be updated.
                    Label("The vault on the server was replaced. Forget this device in Settings and link it again.", systemImage: "exclamationmark.octagon")
                        .foregroundStyle(.red)
                } else if let error = model.error {
                    Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                }
                ForEach(model.vault?.state.warnings ?? [], id: \.self) { warning in
                    Label(warning, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                }
                Section("Logins") {
                    ForEach(logins) { login in
                        NavigationLink(value: VaultEntry.login(login.id)) {
                            VStack(alignment: .leading) {
                                Text(login.title)
                                Text(login.username.isEmpty ? (login.hosts.first?.host ?? "") : login.username)
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                if !passkeys.isEmpty {
                    Section("Passkeys") {
                        ForEach(passkeys) { passkey in
                            NavigationLink(value: VaultEntry.passkey(passkey.id)) {
                                VStack(alignment: .leading) {
                                    Text(passkey.rpId)
                                    Text(passkey.userName).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
                if !model.contents.unreadable.isEmpty {
                    Label("\(model.contents.unreadable.count) items couldn't be read. They may have been tampered with.", systemImage: "exclamationmark.octagon")
                        .foregroundStyle(.red)
                }
            }
            .searchable(text: $query, prompt: "Search")
            .navigationTitle("Relocker")
            .refreshable { await model.sync() }
            .toolbar {
                ToolbarItem {
                    Button("Lock", systemImage: "lock") { model.lock() }
                }
                ToolbarItem {
                    Button("Settings", systemImage: "gearshape") { showingSettings = true }
                }
            }
        } detail: {
            switch selection {
            case let .login(id):
                if let login = model.contents.logins.first(where: { $0.id == id }) {
                    LoginDetail(model: model, login: login)
                }
            case let .passkey(id):
                if let passkey = model.contents.passkeys.first(where: { $0.id == id }) {
                    PasskeyDetail(passkey: passkey)
                }
            case nil:
                Text("Choose a login or passkey.").foregroundStyle(.secondary)
            }
        }
        .sheet(isPresented: $showingSettings) {
            SettingsSheet(model: model)
        }
        .overlay(alignment: .bottom) {
            if let copied = model.copied {
                Text("\(copied) copied").padding(10).background(.thinMaterial, in: Capsule()).padding()
            }
        }
        .onChange(of: query) { model.touch() }
        .onChange(of: selection) { model.touch() }
    }
}

struct LoginDetail: View {
    @ObservedObject var model: AppModel
    let login: LoginEntry
    @State private var revealed = false

    var body: some View {
        Form {
            Section(login.title) {
                if !login.username.isEmpty {
                    LabeledContent("Username") {
                        Button(login.username) { model.copy(login.username, label: "Username", itemId: login.id, event: "login.copied") }
                    }
                }
                LabeledContent("Password") {
                    HStack {
                        Text(revealed ? login.password : String(repeating: "•", count: 12))
                            .font(.body.monospaced())
                            .textSelection(.disabled)
                        Button(revealed ? "Hide" : "Show") { revealed.toggle(); model.touch() }
                        Button("Copy") { model.copy(login.password, label: "Password", itemId: login.id, event: "login.copied") }
                    }
                }
                if login.hasTotp {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        LabeledContent("Code") {
                            HStack {
                                Text(login.totpCode(at: context.date) ?? "").font(.body.monospaced())
                                Text("\(TOTP.secondsRemaining(context.date))s").font(.caption).foregroundStyle(.secondary)
                                Button("Copy") {
                                    model.copy(login.totpCode() ?? "", label: "Code", itemId: login.id, event: "totp.copied")
                                }
                            }
                        }
                    }
                }
            }
            Section("Websites") {
                ForEach(login.hosts, id: \.host) { rule in
                    LabeledContent(rule.host, value: rule.match == "domain" ? "and subdomains" : "exactly")
                }
            }
            if let notes = login.notes, !notes.isEmpty {
                Section("Notes") {
                    Text(notes)
                }
            }
        }
        .navigationTitle(login.title)
        .onDisappear { revealed = false }
    }
}
#endif

extension PasskeyAlgorithm {
    /// The key behind a passkey, for its details. To change it, create the passkey again at the site.
    var keyType: String {
        switch self {
        case .es256: return "P-256 (ES256)"
        case .es384: return "P-384 (ES384)"
        case .rs256: return "RSA, \(PasskeyKey.rsaBits) bits (RS256)"
        }
    }
}

#if os(iOS)
struct PasskeyDetail: View {
    let passkey: PasskeyEntry

    var body: some View {
        Form {
            LabeledContent("Website", value: passkey.rpId)
            LabeledContent("Account", value: passkey.userName)
            if !passkey.userDisplayName.isEmpty {
                LabeledContent("Name", value: passkey.userDisplayName)
            }
            LabeledContent("Key type", value: passkey.algorithm.keyType)
            if !passkey.algorithm.isMade {
                Label("This passkey is on a 256-bit curve, which Relocker no longer makes. It still signs in. To replace it, remove it at the website and create a new one there.", systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.orange)
                    .accessibilityIdentifier("passkeyOldKeyType")
            }
            Text("Use it from the website's sign-in: Relocker offers it through AutoFill.")
                .font(.callout).foregroundStyle(.secondary)
        }
        .navigationTitle(passkey.rpId)
    }
}
#endif

/// A row an app adds to Settings, and the screen it opens. It is how an optional part gets into
/// the app without the vault's own code knowing about it: the iPhone app adds lease approval for
/// Relocker's Mac service this way, from a module nothing here imports. The screen is reachable
/// only while the vault is unlocked, since Settings is.
public struct SettingsExtra: Identifiable {
    public let id: String
    public let title: String
    public let systemImage: String
    public let footer: String
    public let screen: () -> AnyView

    public init(id: String, title: String, systemImage: String, footer: String, screen: @escaping () -> AnyView) {
        self.id = id
        self.title = title
        self.systemImage = systemImage
        self.footer = footer
        self.screen = screen
    }
}

#if os(iOS)
/// The iPhone's settings, in a sheet. The Mac has a Settings window, RelockerSettings.
struct SettingsSheet: View {
    @ObservedObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var opened: SettingsExtra?

    var body: some View {
        NavigationStack {
            Form {
                Section("Vault") {
                    LabeledContent("Server", value: model.origin)
                    if let last = model.vault?.state.lastSyncAt {
                        LabeledContent("Last synced", value: last.formatted(date: .abbreviated, time: .shortened))
                    }
                    Button("Sync now") { Task { await model.sync() } }
                }
                Section("AutoFill") {
                    Text("Turn on Relocker in Settings → General → AutoFill & Passwords. It then offers your logins and passkeys in Safari and apps, after Face ID.")
                }
                ForEach(model.settingsExtras) { extra in
                    Section {
                        Button(extra.title, systemImage: extra.systemImage) { opened = extra }
                    } footer: {
                        Text(extra.footer)
                    }
                }
                if let build = BuildStamp.current {
                    Section("This build") {
                        LabeledContent("Version", value: build.label)
                        if let built = build.built {
                            LabeledContent("Built", value: built.formatted(date: .abbreviated, time: .shortened))
                        }
                    }
                }
                Section {
                    ForgetButton(model: model)
                }
                ErrorLine(message: model.error)
            }
            .navigationTitle("Settings")
            .sheet(item: $opened) { $0.screen() }
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .frame(minWidth: 360, minHeight: 360)
    }
}
#endif
