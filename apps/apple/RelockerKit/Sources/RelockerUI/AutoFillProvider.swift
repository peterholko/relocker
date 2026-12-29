import AuthenticationServices
import RelockerApple
import SwiftUI
#if os(iOS)
import UIKit
#else
import AppKit
#endif

/// What the system asked the AutoFill extension for.
public enum ProviderRequest {
    /// Pick a login (and, on iOS 17 and macOS 14, a passkey) for these sites.
    case list(services: [ASCredentialServiceIdentifier], passkeys: PasskeyListRequest?)
    /// Fill the credential the QuickType bar or passkey sheet already chose.
    case credential(any ASCredentialRequest)
    /// Create and save a passkey.
    case registration(ASPasskeyCredentialRequest)
    /// Save a password that was typed on a site or in an app (iOS 26.2 and later).
    case savePassword(PasswordOffer)
    case configuration
}

public struct PasskeyListRequest {
    var rpId: String
    var clientDataHash: Data
    var allowedCredentials: [Data]
}

/// The extension's state. Everything decrypted stays in this process's
/// memory until the system tears the extension down. Public for the checks, which give it a
/// device made of stand-ins.
@MainActor
public final class ProviderModel: ObservableObject {
    @Published public internal(set) var vault: UnlockedVault?
    @Published var busy = false
    @Published public internal(set) var error: String?
    @Published var query = ""
    @Published public internal(set) var offlinePending = false
    private enum PendingAction {
        case login(id: String, allowOtherSite: Bool)
        case passkey(id: String, clientDataHash: Data)
    }
    private var pendingAction: PendingAction?
    /// Approval at the offline prompt lets a list perform one action from that copy.
    private var cachedActionPermit = false
    /// Set once a new passkey has been saved and handed to the site, so it's never done twice.
    private var registered = false
    /// Set once the offered password is in the vault and iOS has been told, so it's never saved twice.
    private var passwordSaved = false
    /// A save that seemed to fail may have reached the server, so the next try looks there first.
    private var looksBeforeSaving = false
    private var idleLock: Task<Void, Never>?
    /// Bumped by every lock, so an unlock or save that finishes after one doesn't reopen the vault.
    private var lockGeneration = 0

    let device: RelockerDevice
    let request: ProviderRequest
    let finish: ProviderCompletion
    private let lastSaved: LastSavedPassword

    public init(
        request: ProviderRequest, finish: ProviderCompletion, device: RelockerDevice = RelockerDevice(),
        lastSaved: LastSavedPassword = .shared
    ) {
        self.device = device
        self.lastSaved = lastSaved
        self.request = request
        self.finish = finish
        device.addWipeObserver { [weak self] in
            Task { @MainActor in self?.lock() }
        }
    }

    /// The hosts the request is for, and who named them.
    var hosts: [RequestHost] {
        guard case let .list(services, _) = request else { return [] }
        return AutoFillRequestHosts.parse(services)
    }

    var matchingLogins: [LoginEntry] {
        guard let vault else { return [] }
        return vault.contents.logins.filter { login in
            !login.archived && hosts.contains { HostMatching.match(host: $0.host, rules: login.hosts) != nil }
        }
    }

    /// The websites to name on screen. An app can go with several, so the ones that brought up a
    /// login are named, all of them, and not only the first in the app's list.
    public var namedHosts: [String] {
        let logins = matchingLogins
        var names: [String] = []
        for host in hosts.map(\.host) where !names.contains(host)
            && logins.contains(where: { HostMatching.match(host: host, rules: $0.hosts) != nil }) {
            names.append(host)
        }
        return names.isEmpty ? Array(hosts.map(\.host).prefix(1)) : names
    }

    /// A native app asks, not a web page. iOS names a website for it only once that website's own
    /// file, fetched over HTTPS, has listed the app; a website the app merely claims is left out.
    public var isFromApp: Bool {
        !hosts.isEmpty && hosts.allSatisfy { $0.source == .app }
    }

    /// Plain HTTP or a port of its own: ask before release.
    public var isFromOtherPage: Bool {
        hosts.contains { $0.source == .otherPage }
    }

    var otherLogins: [LoginEntry] {
        guard let vault, !hosts.isEmpty, !query.isEmpty else { return [] }
        let matching = Set(matchingLogins.map(\.id))
        return vault.contents.logins.filter { login in
            !login.archived && !matching.contains(login.id)
                && "\(login.title) \(login.username) \(login.hosts.map(\.host).joined(separator: " "))".localizedCaseInsensitiveContains(query)
        }
    }

    var matchingPasskeys: [PasskeyEntry] {
        guard let vault, case let .list(_, passkeys?) = request else { return [] }
        let allowed = Set(passkeys.allowedCredentials.map { Bytes($0) })
        return vault.contents.passkeys.filter { passkey in
            !passkey.archived && passkey.rpId == passkeys.rpId && (allowed.isEmpty || allowed.contains(passkey.credentialId))
        }
    }

    /// One system prompt. Meanwhile the device asks the server whether it's still linked: a device
    /// removed on the web wipes itself here and fills nothing (RelockerDevice.unlock). Offline, it
    /// fills from its copy, as the design allows.
    public func unlock() async {
        guard vault == nil, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            guard device.isLinked, device.hasKeys else {
                throw RelockerError.invalidParameters("Open the Relocker app to link and unlock it first.")
            }
            let generation = lockGeneration
            let opened = try await device.unlock(reason: "AutoFill with Relocker")
            guard generation == lockGeneration else { return }
            let result = try await device.refreshForAutoFill(opened)
            guard generation == lockGeneration else { return }
            apply(result)
            startIdleLock()
            // Registration checks `busy` before saving. Finish unlock and refresh first,
            // otherwise the system's initial passkey request is silently ignored.
            busy = false
            if !offlinePending { await afterUnlock() }
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func apply(_ result: AutoFillRefresh) {
        switch result {
        case let .fresh(refreshed):
            vault = refreshed
            offlinePending = false
        case let .offline(cached):
            vault = cached
            offlinePending = true
        }
        error = nil
    }

    /// A refresh that was refused. Only one the server couldn't answer offers the saved copy, and
    /// that is a result, not an error. So the copy in memory goes, with any offer to use it: this
    /// device's own copy is marked unchecked by then, but the one in memory still says it's recent.
    private func refused(_ error: Error) {
        lock()
        self.error = error.localizedDescription
    }

    public func retryRefresh() async {
        guard let vault, !busy else { return }
        busy = true
        defer { busy = false }
        let generation = lockGeneration
        do {
            let result = try await device.refreshForAutoFill(vault)
            guard generation == lockGeneration else { return }
            apply(result)
            busy = false
            if !offlinePending {
                if let action = pendingAction {
                    pendingAction = nil
                    complete(action)
                } else {
                    await afterUnlock()
                }
            }
        } catch {
            refused(error)
        }
    }

    /// The owner accepts one recent cached request when the server cannot answer. Registration
    /// and saving a password always need the server and cannot use a cached choice.
    public func useOfflineCopy() async {
        guard offlinePending, vault != nil, device.isLinked, device.hasKeys else { return }
        if case .registration = request { return }
        if case .savePassword = request { return }
        offlinePending = false
        if let action = pendingAction {
            pendingAction = nil
            complete(action)
        } else if case .credential = request {
            await afterUnlock()
        } else {
            cachedActionPermit = true
        }
    }

    /// Drops everything decrypted: the screen locked, the panel sat open too long, or (on iPhone)
    /// the app it's filling for went to the background. Unlocking again needs a new prompt.
    func lock() {
        lockGeneration &+= 1
        idleLock?.cancel()
        idleLock = nil
        vault = nil
        query = ""
        offlinePending = false
        pendingAction = nil
        cachedActionPermit = false
    }

    /// An open panel locks itself after the app's own idle limit, as the app does.
    private func startIdleLock() {
        idleLock?.cancel()
        idleLock = Task { [weak self] in
            try? await Task.sleep(for: .seconds(AppModel.idleLockInterval))
            guard !Task.isCancelled else { return }
            self?.lock()
        }
    }

    /// Requests that already know what they want complete as soon as the vault opens.
    private func afterUnlock() async {
        switch request {
        case let .credential(credentialRequest):
            provide(credentialRequest)
        case let .registration(registration):
            await register(registration)
        case .savePassword:
            finishIfSaved()
        default:
            break
        }
    }

    /// The password iOS asks to have saved.
    public var offer: PasswordOffer? {
        guard case let .savePassword(offer) = request else { return nil }
        return offer
    }

    /// Nothing to ask when the vault has it already, as after signing in with a saved login.
    @discardableResult
    private func finishIfSaved(username: String? = nil) -> Bool {
        guard !passwordSaved, !offlinePending, device.isLinked, device.hasKeys, let vault, let offer,
              offer.isSaved(in: vault.contents, username: username) else { return false }
        passwordSaved = true
        finish.saved()
        return true
    }

    /// Saves the offered password as a new login, or as the new password of the login `id`, once the
    /// owner has said so. Nothing is kept for later: it's in the vault, or the owner sees that it isn't.
    public func savePassword(username: String, updating id: String? = nil) async {
        guard !busy, !passwordSaved, !offlinePending, device.isLinked, device.hasKeys, let offer, var vault else { return }
        error = nil
        busy = true
        defer { busy = false }
        let generation = lockGeneration
        if looksBeforeSaving {
            do {
                let result = try await device.refreshForAutoFill(vault)
                guard generation == lockGeneration else { return }
                guard case let .fresh(fresh) = result else { throw APIError.offline }
                self.vault = fresh
                vault = fresh
            } catch APIError.offline {
                error = "The password couldn't be saved. \(APIError.offline.localizedDescription)"
                return
            } catch {
                guard generation == lockGeneration else { return }
                refused(error)
                return
            }
            looksBeforeSaving = false
            if finishIfSaved(username: username) { return }
        }
        do {
            let saved = try await device.saveLogin(offer, username: username, updating: id, in: vault)
            // It's saved whatever became of this panel meanwhile, so iOS hears so even after a lock.
            passwordSaved = true
            lastSaved.remember(offer)
            if generation == lockGeneration { self.vault = saved }
            finish.saved()
        } catch {
            looksBeforeSaving = true
            guard generation == lockGeneration else { return }
            self.error = "The password couldn't be saved. \(error.localizedDescription)"
        }
    }

    /// The panel may stay open after the initial check. Refresh again at the actual click, before
    /// releasing a secret, so a rule changed while the panel was open takes effect here too.
    public func fill(_ login: LoginEntry, allowOtherSite: Bool = false) async {
        await refreshAndRelease(.login(id: login.id, allowOtherSite: allowOtherSite))
    }

    func assert(_ passkey: PasskeyEntry, clientDataHash: Data) async {
        await refreshAndRelease(.passkey(id: passkey.id, clientDataHash: clientDataHash))
    }

    private func refreshAndRelease(_ action: PendingAction) async {
        guard let vault, !offlinePending, !busy, device.isLinked, device.hasKeys else { return }
        if cachedActionPermit {
            cachedActionPermit = false
            complete(action)
            return
        }
        busy = true
        defer { busy = false }
        let generation = lockGeneration
        do {
            let result = try await device.refreshForAutoFill(vault)
            guard generation == lockGeneration else { return }
            apply(result)
            if offlinePending {
                pendingAction = action
            } else {
                complete(action)
            }
        } catch {
            refused(error)
        }
    }

    private func complete(_ action: PendingAction) {
        guard !offlinePending, device.isLinked, device.hasKeys, let vault else { return }
        switch action {
        case let .login(id, allowOtherSite):
            guard let login = vault.contents.logins.first(where: { $0.id == id && !$0.archived }) else {
                error = "That login was removed while AutoFill was open."
                return
            }
            guard AutoFillRequestHosts.canRelease(login, to: hosts, allowOtherSite: allowOtherSite) else {
                error = "That login is no longer saved for this site."
                return
            }
            Task { await device.record("login.filled", itemId: id) }
            finish.password(login.username, login.password)
        case let .passkey(id, clientDataHash):
            guard let passkey = matchingPasskeys.first(where: { $0.id == id }) else {
                error = "That passkey is no longer available for this site."
                return
            }
            completeAssertion(passkey, clientDataHash: clientDataHash)
        }
    }

    private func completeAssertion(_ current: PasskeyEntry, clientDataHash: Data) {
        do {
            let assertion = try Passkeys.assert(current, clientDataHash: Bytes(clientDataHash))
            Task { await device.record("passkey.used", itemId: current.id) }
            finish.assertion(ASPasskeyAssertionCredential(
                userHandle: Data(current.userHandle),
                relyingParty: current.rpId,
                signature: Data(assertion.signature),
                clientDataHash: clientDataHash,
                authenticatorData: Data(assertion.authenticatorData),
                credentialID: Data(current.credentialId)
            ))
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Direct password identities do not carry the requesting page, including ones left by an
    /// older build. Only passkeys can be served from a direct identity request.
    private func provide(_ credentialRequest: any ASCredentialRequest) {
        guard !offlinePending, device.isLinked, device.hasKeys, let vault else { return }
        if let passkeyRequest = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity {
            if let match = AutoFillChoice.passkey(for: identity, in: vault.contents) {
                completeAssertion(match, clientDataHash: passkeyRequest.clientDataHash)
                return
            }
        }
        finish.cancel(.credentialIdentityNotFound)
    }

    /// Creates the passkey and saves it to the vault before telling the site
    /// it exists: a passkey the vault doesn't have would be lost.
    func register(_ registration: ASPasskeyCredentialRequest) async {
        // "Try again" tapped twice, or while a save is under way, would save two passkeys.
        guard !busy, !registered, !offlinePending, device.isLinked, device.hasKeys else { return }
        guard let vault, let identity = registration.credentialIdentity as? ASPasskeyCredentialIdentity else {
            finish.cancel(.failed)
            return
        }
        // The strongest key type the site accepts, whatever order it lists them in.
        guard let algorithm = PasskeyAlgorithm.strongest(among: registration.supportedAlgorithms.map(\.rawValue)) else {
            error = "This site accepts only key types Relocker doesn't make. Relocker makes P-384 and RSA passkeys, and none on a 256-bit curve such as P-256. Sign in here with your password instead."
            return
        }
        error = nil
        busy = true
        defer { busy = false }
        let generation = lockGeneration
        let rpId = identity.relyingPartyIdentifier
        let userName = identity.userName
        let userHandle = Bytes(identity.userHandle)
        let passkey: Passkeys.NewPasskey
        do {
            // An RSA key takes a moment to make: off the main thread, so the sheet keeps drawing.
            passkey = try await Task.detached(priority: .userInitiated) {
                try Passkeys.create(algorithm: algorithm, rpId: rpId, userName: userName, userDisplayName: userName, userHandle: userHandle)
            }.value
        } catch {
            self.error = "The passkey's key couldn't be made, so nothing was created. \(error.localizedDescription)"
            return
        }
        guard generation == lockGeneration, device.isLinked, device.hasKeys else { return }
        do {
            let saved = try await device.savePasskey(passkey, in: vault)
            guard generation == lockGeneration, device.isLinked, device.hasKeys else {
                finish.cancel(.userCanceled)
                return
            }
            self.vault = saved
            registered = true
            finish.registration(ASPasskeyRegistrationCredential(
                relyingParty: identity.relyingPartyIdentifier,
                clientDataHash: registration.clientDataHash,
                credentialID: Data(passkey.credentialId),
                attestationObject: Data(passkey.attestationObject)
            ))
        } catch {
            self.error = "The passkey couldn't be saved to your vault, so it wasn't created. \(error.localizedDescription)"
        }
    }
}

/// How the view controller answers the system.
public struct ProviderCompletion {
    var password: (String, String) -> Void
    var assertion: (ASPasskeyAssertionCredential) -> Void
    var registration: (ASPasskeyRegistrationCredential) -> Void
    var saved: () -> Void
    var cancel: (ASExtensionError.Code) -> Void
    var configured: () -> Void

    public init(
        password: @escaping (String, String) -> Void,
        assertion: @escaping (ASPasskeyAssertionCredential) -> Void,
        registration: @escaping (ASPasskeyRegistrationCredential) -> Void,
        saved: @escaping () -> Void,
        cancel: @escaping (ASExtensionError.Code) -> Void,
        configured: @escaping () -> Void
    ) {
        self.password = password
        self.assertion = assertion
        self.registration = registration
        self.saved = saved
        self.cancel = cancel
        self.configured = configured
    }
}

struct ProviderView: View {
    @ObservedObject var model: ProviderModel
    private struct Confirmation {
        var login: LoginEntry
        var allowOtherSite: Bool
    }
    @State private var confirming: Confirmation?

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("Relocker")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { model.finish.cancel(.userCanceled) }
                    }
                }
        }
        .task {
            if case .configuration = model.request { return }
            await model.unlock()
        }
        #if os(macOS)
        .onReceive(DistributedNotificationCenter.default().publisher(for: Notification.Name("com.apple.screenIsLocked"))) { _ in
            model.lock()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in
            model.lock()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in
            model.lock()
        }
        #else
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidEnterBackground)) { _ in
            model.lock()
        }
        #endif
    }

    @ViewBuilder
    private var content: some View {
        if case .configuration = model.request {
            VStack(alignment: .leading, spacing: 12) {
                Text("Relocker is ready for AutoFill.").font(.headline)
                Text("Open the Relocker app to link this device and unlock it once with your master password and Secret Key. After that, AutoFill asks only for Face ID, Touch ID or your password.")
                Button("Done") { model.finish.configured() }.buttonStyle(.borderedProminent)
            }
            .padding()
        } else if model.vault == nil {
            VStack(spacing: 12) {
                if model.busy {
                    ProgressView()
                } else {
                    Button("Unlock") { Task { await model.unlock() } }.buttonStyle(.borderedProminent)
                }
                if let error = model.error {
                    Text(error).foregroundStyle(.red).font(.callout)
                }
            }
            .padding()
        } else if let offer = model.offer {
            // A new form once the server answers, so it suggests from what the vault holds now.
            SavePasswordForm(model: model, offer: offer).id(model.offlinePending)
        } else if model.offlinePending {
            VStack(alignment: .leading, spacing: 12) {
                Text("Use this device's saved copy?").font(.headline)
                Text("Relocker could not check the latest logins and site rules. A login may have changed or been removed since this device last synced.")
                if let verified = model.vault?.state.lastVerifiedSyncAt {
                    Text("Last verified: \(verified.formatted(date: .abbreviated, time: .shortened))")
                        .foregroundStyle(.secondary)
                }
                if model.busy { ProgressView() }
                if let error = model.error { Text(error).foregroundStyle(.red).font(.callout) }
                if case .registration = model.request {
                    Text("Saving a passkey needs the server. Reconnect and try again.")
                } else {
                    Button("Use saved copy once") { Task { await model.useOfflineCopy() } }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy)
                }
                Button("Try online again") { Task { await model.retryRefresh() } }
                    .disabled(model.busy)
            }
            .padding()
        } else if case let .registration(registration) = model.request {
            VStack(alignment: .leading, spacing: 12) {
                let identity = registration.credentialIdentity as? ASPasskeyCredentialIdentity
                Text("Saving a passkey for \(identity?.relyingPartyIdentifier ?? "this site")").font(.headline)
                Text(identity?.userName ?? "").foregroundStyle(.secondary)
                if model.busy { ProgressView() }
                if let error = model.error {
                    Text(error).foregroundStyle(.red).font(.callout)
                    Button("Try again") { Task { await model.register(registration) } }
                }
            }
            .padding()
        } else {
            list
        }
    }

    private var list: some View {
        List {
            if model.busy { ProgressView("Checking the latest site rules…") }
            if let error = model.error {
                Text(error).foregroundStyle(.red)
            }
            if model.isFromOtherPage {
                Label("This page isn't on a standard HTTPS connection. Relocker asks before it fills a password here.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            } else if model.isFromApp {
                Label("An app is asking for your \(names) login.", systemImage: "info.circle")
                    .foregroundStyle(.secondary)
            }
            if case let .list(_, passkeyRequest?) = model.request, !model.matchingPasskeys.isEmpty {
                Section("Passkeys") {
                    ForEach(model.matchingPasskeys) { passkey in
                        Button {
                            Task { await model.assert(passkey, clientDataHash: passkeyRequest.clientDataHash) }
                        } label: {
                            LabeledContent(passkey.rpId, value: passkey.userName)
                        }
                    }
                }
            }
            Section(model.hosts.isEmpty ? "Logins" : "For \(names)") {
                if model.matchingLogins.isEmpty {
                    Text(model.hosts.isEmpty
                         ? "iOS gave no website for this app, so Relocker can't tell which login belongs here and won't fill one."
                         : "No logins saved for this site. Search to use another.")
                        .foregroundStyle(.secondary)
                }
                ForEach(model.matchingLogins) { login in
                    Button {
                        if model.isFromOtherPage { confirming = Confirmation(login: login, allowOtherSite: false) }
                        else { Task { await model.fill(login) } }
                    } label: { LabeledContent(login.title, value: login.username) }
                }
            }
            if !model.otherLogins.isEmpty {
                Section("Other logins") {
                    ForEach(model.otherLogins) { login in
                        Button { confirming = Confirmation(login: login, allowOtherSite: true) } label: { LabeledContent(login.title, value: login.username) }
                    }
                }
            }
        }
        .searchable(text: $model.query, prompt: "Search all logins")
        .confirmationDialog(
            confirmationTitle,
            isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
            presenting: confirming
        ) { choice in
            Button("Fill \(choice.login.title)") {
                Task { await model.fill(choice.login, allowOtherSite: choice.allowOtherSite) }
            }
        } message: { choice in
            Text(confirmationMessage(for: choice))
        }
    }

    private var names: String {
        model.namedHosts.formatted(.list(type: .or))
    }

    private var confirmationTitle: String {
        guard let choice = confirming else { return "" }
        return choice.allowOtherSite ? "Use a login saved for another site?" : "Fill without a standard HTTPS connection?"
    }

    private func confirmationMessage(for choice: Confirmation) -> String {
        let site = model.hosts.isEmpty ? "this site" : names
        var parts: [String] = []
        if choice.allowOtherSite {
            parts.append("\(choice.login.title) isn't saved for \(site). Fill it only if you're sure this is the right site.")
        }
        if model.isFromOtherPage {
            parts.append("This page uses plain HTTP or an unusual port. Fill it only if you know this \(site) page.")
        }
        return parts.joined(separator: " ")
    }
}

/// Asks before the vault changes: what is saved, for which site, and whether it's a new login or the
/// new password of one that's there.
struct SavePasswordForm: View {
    @ObservedObject var model: ProviderModel
    let offer: PasswordOffer
    @State private var username: String
    /// The login to update, or nil for a new one.
    @State private var updating: String?
    @State private var showsPassword: Bool

    init(model: ProviderModel, offer: PasswordOffer, showsPassword: Bool = false) {
        self.model = model
        self.offer = offer
        _username = State(initialValue: offer.username)
        _updating = State(initialValue: model.vault.flatMap { offer.suggested(in: $0.contents)?.id })
        _showsPassword = State(initialValue: showsPassword)
    }

    private var logins: [LoginEntry] {
        model.vault.map { offer.updatable(in: $0.contents) } ?? []
    }

    /// The login chosen to be updated, if a refresh since then hasn't taken it away.
    private var chosen: LoginEntry? {
        logins.first { $0.id == updating }
    }

    var body: some View {
        Form {
            if let error = model.error {
                Section {
                    Text(error).foregroundStyle(.red)
                    Text("Try again, or show the password below and write it down before you close this.")
                        .foregroundStyle(.secondary)
                }
            }
            if model.offlinePending {
                Section {
                    Text("Relocker's server can't be reached, so this password can't be saved yet.")
                    Text("Reconnect and try again, or show the password below and write it down before you close this.")
                        .foregroundStyle(.secondary)
                    Button("Try again") { Task { await model.retryRefresh() } }
                        .disabled(model.busy)
                }
            }
            Section {
                place
                if let chosen, !chosen.username.isEmpty {
                    LabeledContent("Username", value: chosen.username)
                } else {
                    LabeledContent("Username") { usernameField }
                }
                LabeledContent("Password") {
                    HStack {
                        Text(showsPassword ? offer.password : "••••••••")
                            .fontDesign(.monospaced)
                            .multilineTextAlignment(.trailing)
                        Button(showsPassword ? "Hide" : "Show") { showsPassword.toggle() }
                            .buttonStyle(.borderless)
                    }
                }
            }
            if !model.offlinePending {
                if !logins.isEmpty {
                    Section {
                        Picker("Save as", selection: $updating) {
                            ForEach(logins) { login in
                                Text("Update \(login.title)\(login.username.isEmpty ? "" : " (\(login.username))")").tag(String?.some(login.id))
                            }
                            Text("A new login").tag(String?.none)
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                    } footer: {
                        if chosen != nil {
                            Text("This replaces the saved password, and Relocker doesn't keep the old one. Update only if the new password works.")
                        }
                    }
                }
                Section {
                    Button {
                        Task { await model.savePassword(username: username, updating: chosen?.id) }
                    } label: {
                        HStack {
                            Text(chosen == nil ? "Save Login" : "Update Password").bold()
                            if model.busy {
                                Spacer()
                                ProgressView()
                            }
                        }
                    }
                    .disabled(model.busy)
                } footer: {
                    if case .app = offer.place {
                        Text("This app didn't name a website, so AutoFill can't offer the login by itself. Add its website in Relocker on the web to change that.")
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder
    private var place: some View {
        switch offer.place {
        case let .site(host, source):
            LabeledContent("Website", value: host)
            switch source {
            case .securePage:
                EmptyView()
            case .otherPage:
                Label("This page isn't on a standard HTTPS connection. Save only if you know this site.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            case .app:
                Label("You typed this in an app that goes with this website.", systemImage: "info.circle")
                    .foregroundStyle(.secondary)
            }
        case let .app(id, name):
            LabeledContent("App", value: name)
            if name != id {
                // The name is the app's own choice. This isn't.
                LabeledContent("App ID", value: id).foregroundStyle(.secondary)
            }
        }
    }

    private var usernameField: some View {
        TextField("Username", text: $username, prompt: Text("Email or username"))
            .labelsHidden()
            .multilineTextAlignment(.trailing)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.emailAddress)
            #endif
    }
}

/// The AutoFill extension's principal class subclasses this (see project.yml),
/// so all of the logic lives in RelockerUI.
open class RelockerCredentialProviderViewController: ASCredentialProviderViewController {
    private func show(_ request: ProviderRequest) {
        let completion = ProviderCompletion(
            password: { [weak self] user, password in
                self?.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
            },
            assertion: { [weak self] credential in
                self?.extensionContext.completeAssertionRequest(using: credential)
            },
            registration: { [weak self] credential in
                self?.extensionContext.completeRegistrationRequest(using: credential)
            },
            saved: { [weak self] in
                #if os(iOS)
                if #available(iOS 26.2, *) {
                    self?.extensionContext.completeSavePasswordRequest(completionHandler: nil)
                }
                #endif
            },
            cancel: { [weak self] code in
                self?.extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
            },
            configured: { [weak self] in
                self?.extensionContext.completeExtensionConfigurationRequest()
            }
        )
        let root = ProviderView(model: ProviderModel(request: request, finish: completion))
        #if os(iOS)
        let host = UIHostingController(rootView: root)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
        host.didMove(toParent: self)
        #else
        let host = NSHostingView(rootView: root)
        host.translatesAutoresizingMaskIntoConstraints = false
        view.subviews.forEach { $0.removeFromSuperview() }
        view.addSubview(host)
        NSLayoutConstraint.activate([
            host.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.topAnchor.constraint(equalTo: view.topAnchor),
            host.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
        preferredContentSize = NSSize(width: 420, height: 480)
        #endif
    }

    #if os(macOS)
    override open func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 480))
    }
    #endif

    override open func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(.list(services: serviceIdentifiers, passkeys: nil))
    }

    override open func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        show(.list(
            services: serviceIdentifiers,
            passkeys: PasskeyListRequest(
                rpId: requestParameters.relyingPartyIdentifier,
                clientDataHash: requestParameters.clientDataHash,
                allowedCredentials: requestParameters.allowedCredentials
            )
        ))
    }

    /// Never without the owner: the keys are behind Face ID, Touch ID or a password.
    override open func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.Code.userInteractionRequired.rawValue))
    }

    override open func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        // Stale password identities from older builds still carry no requesting page.
        if credentialRequest.credentialIdentity is ASPasswordCredentialIdentity {
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.Code.credentialIdentityNotFound.rawValue))
            return
        }
        show(.credential(credentialRequest))
    }

    override open func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest else {
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.Code.failed.rawValue))
            return
        }
        show(.registration(request))
    }

    #if os(iOS)
    @available(iOS 26.2, *)
    private func offer(_ request: ASSavePasswordRequest) -> PasswordOffer? {
        PasswordOffer(
            service: request.serviceIdentifier, username: request.credential.user, password: request.credential.password,
            configuration: .fromBundle(),
            // The extension's own bundle ID is the app's, then `.autofill`.
            appBundle: Bundle.main.bundleIdentifier.map { ($0 as NSString).deletingPathExtension }
        )
    }

    /// Never saves without the owner, for the same reason, and because it changes the vault. What
    /// Relocker won't save at all, its own master password first, ends here with nothing shown. So
    /// does iOS asking by itself, as a form goes away, about the password that was just saved.
    @available(iOS 26.2, *)
    override open func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
        let offer = offer(savePasswordRequest)
        if let offer, savePasswordRequest.event == .formDidDisappear, LastSavedPassword.shared.take(offer) {
            extensionContext.completeSavePasswordRequest(completionHandler: nil)
            return
        }
        let code: ASExtensionError.Code = offer == nil ? .userCanceled : .userInteractionRequired
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    @available(iOS 26.2, *)
    override open func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        guard let offer = offer(savePasswordRequest) else {
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.Code.userCanceled.rawValue))
            return
        }
        show(.savePassword(offer))
    }
    #endif

    override open func prepareInterfaceForExtensionConfiguration() {
        show(.configuration)
    }
}
