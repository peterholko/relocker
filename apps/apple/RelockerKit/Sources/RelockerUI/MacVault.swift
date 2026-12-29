#if os(macOS)
import AppKit
import RelockerApple
import RelockerCore
import SwiftUI

/// The sidebar's groups. Each counts what it holds; archived items stay hidden everywhere.
enum VaultCategory: String, CaseIterable, Identifiable, Hashable {
    case all, favorites, logins, passkeys, codes

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: return "All Items"
        case .favorites: return "Favorites"
        case .logins: return "Logins"
        case .passkeys: return "Passkeys"
        case .codes: return "Codes"
        }
    }

    var systemImage: String {
        switch self {
        case .all: return "square.grid.2x2"
        case .favorites: return "star"
        case .logins: return "key"
        case .passkeys: return "person.badge.key"
        case .codes: return "clock"
        }
    }

    /// What the list says when this group has nothing in it.
    var emptyMessage: (title: String, detail: String) {
        switch self {
        case .all, .logins: return ("No logins", "Add logins in Relocker on the web.")
        case .favorites: return ("No favorites", "Mark items as favorites in Relocker on the web.")
        case .passkeys: return ("No passkeys", "Create a passkey at a website's sign-in, and choose Relocker to save it.")
        case .codes: return ("No codes", "Add an authenticator code to a login in Relocker on the web.")
        }
    }
}

/// One row of the list, from a login or a passkey.
struct VaultItem: Identifiable, Hashable {
    let entry: VaultEntry
    let title: String
    let subtitle: String
    /// What the monogram's colour comes from: the main website.
    let site: String
    let isPasskey: Bool
    let hasCode: Bool
    let favorite: Bool
    let searchText: String

    var id: VaultEntry { entry }

    init(login: LoginEntry) {
        let site = login.hosts.first?.host ?? ""
        entry = .login(login.id)
        title = login.title
        subtitle = login.username.isEmpty ? site : login.username
        self.site = site.isEmpty ? login.title : site
        isPasskey = false
        hasCode = login.hasTotp
        favorite = login.favorite
        searchText = "\(login.title) \(login.username) \(login.hosts.map(\.host).joined(separator: " "))"
    }

    init(passkey: PasskeyEntry) {
        entry = .passkey(passkey.id)
        title = passkey.title.isEmpty ? passkey.rpId : passkey.title
        subtitle = passkey.userName
        site = passkey.rpId
        isPasskey = true
        hasCode = false
        favorite = passkey.favorite
        searchText = "\(passkey.title) \(passkey.rpId) \(passkey.userName)"
    }

    func belongs(to category: VaultCategory) -> Bool {
        switch category {
        case .all: return true
        case .favorites: return favorite
        case .logins: return !isPasskey
        case .passkeys: return isPasskey
        case .codes: return hasCode
        }
    }
}

extension VaultContents {
    /// Everything the Mac lists, A to Z, then by account. Archived items stay hidden, as on iPhone.
    var macItems: [VaultItem] {
        let items = logins.filter { !$0.archived }.map(VaultItem.init(login:))
            + passkeys.filter { !$0.archived }.map(VaultItem.init(passkey:))
        return items.sorted {
            let order = $0.title.localizedStandardCompare($1.title)
            return order == .orderedSame ? $0.subtitle.localizedStandardCompare($1.subtitle) == .orderedAscending : order == .orderedAscending
        }
    }
}

/// The unlocked Mac window: groups in the sidebar, the items in a list, and the chosen one's
/// details. It only reads: items are added and edited on the web.
struct MacVaultScreen: View {
    @ObservedObject var model: AppModel
    @State private var category: VaultCategory
    @State private var query: String
    @State private var selection: VaultEntry?
    @FocusState private var searchFocused: Bool
    @FocusState private var listFocused: Bool

    /// The app starts at All Items with nothing selected and no search. ScreenGallery starts
    /// elsewhere, to draw those states.
    init(model: AppModel, category: VaultCategory = .all, selection: VaultEntry? = nil, query: String = "") {
        self.model = model
        _category = State(initialValue: category)
        _selection = State(initialValue: selection)
        _query = State(initialValue: query)
    }

    private var items: [VaultItem] { model.contents.macItems }

    private var shown: [VaultItem] {
        items.filter { $0.belongs(to: category) && (query.isEmpty || $0.searchText.localizedCaseInsensitiveContains(query)) }
    }

    var body: some View {
        NavigationSplitView {
            VaultSidebar(model: model, items: items, category: $category)
                .navigationSplitViewColumnWidth(min: 170, ideal: 200, max: 260)
        } content: {
            itemList
                .navigationSplitViewColumnWidth(min: 240, ideal: 290, max: 420)
        } detail: {
            detail
                .overlay(alignment: .bottom) { CopyNotice(model: model) }
        }
        .searchable(text: $query, prompt: "Search")
        .modifier(SearchFocus(focused: $searchFocused))
        // What the menus act on (RelockerCommands).
        .focusedSceneValue(\.vaultTarget, target)
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    model.touch()
                    Task { await model.sync() }
                } label: {
                    Label("Sync Now", systemImage: "arrow.clockwise")
                }
                .help("Sync now (\(MacShortcut.syncNow.symbols))")
                .disabled(model.syncing)
                Button {
                    model.lock()
                } label: {
                    Label("Lock", systemImage: "lock")
                }
                .help("Lock Relocker (\(MacShortcut.lock.symbols))")
                // The Settings window (RelockerSettings), as Relocker → Settings… opens it.
                SettingsLink {
                    Label("Settings", systemImage: "gearshape")
                }
                .help("Settings (⌘,)")
            }
        }
        .onChange(of: query) { model.touch() }
        .onChange(of: selection) { model.touch() }
        .onChange(of: category) {
            model.touch()
            if let selection, !shown.contains(where: { $0.entry == selection }) {
                self.selection = nil
            }
        }
    }

    private var target: VaultTarget {
        VaultTarget(
            login: selection.flatMap { entry in
                guard case let .login(id) = entry else { return nil }
                return model.contents.logins.first { $0.id == id }
            },
            passkey: selection.flatMap { entry in
                guard case let .passkey(id) = entry else { return nil }
                return model.contents.passkeys.first { $0.id == id }
            },
            choose: { chosen in
                category = chosen
                listFocused = true
            },
            search: {
                if #available(macOS 15.0, *) {
                    searchFocused = true
                } else {
                    // Before macOS 15 SwiftUI can't move the focus to its search field; AppKit's
                    // toolbar item can.
                    let field = NSApp.keyWindow?.toolbar?.items.lazy.compactMap { $0 as? NSSearchToolbarItem }.first
                    field?.beginSearchInteraction()
                }
            }
        )
    }

    private var itemList: some View {
        // Above the list, not in its safe area: the list is AppKit's, and a notice arriving in
        // its inset scrolls it.
        VStack(spacing: 0) {
            VaultNotices(model: model)
            if model.showsChecklist {
                FirstRunChecklist(model: model)
                Divider()
            }
            // The arrow keys move through it while it has the focus.
            List(selection: $selection) {
                ForEach(shown) { item in
                    VaultRow(item: item).tag(item.entry)
                }
            }
            .focused($listFocused)
            .overlay { emptyList }
        }
        .navigationTitle(category.title)
    }

    @ViewBuilder private var emptyList: some View {
        if items.isEmpty {
            ContentUnavailableView("No items", systemImage: "tray")
        } else if shown.isEmpty, !query.isEmpty {
            ContentUnavailableView.search(text: query)
        } else if shown.isEmpty {
            ContentUnavailableView(
                category.emptyMessage.title, systemImage: category.systemImage,
                description: Text(category.emptyMessage.detail)
            )
        }
    }

    @ViewBuilder private var detail: some View {
        if items.isEmpty {
            EmptyVault(model: model)
        } else {
            switch selection {
            case let .login(id):
                if let login = model.contents.logins.first(where: { $0.id == id }) {
                    // A new identity for each item, so a revealed password hides again on the next.
                    MacLoginDetail(model: model, login: login).id(id)
                } else {
                    NothingSelected()
                }
            case let .passkey(id):
                if let passkey = model.contents.passkeys.first(where: { $0.id == id }) {
                    MacPasskeyDetail(model: model, passkey: passkey).id(id)
                } else {
                    NothingSelected()
                }
            case nil:
                NothingSelected()
            }
        }
    }
}

// MARK: - Sidebar

struct VaultSidebar: View {
    @ObservedObject var model: AppModel
    let items: [VaultItem]
    @Binding var category: VaultCategory

    var body: some View {
        List(selection: Binding(get: { category }, set: { if let chosen = $0 { category = chosen } })) {
            Section("Vault") {
                ForEach(VaultCategory.allCases) { group in
                    Label(group.title, systemImage: group.systemImage)
                        .badge(items.filter { $0.belongs(to: group) }.count)
                        .tag(group)
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            SyncStatus(model: model)
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
        }
    }
}

/// When the vault last synced, or that it's syncing, or that the server couldn't be reached and
/// this Mac's copy is what's shown; then the server it syncs with.
struct SyncStatus: View {
    @ObservedObject var model: AppModel

    private static let relative: RelativeDateTimeFormatter = {
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .full
        formatter.dateTimeStyle = .named
        return formatter
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            TimelineView(.periodic(from: .now, by: 30)) { context in
                HStack(spacing: 6) {
                    if model.syncing {
                        ProgressView().controlSize(.mini)
                        Text("Syncing…")
                    } else if model.offline {
                        Image(systemName: "wifi.slash")
                        Text(offline(at: context.date))
                    } else {
                        Image(systemName: "checkmark.circle")
                        Text(synced(at: context.date))
                    }
                }
            }
            Text(model.origin)
                .foregroundStyle(.tertiary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var lastSync: Date? { model.vault?.state.lastSyncAt }

    private func ago(_ date: Date, from now: Date) -> String {
        now.timeIntervalSince(date) < 60 ? "just now" : Self.relative.localizedString(for: date, relativeTo: now)
    }

    private func synced(at now: Date) -> String {
        lastSync.map { "Synced \(ago($0, from: now))" } ?? "Not synced yet"
    }

    private func offline(at now: Date) -> String {
        lastSync.map { "Offline. Last synced \(ago($0, from: now))" } ?? "Offline. Showing this Mac's copy"
    }
}

// MARK: - List

struct VaultRow: View {
    let item: VaultItem

    var body: some View {
        HStack(spacing: 10) {
            Monogram(title: item.title, site: item.site, size: 30)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.title).lineLimit(1)
                Text(item.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 4)
            HStack(spacing: 5) {
                if item.isPasskey {
                    Image(systemName: "person.badge.key.fill").help("Passkey")
                }
                if item.hasCode {
                    Image(systemName: "clock.fill").help("Has an authenticator code")
                }
                if item.favorite {
                    Image(systemName: "star.fill").foregroundStyle(.yellow).help("Favorite")
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

/// What needs attention, together above the list: a lapsed or replaced link, an error, the
/// vault's warnings, and items that couldn't be read. Each in the app's own words.
struct VaultNotices: View {
    @ObservedObject var model: AppModel

    var body: some View {
        let warnings = model.vault?.state.warnings ?? []
        let unreadable = model.contents.unreadable.count
        let lapsed = model.linkProblem == .expired || model.linkProblem == .unknown
        let replaced = model.linkProblem == .replaced
        if lapsed || replaced || model.error != nil || !warnings.isEmpty || unreadable > 0 {
            VStack(spacing: 8) {
                if lapsed {
                    Callout(kind: .warning, message: "This Mac's link to Relocker lapsed. AutoFill still works from its copy; link it again to get new changes.") {
                        Button("Link again") { Task { await model.link() } }
                            .disabled(model.busy)
                    }
                }
                if replaced {
                    // After a restore on the server: this copy is stale and can't be updated.
                    Callout(kind: .error, message: "The vault on the server was replaced. Forget this Mac in Settings and link it again.")
                } else if let error = model.error {
                    Callout(kind: .warning, message: error)
                }
                ForEach(warnings, id: \.self) { warning in
                    Callout(kind: .warning, message: warning)
                }
                if unreadable > 0 {
                    Callout(kind: .error, message: unreadable == 1
                        ? "1 item couldn't be read. It may have been tampered with."
                        : "\(unreadable) items couldn't be read. They may have been tampered with.")
                }
            }
            .padding(10)
            // The window's smallest size is measured with no width at all, where the callouts'
            // text would wrap a letter to a line and make the column taller than the window.
            .frame(minWidth: 220)
            Divider()
        }
    }
}

/// After the first unlock: what's done and what's left to start using Relocker on this Mac,
/// until the owner dismisses it. Turning on AutoFill ticks itself.
struct FirstRunChecklist: View {
    @ObservedObject var model: AppModel
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(alignment: .firstTextBaseline) {
                Text("Set up this Mac").font(.headline)
                Spacer()
                Button {
                    model.dismissChecklist()
                } label: {
                    Image(systemName: "xmark")
                }
                .buttonStyle(.borderless)
                .help("Dismiss")
                .accessibilityLabel("Dismiss the checklist")
            }
            ChecklistRow(done: true, text: "Linked to \(model.origin)")
            ChecklistRow(done: true, text: "Unlocked")
            ChecklistRow(done: model.autoFillEnabled == true, text: "Turn on AutoFill") {
                if model.autoFillEnabled == false {
                    OpenAutoFillSettingsButton(model: model).controlSize(.small)
                }
            }
            ChecklistRow(done: false, text: "Try it: sign in to a site in Safari, and choose Relocker.")
            if model.autoFillEnabled == true {
                HStack {
                    Spacer()
                    Button("Done") { model.dismissChecklist() }
                        .controlSize(.small)
                }
            }
        }
        .padding(12)
        .background(scheme == .dark ? Color.white.opacity(0.05) : Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.primary.opacity(0.08)))
        .padding(10)
        // As with the notices: the window's smallest size is measured with no width at all.
        .frame(minWidth: 220)
        .modifier(KeepsAutoFillCurrent(model: model))
    }
}

struct ChecklistRow<Accessory: View>: View {
    let done: Bool
    let text: String
    @ViewBuilder var accessory: Accessory

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: done ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(done ? Color.green : Color.secondary)
            VStack(alignment: .leading, spacing: 6) {
                Text(text)
                    .foregroundStyle(done ? .secondary : .primary)
                    .fixedSize(horizontal: false, vertical: true)
                accessory
            }
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
        .accessibilityValue(done ? "Done" : "To do")
    }
}

extension ChecklistRow where Accessory == EmptyView {
    init(done: Bool, text: String) {
        self.init(done: done, text: text) { EmptyView() }
    }
}

// MARK: - Detail

/// A detail pane's frame: the item's tile, title and site at the top, its cards, and a link to
/// edit it on the web at the foot.
struct ItemDetail<Content: View>: View {
    @ObservedObject var model: AppModel
    let title: String
    let site: String
    let subtitle: String
    let favorite: Bool
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 14) {
                    Monogram(title: title, site: site, size: 56)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(title).font(.title2.weight(.semibold)).lineLimit(2)
                            if favorite {
                                Image(systemName: "star.fill")
                                    .foregroundStyle(.yellow)
                                    .help("Favorite")
                                    .accessibilityLabel("Favorite")
                            }
                        }
                        if !subtitle.isEmpty {
                            Text(subtitle).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                    }
                }
                content
                Button {
                    model.touch()
                    NSWorkspace.shared.open(model.webURL)
                } label: {
                    Label("Edit in Relocker on the web", systemImage: "arrow.up.forward.square")
                }
                .buttonStyle(.link)
                .padding(.top, 4)
            }
            .padding(24)
            .frame(maxWidth: 600, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// Rows on a rounded card, with an optional heading above it.
struct DetailCard<Content: View>: View {
    var title: String?
    @ViewBuilder var content: Content
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let title {
                Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            }
            VStack(spacing: 0) {
                content
            }
            .background(scheme == .dark ? Color.white.opacity(0.05) : Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.primary.opacity(0.08)))
        }
    }
}

/// A field's name, its value, and its buttons at the end.
struct FieldRow<Value: View, Actions: View>: View {
    let label: String
    @ViewBuilder var value: Value
    @ViewBuilder var actions: Actions

    var body: some View {
        HStack(spacing: 12) {
            Text(label)
                .foregroundStyle(.secondary)
                .frame(width: 84, alignment: .leading)
            value.frame(maxWidth: .infinity, alignment: .leading)
            actions
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .accessibilityElement(children: .contain)
    }
}

extension FieldRow where Actions == EmptyView {
    init(label: String, @ViewBuilder value: () -> Value) {
        self.init(label: label, value: value) { EmptyView() }
    }
}

struct RowDivider: View {
    var body: some View {
        Divider().padding(.leading, 12)
    }
}

/// Copies through the model, so the value stays on this Mac and the clipboard clears.
struct CopyButton: View {
    let help: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "doc.on.doc")
        }
        .buttonStyle(.borderless)
        .help(help)
        .accessibilityLabel(help)
    }
}

struct MacLoginDetail: View {
    @ObservedObject var model: AppModel
    let login: LoginEntry
    @State private var revealed = false

    private var mainSite: String { login.hosts.first?.host ?? "" }

    var body: some View {
        ItemDetail(
            model: model, title: login.title, site: mainSite.isEmpty ? login.title : mainSite,
            subtitle: mainSite, favorite: login.favorite
        ) {
            DetailCard {
                if !login.username.isEmpty {
                    FieldRow(label: "Username") {
                        Text(login.username).lineLimit(1).truncationMode(.middle)
                    } actions: {
                        CopyButton(help: "Copy username") {
                            model.copy(login.username, label: "Username", itemId: login.id, event: "login.copied")
                        }
                    }
                    RowDivider()
                }
                FieldRow(label: "Password") {
                    Text(revealed ? login.password : String(repeating: "•", count: 12))
                        .font(.body.monospaced())
                        .textSelection(.disabled)
                        .lineLimit(3)
                        .accessibilityLabel(revealed ? login.password : "Hidden")
                } actions: {
                    Button {
                        revealed.toggle()
                        model.touch()
                    } label: {
                        Image(systemName: revealed ? "eye.slash" : "eye")
                    }
                    .buttonStyle(.borderless)
                    .help(revealed ? "Hide password" : "Show password")
                    .accessibilityLabel(revealed ? "Hide password" : "Show password")
                    CopyButton(help: "Copy password") {
                        model.copy(login.password, label: "Password", itemId: login.id, event: "login.copied")
                    }
                }
                if login.hasTotp {
                    RowDivider()
                    CodeRow(model: model, login: login)
                }
            }
            if !login.hosts.isEmpty {
                DetailCard(title: login.hosts.count == 1 ? "Website" : "Websites") {
                    ForEach(Array(login.hosts.enumerated()), id: \.offset) { index, rule in
                        if index > 0 { RowDivider() }
                        WebsiteRow(model: model, host: rule.host, rule: rule.match == "domain" ? "This site and its subdomains" : "Only this address")
                    }
                }
            }
            if let notes = login.notes, !notes.isEmpty {
                DetailCard(title: "Notes") {
                    HStack(alignment: .top, spacing: 12) {
                        // Not selectable: ⌘C on a selection would skip the clipboard's clearing.
                        Text(notes)
                            .textSelection(.disabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        CopyButton(help: "Copy notes") {
                            model.copy(notes, label: "Notes", itemId: login.id, event: "login.copied")
                        }
                    }
                    .padding(12)
                }
            }
        }
        .onDisappear { revealed = false }
    }
}

/// The login's current code, three digits and three, with a ring for the seconds it has left.
struct CodeRow: View {
    @ObservedObject var model: AppModel
    let login: LoginEntry

    /// "123456" as "123 456"; an eight-digit code as four and four.
    static func grouped(_ code: String) -> String {
        guard code.count > 4 else { return code }
        let middle = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<middle]) \(code[middle...])"
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let code = login.totpCode(at: context.date) ?? ""
            FieldRow(label: "Code") {
                Text(Self.grouped(code))
                    .font(.system(.title2, design: .monospaced).weight(.medium))
                    .textSelection(.disabled)
                    .accessibilityLabel(code.map(String.init).joined(separator: " "))
            } actions: {
                CountdownRing(remaining: TOTP.secondsRemaining(context.date), period: TOTP.periodSeconds)
                CopyButton(help: "Copy code") {
                    model.copy(login.totpCode() ?? "", label: "Code", itemId: login.id, event: "totp.copied")
                }
            }
        }
    }
}

struct CountdownRing: View {
    let remaining: Int
    let period: Int

    var body: some View {
        ZStack {
            Circle().stroke(Color.secondary.opacity(0.25), lineWidth: 2.5)
            Circle()
                .trim(from: 0, to: CGFloat(remaining) / CGFloat(period))
                .stroke(remaining <= 5 ? Color.red : Color.accentColor, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                .rotationEffect(.degrees(-90))
            Text("\(remaining)").font(.system(size: 10, weight: .semibold).monospacedDigit())
        }
        .frame(width: 26, height: 26)
        .accessibilityElement()
        .accessibilityLabel("\(remaining) seconds left")
    }
}

/// A website the login is for, its match rule in words, and a button that opens it in the default browser.
struct WebsiteRow: View {
    @ObservedObject var model: AppModel
    let host: String
    let rule: String

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(host).lineLimit(1).truncationMode(.middle)
                Text(rule).font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            OpenSiteButton(model: model, host: host)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }
}

struct OpenSiteButton: View {
    @ObservedObject var model: AppModel
    let host: String

    var body: some View {
        Button("Open") {
            model.touch()
            Website.open(host)
        }
        .controlSize(.small)
        .help("Open \(host) in your browser")
    }
}

struct MacPasskeyDetail: View {
    @ObservedObject var model: AppModel
    let passkey: PasskeyEntry

    var body: some View {
        ItemDetail(
            model: model, title: passkey.title.isEmpty ? passkey.rpId : passkey.title, site: passkey.rpId,
            subtitle: "Passkey", favorite: passkey.favorite
        ) {
            DetailCard {
                FieldRow(label: "Website") {
                    Text(passkey.rpId).lineLimit(1).truncationMode(.middle)
                } actions: {
                    OpenSiteButton(model: model, host: passkey.rpId)
                }
                RowDivider()
                FieldRow(label: "Account") {
                    Text(passkey.userName).lineLimit(1).truncationMode(.middle)
                }
                if !passkey.userDisplayName.isEmpty {
                    RowDivider()
                    FieldRow(label: "Name") {
                        Text(passkey.userDisplayName).lineLimit(1)
                    }
                }
                RowDivider()
                FieldRow(label: "Key type") {
                    Text(passkey.algorithm.keyType)
                }
            }
            if !passkey.algorithm.isMade {
                Callout(kind: .warning, message: "This passkey is on a 256-bit curve, which Relocker no longer makes. It still signs in. To replace it, remove it at the website and create a new one there.")
                    .accessibilityIdentifier("passkeyOldKeyType")
            }
            Label("Use it from the website's sign-in: Relocker offers it through AutoFill.", systemImage: "person.badge.key")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }
}

/// Lets Search (⌘F) put the cursor in the toolbar's search field, where SwiftUI can (macOS 15).
struct SearchFocus: ViewModifier {
    var focused: FocusState<Bool>.Binding

    func body(content: Content) -> some View {
        if #available(macOS 15.0, *) {
            content.searchFocused(focused)
        } else {
            content
        }
    }
}

// MARK: - Empty states and the copy notice

struct NothingSelected: View {
    var body: some View {
        VStack(spacing: 14) {
            RelockerLogo(size: 64)
                .saturation(0)
                .opacity(0.25)
            Text("Choose an item")
                .font(.title3)
                .foregroundStyle(.secondary)
            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 5) {
                ForEach([MacShortcut.search, .copyPassword, .copyCode, .syncNow, .lock], id: \.title) { shortcut in
                    GridRow {
                        Text(shortcut.symbols)
                            .monospaced()
                            .gridColumnAlignment(.trailing)
                        Text(shortcut.title)
                    }
                }
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct EmptyVault: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(spacing: 14) {
            RelockerLogo(size: 72)
            Text("Your vault is empty")
                .font(.title2.weight(.semibold))
            Text("Add logins in Relocker on the web. They appear here after the next sync, and in AutoFill.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 340)
            Button("Add Logins on the Web") {
                model.touch()
                NSWorkspace.shared.open(model.webURL)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// What was copied, and the seconds until the clipboard clears it (`Clipboard.lifetime`); then,
/// for a moment, that it has.
struct CopyNotice: View {
    @ObservedObject var model: AppModel

    var body: some View {
        if let label = model.copied, let copiedAt = model.copiedAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let left = Int((Clipboard.lifetime - context.date.timeIntervalSince(copiedAt)).rounded(.up))
                HStack(spacing: 8) {
                    if left > 0 {
                        Image(systemName: "doc.on.clipboard")
                        Text("\(label) copied. Clears in \(left) \(left == 1 ? "second" : "seconds").")
                    } else {
                        Image(systemName: "checkmark.circle")
                        Text("\(label) cleared from the clipboard.")
                    }
                }
                .font(.callout)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.regularMaterial, in: Capsule())
                .overlay(Capsule().stroke(Color.primary.opacity(0.1)))
                .shadow(color: .black.opacity(0.15), radius: 6, y: 2)
                .padding(16)
                .accessibilityElement(children: .combine)
            }
        }
    }
}
#endif
