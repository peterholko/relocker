#if os(macOS)
import AppKit
import RelockerCore
import SwiftUI

/// A key and its modifiers, with the title of the command it runs. The menus and the "Choose an
/// item" hints read them from here, so the two can't disagree.
public struct MacShortcut: Equatable, Sendable {
    public let title: String
    public let key: Character
    public let modifiers: EventModifiers

    var keyboardShortcut: KeyboardShortcut {
        KeyboardShortcut(KeyEquivalent(key), modifiers: modifiers)
    }

    /// As the menus write it: ⌃⌥⇧⌘, in that order, then the key.
    public var symbols: String {
        var text = ""
        if modifiers.contains(.control) { text += "⌃" }
        if modifiers.contains(.option) { text += "⌥" }
        if modifiers.contains(.shift) { text += "⇧" }
        if modifiers.contains(.command) { text += "⌘" }
        return text + String(key).uppercased()
    }

    public static let copyPassword = MacShortcut(title: "Copy Password", key: "c", modifiers: [.command, .shift])
    public static let copyUsername = MacShortcut(title: "Copy Username", key: "c", modifiers: [.command, .option])
    public static let copyCode = MacShortcut(title: "Copy Code", key: "c", modifiers: [.command, .control])
    public static let openWebsite = MacShortcut(title: "Open Website", key: "o", modifiers: .command)
    public static let syncNow = MacShortcut(title: "Sync Now", key: "r", modifiers: .command)
    public static let lock = MacShortcut(title: "Lock Relocker", key: "l", modifiers: [.command, .control])
    public static let search = MacShortcut(title: "Search", key: "f", modifiers: .command)

    /// ⌘1 to ⌘5, for the sidebar's groups in their order.
    static func category(_ index: Int) -> MacShortcut {
        MacShortcut(title: VaultCategory.allCases[index].title, key: Character("\(index + 1)"), modifiers: .command)
    }

    /// Every shortcut the app adds.
    public static var all: [MacShortcut] {
        [copyPassword, copyUsername, copyCode, openWebsite, syncNow, lock, search]
            + VaultCategory.allCases.indices.map(category)
    }
}

/// What the menus act on: the vault window in front, its chosen item, and how to move its
/// sidebar and search. Only an unlocked vault window offers it, so with the vault locked, or no
/// window open, the commands are greyed out.
struct VaultTarget {
    var login: LoginEntry?
    var passkey: PasskeyEntry?
    var choose: (VaultCategory) -> Void
    var search: () -> Void

    /// The website Open Website opens: a login's first, or a passkey's.
    var site: String? {
        login?.hosts.first?.host ?? passkey?.rpId
    }
}

private struct VaultTargetKey: FocusedValueKey {
    typealias Value = VaultTarget
}

extension FocusedValues {
    var vaultTarget: VaultTarget? {
        get { self[VaultTargetKey.self] }
        set { self[VaultTargetKey.self] = newValue }
    }
}

/// The Mac app's menus: Lock in the app menu, Sync Now in File, Search in Edit, the sidebar's
/// groups in View, and an Item menu for the chosen item. Each command counts as use, so it holds
/// off the idle lock, and acts only while the vault is unlocked.
public struct RelockerCommands: Commands {
    @ObservedObject var model: AppModel
    @FocusedValue(\.vaultTarget) private var target

    public init(model: AppModel) {
        self.model = model
    }

    private var unlocked: Bool { model.vault != nil }
    /// The window's target, only while the vault is open.
    private var open: VaultTarget? { unlocked ? target : nil }

    public var body: some Commands {
        CommandGroup(after: .appInfo) {
            Button(MacShortcut.lock.title) { model.lock() }
                .keyboardShortcut(MacShortcut.lock.keyboardShortcut)
                .disabled(!unlocked)
        }
        CommandGroup(after: .newItem) {
            Button(MacShortcut.syncNow.title) {
                model.touch()
                Task { await model.sync() }
            }
            .keyboardShortcut(MacShortcut.syncNow.keyboardShortcut)
            .disabled(!unlocked || model.syncing)
        }
        // In place of the text-editing commands (Find, Spelling and the rest), which a read-only
        // app has no use for, and whose Find would take ⌘F from the search field.
        CommandGroup(replacing: .textEditing) {
            Button(MacShortcut.search.title) {
                model.touch()
                open?.search()
            }
            .keyboardShortcut(MacShortcut.search.keyboardShortcut)
            .disabled(open == nil)
        }
        CommandGroup(before: .sidebar) {
            ForEach(VaultCategory.allCases.indices, id: \.self) { index in
                let shortcut = MacShortcut.category(index)
                Button(shortcut.title) { open?.choose(VaultCategory.allCases[index]) }
                    .keyboardShortcut(shortcut.keyboardShortcut)
                    .disabled(open == nil)
            }
            Divider()
        }
        CommandMenu("Item") {
            let login = open?.login
            Button(MacShortcut.copyPassword.title) {
                guard let login else { return }
                model.copy(login.password, label: "Password", itemId: login.id, event: "login.copied")
            }
            .keyboardShortcut(MacShortcut.copyPassword.keyboardShortcut)
            .disabled(login == nil)
            Button(MacShortcut.copyUsername.title) {
                guard let login, !login.username.isEmpty else { return }
                model.copy(login.username, label: "Username", itemId: login.id, event: "login.copied")
            }
            .keyboardShortcut(MacShortcut.copyUsername.keyboardShortcut)
            .disabled(login?.username.isEmpty ?? true)
            Button(MacShortcut.copyCode.title) {
                guard let login, let code = login.totpCode() else { return }
                model.copy(code, label: "Code", itemId: login.id, event: "totp.copied")
            }
            .keyboardShortcut(MacShortcut.copyCode.keyboardShortcut)
            .disabled(!(login?.hasTotp ?? false))
            Divider()
            Button(MacShortcut.openWebsite.title) {
                guard let site = open?.site else { return }
                model.touch()
                Website.open(site)
            }
            .keyboardShortcut(MacShortcut.openWebsite.keyboardShortcut)
            .disabled(open?.site == nil)
        }
    }
}

/// Opens a site in the default browser, always over HTTPS and only for a valid canonical hostname.
enum Website {
    static func open(_ host: String) {
        guard let canonical = PublicSuffixes.canonicalHost(host),
              let url = URL(string: "https://\(canonical)/") else {
            return
        }
        NSWorkspace.shared.open(url)
    }
}
#endif
