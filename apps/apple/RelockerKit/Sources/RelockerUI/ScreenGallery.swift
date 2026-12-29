import SwiftUI

/// Every screen of the app, and the states worth looking at, by name, so they can be drawn off
/// screen into PNGs (`relocker-checks render-ui`) without a window, a signed build or a
/// screenshot. Nothing in the app uses it. It makes no data of its own: what it shows comes from
/// the model it's given.
public enum ScreenGallery {
    /// The states, in the order they're drawn. Call `prepare` before drawing each one.
    public static let names = [
        "link", "link-waiting", "first-unlock", "first-unlock-error", "locked",
        "vault", "vault-login", "vault-passkey", "vault-search-empty", "vault-copied",
        "vault-favorites", "vault-offline", "vault-notice", "vault-checklist", "vault-checklist-done",
        "settings-general", "settings-autofill-off", "settings-account", "settings-about"
    ]

    /// Sets what a state shows on the screen and nothing else: whether work is under way, an
    /// error, whether the server was reached, and the copy notice. Copying for real would touch
    /// the clipboard.
    @MainActor
    public static func prepare(_ name: String, model: AppModel) {
        model.busy = name == "link-waiting"
        switch name {
        case "first-unlock-error": model.error = "The master password or Secret Key is wrong."
        case "vault-notice": model.error = "Relocker's server is asking for a pause. Try again in a few minutes."
        default: model.error = nil
        }
        model.offline = name == "vault-offline"
        model.copied = name == "vault-copied" ? "Password" : nil
        // 18 seconds into the minute before the clipboard clears.
        model.copiedAt = name == "vault-copied" ? Date().addingTimeInterval(-18) : nil
        // Given, so drawing Settings or the checklist asks the system nothing.
        model.autoFillEnabled = name != "settings-autofill-off" && name != "vault-checklist"
        model.showsChecklist = name == "vault-checklist" || name == "vault-checklist-done"
    }

    @MainActor
    public static func view(_ name: String, model: AppModel) -> AnyView? {
        switch name {
        case "link", "link-waiting": return AnyView(LinkScreen(model: model))
        case "first-unlock", "first-unlock-error": return AnyView(FirstUnlockScreen(model: model))
        case "locked":
            #if os(macOS)
            // Given, so drawing it asks LocalAuthentication nothing: what a Mac without Touch ID shows.
            return AnyView(LockedScreen(model: model, method: .password))
            #else
            return AnyView(LockedScreen(model: model))
            #endif
        case "vault", "vault-offline", "vault-notice", "vault-checklist", "vault-checklist-done": return vault(model)
        case "vault-copied":
            // The copy notice shows over an item's details, where its Copy buttons are.
            return vault(model, selection: model.contents.logins.first { !$0.archived }.map { .login($0.id) })
        case "vault-login":
            // A login with a code and notes, when there is one: it shows the most.
            let logins = model.contents.logins.filter { !$0.archived }
            let login = logins.first { $0.hasTotp && $0.notes != nil } ?? logins.first
            return vault(model, selection: login.map { .login($0.id) })
        case "vault-passkey":
            // One Relocker no longer makes, when there is one: it carries the notice.
            let passkeys = model.contents.passkeys.filter { !$0.archived }
            let passkey = passkeys.first { !$0.algorithm.isMade } ?? passkeys.first
            return vault(model, selection: passkey.map { .passkey($0.id) })
        case "vault-search-empty": return vault(model, query: "no such site")
        case "vault-favorites": return vault(model, favorites: true)
        case "settings-general", "settings-autofill-off", "settings-account", "settings-about":
            #if os(macOS)
            let tab: SettingsTab = name == "settings-account" ? .account : name == "settings-about" ? .about : .general
            return AnyView(RelockerSettings(model: model, tab: tab))
            #else
            return AnyView(SettingsSheet(model: model))
            #endif
        default: return nil
        }
    }

    /// AutoFill's own panel, for a model that has opened.
    @MainActor
    public static func autoFill(_ model: ProviderModel) -> AnyView { AnyView(ProviderView(model: model)) }

    /// The sheet iPhone's AutoFill shows to save a password, for a model that has opened.
    @MainActor
    public static func savePassword(_ model: ProviderModel, showsPassword: Bool = false) -> AnyView? {
        model.offer.map { AnyView(SavePasswordForm(model: model, offer: $0, showsPassword: showsPassword)) }
    }

    /// The Mac's vault window or the iPhone's list, starting where a state needs it.
    @MainActor
    private static func vault(_ model: AppModel, selection: VaultEntry? = nil, query: String = "", favorites: Bool = false) -> AnyView {
        #if os(macOS)
        return AnyView(MacVaultScreen(model: model, category: favorites ? .favorites : .all, selection: selection, query: query))
        #else
        return AnyView(VaultScreen(model: model, selection: selection, query: query))
        #endif
    }
}
