import AuthenticationServices
import CryptoKit
import Foundation

/// A username and password that iOS asks Relocker to save, after they were typed on a site or in an
/// app. iOS says where they were typed. Everything else in it is the page's or the app's word.
public struct PasswordOffer: Equatable, Sendable {
    public enum Place: Equatable, Sendable {
        /// A site, and whether a page of it or an app that goes with it asked.
        case site(host: String, from: RequestHost.Source)
        /// An app that names no site: its App ID, and the name it goes by.
        case app(id: String, name: String)
    }

    public let place: Place
    /// As typed, without the space around it. Empty when the page asked for a password alone.
    public let username: String
    public let password: String

    /// The longest name an app's login is given.
    static let maxNameLength = 100

    /// Nil when there is nothing to save, or it can't be told where it belongs, or it is Relocker's
    /// own: the master password saved as a login would reach every device that syncs logins, the
    /// Chrome extension among them. `appBundle` is the Relocker app's bundle ID, which Relocker OTP's
    /// and the AutoFill extension's begin with.
    public init?(
        service: ASCredentialServiceIdentifier, username: String, password: String,
        configuration: RelockerConfiguration, appBundle: String?
    ) {
        guard !password.isEmpty else { return nil }
        if #available(iOS 26.2, macOS 26.2, *), service.type == .app {
            // iOS writes it as `app://TEAMID.bundle.id`.
            let scheme = "app://"
            let id = service.identifier.hasPrefix(scheme) ? String(service.identifier.dropFirst(scheme.count)) : service.identifier
            guard !id.isEmpty, !Self.isRelocker(appID: id, appBundle: appBundle) else { return nil }
            place = .app(id: id, name: Self.name(service.displayName, otherwise: id))
        } else {
            guard let site = AutoFillRequestHosts.parse([service]).first,
                  site.host != HostMatching.host(of: configuration.origin) else { return nil }
            place = .site(host: site.host, from: site.source)
        }
        self.username = Self.trimmed(username)
        self.password = password
    }

    /// An App ID is the team's ID, a dot, then the bundle ID.
    private static func isRelocker(appID: String, appBundle: String?) -> Bool {
        guard let appBundle, !appBundle.isEmpty else { return false }
        let bundle = appID.split(separator: ".", maxSplits: 1).last.map(String.init) ?? appID
        return [appID, bundle].contains { $0 == appBundle || $0.hasPrefix("\(appBundle).") }
    }

    /// The app chose this name, so it's kept to one short line.
    private static func name(_ given: String?, otherwise id: String) -> String {
        let line = (given ?? "").components(separatedBy: .controlCharacters.union(.newlines)).joined(separator: " ")
        let name = String(trimmed(line).prefix(maxNameLength))
        return name.isEmpty ? id : name
    }

    private static func trimmed(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The same username, as nearly every site compares them.
    private static func same(_ left: String, _ right: String) -> Bool {
        trimmed(left).caseInsensitiveCompare(trimmed(right)) == .orderedSame
    }

    /// The same characters exactly. Swift's `==` also matches other spellings of an accented letter,
    /// which a site takes for a different password.
    private static func identical(_ left: String, _ right: String) -> Bool {
        left.unicodeScalars.elementsEqual(right.unicodeScalars)
    }

    /// The logins this could be the new password of: saved for this site, with the same username or
    /// with none on one side. Never any for an app, which could give itself any name.
    public func updatable(in contents: VaultContents) -> [LoginEntry] {
        guard case let .site(host, _) = place else { return [] }
        return contents.logins.filter { login in
            !login.archived && HostMatching.match(host: host, rules: login.hosts) != nil
                && (username.isEmpty || login.username.isEmpty || Self.same(login.username, username))
        }
    }

    /// The one to suggest updating: the login with this very username, or the only one there is.
    public func suggested(in contents: VaultContents) -> LoginEntry? {
        let logins = updatable(in: contents)
        if !username.isEmpty, let match = logins.first(where: { Self.same($0.username, username) }) { return match }
        return logins.count == 1 ? logins[0] : nil
    }

    /// Whether the vault already has it: there is nothing to ask then. `username` is what the owner
    /// made of the username, if they changed it.
    public func isSaved(in contents: VaultContents, username edited: String? = nil) -> Bool {
        let username = edited ?? self.username
        return contents.logins.contains { login in
            guard !login.archived, Self.identical(login.password, password),
                  username.isEmpty || Self.same(login.username, username) else { return false }
            switch place {
            case let .site(host, _): return HostMatching.match(host: host, rules: login.hosts) != nil
            case let .app(_, name): return login.hosts.isEmpty && login.title == name
            }
        }
    }

    /// A new login, as the web app makes one for a site: named after the host, and for its subdomains
    /// too unless the host is one that different owners share.
    public func payload(username: String) -> JSONValue {
        let title: String
        let hosts: [JSONValue]
        switch place {
        case let .site(host, _):
            title = host
            let match = PublicSuffixes.isSafeDomainRule(host) ? "domain" : "exact"
            hosts = [.object([("host", .string(host)), ("match", .string(match))])]
        case let .app(_, name):
            title = name
            hosts = []
        }
        return .object([
            ("v", 1), ("type", "login"), ("title", .string(title)), ("favorite", false), ("archived", false),
            ("hosts", .array(hosts)), ("username", .string(Self.trimmed(username))), ("password", .string(password))
        ])
    }

    /// A saved login with this password. Everything else in it stays, whatever it holds; the username
    /// is filled in only where there was none.
    public func updating(_ login: JSONValue, username: String) -> JSONValue {
        let changed = login.setting("password", .string(password))
        guard changed["username"]?.stringValue?.isEmpty == true else { return changed }
        return changed.setting("username", .string(Self.trimmed(username)))
    }
}

/// The password saved last, for a few minutes and in this process's memory alone. With a strong
/// password iOS asks twice: when it's filled, then by itself once the form is sent. This answers the
/// second time, so the owner isn't asked for Face ID to be told that nothing is left to do. It holds
/// a keyed digest, not the password.
public final class LastSavedPassword: @unchecked Sendable {
    public static let shared = LastSavedPassword()
    static let lifetime: TimeInterval = 5 * 60

    private let lock = NSLock()
    private let key = SymmetricKey(size: .bits256)
    private let now: () -> Date
    private var saved: (digest: Data, at: Date)?

    public init(now: @escaping () -> Date = { Date() }) {
        self.now = now
    }

    public func remember(_ offer: PasswordOffer) {
        lock.withLock { saved = (digest(offer), now()) }
    }

    /// Whether this very offer was just saved. True once only: asked again, the vault itself answers.
    public func take(_ offer: PasswordOffer) -> Bool {
        lock.withLock {
            guard let last = saved else { return false }
            let age = now().timeIntervalSince(last.at)
            guard age >= 0, age < Self.lifetime else {
                saved = nil
                return false
            }
            guard last.digest == digest(offer) else { return false }
            saved = nil
            return true
        }
    }

    private func digest(_ offer: PasswordOffer) -> Data {
        let place: [String]
        switch offer.place {
        case let .site(host, _): place = ["site", host]
        case let .app(id, _): place = ["app", id]
        }
        var hmac = HMAC<SHA256>(key: key)
        // Each part's length goes first, so no two offers run together into the same bytes.
        for part in place + [offer.username, offer.password] {
            let bytes = Data(part.utf8)
            withUnsafeBytes(of: UInt64(bytes.count).littleEndian) { hmac.update(data: Data($0)) }
            hmac.update(data: bytes)
        }
        return Data(hmac.finalize())
    }
}
