import AuthenticationServices
import Foundation

/// What the system shows in passkey sheets before Relocker unlocks: the site,
/// account name and item ID. Password QuickType identities are disabled because
/// a direct identity request does not tell us which page asked for the password.
/// No secret is ever stored here.
public enum AutoFillIdentities {
    public static func replace(with contents: VaultContents) async {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        var identities: [any ASCredentialIdentity] = []
        for passkey in contents.passkeys where !passkey.archived {
            identities.append(ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: passkey.rpId,
                userName: passkey.userName,
                credentialID: Data(passkey.credentialId),
                userHandle: Data(passkey.userHandle),
                recordIdentifier: passkey.id
            ))
        }
        do {
            // A full replacement also removes password identities published by older builds.
            try await store.replaceCredentialIdentities(identities)
        } catch {
            // If adding the new list fails, still try to remove old password suggestions.
            try? await store.removeAllCredentialIdentities()
        }
    }

    public static func removeAll() async {
        try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }
}

/// Where a device writes its AutoFill suggestion list. The system's store in the apps; the checks
/// use one in memory.
public protocol CredentialIdentityList: Sendable {
    func replace(with contents: VaultContents) async
    func removeAll() async
    /// Whether the owner has turned Relocker on under AutoFill & Passwords. Asking shows nothing.
    func isEnabled() async -> Bool
}

public struct SystemCredentialIdentities: CredentialIdentityList {
    public init() {}

    public func replace(with contents: VaultContents) async {
        await AutoFillIdentities.replace(with: contents)
    }

    public func removeAll() async {
        await AutoFillIdentities.removeAll()
    }

    public func isEnabled() async -> Bool {
        await ASCredentialIdentityStore.shared.state().isEnabled
    }
}

/// A website that a request is for, and who named it.
public struct RequestHost: Equatable, Sendable {
    public enum Source: Equatable, Sendable {
        /// A web page on the standard HTTPS port.
        case securePage
        /// A web page on plain HTTP or a port of its own, which can serve another application.
        case otherPage
        /// A native app. iOS gives the domain the app is associated with and no address, so there
        /// is nothing here to say how the app talks to its server.
        case app
    }

    public let host: String
    public let source: Source

    public init(host: String, source: Source) {
        self.host = host
        self.source = source
    }
}

/// A manual AutoFill list request carries a service identifier. A direct password
/// identity request does not carry the requesting page, so it cannot authorize a fill.
public enum AutoFillRequestHosts {
    public static func parse(_ services: [ASCredentialServiceIdentifier]) -> [RequestHost] {
        services.compactMap { service in
            if service.type == .domain {
                guard let host = PublicSuffixes.canonicalHost(service.identifier) else { return nil }
                return RequestHost(host: host, source: .app)
            }
            guard service.type == .URL, let url = URL(string: service.identifier),
                  let host = HostMatching.host(of: url) else { return nil }
            let standard = url.scheme?.lowercased() == "https" && (url.port == nil || url.port == 443)
            return RequestHost(host: host, source: standard ? .securePage : .otherPage)
        }
    }

    public static func canRelease(_ login: LoginEntry, to hosts: [RequestHost],
                                  allowOtherSite: Bool) -> Bool {
        guard !hosts.isEmpty else { return false }
        return allowOtherSite || hosts.contains { HostMatching.match(host: $0.host, rules: login.hosts) != nil }
    }
}

/// A passkey sheet hands back an identity the system chose from the last sync.
/// The item is checked again against the current vault before signing.
public enum AutoFillChoice {
    /// Refuse even a stale password identity published by an older app build.
    /// Its service identifier names the saved login, not the page requesting it.
    public static func login(for identity: ASPasswordCredentialIdentity, in contents: VaultContents) -> LoginEntry? {
        nil
    }

    /// The passkey, if it's still live and is the identity's own: the same relying party and
    /// credential ID, and the same record when the identity names one.
    public static func passkey(for identity: ASPasskeyCredentialIdentity, in contents: VaultContents) -> PasskeyEntry? {
        contents.passkeys.first { passkey in
            !passkey.archived
                && passkey.rpId == identity.relyingPartyIdentifier
                && Data(passkey.credentialId) == identity.credentialID
                && (identity.recordIdentifier.map { $0 == passkey.id } ?? true)
        }
    }
}
