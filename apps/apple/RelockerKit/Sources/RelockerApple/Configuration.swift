@_exported import RelockerCore
import Foundation

/// Where this build talks to and what it may share, read from Info.plist so a
/// self-hosted build changes Config/Relocker.xcconfig, not the code.
public struct RelockerConfiguration: Sendable {
    public var origin: URL
    /// `ios` or `macos`: the device type the Worker links and limits.
    public var client: String
    /// The Keychain access group the app and its AutoFill extension share.
    public var keychainGroup: String?
    /// The App Group whose container holds the encrypted cache.
    public var appGroup: String?

    public init(origin: URL, client: String, keychainGroup: String?, appGroup: String?) {
        self.origin = origin
        self.client = client
        self.keychainGroup = keychainGroup
        self.appGroup = appGroup
    }

    /// Canonical server origin (`scheme://host[:port]` with lowercase scheme/host and default port omitted).
    public static func canonicalOrigin(_ url: URL) -> String? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: true),
              let scheme = components.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let rawHost = components.host?.lowercased(), !rawHost.isEmpty else {
            return nil
        }
        let defaultPort = scheme == "https" ? 443 : 80
        let host = rawHost.contains(":") && !rawHost.hasPrefix("[") ? "[\(rawHost)]" : rawHost
        if let port = components.port, port != defaultPort {
            return "\(scheme)://\(host):\(port)"
        }
        return "\(scheme)://\(host)"
    }

    public var canonicalOrigin: String {
        Self.canonicalOrigin(origin) ?? origin.absoluteString
    }

    public static func fromBundle(_ bundle: Bundle = .main) -> RelockerConfiguration {
        func value(_ key: String) -> String? {
            (bundle.object(forInfoDictionaryKey: key) as? String).flatMap { $0.isEmpty || $0.hasPrefix("$(") ? nil : $0 }
        }
        #if os(iOS)
        let client = "ios"
        #else
        let client = "macos"
        #endif
        return RelockerConfiguration(
            // The app's Info.plist always carries the server, from Config/Relocker.xcconfig. The
            // fallback is the placeholder domain, which reaches nothing.
            origin: URL(string: value("RelockerOrigin") ?? "https://vault.example.com")!,
            client: client,
            keychainGroup: value("RelockerKeychainGroup"),
            appGroup: value("RelockerAppGroup")
        )
    }
}

/// The device's link: its token, server ID, expiry and issuing origin. Kept in the Keychain
/// without a presence check, so the app and its AutoFill extension can ask whether the device is
/// still linked before anything opens, and a revoked device wipes itself first
/// (RelockerDevice.checkLink). A legacy record without an origin is never sent to any server.
public struct DeviceRecord: Codable, Equatable, Sendable {
    public var token: String
    public var deviceId: String
    public var expiresAt: Date
    public var origin: String?
    /// This link's own name, random and made on this device each time it is linked. The server
    /// chooses `deviceId`, so it could give two links the same one. Nil in a record from before it.
    public var linkId: String?

    /// What tells this link from every other one this device has had.
    public var linkName: String { linkId ?? deviceId }

    public init(token: String, deviceId: String, expiresAt: Date, origin: String?, linkId: String? = nil) {
        self.linkId = linkId
        self.token = token
        self.deviceId = deviceId
        self.expiresAt = expiresAt
        self.origin = origin
    }

    public func matches(origin expected: String) -> Bool {
        guard !token.isEmpty, !deviceId.isEmpty,
              let origin, let url = URL(string: origin),
              let canonical = RelockerConfiguration.canonicalOrigin(url) else {
            return false
        }
        return canonical == expected
    }
}

/// Why the link stopped working. Expired or unknown keep the cache, so AutoFill keeps working until the owner links again.
public enum LinkProblem: String, Codable, Sendable {
    case expired, unknown, replaced
}
