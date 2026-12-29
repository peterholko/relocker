import CryptoKit
import Foundation

public enum TOTP {
    public static let periodSeconds = 30
    public static let digits = 6

    public static func step(_ date: Date) -> Int {
        Int(floor(date.timeIntervalSince1970 / Double(periodSeconds)))
    }

    public static func secondsRemaining(_ date: Date) -> Int {
        periodSeconds - Int(date.timeIntervalSince1970) % periodSeconds
    }

    /// A stored login's seed, read leniently: sites hand out short seeds and stray bits.
    public static func parseSiteSeed(_ text: String) -> Bytes? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
        let compact = text.uppercased().filter { !$0.isWhitespace && $0 != "=" && $0 != "-" }
        guard !compact.isEmpty else { return nil }
        var bytes = Bytes()
        var buffer = 0
        var bits = 0
        for character in compact.utf8 {
            guard let value = alphabet.firstIndex(of: character) else { return nil }
            buffer = (buffer << 5) | value
            bits += 5
            if bits >= 8 {
                bytes.append(UInt8((buffer >> (bits - 8)) & 0xFF))
                bits -= 8
            }
            buffer &= (1 << bits) - 1
        }
        return bytes.count >= 8 ? bytes : nil
    }

    /// RFC 6238 with HMAC-SHA1, 30-second steps and 6 digits unless told otherwise.
    /// (Vault logins always use the defaults; the Authenticator app keeps each site's own.)
    public static func code(seed: Bytes, step: Int, digits: Int = digits, algorithm: OTPAlgorithm = .sha1) -> String {
        var counter = UInt64(step).bigEndian
        let message = withUnsafeBytes(of: &counter) { Bytes($0) }
        let mac = algorithm.mac(key: seed, message: message)
        let offset = Int(mac[mac.count - 1] & 0x0F)
        let binary = (UInt32(mac[offset] & 0x7F) << 24) | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8) | UInt32(mac[offset + 3])
        var modulus: UInt32 = 1
        for _ in 0..<digits { modulus *= 10 }
        let value = String(binary % modulus)
        return String(repeating: "0", count: digits - value.count) + value
    }
}

/// The HMAC behind a TOTP code. SHA-1 is what nearly every site uses.
public enum OTPAlgorithm: String, Codable, CaseIterable, Sendable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"

    func mac(key: Bytes, message: Bytes) -> Bytes {
        switch self {
        case .sha1:
            return Primitives.hmacSHA1(key: key, message: message)
        case .sha256:
            return Bytes(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
        case .sha512:
            return Bytes(HMAC<SHA512>.authenticationCode(for: message, using: SymmetricKey(data: key)))
        }
    }
}

public struct HostRule: Equatable, Codable {
    public var host: String
    /// `exact`: the host only. `domain`: the host and its subdomains.
    public var match: String

    public init(host: String, match: String) {
        self.host = host
        self.match = match
    }
}

public enum HostMatching {
    /// A page or service host, lowercased without a trailing dot, or nil for anything not http(s).
    public static func host(of url: URL) -> String? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(), scheme == "https" || scheme == "http",
              components.user == nil, components.password == nil,
              let host = components.host, !host.isEmpty else {
            return nil
        }
        let bracketed = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        return PublicSuffixes.canonicalHost(bracketed)
    }

    public static func normalize(_ host: String) -> String {
        var value = host.trimmingCharacters(in: .whitespaces).lowercased()
        if value.hasSuffix(".") { value.removeLast() }
        return value
    }

    /// How a login's hosts match a host: `exact` means only that hostname, including any
    /// `www.` label. A `domain` rule also allows subdomains of its host.
    public static func match(host pageHost: String, rules: [HostRule]) -> String? {
        guard let page = PublicSuffixes.canonicalHost(pageHost) else { return nil }
        var best: String?
        for rule in rules {
            guard let host = PublicSuffixes.canonicalHost(rule.host),
                  rule.match != "domain" || PublicSuffixes.isSafeDomainRule(host) else { continue }
            if page == host { return "exact" }
            if rule.match == "domain", page.hasSuffix(".\(host)") { best = "domain" }
        }
        return best
    }
}
