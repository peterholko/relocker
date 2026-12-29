import Foundation
import RelockerCore

/// What the Authenticator can refuse, in words its screens show as they are.
public enum AuthenticatorError: Error, Equatable, LocalizedError {
    case invalidSetup(String)
    case invalidBackup(String)
    case wrongBackupKey
    case unreadableStore
    case storeNotRead

    public var errorDescription: String? {
        switch self {
        case let .invalidSetup(message), let .invalidBackup(message):
            return message
        case .wrongBackupKey:
            return "That backup key doesn't open this backup."
        case .unreadableStore:
            return "The saved accounts can't be opened on this iPhone."
        case .storeNotRead:
            return "Your saved accounts couldn't be read just now. Nothing was changed. Try again."
        }
    }
}

/// One site's time-based code (RFC 6238). The seed never leaves the encrypted
/// local store or an encrypted backup.
public struct OTPAccount: Codable, Equatable, Identifiable, Sendable {
    public static let digitRange = 6...8
    public static let periodRange = 10...300
    public static let seedLengthRange = 8...128
    public static let maxLabelLength = 200
    public static let maxGroupLength = 30

    public var id: UUID
    /// The service, such as "Relocker" or "GitHub". May be empty when the name says it all.
    public var issuer: String
    /// The account at that service, usually a username or email address.
    public var name: String
    /// The seed as canonical RFC 4648 Base32: uppercase, no padding.
    public var secret: String
    public var algorithm: OTPAlgorithm
    public var digits: Int
    public var period: Int
    public var added: Date
    /// The group it's in, by name, or none. Stores and backups from before groups don't have it.
    public var group: String?

    public init(
        id: UUID = UUID(),
        issuer: String,
        name: String,
        seed: Bytes,
        algorithm: OTPAlgorithm = .sha1,
        digits: Int = 6,
        period: Int = 30,
        added: Date = Date(),
        group: String? = nil
    ) {
        self.id = id
        self.issuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        self.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        self.secret = Encoding.base32(seed)
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
        // Whole seconds, as the sealed store and backups record it.
        self.added = Date(timeIntervalSince1970: floor(added.timeIntervalSince1970))
        self.group = group
    }

    public var title: String { issuer.isEmpty ? name : issuer }
    public var subtitle: String { issuer.isEmpty ? "" : name }

    public var seed: Bytes { (try? Encoding.fromBase32(secret)) ?? [] }

    public func code(at date: Date) -> String {
        let step = Int(floor(date.timeIntervalSince1970 / Double(period)))
        return TOTP.code(seed: seed, step: step, digits: digits, algorithm: algorithm)
    }

    public func secondsRemaining(at date: Date) -> Int {
        period - Int(floor(date.timeIntervalSince1970)) % period
    }

    /// True when both produce the same codes, whatever they're called.
    public func makesSameCodes(as other: OTPAccount) -> Bool {
        Encoding.constantTimeEqual(seed, other.seed) && algorithm == other.algorithm
            && digits == other.digits && period == other.period
    }

    static func isGroupName(_ name: String) -> Bool {
        !name.isEmpty && name.count <= maxGroupLength && !name.contains(where: \.isNewline)
            && name == name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Everything a saved account must satisfy. Checked on every save and on every restored entry.
    public func validate() throws {
        guard !title.isEmpty else {
            throw AuthenticatorError.invalidSetup("Give the account a name.")
        }
        guard issuer.count <= Self.maxLabelLength, name.count <= Self.maxLabelLength else {
            throw AuthenticatorError.invalidSetup("Names can be at most \(Self.maxLabelLength) characters.")
        }
        guard (try? Encoding.fromBase32(secret)).map({ Self.seedLengthRange.contains($0.count) }) == true else {
            throw AuthenticatorError.invalidSetup("The setup key isn't valid.")
        }
        guard Self.digitRange.contains(digits) else {
            throw AuthenticatorError.invalidSetup("Codes must have 6 to 8 digits.")
        }
        guard Self.periodRange.contains(period) else {
            throw AuthenticatorError.invalidSetup("Codes must change every 10 to 300 seconds.")
        }
        guard group.map(Self.isGroupName) ?? true else {
            throw AuthenticatorError.invalidSetup("The account's group has a name that isn't valid.")
        }
    }
}

extension OTPAccount {
    /// A setup key typed or pasted by hand: Base32 in any case, spaces and hyphens allowed.
    public static func manual(
        issuer: String,
        name: String,
        setupKey: String,
        algorithm: OTPAlgorithm = .sha1,
        digits: Int = 6,
        period: Int = 30
    ) throws -> OTPAccount {
        guard let seed = TOTP.parseSiteSeed(setupKey), seedLengthRange.contains(seed.count) else {
            throw AuthenticatorError.invalidSetup("That setup key isn't valid. It's usually 16 or 32 letters and digits from 2 to 7.")
        }
        let account = OTPAccount(issuer: issuer, name: name, seed: seed, algorithm: algorithm, digits: digits, period: period)
        try account.validate()
        return account
    }

    /// An `otpauth://totp/...` link, as a site's setup QR code holds it. The names may be empty;
    /// the caller asks for one before saving.
    public static func parse(setupLink text: String) throws -> OTPAccount {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.hasPrefix("otpauth-migration:") {
            throw AuthenticatorError.invalidSetup(
                "That's another authenticator's export code, which isn't supported. Add each account from its own setup code."
            )
        }
        // Some sites put raw spaces in the label, which URLComponents refuses.
        guard lower.hasPrefix("otpauth://"),
              let components = URLComponents(string: trimmed.replacingOccurrences(of: " ", with: "%20")) else {
            throw AuthenticatorError.invalidSetup("That isn't an authenticator setup code.")
        }
        switch components.host?.lowercased() {
        case "totp":
            break
        case "hotp":
            throw AuthenticatorError.invalidSetup("Counter-based (HOTP) codes aren't supported, only time-based ones.")
        default:
            throw AuthenticatorError.invalidSetup("That isn't an authenticator setup code.")
        }

        var parameters: [String: String] = [:]
        for item in components.queryItems ?? [] {
            let key = item.name.lowercased()
            guard parameters[key] == nil else {
                throw AuthenticatorError.invalidSetup("The setup code repeats its \(item.name) setting.")
            }
            parameters[key] = item.value ?? ""
        }

        var label = components.path
        if label.hasPrefix("/") { label.removeFirst() }
        var labelIssuer = ""
        var name = label
        if let colon = label.firstIndex(of: ":") {
            labelIssuer = String(label[..<colon])
            name = String(label[label.index(after: colon)...])
        }
        let issuerParameter = parameters["issuer"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let issuer = issuerParameter.isEmpty ? labelIssuer : issuerParameter

        guard let secret = parameters["secret"], let seed = TOTP.parseSiteSeed(secret),
              seedLengthRange.contains(seed.count) else {
            throw AuthenticatorError.invalidSetup("The setup code has no valid secret.")
        }
        var algorithm = OTPAlgorithm.sha1
        if let value = parameters["algorithm"] {
            guard let parsed = OTPAlgorithm(rawValue: value.uppercased()) else {
                throw AuthenticatorError.invalidSetup("The setup code uses an algorithm (\(value)) that isn't supported.")
            }
            algorithm = parsed
        }
        var digits = 6
        if let value = parameters["digits"] {
            guard let parsed = Int(value), digitRange.contains(parsed) else {
                throw AuthenticatorError.invalidSetup("The setup code asks for \(value)-digit codes; 6 to 8 are supported.")
            }
            digits = parsed
        }
        var period = 30
        if let value = parameters["period"] {
            guard let parsed = Int(value), periodRange.contains(parsed) else {
                throw AuthenticatorError.invalidSetup("The setup code's period (\(value) seconds) isn't supported.")
            }
            period = parsed
        }
        let account = OTPAccount(issuer: issuer, name: name, seed: seed, algorithm: algorithm, digits: digits, period: period)
        guard account.issuer.count <= maxLabelLength, account.name.count <= maxLabelLength else {
            throw AuthenticatorError.invalidSetup("The setup code's names are too long.")
        }
        return account
    }
}
