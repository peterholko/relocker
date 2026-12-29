import CryptoKit
import Foundation
import RelockerCore

// Leases approved on the owner's iPhone (docs/ssh-and-agent-credentials.md, "Approving from your
// iPhone"). The Mac service prints a request as one line of text, the iPhone shows it and signs it
// behind Face ID, and the approval goes back as another line. Both lines travel through channels
// nobody trusts: a chat, a clipboard. So:
//
//   - the iPhone signs the exact bytes it decoded and showed;
//   - the Mac checks the signature against its own copy of the request, never against bytes
//     that came back;
//   - a request is written in one spelling only, and any other spelling is refused.

public struct LeaseFormatError: Error, Equatable, CustomStringConvertible, LocalizedError, Sendable {
    public let description: String
    public init(_ description: String) {
        self.description = description
    }

    public var errorDescription: String? { description }
}

enum LeaseText {
    /// Text that is safe to show on a screen where it decides something: no control or format
    /// characters (which include the ones that reorder text), no line breaks, nothing unassigned.
    static func isPlain(_ text: String, max: Int) -> Bool {
        guard !text.isEmpty, text.unicodeScalars.count <= max, text == text.trimmingCharacters(in: .whitespaces) else { return false }
        return text.unicodeScalars.allSatisfy { scalar in
            // Characters that draw nothing would let a name look blank, or like another name.
            // U+2800 is the blank braille pattern, which Unicode doesn't count among them.
            guard !scalar.properties.isDefaultIgnorableCodePoint, scalar.value != 0x2800 else { return false }
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned: return false
            case .spaceSeparator: return scalar == " "
            default: return true
            }
        }
    }

    static func isRepository(_ text: String) -> Bool {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        return parts.allSatisfy { part in
            (1...100).contains(part.utf8.count) && part != "." && part != ".."
                && part.utf8.allSatisfy { isAlphanumeric($0) || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "_") || $0 == UInt8(ascii: "-") }
        }
    }

    /// An OpenSSH SHA-256 fingerprint: "SHA256:" and 43 base64 characters, with no padding.
    static func isFingerprint(_ text: String) -> Bool {
        let prefix = "SHA256:"
        guard text.hasPrefix(prefix) else { return false }
        let rest = text.utf8.dropFirst(prefix.utf8.count)
        // 256 bits fill 42 characters and four bits of the last, which leaves that one 16 values.
        // Any other would be a second spelling of the same key.
        guard rest.count == 43, let last = rest.last, "AEIMQUYcgkosw048".utf8.contains(last) else { return false }
        return rest.allSatisfy { isAlphanumeric($0) || $0 == UInt8(ascii: "+") || $0 == UInt8(ascii: "/") }
    }

    static func isAlphanumeric(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte)
            || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte)
    }

    /// An account name on a server, as OpenSSH sends it: letters, digits, dots, dashes and
    /// underscores, starting with a letter or digit, at most 64 characters.
    static func isUser(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard (1...64).contains(bytes.count), let first = bytes.first, isAlphanumeric(first) else { return false }
        return bytes.allSatisfy { isAlphanumeric($0) || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: "_") }
    }

    /// Byte order, so that every implementation sorts the same way.
    static func before(_ left: String, _ right: String) -> Bool {
        Array(left.utf8).lexicographicallyPrecedes(Array(right.utf8))
    }

    /// The line's payload, base64url-decoded. The line is looked for inside whatever was pasted,
    /// because copying from a chat often brings the words around it along. That is safe: what the
    /// line holds is checked afterwards, whatever surrounded it. Two lines of the same kind are
    /// refused, since there would be no telling which one was meant.
    static func payload(of text: String, prefix: String, what: String) throws -> Bytes {
        let found = text.ranges(of: prefix)
        guard let start = found.first else { throw LeaseFormatError("This isn't \(what).") }
        guard found.count == 1 else { throw LeaseFormatError("There is more than one line of that kind here. Paste just one.") }
        let body = text.unicodeScalars[start.upperBound...].prefix { scalar in
            scalar.isASCII && (isAlphanumeric(UInt8(scalar.value)) || scalar == "-" || scalar == "_")
        }
        do {
            return try Encoding.fromBase64URL(String(String.UnicodeScalarView(body)))
        } catch {
            throw LeaseFormatError("The line is damaged: part of it is missing or was changed.")
        }
    }
}

/// What the Mac service asks the iPhone to approve.
public struct LeaseRequest: Equatable, Sendable {
    /// One way in to a server: the server, the account on it, and the agent SSH key. A sign-in
    /// that differs in any of the three is refused, so `deploy@vps` never lets an agent in as
    /// `admin@vps`, even where both accounts accept the same key.
    public struct Host: Equatable, Hashable, Sendable {
        /// The name the owner gave the server at the Mac. Shown, never trusted.
        public let name: String
        /// The server's host key, as OpenSSH prints it. This is what identifies the server.
        public let fingerprint: String
        /// The account the agent signs in as.
        public let user: String
        /// The agent SSH key that may sign in, as OpenSSH prints its fingerprint.
        public let key: String

        public init(name: String, fingerprint: String, user: String, key: String) {
            self.name = name
            self.fingerprint = fingerprint
            self.user = user
            self.key = key
        }

        /// The server, the account, the key: what makes two entries the same, in sorting order.
        var identity: [String] { [fingerprint, user, key] }

        static func before(_ left: Host, _ right: Host) -> Bool {
            for (a, b) in zip(left.identity, right.identity) where a != b { return LeaseText.before(a, b) }
            return false
        }
    }

    /// 2 added each server's account and agent key. A request without them is refused, on the
    /// Mac and the iPhone alike, so an approval never covers a sign-in it didn't name.
    public static let version = 2
    public static let linePrefix = "relocker-lease-request:"
    public static let nonceLength = 16
    /// The longest lease anything can approve: 7 days.
    public static let longestLease = 7 * 24 * 60 * 60
    /// How long the Mac keeps a request open for its approval: 10 minutes.
    public static let lifetime = 10 * 60
    /// The most a request's bytes may come to. The field limits below allow less than this.
    public static let maximumBytes = 32 * 1024

    /// A random number that makes this request, and so its approval, usable once.
    public let nonce: Bytes
    /// The Mac's name, to show.
    public let mac: String
    /// "owner/name", in byte order, each once.
    public let repositories: [String]
    /// In order of host key, then account, then agent key; each combination once.
    public let hosts: [Host]
    /// When the Mac made the request, in seconds since 1970.
    public let issued: Int
    /// When the lease would end, in seconds since 1970.
    public let until: Int
    /// What the Mac's own prompt would have warned about. Written by the Mac; the iPhone shows
    /// them and can't check them.
    public let warnings: [String]

    public var duration: Int { until - issued }

    /// Sorts the repositories and hosts, then checks everything. Anything out of range is refused
    /// here, on both the Mac and the iPhone.
    public init(nonce: Bytes, mac: String, repositories: [String], hosts: [Host], issued: Int, until: Int, warnings: [String] = []) throws {
        self.nonce = nonce
        self.mac = mac
        self.repositories = repositories.sorted(by: LeaseText.before)
        self.hosts = hosts.sorted(by: Host.before)
        self.issued = issued
        self.until = until
        self.warnings = warnings
        try validate()
    }

    private func validate() throws {
        guard nonce.count == Self.nonceLength else { throw LeaseFormatError("The request's number has the wrong length.") }
        guard LeaseText.isPlain(mac, max: 64) else { throw LeaseFormatError("The Mac's name isn't plain text.") }
        guard repositories.count <= 50, hosts.count <= 20 else { throw LeaseFormatError("The request lists too much.") }
        guard !repositories.isEmpty || !hosts.isEmpty else { throw LeaseFormatError("The request names no repository and no server.") }
        guard repositories.allSatisfy(LeaseText.isRepository) else { throw LeaseFormatError("A repository isn't written as owner/name.") }
        guard zip(repositories, repositories.dropFirst()).allSatisfy({ LeaseText.before($0, $1) }) else {
            throw LeaseFormatError("The repositories aren't in order, or one is listed twice.")
        }
        guard hosts.allSatisfy({
            LeaseText.isPlain($0.name, max: 64) && LeaseText.isFingerprint($0.fingerprint) && LeaseText.isUser($0.user) && LeaseText.isFingerprint($0.key)
        }) else {
            throw LeaseFormatError("A server's name, fingerprint, account or key isn't in the expected form.")
        }
        guard zip(hosts, hosts.dropFirst()).allSatisfy({ Host.before($0, $1) }) else {
            throw LeaseFormatError("The servers aren't in order, or one is listed twice.")
        }
        // 2^53 is the largest whole number JSON keeps exactly.
        guard issued > 0, until > issued, until <= 9_007_199_254_740_992 else { throw LeaseFormatError("The lease's times don't make sense.") }
        guard until - issued <= Self.longestLease else { throw LeaseFormatError("The lease is longer than 7 days.") }
        guard warnings.count <= 8, warnings.allSatisfy({ LeaseText.isPlain($0, max: 200) }) else {
            throw LeaseFormatError("A warning isn't plain text.")
        }
        // Whatever can be made can be read back: the same limit applies on the way in.
        guard bytes.count <= Self.maximumBytes else { throw LeaseFormatError("The request is too long.") }
    }

    private var json: JSONValue {
        .object([
            ("v", .number(Double(Self.version))),
            ("nonce", .string(Encoding.base64URL(nonce))),
            ("mac", .string(mac)),
            ("repositories", .array(repositories.map { .string($0) })),
            ("hosts", .array(hosts.map {
                .object([("name", .string($0.name)), ("fingerprint", .string($0.fingerprint)), ("user", .string($0.user)), ("key", .string($0.key))])
            })),
            ("issued", .number(Double(issued))),
            ("until", .number(Double(until))),
            ("warnings", .array(warnings.map { .string($0) }))
        ])
    }

    /// The request's one spelling. These are the bytes the iPhone signs.
    public var bytes: Bytes { Encoding.utf8(json.stringified()) }

    public var line: String { Self.linePrefix + Encoding.base64URL(bytes) }

    public static func parse(line: String) throws -> LeaseRequest {
        try parse(bytes: try LeaseText.payload(of: line, prefix: linePrefix, what: "a lease request from Relocker"))
    }

    /// Reads a request's bytes, from a line or from what the server carried (LeaseRelay.swift).
    public static func parse(bytes payload: Bytes) throws -> LeaseRequest {
        guard payload.count <= maximumBytes else { throw LeaseFormatError("The request is too long.") }
        guard let value = try? JSONValue.parse(payload), let entries = value.objectEntries else {
            throw LeaseFormatError("The request is damaged: part of it is missing or was changed.")
        }
        if let written = value["v"]?.intValue, written > version {
            throw LeaseFormatError("This request is in a newer form than this app understands. Update the app.")
        }
        if let written = value["v"]?.intValue, written < version {
            throw LeaseFormatError(
                "This request comes from an older Relocker on the Mac, which doesn't say which account and key may sign in. Update Relocker on the Mac and ask again.")
        }
        guard value["v"]?.intValue == version, entries.map(\.0) == ["v", "nonce", "mac", "repositories", "hosts", "issued", "until", "warnings"] else {
            throw LeaseFormatError("The request doesn't have the expected fields.")
        }
        func strings(_ key: String) throws -> [String] {
            guard let items = value[key]?.arrayValue else { throw LeaseFormatError("The request's \(key) are missing.") }
            return try items.map {
                guard let text = $0.stringValue else { throw LeaseFormatError("The request's \(key) aren't text.") }
                return text
            }
        }
        guard
            let nonceText = value["nonce"]?.stringValue, let nonce = try? Encoding.fromBase64URL(nonceText),
            let mac = value["mac"]?.stringValue,
            let hostValues = value["hosts"]?.arrayValue,
            let issued = value["issued"]?.intValue, let until = value["until"]?.intValue
        else { throw LeaseFormatError("The request doesn't have the expected fields.") }
        let hosts = try hostValues.map { host -> Host in
            guard
                host.objectEntries?.map(\.0) == ["name", "fingerprint", "user", "key"],
                let name = host["name"]?.stringValue, let fingerprint = host["fingerprint"]?.stringValue,
                let user = host["user"]?.stringValue, let key = host["key"]?.stringValue
            else { throw LeaseFormatError("A server in the request isn't in the expected form.") }
            return Host(name: name, fingerprint: fingerprint, user: user, key: key)
        }
        let request = try LeaseRequest(
            nonce: nonce, mac: mac, repositories: try strings("repositories"), hosts: hosts, issued: issued, until: until,
            warnings: try strings("warnings"))
        // One spelling only: a line that decodes to this request but was written any other way
        // (another order, a repeated field, a number spelled differently) is refused, so what is
        // shown and what is signed can't drift apart.
        guard request.bytes == payload else { throw LeaseFormatError("The request isn't written the way Relocker writes it.") }
        return request
    }
}

/// What changed since the lease this iPhone approved last. The app shows these first, so that a
/// request with something new in it never looks like a routine renewal.
public struct LeaseDifferences: Equatable, Sendable {
    /// Nothing was approved on this iPhone before.
    public let isFirst: Bool
    public let addedRepositories: [String]
    /// Ways in that weren't in the last lease. A known name with a new host key, account or agent
    /// key counts as new.
    public let addedHosts: [LeaseRequest.Host]
    public let removedRepositories: [String]
    public let removedHosts: [LeaseRequest.Host]
    /// How much longer this lease runs than the last one did, in seconds; zero if it doesn't.
    /// A lease's length is counted from when its request says it was made. The Mac only ever
    /// honours a request it made itself, minutes earlier by its own clock; the iPhone's screen
    /// shows the end date as well, and says so when a request's date doesn't fit its own clock.
    public let longerBy: Int

    /// A renewal: the same repositories and servers, for no longer than before.
    public var isSameLease: Bool {
        !isFirst && addedRepositories.isEmpty && addedHosts.isEmpty && removedRepositories.isEmpty && removedHosts.isEmpty && longerBy == 0
    }

    /// Whether anything is there that wasn't before.
    public var addsSomething: Bool { isFirst || !addedRepositories.isEmpty || !addedHosts.isEmpty || longerBy > 0 }
}

extension LeaseRequest {
    public func differences(from previous: LeaseRequest?) -> LeaseDifferences {
        guard let previous else {
            return LeaseDifferences(isFirst: true, addedRepositories: repositories, addedHosts: hosts, removedRepositories: [], removedHosts: [], longerBy: 0)
        }
        let oldRepositories = Set(previous.repositories), newRepositories = Set(repositories)
        let oldHosts = Set(previous.hosts.map(\.identity)), newHosts = Set(hosts.map(\.identity))
        return LeaseDifferences(
            isFirst: false,
            addedRepositories: repositories.filter { !oldRepositories.contains($0) },
            addedHosts: hosts.filter { !oldHosts.contains($0.identity) },
            removedRepositories: previous.repositories.filter { !newRepositories.contains($0) },
            removedHosts: previous.hosts.filter { !newHosts.contains($0.identity) },
            longerBy: max(0, duration - previous.duration))
    }
}

/// The signature an approval key makes, on the iPhone and on the Mac alike: ML-DSA-87 (FIPS 204),
/// the post-quantum signature that the Secure Enclave offers. Keys and signatures have one length.
public enum ApprovalSignature {
    public static let publicKeyLength = 2_592
    public static let length = 4_627

    /// Whether this system can make and check these signatures: iOS 26 and macOS 26, or later.
    public static var isSupported: Bool {
        if #available(iOS 26.0, macOS 26.0, *) { return true }
        return false
    }

    public static func isPublicKey(_ bytes: Bytes) -> Bool {
        guard bytes.count == publicKeyLength, #available(iOS 26.0, macOS 26.0, *) else { return false }
        return (try? MLDSA87.PublicKey(rawRepresentation: Data(bytes))) != nil
    }

    /// Whether `signature` is `publicKey`'s over `message`. A system too old to check verifies nothing.
    public static func verifies(_ signature: Bytes, over message: Bytes, publicKey: Bytes) -> Bool {
        guard
            signature.count == length, publicKey.count == publicKeyLength, #available(iOS 26.0, macOS 26.0, *),
            let key = try? MLDSA87.PublicKey(rawRepresentation: Data(publicKey))
        else { return false }
        return key.isValidSignature(Data(signature), for: Data(message))
    }
}

/// The iPhone's answer: the request's number, and a signature over the request.
public struct LeaseApproval: Equatable, Sendable {
    public static let linePrefix = "relocker-lease-approval:"
    /// v3 goes with version 2 of the request: an approval of the older form never verifies.
    private static let domain = "relocker-lease-approval-v3"

    public let nonce: Bytes
    /// An ML-DSA-87 signature: 4,627 bytes.
    public let signature: Bytes

    public init(nonce: Bytes, signature: Bytes) throws {
        guard nonce.count == LeaseRequest.nonceLength, signature.count == ApprovalSignature.length else {
            throw LeaseFormatError("The approval has the wrong length.")
        }
        self.nonce = nonce
        self.signature = signature
    }

    /// What the iPhone's key signs for a request: a label no other Relocker signature uses, a
    /// zero byte, and the SHA-512 of the request's bytes. SHA-512, so that the hash is no weaker
    /// than the signature made over it.
    public static func message(for request: LeaseRequest) -> Bytes {
        Encoding.utf8(domain) + [0] + Bytes(SHA512.hash(data: Data(request.bytes)))
    }

    public var line: String { Self.linePrefix + Encoding.base64URL(nonce + signature) }

    public static func parse(line: String) throws -> LeaseApproval {
        let payload = try LeaseText.payload(of: line, prefix: linePrefix, what: "a lease approval from Relocker on your iPhone")
        guard payload.count == LeaseRequest.nonceLength + ApprovalSignature.length else {
            throw LeaseFormatError("The approval is damaged: part of it is missing or was changed.")
        }
        return try LeaseApproval(nonce: Array(payload.prefix(LeaseRequest.nonceLength)), signature: Array(payload.dropFirst(LeaseRequest.nonceLength)))
    }

    /// Whether this approves exactly `request`, signed by the enrolled iPhone. The Mac passes its
    /// own copy of the request, so nothing that happened to the request in transit matters.
    public func approves(_ request: LeaseRequest, phoneKey: Bytes) -> Bool {
        guard Encoding.constantTimeEqual(nonce, request.nonce) else { return false }
        return ApprovalSignature.verifies(signature, over: Self.message(for: request), publicKey: phoneKey)
    }
}

/// The iPhone's approval key, as the line that carries its public half to the Mac.
public enum PhoneApprovalKey {
    public static let linePrefix = "relocker-phone-key:"

    /// `publicKey` is the key's public half: 2,592 bytes.
    public static func line(publicKey: Bytes) throws -> String {
        try check(publicKey)
        return linePrefix + Encoding.base64URL(publicKey)
    }

    public static func parse(line: String) throws -> Bytes {
        let key = try LeaseText.payload(of: line, prefix: linePrefix, what: "an approval key from Relocker on your iPhone")
        try check(key)
        return key
    }

    /// What the owner compares between the iPhone's screen and the Mac's prompt: the first 80
    /// bits of the key's SHA-256, as five groups of four.
    public static func fingerprint(publicKey: Bytes) -> String {
        let hex = Array(Encoding.hex(Array(Primitives.sha256(publicKey).prefix(10))))
        return stride(from: 0, to: hex.count, by: 4).map { String(hex[$0..<$0 + 4]) }.joined(separator: "-")
    }

    private static func check(_ key: Bytes) throws {
        guard ApprovalSignature.isSupported else { throw LeaseFormatError("Approving leases needs iOS 26 or macOS 26, or later.") }
        guard ApprovalSignature.isPublicKey(key) else { throw LeaseFormatError("This isn't an iPhone approval key.") }
    }
}
