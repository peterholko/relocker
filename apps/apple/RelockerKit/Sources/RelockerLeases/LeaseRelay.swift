import CryptoKit
import Foundation
import RelockerCore

// Lease requests and approvals carried by the owner's own server, with nothing copied or pasted
// (docs/ssh-and-agent-credentials.md, "Approving from your iPhone"). The server is trusted with
// nothing: what decides is still the iPhone's signature over the exact request the Mac is holding
// (LeaseApproval.swift). This file only keeps what is carried private:
//
//   - the iPhone has a second key, for sealing, and offers both public halves to the Mac, which
//     takes them only if their fingerprint is the one the owner typed from the iPhone's screen;
//   - the Mac seals each request to that key, and the iPhone seals its answer under a key that
//     only the two of them can derive, for that request alone;
//   - sizes give away little: a request is padded, and an approval and a decline are the same
//     length.

/// The iPhone's two public keys, as it offers them to the Mac: the one that approves leases, and
/// the one that requests are sealed to.
public struct PhoneOffer: Equatable, Sendable {
    /// An ML-KEM-1024 public key (FIPS 203).
    public static let sealingKeyLength = 1_568
    public static let length = ApprovalSignature.publicKeyLength + sealingKeyLength
    private static let domain = "relocker-phone-offer-v1"
    private static let fingerprintLength = 20

    /// ML-DSA-87, in the iPhone's Secure Enclave and behind Face ID.
    public let approvalKey: Bytes
    /// ML-KEM-1024. It opens requests and can approve nothing.
    public let sealingKey: Bytes

    public init(approvalKey: Bytes, sealingKey: Bytes) throws {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw LeaseFormatError("Approving leases needs iOS 26 or macOS 26, or later.") }
        guard ApprovalSignature.isPublicKey(approvalKey) else { throw LeaseFormatError("This isn't an iPhone approval key.") }
        // CryptoKit takes any bytes of the right length as a key, and makes the check FIPS 203 asks
        // for only when the key is used. So it is used once, here: a key that can't work is refused
        // when it is enrolled, not at every request after that.
        guard sealingKey.count == Self.sealingKeyLength,
            let key = try? MLKEM1024.PublicKey(rawRepresentation: Data(sealingKey)), (try? key.encapsulate()) != nil
        else { throw LeaseFormatError("This isn't an iPhone sealing key.") }
        self.approvalKey = approvalKey
        self.sealingKey = sealingKey
    }

    public var bytes: Bytes { approvalKey + sealingKey }

    public static func parse(bytes: Bytes) throws -> PhoneOffer {
        guard bytes.count == length else { throw LeaseFormatError("The iPhone's keys are damaged: part of them is missing or was changed.") }
        return try PhoneOffer(
            approvalKey: Array(bytes.prefix(ApprovalSignature.publicKeyLength)), sealingKey: Array(bytes.dropFirst(ApprovalSignature.publicKeyLength)))
    }

    /// What the owner types at the Mac from the iPhone's screen: the first 100 bits of a SHA-256
    /// over both keys, as five groups of four letters and digits.
    public var fingerprint: String {
        let hash = Primitives.sha256(Encoding.utf8(Self.domain) + [0] + bytes)
        let text = Array(Encoding.base32(Array(hash.prefix(13))).prefix(Self.fingerprintLength))
        return stride(from: 0, to: text.count, by: 4).map { String(text[$0..<$0 + 4]) }.joined(separator: "-")
    }

    /// Whether `typed` is this offer's fingerprint. Case, spaces and dashes don't matter. All of
    /// it has to be there: this is what stops a server from putting its own keys in.
    public func matches(typed: String) throws -> Bool {
        let letters = typed.uppercased().unicodeScalars.filter { $0 != "-" && !CharacterSet.whitespacesAndNewlines.contains($0) }
        guard letters.count == Self.fingerprintLength else {
            throw LeaseFormatError("The fingerprint has \(Self.fingerprintLength) letters and digits. You typed \(letters.count).")
        }
        guard letters.allSatisfy({ ("A"..."Z").contains($0) || ("2"..."7").contains($0) }) else {
            throw LeaseFormatError("The fingerprint uses only the letters A to Z and the digits 2 to 7. What looks like 0 is the letter O, and what looks like 1 is I or L.")
        }
        return Encoding.constantTimeEqual(Encoding.utf8(String(String.UnicodeScalarView(letters))), Encoding.utf8(fingerprint.replacingOccurrences(of: "-", with: "")))
    }
}

/// What the iPhone sends back.
public enum LeaseAnswer: Equatable, Sendable {
    case approved(LeaseApproval)
    case declined
}

/// Seals and opens the answer to one request. The Mac gets it when it seals the request, and the
/// iPhone when it opens it, so nobody else can answer, or tell what the answer was.
public struct LeaseAnswerKey: Equatable, Sendable {
    /// A kind, and room for an approval, whether or not there is one.
    private static let plainLength = 1 + LeaseRequest.nonceLength + ApprovalSignature.length
    public static let sealedLength = Primitives.nonceLength + plainLength + Primitives.tagLength
    private static let approved: UInt8 = 1, declined: UInt8 = 2

    private let key: Bytes

    fileprivate init(key: Bytes) {
        self.key = key
    }

    public func seal(_ answer: LeaseAnswer) throws -> Bytes {
        let plain: Bytes
        switch answer {
        case let .approved(approval): plain = [Self.approved] + approval.nonce + approval.signature
        case .declined: plain = [Self.declined] + Bytes(repeating: 0, count: Self.plainLength - 1)
        }
        return try Primitives.aesGCMSeal(key: key, plaintext: plain, aad: LeaseRelay.answerLabel)
    }

    /// Throws for anything the iPhone didn't seal for this request. The Mac must treat that as no
    /// answer, never as a decline. An approval read here is still to be checked against the
    /// request and the enrolled key, as a pasted one is.
    public func open(_ sealed: Bytes) throws -> LeaseAnswer {
        guard sealed.count == Self.sealedLength, let plain = try? Primitives.aesGCMOpen(key: key, sealed: sealed, aad: LeaseRelay.answerLabel),
            plain.count == Self.plainLength
        else { throw LeaseFormatError("The answer isn't one your iPhone made for this request.") }
        let content = Array(plain.dropFirst())
        switch plain[0] {
        case Self.approved:
            return .approved(
                try LeaseApproval(nonce: Array(content.prefix(LeaseRequest.nonceLength)), signature: Array(content.dropFirst(LeaseRequest.nonceLength))))
        case Self.declined where content.allSatisfy({ $0 == 0 }):
            return .declined
        default:
            throw LeaseFormatError("The answer is in a form this Relocker doesn't understand.")
        }
    }
}

/// Seals requests to the iPhone, and opens them there.
public enum LeaseRelay {
    /// A request is padded to a multiple of this, so its sealed length says little about it.
    static let paddingBlock = 1_024
    private static let encapsulatedLength = 1_568
    private static let lengthPrefix = 4
    private static let requestLabel = Encoding.utf8("relocker-lease-relay-v1 request")
    static let answerLabel = Encoding.utf8("relocker-lease-relay-v1 answer")

    /// The shortest and longest a sealed request can be, for the server's limits and for refusing
    /// anything else before working on it.
    public static let sealedLengths = sealedLength(forPlain: 0)...sealedLength(forPlain: LeaseRequest.maximumBytes)

    private static func paddedLength(forPlain count: Int) -> Int {
        (lengthPrefix + count + paddingBlock - 1) / paddingBlock * paddingBlock
    }

    private static func sealedLength(forPlain count: Int) -> Int {
        encapsulatedLength + Primitives.nonceLength + paddedLength(forPlain: count) + Primitives.tagLength
    }

    /// Two keys, for the request and its answer. The salt names everything that was agreed on: this
    /// encapsulation, and both of the iPhone's keys.
    private static func keys(shared: SymmetricKey, encapsulated: Bytes, offer: PhoneOffer) -> (request: Bytes, answer: LeaseAnswerKey) {
        let secret = shared.withUnsafeBytes { Bytes($0) }, salt = encapsulated + offer.bytes
        return (
            Primitives.hkdfSHA256(secret, salt: salt, info: requestLabel),
            LeaseAnswerKey(key: Primitives.hkdfSHA256(secret, salt: salt, info: answerLabel))
        )
    }

    /// At the Mac: seals `request` to the enrolled iPhone. Keep the answer key for as long as the
    /// request is waiting, in memory only.
    @available(iOS 26.0, macOS 26.0, *)
    public static func seal(_ request: LeaseRequest, for offer: PhoneOffer) throws -> (sealed: Bytes, answerKey: LeaseAnswerKey) {
        let sent = try MLKEM1024.PublicKey(rawRepresentation: Data(offer.sealingKey)).encapsulate()
        let encapsulated = Bytes(sent.encapsulated)
        let (key, answerKey) = keys(shared: sent.sharedSecret, encapsulated: encapsulated, offer: offer)
        let bytes = request.bytes
        var plain = withUnsafeBytes(of: UInt32(bytes.count).bigEndian) { Bytes($0) } + bytes
        plain += Bytes(repeating: 0, count: paddedLength(forPlain: bytes.count) - plain.count)
        return (encapsulated + (try Primitives.aesGCMSeal(key: key, plaintext: plain, aad: requestLabel)), answerKey)
    }

    /// On the iPhone: opens a request sealed to it. `offer` is its own two public keys, and `seed`
    /// the sealing key's private half. Anyone who knows the public keys could have sealed this,
    /// the server included, so it proves nothing about who asked: the owner reads it and decides.
    @available(iOS 26.0, macOS 26.0, *)
    public static func open(_ sealed: Bytes, offer: PhoneOffer, seed: Data) throws -> (request: LeaseRequest, answerKey: LeaseAnswerKey) {
        let damaged = LeaseFormatError("This request wasn't made for this iPhone's keys, or was damaged on the way.")
        guard sealedLengths.contains(sealed.count) else { throw damaged }
        let encapsulated = Array(sealed.prefix(encapsulatedLength))
        guard
            let sealingKey = try? MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil), Bytes(sealingKey.publicKey.rawRepresentation) == offer.sealingKey
        else { throw LeaseFormatError("This iPhone's sealing key doesn't match its record. Remove the approval key, then set up and enroll again.") }
        guard let shared = try? sealingKey.decapsulate(Data(encapsulated)) else { throw damaged }
        let (key, answerKey) = keys(shared: shared, encapsulated: encapsulated, offer: offer)
        guard let plain = try? Primitives.aesGCMOpen(key: key, sealed: Array(sealed.dropFirst(encapsulatedLength)), aad: requestLabel), plain.count >= lengthPrefix
        else { throw damaged }
        let count = plain.prefix(lengthPrefix).reduce(0) { $0 << 8 | Int($1) }
        // One spelling here too: the padding is exactly as long as it has to be, and all zeros.
        guard count <= LeaseRequest.maximumBytes, plain.count == paddedLength(forPlain: count), plain.dropFirst(lengthPrefix + count).allSatisfy({ $0 == 0 }) else {
            throw damaged
        }
        return (try LeaseRequest.parse(bytes: Array(plain.dropFirst(lengthPrefix).prefix(count))), answerKey)
    }

    /// A new sealing key, for the iPhone to keep beside its approval key. `seed` is the whole
    /// private key. It is a software key: it protects names for the minutes a request lasts, and
    /// approves nothing.
    @available(iOS 26.0, macOS 26.0, *)
    public static func makeSealingKey() throws -> (seed: Data, publicKey: Bytes) {
        let key = try MLKEM1024.PrivateKey()
        return (key.seedRepresentation, Bytes(key.publicKey.rawRepresentation))
    }
}
