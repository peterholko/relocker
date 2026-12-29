import Foundation

public struct SSHWireError: Error, CustomStringConvertible, Equatable {
    public let description: String
    public init(_ description: String) {
        self.description = description
    }
}

/// Reads SSH's length-prefixed fields (RFC 4251, section 5). Every read checks its bounds first:
/// the bytes come from whatever connected to the socket.
public struct SSHReader {
    private let data: [UInt8]
    public private(set) var offset = 0

    public init(_ data: [UInt8]) {
        self.data = data
    }

    public var remaining: Int { data.count - offset }
    public var isAtEnd: Bool { offset == data.count }

    public mutating func byte() throws -> UInt8 {
        guard remaining >= 1 else { throw SSHWireError("The message ends early.") }
        defer { offset += 1 }
        return data[offset]
    }

    public mutating func bool() throws -> Bool {
        // SSH reads any non-zero byte as true, but only ever writes 0 or 1. Anything else is
        // refused, so two parsers can't disagree about one message.
        switch try byte() {
        case 0: return false
        case 1: return true
        default: throw SSHWireError("A boolean must be 0 or 1.")
        }
    }

    public mutating func uint32() throws -> UInt32 {
        guard remaining >= 4 else { throw SSHWireError("The message ends early.") }
        defer { offset += 4 }
        return data[offset..<offset + 4].reduce(0) { ($0 << 8) | UInt32($1) }
    }

    public mutating func bytes(_ count: Int) throws -> [UInt8] {
        guard count >= 0, remaining >= count else { throw SSHWireError("The message ends early.") }
        defer { offset += count }
        return Array(data[offset..<offset + count])
    }

    public mutating func string() throws -> [UInt8] {
        let length = try uint32()
        guard UInt64(length) <= UInt64(remaining) else { throw SSHWireError("A field is longer than the message.") }
        return try bytes(Int(length))
    }

    /// A text field: valid UTF-8 with no control characters, so it is safe to log and to show.
    public mutating func text() throws -> String {
        let raw = try string()
        guard let text = String(bytes: raw, encoding: .utf8), !raw.contains(where: { $0 < 0x20 || $0 == 0x7f }) else {
            throw SSHWireError("A text field isn't plain UTF-8.")
        }
        return text
    }

    /// The first text field, without moving on. Used to check that a key blob says the type it was given as.
    public func peekText() throws -> String {
        var copy = self
        return try copy.text()
    }

    /// Fails unless every byte was read: a message with something after its last field is refused.
    public func finish() throws {
        guard isAtEnd else { throw SSHWireError("The message has \(remaining) bytes after its last field.") }
    }
}

public struct SSHWriter {
    public private(set) var bytes: [UInt8] = []

    public init() {}

    public mutating func byte(_ value: UInt8) {
        bytes.append(value)
    }

    public mutating func bool(_ value: Bool) {
        bytes.append(value ? 1 : 0)
    }

    public mutating func uint32(_ value: UInt32) {
        bytes.append(contentsOf: [UInt8(value >> 24), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
    }

    public mutating func raw(_ value: [UInt8]) {
        bytes.append(contentsOf: value)
    }

    public mutating func string(_ value: [UInt8]) {
        uint32(UInt32(value.count))
        bytes.append(contentsOf: value)
    }

    public mutating func string(_ value: String) {
        string(Array(value.utf8))
    }

    /// An unsigned big-endian number as an SSH mpint: no leading zero bytes, and one zero byte in
    /// front when the top bit is set, so it doesn't read as negative.
    public mutating func mpint(_ magnitude: [UInt8]) {
        var trimmed = Array(magnitude.drop { $0 == 0 })
        if let first = trimmed.first, first & 0x80 != 0 {
            trimmed.insert(0, at: 0)
        }
        string(trimmed)
    }
}

public enum SSHPublicKey {
    /// The one type Relocker's own SSH keys have: ECDSA on P-384, signed with SHA-384.
    public static let p384Type = "ecdsa-sha2-nistp384"

    /// The public key blob for a P-384 key, from its 97-byte uncompressed point (0x04, x, y).
    public static func p384Blob(x963 point: [UInt8]) throws -> [UInt8] {
        guard point.count == 97, point[0] == 0x04 else { throw SSHWireError("A P-384 public key is 97 bytes starting with 0x04.") }
        var writer = SSHWriter()
        writer.string(p384Type)
        writer.string("nistp384")
        writer.string(point)
        return writer.bytes
    }

    /// The one-line form `ssh-keygen` and `authorized_keys` use.
    public static func line(type: String, blob: [UInt8], comment: String) -> String {
        "\(type) \(Data(blob).base64EncodedString()) \(comment)"
    }

    /// The signature blob for a P-384 signature given as r and s, 48 bytes each.
    public static func p384SignatureBlob(rawSignature: [UInt8]) throws -> [UInt8] {
        guard rawSignature.count == 96 else { throw SSHWireError("A raw P-384 signature is 96 bytes.") }
        var inner = SSHWriter()
        inner.mpint(Array(rawSignature[0..<48]))
        inner.mpint(Array(rawSignature[48..<96]))
        var writer = SSHWriter()
        writer.string(p384Type)
        writer.string(inner.bytes)
        return writer.bytes
    }
}
