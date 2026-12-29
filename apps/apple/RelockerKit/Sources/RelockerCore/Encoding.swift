#if canImport(Darwin)
import Darwin
#endif
import Foundation

/// Mirrors packages/crypto's error codes, so both implementations fail the same way.
public enum RelockerError: Error, Equatable, LocalizedError {
    case invalidFormat(String)
    case invalidParameters(String)
    case decryptFailed(String)
    case invalidPayload(String)
    case itemTooLarge(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidFormat(message), let .invalidParameters(message), let .decryptFailed(message),
             let .invalidPayload(message), let .itemTooLarge(message):
            return message
        }
    }

    public var code: String {
        switch self {
        case .invalidFormat: return "invalid_format"
        case .invalidParameters: return "invalid_parameters"
        case .decryptFailed: return "decrypt_failed"
        case .invalidPayload: return "invalid_payload"
        case .itemTooLarge: return "item_too_large"
        }
    }
}

public typealias Bytes = [UInt8]

public enum Encoding {
    /// Canonical unpadded base64url (RFC 4648 §5).
    public static func base64URL(_ bytes: Bytes) -> String {
        Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes unpadded base64url and refuses any non-canonical spelling, as the TypeScript core does.
    public static func fromBase64URL(_ text: String) throws -> Bytes {
        let invalid = RelockerError.invalidFormat("Expected canonical unpadded base64url.")
        guard text.utf8.allSatisfy({ isBase64URLCharacter($0) }), text.utf8.count % 4 != 1 else {
            throw invalid
        }
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: standard) else {
            throw invalid
        }
        let bytes = Bytes(data)
        guard base64URL(bytes) == text else {
            throw invalid
        }
        return bytes
    }

    private static func isBase64URLCharacter(_ byte: UInt8) -> Bool {
        (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A) || (byte >= 0x30 && byte <= 0x39)
            || byte == 0x2D || byte == 0x5F
    }

    /// Standard base64 with padding, as OpenSSH writes it.
    public static func base64(_ bytes: Bytes) -> String {
        Data(bytes).base64EncodedString()
    }

    private static let base32Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    /// RFC 4648 Base32, uppercase, without padding.
    public static func base32(_ bytes: Bytes) -> String {
        var output = Bytes()
        var buffer = 0
        var bits = 0
        for byte in bytes {
            buffer = (buffer << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                output.append(base32Alphabet[(buffer >> (bits - 5)) & 31])
                bits -= 5
            }
            buffer &= (1 << bits) - 1
        }
        if bits > 0 {
            output.append(base32Alphabet[(buffer << (5 - bits)) & 31])
        }
        return String(decoding: output, as: UTF8.self)
    }

    /// Decodes unpadded uppercase Base32 and refuses non-zero trailing bits.
    public static func fromBase32(_ text: String) throws -> Bytes {
        var output = Bytes()
        var buffer = 0
        var bits = 0
        for character in text.utf8 {
            guard let value = base32Alphabet.firstIndex(of: character) else {
                throw RelockerError.invalidFormat("Not Base32.")
            }
            buffer = (buffer << 5) | value
            bits += 5
            if bits >= 8 {
                output.append(UInt8((buffer >> (bits - 8)) & 0xFF))
                bits -= 8
            }
            buffer &= (1 << bits) - 1
        }
        guard buffer == 0, bits < 5 else {
            throw RelockerError.invalidFormat("Not canonical Base32.")
        }
        return output
    }

    public static func hex(_ bytes: Bytes) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    public static func utf8(_ text: String) -> Bytes {
        Bytes(text.utf8)
    }

    /// Strict UTF-8 decoding: invalid sequences are refused, never replaced.
    public static func fromUTF8(_ bytes: Bytes) throws -> String {
        guard let text = String(bytes: bytes, encoding: .utf8) else {
            throw RelockerError.invalidFormat("The bytes are not valid UTF-8.")
        }
        return text
    }

    public static func isUUIDv4(_ value: String) -> Bool {
        value.range(
            of: #"\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z"#,
            options: .regularExpression
        ) != nil
    }

    public static func requireUUIDv4(_ value: String, _ name: String) throws {
        guard isUUIDv4(value) else {
            throw RelockerError.invalidParameters("\(name) must be a lowercase UUID v4.")
        }
    }

    /// A new lowercase UUID v4, the form the server and AAD expect.
    public static func newUUID() -> String {
        UUID().uuidString.lowercased()
    }

    public static func randomBytes(_ count: Int) -> Bytes {
        var bytes = Bytes(repeating: 0, count: count)
        var generator = SystemRandomNumberGenerator()
        for index in bytes.indices {
            bytes[index] = UInt8.random(in: 0...255, using: &generator)
        }
        return bytes
    }

    /// Compares without an early exit on the first difference.
    public static func constantTimeEqual(_ left: Bytes, _ right: Bytes) -> Bool {
        guard left.count == right.count else { return false }
        var difference: UInt8 = 0
        for index in left.indices {
            difference |= left[index] ^ right[index]
        }
        return difference == 0
    }

    /// Overwrites a buffer with memset_s so the optimizer cannot eliminate the clear.
    /// Best effort: Swift value semantics may have copied an Array earlier.
    public static func wipe(_ bytes: inout Bytes) {
        guard !bytes.isEmpty else { return }
        #if canImport(Darwin)
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = memset_s(base, raw.count, 0, raw.count)
            }
        }
        #else
        for index in bytes.indices {
            bytes[index] = 0
        }
        #endif
    }
}
