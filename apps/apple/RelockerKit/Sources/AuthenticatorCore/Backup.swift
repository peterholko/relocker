import Foundation
import RelockerCore

/// The 256-bit key that opens the Authenticator's backups, written as `RLAB-` plus Base32 with a
/// checksum (the same shape as Relocker's Secret Key, with its own prefix and checksum label).
public struct BackupKey: Equatable, Sendable {
    public let bytes: Bytes

    public static func generate() -> BackupKey {
        BackupKey(bytes: Encoding.randomBytes(Primitives.keyLength))
    }

    init(bytes: Bytes) {
        self.bytes = bytes
    }

    /// Accepts any case, spaces and hyphens; refuses a wrong prefix, length or checksum.
    public init(text: String) throws {
        do {
            bytes = try PrintableKeyFormat.authenticatorBackupKey.parse(text)
        } catch {
            throw AuthenticatorError.invalidBackup("That isn't a valid backup key. It starts with RLAB- and has 58 more letters and digits.")
        }
    }

    public var text: String {
        // A 32-byte key always formats.
        (try? PrintableKeyFormat.authenticatorBackupKey.format(bytes)) ?? ""
    }

    /// Names the key in a backup file without revealing it: 16 hex digits.
    public var id: String {
        Encoding.hex(Array(Primitives.sha256(Encoding.utf8("relocker/authenticator-backup/v1/key-id") + bytes).prefix(8)))
    }

    var encryptionKey: Bytes {
        Primitives.hkdfSHA256(bytes, salt: [], info: Encoding.utf8("relocker/authenticator-backup/v1/encryption"))
    }
}

/// An exported backup: a small JSON envelope around AES-256-GCM. The envelope says which key opens
/// it and when it was made; the accounts, names included, are all inside the ciphertext.
public enum BackupArchive {
    public static let format = "relocker-authenticator-backup"
    public static let fileExtension = "rlauth"
    public static let maxBytes = 4 * 1024 * 1024
    public static let maxAccounts = 2_000

    public struct Header: Equatable, Sendable {
        public let keyId: String
        public let created: Date

        public init(keyId: String, created: Date) {
            self.keyId = keyId
            self.created = created
        }
    }

    struct Envelope: Codable {
        let format: String
        let version: Int
        let keyId: String
        let created: String
        let sealed: String
    }

    struct Payload: Codable {
        let accounts: [OTPAccount]
    }

    private static func aad(keyId: String, created: String) -> Bytes {
        Encoding.utf8("\(format)/v1\n\(keyId)\n\(created)")
    }

    public static func seal(_ accounts: [OTPAccount], key: BackupKey, now: Date = Date()) throws -> Data {
        guard accounts.count <= maxAccounts else {
            throw AuthenticatorError.invalidBackup(
                "A single backup can hold at most \(maxAccounts) accounts (this store has \(accounts.count)). Export as multiple backup files instead."
            )
        }
        for account in accounts {
            do {
                try account.validate()
            } catch {
                throw AuthenticatorError.invalidBackup("An account isn't valid and can't be backed up.")
            }
        }
        let created = ISO8601DateFormatter().string(from: now)
        let payload = try JSONEncoder.authenticator.encode(Payload(accounts: accounts))
        let sealed = try Primitives.aesGCMSeal(key: key.encryptionKey, plaintext: Bytes(payload), aad: aad(keyId: key.id, created: created))
        let envelope = Envelope(format: format, version: 1, keyId: key.id, created: created, sealed: Encoding.base64(sealed))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        let data = try encoder.encode(envelope)
        guard data.count <= maxBytes else {
            throw AuthenticatorError.invalidBackup(
                "This backup exceeds the \(maxBytes / (1024 * 1024)) MiB restore limit. Export as multiple backup files instead."
            )
        }
        return data
    }

    /// Splits accounts into one or more standard, individually restorable backups, each within
    /// `maxAccounts` and `maxBytes`. A normal store yields a single archive; an oversized store
    /// yields multiple archives that restore cleanly onto a new device.
    public static func sealParts(_ accounts: [OTPAccount], key: BackupKey, now: Date = Date()) throws -> [Data] {
        for account in accounts {
            do {
                try account.validate()
            } catch {
                throw AuthenticatorError.invalidBackup("An account isn't valid and can't be backed up.")
            }
        }
        if accounts.isEmpty {
            return [try seal([], key: key, now: now)]
        }
        var parts: [Data] = []
        var start = 0
        while start < accounts.count {
            let maxEnd = min(start + maxAccounts, accounts.count)
            if let whole = try? seal(Array(accounts[start..<maxEnd]), key: key, now: now) {
                parts.append(whole)
                start = maxEnd
                continue
            }
            var low = 1
            var high = maxEnd - start - 1
            var bestData: Data?
            var bestCount = 0
            while low <= high {
                let mid = (low + high) / 2
                if let candidate = try? seal(Array(accounts[start..<(start + mid)]), key: key, now: now) {
                    bestData = candidate
                    bestCount = mid
                    low = mid + 1
                } else {
                    high = mid - 1
                }
            }
            guard let chosen = bestData, bestCount > 0 else {
                throw AuthenticatorError.invalidBackup("An account is too large to fit within the backup size limit.")
            }
            parts.append(chosen)
            start += bestCount
        }
        return parts
    }

    private static func envelope(_ data: Data) throws -> Envelope {
        guard data.count <= maxBytes else {
            throw AuthenticatorError.invalidBackup("That file is too large to be a backup.")
        }
        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: data), envelope.format == format else {
            throw AuthenticatorError.invalidBackup("That file isn't a Relocker OTP backup.")
        }
        guard envelope.version == 1 else {
            throw AuthenticatorError.invalidBackup("That backup was made by a newer version of the app.")
        }
        guard envelope.created.range(
                of: #"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})\z"#,
                options: .regularExpression
              ) != nil,
              ISO8601DateFormatter().date(from: envelope.created) != nil,
              envelope.keyId.range(of: #"\A[0-9a-f]{16}\z"#, options: .regularExpression) != nil else {
            throw AuthenticatorError.invalidBackup("That backup is damaged.")
        }
        return envelope
    }

    /// Reads the envelope only, so the app can tell whether its own key opens the backup.
    public static func header(_ data: Data) throws -> Header {
        let envelope = try envelope(data)
        return Header(keyId: envelope.keyId, created: ISO8601DateFormatter().date(from: envelope.created) ?? Date(timeIntervalSince1970: 0))
    }

    public static func open(_ data: Data, key: BackupKey) throws -> [OTPAccount] {
        let envelope = try envelope(data)
        guard envelope.keyId == key.id else { throw AuthenticatorError.wrongBackupKey }
        guard let sealed = Data(base64Encoded: envelope.sealed),
              let plaintext = try? Primitives.aesGCMOpen(
                  key: key.encryptionKey, sealed: Bytes(sealed), aad: aad(keyId: envelope.keyId, created: envelope.created)
              ) else {
            throw AuthenticatorError.invalidBackup("That backup is damaged or was changed after it was made.")
        }
        guard let payload = try? JSONDecoder.authenticator.decode(Payload.self, from: Data(plaintext)) else {
            throw AuthenticatorError.invalidBackup("That backup is damaged.")
        }
        guard payload.accounts.count <= maxAccounts else {
            throw AuthenticatorError.invalidBackup("That backup has more than \(maxAccounts) accounts.")
        }
        for account in payload.accounts {
            do {
                try account.validate()
            } catch {
                throw AuthenticatorError.invalidBackup("That backup has an account that isn't valid.")
            }
        }
        return payload.accounts
    }
}
