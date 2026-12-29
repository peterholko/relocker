import Foundation

// Collections, wrapped keys and items, as packages/crypto/src/collections.ts
// and items.ts define them (design.md: Collections and keys, Items).

public enum Collection: String, CaseIterable, Codable {
    case logins, passkeys, vault, agent

    public var itemTypes: [String] {
        switch self {
        case .logins: return ["login"]
        case .passkeys: return ["passkey"]
        case .vault: return ["api_key", "certificate", "note"]
        case .agent: return ["ssh_key", "github_app"]
        }
    }

    public static func forType(_ type: String) -> Collection? {
        allCases.first { $0.itemTypes.contains(type) }
    }
}

public enum CollectionKeys {
    public static func aad(keysetId: String, collection: Collection) throws -> Bytes {
        try Encoding.requireUUIDv4(keysetId, "keysetId")
        return Encoding.utf8("relocker/v1/collection-key/\(keysetId)/\(collection.rawValue)")
    }

    public static func generate() -> Bytes {
        Encoding.randomBytes(Primitives.keyLength)
    }

    public static func wrap(muk: Bytes, keysetId: String, collection: Collection, collectionKey: Bytes) throws -> String {
        guard collectionKey.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("A collection key is 32 bytes.")
        }
        let sealed = try Primitives.aesGCMSeal(key: muk, plaintext: collectionKey, aad: aad(keysetId: keysetId, collection: collection))
        return Encoding.base64URL(sealed)
    }

    /// `wrap` with the vector's own nonce, for reproducing the shared test vectors only.
    @_spi(TestVectors)
    public static func wrap(muk: Bytes, keysetId: String, collection: Collection, collectionKey: Bytes, nonce: Bytes) throws -> String {
        guard collectionKey.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("A collection key is 32 bytes.")
        }
        let sealed = try Primitives.aesGCMSeal(key: muk, plaintext: collectionKey, aad: aad(keysetId: keysetId, collection: collection), nonce: nonce)
        return Encoding.base64URL(sealed)
    }

    public static func unwrap(muk: Bytes, keysetId: String, collection: Collection, wrappedKey: String) throws -> Bytes {
        let key = try Primitives.aesGCMOpen(
            key: muk,
            sealed: Encoding.fromBase64URL(wrappedKey),
            aad: aad(keysetId: keysetId, collection: collection)
        )
        guard key.count == Primitives.keyLength else {
            throw RelockerError.invalidPayload("The wrapped value is not a collection key.")
        }
        return key
    }

    /// Sent with every item write in the collection; a static bearer secret, never logged.
    public static func writeProof(_ collectionKey: Bytes) throws -> Bytes {
        guard collectionKey.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("A collection key is 32 bytes.")
        }
        return Primitives.hkdfSHA256(collectionKey, salt: [], info: Encoding.utf8("relocker/v1/write-proof"))
    }

    /// What the server stores, and the key's check value clients pin.
    public static func writeVerifier(_ collectionKey: Bytes) throws -> String {
        Encoding.base64URL(Primitives.sha256(try writeProof(collectionKey)))
    }
}

public struct ItemLocator: Equatable {
    public var keysetId: String
    public var collection: Collection
    public var itemId: String
    /// The version this ciphertext belongs to: on a write, the version the write creates.
    public var rowVersion: Int

    public init(keysetId: String, collection: Collection, itemId: String, rowVersion: Int) {
        self.keysetId = keysetId
        self.collection = collection
        self.itemId = itemId
        self.rowVersion = rowVersion
    }

    func validate() throws {
        try Encoding.requireUUIDv4(keysetId, "keysetId")
        try Encoding.requireUUIDv4(itemId, "itemId")
        guard rowVersion >= 1, rowVersion <= 9_007_199_254_740_991 else {
            throw RelockerError.invalidParameters("rowVersion must be a positive integer.")
        }
    }
}

public enum Items {
    public static let schemaVersion = 1
    public static let maxPlaintextBytes = 256 * 1024
    private static let smallBuckets = [512, 1024, 2048, 4096]
    private static let largeBucketStep = 4096

    public static func aad(_ locator: ItemLocator) throws -> Bytes {
        try locator.validate()
        return Encoding.utf8(
            "relocker/v1/item/\(locator.keysetId)/\(locator.collection.rawValue)/\(locator.itemId)/\(locator.rowVersion)"
        )
    }

    public static func itemKey(collectionKey: Bytes, locator: ItemLocator) throws -> Bytes {
        guard collectionKey.count == Primitives.keyLength else {
            throw RelockerError.invalidParameters("A collection key is 32 bytes.")
        }
        try Encoding.requireUUIDv4(locator.keysetId, "keysetId")
        try Encoding.requireUUIDv4(locator.itemId, "itemId")
        return Primitives.hkdfSHA256(
            collectionKey,
            salt: [],
            info: Encoding.utf8("relocker/v1/item-key/\(locator.keysetId)/\(locator.collection.rawValue)/\(locator.itemId)")
        )
    }

    public static func paddedLength(_ length: Int) throws -> Int {
        guard length <= maxPlaintextBytes else {
            throw RelockerError.itemTooLarge("An item can be at most \(maxPlaintextBytes) bytes before encryption.")
        }
        if let bucket = smallBuckets.first(where: { length <= $0 }) {
            return bucket
        }
        return Int((Double(length) / Double(largeBucketStep)).rounded(.up)) * largeBucketStep
    }

    /// UTF-8 JSON, padded with spaces: trailing whitespace is valid JSON, so no unpadding is needed.
    public static func plaintext(_ payload: JSONValue) throws -> Bytes {
        let json = Encoding.utf8(payload.stringified())
        let length = try paddedLength(json.count)
        return json + Bytes(repeating: 0x20, count: length - json.count)
    }

    public static func encrypt(_ payload: JSONValue, locator: ItemLocator, collectionKey: Bytes) throws -> String {
        try PayloadValidation.validate(payload, collection: locator.collection)
        let key = try itemKey(collectionKey: collectionKey, locator: locator)
        let sealed = try Primitives.aesGCMSeal(key: key, plaintext: plaintext(payload), aad: aad(locator))
        return Encoding.base64URL(sealed)
    }

    /// `encrypt` with the vector's own nonce, for reproducing the shared test vectors only.
    @_spi(TestVectors)
    public static func encrypt(_ payload: JSONValue, locator: ItemLocator, collectionKey: Bytes, nonce: Bytes) throws -> String {
        try PayloadValidation.validate(payload, collection: locator.collection)
        let key = try itemKey(collectionKey: collectionKey, locator: locator)
        let sealed = try Primitives.aesGCMSeal(key: key, plaintext: plaintext(payload), aad: aad(locator), nonce: nonce)
        return Encoding.base64URL(sealed)
    }

    /// Whether a row's ciphertext authenticates under this key at the place the row claims: its
    /// keyset, collection, item ID and version. Sync checks this before letting a row raise its
    /// version mark, so a forged row can't. It doesn't parse the payload: an authentic item this
    /// device can't read still counts, and shows as unreadable.
    public static func authenticates(_ ciphertext: String, locator: ItemLocator, collectionKey: Bytes) -> Bool {
        guard let key = try? itemKey(collectionKey: collectionKey, locator: locator),
              let aad = try? aad(locator),
              let sealed = try? Encoding.fromBase64URL(ciphertext) else {
            return false
        }
        return (try? Primitives.aesGCMOpen(key: key, sealed: sealed, aad: aad)) != nil
    }

    /// Opens an item and enforces every invariant its row implies, as decryptItem does.
    public static func decrypt(_ ciphertext: String, locator: ItemLocator, collectionKey: Bytes) throws -> JSONValue {
        let key = try itemKey(collectionKey: collectionKey, locator: locator)
        let plaintext = try Primitives.aesGCMOpen(key: key, sealed: Encoding.fromBase64URL(ciphertext), aad: aad(locator))
        let payload: JSONValue
        do {
            payload = try JSONValue.parse(plaintext)
        } catch {
            throw RelockerError.invalidPayload("The item is not valid JSON.")
        }
        try PayloadValidation.validate(payload, collection: locator.collection)
        return payload
    }
}

/// assertItemPayload: schema v1, and a type that belongs to the collection.
public enum PayloadValidation {
    private static func fail(_ message: String) -> RelockerError {
        .invalidPayload(message)
    }

    private static func requireString(_ payload: JSONValue, _ key: String) throws {
        guard payload[key]?.stringValue != nil else {
            throw fail("The item's \(key) must be text.")
        }
    }

    /// Absent is fine; present (even null) must be text, as in TypeScript.
    private static func optionalString(_ payload: JSONValue, _ key: String) throws {
        if let value = payload[key], value.stringValue == nil {
            throw fail("The item's \(key) must be text.")
        }
    }

    private static let fingerprint = #"\ASHA256:[A-Za-z0-9+/]{43}\z"#
    private static let repository = #"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}\z"#

    private static func matches(_ text: String, _ pattern: String) -> Bool {
        text.range(of: pattern, options: .regularExpression) != nil
    }

    public static func validate(_ payload: JSONValue, collection: Collection) throws {
        guard payload.objectEntries != nil else {
            throw fail("The item is not an object.")
        }
        guard payload["v"]?.numberValue == Double(Items.schemaVersion) else {
            throw fail("Unsupported item schema version.")
        }
        guard let type = payload["type"]?.stringValue, collection.itemTypes.contains(type) else {
            throw fail("The item type doesn't belong to its collection.")
        }
        try requireString(payload, "title")
        guard payload["favorite"]?.boolValue != nil, payload["archived"]?.boolValue != nil else {
            throw fail("The item's favorite and archived flags must be booleans.")
        }
        try optionalString(payload, "notes")

        switch type {
        case "login":
            try requireString(payload, "username")
            try requireString(payload, "password")
            try optionalString(payload, "totpSeed")
            guard let hosts = payload["hosts"]?.arrayValue, hosts.allSatisfy({ rule in
                rule.objectEntries != nil && rule["host"]?.stringValue != nil
                    && ["exact", "domain"].contains(rule["match"]?.stringValue ?? "")
            }) else {
                throw fail("The login's hosts are malformed.")
            }
        case "passkey":
            for key in ["rpId", "credentialId", "userHandle", "userName", "userDisplayName", "publicKeyCose", "privateKeyPkcs8"] {
                try requireString(payload, key)
            }
            guard PasskeyAlgorithm(rawValue: payload["algorithm"]?.stringValue ?? "") != nil else {
                throw fail("Unsupported passkey algorithm.")
            }
        case "api_key":
            try requireString(payload, "service")
            try requireString(payload, "secretValue")
            try optionalString(payload, "keyId")
            try optionalString(payload, "endpoint")
            try optionalString(payload, "expiresAt")
            if let scopes = payload["scopes"], !(scopes.arrayValue?.allSatisfy { $0.stringValue != nil } ?? false) {
                throw fail("The API key's scopes must be text.")
            }
        case "certificate":
            try requireString(payload, "certificatePem")
            for key in ["commonName", "chainPem", "privateKeyPem", "passphrase", "expiresAt"] {
                try optionalString(payload, key)
            }
        case "note":
            break
        case "ssh_key":
            try validateSshKey(payload)
        case "github_app":
            try validateGithubApp(payload)
        default:
            throw fail("The item type doesn't belong to its collection.")
        }
    }

    private static func validateSshKey(_ value: JSONValue) throws {
        guard ["ecdsa-p256", "ecdsa-p384", "ed25519", "rsa"].contains(value["algorithm"]?.stringValue ?? "") else {
            throw fail("Unsupported SSH key algorithm.")
        }
        try requireString(value, "publicKey")
        guard let print = value["fingerprint"]?.stringValue, matches(print, fingerprint) else {
            throw fail("The SSH key fingerprint must be SHA256: plus base64.")
        }
        try optionalString(value, "comment")
        let role = value["role"]?.stringValue
        guard role == "personal" || role == "agent" else {
            throw fail("An SSH key's role is personal or agent.")
        }
        let purposes = value["purposes"]?.arrayValue?.compactMap(\.stringValue) ?? []
        guard !purposes.isEmpty, purposes.count == value["purposes"]?.arrayValue?.count,
              Set(purposes).count == purposes.count, purposes.allSatisfy({ ["login", "git_signing"].contains($0) }) else {
            throw fail("An SSH key needs one or both purposes: login, git_signing.")
        }
        if role == "agent", purposes != ["git_signing"] {
            throw fail("The agent key signs commits only.")
        }
        switch value["storage"]?.stringValue {
        case "secure_enclave":
            guard value["algorithm"]?.stringValue == "ecdsa-p384" else {
                throw fail("Secure Enclave keys are ECDSA P-384.")
            }
            try requireString(value, "deviceId")
            let tag = value["keychainTag"]?.stringValue != nil
            let handle = value["seKeyHandle"]?.stringValue != nil
            guard tag != handle, value["privateKeyOpenSsh"] == nil else {
                throw fail("A Secure Enclave key has exactly one of a keychain tag or a handle, and no private key.")
            }
        case "vault":
            try requireString(value, "privateKeyOpenSsh")
            guard value["deviceId"] == nil, value["keychainTag"] == nil, value["seKeyHandle"] == nil else {
                throw fail("A vault-held SSH key has no Secure Enclave fields.")
            }
        default:
            throw fail("An SSH key's storage is secure_enclave or vault.")
        }
        if let hosts = value["hosts"], !(hosts.arrayValue?.allSatisfy { matches($0.stringValue ?? "", fingerprint) } ?? false) {
            throw fail("Pinned hosts must be SHA256 host-key fingerprints.")
        }
        if let forwarding = value["allowForwarding"], forwarding.boolValue == nil {
            throw fail("allowForwarding must be a boolean.")
        }
    }

    private static func validateGithubApp(_ value: JSONValue) throws {
        for key in ["appId", "installationId"] {
            guard let text = value[key]?.stringValue, matches(text, #"\A[0-9]{1,20}\z"#) else {
                throw fail("The GitHub App's \(key) must be numeric text.")
            }
        }
        try requireString(value, "privateKeyPem")
        guard let repositories = value["repositories"]?.arrayValue, !repositories.isEmpty,
              repositories.allSatisfy({ matches($0.stringValue ?? "", repository) }) else {
            throw fail("Repositories must be owner/name.")
        }
        guard let permissions = value["permissions"]?.objectEntries, permissions.allSatisfy({ name, level in
            matches(name, #"\A[a-z_]{1,50}\z"#) && ["read", "write"].contains(level.stringValue ?? "")
        }) else {
            throw fail("Permissions map GitHub permission names to read or write.")
        }
    }
}
