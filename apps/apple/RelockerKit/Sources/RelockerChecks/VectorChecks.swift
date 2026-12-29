import Foundation
@_spi(TestVectors) import RelockerCore

/// packages/crypto/test-vectors/relocker-v1.json, made by an independent
/// node:crypto implementation. design.md requires the Swift core to reproduce
/// it byte for byte before any Apple client ships.
enum VectorChecks {
    static func run(_ run: CheckRun, path: String) {
        let vectors: JSONValue
        do {
            vectors = try JSONValue.parse(Bytes(Data(contentsOf: URL(fileURLWithPath: path))))
        } catch {
            run.check("load vectors from \(path)") { throw error }
            return
        }

        func string(_ value: JSONValue?, _ key: String) throws -> String {
            guard let text = value?[key]?.stringValue else { throw CheckFailure(description: "vector field \(key) missing") }
            return text
        }
        func bytes(_ value: JSONValue?, _ key: String) throws -> Bytes {
            try Encoding.fromBase64URL(string(value, key))
        }

        for entry in vectors["nfkd"]?.arrayValue ?? [] {
            run.check("NFKD: \(entry["note"]?.stringValue ?? "?")") {
                let input = try string(entry, "input")
                try expectEqual(Encoding.hex(Encoding.utf8(try KeySchedule.nfkd(input))), try string(entry, "nfkdUtf8Hex"))
            }
        }

        let secret = vectors["secretKey"]
        run.check("Secret Key format and parse") {
            let key = try bytes(secret, "bytes")
            let text = try string(secret, "text")
            try expectEqual(try PrintableKeyFormat.secretKey.format(key), text)
            try expectEqual(try PrintableKeyFormat.secretKey.parse(text), key)
            for spelling in secret?["acceptedSpellings"]?.arrayValue ?? [] {
                try expectEqual(try PrintableKeyFormat.secretKey.parse(spelling.stringValue ?? ""), key, "accepted spelling")
            }
        }
        for rejected in secret?["rejected"]?.arrayValue ?? [] {
            run.check("Secret Key rejects: \(rejected["note"]?.stringValue ?? "?")") {
                try expectThrows("parse") { _ = try PrintableKeyFormat.secretKey.parse(string(rejected, "text")) }
            }
        }
        for account in vectors["accounts"]?.arrayValue ?? [] {
            run.check("account keys: \(account["note"]?.stringValue ?? "?")") {
                let kdfValue = account["kdf"]
                let kdf = KdfParams(
                    algorithm: try string(kdfValue, "algorithm"),
                    iterations: kdfValue?["iterations"]?.intValue ?? 0,
                    salt: try bytes(kdfValue, "salt")
                )
                let password = try string(account, "masterPassword")
                let secretKey = try PrintableKeyFormat.secretKey.parse(string(account, "secretKey"))
                let keysetId = try string(account, "keysetId")
                let stretched = try KeySchedule.stretch(password, kdf: kdf)
                try expectEqual(stretched, try bytes(account, "stretched"), "stretched")
                let root = try KeySchedule.rootKey(stretched: stretched, secretKey: secretKey, keysetId: keysetId)
                try expectEqual(root, try bytes(account, "rootKey"), "rootKey")
                let keys = try KeySchedule.accountKeys(masterPassword: password, secretKey: secretKey, keysetId: keysetId, kdf: kdf)
                try expectEqual(keys.muk, try bytes(account, "muk"), "muk")
                try expectEqual(keys.authKey, try bytes(account, "authKey"), "authKey")
                try expectEqual(try KeySchedule.authVerifier(keys.authKey), try string(account, "authVerifier"), "authVerifier")
            }
        }

        for entry in vectors["collections"]?.arrayValue ?? [] {
            run.check("collection key: \(entry["collection"]?.stringValue ?? "?")") {
                guard let collection = Collection(rawValue: try string(entry, "collection")) else {
                    throw CheckFailure(description: "unknown collection")
                }
                let muk = try bytes(entry, "muk")
                let keysetId = try string(entry, "keysetId")
                let key = try bytes(entry, "collectionKey")
                let wrapped = try CollectionKeys.wrap(muk: muk, keysetId: keysetId, collection: collection, collectionKey: key, nonce: bytes(entry, "nonce"))
                try expectEqual(wrapped, try string(entry, "wrappedKey"), "wrappedKey")
                try expectEqual(try CollectionKeys.unwrap(muk: muk, keysetId: keysetId, collection: collection, wrappedKey: wrapped), key)
                try expectEqual(Encoding.base64URL(try CollectionKeys.writeProof(key)), try string(entry, "writeProof"))
                try expectEqual(try CollectionKeys.writeVerifier(key), try string(entry, "writeVerifier"))
                let other: Collection = collection == .logins ? .vault : .logins
                try expectThrows("wrong collection") { _ = try CollectionKeys.unwrap(muk: muk, keysetId: keysetId, collection: other, wrappedKey: wrapped) }
            }
        }

        let items = vectors["items"]?.arrayValue ?? []
        func locator(_ item: JSONValue) throws -> ItemLocator {
            ItemLocator(
                keysetId: try string(item, "keysetId"),
                collection: Collection(rawValue: try string(item, "collection")) ?? .logins,
                itemId: try string(item, "itemId"),
                rowVersion: item["rowVersion"]?.intValue ?? 0
            )
        }
        for item in items {
            run.check("item: \(item["note"]?.stringValue ?? "?")") {
                guard let payload = item["payload"] else { throw CheckFailure(description: "payload missing") }
                let place = try locator(item)
                let key = try bytes(item, "collectionKey")
                try expectEqual(try Items.itemKey(collectionKey: key, locator: place), try bytes(item, "itemKey"), "itemKey")
                let plaintext = try Items.plaintext(payload)
                try expectEqual(plaintext.count, item["paddedLength"]?.intValue ?? -1, "paddedLength")
                try expectEqual(plaintext, try bytes(item, "plaintext"), "plaintext (JSON.stringify and padding)")
                let ciphertext = try Items.encrypt(payload, locator: place, collectionKey: key, nonce: bytes(item, "nonce"))
                try expectEqual(ciphertext, try string(item, "ciphertext"), "ciphertext")
                try expect(try Items.decrypt(ciphertext, locator: place, collectionKey: key) == payload, "decrypted payload differs")
            }
        }

        for entry in vectors["passkeys"]?.arrayValue ?? [] {
            run.check("passkey: \(entry["note"]?.stringValue ?? "?")") {
                guard let algorithm = PasskeyAlgorithm(rawValue: try string(entry, "algorithm")) else {
                    throw CheckFailure(description: "a key type the Swift core doesn't know")
                }
                try expectEqual(algorithm.coseIdentifier, entry["coseAlgorithm"]?.intValue ?? 0, "COSE identifier")
                let pkcs8 = try bytes(entry, "privateKeyPkcs8")
                let key = try PasskeyKey(algorithm: algorithm, pkcs8: pkcs8)
                try expectEqual(try key.coseKey(), try bytes(entry, "publicKeyCose"), "COSE public key")
                // An assertion's flags: user present, user verified, backup eligible, backed up.
                let authenticatorData = Passkeys.authenticatorData(rpId: try string(entry, "rpId"), flags: 0x1D)
                try expectEqual(authenticatorData, try bytes(entry, "authenticatorData"), "authenticator data")
                let message = authenticatorData + (try bytes(entry, "clientDataHash"))
                let theirs = try bytes(entry, "signature")
                try expect(key.isValidSignature(theirs, for: message), "node:crypto's signature verifies")
                try expect(!key.isValidSignature(theirs, for: message + [0]), "but not over another message")
                let ours = try key.signature(for: message)
                try expect(key.isValidSignature(ours, for: message), "our own signature verifies")
                if algorithm == .rs256 {
                    try expectEqual(ours, theirs, "a PKCS#1 v1.5 signature is the same every time")
                    try expectEqual(try key.pkcs8(), pkcs8, "PKCS#8 around PKCS#1, byte for byte as OpenSSL writes it")
                }
            }
        }

        for rejection in vectors["itemRejections"]?.arrayValue ?? [] {
            run.check("item rejection: \(rejection["note"]?.stringValue ?? "?")") {
                guard let index = rejection["item"]?.intValue, index < items.count else {
                    throw CheckFailure(description: "bad rejection index")
                }
                var item = items[index]
                for (key, value) in rejection["change"]?.objectEntries ?? [] {
                    item = item.setting(key, value)
                }
                try expectThrows("decrypt") {
                    _ = try Items.decrypt(try string(item, "ciphertext"), locator: try locator(item), collectionKey: try bytes(item, "collectionKey"))
                }
            }
        }
    }
}
