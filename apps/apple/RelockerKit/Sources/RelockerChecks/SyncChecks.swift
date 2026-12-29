import CryptoKit
import Foundation
import RelockerCore

/// A server that answers every request with one error.
struct StubTransport: HTTPTransport {
    let status: Int
    /// The server's error code, or nil for a page that isn't the server's (a firewall's block page).
    let code: String?
    var message = "Refused."

    func perform(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let body = try code.map { try JSONSerialization.data(withJSONObject: ["error": ["code": $0, "message": message]]) }
            ?? Data("<!doctype html><title>Access denied</title>".utf8)
        return (body, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!)
    }
}

/// An in-memory server with the Worker's sync semantics: a change counter,
/// paged reads, row versions and tombstones.
final class FakeService: RelockerService, @unchecked Sendable {
    private let lock = NSLock()
    var keysetResponse: KeysetResponse
    var rows: [(seq: Int, row: SyncRow)] = []
    var counter = 0
    var pageSize = 2
    var cursorOverride: Int?
    var audits: [String] = []
    /// The version createItem answers with; a correct server always says 1.
    var createdVersion = 1
    /// How far off the version updateItem answers with is; a correct server's never is.
    var updatedVersionError = 0

    init(keyset: KeysetResponse) {
        keysetResponse = keyset
    }

    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    func put(_ row: SyncRow) {
        locked {
            counter += 1
            rows.removeAll { $0.row.id == row.id }
            rows.append((counter, row))
        }
    }

    func keyset() async throws -> KeysetResponse {
        locked { keysetResponse }
    }

    func sync(since: Int) async throws -> SyncPage {
        locked { page(since: since) }
    }

    private func page(since: Int) -> SyncPage {
        let newer = rows.filter { $0.seq > since }.sorted { $0.seq < $1.seq }
        let page = Array(newer.prefix(pageSize))
        let hasMore = newer.count > page.count
        let cursor = cursorOverride ?? (hasMore ? page.last!.seq : counter)
        return SyncPage(keysetId: keysetResponse.keysetId, items: page.map(\.row), hasMore: hasMore, cursor: cursor)
    }

    func createItem(id: String, keysetId: String, collection: Collection, ciphertext: String, writeProof: String) async throws -> Int {
        put(SyncRow(id: id, keysetId: keysetId, collection: collection.rawValue, rowVersion: 1, ciphertext: ciphertext, deletedAt: nil))
        return locked { createdVersion }
    }

    /// As the Worker does: only at the version named, and only a live item.
    func updateItem(id: String, keysetId: String, collection: Collection, expectedRowVersion: Int, ciphertext: String, writeProof: String) async throws -> Int {
        let current = locked { rows.first { $0.row.id == id }?.row }
        guard let current, current.deletedAt == nil else {
            throw APIError.server(status: 404, code: "ITEM_NOT_FOUND", message: "No such item.")
        }
        guard current.rowVersion == expectedRowVersion else {
            throw APIError.server(status: 409, code: "VERSION_CONFLICT", message: "The item changed since it was read. Sync and try again.")
        }
        put(SyncRow(id: id, keysetId: keysetId, collection: collection.rawValue, rowVersion: expectedRowVersion + 1, ciphertext: ciphertext, deletedAt: nil))
        return expectedRowVersion + 1 + locked { updatedVersionError }
    }

    func audit(event: String, itemId: String?) async throws {
        locked { audits.append(event) }
    }
}

/// A vault as setup would make it, with real wrapped keys.
struct FakeVault {
    let password = "correct horse battery staple ﬁnal café"
    let secretKey = CollectionKeys.generate()
    let keysetId = Encoding.newUUID()
    let kdf = KdfParams(iterations: KdfParams.minIterations, salt: Encoding.randomBytes(16))
    let keys: [Collection: Bytes] = [.logins: CollectionKeys.generate(), .passkeys: CollectionKeys.generate(), .vault: CollectionKeys.generate()]

    func keysetResponse() throws -> KeysetResponse {
        let account = try KeySchedule.accountKeys(masterPassword: password, secretKey: secretKey, keysetId: keysetId, kdf: kdf)
        var entries: [String: KeysetResponse.Entry] = [:]
        // A device receives only its own collections; `vault` is never sent to the Apple apps.
        for collection in appleCollections {
            entries[collection.rawValue] = KeysetResponse.Entry(
                wrappedKey: try CollectionKeys.wrap(muk: account.muk, keysetId: keysetId, collection: collection, collectionKey: keys[collection]!),
                writeVerifier: try CollectionKeys.writeVerifier(keys[collection]!)
            )
        }
        return KeysetResponse(
            keysetId: keysetId,
            kdf: .init(algorithm: kdf.algorithm, iterations: kdf.iterations, salt: Encoding.base64URL(kdf.salt)),
            collections: entries
        )
    }

    func row(_ id: String, _ payload: JSONValue, collection: Collection = .logins, version: Int = 1) throws -> SyncRow {
        SyncRow(
            id: id,
            keysetId: keysetId,
            collection: collection.rawValue,
            rowVersion: version,
            ciphertext: try Items.encrypt(
                payload,
                locator: ItemLocator(keysetId: keysetId, collection: collection, itemId: id, rowVersion: version),
                collectionKey: keys[collection]!
            ),
            deletedAt: nil
        )
    }
}

func loginPayload(_ title: String, host: String = "example.com", match: String = "domain") -> JSONValue {
    .object([
        ("v", 1), ("type", "login"), ("title", .string(title)), ("favorite", false), ("archived", false),
        ("hosts", .array([.object([("host", .string(host)), ("match", .string(match))])])),
        ("username", .string("\(title)-user")), ("password", .string("\(title)-password")), ("totpSeed", "JBSWY3DPEHPK3PXP")
    ])
}

/// A server that answers sync calls from a scripted queue of pages (for adversarial sync checks).
final class ScriptedSyncService: RelockerService, @unchecked Sendable {
    private let lock = NSLock()
    let keysetResponse: KeysetResponse
    var pages: [SyncPage]
    private var next = 0

    init(keyset: KeysetResponse, pages: [SyncPage]) {
        self.keysetResponse = keyset
        self.pages = pages
    }

    func keyset() async throws -> KeysetResponse { keysetResponse }

    func sync(since: Int) async throws -> SyncPage {
        lock.withLock {
            let page = pages[min(next, pages.count - 1)]
            next += 1
            return page
        }
    }

    func createItem(id: String, keysetId: String, collection: Collection, ciphertext: String, writeProof: String) async throws -> Int { 1 }
    func updateItem(id: String, keysetId: String, collection: Collection, expectedRowVersion: Int, ciphertext: String, writeProof: String) async throws -> Int { expectedRowVersion + 1 }
    func audit(event: String, itemId: String?) async throws {}
}

enum SyncChecks {
    static func run(_ run: CheckRun) async {
        await run.check("AutoFill sync never calls a partial page range current") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            service.pageSize = 1
            service.put(try vault.row(Encoding.newUUID(), loginPayload("First")))
            service.put(try vault.row(Encoding.newUUID(), loginPayload("Second")))
            let keys = VaultKeys(keysetId: vault.keysetId, keys: vault.keys)
            let partial = try await VaultEngine.syncWithOutcome(
                service: service, state: VaultState(keys: keys), keys: keys, maxPages: 1
            )
            try expect(!partial.completeAndTrusted && partial.trusted, "one page was called complete")
            try expect(partial.state.lastVerifiedSyncAt == nil, "a partial sync renewed offline permission")
        }

        await run.check("a vault kept to its own network counts as offline from outside it, and other refusals don't") {
            func api(_ status: Int, _ code: String?) -> RelockerAPI {
                RelockerAPI(origin: URL(string: "https://vault.example")!, token: "rlkd_test", transport: StubTransport(status: status, code: code))
            }
            // The server's own refusal, and a firewall's block page in front of it.
            for code in ["NETWORK_NOT_ALLOWED", nil] {
                do {
                    _ = try await api(403, code).keyset()
                    throw CheckFailure(description: "a refused network answered")
                } catch APIError.offline {}
            }
            for (status, code) in [(403, "FRESH_TOTP_REQUIRED"), (401, "NETWORK_NOT_ALLOWED"), (401, "DEVICE_REVOKED")] {
                do {
                    _ = try await api(status, code).keyset()
                    throw CheckFailure(description: "\(status) \(code) answered")
                } catch let APIError.server(gotStatus, gotCode, _) {
                    try expectEqual(gotStatus, status)
                    try expectEqual(gotCode, code)
                }
            }
        }

        await run.check("first unlock opens the logins and passkeys keys, and refuses wrong credentials or a swapped key") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, state) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            try expectEqual(try keys.key(.logins), vault.keys[.logins]!)
            try expectEqual(try keys.key(.passkeys), vault.keys[.passkeys]!)
            try expect(keys.keys["vault"] == nil, "the Apple apps never hold the vault key")
            try expectEqual(state.checkValues["logins"], try CollectionKeys.writeVerifier(vault.keys[.logins]!))

            do {
                _ = try await VaultEngine.firstUnlock(service: service, masterPassword: "wrong wrong wrong wrong", secretKey: vault.secretKey)
                throw CheckFailure(description: "wrong password unlocked")
            } catch let failure as VaultEngine.Failure {
                try expectEqual(failure, .wrongCredentials)
            }
            service.keysetResponse.collections["passkeys"]?.writeVerifier = try CollectionKeys.writeVerifier(CollectionKeys.generate())
            do {
                _ = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
                throw CheckFailure(description: "a mismatched key check value was accepted")
            } catch let failure as VaultEngine.Failure {
                try expectEqual(failure, .keyMismatch("passkeys"))
            }
        }

        await run.check("sync pages through changes, applies edits and deletes, and decrypts") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, initial) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            let ids = (0..<5).map { _ in Encoding.newUUID() }
            for (index, id) in ids.enumerated() {
                service.put(try vault.row(id, loginPayload("Login \(index)")))
            }
            var state = try await VaultEngine.sync(service: service, state: initial)
            try expectEqual(state.rows.count, 5)
            try expectEqual(state.cursor, 5)

            service.put(try vault.row(ids[0], loginPayload("Renamed"), version: 2))
            service.put(SyncRow(id: ids[1], keysetId: vault.keysetId, collection: "logins", rowVersion: 2, ciphertext: nil, deletedAt: "2026-11-26T00:00:00Z"))
            state = try await VaultEngine.sync(service: service, state: state)
            let contents = VaultEngine.contents(state: state, keys: keys)
            try expectEqual(contents.logins.map(\.title), ["Login 2", "Login 3", "Login 4", "Renamed"])
            try expect(contents.logins[0].totpCode()?.count == 6, "TOTP code")
            try expect(state.warnings.isEmpty, "no warnings: \(state.warnings)")
        }

        await run.check("sync refuses a replayed older copy and a cursor that goes backwards") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, initial) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            let id = Encoding.newUUID()
            let first = try vault.row(id, loginPayload("First"))
            service.put(first)
            service.put(try vault.row(id, loginPayload("Second"), version: 2))
            var state = try await VaultEngine.sync(service: service, state: initial)
            service.put(first) // The server replays version 1 as a new change.
            state = try await VaultEngine.sync(service: service, state: state)
            try expectEqual(VaultEngine.contents(state: state, keys: keys).logins.map(\.title), ["Second"])
            try expect(state.warnings.contains { $0.contains("older copy") }, "replay warning")

            // A cursor that goes backwards is reported. The device then fetches everything again
            // (so a too-high cursor can't stick), and its marks still refuse the old copy.
            service.cursorOverride = 0
            service.put(try vault.row(Encoding.newUUID(), loginPayload("New")))
            state = try await VaultEngine.sync(service: service, state: state, keys: keys)
            try expect(state.warnings.contains { $0.contains("went backwards") }, "rollback warning")
            try expectEqual(VaultEngine.contents(state: state, keys: keys).logins.map(\.title), ["New", "Second"])
        }

        await run.check("a lost cache is rebuilt from the server, pinned to the keys this device holds") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, _) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            service.put(try vault.row(Encoding.newUUID(), loginPayload("Kept")))
            let rebuilt = try await VaultEngine.sync(service: service, state: VaultState(keys: keys))
            try expectEqual(VaultEngine.contents(state: rebuilt, keys: keys).logins.map(\.title), ["Kept"])
            try expect(rebuilt.warnings.isEmpty, "no warnings: \(rebuilt.warnings)")
        }

        await run.check("sync refuses a replaced keyset and an unpinned key") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (_, state) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            service.keysetResponse.collections["logins"]?.writeVerifier = "swapped"
            service.put(try vault.row(Encoding.newUUID(), loginPayload("Planted")))
            let after = try await VaultEngine.sync(service: service, state: state)
            try expect(after.rows.isEmpty, "nothing taken from a server with a swapped key")
            try expect(after.warnings.contains { $0.contains("different logins key") }, "pin warning")

            service.keysetResponse.keysetId = Encoding.newUUID()
            do {
                _ = try await VaultEngine.sync(service: service, state: state)
                throw CheckFailure(description: "a replaced keyset was accepted")
            } catch let failure as VaultEngine.Failure {
                try expectEqual(failure, .keysetReplaced)
            }
        }

        await run.check("creating an item refuses a server that answers with another version") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, state) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            service.createdVersion = 7
            let made = try Passkeys.create(algorithm: .es384, rpId: "example.com", userName: "owner@example.com", userDisplayName: "Owner", userHandle: [1, 2, 3])
            do {
                _ = try await VaultEngine.create(service: service, state: state, keys: keys, payload: made.payload)
                throw CheckFailure(description: "a version-7 answer was accepted")
            } catch let failure as VaultEngine.Failure {
                try expectEqual(failure, .unexpectedVersion)
            }
        }

        for algorithm in PasskeyAlgorithm.allCases {
            await run.check("\(algorithm.rawValue): a passkey\(algorithm.isMade ? " created here" : " from before") uploads, syncs back and signs assertions") {
                let vault = FakeVault()
                let service = FakeService(keyset: try vault.keysetResponse())
                var (keys, state) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
                let made = try PasskeyChecks.passkey(algorithm)
                let created = try await VaultEngine.create(service: service, state: state, keys: keys, payload: made.payload)
                state = try await VaultEngine.sync(service: service, state: created.0)
                let passkey = try VaultEngine.contents(state: state, keys: keys).passkeys.first.unwrap("passkey")
                try expectEqual(passkey.id, created.1)
                try expectEqual(passkey.credentialId, made.credentialId)
                try expectEqual(passkey.algorithm, algorithm, "the key type came back with it")
                let clientDataHash = Primitives.sha256(Encoding.utf8("{\"type\":\"webauthn.get\"}"))
                let assertion = try Passkeys.assert(passkey, clientDataHash: clientDataHash)
                let key = try PasskeyKey(algorithm: algorithm, pkcs8: passkey.privateKeyPkcs8)
                try expect(key.isValidSignature(assertion.signature, for: assertion.authenticatorData + clientDataHash), "signature verifies")
                try expectEqual(Array(assertion.authenticatorData.prefix(32)), Primitives.sha256(Encoding.utf8("example.com")), "rpIdHash")
                try expectEqual(Array(assertion.authenticatorData.dropFirst(32)), [0x1D, 0, 0, 0, 0], "flags and sign count")
                keys.keys["passkeys"] = nil
                try expect(VaultEngine.contents(state: state, keys: keys).unreadable == [created.1], "unreadable without its key")
            }
        }

        await run.check("sync blocks tombstone version stepping within one page, across pages, and via repeated huge deletes") {
            let vault = FakeVault()
            let keyset = try vault.keysetResponse()
            let keys = VaultKeys(keysetId: vault.keysetId, keys: vault.keys)
            let id = Encoding.newUUID()
            let tombstone: (Int) -> SyncRow = { version in
                SyncRow(id: id, keysetId: vault.keysetId, collection: "logins", rowVersion: version, ciphertext: nil, deletedAt: "2026-12-08T00:00:00Z")
            }

            // 1. Same-page stepping ladder (+1000 per row) cannot push the mark past one jump.
            var initial = VaultState(keys: keys)
            initial.marks[id] = 1
            let samePageService = ScriptedSyncService(keyset: keyset, pages: [
                SyncPage(keysetId: vault.keysetId, items: [tombstone(1_001), tombstone(2_001), tombstone(3_001)], hasMore: false, cursor: 3)
            ])
            let samePage = try await VaultEngine.syncWithOutcome(service: samePageService, state: initial, keys: keys)
            try expect(!samePage.completeAndTrusted, "same-page stepping must not be trusted")
            try expect(samePage.state.lastVerifiedSyncAt == nil, "same-page stepping must not renew verified sync")
            try expectEqual(samePage.state.marks[id], 1_001)
            try expect(samePage.state.warnings.contains { $0.contains("same item twice") }, "duplicate row warning")

            // 2. Multi-page stepping ladder (+1000 per page) cannot climb past the first tombstone.
            let multiPageService = ScriptedSyncService(keyset: keyset, pages: [
                SyncPage(keysetId: vault.keysetId, items: [tombstone(1_001)], hasMore: true, cursor: 1),
                SyncPage(keysetId: vault.keysetId, items: [tombstone(2_001)], hasMore: true, cursor: 2),
                SyncPage(keysetId: vault.keysetId, items: [tombstone(3_001)], hasMore: false, cursor: 3)
            ])
            let multiPage = try await VaultEngine.syncWithOutcome(service: multiPageService, state: initial, keys: keys)
            try expect(!multiPage.completeAndTrusted, "multi-page stepping must not be trusted")
            try expect(multiPage.state.lastVerifiedSyncAt == nil, "multi-page stepping must not renew verified sync")
            try expectEqual(multiPage.state.marks[id], 1_001)
            try expect(multiPage.state.warnings.contains { $0.contains("conflicting deletes") }, "conflicting delete warning")

            // 3. Repeating an extreme tombstone across pages never increments the clamped mark past base + 1.
            let repeatedHugeService = ScriptedSyncService(keyset: keyset, pages: [
                SyncPage(keysetId: vault.keysetId, items: [tombstone(VaultEngine.maxSafeInteger)], hasMore: true, cursor: 1),
                SyncPage(keysetId: vault.keysetId, items: [tombstone(VaultEngine.maxSafeInteger)], hasMore: false, cursor: 2)
            ])
            let repeatedHuge = try await VaultEngine.syncWithOutcome(service: repeatedHugeService, state: initial, keys: keys)
            try expect(!repeatedHuge.completeAndTrusted, "repeated huge tombstone must not be trusted")
            try expectEqual(repeatedHuge.state.marks[id], 2)

            // 4. Oversized page is refused without applying its rows.
            let oversizedItems = (0..<(VaultEngine.maxRowsPerPage + 1)).map { _ in
                SyncRow(id: Encoding.newUUID(), keysetId: vault.keysetId, collection: "logins", rowVersion: 1, ciphertext: nil, deletedAt: "2026-12-08T00:00:00Z")
            }
            let oversizedService = ScriptedSyncService(keyset: keyset, pages: [
                SyncPage(keysetId: vault.keysetId, items: oversizedItems, hasMore: false, cursor: 1)
            ])
            let oversized = try await VaultEngine.syncWithOutcome(service: oversizedService, state: initial, keys: keys)
            try expect(!oversized.completeAndTrusted, "oversized page must not be trusted")
            try expectEqual(oversized.state.marks.count, initial.marks.count)
            try expect(oversized.state.warnings.contains { $0.contains("more items in one sync page") }, "oversized warning")

            // 5. Legitimate cross-page authenticated live update (v1005) followed by delete (v1006) stays trusted.
            let liveThenDeleteService = ScriptedSyncService(keyset: keyset, pages: [
                SyncPage(keysetId: vault.keysetId, items: [try vault.row(id, loginPayload("Updated"), version: 1_005)], hasMore: true, cursor: 1),
                SyncPage(keysetId: vault.keysetId, items: [tombstone(1_006)], hasMore: false, cursor: 2)
            ])
            let legit = try await VaultEngine.syncWithOutcome(service: liveThenDeleteService, state: initial, keys: keys)
            try expect(legit.completeAndTrusted, "authenticated update then delete should be trusted")
            try expectEqual(legit.state.marks[id], 1_006)
            try expect(legit.state.warnings.isEmpty, "no warnings on legitimate delete: \(legit.state.warnings)")
        }

        run.check("linking checks the callback's state, and reports a denial") {
            let (url, pending) = Linking.begin(origin: URL(string: "https://relocker.example.com")!, client: "ios", label: "iPhone")
            try expectEqual(pending.redirectURI, "https://relocker.example.com/auth/ios/callback")
            let query = URLComponents(url: url, resolvingAgainstBaseURL: false)!.queryItems!
            try expectEqual(query.first { $0.name == "code_challenge" }?.value, Encoding.base64URL(Primitives.sha256(Encoding.utf8(pending.verifier))))
            try expectEqual(url.path, "/api/auth/authorize")
            let good = URL(string: "\(pending.redirectURI)?code=abc&state=\(pending.state)")!
            try expectEqual(try Linking.code(from: good, pending: pending), "abc")
            try expectThrows("forged state") { _ = try Linking.code(from: URL(string: "\(pending.redirectURI)?code=abc&state=forged")!, pending: pending) }
            try expectThrows("another callback") { _ = try Linking.code(from: URL(string: "https://evil.example/auth/ios/callback?code=abc&state=\(pending.state)")!, pending: pending) }
            do {
                _ = try Linking.code(from: URL(string: "\(pending.redirectURI)?error=access_denied&state=\(pending.state)")!, pending: pending)
                throw CheckFailure(description: "a denial was accepted")
            } catch let failure as Linking.Failure {
                try expectEqual(failure, .denied)
            }
        }
    }
}

extension Optional {
    func unwrap(_ name: String) throws -> Wrapped {
        guard let value = self else { throw CheckFailure(description: "\(name) missing") }
        return value
    }
}
