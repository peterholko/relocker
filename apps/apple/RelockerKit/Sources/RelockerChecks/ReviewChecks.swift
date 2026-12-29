import Foundation
import RelockerApple
import RelockerCore

/// Checks written for the December 2026 security review's findings, one or more per finding.
enum ReviewChecks {
    /// Node's `normalize("NFKD")` (ICU 77.1, Unicode 16) for the sequences Foundation's own
    /// compatibility decomposition gets wrong, and the review's five end-to-end passwords.
    /// Made with apps/apple's review notes; the shared vectors will carry them too.
    static let nfkdCases: [(String, String)] = [
        ("\u{385}\u{316}", "20cc96cc88cc81"),
        ("\u{1FC1}\u{316}", "20cc96cc88cd82"),
        ("\u{1FCD}\u{316}", "20cc96cc93cc80"),
        ("\u{1FCE}\u{316}", "20cc96cc93cc81"),
        ("\u{1FCF}\u{316}", "20cc96cc93cd82"),
        ("\u{1FDD}\u{316}", "20cc96cc94cc80"),
        ("\u{1FDE}\u{316}", "20cc96cc94cc81"),
        ("\u{1FDF}\u{316}", "20cc96cc94cd82"),
        ("\u{1FED}\u{316}", "20cc96cc88cc80"),
        ("\u{1FEE}\u{316}", "20cc96cc88cc81"),
        ("\u{1FFD}\u{316}", "20cc96cc81"),
        ("\u{300}\u{FF9E}", "e38299cc80"),
        ("\u{300}\u{FF9F}", "e3829acc80"),
        ("\u{FF76}\u{323}\u{FF9E}", "e382abe38299cca3"),
        ("\u{F77}\u{334}", "e0beb2ccb4e0bdb1e0be80"),
        ("\u{F79}\u{334}", "e0beb3ccb4e0bdb1e0be80"),
        ("\u{FC5E}\u{334}", "20ccb4d98cd991"),
        ("\u{FC5F}\u{334}", "20ccb4d98dd991"),
        ("\u{FC60}\u{334}", "20ccb4d98ed991"),
        ("\u{FC61}\u{334}", "20ccb4d98fd991"),
        ("\u{FC62}\u{334}", "20ccb4d990d991"),
        ("\u{FC63}\u{334}", "20ccb4d991d9b0"),
        ("\u{FCF2}\u{334}", "d980ccb4d98ed991"),
        ("\u{FCF3}\u{334}", "d980ccb4d98fd991"),
        ("\u{FCF4}\u{334}", "d980ccb4d990d991"),
        ("\u{F73}\u{F73}", "e0bdb1e0bdb1e0bdb2e0bdb2"),
        ("\u{F75}\u{F75}", "e0bdb1e0bdb1e0bdb4e0bdb4"),
        ("\u{F81}\u{F81}", "e0bdb1e0bdb1e0be80e0be80"),
        ("\u{344}\u{F73}", "e0bdb1e0bdb2cc88cc81"),
        ("\u{105C9}", "f0909792cc87"),
        ("\u{105E4}", "f090979acc87"),
        ("\u{105C9}\u{300}", "f0909792cc87cc80"),
        ("\u{105E4}\u{300}", "f090979acc87cc80"),
        ("six plain words open every door", "73697820706c61696e20776f726473206f70656e20657665727920646f6f72"),
        (
            "\u{39A}\u{3C9}\u{3B4}\u{3B9}\u{3BA}\u{3CC}\u{3C2} \u{385}\u{323} \u{3B3}\u{3B9}\u{3B1} \u{3C4}\u{3BF} \u{3C7}\u{3C1}\u{3B7}\u{3BC}\u{3B1}\u{3C4}\u{3BF}\u{3BA}\u{3B9}\u{3B2}\u{3CE}\u{3C4}\u{3B9}\u{3BF}",
            "ce9acf89ceb4ceb9cebacebfcc81cf822020cca3cc88cc8120ceb3ceb9ceb120cf84cebf20cf87cf81ceb7cebcceb1cf84cebfcebaceb9ceb2cf89cc81cf84ceb9cebf"
        ),
        ("\u{F40}\u{F73}\u{F73} tibetan vowel signs doubled ok", "e0bd80e0bdb1e0bdb1e0bdb2e0bdb2207469626574616e20766f77656c207369676e7320646f75626c6564206f6b"),
        (
            "\u{30D1}\u{30B9}\u{30EF}\u{30FC}\u{30C9} \u{FF76}\u{323}\u{FF9E} halfwidth voiced mark",
            "e3838fe3829ae382b9e383afe383bce38388e3829920e382abe38299cca32068616c66776964746820766f69636564206d61726b"
        ),
        ("todhri letter \u{105C9} in a long passphrase", "746f64687269206c657474657220f0909792cc8720696e2061206c6f6e672070617373706872617365")
    ]

    /// JSON.stringify's spelling of each number (Node 24).
    static let jsonNumbers: [(String, String)] = [
        ("0", "0"), ("-0", "0"), ("1", "1"), ("-1", "-1"), ("0.5", "0.5"), ("-0.5", "-0.5"), ("0.1", "0.1"),
        ("0.30000000000000004", "0.30000000000000004"), ("0.3333333333333333", "0.3333333333333333"),
        ("100", "100"), ("1234.5678", "1234.5678"), ("4.35", "4.35"), ("0.001", "0.001"), ("0.000001", "0.000001"),
        ("1e-7", "1e-7"), ("1.5e-7", "1.5e-7"), ("-2.5e-8", "-2.5e-8"), ("1.23e-18", "1.23e-18"),
        ("100000000000000000000", "100000000000000000000"), ("1e+21", "1e+21"), ("1.5e+21", "1.5e+21"),
        ("9007199254740992", "9007199254740992"), ("9007199254740994", "9007199254740994"),
        ("1152921504606847000", "1152921504606847000"), ("123456789012345680000", "123456789012345680000"),
        ("1e+100", "1e+100"), ("-1e-100", "-1e-100"), ("1.7976931348623157e+308", "1.7976931348623157e+308"),
        ("5e-324", "5e-324"), ("2.2250738585072014e-308", "2.2250738585072014e-308"),
        ("10000000000000000", "10000000000000000"), ("12345678901234567000", "12345678901234567000")
    ]

    static func run(_ run: CheckRun) async {
        // Finding 5: URLComponents.percentEncodedQuery traps on text that isn't valid percent-encoding.
        run.check("a hostile link code is refused, never a crash") {
            let origin = URL(string: "https://relocker.example")!
            for hostile in [
                "relocker-link:1?o=%zz", "relocker-link:1?hello world", "relocker-link:1?\"", "relocker-link:1?o=%",
                "relocker-link:1?#", "relocker-link:1?[x]", "relocker-link:1?o=\u{E9}", "relocker-link:1?o=%E9", "relocker-link:1?%",
                "relocker-link:1?o=https%3A%2F%2Frelocker.example&c=%zz", "relocker-link:1?o=https://relocker.example&c=a b"
            ] {
                try expectThrows(hostile) { _ = try LinkCode.parse(hostile, origin: origin) }
            }
        }

        // crypto finding 2: Foundation's compatibility decomposition isn't standard NFKD.
        run.check("the master password is normalized exactly as JavaScript's NFKD normalizes it") {
            for (input, expected) in nfkdCases {
                let scalars = input.unicodeScalars.map { String(format: "U+%04X", $0.value) }.joined(separator: " ")
                try expectEqual(Encoding.hex(try KeySchedule.masterPasswordBytes(input)), expected, scalars)
            }
        }

        // crypto minor: canonical equivalence let `RLS` + Kelvin sign and a trailing U+0085 through.
        run.check("printable keys are ASCII only and compared byte for byte") {
            for format in [PrintableKeyFormat.secretKey, .authenticatorBackupKey] {
                let key = Encoding.randomBytes(32)
                let text = try format.format(key)
                for good in [text, text.lowercased(), " \(text)\r\n", text.replacingOccurrences(of: "-", with: " "), "\t" + text.replacingOccurrences(of: "-", with: "")] {
                    try expectEqual(try format.parse(good), key, "\(format.prefix) spelling \(good.debugDescription)")
                }
                let kelvin = String(format.prefix.dropLast()) + (format.prefix.hasSuffix("K") ? "\u{212A}" : "\u{FF22}") + text.dropFirst(4)
                for bad in [
                    kelvin, text + "\u{85}", "\u{A0}" + text, text + "\u{2028}", text.replacingOccurrences(of: "-", with: "\u{2010}"),
                    "\u{FEFF}" + text, text.replacingOccurrences(of: "-", with: "\u{3000}")
                ] {
                    try expectThrows("\(format.prefix) spelling \(bad.unicodeScalars.map { String($0.value, radix: 16) })") { _ = try format.parse(bad) }
                }
            }
        }

        // crypto minor: Swift wrote some numbers differently from JSON.stringify and merged equivalent keys.
        run.check("JSON numbers and object keys are written exactly as JSON.stringify writes them") {
            for (input, expected) in jsonNumbers {
                try expectEqual(JSONValue.number(Double(input)!).stringified(), expected, input)
            }
            // Two keys that are canonically equivalent, but different code points, are two keys in JavaScript.
            let text = "{\"\u{E9}\":1,\"e\u{301}\":2}"
            let parsed = try JSONValue.parse(text)
            try expectEqual(Array(parsed.stringified().utf8), Array(text.utf8), "equivalent keys kept apart")
            try expect(parsed["e\u{301}"]?.intValue == 2 && parsed["\u{E9}"]?.intValue == 1, "each key reads its own value")
        }

        // apple note: the server's own error message was shown in the app as written.
        await run.check("a server's own error text is never shown as written") {
            let api = RelockerAPI(
                origin: URL(string: "https://vault.example")!,
                token: "rlkd_test",
                transport: StubTransport(status: 400, code: "INVALID_REQUEST", message: "Call 555-0100 now to keep your vault")
            )
            do {
                _ = try await api.keyset()
                throw CheckFailure(description: "a refusal answered")
            } catch let error as APIError {
                try expect(!(error.errorDescription ?? "").contains("555"), "the server's text was shown: \(error.errorDescription ?? "")")
                try expectEqual(error.code, "INVALID_REQUEST")
            }
        }

        // Finding 3: one hostile answer froze a device for good, or kept a sync running for ever.
        await run.check("a hostile cursor doesn't freeze sync: the next honest answer is still applied") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, initial) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            service.put(try vault.row(Encoding.newUUID(), loginPayload("Before")))
            var state = try await VaultEngine.sync(service: service, state: initial)
            service.cursorOverride = Int.max
            state = try await VaultEngine.sync(service: service, state: state)
            try expect(state.cursor < Int.max, "a cursor no server could reach was accepted")
            service.cursorOverride = 9_007_199_254_740_991
            state = try await VaultEngine.sync(service: service, state: state)
            service.cursorOverride = nil
            service.put(try vault.row(Encoding.newUUID(), loginPayload("After")))
            state = try await VaultEngine.sync(service: service, state: state)
            try expectEqual(VaultEngine.contents(state: state, keys: keys).logins.map(\.title), ["After", "Before"])
            try expect(state.warnings.contains { $0.contains("went backwards") }, "the honest server's lower cursor is still reported: \(state.warnings)")
        }

        await run.check("a forged delete far above an item's version doesn't refuse its real later versions") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, initial) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            let id = Encoding.newUUID()
            service.put(try vault.row(id, loginPayload("Bank")))
            var state = try await VaultEngine.sync(service: service, state: initial)
            service.put(SyncRow(id: id, keysetId: vault.keysetId, collection: "logins", rowVersion: 9_007_199_254_740_991, ciphertext: nil, deletedAt: "2026-12-01T00:00:00Z"))
            state = try await VaultEngine.sync(service: service, state: state)
            try expect(state.rows[id] == nil, "the delete still applies")
            try expect(state.warnings.contains { $0.contains("far") }, "a far delete is reported: \(state.warnings)")
            service.put(try vault.row(id, loginPayload("Bank, edited"), version: 2))
            state = try await VaultEngine.sync(service: service, state: state)
            try expectEqual(VaultEngine.contents(state: state, keys: keys).logins.map(\.title), ["Bank, edited"])

            // An ordinary delete, a few versions on, still holds against a replay of the old copy.
            let other = Encoding.newUUID()
            let first = try vault.row(other, loginPayload("Old"))
            service.put(first)
            state = try await VaultEngine.sync(service: service, state: state)
            service.put(SyncRow(id: other, keysetId: vault.keysetId, collection: "logins", rowVersion: 4, ciphertext: nil, deletedAt: "2026-12-01T00:00:00Z"))
            state = try await VaultEngine.sync(service: service, state: state)
            service.put(first)
            state = try await VaultEngine.sync(service: service, state: state)
            try expect(state.rows[other] == nil, "a replayed copy of a deleted item came back")
        }

        await run.check("a forged row can't raise an item's version mark: only one that decrypts there can") {
            let vault = FakeVault()
            let service = FakeService(keyset: try vault.keysetResponse())
            let (keys, initial) = try await VaultEngine.firstUnlock(service: service, masterPassword: vault.password, secretKey: vault.secretKey)
            let id = Encoding.newUUID()
            service.put(try vault.row(id, loginPayload("Bank")))
            var state = try await VaultEngine.sync(service: service, state: initial, keys: keys)
            // The version-1 ciphertext presented as version 99: it doesn't authenticate there.
            var forged = try vault.row(id, loginPayload("Bank"))
            forged.rowVersion = 99
            service.put(forged)
            state = try await VaultEngine.sync(service: service, state: state, keys: keys)
            try expectEqual(state.marks[id], 1)
            try expect(state.warnings.contains { $0.contains("doesn't decrypt") }, "the forged row is reported: \(state.warnings)")
            service.put(try vault.row(id, loginPayload("Bank, edited"), version: 2))
            state = try await VaultEngine.sync(service: service, state: state, keys: keys)
            try expectEqual(VaultEngine.contents(state: state, keys: keys).logins.map(\.title), ["Bank, edited"])
        }

        await run.check("a server that says there's more without moving on can't keep a sync running") {
            let vault = FakeVault()
            let endless = EndlessService(keyset: try vault.keysetResponse(), keysetId: vault.keysetId, limit: 5_000)
            let state = try await VaultEngine.sync(service: endless, state: VaultState(keysetId: vault.keysetId, checkValues: try vault.keysetResponse().collections.mapValues(\.writeVerifier)))
            try expect(endless.calls < 5_000, "sync was still asking after \(endless.calls) pages")
            try expect(!state.warnings.isEmpty, "the stalled server is reported")

            let creeping = EndlessService(keyset: try vault.keysetResponse(), keysetId: vault.keysetId, limit: 100_000, step: 1)
            _ = try await VaultEngine.sync(service: creeping, state: VaultState(keysetId: vault.keysetId, checkValues: try vault.keysetResponse().collections.mapValues(\.writeVerifier)))
            try expect(creeping.calls <= 1_000, "one sync asked for \(creeping.calls) pages")
        }

        // Finding 4: the cache key was the same on every device of the vault.
        run.check("another device's copy of the same vault doesn't open here") {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-cache-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: directory) }
            let keys = VaultKeys(keysetId: Encoding.newUUID(), keys: [.logins: Encoding.randomBytes(32), .passkeys: Encoding.randomBytes(32)])
            let mac = CacheStore(fileURL: directory.appendingPathComponent("mac.sealed"), anchor: MemoryAnchor())
            let phone = CacheStore(fileURL: directory.appendingPathComponent("phone.sealed"), anchor: MemoryAnchor())
            var stale = VaultState(keys: keys)
            stale.cursor = 3
            for _ in 0..<10 { try mac.save(stale, keys: keys) }
            var fresh = VaultState(keys: keys)
            fresh.cursor = 400
            try phone.save(fresh, keys: keys)
            try Data(contentsOf: mac.fileURL).write(to: phone.fileURL)
            try expectThrows("the Mac's copy opened on the phone") { _ = try phone.load(keys: keys) }
        }
    }
}

/// A server that always says there's more, moving its cursor by `step` (0: not at all).
final class EndlessService: RelockerService, @unchecked Sendable {
    let keysetResponse: KeysetResponse
    let keysetId: String
    let limit: Int
    let step: Int
    private(set) var calls = 0
    struct Stopped: Error {}

    init(keyset: KeysetResponse, keysetId: String, limit: Int, step: Int = 0) {
        keysetResponse = keyset
        self.keysetId = keysetId
        self.limit = limit
        self.step = step
    }

    func keyset() async throws -> KeysetResponse { keysetResponse }

    func sync(since: Int) async throws -> SyncPage {
        calls += 1
        if calls >= limit { throw Stopped() }
        return SyncPage(keysetId: keysetId, items: [], hasMore: true, cursor: since + step)
    }

    func createItem(id: String, keysetId: String, collection: Collection, ciphertext: String, writeProof: String) async throws -> Int { 1 }
    func updateItem(id: String, keysetId: String, collection: Collection, expectedRowVersion: Int, ciphertext: String, writeProof: String) async throws -> Int { expectedRowVersion + 1 }
    func audit(event: String, itemId: String?) async throws {}
}
