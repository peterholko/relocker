import AuthenticationServices
import Foundation
import RelockerApple
import RelockerCore
import RelockerUI

/// The Keychain in memory. Keys come back without a prompt.
final class MemoryKeychain: DeviceKeychain, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var keys: VaultKeys?
    private(set) var device: DeviceRecord?
    private(set) var pins: VaultPins?
    var failPinReads = false
    var failDeletes = false
    var failDeviceReads = false
    /// The owner cancels the system prompt each time it asks to open the keys.
    var promptCancelled = false

    func saveKeys(_ keys: VaultKeys) throws { lock.withLock { self.keys = keys } }
    func loadKeys(reason: String) async throws -> VaultKeys? {
        if promptCancelled { throw KeychainError.status(errSecUserCanceled) }
        return lock.withLock { keys }
    }
    func hasKeys() -> Bool { lock.withLock { keys != nil } }
    func saveDevice(_ device: DeviceRecord) throws { lock.withLock { self.device = device } }
    func loadDevice() -> DeviceRecord? { try? readDevice() }
    func readDevice() throws -> DeviceRecord? {
        try lock.withLock {
            if failDeviceReads { throw CheckFailure(description: "Keychain link read refused") }
            return device
        }
    }
    func savePins(_ pins: VaultPins) throws { lock.withLock { self.pins = pins } }
    func loadPins() throws -> VaultPins? {
        try lock.withLock {
            if failPinReads { throw CheckFailure(description: "Keychain pin read refused") }
            return pins
        }
    }

    func deleteSecrets() throws {
        try lock.withLock {
            if failDeletes { throw CheckFailure(description: "Keychain deletion refused") }
            keys = nil
            device = nil
        }
    }

    func deleteAll() throws {
        try lock.withLock {
            if failDeletes { throw CheckFailure(description: "Keychain deletion refused") }
            keys = nil
            device = nil
            pins = nil
        }
    }
}

final class MemoryNotes: DeviceNotes, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: String] = [:]

    func string(forKey defaultName: String) -> String? { lock.withLock { values[defaultName] } }
    func set(_ value: Any?, forKey defaultName: String) { lock.withLock { values[defaultName] = value as? String } }
    func removeObject(forKey defaultName: String) { lock.withLock { values[defaultName] = nil } }
}

/// The AutoFill suggestion list: the item IDs it holds.
final class MemoryIdentities: CredentialIdentityList, @unchecked Sendable {
    private let lock = NSLock()
    private var ids: Set<String> = []

    var current: Set<String> { lock.withLock { ids } }

    func replace(with contents: VaultContents) async {
        let next = Set(contents.logins.map(\.id) + contents.passkeys.map(\.id))
        lock.withLock { ids = next }
    }

    func removeAll() async { lock.withLock { ids = [] } }

    /// As if the owner had turned Relocker on under AutoFill & Passwords.
    func isEnabled() async -> Bool { true }
}

/// The Worker's device API in front of a FakeService, over the real RelockerAPI client. It can
/// answer as if the device were revoked, be unreachable, answer slowly, or hold a sync until the
/// check lets it go.
final class ServiceTransport: HTTPTransport, @unchecked Sendable {
    let service: FakeService
    private let lock = NSLock()
    private var _revoked = false
    private var _offline = false
    private var _delay: Duration?
    private var _holding = false
    private var _losing = false
    private var held: [CheckedContinuation<Void, Never>] = []
    private var syncRequests = 0
    private var failSyncAt: Int?
    private var revokeSyncAt: Int?
    private var _seenAuthorizations: [(url: String, authorization: String)] = []
    private var _revokedTokens: Set<String> = []

    init(service: FakeService) {
        self.service = service
    }

    var seenAuthorizations: [(url: String, authorization: String)] {
        lock.withLock { _seenAuthorizations }
    }

    func revoke(token: String) {
        lock.withLock { _ = _revokedTokens.insert(token) }
    }

    var revoked: Bool {
        get { lock.withLock { _revoked } }
        set { lock.withLock { _revoked = newValue } }
    }

    var offline: Bool {
        get { lock.withLock { _offline } }
        set { lock.withLock { _offline = newValue } }
    }

    var delay: Duration? {
        get { lock.withLock { _delay } }
        set { lock.withLock { _delay = newValue } }
    }

    /// From now on, each sync request waits until `release`.
    func hold() { lock.withLock { _holding = true } }

    /// Let one more sync page through, then make the next page fail as a network outage.
    func failAfterOneSyncPage() {
        lock.withLock { failSyncAt = syncRequests + 2 }
    }

    /// Let one more sync page through, then answer page 2 with 401 DEVICE_REVOKED.
    func revokeAfterOneSyncPage() {
        lock.withLock { revokeSyncAt = syncRequests + 2 }
    }

    /// The next item write reaches the server, but its answer never comes back.
    func loseNextWriteAnswer() { lock.withLock { _losing = true } }

    private func losesAnswer() -> Bool {
        lock.withLock {
            defer { _losing = false }
            return _losing
        }
    }

    var waiting: Int { lock.withLock { held.count } }

    func release() {
        let waiters: [CheckedContinuation<Void, Never>] = lock.withLock {
            _holding = false
            defer { held = [] }
            return held
        }
        waiters.forEach { $0.resume() }
    }

    /// Waits (up to five seconds) until a request is being held.
    func untilHeld() async throws {
        for _ in 0..<500 where waiting == 0 {
            try await Task.sleep(for: .milliseconds(10))
        }
        try expect(waiting > 0, "no request reached the server")
    }

    func perform(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        if offline { throw URLError(.notConnectedToInternet) }
        if let delay { try await Task.sleep(for: delay) }
        let url = request.url!
        func answer(_ status: Int, _ body: Data) -> (Data, HTTPURLResponse) {
            (body, HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!)
        }
        func json(_ status: Int, _ object: Any) throws -> (Data, HTTPURLResponse) {
            answer(status, try JSONSerialization.data(withJSONObject: object))
        }
        if let auth = request.value(forHTTPHeaderField: "Authorization") {
            lock.withLock { _seenAuthorizations.append((url.absoluteString, auth)) }
            let bearer = auth.hasPrefix("Bearer ") ? String(auth.dropFirst("Bearer ".count)) : auth
            let tokenRevoked = lock.withLock { _revokedTokens.contains(bearer) }
            if revoked || tokenRevoked {
                return try json(401, ["error": ["code": "DEVICE_REVOKED", "message": "This device was revoked. Link it again."]])
            }
        }
        switch (request.httpMethod ?? "GET", url.path) {
        case ("POST", "/api/auth/token"):
            return try json(200, ["access_token": "rlkd_\(UUID().uuidString)", "device_id": Encoding.newUUID(), "expires_in": 86_400])
        case ("GET", "/api/session"):
            return try json(200, ["authenticated": true])
        case ("GET", "/api/keyset"):
            return answer(200, try JSONEncoder().encode(try await service.keyset()))
        case ("GET", "/api/sync"):
            let (fail, revokePage) = lock.withLock { () -> (Bool, Bool) in
                syncRequests += 1
                return (syncRequests == failSyncAt, syncRequests == revokeSyncAt)
            }
            if revokePage {
                return try json(401, ["error": ["code": "DEVICE_REVOKED", "message": "This device was revoked. Link it again."]])
            }
            if fail { throw URLError(.notConnectedToInternet) }
            let holding = lock.withLock { _holding }
            if holding {
                await withCheckedContinuation { continuation in
                    lock.withLock { held.append(continuation) }
                }
            }
            if let auth = request.value(forHTTPHeaderField: "Authorization") {
                let bearer = auth.hasPrefix("Bearer ") ? String(auth.dropFirst("Bearer ".count)) : auth
                let tokenRevoked = lock.withLock { _revokedTokens.contains(bearer) }
                if revoked || tokenRevoked {
                    return try json(401, ["error": ["code": "DEVICE_REVOKED", "message": "This device was revoked. Link it again."]])
                }
            }
            let since = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "since" }?.value.flatMap(Int.init) ?? 0
            return answer(200, try JSONEncoder().encode(try await service.sync(since: since)))
        case ("POST", "/api/items"):
            let body = try JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: String] ?? [:]
            let version = try await service.createItem(
                id: body["id"] ?? "",
                keysetId: body["keysetId"] ?? "",
                collection: Collection(rawValue: body["collection"] ?? "") ?? .logins,
                ciphertext: body["ciphertext"] ?? "",
                writeProof: body["writeProof"] ?? ""
            )
            if losesAnswer() { throw URLError(.networkConnectionLost) }
            return try json(201, ["rowVersion": version])
        case ("PUT", let path) where path.hasPrefix("/api/items/"):
            let body = try JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any] ?? [:]
            let version: Int
            do {
                version = try await service.updateItem(
                    id: url.lastPathComponent,
                    keysetId: body["keysetId"] as? String ?? "",
                    collection: Collection(rawValue: body["collection"] as? String ?? "") ?? .logins,
                    expectedRowVersion: body["expectedRowVersion"] as? Int ?? 0,
                    ciphertext: body["ciphertext"] as? String ?? "",
                    writeProof: body["writeProof"] as? String ?? ""
                )
            } catch let APIError.server(status, code, message) {
                return try json(status, ["error": ["code": code, "message": message]])
            }
            if losesAnswer() { throw URLError(.networkConnectionLost) }
            return try json(200, ["rowVersion": version])
        case ("POST", "/api/audit"):
            let body = try JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: String] ?? [:]
            try await service.audit(event: body["event"] ?? "", itemId: body["itemId"])
            return try json(200, ["ok": true])
        default:
            return try json(404, ["error": ["code": "NOT_FOUND", "message": "Not found."]])
        }
    }
}

/// A RelockerDevice wired to fakes, with every store it writes to in reach.
struct DeviceUnderTest {
    let vault: FakeVault
    let service: FakeService
    let transport: ServiceTransport
    let keychain = MemoryKeychain()
    let anchor = MemoryAnchor()
    let notes = MemoryNotes()
    let identities = MemoryIdentities()
    let cache: CacheStore
    let directory: URL
    let device: RelockerDevice

    init(vault: FakeVault = FakeVault()) throws {
        self.vault = vault
        service = FakeService(keyset: try vault.keysetResponse())
        transport = ServiceTransport(service: service)
        (cache, directory) = CacheChecks.temporaryCache(anchor)
        device = RelockerDevice(
            configuration: RelockerConfiguration(origin: URL(string: "https://vault.example")!, client: "ios", keychainGroup: nil, appGroup: nil),
            keychain: keychain,
            cache: cache,
            notes: notes,
            transport: transport,
            identities: identities
        )
    }

    /// The same device as another process has it: the AutoFill extension beside the app, or the app
    /// after a restart. It shares the stores, and nothing in memory.
    func anotherProcess() -> RelockerDevice {
        RelockerDevice(configuration: device.configuration, keychain: keychain, cache: cache, notes: notes, transport: transport, identities: identities)
    }

    /// Links through the device itself, as the app does after the owner approves.
    func linkAgain(_ device: RelockerDevice? = nil) async throws {
        transport.revoked = false
        let code = "relocker-link:1?o=https%3A%2F%2Fvault.example&c=\(String(repeating: "a", count: 43))&v=\(String(repeating: "b", count: 43))"
        try await (device ?? self.device).link(with: try LinkCode.parse(code, origin: self.device.configuration.origin))
    }

    /// What linking leaves: a token, as if the owner had approved this device.
    func link() throws {
        try keychain.saveDevice(DeviceRecord(
            token: "rlkd_\(UUID().uuidString)",
            deviceId: Encoding.newUUID(),
            expiresAt: Date().addingTimeInterval(86_400),
            origin: device.configuration.canonicalOrigin
        ))
    }

    func firstUnlock() async throws -> UnlockedVault {
        try await device.firstUnlock(masterPassword: vault.password, secretKeyText: try PrintableKeyFormat.secretKey.format(vault.secretKey))
    }

    /// Nothing secret is left: no keys, no link, no copy, no AutoFill list.
    func expectWiped(_ label: String) throws {
        try expect(keychain.keys == nil, "\(label): keys left")
        try expect(keychain.device == nil, "\(label): link left")
        try expect(!FileManager.default.fileExists(atPath: cache.fileURL.path), "\(label): copy left")
        try expect(identities.current.isEmpty, "\(label): AutoFill list left: \(identities.current)")
    }

    func cleanUp() {
        try? FileManager.default.removeItem(at: directory)
    }
}

/// The passwords an AutoFill panel handed over.
private final class Filled {
    var passwords: [String] = []
}

enum DeviceChecks {
    static func run(_ run: CheckRun) async {
        await run.check("old password QuickType identities cannot release a password") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            test.service.put(try test.vault.row(id, loginPayload("Provider-wide", host: "readthedocs.io", match: "domain")))
            let opened = try await test.firstUnlock()
            let unsafe = ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: "readthedocs.io", type: .domain),
                user: "Provider-wide-user", recordIdentifier: id
            )
            try expect(AutoFillChoice.login(for: unsafe, in: opened.contents) == nil, "unsafe old identity released a password")
            let safe = ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: "example.com", type: .domain),
                user: "Provider-wide-user", recordIdentifier: id
            )
            try expect(AutoFillChoice.login(for: safe, in: opened.contents) == nil, "old direct identity released a password")
        }

        await run.check("manual AutoFill requires a valid requesting host even for another-site search") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            let opened = try await test.firstUnlock()
            let login = opened.contents.logins[0]
            try expect(!AutoFillRequestHosts.canRelease(login, to: AutoFillRequestHosts.parse([]), allowOtherSite: true),
                       "empty service list authorized a cross-site password")
            let invalid = AutoFillRequestHosts.parse([
                ASCredentialServiceIdentifier(identifier: "https://example.com/path", type: .domain),
                ASCredentialServiceIdentifier(identifier: "ftp://example.com/login", type: .URL),
                ASCredentialServiceIdentifier(identifier: "https://user:pass@example.com/login", type: .URL)
            ])
            try expect(invalid.isEmpty, "malformed service identifiers produced a host")
            try expect(!AutoFillRequestHosts.canRelease(login, to: invalid, allowOtherSite: true),
                       "malformed service identifiers authorized a cross-site password")
            let valid = AutoFillRequestHosts.parse([
                ASCredentialServiceIdentifier(identifier: "https://example.com/login", type: .URL)
            ])
            try expectEqual(valid.map(\.host), ["example.com"])
            try expectEqual(valid[0].source, .securePage)
            try expect(AutoFillRequestHosts.canRelease(login, to: valid, allowOtherSite: false), "matching site was refused")
            let customPort = AutoFillRequestHosts.parse([
                ASCredentialServiceIdentifier(identifier: "https://example.com:8443/login", type: .URL)
            ])
            try expectEqual(customPort.map(\.host), ["example.com"])
            try expectEqual(customPort[0].source, .otherPage, "a custom HTTPS port skipped confirmation")
            let domainOnly = AutoFillRequestHosts.parse([
                ASCredentialServiceIdentifier(identifier: "example.com", type: .domain)
            ])
            try expectEqual(domainOnly.map(\.host), ["example.com"])
            try expectEqual(domainOnly[0].source, .app, "a domain alone was taken for a page")
        }

        #if os(macOS)
        await run.check("the AutoFill list warns about pages without standard HTTPS, and only names an app's websites") {
            guard await ScreenRenderer.drawsSwiftUI() else { throw CheckFailure(description: "SwiftUI drew nothing off screen") }
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            for (title, host) in [("Bank", "bank.com"), ("Shop", "shop.net"), ("Elsewhere", "example.org")] {
                test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload(title, host: host)))
            }
            _ = try await test.firstUnlock()
            typealias Site = ASCredentialServiceIdentifier
            func list(_ services: [Site]) async throws -> (model: ProviderModel, text: String) {
                let model = await ProviderModel(
                    request: .list(services: services, passkeys: nil),
                    finish: ProviderCompletion(password: { _, _ in }, assertion: { _ in }, registration: { _ in }, saved: {}, cancel: { _ in }, configured: {}),
                    device: test.device
                )
                await model.unlock()
                return (model, await MainActor.run { ScreenRenderer.drawnText(ScreenGallery.autoFill(model)) })
            }
            let warning = "isn't on a standard HTTPS connection", asking = "An app is asking"

            let secure = try await list([Site(identifier: "https://bank.com/login", type: .URL)])
            try expect(!secure.text.contains(warning) && !secure.text.contains(asking), secure.text)
            try expect(secure.text.contains("bank.com") && secure.text.contains("Bank-user"), secure.text)

            for page in ["http://bank.com/login", "https://bank.com:8443/login"] {
                let other = try await list([Site(identifier: page, type: .URL)])
                try expect(other.text.contains(warning) && !other.text.contains(asking), "\(page): \(other.text)")
                try expect(await other.model.isFromOtherPage, "\(page) fills without asking")
            }

            let app = try await list([Site(identifier: "bank.com", type: .domain)])
            try expect(app.text.contains("An app is asking for your bank.com login."), app.text)
            try expect(!app.text.contains(warning), app.text)
            try expect(await !app.model.isFromOtherPage, "an app is asked about a page")

            // Of an app's many websites, every one that brings up a login is on screen.
            let many = try await list(["first.example", "shop.net", "second.example", "bank.com", "shop.net"].map { Site(identifier: $0, type: .domain) })
            try expectEqual(await many.model.namedHosts, ["shop.net", "bank.com"])
            try expect(many.text.contains("shop.net or bank.com"), many.text)
            let none = try await list(["first.example", "second.example"].map { Site(identifier: $0, type: .domain) })
            try expectEqual(await none.model.namedHosts, ["first.example"])

            // One such page among them is enough to be asked.
            let mixed = try await list([Site(identifier: "bank.com", type: .domain), Site(identifier: "http://bank.com/", type: .URL)])
            try expect(await mixed.model.isFromOtherPage, "an HTTP page beside an app's website isn't asked about")
            try expect(await !mixed.model.isFromApp, "taken for an app")
            // An app that iOS names no website for gets nothing.
            let unnamed = try await list([])
            try expect(await !unnamed.model.isFromApp, "taken for an app with a website")
            try expectEqual(await unnamed.model.namedHosts, [])
            try expect(unnamed.text.contains("no website"), unnamed.text)
        }
        #endif

        await run.check("manual AutoFill keeps exact apex and www rules separate") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let apexID = Encoding.newUUID(), wwwID = Encoding.newUUID()
            test.service.put(try test.vault.row(apexID, loginPayload("Apex", host: "example.com", match: "exact")))
            test.service.put(try test.vault.row(wwwID, loginPayload("WWW", host: "www.example.com", match: "exact")))
            let opened = try await test.firstUnlock()
            guard let apex = opened.contents.logins.first(where: { $0.id == apexID }),
                  let www = opened.contents.logins.first(where: { $0.id == wwwID }) else {
                throw CheckFailure(description: "test logins were missing")
            }
            let apexRequest = AutoFillRequestHosts.parse([
                ASCredentialServiceIdentifier(identifier: "https://example.com/login", type: .URL)
            ])
            let wwwRequest = AutoFillRequestHosts.parse([
                ASCredentialServiceIdentifier(identifier: "https://www.example.com/login", type: .URL)
            ])
            try expect(AutoFillRequestHosts.canRelease(apex, to: apexRequest, allowOtherSite: false), "apex rule refused its own host")
            try expect(!AutoFillRequestHosts.canRelease(apex, to: wwwRequest, allowOtherSite: false), "apex rule authorized www")
            try expect(AutoFillRequestHosts.canRelease(www, to: wwwRequest, allowOtherSite: false), "www rule refused its own host")
            try expect(!AutoFillRequestHosts.canRelease(www, to: apexRequest, allowOtherSite: false), "www rule authorized apex")
        }

        await run.check("online AutoFill refreshes changed site rules before offering a password") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            test.service.put(try test.vault.row(id, loginPayload("Moved login", host: "old.example.com")))
            let opened = try await test.firstUnlock()
            test.service.put(try test.vault.row(id, loginPayload("Moved login", host: "new.example.com"), version: 2))
            let result = try await test.device.refreshForAutoFill(opened)
            guard case let .fresh(refreshed) = result else { throw CheckFailure(description: "online refresh used the offline copy") }
            try expectEqual(HostMatching.match(host: "old.example.com", rules: refreshed.contents.logins[0].hosts), nil)
            try expectEqual(HostMatching.match(host: "new.example.com", rules: refreshed.contents.logins[0].hosts), "exact")
            try expect(refreshed.state.lastVerifiedSyncAt != nil, "complete sync did not renew the verified timestamp")
        }

        await run.check("offline AutoFill needs a recent verified copy, and an inconsistent server quarantines it") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            let opened = try await test.firstUnlock()
            test.transport.offline = true
            let offline = try await test.device.refreshForAutoFill(opened)
            guard case .offline = offline else { throw CheckFailure(description: "offline refresh did not ask for a cached choice") }
            var old = opened
            old.state.lastVerifiedSyncAt = Date().addingTimeInterval(-RelockerDevice.autoFillOfflineMaxAge - 10)
            do {
                _ = try await test.device.refreshForAutoFill(old)
                throw CheckFailure(description: "a copy older than seven days was offered")
            } catch AutoFillRefreshProblem.cacheTooOld {}

            test.transport.offline = false
            test.transport.delay = .milliseconds(250)
            let timedOut = try await test.device.refreshForAutoFill(opened, within: .milliseconds(20))
            guard case .offline = timedOut else { throw CheckFailure(description: "a timed-out refresh did not ask for a cached choice") }
            test.transport.delay = nil

            test.service.cursorOverride = -1
            do {
                _ = try await test.device.refreshForAutoFill(opened)
                throw CheckFailure(description: "an inconsistent server was treated as offline")
            } catch AutoFillRefreshProblem.untrusted {}
            try expect(try test.cache.load(keys: opened.keys)?.lastVerifiedSyncAt == nil, "the unsafe copy was still approved for offline AutoFill")
            test.transport.offline = true
            let quarantined = try await test.device.unlock(checkingLink: false)
            do {
                _ = try await test.device.refreshForAutoFill(quarantined)
                throw CheckFailure(description: "an inconsistent copy was offered after going offline")
            } catch AutoFillRefreshProblem.cacheTooOld {}
        }

        await run.check("a network failure after one sync page cannot release the older offline rule") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            test.service.put(try test.vault.row(id, loginPayload("Bank", host: "old.example.com")))
            let opened = try await test.firstUnlock()
            test.service.pageSize = 1
            test.service.put(try test.vault.row(id, loginPayload("Bank", host: "new.example.com"), version: 2))
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Other")))
            test.transport.failAfterOneSyncPage()
            do {
                _ = try await test.device.refreshForAutoFill(opened)
                throw CheckFailure(description: "an older rule was offered after a later page failed")
            } catch AutoFillRefreshProblem.untrusted {}
            try expect(try test.cache.load(keys: opened.keys)?.lastVerifiedSyncAt == nil, "the incomplete copy still allowed offline AutoFill")
        }

        await run.check("a page-limited online refresh cannot fall back to an older rule") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            test.service.put(try test.vault.row(id, loginPayload("Bank", host: "old.example.com")))
            let opened = try await test.firstUnlock()
            test.service.pageSize = 1
            test.service.put(try test.vault.row(id, loginPayload("Bank", host: "new.example.com"), version: 2))
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Other")))
            do {
                _ = try await test.device.refreshForAutoFill(opened, maxPages: 1)
                throw CheckFailure(description: "a partial refresh released an old rule")
            } catch AutoFillRefreshProblem.untrusted {}
            try expect(try test.cache.load(keys: opened.keys)?.lastVerifiedSyncAt == nil, "the partial copy still allowed offline AutoFill")
        }

        await run.check("a refused AutoFill refresh withdraws the saved copy an earlier outage offered") {
            func panel(_ test: DeviceUnderTest, _ filled: Filled) async -> ProviderModel {
                await ProviderModel(
                    request: .list(services: [ASCredentialServiceIdentifier(identifier: "https://example.com/login", type: .URL)], passkeys: nil),
                    finish: ProviderCompletion(
                        password: { _, password in filled.passwords.append(password) },
                        assertion: { _ in }, registration: { _ in }, saved: {}, cancel: { _ in }, configured: {}
                    ),
                    device: test.device
                )
            }
            func shut(_ model: ProviderModel) async -> Bool {
                await MainActor.run { model.vault == nil && !model.offlinePending }
            }
            func opened() async throws -> DeviceUnderTest {
                let test = try DeviceUnderTest()
                try test.link()
                test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
                _ = try await test.firstUnlock()
                return test
            }

            // Offline, and the owner agrees: the copy fills one login, once.
            let trusted = try await opened()
            defer { trusted.cleanUp() }
            let once = Filled()
            trusted.transport.offline = true
            let agreed = await panel(trusted, once)
            await agreed.unlock()
            try expect(await agreed.offlinePending, "the saved copy wasn't offered")
            await agreed.useOfflineCopy()
            let login = try await agreed.vault.unwrap("open").contents.logins[0]
            await agreed.fill(login)
            try expectEqual(once.passwords.count, 1)
            await agreed.fill(login)
            try expectEqual(once.passwords.count, 1, "one answer filled twice")

            // Offered, then "Try online again" reaches a server whose answer can't be trusted.
            let test = try await opened()
            defer { test.cleanUp() }
            let filled = Filled()
            test.transport.offline = true
            let model = await panel(test, filled)
            await model.unlock()
            try expect(await model.offlinePending, "the saved copy wasn't offered")
            test.transport.offline = false
            test.service.cursorOverride = -1
            await model.retryRefresh()
            try expect(await model.error != nil, "the owner isn't told")
            try expect(await model.vault == nil, "the copy stayed in memory")
            await model.useOfflineCopy()
            await model.fill(login)
            try expect(filled.passwords.isEmpty, "an unchecked copy filled a login")
            // Nor does going offline again bring the offer back.
            test.transport.offline = true
            await model.unlock()
            try expect(await shut(model), "the unchecked copy was offered again")

            // The same when the refusal comes at the tap that fills.
            let tapped = try await opened()
            defer { tapped.cleanUp() }
            let list = await panel(tapped, filled)
            await list.unlock()
            let shown = try await list.vault.unwrap("open").contents.logins[0]
            tapped.service.cursorOverride = -1
            await list.fill(shown)
            tapped.transport.offline = true
            await list.fill(shown)
            await list.useOfflineCopy()
            try expect(await shut(list), "the unchecked copy was offered at the next tap")
            try expect(filled.passwords.isEmpty, "an unchecked copy filled a login")
        }

        // Finding 1: the AutoFill extension threw away the DEVICE_REVOKED answer to its audit call.
        await run.check("a revocation the AutoFill extension learns of, from its audit call, wipes the device") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            let opened = try await test.firstUnlock()
            try expect(!test.identities.current.isEmpty, "the AutoFill list was written")
            test.transport.revoked = true
            await test.device.record("login.filled", itemId: opened.contents.logins[0].id)
            try test.expectWiped("after the audit call")
            try expect(test.device.takeNotice()?.contains("removed") == true, "the owner is told")
        }

        // Finding 1: the extension and the locked app never asked the server before opening.
        await run.check("unlocking asks the server first: a revoked device wipes itself and doesn't open") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            _ = try await test.firstUnlock()

            // Online and still linked: it opens from its copy.
            try expectEqual(try await test.device.unlock().contents.logins.map(\.title), ["Bank"])
            // Offline: it still opens, as the design allows.
            test.transport.offline = true
            try expectEqual(try await test.device.unlock().contents.logins.map(\.title), ["Bank"])
            test.transport.offline = false

            test.transport.revoked = true
            do {
                _ = try await test.device.unlock()
                throw CheckFailure(description: "a revoked device opened")
            } catch let error as APIError {
                try expectEqual(error.code, "DEVICE_REVOKED")
            }
            try test.expectWiped("after unlocking")
        }

        await run.check("a slow server doesn't hold up unlocking, and its late revocation still wipes") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            _ = try await test.firstUnlock()
            test.transport.revoked = true
            test.transport.delay = .milliseconds(400)
            let started = ContinuousClock.now
            try expectEqual(await test.device.checkLink(within: .milliseconds(50)), .unknown)
            try expect(ContinuousClock.now - started < .milliseconds(300), "waited past the limit")
            for _ in 0..<100 where test.keychain.device != nil {
                try await Task.sleep(for: .milliseconds(20))
            }
            try test.expectWiped("after the late answer")
            try expectEqual(await test.device.checkLink(), .unknown, "a wiped device has nothing to ask about")
        }

        // Finding 2: a sync or first unlock still waiting on the server wrote after Forget.
        await run.check("forgetting wins over a sync that's still waiting on the server") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            let opened = try await test.firstUnlock()
            test.transport.hold()
            let sync = Task { try await test.device.sync(opened) }
            try await test.transport.untilHeld()
            await test.device.forget()
            test.transport.release()
            do {
                _ = try await sync.value
                throw CheckFailure(description: "the late sync finished as if nothing happened")
            } catch is DeviceForgotten {}
            try test.expectWiped("after the late sync")
            try expect(test.keychain.pins == nil, "pins left after Forget")
            try expect(try test.anchor.load() == nil, "the cache generation came back")
        }

        await run.check("forgetting wins over a first unlock that's still waiting on the server") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            test.transport.hold()
            let unlock = Task { try await test.firstUnlock() }
            try await test.transport.untilHeld()
            await test.device.forget()
            test.transport.release()
            do {
                _ = try await unlock.value
                throw CheckFailure(description: "the late first unlock finished")
            } catch is DeviceForgotten {}
            try test.expectWiped("after the late first unlock")
            try expect(test.keychain.pins == nil, "pins left after Forget")
        }

        // crypto finding 3: a DEVICE_REVOKED answer reset the device's replay protection.
        await run.check("a revocation keeps the pins: linked again to the same vault, the device still refuses old copies") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            let first = try test.vault.row(id, loginPayload("Old password"))
            test.service.put(first)
            test.service.put(try test.vault.row(id, loginPayload("New password"), version: 2))
            let opened = try await test.firstUnlock()
            try expectEqual(opened.contents.logins.map(\.title), ["New password"])

            test.transport.revoked = true
            do {
                _ = try await test.device.sync(opened)
                throw CheckFailure(description: "a revoked device synced")
            } catch let error as APIError {
                try expectEqual(error.code, "DEVICE_REVOKED")
            }
            try test.expectWiped("after the revocation")
            try expect(test.keychain.pins?.marks[id] == 2, "the marks outlived the wipe")

            // The owner links it again; the server replays version 1 and rewinds its change counter.
            test.transport.revoked = false
            try test.link()
            test.service.put(first)
            test.service.counter = 1
            let relinked = try await test.firstUnlock()
            try expect(relinked.contents.logins.isEmpty, "the replayed old copy was accepted: \(relinked.contents.logins.map(\.title))")
            try expect(relinked.state.warnings.contains { $0.contains("older copy") }, "the replay is reported: \(relinked.state.warnings)")
            try expect(relinked.state.warnings.contains { $0.contains("went backwards") }, "the rewound counter is reported")
        }

        await run.check("the same vault's earlier pins are still enforced after a revocation and a new link") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            _ = try await test.firstUnlock()
            test.transport.revoked = true
            await test.device.record("login.filled", itemId: Encoding.newUUID())
            test.transport.revoked = false
            try test.link()
            // The keyset ID is the same, but the server now wraps another logins key under the owner's muk.
            let account = try KeySchedule.accountKeys(masterPassword: test.vault.password, secretKey: test.vault.secretKey, keysetId: test.vault.keysetId, kdf: test.vault.kdf)
            let swapped = CollectionKeys.generate()
            test.service.keysetResponse.collections["logins"] = KeysetResponse.Entry(
                wrappedKey: try CollectionKeys.wrap(muk: account.muk, keysetId: test.vault.keysetId, collection: .logins, collectionKey: swapped),
                writeVerifier: try CollectionKeys.writeVerifier(swapped)
            )
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Planted")))
            let relinked = try await test.firstUnlock()
            try expect(relinked.contents.logins.isEmpty, "data under a key the device didn't pin was trusted")
            try expect(relinked.state.warnings.contains { $0.contains("different logins key") }, "the swap is reported: \(relinked.state.warnings)")
        }

        await run.check("cache recovery preserves version and deletion marks from the Keychain") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            let old = try test.vault.row(id, loginPayload("Old password"))
            test.service.put(old)
            let opened = try await test.firstUnlock()
            test.service.put(SyncRow(id: id, keysetId: test.vault.keysetId, collection: "logins", rowVersion: 2, ciphertext: nil, deletedAt: "2026-12-03T00:00:00Z"))
            let deleted = try await test.device.sync(opened)
            try expect(deleted.contents.logins.isEmpty, "delete wasn't applied")
            try expectEqual(test.keychain.pins?.marks[id], 2)

            // An older server snapshot arrives as the sealed copy goes missing.
            try FileManager.default.removeItem(at: test.cache.fileURL)
            test.service.rows = [(1, old)]
            test.service.counter = 1
            let recovered = try await test.device.unlock(checkingLink: false)
            try expectEqual(recovered.state.marks[id], 2)
            let resynced = try await test.device.sync(recovered)
            try expect(resynced.contents.logins.isEmpty, "the deleted password returned from an older snapshot")
            try expectEqual(test.keychain.pins?.marks[id], 2)
        }

        await run.check("a failed generation write cannot make an older sealed copy pass trusted pins") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            test.service.put(try test.vault.row(id, loginPayload("Old password")))
            let opened = try await test.firstUnlock()
            let oldFile = try Data(contentsOf: test.cache.fileURL)
            test.service.put(try test.vault.row(id, loginPayload("New password"), version: 2))
            test.anchor.failSaves = true
            try await expectThrows("the generation write failed") { _ = try await test.device.sync(opened) }
            test.anchor.failSaves = false
            try expectEqual(test.keychain.pins?.marks[id], 2)

            // Generation 1 still matches its anchor, but the Keychain knows version 2.
            try oldFile.write(to: test.cache.fileURL)
            let recovered = try await test.device.unlock(checkingLink: false)
            try expectEqual(recovered.state.marks[id], 2)
            try expect(recovered.contents.logins.isEmpty, "an older password escaped the trusted pins")

            test.keychain.failPinReads = true
            try await expectThrows("an unreadable Keychain record opened the cache") {
                _ = try await test.device.unlock(checkingLink: false)
            }
        }

        await run.check("a stale save cannot replace a newer cache or its Keychain pins") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let id = Encoding.newUUID()
            let old = try test.vault.row(id, loginPayload("Old password"))
            test.service.put(old)
            let opened = try await test.firstUnlock()
            test.service.put(try test.vault.row(id, loginPayload("New password"), version: 2))
            let latest = try await test.device.sync(opened)
            try expectEqual(latest.contents.logins.map(\.title), ["New password"])

            // A second process that opened before version 2 finishes after the newer save.
            test.service.rows = [(1, old)]
            test.service.counter = 1
            do {
                _ = try await test.device.sync(opened)
                throw CheckFailure(description: "the stale save replaced newer data")
            } catch is DeviceStaleState {}
            try expectEqual(try test.cache.load(keys: latest.keys)?.marks[id], 2)
            try expectEqual(test.keychain.pins?.marks[id], 2)
        }

        await run.check("linked to another vault, or forgotten by the owner, the device starts afresh") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Old vault")))
            _ = try await test.firstUnlock()
            test.transport.revoked = true
            await test.device.record("login.filled", itemId: Encoding.newUUID())
            try expect(test.keychain.pins != nil, "pins kept after the revocation")

            // Another vault: the record doesn't apply, and nothing warns.
            let other = FakeVault()
            test.transport.revoked = false
            test.service.keysetResponse = try other.keysetResponse()
            test.service.rows = []
            test.service.put(try other.row(Encoding.newUUID(), loginPayload("New vault")))
            try test.link()
            let relinked = try await test.device.firstUnlock(masterPassword: other.password, secretKeyText: try PrintableKeyFormat.secretKey.format(other.secretKey))
            try expectEqual(relinked.contents.logins.map(\.title), ["New vault"])
            try expect(relinked.state.warnings.isEmpty, "warnings: \(relinked.state.warnings)")
            try expectEqual(test.keychain.pins?.keysetId, other.keysetId)

            // Forget deletes the record too.
            await test.device.forget()
            try expect(test.keychain.pins == nil, "pins left after Forget")
        }

        await run.check("a reconfigured server origin never sends the old bearer token and clears local state") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            _ = try await test.firstUnlock()
            let originalToken = try expectPresent(test.keychain.device?.token, "missing original token")

            let otherTransport = ServiceTransport(service: test.service)
            let reconfigured = RelockerDevice(
                configuration: RelockerConfiguration(origin: URL(string: "https://attacker.example")!, client: "ios", keychainGroup: nil, appGroup: nil),
                keychain: test.keychain,
                cache: test.cache,
                notes: test.notes,
                transport: otherTransport,
                identities: test.identities
            )
            try expect(!reconfigured.isLinked, "reconfigured device reported linked to another origin")
            try expect(!reconfigured.hasKeys, "reconfigured device exposed keys for another origin")
            try expectEqual(await reconfigured.checkLink(), .removed)
            try expect(otherTransport.seenAuthorizations.isEmpty, "old bearer token was sent to the new origin: \(otherTransport.seenAuthorizations)")
            try test.expectWiped("after origin mismatch")
            try expect(test.keychain.pins == nil, "pins from old origin survived mismatch")
            try expect(reconfigured.takeNotice()?.contains("another server") == true, "mismatch notice missing")

            // Legacy device record without an issuing origin is also refused without sending its token.
            try test.keychain.saveDevice(DeviceRecord(token: originalToken, deviceId: Encoding.newUUID(), expiresAt: Date().addingTimeInterval(86_400), origin: nil))
            try expect(!reconfigured.isLinked, "legacy record reported linked")
            do {
                _ = try await reconfigured.unlock()
                throw CheckFailure(description: "legacy record opened")
            } catch let error as APIError {
                try expectEqual(error.code, "NOT_LINKED")
            }
            try expect(otherTransport.seenAuthorizations.isEmpty, "legacy token was sent over the network")
            try test.expectWiped("after legacy record rejection")
        }

        await run.check("a late revocation response for an old link never erases a newer device link") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let oldLink = try expectPresent(test.keychain.device, "old link missing")
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            let opened = try await test.firstUnlock()

            test.transport.hold()
            let oldSync = Task { try await test.device.sync(opened) }
            try await test.transport.untilHeld()

            // Re-link through the real QR code path while the old sync is still in flight, then revoke the old token.
            try await test.linkAgain()
            let newLink = try expectPresent(test.keychain.device, "new link missing")
            try expect(newLink.token != oldLink.token, "re-link did not install a new token")
            try expectEqual(newLink.origin, test.device.configuration.canonicalOrigin)

            test.transport.revoke(token: oldLink.token)
            test.transport.release()
            do {
                _ = try await oldSync.value
                throw CheckFailure(description: "old sync succeeded despite revoked old token")
            } catch let error as APIError {
                try expectEqual(error.code, "DEVICE_REVOKED")
            }

            // The newer link, keys, cache and AutoFill list must remain intact.
            try expectEqual(test.keychain.device, newLink)
            try expect(test.keychain.hasKeys(), "keys were erased by late revocation of old link")
            try expect(FileManager.default.fileExists(atPath: test.cache.fileURL.path), "cache was erased by late revocation")
            try expect(!test.identities.current.isEmpty, "AutoFill identities were cleared by late revocation")
            try expect(test.device.linkProblem == nil, "linkProblem was tainted by old link")
        }

        await run.check("M14: page-2 DEVICE_REVOKED wipes during AutoFill refresh and cleanUpOriginMismatch clears unlinked mismatched tokens") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("One")))
            let opened = try await test.firstUnlock()

            // Add two more rows with pageSize = 1 so refreshForAutoFill takes two pages, and revoke on page 2.
            test.service.pageSize = 1
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Two")))
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Three")))
            test.transport.revokeAfterOneSyncPage()

            final class WipeFlag: @unchecked Sendable {
                private let lock = NSLock()
                private var value = false
                func set() { lock.withLock { value = true } }
                var isSet: Bool { lock.withLock { value } }
            }
            let sawWipe = WipeFlag()
            test.device.addWipeObserver { sawWipe.set() }
            do {
                _ = try await test.device.refreshForAutoFill(opened)
                throw CheckFailure(description: "page-2 DEVICE_REVOKED did not throw")
            } catch let error as APIError {
                try expectEqual(error.code, "DEVICE_REVOKED")
            }
            try test.expectWiped("after page-2 DEVICE_REVOKED in refreshForAutoFill")
            try expect(sawWipe.isSet, "wipe observer did not fire")

            // cleanUpOriginMismatch wipes a mismatched-origin record even when isLinked is already false.
            try test.keychain.saveDevice(DeviceRecord(token: "rlkd_foreign", deviceId: Encoding.newUUID(), expiresAt: Date().addingTimeInterval(86_400), origin: "https://other.example"))
            try expect(!test.device.isLinked, "foreign link reported linked")
            let cleared = await test.device.cleanUpOriginMismatch()
            try expect(cleared, "cleanUpOriginMismatch did not clear foreign link")
            try expect(test.keychain.device == nil, "foreign device record remained in keychain")
            try expect(test.device.takeNotice()?.contains("another server") == true, "origin mismatch notice missing")
        }
    }
}

private func expectPresent<T>(_ value: T?, _ message: String) throws -> T {
    guard let value else { throw CheckFailure(description: message) }
    return value
}
