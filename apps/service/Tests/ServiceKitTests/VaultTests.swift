import CryptoKit
import Foundation
import RelockerCore
import Testing
@testable import ServiceKit

/// Your Relocker server, for the tests: the routes the service uses, answered from memory with
/// the checks the real server makes.
private final class FakeVault: VaultTransport {
    let masterPassword = "correct horse battery staple"
    let secretKey = Encoding.randomBytes(32)
    let keysetID = Encoding.newUUID()
    let kdf = KdfParams(iterations: 600_000, salt: Encoding.randomBytes(16))
    private(set) var keys: AccountKeys
    private let lock = NSLock()

    var version = 3
    var collections: [String: (wrappedKey: String, writeVerifier: String)] = [:]
    /// Codes the "web app" has approved, with the challenge and redirect each was approved for.
    var codes: [String: (challenge: String, redirect: String)] = [:]
    /// Tokens by device, and what the server would say about each.
    var devices: [String: String] = [:]
    var revoked: Set<String> = []
    var expired: Set<String> = []
    var serviceOff = false
    var unreachable = false
    var exchanges: [[String: Any]] = []
    var audits: [[String]] = []
    var auditFails = false
    var sessions = 0
    /// The next link is made at the server, old link revoked and all, and its answer never arrives.
    var losesNextExchangeAnswer = false
    /// Run by the next check-in to reach the server, before it is answered: to hold one there.
    var holdNextCheckIn: (() -> Void)?
    /// Lease requests on their way to the iPhone.
    let relay = RelayBox()

    init() throws {
        keys = try KeySchedule.accountKeys(masterPassword: masterPassword, secretKey: secretKey, keysetId: keysetID, kdf: kdf)
    }

    var secretKeyText: String { try! PrintableKeyFormat.secretKey.format(secretKey) }

    /// What the web app does when you approve: a code, bound to the request's challenge.
    func approve(_ url: URL) -> (redirect: String, state: String, code: String) {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String { items.first { $0.name == name }?.value ?? "" }
        let code = Encoding.base64URL(Encoding.randomBytes(32))
        lock.withLock { codes[code] = (value("code_challenge"), value("redirect_uri")) }
        return (value("redirect_uri"), value("state"), code)
    }

    private func refuse(_ status: Int, _ code: String) -> (status: Int, body: Data) {
        (status, Data(#"{"error":{"code":"\#(code)","message":"refused"}}"#.utf8))
    }

    private func json(_ status: Int, _ object: [String: Any]) -> (status: Int, body: Data) {
        (status, try! JSONSerialization.data(withJSONObject: object))
    }

    func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
        if request.httpMethod == "GET", request.url?.path == "/api/session" {
            let hold: (() -> Void)? = lock.withLock {
                defer { holdNextCheckIn = nil }
                return holdNextCheckIn
            }
            hold?()
        }
        return try lock.withLock {
            if unreachable { throw VaultError("Your Relocker server couldn't be reached: offline") }
            let path = request.url?.path ?? ""
            let body = request.httpBody.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
            if request.httpMethod == "POST", path == "/api/auth/token" {
                exchanges.append(body)
                guard let code = body["code"] as? String, let approved = codes.removeValue(forKey: code), body["client"] as? String == "agent",
                    let verifier = body["code_verifier"] as? String, body["redirect_uri"] as? String == approved.redirect,
                    Encoding.base64URL(Array(SHA256.hash(data: Data(verifier.utf8)))) == approved.challenge
                else { return refuse(400, "INVALID_GRANT") }
                if let previous = body["previous_device_token"] as? String, devices.values.contains(previous) { revoked.insert(previous) }
                let token = "rlkd_" + Encoding.base64URL(Encoding.randomBytes(32)), device = Encoding.newUUID()
                devices[device] = token
                if losesNextExchangeAnswer {
                    losesNextExchangeAnswer = false
                    throw VaultError("Your Relocker server didn't answer in time.")
                }
                return json(200, ["access_token": token, "token_type": "Bearer", "expires_in": 7_776_000, "device_id": device])
            }
            // Everything else needs this Mac's token, with the server's three different refusals.
            let token = request.value(forHTTPHeaderField: "Authorization")?.replacingOccurrences(of: "Bearer ", with: "") ?? ""
            guard devices.values.contains(token) else { return refuse(401, "TOKEN_UNKNOWN") }
            if revoked.contains(token) { return refuse(401, "DEVICE_REVOKED") }
            if expired.contains(token) { return refuse(401, "TOKEN_EXPIRED") }
            if serviceOff { return refuse(403, "MAC_SERVICE_OFF") }
            switch (request.httpMethod, path) {
            case ("GET", "/api/session"):
                sessions += 1
                return json(200, ["authenticated": true, "clientType": "agent", "collections": ["agent"]])
            case ("GET", "/api/keyset"):
                return json(200, [
                    "keysetId": keysetID, "version": version,
                    "kdf": ["algorithm": kdf.algorithm, "iterations": kdf.iterations, "salt": Encoding.base64URL(kdf.salt)],
                    "collections": collections.filter { $0.key == "agent" }.mapValues { ["wrappedKey": $0.wrappedKey, "writeVerifier": $0.writeVerifier] }
                ])
            case ("POST", "/api/keyset/collections"):
                guard body["keysetId"] as? String == keysetID else { return refuse(409, "KEYSET_CHANGED") }
                guard body["authKey"] as? String == Encoding.base64URL(keys.authKey) else { return refuse(401, "INVALID_CREDENTIALS") }
                guard body["collection"] as? String == "agent" else { return refuse(400, "INVALID_REQUEST") }
                guard collections["agent"] == nil else { return refuse(409, "COLLECTION_EXISTS") }
                guard body["expectedVersion"] as? Int == version else { return refuse(409, "KEYSET_VERSION_CONFLICT") }
                guard let wrapped = body["wrappedKey"] as? String, let verifier = body["writeVerifier"] as? String else { return refuse(400, "INVALID_REQUEST") }
                collections["agent"] = (wrapped, verifier)
                version += 1
                return json(201, ["ok": true, "version": version])
            case ("POST", "/api/audit"):
                if auditFails { return refuse(429, "TOO_MANY_EVENTS") }
                audits.append((body["events"] as? [[String: Any]] ?? []).compactMap { $0["event"] as? String })
                return json(201, ["ok": true])
            case (let method?, _) where path.hasPrefix("/api/lease-relay/"):
                let answer = relay.answer(method, String(path.dropFirst("/api/lease-relay/".count)), body)
                return json(answer.status, answer.json)
            default:
                return refuse(404, "NOT_FOUND")
            }
        }
    }

    var onlyToken: String? { lock.withLock { devices.count == 1 ? devices.values.first : nil } }
}

/// What a check-in on another thread answered, once `done` is signalled. Nil inside: it had
/// nothing to ask about.
private final class Answered: @unchecked Sendable {
    var value: CheckIn?? = .none
    let done = DispatchSemaphore(value: 0)
}

/// The browser coming back: one request to the listener on this Mac, and the status of its
/// answer. A plain socket on the calling thread, so that it needs nothing from any thread pool.
private func visit(_ address: String) -> Int {
    guard let url = URL(string: address), let port = url.port else { return 0 }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return 0 }
    defer { close(fd) }
    var to = sockaddr_in()
    to.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    to.sin_family = sa_family_t(AF_INET)
    to.sin_port = UInt16(port).bigEndian
    to.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
    let connected = withUnsafePointer(to: &to) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard connected == 0 else { return 0 }
    let request = Array("GET \(url.path)\(url.query.map { "?" + $0 } ?? "") HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n".utf8)
    guard request.withUnsafeBytes({ write(fd, $0.baseAddress, $0.count) }) == request.count else { return 0 }
    var buffer = [UInt8](repeating: 0, count: 256)
    let count = read(fd, &buffer, buffer.count)
    guard count > 12 else { return 0 }
    // "HTTP/1.1 200 OK"
    return Int(String(decoding: buffer[9..<12], as: UTF8.self)) ?? 0
}

/// A service set up in a temporary folder, with a fake vault to link to.
private final class Linkable {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-vault-\(UUID().uuidString)")
    let binding = MemoryBinding(), anchor = MemoryAnchor(), clock = TestClock()
    let vault: FakeVault
    var paths: ServicePaths { ServicePaths(sockets: folder.path, state: folder.appendingPathComponent("state")) }
    var said: [String] = []
    var opened = 0

    init() throws {
        vault = try FakeVault()
        try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: .unattended)
    }

    deinit { try? FileManager.default.removeItem(at: folder) }

    func start() -> ServiceRuntime {
        ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: .unattended, macName: "Mac mini", clock: clock, vault: vault)
    }

    /// Links as `relocker link` does, with the web app approving (or not) and the given answers.
    @discardableResult
    func link(passwords: [String]? = nil, secretKey: String? = nil, approve: Bool = true, origin: String = "https://vault.example") throws -> LinkSummary {
        var answers = passwords ?? [vault.masterPassword]
        let steps = LinkSteps(
            open: { [self] url in
                opened += 1
                let approved = vault.approve(url)
                let query = approve ? "code=\(approved.code)&state=\(approved.state)" : "error=access_denied&state=\(approved.state)"
                Thread.detachNewThread {
                    usleep(100_000)
                    _ = visit("\(approved.redirect)?\(query)")
                }
            },
            secretKey: { [self] in secretKey ?? vault.secretKeyText },
            masterPassword: {
                guard !answers.isEmpty else { throw LeaseError("no more answers") }
                return answers.removeFirst()
            },
            say: { [self] in said.append($0) })
        return try ServiceRuntime.link(
            origin: origin, label: "Mac mini", paths: paths, binding: binding, anchor: anchor, protection: .unattended, vault: vault, clock: clock,
            steps: steps, announce: { _ in })
    }
}

/// For CourierTests: a Mac linked to the stand-in server above, whose courier does what it meant
/// to do later when the test says so.
final class LinkedMac {
    private let mac: Linkable
    private let lock = NSLock()
    private var due: [() -> Void] = []
    var box: RelayBox { mac.vault.relay }

    init() throws {
        mac = try Linkable()
        try mac.link()
    }

    func start() -> ServiceRuntime {
        ServiceRuntime(
            paths: mac.paths, binding: mac.binding, anchor: mac.anchor, protection: .unattended, macName: "Mac mini", clock: mac.clock, vault: mac.vault,
            later: { [self] _, work in lock.withLock { due.append(work) } })
    }

    func runDue() {
        let work = lock.withLock { () -> [() -> Void] in
            defer { due = [] }
            return due
        }
        work.forEach { $0() }
    }

    func addServer(to runtime: ServiceRuntime) throws {
        _ = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in })
        try runtime.addHost(name: "vps", hostKey: TestServer(name: "vps").blob, keyName: nil, caller: "a test", announce: { _ in })
    }
}

@Suite(.enabled(if: RealEnclave.works), .serialized) struct VaultTests {
    @Test func linkingMakesTheAgentCollectionAndKeepsTheLinkSealed() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        let summary = try mac.link()
        #expect(summary.isComplete && summary.origin == "https://vault.example")

        // The server got a link request bound to a secret only this Mac had, and one proof of the master password.
        let exchange = try #require(mac.vault.exchanges.first)
        #expect(exchange["client"] as? String == "agent" && exchange["previous_device_token"] == nil)
        #expect((exchange["redirect_uri"] as? String)?.hasPrefix("http://127.0.0.1:") == true)
        #expect(mac.vault.version == 4)
        // What it stored for the collection opens with the vault's own keys, and to nothing else.
        let stored = try #require(mac.vault.collections["agent"])
        let key = try CollectionKeys.unwrap(muk: mac.vault.keys.muk, keysetId: mac.vault.keysetID, collection: .agent, wrappedKey: stored.wrappedKey)
        let verifier = try CollectionKeys.writeVerifier(key)
        #expect(key.count == 32 && verifier == stored.writeVerifier)

        // Nothing of the link is readable on disk.
        let token = try #require(mac.vault.onlyToken)
        let sealed = try Data(contentsOf: mac.paths.sealedState)
        #expect(sealed.range(of: Data(token.utf8)) == nil && sealed.range(of: Data("vault.example".utf8)) == nil && sealed.range(of: Data(key)) == nil)

        // The service reads it at its next unlock, and checks in.
        let runtime = mac.start()
        #expect(runtime.linkSummary == nil)
        try runtime.unlock(caller: "a test")
        #expect(runtime.linkSummary?.isComplete == true)
        #expect(runtime.checkIn() == .ok)
        #expect(runtime.linkSummary?.lastCheckIn?.result == "ok")
        runtime.lock()
        #expect(runtime.linkSummary == nil && runtime.checkIn() == nil)
    }

    @Test func anExistingCollectionIsOpenedAndAWrongPasswordIsNot() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        let existing = CollectionKeys.generate()
        mac.vault.collections["agent"] = (
            try CollectionKeys.wrap(muk: mac.vault.keys.muk, keysetId: mac.vault.keysetID, collection: .agent, collectionKey: existing),
            try CollectionKeys.writeVerifier(existing))

        // A wrong password first, then the right one: the first is refused here, with nothing sent.
        try mac.link(passwords: ["not the password", mac.vault.masterPassword])
        #expect(mac.said.contains { $0.contains("isn't right") })
        #expect(mac.vault.version == 3)

        // Three wrong answers end it. The Mac stays linked, without the key.
        let other = try Linkable()
        other.vault.collections["agent"] = mac.vault.collections["agent"]
        #expect(throws: VaultError.self) { try other.link(passwords: ["a", "b", "c"]) }
        let runtime = other.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.linkSummary?.isComplete == false)
        // A Secret Key that isn't one is caught before anything is derived.
        #expect(throws: VaultError.self) { try other.link(passwords: ["a", "b", "c"], secretKey: "RLSK-NOT-A-KEY") }
    }

    @Test func aWrongPasswordCannotPlantACollection() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        // The vault has no agent collection yet: only the proof of the right password makes one.
        let mac = try Linkable()
        #expect(throws: VaultError.self) { try mac.link(passwords: ["wrong", "wrong again", "still wrong"]) }
        #expect(mac.vault.collections["agent"] == nil && mac.vault.version == 3)
        // Finishing later needs no second trip through the browser.
        #expect(mac.opened == 1)
        try mac.link()
        #expect(mac.opened == 1 && mac.vault.collections["agent"] != nil)
        #expect(mac.said.contains { $0.contains("linked before") })
    }

    @Test func linkingAgainReplacesThisMacsEarlierLinkOnly() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        try mac.link()
        let first = try #require(mac.vault.onlyToken)
        try mac.link()
        #expect(mac.vault.exchanges.count == 2)
        #expect(mac.vault.exchanges[1]["previous_device_token"] as? String == first)
        #expect(mac.vault.revoked == [first])
        // The new link works; the same key comes back, since the vault already had the collection.
        let runtime = mac.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.checkIn() == .ok)
    }

    @Test func aLinkTradedInWhoseAnswerIsLostDoesNotWipe() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        try mac.link()
        let first = try #require(mac.vault.onlyToken)
        var runtime = mac.start()
        try runtime.unlock(caller: "a test")
        _ = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in })
        runtime.lock()

        // Linking again: the server makes the new link and revokes the old one, and its answer is lost.
        mac.vault.losesNextExchangeAnswer = true
        #expect(throws: VaultError.self) { try mac.link() }
        #expect(mac.vault.revoked == [first])

        // This Mac still holds the old link, which the server now calls revoked. Nobody removed
        // the Mac, so nothing is wiped: it says to link again.
        runtime = mac.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.checkIn() == .relink("this Mac's link was being replaced when linking stopped"))
        #expect(runtime.core.status().isUnlocked && runtime.core.holdings.keys.map(\.name) == ["deploy"])
        #expect(runtime.linkSummary?.lastCheckIn?.result.hasPrefix("link again") == true)
        runtime.lock()

        // Linking again works, and from then on a removal in the web app wipes as it should.
        try mac.link()
        runtime = mac.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.checkIn() == .ok)
        mac.vault.revoked = Set(mac.vault.devices.values)
        #expect(runtime.checkIn() == .revoked)
        #expect(!runtime.core.status().isUnlocked)
    }

    @Test func aRelinkTheServerRefusedOrNeverSawLeavesRevocationWorking() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        // The server says no to the new link, in so many words: the old link stands, untouched.
        let mac = try Linkable()
        try mac.link()
        let first = try #require(mac.vault.onlyToken)
        let steps = LinkSteps(
            open: { url in
                let approved = mac.vault.approve(url)
                // The browser comes back with a code the server never issued.
                Thread.detachNewThread {
                    usleep(100_000)
                    _ = visit("\(approved.redirect)?code=\(String(repeating: "x", count: 43))&state=\(approved.state)")
                }
            },
            secretKey: { mac.vault.secretKeyText }, masterPassword: { mac.vault.masterPassword }, say: { _ in })
        #expect(throws: VaultError.self) {
            _ = try ServiceRuntime.link(
                origin: "https://vault.example", label: "Mac mini", paths: mac.paths, binding: mac.binding, anchor: mac.anchor, protection: .unattended,
                vault: mac.vault, clock: mac.clock, steps: steps, announce: { _ in })
        }
        #expect(mac.vault.revoked.isEmpty)
        var runtime = mac.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.checkIn() == .ok)
        mac.vault.revoked = [first]
        #expect(runtime.checkIn() == .revoked)

        // The request never reached the server at all: the old link still answers, and the note
        // that it was being replaced is dropped at the first check-in that says so.
        let other = try Linkable()
        try other.link()
        let token = try #require(other.vault.onlyToken)
        other.vault.unreachable = true
        let offline = LinkSteps(
            open: { url in
                other.vault.unreachable = false
                let approved = other.vault.approve(url)
                other.vault.unreachable = true
                Thread.detachNewThread {
                    usleep(100_000)
                    _ = visit("\(approved.redirect)?code=\(approved.code)&state=\(approved.state)")
                }
            },
            secretKey: { other.vault.secretKeyText }, masterPassword: { other.vault.masterPassword }, say: { _ in })
        #expect(throws: VaultError.self) {
            _ = try ServiceRuntime.link(
                origin: "https://vault.example", label: "Mac mini", paths: other.paths, binding: other.binding, anchor: other.anchor,
                protection: .unattended, vault: other.vault, clock: other.clock, steps: offline, announce: { _ in })
        }
        other.vault.unreachable = false
        runtime = other.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.checkIn() == .ok)
        other.vault.revoked = [token]
        #expect(runtime.checkIn() == .revoked)
    }

    @Test func anUnfinishedLinkTheServerForgotIsStartedOver() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        #expect(throws: VaultError.self) { try mac.link(passwords: ["wrong", "wrong", "wrong"]) }
        #expect(mac.opened == 1)
        // The server loses its record of that link before it is finished.
        mac.vault.devices = [:]
        try mac.link()
        #expect(mac.opened == 2 && mac.vault.devices.count == 1)
        let runtime = mac.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.linkSummary?.isComplete == true && runtime.checkIn() == .ok)
    }

    @Test func aLinkRefusedInTheWebAppOrFromElsewhereGoesNowhere() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        #expect(throws: VaultError.self) { try mac.link(approve: false) }
        #expect(mac.vault.exchanges.isEmpty && mac.vault.devices.isEmpty)
        // An address that isn't a server's, or isn't https.
        for bad in ["http://vault.example", "vault.example", "https://vault.example/path", "https://user@vault.example", "ftp://vault.example", ""] {
            #expect(throws: VaultError.self, "\(bad)") { try mac.link(origin: bad) }
        }
        #expect(throws: LeaseError.self) {
            let fresh = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-none-\(UUID().uuidString)")
            _ = try ServiceRuntime.link(
                origin: "https://vault.example", label: "Mac", paths: ServicePaths(sockets: fresh.path, state: fresh), binding: MemoryBinding(), anchor: MemoryAnchor(),
                protection: .unattended, vault: mac.vault, steps: LinkSteps(open: { _ in }, secretKey: { "" }, masterPassword: { "" }, say: { _ in }), announce: { _ in })
        }
    }

    @Test func readsOnlyTheRedirectMeantForThisLink() throws {
        let request = try VaultLinking.begin(origin: URL(string: "https://vault.example")!, port: 51_234, label: "Mac mini & co")
        let query = Dictionary(uniqueKeysWithValues: (URLComponents(url: request.url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        #expect(request.url.absoluteString.hasPrefix("https://vault.example/api/auth/authorize?"))
        #expect(query["client"] == "agent" && query["response_type"] == "code" && query["code_challenge_method"] == "S256")
        #expect(query["redirect_uri"] == "http://127.0.0.1:51234/callback" && query["label"] == "Mac mini & co")
        #expect(query["state"]?.count == 43 && query["code_challenge"]?.count == 43)
        let state = try #require(query["state"])
        let code = String(repeating: "c", count: 43)

        #expect(try VaultLinking.code(fromRequestLine: "GET /callback?code=\(code)&state=\(state) HTTP/1.1", request: request) == code)
        // Another path, another method, another state, no state, a code twice, or something that isn't HTTP.
        for line in [
            "GET /favicon.ico HTTP/1.1", "POST /callback?code=\(code)&state=\(state) HTTP/1.1", "GET /callback?code=\(code)&state=\(String(state.reversed())) HTTP/1.1",
            "GET /callback?code=\(code) HTTP/1.1", "GET /callback?code=\(code)&code=x&state=\(state) HTTP/1.1", "GET /callback?state=\(state) HTTP/1.1",
            "GET /callback?code=short&state=\(state) HTTP/1.1", "hello", ""
        ] {
            #expect(try VaultLinking.code(fromRequestLine: line, request: request) == nil, "\(line)")
        }
        // Refused in the web app. A refusal with the wrong state is just ignored: anyone can send one.
        #expect(throws: VaultError.self) { try VaultLinking.code(fromRequestLine: "GET /callback?error=access_denied&state=\(state) HTTP/1.1", request: request) }
        #expect(try VaultLinking.code(fromRequestLine: "GET /callback?error=access_denied&state=nope HTTP/1.1", request: request) == nil)
    }

    @Test func theListenerIgnoresWhatIsNotTheRedirect() throws {
        let listener = try LoopbackListener()
        #expect(listener.port >= 1_024)
        var seen: [String] = []
        Thread.detachNewThread {
            // A program that connects, says a little and then nothing; a request for another
            // path; then the real one.
            let slow = socket(AF_INET, SOCK_STREAM, 0)
            var to = sockaddr_in()
            to.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            to.sin_family = sa_family_t(AF_INET)
            to.sin_port = UInt16(listener.port).bigEndian
            to.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            _ = withUnsafePointer(to: &to) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(slow, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            _ = write(slow, "GET /call", 9)
            #expect(visit("http://127.0.0.1:\(listener.port)/elsewhere") == 404)
            #expect(visit("http://127.0.0.1:\(listener.port)/callback?code=abc") == 200)
            close(slow)
        }
        let began = Date()
        let code = try listener.waitForCode(timeout: 20) { line in
            seen.append(line)
            return line.contains("/callback") ? "abc" : nil
        }
        #expect(code == "abc" && seen.count == 2)
        // The silent one was given a few seconds and no more.
        #expect(Date().timeIntervalSince(began) < 8)
        #expect(throws: VaultError.self) { _ = try LoopbackListener().waitForCode(timeout: 0.3) { _ in nil } }
    }

    @Test func onlyAnExplicitRevocationWipesAndPersonalKeysSurviveIt() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        try mac.link()
        let token = try #require(mac.vault.onlyToken)
        var runtime = mac.start()
        try runtime.unlock(caller: "a test")
        let personal = try runtime.createKey(name: "mine", kind: .personal, caller: "a test", announce: { _ in })
        let agent = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in })
        _ = try runtime.createKey(name: "commits", kind: .agentSigning, caller: "a test", announce: { _ in })
        let server = TestServer(name: "vps")
        try runtime.addHost(name: "vps", hostKey: server.blob, keyName: "deploy", caller: "a test", announce: { _ in })
        _ = try runtime.core.startLease(repositories: [], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { _ in })
        #expect(runtime.core.status().lease != nil)

        // The token ran out, the server forgot this Mac, the Mac service was turned off, the server is out of reach: work goes on.
        mac.vault.expired = [token]
        #expect(runtime.checkIn() == .relink("this Mac's link ran out"))
        mac.vault.expired = []
        let known = mac.vault.devices
        mac.vault.devices = [:]
        #expect(runtime.checkIn() == .relink("your server has no record of this Mac's link"))
        mac.vault.devices = known
        mac.vault.serviceOff = true
        #expect(runtime.checkIn() == .off)
        mac.vault.serviceOff = false
        mac.vault.unreachable = true
        if case .unreachable = runtime.checkIn() {} else { Issue.record("an unreachable server wasn't reported as one") }
        mac.vault.unreachable = false
        #expect(runtime.core.status().lease != nil && runtime.core.holdings.keys.count == 3 && runtime.linkSummary != nil)

        // Removed in the web app.
        mac.vault.revoked = [token]
        #expect(runtime.checkIn() == .revoked)
        #expect(!runtime.core.status().isUnlocked && runtime.core.status().lease == nil)
        // Locked, it no longer even knows the agent's key.
        #expect((try? runtime.core.sign(keyBlob: agent.publicBlob, data: signatureData(), flags: 0, connection: ConnectionState(), caller: "a test").get()) == nil)
        // The ssh settings no longer name the server or the agent key.
        let config = (try? String(contentsOfFile: mac.paths.sockets + "/" + SSHSettings.configFile, encoding: .utf8)) ?? ""
        #expect(!config.contains("vps"))

        // After a restart only your own key is there, and the Mac is no longer linked.
        runtime = mac.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.core.holdings.keys.map(\.name) == ["mine"])
        #expect(runtime.linkSummary == nil && runtime.checkIn() == nil)
        #expect(runtime.servers().isEmpty)
        // And your own key still signs.
        var connection = ConnectionState()
        _ = connection.bind(server.bind(sessionID: sessionID(9)))
        try runtime.addHost(name: "vps", hostKey: server.blob, keyName: "mine", caller: "a test", announce: { _ in })
        let signed = runtime.core.sign(
            keyBlob: personal.publicBlob, data: signInData(session: sessionID(9), keyBlob: personal.publicBlob, hostKey: server.blob), flags: 0,
            connection: connection, caller: "a test")
        #expect((try? signed.get()) != nil)
    }

    @Test func aCheckInWaitsForTheOneUnderWay() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        try mac.link()
        let runtime = mac.start()
        // The check-in an unlock starts reaches the server, and waits there for its answer.
        let arrived = DispatchSemaphore(value: 0), answer = DispatchSemaphore(value: 0)
        mac.vault.holdNextCheckIn = {
            arrived.signal()
            answer.wait()
        }
        try runtime.unlock(caller: "a test")
        #expect(arrived.wait(timeout: .now() + 10) == .success)

        // Meanwhile the Mac is removed in the web app, and another check-in is asked for.
        mac.vault.revoked = Set(mac.vault.devices.values)
        let later = Answered()
        Thread.detachNewThread {
            later.value = runtime.checkIn()
            later.done.signal()
        }
        // Time for a check-in that didn't wait its turn to get the server's answer first.
        usleep(200_000)
        answer.signal()

        // The first answer is "revoked": it wipes and locks. The later check-in comes after all
        // of that, and finds nothing to ask about.
        #expect(later.done.wait(timeout: .now() + 10) == .success)
        #expect(later.value == CheckIn??.some(nil))
        #expect(!runtime.core.status().isUnlocked && runtime.linkSummary == nil)
    }

    @Test func aLongLeaseLivesOnCheckInsAndEndsWithoutThem() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        try mac.link()
        let runtime = mac.start()
        try runtime.unlock(caller: "a test")
        _ = try runtime.createKey(name: "commits", kind: .agentSigning, caller: "a test", announce: { _ in })
        try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in }).publicBlob.isEmpty ? () : ()
        try runtime.addHost(name: "vps", hostKey: TestServer(name: "vps").blob, keyName: "deploy", caller: "a test", announce: { _ in })
        _ = try runtime.core.startLease(repositories: [], hostNames: ["vps"], seconds: 3 * 86_400, caller: "a test", announce: { _ in })

        // Checking in every few hours keeps a three-day lease going past the six-hour mark.
        for _ in 0..<4 {
            mac.clock.advance(5 * 3_600)
            #expect(runtime.checkIn() == .ok)
            #expect(runtime.core.status().lease != nil)
        }
        // Out of reach for more than six hours, it ends: revoking from the web app is then a reliable stop.
        mac.vault.unreachable = true
        mac.clock.advance(5 * 3_600)
        _ = runtime.checkIn()
        #expect(runtime.core.status().lease != nil)
        mac.clock.advance(2 * 3_600)
        _ = runtime.checkIn()
        #expect(runtime.core.status().lease == nil)
    }

    @Test func activityGoesToTheServerAsNamesOnly() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try Linkable()
        try mac.link()
        let runtime = mac.start()
        try runtime.unlock(caller: "a test")
        let signing = try runtime.createKey(name: "commits", kind: .agentSigning, caller: "a test", announce: { _ in })
        func sign() -> Bool {
            (try? runtime.core.sign(keyBlob: signing.publicBlob, data: signatureData(), flags: 0, connection: ConnectionState(), caller: "a test").get()) != nil
        }
        #expect(!sign())
        try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in }).name.isEmpty ? () : ()
        try runtime.addHost(name: "vps", hostKey: TestServer(name: "vps").blob, keyName: "deploy", caller: "a test", announce: { _ in })
        try runtime.core.setRepositories(["octo/app"])
        _ = try runtime.core.startLease(repositories: ["octo/app"], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { _ in })

        // A lease starting is reported at once, with what had been noted before it.
        for _ in 0..<200 where mac.vault.audits.isEmpty { usleep(10_000) }
        #expect(mac.vault.audits == [["ssh.refused", "lease.started"]])

        // Signatures wait for the next check-in, and a burst of them is a handful of lines, not hundreds.
        for _ in 0..<30 { #expect(sign()) }
        #expect(mac.vault.audits.count == 1)
        #expect(runtime.checkIn() == .ok)
        #expect(mac.vault.audits.count == 2 && mac.vault.audits[1] == [String](repeating: "ssh.signed", count: 20))

        // If the server won't take them, they wait.
        mac.vault.auditFails = true
        #expect(sign())
        runtime.sendEvents()
        mac.vault.auditFails = false
        runtime.core.lock(because: .ended)
        // Locking forgets the link's notes with everything else: nothing is sent after it.
        runtime.sendEvents()
        #expect(mac.vault.audits.count == 2)
    }
}
