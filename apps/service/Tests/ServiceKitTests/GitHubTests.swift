import CryptoKit
import Foundation
import Security
import Testing
@testable import ServiceKit

/// An RSA key made for the test, as the files GitHub and others would write it.
private struct TestAppKey {
    let key: SecKey
    let pkcs1: Data

    init() {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        key = SecKeyCreateRandomKey(attributes as CFDictionary, nil)!
        pkcs1 = SecKeyCopyExternalRepresentation(key, nil)! as Data
    }

    private func armor(_ der: Data, _ label: String) -> String {
        "-----BEGIN \(label)-----\n\(der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))\n-----END \(label)-----\n"
    }

    /// The form GitHub writes.
    var pem: String { armor(pkcs1, "RSA PRIVATE KEY") }

    /// The same key in the wrapper other tools write.
    var pkcs8PEM: String {
        let algorithm = DER.sequence([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00])
        let wrapped = DER.sequence(DER.integer([0]) + algorithm + [0x04] + DER.length(pkcs1.count) + Array(pkcs1))
        return armor(Data(wrapped), "PRIVATE KEY")
    }

    func verifies(_ signature: Data, over message: String) -> Bool {
        SecKeyVerifySignature(SecKeyCopyPublicKey(key)!, .rsaSignatureMessagePKCS1v15SHA256, Data(message.utf8) as CFData, signature as CFData, nil)
    }
}

private func unbase64URL(_ text: Substring) -> Data {
    var padded = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while padded.count % 4 != 0 { padded += "=" }
    return Data(base64Encoded: padded)!
}

/// GitHub, for the tests: it records what it was asked and answers as told.
private final class FakeGitHub: GitHubTransport {
    /// The rules the plan asks for, as GitHub lists them for a branch.
    static let goodRules = #"""
        [{"type":"deletion","ruleset_id":1},{"type":"non_fast_forward","ruleset_id":1},
         {"type":"pull_request","ruleset_id":1,"parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":true,
          "require_last_push_approval":true,"require_code_owner_review":false,"required_review_thread_resolution":false}}]
        """#

    private let lock = NSLock()
    private(set) var requests: [URLRequest] = []
    var status = 201
    var counter = 0
    var metadataCounter = 0
    var expiresIn = 3_600
    var now = 1_796_342_400
    /// By repository: the rules on its default branch, and whether it is private.
    var rules: [String: String] = [:]
    var privateRepositories: Set<String> = []
    var defaultBranch = "main"
    /// GitHub resolves bare repository names inside the installation's account.
    var tokenRepositories: [String]?
    var tokenSelection = "selected"
    var tokenPermissions: [String: String]?
    /// When set, every request fails as if GitHub were out of reach.
    var unreachable = false

    private static func isMetadataOnly(_ request: URLRequest) -> Bool {
        guard let body = request.httpBody, let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return false }
        return object["permissions"] as? [String: String] == ["metadata": "read"]
    }

    func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
        try lock.withLock {
            requests.append(request)
            if unreachable { throw GitHubError("GitHub couldn't be reached: no network") }
            let path = request.url?.path ?? ""
            switch request.httpMethod {
            case "POST":
                guard status == 201 else { return (status, Data(#"{"message":"Not Found"}"#.utf8)) }
                let expires = ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: TimeInterval(now + expiresIn)))
                let body = (try? request.httpBody.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] }) ?? [:]
                let names = body["repositories"] as? [String] ?? []
                let repositories = tokenRepositories ?? names.map { "octo/\($0)" }
                // The lease check's token is counted apart, so that git's tokens keep their numbers.
                let token: String
                if Self.isMetadataOnly(request) {
                    metadataCounter += 1
                    token = "ghs_meta\(metadataCounter)"
                } else {
                    counter += 1
                    token = "ghs_test\(counter)"
                }
                return (201, try JSONSerialization.data(withJSONObject: [
                    "token": token, "expires_at": expires, "repository_selection": tokenSelection,
                    "permissions": tokenPermissions ?? (body["permissions"] as? [String: String]) ?? [:],
                    "repositories": repositories.map { ["full_name": $0] }
                ] as [String: Any]))
            case "GET":
                let parts = path.split(separator: "/").map(String.init)
                guard parts.count >= 3, parts[0] == "repos" else { return (404, Data()) }
                let repository = "\(parts[1])/\(parts[2])"
                if parts.count == 3 {
                    return (200, Data(#"{"full_name":"\#(repository)","default_branch":"\#(defaultBranch)","private":\#(privateRepositories.contains(repository))}"#.utf8))
                }
                guard parts.count >= 6, parts[3] == "rules", parts[4] == "branches", parts[5...].joined(separator: "/") == defaultBranch else { return (404, Data()) }
                return (200, Data((rules[repository] ?? Self.goodRules).utf8))
            default:
                return (204, Data())
            }
        }
    }

    private func bearer(_ request: URLRequest) -> String? {
        request.value(forHTTPHeaderField: "Authorization")?.replacingOccurrences(of: "Bearer ", with: "")
    }

    /// The requests for tokens git can use. The lease check's own are in `checks`.
    var posts: [URLRequest] { lock.withLock { requests.filter { $0.httpMethod == "POST" && !Self.isMetadataOnly($0) } } }
    var checks: [URLRequest] { lock.withLock { requests.filter { $0.httpMethod == "POST" && Self.isMetadataOnly($0) } } }
    var reads: [URLRequest] { lock.withLock { requests.filter { $0.httpMethod == "GET" } } }
    private var everyRevoked: [String] { lock.withLock { requests.filter { $0.httpMethod == "DELETE" }.compactMap(bearer) } }
    var revoked: [String] { everyRevoked.filter { !$0.hasPrefix("ghs_meta") } }
    var revokedChecks: [String] { everyRevoked.filter { $0.hasPrefix("ghs_meta") } }
}

/// Software keys behind the core's hardware seams, approving everything.
private final class Approving: KeySigner, MacApprover {
    let watch = TestApprovalKey(), password = TestApprovalKey()
    /// What each prompt would have said.
    var reasons: [String] = []
    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] { throw LeaseError("no keys here") }
    func approve(_ bytes: Data, with approver: ServiceKit.LeaseApprover, reason: String) throws -> [UInt8] {
        reasons.append(reason)
        return (approver == .macPassword ? password : watch).sign(bytes)
    }
}

@Suite struct GitHubTests {
    private let appKey = TestAppKey()

    private func leasedCore(
        _ github: FakeGitHub, clock: TestClock, repositories: [String] = ["octo/app", "octo/site"], minter: Bool = true, approving: Approving = Approving()
    ) throws -> ServiceCore {
        let core = ServiceCore(
            macName: "Mac mini", keys: [], repositories: repositories,
            approvalKeys: MacApprovalKeys(watchOrPassword: approving.watch.publicKey, password: approving.password.publicKey), phone: nil,
            clock: clock, signer: approving, approver: approving)
        core.unlock()
        if minter {
            let app = try GitHubApp(appID: "123", installationID: "42", privateKey: appKey.pkcs1)
            core.setMinter(GitHubMinter(app: app, transport: github, clock: clock))
        }
        return core
    }

    @Test func readsTheKeyFileAndSignsTheRequestGitHubExpects() throws {
        #expect(try GitHubApp.privateKey(fromPEM: appKey.pem) == appKey.pkcs1)
        #expect(try GitHubApp.privateKey(fromPEM: "some words first\n" + appKey.pkcs8PEM) == appKey.pkcs1)
        #expect(throws: GitHubError.self) { try GitHubApp.privateKey(fromPEM: "not a key") }
        #expect(throws: GitHubError.self) { try GitHubApp.privateKey(fromPEM: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----") }
        #expect(throws: GitHubError.self) { try GitHubApp(appID: "123", installationID: "42", privateKey: Data([1, 2, 3])) }
        #expect(throws: GitHubError.self) { try GitHubApp(appID: "12a", installationID: "42", privateKey: appKey.pkcs1) }
        // An EC key is refused: GitHub Apps have RSA keys.
        #expect(throws: GitHubError.self) { try GitHubApp(appID: "123", installationID: "42", privateKey: P384.Signing.PrivateKey().x963Representation) }

        let app = try GitHubApp(appID: "123", installationID: "42", privateKey: appKey.pkcs1)
        let parts = try app.jwt(now: 1_796_342_400).split(separator: ".")
        #expect(parts.count == 3)
        #expect(String(decoding: unbase64URL(parts[0]), as: UTF8.self) == #"{"alg":"RS256","typ":"JWT"}"#)
        let claims = try JSONSerialization.jsonObject(with: unbase64URL(parts[1])) as? [String: Any]
        #expect(claims?["iss"] as? String == "123" && claims?["iat"] as? Int == 1_796_342_340 && claims?["exp"] as? Int == 1_796_342_940)
        #expect(appKey.verifies(unbase64URL(parts[2]), over: "\(parts[0]).\(parts[1])"))
        #expect(!appKey.verifies(unbase64URL(parts[2]), over: "\(parts[0]).\(parts[1])x"))
    }

    @Test func asksGitHubForOneRepositoryWithTheAppsPermissions() throws {
        let github = FakeGitHub()
        let app = try GitHubApp(appID: "123", installationID: "42", privateKey: appKey.pkcs1)
        let minted = try app.mint(repository: RepositoryName("octo/app")!, transport: github, now: github.now)
        #expect(minted.token == "ghs_test1" && minted.expires == github.now + 3_600)

        let request = try #require(github.posts.first)
        #expect(request.url?.absoluteString == "https://api.github.com/app/installations/42/access_tokens")
        #expect(request.value(forHTTPHeaderField: "Authorization")?.hasPrefix("Bearer ey") == true)
        let body = try JSONSerialization.jsonObject(with: try #require(request.httpBody)) as? [String: Any]
        #expect(body?["repositories"] as? [String] == ["app"])
        #expect(body?["permissions"] as? [String: String] == ["contents": "write", "metadata": "read", "pull_requests": "write"])

        github.status = 404
        #expect(throws: GitHubError.self) { try app.mint(repository: RepositoryName("octo/gone")!, transport: github, now: github.now) }
        app.revoke(token: "ghs_test1", transport: github)
        #expect(github.revoked == ["ghs_test1"])
    }

    @Test func rejectsTokensForAnotherAccountOrBroaderRepositoryAccess() throws {
        let github = FakeGitHub()
        let app = try GitHubApp(appID: "123", installationID: "42", privateKey: appKey.pkcs1)
        let requested = try #require(RepositoryName("octo/app"))

        // The same App can be installed on two organizations that both have a repo named app.
        github.tokenRepositories = ["other/app"]
        #expect(throws: GitHubError.self) { try app.mint(repository: requested, transport: github, now: github.now) }
        #expect(github.revoked == ["ghs_test1"])

        github.tokenRepositories = ["octo/app", "octo/site"]
        #expect(throws: GitHubError.self) { try app.mint(repository: requested, transport: github, now: github.now) }
        #expect(github.revoked == ["ghs_test1", "ghs_test2"])

        github.tokenRepositories = ["octo/app"]
        github.tokenSelection = "all"
        // GitHub's docs don't promise whether this field describes the installation or token.
        // The authoritative scope is the returned full repository list and permissions.
        #expect(try app.mint(repository: requested, transport: github, now: github.now).token == "ghs_test3")
        #expect(github.revoked == ["ghs_test1", "ghs_test2"])

        github.tokenSelection = "selected"
        github.tokenPermissions = ["contents": "write", "administration": "write"]
        #expect(throws: GitHubError.self) { try app.mint(repository: requested, transport: github, now: github.now) }
        #expect(github.revoked == ["ghs_test1", "ghs_test2", "ghs_test4"])
    }

    @Test func leaseInspectionRefusesATokenForAnotherInstallationAccount() throws {
        let github = FakeGitHub()
        github.tokenRepositories = ["other/app"]
        let app = try GitHubApp(appID: "123", installationID: "42", privateKey: appKey.pkcs1)
        let notes = app.inspect([try #require(RepositoryName("octo/app"))], transport: github, now: github.now)
        #expect(notes.count == 1 && notes[0].contains("didn't confirm"))
        #expect(github.reads.isEmpty)
        #expect(github.revokedChecks == ["ghs_meta1"])
    }

    @Test func readsRepositoriesTheWayGitNamesThem() {
        #expect(RepositoryName(host: "github.com", path: "octo/app.git")?.full == "octo/app")
        #expect(RepositoryName(host: "GitHub.com", path: "octo/app/")?.full == "octo/app")
        #expect(RepositoryName(host: "github.com", path: "Octo/App")?.matches("octo/app") == true)
        for (host, path) in [("gitlab.com", "octo/app"), ("github.com.evil.example", "octo/app"), ("github.com", "octo"), ("github.com", "octo/app/extra"), ("github.com", "../app"), ("github.com", "octo/a b"), ("github.com", "")] {
            #expect(RepositoryName(host: host, path: path) == nil, "\(host) \(path)")
        }
    }

    @Test func tokensAreGivenOnlyDuringALeaseThatNamesTheRepository() throws {
        let github = FakeGitHub(), clock = TestClock()
        let core = try leasedCore(github, clock: clock)
        #expect(core.credential(host: "github.com", path: "octo/app.git", caller: "git") == .failure(.noLease))
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 7_200, caller: "a test", announce: { _ in })

        #expect(try core.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_test1")
        // The same token again for the same repository, however git spells it.
        #expect(try core.credential(host: "github.com", path: "Octo/App", caller: "git").get() == "ghs_test1")
        #expect(github.posts.count == 1)
        // A repository the App covers but this lease doesn't name, and anything that isn't GitHub.
        #expect((try? core.credential(host: "github.com", path: "octo/site.git", caller: "git").get()) == nil)
        #expect((try? core.credential(host: "gitlab.com", path: "octo/app.git", caller: "git").get()) == nil)
        #expect(github.posts.count == 1)

        // Near its end a token is replaced, so that a push doesn't die halfway.
        clock.advance(3_600 - 299)
        #expect(try core.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_test2")
    }

    @Test func endingALeaseRevokesItsTokens() throws {
        let github = FakeGitHub(), clock = TestClock()
        let core = try leasedCore(github, clock: clock)
        _ = try core.startLease(repositories: ["octo/app", "octo/site"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in })
        _ = try core.credential(host: "github.com", path: "octo/app.git", caller: "git").get()
        _ = try core.credential(host: "github.com", path: "octo/site.git", caller: "git").get()

        // A new lease takes the old one's place: the old tokens go, and new ones are made on demand.
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in })
        for _ in 0..<500 where github.revoked.count < 2 { Thread.sleep(forTimeInterval: 0.02) }
        #expect(Set(github.revoked) == ["ghs_test1", "ghs_test2"])
        #expect(try core.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_test3")

        // Time running out does the same, with nobody asking.
        clock.advance(3_600)
        #expect(core.credential(host: "github.com", path: "octo/app.git", caller: "git") == .failure(.noLease))
        for _ in 0..<500 where github.revoked.count < 3 { Thread.sleep(forTimeInterval: 0.02) }
        #expect(github.revoked.contains("ghs_test3"))
    }

    @Test func noAppMeansNoTokensAndGitHubsRefusalIsPassedOn() throws {
        let clock = TestClock()
        let bare = try leasedCore(FakeGitHub(), clock: clock, minter: false)
        _ = try bare.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in })
        guard case let .failure(refusal) = bare.credential(host: "github.com", path: "octo/app", caller: "git") else { Issue.record("a token with no App"); return }
        #expect(refusal.description.contains("github-app import"))

        let github = FakeGitHub()
        github.status = 404
        let core = try leasedCore(github, clock: clock)
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in })
        guard case let .failure(passed) = core.credential(host: "github.com", path: "octo/app", caller: "git") else { Issue.record("a token GitHub refused"); return }
        #expect(passed.description.contains("octo/app") && passed.description.contains("404"))
    }

    private static func rules(_ json: String) -> [[String: Any]] {
        (try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[String: Any]]) ?? []
    }

    @Test func readsWhatABranchsRulesLeaveOpen() {
        #expect(RepositoryRules.shortfalls(in: Self.rules(FakeGitHub.goodRules)) == [])
        // No rules at all: everything is open.
        #expect(RepositoryRules.shortfalls(in: []) == ["pull requests aren't required", "force pushes aren't blocked", "the branch can be deleted"])
        // Pull requests required, but nothing about approving them.
        let weak = #"[{"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":false,"require_last_push_approval":false}},{"type":"deletion"},{"type":"non_fast_forward"}]"#
        #expect(RepositoryRules.shortfalls(in: Self.rules(weak)) == ["a pull request needs no approval", "new commits don't dismiss an approval", "the latest push needs no approval"])
        // Two rulesets that together ask for everything: GitHub applies the strictest of each.
        let split = #"""
            [{"type":"pull_request","parameters":{"required_approving_review_count":2,"dismiss_stale_reviews_on_push":false,"require_last_push_approval":false}},
             {"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":true,"require_last_push_approval":true}},
             {"type":"deletion"},{"type":"non_fast_forward"}]
            """#
        #expect(RepositoryRules.shortfalls(in: Self.rules(split)) == [])
        // A rule with no parameters, or with the wrong kinds of value, counts for nothing.
        let odd = #"[{"type":"pull_request"},{"type":"pull_request","parameters":{"required_approving_review_count":"1","dismiss_stale_reviews_on_push":"yes"}},{"type":"deletion"}]"#
        #expect(RepositoryRules.shortfalls(in: Self.rules(odd)) == [
            "a pull request needs no approval", "new commits don't dismiss an approval", "the latest push needs no approval", "force pushes aren't blocked"
        ])
    }

    @Test func theLeaseCheckSaysWhatFallsShortAndNeverStopsTheLease() throws {
        let github = FakeGitHub(), clock = TestClock(), approving = Approving()
        github.rules["octo/site"] = #"[{"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":true,"require_last_push_approval":false}},{"type":"deletion"}]"#
        github.privateRepositories = ["octo/app"]
        let core = try leasedCore(github, clock: clock, approving: approving)

        var told: [String] = [], order: [String] = []
        _ = try core.startLease(
            repositories: ["octo/app", "octo/site"], hostNames: [], seconds: 3_600, caller: "a test",
            announce: { _ in order.append("code") }, notes: { told = $0; order.append("notes") })
        let expected = [
            "octo/site, branch main, by its rulesets: the latest push needs no approval; force pushes aren't blocked.",
            "This lease mixes private and public repositories: an agent could copy from a private one into a public one."
        ]
        #expect(told == expected)
        // The terminal hears before the prompt's code does, and the prompt says the same, after its code.
        #expect(order == ["notes", "code"])
        let reason = try #require(approving.reasons.last)
        // They come after the code, followed only by the sentence about the screen lock.
        #expect(reason.hasSuffix("Check first: " + expected.joined(separator: " ") + " Agents keep working while the screen is locked"))
        #expect(try #require(reason.range(of: "Code ")).lowerBound < (try #require(reason.range(of: "Check first"))).lowerBound)

        // It asked with a token that reads metadata and nothing else, for exactly these repositories, and gave it up afterwards.
        let check = try #require(github.checks.first)
        let body = try JSONSerialization.jsonObject(with: try #require(check.httpBody)) as? [String: Any]
        #expect(body?["permissions"] as? [String: String] == ["metadata": "read"])
        #expect(body?["repositories"] as? [String] == ["app", "site"])
        for _ in 0..<500 where github.revokedChecks.isEmpty { Thread.sleep(forTimeInterval: 0.02) }
        #expect(github.checks.count == 1 && github.revokedChecks == ["ghs_meta1"])
        #expect(github.reads.allSatisfy { $0.value(forHTTPHeaderField: "Authorization") == "Bearer ghs_meta1" })
        #expect(Set(github.reads.compactMap { $0.url?.path }) == [
            "/repos/octo/app", "/repos/octo/app/rules/branches/main", "/repos/octo/site", "/repos/octo/site/rules/branches/main"
        ])
        // The lease runs all the same, and git's tokens are untouched by the check.
        #expect(core.status().lease?.repositories == ["octo/app", "octo/site"])
        #expect(github.posts.isEmpty)
        #expect(try core.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_test1")
    }

    @Test func aProgramAskingForLeasesInALoopCannotKeepGitHubBusy() throws {
        // Every refused prompt counts, and after three the service asks nobody anything for a while:
        // not you, and not GitHub.
        final class Refusing: KeySigner, MacApprover {
            let watch = TestApprovalKey(), password = TestApprovalKey()
            func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] { throw LeaseError("no keys here") }
            func approve(_ bytes: Data, with approver: ServiceKit.LeaseApprover, reason: String) throws -> [UInt8] { throw LeaseError("refused") }
        }
        let github = FakeGitHub(), clock = TestClock(), refusing = Refusing()
        let core = ServiceCore(
            macName: "Mac mini", keys: [], repositories: ["octo/app"],
            approvalKeys: MacApprovalKeys(watchOrPassword: refusing.watch.publicKey, password: refusing.password.publicKey), phone: nil,
            clock: clock, signer: refusing, approver: refusing)
        core.unlock()
        core.setMinter(GitHubMinter(app: try GitHubApp(appID: "123", installationID: "42", privateKey: appKey.pkcs1), transport: github, clock: clock))
        for _ in 0..<10 {
            #expect(throws: LeaseError.self) { try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }) }
        }
        #expect(github.checks.count == 3)
    }

    @Test func aLeaseWithGoodRulesOrNoRepositoriesSaysNothing() throws {
        let github = FakeGitHub(), clock = TestClock(), approving = Approving()
        let core = try leasedCore(github, clock: clock, approving: approving)
        var told: [String]?
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }, notes: { told = $0 })
        #expect(told == nil)
        #expect(approving.reasons.last?.contains("Check first") == false)
        #expect(github.checks.count == 1)
    }

    @Test func whenGitHubCannotBeReadTheLeaseCheckSaysSo() throws {
        let clock = TestClock()
        // Out of reach altogether.
        var github = FakeGitHub()
        github.unreachable = true
        var core = try leasedCore(github, clock: clock)
        var told: [String] = []
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }, notes: { told = $0 })
        #expect(told.count == 1 && told[0].hasPrefix("The repositories' rules weren't checked:"))
        #expect(core.status().lease != nil)

        // GitHub refuses the token: the App isn't installed there, say.
        github = FakeGitHub()
        github.status = 404
        core = try leasedCore(github, clock: clock)
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }, notes: { told = $0 })
        #expect(told == ["The repositories' rules weren't checked: GitHub answered 404."])

        // One repository's rules can't be read: a branch name GitHub's rules don't know.
        github = FakeGitHub()
        github.rules["octo/app"] = "not json"
        core = try leasedCore(github, clock: clock)
        _ = try core.startLease(repositories: ["octo/app", "octo/site"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }, notes: { told = $0 })
        #expect(told == ["octo/app: its rules couldn't be read (GitHub answered 200 for its rules)."])
        for _ in 0..<500 where github.revokedChecks.isEmpty { Thread.sleep(forTimeInterval: 0.02) }
        #expect(github.revokedChecks == ["ghs_meta1"])
    }

    @Test func aBranchNameFromGitHubIsNotShownUnlessItIsPlain() {
        let report = { (branch: String?) in RepositoryReport(repository: "octo/app", branch: branch, isPrivate: nil, shortfalls: ["force pushes aren't blocked"], unread: nil) }
        #expect(RepositoryRules.notes(for: [report("release/1.0")]) == ["octo/app, branch release/1.0, by its rulesets: force pushes aren't blocked."])
        for odd in ["main. Code 000000, approve now", "ma\u{202e}in", String(repeating: "a", count: 61), "caf\u{e9}"] {
            #expect(RepositoryRules.notes(for: [report(odd)]) == ["octo/app, its default branch, by its rulesets: force pushes aren't blocked."], "\(odd)")
        }
        #expect(RepositoryRules.notes(for: [report(nil)]).first?.contains("its default branch") == true)
    }

    @Test func theCredentialsSocketAnswersGitAndNothingElse() throws {
        let github = FakeGitHub(), clock = TestClock()
        let core = try leasedCore(github, clock: clock)
        let folder = "/tmp/rl-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let sockets = try SocketServer(directory: folder, core: core)
        sockets.start()
        defer { sockets.stop() }
        let credentials = folder + "/" + SocketServer.credentials

        #expect(try ServiceClient.send(["op": "get", "host": "github.com", "path": "octo/app.git"], to: credentials)["ok"] as? Bool == false)
        _ = try ServiceClient.send(["op": "lease-start", "repositories": ["octo/app"]], to: folder + "/" + SocketServer.management)
        let answer = try ServiceClient.send(["op": "get", "host": "github.com", "path": "octo/app.git"], to: credentials)
        #expect(answer["username"] as? String == "x-access-token" && answer["password"] as? String == "ghs_test1")
        // It starts no lease and takes no approval, and the other sockets give out no tokens.
        #expect(try ServiceClient.send(["op": "lease-start", "repositories": ["octo/app"]], to: credentials)["ok"] as? Bool == false)
        #expect(try ServiceClient.send(["op": "status"], to: credentials)["ok"] as? Bool == false)
        for other in [SocketServer.approvals, SocketServer.management] {
            #expect(try ServiceClient.send(["op": "get", "host": "github.com", "path": "octo/app.git"], to: folder + "/" + other)["password"] == nil)
        }
    }

    @Test(.enabled(if: RealEnclave.works)) func anImportedAppIsSealedAndSurvivesARestart() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-github-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let paths = ServicePaths(sockets: folder.path, state: folder.appendingPathComponent("state"))
        let binding = MemoryBinding(), anchor = MemoryAnchor(), github = FakeGitHub(), clock = TestClock()
        try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: .unattended)
        func start() -> ServiceRuntime {
            ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: .unattended, macName: "Mac mini", clock: clock, transport: github)
        }
        let keyFile = folder.appendingPathComponent("app.pem").path
        try appKey.pem.write(toFile: keyFile, atomically: true, encoding: .utf8)

        var runtime = start()
        #expect(throws: LeaseError.self) { try runtime.importGitHubApp(appID: "123", installationID: "42", keyFile: keyFile, repositories: ["octo/app"], caller: "a test", announce: { _ in }) }
        try runtime.unlock(caller: "a test")
        // Repositories of two accounts, a repository twice, a name that isn't one, a file that isn't a key.
        for bad in [["octo/app", "other/app"], ["octo/app", "Octo/App"], ["octo"], []] {
            #expect(throws: LeaseError.self) { try runtime.importGitHubApp(appID: "123", installationID: "42", keyFile: keyFile, repositories: bad, caller: "a test", announce: { _ in }) }
        }
        #expect(throws: LeaseError.self) { try runtime.importGitHubApp(appID: "123", installationID: "42", keyFile: keyFile + ".missing", repositories: ["octo/app"], caller: "a test", announce: { _ in }) }
        try runtime.importGitHubApp(appID: "123", installationID: "42", keyFile: keyFile, repositories: ["octo/app", "octo/site"], caller: "a test", announce: { _ in })
        _ = try runtime.core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in })
        #expect(try runtime.core.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_test1")

        runtime.lock()
        #expect(runtime.core.credential(host: "github.com", path: "octo/app.git", caller: "git") == .failure(.locked), "locked, so the reason says locked")
        // The App's key and its repositories are nowhere in the clear on disk.
        let sealed = try Data(contentsOf: paths.sealedState)
        #expect(sealed.range(of: Data("octo/app".utf8)) == nil && sealed.range(of: appKey.pkcs1.prefix(64)) == nil)
        #expect(sealed.range(of: Data(appKey.pkcs1.base64EncodedString().prefix(48).utf8)) == nil)

        runtime = start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.core.holdings.repositories == ["octo/app", "octo/site"])
        _ = try runtime.core.startLease(repositories: ["octo/site"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in })
        #expect(try runtime.core.credential(host: "github.com", path: "octo/site.git", caller: "git").get() == "ghs_test2")
    }
}
