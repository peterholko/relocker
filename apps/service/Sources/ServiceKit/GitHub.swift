import Darwin
import Foundation
import Security

public struct GitHubError: Error, Equatable, CustomStringConvertible {
    public let description: String
    public init(_ description: String) {
        self.description = description
    }
}

/// How the service reaches GitHub. Tests put their own in its place.
public protocol GitHubTransport {
    func send(_ request: URLRequest) throws -> (status: Int, body: Data)
}

private final class NoRedirectGitHubDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

public struct URLSessionGitHubTransport: GitHubTransport {
    // Reused ephemeral session with redirects blocked so bearer tokens and JWTs never follow 3xx.
    private static let delegate = NoRedirectGitHubDelegate()
    private static let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)

    public init() {}

    public func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
        let done = DispatchSemaphore(value: 0)
        var result: Result<(Int, Data), Error> = .failure(GitHubError("GitHub didn't answer."))
        let task = Self.session.dataTask(with: request) { data, response, error in
            if let response = response as? HTTPURLResponse, let data {
                result = .success((response.statusCode, data))
            } else {
                result = .failure(GitHubError("GitHub couldn't be reached: \(error?.localizedDescription ?? "no answer")"))
            }
            done.signal()
        }
        task.resume()
        guard done.wait(timeout: .now() + 20) == .success else {
            task.cancel()
            throw GitHubError("GitHub didn't answer in time.")
        }
        return try result.get()
    }
}

/// A repository as GitHub names it. GitHub ignores case in names, so comparisons do too.
public struct RepositoryName: Equatable {
    public let owner: String
    public let name: String

    public var full: String { "\(owner)/\(name)" }

    public init?(_ text: String) {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, parts.allSatisfy({ part in
            (1...100).contains(part.utf8.count) && part != "." && part != ".."
                && part.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 | 0x20 >= 0x61 && $0 | 0x20 <= 0x7a) || $0 == 0x2e || $0 == 0x5f || $0 == 0x2d }
        }) else { return nil }
        owner = String(parts[0])
        name = String(parts[1])
    }

    /// From what git hands a credential helper: the host, and the path of the remote's URL.
    public init?(host: String, path: String) {
        guard host.lowercased() == "github.com" else { return nil }
        var trimmed = path
        while trimmed.hasSuffix("/") { trimmed.removeLast() }
        if trimmed.hasSuffix(".git") { trimmed.removeLast(4) }
        self.init(trimmed)
    }

    public func matches(_ other: String) -> Bool {
        full.lowercased() == other.lowercased()
    }
}

/// A private GitHub App: what the service needs to mint one-hour tokens for single repositories.
/// The private key is what GitHub issued; the service keeps it sealed with the rest of its state.
public struct GitHubApp: Codable, Equatable {
    public var appID: String
    public var installationID: String
    /// The App's RSA private key as PKCS#1 DER.
    public var privateKey: Data
    /// What a token may do. The App itself can't be given more than GitHub was told at its setup.
    public var permissions: [String: String]

    public static let standardPermissions = ["contents": "write", "metadata": "read", "pull_requests": "write"]

    public init(appID: String, installationID: String, privateKey: Data, permissions: [String: String] = GitHubApp.standardPermissions) throws {
        guard !appID.isEmpty, appID.allSatisfy(\.isNumber), !installationID.isEmpty, installationID.allSatisfy(\.isNumber) else {
            throw GitHubError("The App ID and installation ID are the numbers GitHub shows for the App.")
        }
        self.appID = appID
        self.installationID = installationID
        self.privateKey = privateKey
        self.permissions = permissions
        _ = try key()
    }

    /// Overwrites the raw PKCS#1 RSA private key bytes in memory with `memset_s`.
    public mutating func wipe() {
        guard !privateKey.isEmpty else { return }
        privateKey.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = memset_s(base, raw.count, 0, raw.count)
            }
        }
        privateKey = Data()
    }

    /// Reads the `.pem` file GitHub gives for an App's private key.
    public static func privateKey(fromPEM pem: String) throws -> Data {
        let lines = pem.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let begin = lines.firstIndex(where: { $0.hasPrefix("-----BEGIN ") && $0.hasSuffix("PRIVATE KEY-----") }),
            let end = lines.firstIndex(where: { $0.hasPrefix("-----END ") }), end > begin,
            let der = Data(base64Encoded: lines[(begin + 1)..<end].joined())
        else { throw GitHubError("That isn't a private key file from GitHub.") }
        // GitHub writes PKCS#1 ("RSA PRIVATE KEY"). A PKCS#8 file wraps the same key: unwrap it.
        return lines[begin].contains("RSA") ? der : try pkcs1(fromPKCS8: Array(der))
    }

    /// The RSA key inside a PKCS#8 wrapper: a sequence of a version, an algorithm, and an octet
    /// string that holds the PKCS#1 key.
    private static func pkcs1(fromPKCS8 der: [UInt8]) throws -> Data {
        func element(_ bytes: ArraySlice<UInt8>) throws -> (tag: UInt8, body: ArraySlice<UInt8>, rest: ArraySlice<UInt8>) {
            guard bytes.count >= 2 else { throw GitHubError("The private key file is cut short.") }
            var index = bytes.startIndex + 1
            var length = Int(bytes[index])
            index += 1
            if length & 0x80 != 0 {
                let count = length & 0x7f
                guard (1...4).contains(count), bytes.endIndex - index >= count else { throw GitHubError("The private key file is damaged.") }
                length = bytes[index..<index + count].reduce(0) { $0 << 8 | Int($1) }
                index += count
            }
            guard bytes.endIndex - index >= length else { throw GitHubError("The private key file is cut short.") }
            return (bytes[bytes.startIndex], bytes[index..<index + length], bytes[(index + length)...])
        }
        let outer = try element(der[...])
        let version = try element(outer.body)
        let algorithm = try element(version.rest)
        let key = try element(algorithm.rest)
        guard outer.tag == 0x30, version.tag == 0x02, algorithm.tag == 0x30, key.tag == 0x04 else { throw GitHubError("That private key isn't in a form Relocker reads.") }
        return Data(key.body)
    }

    private func key() throws -> SecKey {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(privateKey as CFData, attributes as CFDictionary, nil) else {
            throw GitHubError("The App's private key isn't an RSA key Relocker can use.")
        }
        guard SecKeyGetBlockSize(key) >= 256 else { throw GitHubError("The App's private key is shorter than 2048 bits.") }
        return key
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// The short-lived statement, signed with the App's key, that asks GitHub for a token. It is
    /// good for nine minutes and backdated one, as GitHub advises for clocks that disagree.
    public func jwt(now: Int) throws -> String {
        let header = Self.base64URL(Data(#"{"alg":"RS256","typ":"JWT"}"#.utf8))
        let claims = Self.base64URL(Data(#"{"iat":\#(now - 60),"exp":\#(now + 540),"iss":"\#(appID)"}"#.utf8))
        let signed = "\(header).\(claims)"
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(try key(), .rsaSignatureMessagePKCS1v15SHA256, Data(signed.utf8) as CFData, &error) else {
            throw GitHubError("The App's key didn't sign.")
        }
        return "\(signed).\(Self.base64URL(signature as Data))"
    }

    private func request(_ method: String, _ path: String, bearer: String, body: [String: Any]? = nil, timeout: TimeInterval? = nil) throws -> URLRequest {
        guard let url = URL(string: "https://api.github.com\(path)") else { throw GitHubError("That isn't an address GitHub has.") }
        var request = URLRequest(url: url)
        if let timeout { request.timeoutInterval = timeout }
        request.httpMethod = method
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        request.setValue("relocker-service", forHTTPHeaderField: "User-Agent")
        if let body {
            request.httpBody = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return request
    }

    /// A 201 is not enough: repository names in the request are relative to the installation's
    /// account, which may differ from the owner named in the lease. GitHub reports the token's
    /// actual repository set and permissions in its answer.
    private func hasScope(_ answer: [String: Any], repositories: [RepositoryName], permissions: [String: String]) -> Bool {
        guard let granted = answer["repositories"] as? [[String: Any]], granted.count == repositories.count,
            let actualPermissions = answer["permissions"] as? [String: String], actualPermissions == permissions
        else { return false }
        let names = granted.compactMap { $0["full_name"] as? String }
        guard names.count == granted.count else { return false }
        return Set(names.map { $0.lowercased() }) == Set(repositories.map { $0.full.lowercased() })
    }

    /// Asks GitHub for a token limited to one repository, with this App's permissions. GitHub
    /// makes it good for an hour.
    public func mint(repository: RepositoryName, transport: GitHubTransport, now: Int) throws -> (token: String, expires: Int) {
        let request = try request(
            "POST", "/app/installations/\(installationID)/access_tokens", bearer: try jwt(now: now),
            body: ["repositories": [repository.name], "permissions": permissions])
        let (status, body) = try transport.send(request)
        guard status == 201, let answer = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let token = answer["token"] as? String, !token.isEmpty else {
            let message = ((try? JSONSerialization.jsonObject(with: body)) as? [String: Any])?["message"] as? String
            throw GitHubError("GitHub didn't issue a token for \(repository.full) (\(status)\(message.map { ": \($0)" } ?? "")). Is the App installed on it?")
        }
        // GitHub scopes `repositories` by name within the installation's account. The App may
        // be installed on more than one account, each with a repository of the same name, so a
        // 201 alone does not prove this token is for the owner the lease named.
        guard hasScope(answer, repositories: [repository], permissions: permissions) else {
            revoke(token: token, transport: transport)
            throw GitHubError("GitHub didn't confirm that the token is limited to \(repository.full). Check the App's installation ID.")
        }
        // GitHub says when it expires; if that can't be read, assume the hour it documents.
        let expires = (answer["expires_at"] as? String).flatMap { ISO8601DateFormatter().date(from: $0) }.map { Int($0.timeIntervalSince1970) } ?? now + 3_600
        return (token, expires)
    }

    /// How long one GitHub token revocation request may take.
    static let revocationTimeout: TimeInterval = 5

    /// Tells GitHub to stop honouring a token. Returns nil on success (or when already invalid),
    /// or a failure description that the owner should act on.
    @discardableResult
    public func revoke(token: String, transport: GitHubTransport) -> String? {
        do {
            let request = try request("DELETE", "/installation/token", bearer: token, timeout: Self.revocationTimeout)
            let (status, _) = try transport.send(request)
            if status == 204 || status == 401 || status == 404 {
                return nil
            }
            return "GitHub answered \(status)"
        } catch {
            return "\(error)"
        }
    }

    /// The lease check: reads each repository's default branch and the rules on it, with a token
    /// that can read metadata and nothing else, made for this and revoked straight after. It
    /// returns what the owner should know before approving, in words the prompt can show, and
    /// never fails: GitHub being out of reach is one of the things it says.
    public func inspect(_ repositories: [RepositoryName], transport: GitHubTransport, now: Int) -> [String] {
        guard !repositories.isEmpty else { return [] }
        let token: String
        do {
            let request = try request(
                "POST", "/app/installations/\(installationID)/access_tokens", bearer: try jwt(now: now),
                body: ["repositories": repositories.map(\.name), "permissions": ["metadata": "read"]], timeout: Self.inspectionTimeout)
            let (status, body) = try transport.send(request)
            guard status == 201, let answer = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                let made = answer["token"] as? String, !made.isEmpty else {
                throw GitHubError("GitHub answered \(status)")
            }
            guard hasScope(answer, repositories: repositories, permissions: ["metadata": "read"]) else {
                revoke(token: made, transport: transport)
                throw GitHubError("GitHub didn't confirm the repositories this App can check. Check its installation ID.")
            }
            token = made
        } catch {
            return ["The repositories' rules weren't checked: \(error)."]
        }
        // Given up when the reading is done, on a thread of its own: the prompt doesn't wait for it.
        defer { Thread.detachNewThread { self.revoke(token: token, transport: transport) } }
        var reports = [RepositoryReport?](repeating: nil, count: repositories.count)
        let lock = NSLock()
        DispatchQueue.concurrentPerform(iterations: repositories.count) { index in
            let report = self.report(on: repositories[index], token: token, transport: transport)
            lock.withLock { reports[index] = report }
        }
        return RepositoryRules.notes(for: reports.compactMap { $0 })
    }

    /// How long one request of the lease check may take. The prompt waits for the check.
    static let inspectionTimeout: TimeInterval = 8

    private func report(on repository: RepositoryName, token: String, transport: GitHubTransport) -> RepositoryReport {
        var isPrivate: Bool?
        var branch: String?
        do {
            let path = "/repos/\(repository.owner)/\(repository.name)"
            let (status, body) = try transport.send(try request("GET", path, bearer: token, timeout: Self.inspectionTimeout))
            let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
            guard status == 200, let facts = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                let named = facts["default_branch"] as? String, !named.isEmpty, named.utf8.count <= 255,
                let escaped = named.addingPercentEncoding(withAllowedCharacters: unreserved)
            else { throw GitHubError("GitHub answered \(status)") }
            isPrivate = facts["private"] as? Bool
            branch = named
            let (rulesStatus, rulesBody) = try transport.send(
                try request("GET", "\(path)/rules/branches/\(escaped)?per_page=100", bearer: token, timeout: Self.inspectionTimeout))
            guard rulesStatus == 200, let rules = try? JSONSerialization.jsonObject(with: rulesBody) as? [[String: Any]] else {
                throw GitHubError("GitHub answered \(rulesStatus) for its rules")
            }
            return RepositoryReport(repository: repository.full, branch: named, isPrivate: isPrivate, shortfalls: RepositoryRules.shortfalls(in: rules), unread: nil)
        } catch {
            return RepositoryReport(repository: repository.full, branch: branch, isPrivate: isPrivate, shortfalls: [], unread: "\(error)")
        }
    }
}

/// What the lease check learned about one repository.
public struct RepositoryReport: Equatable {
    public let repository: String
    public let branch: String?
    /// Nil when GitHub didn't say.
    public let isPrivate: Bool?
    /// What its default branch's rules leave open. Empty when nothing is.
    public let shortfalls: [String]
    /// Why it couldn't be read, when it couldn't.
    public let unread: String?

    public init(repository: String, branch: String?, isPrivate: Bool?, shortfalls: [String], unread: String?) {
        self.repository = repository
        self.branch = branch
        self.isPrivate = isPrivate
        self.shortfalls = shortfalls
        self.unread = unread
    }
}

/// The rules a leased repository's default branch should have, so that an agent can open a pull
/// request but nothing merges until the owner approves the latest push.
public enum RepositoryRules {
    /// What a branch's active rules leave open. `rules` is GitHub's answer to "get rules for a
    /// branch": every active rule that applies, from every ruleset. Where rulesets overlap,
    /// GitHub applies the strictest, so one ruleset asking for a thing is enough.
    public static func shortfalls(in rules: [[String: Any]]) -> [String] {
        func has(_ type: String) -> Bool { rules.contains { $0["type"] as? String == type } }
        let pulls = rules.filter { $0["type"] as? String == "pull_request" }.map { $0["parameters"] as? [String: Any] ?? [:] }
        var open: [String] = []
        if pulls.isEmpty {
            open.append("pull requests aren't required")
        } else {
            if !pulls.contains(where: { ($0["required_approving_review_count"] as? Int ?? 0) >= 1 }) { open.append("a pull request needs no approval") }
            if !pulls.contains(where: { $0["dismiss_stale_reviews_on_push"] as? Bool == true }) { open.append("new commits don't dismiss an approval") }
            if !pulls.contains(where: { $0["require_last_push_approval"] as? Bool == true }) { open.append("the latest push needs no approval") }
        }
        if !has("non_fast_forward") { open.append("force pushes aren't blocked") }
        if !has("deletion") { open.append("the branch can be deleted") }
        return open
    }

    /// A branch name as GitHub gave it, if it is safe to show in a prompt.
    private static func shown(_ branch: String?) -> String {
        guard let branch, branch.count <= 60, branch.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7f }) else { return "its default branch" }
        return "branch \(branch)"
    }

    /// What the owner should read before approving. Nothing, when every repository has the rules.
    /// It reads rulesets only: a branch protected the older way looks unprotected here.
    public static func notes(for reports: [RepositoryReport]) -> [String] {
        var notes: [String] = []
        for report in reports {
            if let unread = report.unread {
                notes.append("\(report.repository): its rules couldn't be read (\(unread)).")
            } else if !report.shortfalls.isEmpty {
                notes.append("\(report.repository), \(shown(report.branch)), by its rulesets: \(report.shortfalls.joined(separator: "; ")).")
            }
        }
        if reports.contains(where: { $0.isPrivate == true }), reports.contains(where: { $0.isPrivate == false }) {
            notes.append("This lease mixes private and public repositories: an agent could copy from a private one into a public one.")
        }
        return notes
    }
}

/// Mints and revokes tokens for the core, which knows leases but not GitHub.
public protocol TokenMinter {
    func mint(repository: RepositoryName) throws -> (token: String, expires: Int)
    func revoke(_ tokens: [String])
    /// Revokes each token and returns failure descriptions (empty when all succeeded).
    func revokeReportingFailures(_ tokens: [String]) -> [String]
    /// The lease check: what the owner should know about these repositories before approving.
    func notes(on repositories: [RepositoryName]) -> [String]
    /// Zeroes any in-memory signing key material held by this minter.
    func wipeKey()
}

extension TokenMinter {
    public func revokeReportingFailures(_ tokens: [String]) -> [String] {
        revoke(tokens)
        return []
    }

    public func notes(on repositories: [RepositoryName]) -> [String] { [] }
    public func wipeKey() {}
}

public final class GitHubMinter: TokenMinter {
    private let lock = NSLock()
    private var app: GitHubApp
    let transport: GitHubTransport
    let clock: ServiceClock

    public init(app: GitHubApp, transport: GitHubTransport, clock: ServiceClock) {
        self.app = app
        self.transport = transport
        self.clock = clock
    }

    deinit {
        app.wipe()
    }

    public func wipeKey() {
        lock.withLock { app.wipe() }
    }

    public func mint(repository: RepositoryName) throws -> (token: String, expires: Int) {
        let current = lock.withLock { app }
        guard !current.privateKey.isEmpty else {
            throw GitHubError("Relocker is locked.")
        }
        return try current.mint(repository: repository, transport: transport, now: clock.wall)
    }

    public func revoke(_ tokens: [String]) {
        _ = revokeReportingFailures(tokens)
    }

    public func revokeReportingFailures(_ tokens: [String]) -> [String] {
        // Token revocation authenticates with the installation token itself, not the App private key.
        let current = lock.withLock { app }
        return tokens.compactMap { current.revoke(token: $0, transport: transport) }
    }

    public func notes(on repositories: [RepositoryName]) -> [String] {
        let current = lock.withLock { app }
        guard !current.privateKey.isEmpty else { return [] }
        return current.inspect(repositories, transport: transport, now: clock.wall)
    }
}
