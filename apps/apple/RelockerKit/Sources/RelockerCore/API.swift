import Foundation

// The Worker's device API (apps/worker/README.md), as the Apple apps use it.

public protocol HTTPTransport: Sendable {
    func perform(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// URLSession with no cookies, no cache and no redirects: a device is
/// authenticated by its bearer token alone, and nothing is kept on disk.
public final class URLSessionTransport: NSObject, HTTPTransport, URLSessionTaskDelegate, @unchecked Sendable {
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.timeoutIntervalForRequest = 30
        return URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }()

    public override init() {
        super.init()
    }

    public func perform(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }
        return (data, http)
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        nil
    }
}

public enum APIError: Error, Equatable, LocalizedError {
    /// The server couldn't be reached at all.
    case offline
    case server(status: Int, code: String, message: String)

    public var code: String? {
        if case let .server(_, code, _) = self { return code }
        return nil
    }

    /// The app's own words for each refusal. The server's message is kept for the checks, but never
    /// shown: a compromised server could otherwise put any text it liked on the screen.
    public var errorDescription: String? {
        switch self {
        case .offline:
            return "Relocker's server can't be reached."
        case let .server(status, code, _):
            switch code {
            case "TOKEN_EXPIRED": return "This device's link to Relocker expired. Link it again."
            case "TOKEN_UNKNOWN": return "Relocker doesn't recognize this device any more. Link it again."
            case "DEVICE_REVOKED": return "This device was removed from your vault."
            case "NOT_LINKED": return "This device isn't linked to Relocker."
            case "TOO_MANY_ATTEMPTS", "TOO_MANY_EVENTS": return "Relocker's server is asking for a pause. Try again in a few minutes."
            case "INVALID_GRANT": return "That link didn't work: its code was already used or has expired. Try linking again."
            case "INVALID_WRITE_PROOF", "KEYSET_CHANGED", "KEYSET_VERSION_CONFLICT": return "The vault's keys changed on the server. Forget this device and link it again."
            case "VERSION_CONFLICT": return "It was changed somewhere else in the meantime."
            case "ITEM_NOT_FOUND": return "It was deleted somewhere else in the meantime."
            case "ITEM_TOO_LARGE", "BODY_TOO_LARGE": return "That's too large for Relocker to save."
            default: return "Relocker's server refused the request (\(code), \(status))."
            }
        }
    }
}

public struct KeysetResponse: Codable, Equatable {
    public struct Entry: Codable, Equatable {
        public var wrappedKey: String
        public var writeVerifier: String

        public init(wrappedKey: String, writeVerifier: String) {
            self.wrappedKey = wrappedKey
            self.writeVerifier = writeVerifier
        }
    }

    public struct Kdf: Codable, Equatable {
        public var algorithm: String
        public var iterations: Int
        public var salt: String

        public init(algorithm: String, iterations: Int, salt: String) {
            self.algorithm = algorithm
            self.iterations = iterations
            self.salt = salt
        }
    }

    public var keysetId: String
    public var kdf: Kdf
    public var collections: [String: Entry]

    public init(keysetId: String, kdf: Kdf, collections: [String: Entry]) {
        self.keysetId = keysetId
        self.kdf = kdf
        self.collections = collections
    }
}

public struct SyncRow: Codable, Equatable {
    public var id: String
    public var keysetId: String
    public var collection: String
    public var rowVersion: Int
    public var ciphertext: String?
    public var deletedAt: String?

    public init(id: String, keysetId: String, collection: String, rowVersion: Int, ciphertext: String?, deletedAt: String?) {
        self.id = id
        self.keysetId = keysetId
        self.collection = collection
        self.rowVersion = rowVersion
        self.ciphertext = ciphertext
        self.deletedAt = deletedAt
    }
}

public struct SyncPage: Codable, Equatable {
    public var keysetId: String
    public var items: [SyncRow]
    public var hasMore: Bool
    public var cursor: Int

    public init(keysetId: String, items: [SyncRow], hasMore: Bool, cursor: Int) {
        self.keysetId = keysetId
        self.items = items
        self.hasMore = hasMore
        self.cursor = cursor
    }
}

public struct TokenResponse: Codable, Equatable {
    public var access_token: String
    public var device_id: String
    public var expires_in: Int
}

/// What the vault engine needs from the server; a fake stands in for it in the checks.
public protocol RelockerService: Sendable {
    func keyset() async throws -> KeysetResponse
    func sync(since: Int) async throws -> SyncPage
    func createItem(id: String, keysetId: String, collection: Collection, ciphertext: String, writeProof: String) async throws -> Int
    /// Replaces an item's ciphertext if it is still at `expectedRowVersion`. Answers with its new version.
    func updateItem(id: String, keysetId: String, collection: Collection, expectedRowVersion: Int, ciphertext: String, writeProof: String) async throws -> Int
    func audit(event: String, itemId: String?) async throws
}

public struct RelockerAPI: RelockerService {
    public let origin: URL
    public let token: String?
    let transport: HTTPTransport

    public init(origin: URL, token: String?, transport: HTTPTransport = URLSessionTransport()) {
        self.origin = origin
        self.token = token
        self.transport = transport
    }

    private func call<T: Decodable>(_ method: String, _ path: String, body: [String: Any]? = nil, as type: T.Type) async throws -> T {
        let json = try body.map { try JSONSerialization.data(withJSONObject: $0) }
        return try JSONDecoder().decode(T.self, from: try await send(method, path, json: json))
    }

    /// One call, and the body of a successful answer. Anything else is an `APIError`. `json` is the
    /// body to send, already written.
    public func send(_ method: String, _ path: String, json: Data? = nil, timeout: TimeInterval? = nil) async throws -> Data {
        guard let url = URL(string: path, relativeTo: origin) else {
            throw APIError.server(status: 0, code: "BAD_URL", message: "Bad request path.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if let token {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let json {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = json
        }
        if let timeout { request.timeoutInterval = timeout }
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await transport.perform(request)
        } catch {
            throw APIError.offline
        }
        guard (200..<300).contains(response.statusCode) else {
            let failure = try? JSONDecoder().decode(ErrorBody.self, from: data)
            // A vault kept to its own network refuses everyone outside it: the server itself says
            // NETWORK_NOT_ALLOWED, and a firewall in front of it (a Cloudflare rule, say) answers
            // 403 with a page of its own, which has none of the server's error codes. From here
            // either is the same as not reaching the vault: carry on from this device's copy.
            if response.statusCode == 403, failure == nil || failure?.error.code == "NETWORK_NOT_ALLOWED" {
                throw APIError.offline
            }
            // The code is shown in messages, so only a plain one is taken.
            let code = failure.map(\.error.code).flatMap { $0.range(of: #"\A[A-Z0-9_]{1,64}\z"#, options: .regularExpression) != nil ? $0 : nil }
            throw APIError.server(
                status: response.statusCode,
                code: code ?? "HTTP_ERROR",
                message: failure?.error.message ?? "The server answered \(response.statusCode)."
            )
        }
        return data
    }

    private struct ErrorBody: Decodable {
        struct Detail: Decodable {
            var code: String
            var message: String
        }

        var error: Detail
    }

    private struct Created: Decodable {
        var rowVersion: Int
    }

    private struct Ignored: Decodable {}

    /// What `GET /api/session` says about a bearer token that resolves.
    public struct Session: Decodable, Equatable {
        public var authenticated: Bool
    }

    /// The PKCE code exchange: the only call made without a token.
    public func exchangeCode(client: String, code: String, redirectURI: String, verifier: String) async throws -> TokenResponse {
        try await call(
            "POST",
            "/api/auth/token",
            body: ["client": client, "code": code, "redirect_uri": redirectURI, "code_verifier": verifier],
            as: TokenResponse.self
        )
    }

    /// The cheapest authenticated call, with no side effects: a revoked device's token answers
    /// 401 `DEVICE_REVOKED`, an expired one `TOKEN_EXPIRED`.
    public func session() async throws -> Session {
        try await call("GET", "/api/session", as: Session.self)
    }

    public func keyset() async throws -> KeysetResponse {
        try await call("GET", "/api/keyset", as: KeysetResponse.self)
    }

    public func sync(since: Int) async throws -> SyncPage {
        try await call("GET", "/api/sync?since=\(since)", as: SyncPage.self)
    }

    public func createItem(id: String, keysetId: String, collection: Collection, ciphertext: String, writeProof: String) async throws -> Int {
        try await call(
            "POST",
            "/api/items",
            body: ["id": id, "keysetId": keysetId, "collection": collection.rawValue, "ciphertext": ciphertext, "writeProof": writeProof],
            as: Created.self
        ).rowVersion
    }

    public func updateItem(id: String, keysetId: String, collection: Collection, expectedRowVersion: Int, ciphertext: String, writeProof: String) async throws -> Int {
        try await call(
            "PUT",
            "/api/items/\(id)",
            body: [
                "keysetId": keysetId, "collection": collection.rawValue, "expectedRowVersion": expectedRowVersion,
                "ciphertext": ciphertext, "writeProof": writeProof
            ],
            as: Created.self
        ).rowVersion
    }

    public func audit(event: String, itemId: String?) async throws {
        var body: [String: Any] = ["event": event]
        if let itemId { body["itemId"] = itemId }
        _ = try await call("POST", "/api/audit", body: body, as: Ignored.self)
    }
}

/// Device linking: an OAuth authorization code with PKCE (S256), approved in
/// the web app with a fresh authenticator code (design.md: Sessions and devices).
public struct PendingLink: Codable, Equatable {
    public var client: String
    public var state: String
    public var verifier: String
    public var redirectURI: String
}

public enum Linking {
    /// The callback the server registers for each Apple client, which a token exchange must name.
    public static func redirectURI(origin: URL, client: String) -> String {
        origin.appendingPathComponent("auth/\(client)/callback").absoluteString
    }

    public static func begin(origin: URL, client: String, label: String) -> (url: URL, pending: PendingLink) {
        let verifier = Encoding.base64URL(Encoding.randomBytes(32))
        let pending = PendingLink(
            client: client,
            state: Encoding.base64URL(Encoding.randomBytes(32)),
            verifier: verifier,
            redirectURI: redirectURI(origin: origin, client: client)
        )
        var components = URLComponents(url: origin.appendingPathComponent("api/auth/authorize"), resolvingAgainstBaseURL: false)!
        components.queryItems = [
            URLQueryItem(name: "client", value: client),
            URLQueryItem(name: "redirect_uri", value: pending.redirectURI),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "state", value: pending.state),
            URLQueryItem(name: "code_challenge", value: Encoding.base64URL(Primitives.sha256(Encoding.utf8(verifier)))),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "label", value: label)
        ]
        return (components.url!, pending)
    }

    public enum Failure: Error, Equatable, LocalizedError {
        case mismatch
        case denied

        public var errorDescription: String? {
            switch self {
            case .mismatch: return "Linking didn't finish. Try again."
            case .denied: return "The link was denied in Relocker."
            }
        }
    }

    /// The authorization code from the callback, if it answers this exact request.
    public static func code(from callback: URL, pending: PendingLink) throws -> String {
        guard let expected = URLComponents(string: pending.redirectURI),
              let actual = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              actual.scheme?.lowercased() == expected.scheme?.lowercased(),
              actual.host?.lowercased() == expected.host?.lowercased(),
              actual.port == expected.port,
              actual.path == expected.path,
              let items = actual.queryItems else {
            throw Failure.mismatch
        }
        let states = items.filter { $0.name == "state" }
        guard states.count == 1, states[0].value == pending.state else {
            throw Failure.mismatch
        }
        if items.contains(where: { $0.name == "error" }) {
            throw Failure.denied
        }
        let codes = items.filter { $0.name == "code" }
        guard codes.count == 1, let code = codes[0].value, !code.isEmpty else {
            throw Failure.mismatch
        }
        return code
    }
}

/// A one-time link code from the web app's Devices page, shown there as a QR code: the code and PKCE
/// verifier to trade at /api/auth/token, and, if the owner chose, the Secret Key. Written as
/// `relocker-link:1?o=ORIGIN&c=CODE&v=VERIFIER[&k=SECRET_KEY]` (apps/web/src/lib/link-code.ts).
public struct LinkCode: Equatable, Sendable {
    public static let prefix = "relocker-link:1?"
    public static let maxLength = 2_048

    public let code: String
    public let verifier: String
    /// The Secret Key in its printed form, already checked.
    public let secretKey: String?

    public enum Failure: Error, Equatable, LocalizedError {
        case notALinkCode
        case otherServer(String)
        case malformed

        public var errorDescription: String? {
            switch self {
            case .notALinkCode:
                return "That isn't a Relocker link code. On your computer, open Relocker, then Devices, then Show a link code."
            case let .otherServer(origin):
                let display = LinkCode.canonicalOrigin(origin) ?? "another server"
                return "That code is for another Relocker server (\(display)), not this app's."
            case .malformed:
                return "That link code is damaged. Show a new one on your computer."
            }
        }
    }

    /// Reads a scanned QR code. It must name this app's own server, so a code for another one is refused.
    public static func parse(_ text: String, origin: URL) throws -> LinkCode {
        guard text.hasPrefix(prefix) else { throw Failure.notALinkCode }
        guard text.utf8.count <= maxLength else { throw Failure.malformed }
        let items = try query(text.dropFirst(prefix.count))
        func one(_ name: String) throws -> String? {
            let values = items.filter { $0.name == name }
            guard values.count <= 1 else { throw Failure.malformed }
            return values.first?.value
        }
        guard let named = try one("o"),
              let namedOrigin = canonicalOrigin(named),
              let expectedOrigin = canonicalOrigin(origin.absoluteString) else {
            throw Failure.malformed
        }
        guard namedOrigin == expectedOrigin else { throw Failure.otherServer(namedOrigin) }
        guard let code = try one("c"), code.range(of: #"\A[A-Za-z0-9_-]{43}\z"#, options: .regularExpression) != nil,
              let verifier = try one("v"), verifier.range(of: #"\A[A-Za-z0-9._~-]{43,128}\z"#, options: .regularExpression) != nil else {
            throw Failure.malformed
        }
        var secretKey: String?
        if let text = try one("k") {
            guard let bytes = try? PrintableKeyFormat.secretKey.parse(text) else { throw Failure.malformed }
            secretKey = try PrintableKeyFormat.secretKey.format(bytes)
        }
        return LinkCode(code: code, verifier: verifier, secretKey: secretKey)
    }

    /// Splits `name=value&…` and decodes each part. Done by hand: URLComponents' percentEncodedQuery
    /// stops the app (a trap, not an error) on text that isn't valid percent-encoding, and anyone can
    /// hold a QR code up to the camera. URLSearchParams writes only unreserved characters and escapes.
    private static func query(_ text: Substring) throws -> [(name: String, value: String?)] {
        guard text.unicodeScalars.allSatisfy({ $0.isASCII && $0.value > 0x20 && $0.value < 0x7F }) else {
            throw Failure.malformed
        }
        return try text.split(separator: "&", omittingEmptySubsequences: false).map { part in
            let pair = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let name = String(pair[0]).removingPercentEncoding else { throw Failure.malformed }
            guard pair.count > 1 else { return (name, nil) }
            guard let value = String(pair[1]).removingPercentEncoding else { throw Failure.malformed }
            return (name, value)
        }
    }

    /// Parses and normalizes an http(s) origin strictly: no credentials, path, query, or fragment.
    static func canonicalOrigin(_ text: String) -> String? {
        guard !text.isEmpty, text.utf8.count <= 512,
              let components = URLComponents(string: text),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.path.isEmpty || components.path == "/",
              let rawHost = components.host, !rawHost.isEmpty else {
            return nil
        }
        let bracketed = rawHost.contains(":") && !rawHost.hasPrefix("[") ? "[\(rawHost)]" : rawHost
        guard let host = PublicSuffixes.canonicalHost(bracketed) else { return nil }
        if let port = components.port {
            guard (1...65535).contains(port) else { return nil }
            let defaultPort = scheme == "http" ? 80 : 443
            return port == defaultPort ? "\(scheme)://\(host)" : "\(scheme)://\(host):\(port)"
        }
        return "\(scheme)://\(host)"
    }
}

