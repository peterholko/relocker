import CryptoKit
import Foundation
import RelockerCore

public struct VaultError: Error, Equatable, CustomStringConvertible {
    public let description: String
    /// The server's own code for the refusal, when it gave one.
    public let code: String?

    public init(_ description: String, code: String? = nil) {
        self.description = description
        self.code = code
    }
}

/// How the service reaches your Relocker server. Tests put their own in its place.
public protocol VaultTransport {
    func send(_ request: URLRequest) throws -> (status: Int, body: Data)
}

/// No cookies, no cache, and no redirects: the service is known by its token alone, and a
/// server that answers with a redirect doesn't get the token sent somewhere else.
public final class URLSessionVaultTransport: NSObject, VaultTransport, URLSessionTaskDelegate {
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.timeoutIntervalForRequest = 20
        return URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }()

    public override init() {
        super.init()
    }

    public func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    public func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
        let done = DispatchSemaphore(value: 0)
        var result: Result<(Int, Data), Error> = .failure(VaultError("Your Relocker server didn't answer."))
        session.dataTask(with: request) { data, response, error in
            if let response = response as? HTTPURLResponse, let data {
                result = .success((response.statusCode, data))
            } else {
                result = .failure(VaultError("Your Relocker server couldn't be reached: \(error?.localizedDescription ?? "no answer")"))
            }
            done.signal()
        }.resume()
        guard done.wait(timeout: .now() + 30) == .success else { throw VaultError("Your Relocker server didn't answer in time.") }
        return try result.get()
    }
}

/// What linking leaves in the service's sealed state: this Mac's token for your server, and the
/// vault's key for the `agent` collection. Neither opens your logins or passkeys.
public struct VaultLink: Codable, Equatable {
    public var origin: String
    public var deviceID: String
    public var token: String
    public var linkedAt: Int
    public var keysetID: String?
    /// The `agent` collection's key. Nil when linking stopped before the master password step.
    public var agentKey: [UInt8]?
    /// Set just before this link is traded in for a new one. The server revokes the old link in
    /// the same step that makes the new one, so if that step's answer is lost, this Mac is left
    /// holding a link the server calls revoked though nobody removed the Mac. While this is set,
    /// "revoked" means "link again", and nothing is wiped.
    public var replacing: Bool?

    public init(origin: String, deviceID: String, token: String, linkedAt: Int, keysetID: String? = nil, agentKey: [UInt8]? = nil) {
        self.origin = origin
        self.deviceID = deviceID
        self.token = token
        self.linkedAt = linkedAt
        self.keysetID = keysetID
        self.agentKey = agentKey
    }
}

/// What the server said when the service checked in.
public enum CheckIn: Equatable {
    case ok
    /// You removed this Mac in the web app. Only this answer wipes.
    case revoked
    /// The token ran out, or the server has no record of it. Work goes on; linking again fixes it.
    case relink(String)
    /// The server has the Mac service turned off.
    case off
    /// No answer that says anything about this Mac: offline, a server error, or a network the
    /// server doesn't answer.
    case unreachable(String)
}

public struct VaultKeyset: Equatable {
    public let id: String
    public let version: Int
    public let kdf: KdfParams
    /// The wrapped key and write verifier of each collection this Mac may read.
    public let collections: [String: (wrappedKey: String, writeVerifier: String)]

    public static func == (left: VaultKeyset, right: VaultKeyset) -> Bool {
        left.id == right.id && left.version == right.version && left.kdf == right.kdf && left.collections.keys.sorted() == right.collections.keys.sorted()
    }
}

/// The few calls the service makes to your server. It sends its token, the proof of your master
/// password and Secret Key once when the `agent` collection is made, and event names. It never
/// sends a key.
public struct VaultClient {
    public let origin: URL
    private let transport: VaultTransport

    /// Your server's address: https, or plain http for a server on this Mac itself.
    public init(origin text: String, transport: VaultTransport) throws {
        var trimmed = text.trimmingCharacters(in: .whitespaces)
        while trimmed.hasSuffix("/") { trimmed.removeLast() }
        guard let url = URL(string: trimmed), let host = url.host, !host.isEmpty, url.user == nil, url.query == nil, url.fragment == nil, url.path.isEmpty,
            url.scheme == "https" || (url.scheme == "http" && ["127.0.0.1", "localhost"].contains(host))
        else { throw VaultError("Give your Relocker server's address, starting with https://.") }
        origin = url
        self.transport = transport
    }

    private func call(
        _ method: String, _ path: String, token: String?, body: [String: Any]? = nil, timeout: TimeInterval? = nil
    ) throws -> (status: Int, json: [String: Any]) {
        guard let url = URL(string: origin.absoluteString + path) else { throw VaultError("That isn't an address your server has.") }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        if let timeout { request.timeoutInterval = timeout }
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            request.httpBody = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (status, data) = try transport.send(request)
        return (status, (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:])
    }

    /// The server's refusal as an error, in its own code and in words.
    private static func refusal(_ status: Int, _ json: [String: Any]) -> VaultError {
        let error = json["error"] as? [String: Any]
        let code = error?["code"] as? String
        let words: String
        switch code {
        case "MAC_SERVICE_OFF": words = "Your server has the Mac service turned off. Set MAC_SERVICE to on there, and deploy."
        case "INVALID_GRANT": words = "The link wasn't accepted: its code was already used, or ran out. Start again."
        case "INVALID_CREDENTIALS": words = "The master password or Secret Key isn't right."
        case "TOO_MANY_ATTEMPTS": words = "Your server is asking for a pause after too many tries. Wait a few minutes."
        case "DEVICE_REVOKED": words = "This Mac was removed from your vault."
        case "TOKEN_EXPIRED", "TOKEN_UNKNOWN": words = "Your server no longer knows this Mac's link. Link it again."
        case "PHONE_LINK_EXPIRED":
            words = "Your iPhone's link to your vault ran out, so it can't fetch the request. Its approval key still works by pasting."
        case "PHONE_REMOVED":
            words = "The iPhone you enrolled isn't linked to your vault any more. Link it, and enroll it again with `relocker phone add`."
        default: words = "Your server refused (\(code ?? "no reason given"), \(status))."
        }
        return VaultError(words, code: code)
    }

    /// Trades the code the browser brought back for this Mac's token. `previousToken` is the
    /// token of the link this one replaces: the server revokes that device, and no other.
    public func exchange(code: String, redirectURI: String, verifier: String, previousToken: String?) throws -> (token: String, deviceID: String) {
        var body: [String: Any] = ["client": "agent", "code": code, "redirect_uri": redirectURI, "code_verifier": verifier]
        if let previousToken { body["previous_device_token"] = previousToken }
        let (status, json) = try call("POST", "/api/auth/token", token: nil, body: body)
        guard status == 200, let token = json["access_token"] as? String, token.hasPrefix("rlkd_"), let device = json["device_id"] as? String, Encoding.isUUIDv4(device) else {
            throw Self.refusal(status, json)
        }
        return (token, device)
    }

    public func keyset(token: String) throws -> VaultKeyset {
        let (status, json) = try call("GET", "/api/keyset", token: token)
        guard status == 200, let id = json["keysetId"] as? String, Encoding.isUUIDv4(id), let version = json["version"] as? Int,
            let kdf = json["kdf"] as? [String: Any], let algorithm = kdf["algorithm"] as? String, let iterations = kdf["iterations"] as? Int,
            let salt = (kdf["salt"] as? String).flatMap({ try? Encoding.fromBase64URL($0) })
        else { throw Self.refusal(status, json) }
        let params = KdfParams(algorithm: algorithm, iterations: iterations, salt: salt)
        // Whatever the server sends, a cheap derivation is refused.
        do { try params.validate() } catch { throw VaultError("Your server sent key settings Relocker won't use.") }
        var collections: [String: (wrappedKey: String, writeVerifier: String)] = [:]
        for (name, value) in json["collections"] as? [String: Any] ?? [:] {
            guard let entry = value as? [String: Any], let wrapped = entry["wrappedKey"] as? String, let verifier = entry["writeVerifier"] as? String else { continue }
            collections[name] = (wrapped, verifier)
        }
        return VaultKeyset(id: id, version: version, kdf: params, collections: collections)
    }

    /// Adds the `agent` collection to your vault's keys. `authKey` proves the master password
    /// and Secret Key, so an approved link alone can't plant a collection nobody can open.
    public func addAgentCollection(token: String, keyset: VaultKeyset, wrappedKey: String, writeVerifier: String, authKey: Bytes) throws {
        let (status, json) = try call("POST", "/api/keyset/collections", token: token, body: [
            "keysetId": keyset.id, "expectedVersion": keyset.version, "collection": "agent", "wrappedKey": wrappedKey, "writeVerifier": writeVerifier,
            "authKey": Encoding.base64URL(authKey)
        ])
        guard status == 201 else { throw Self.refusal(status, json) }
    }

    public func checkIn(token: String) -> CheckIn {
        let status: Int, json: [String: Any]
        do {
            (status, json) = try call("GET", "/api/session", token: token)
        } catch {
            return .unreachable("\(error)")
        }
        if status == 200, json["authenticated"] as? Bool == true, json["clientType"] as? String == "agent" { return .ok }
        let code = (json["error"] as? [String: Any])?["code"] as? String
        // The one answer that wipes, read as narrowly as the server sends it.
        if status == 401, code == "DEVICE_REVOKED" { return .revoked }
        switch code {
        case "TOKEN_EXPIRED": return .relink("this Mac's link ran out")
        case "TOKEN_UNKNOWN": return .relink("your server has no record of this Mac's link")
        case "MAC_SERVICE_OFF": return .off
        default: return .unreachable("your server answered \(status)")
        }
    }

    // MARK: Carrying lease requests to the iPhone (LeaseCourier)

    /// What the server has for a request: nothing it can read, only whether there is an answer.
    public enum RelayedAnswer: Equatable {
        case waiting
        case answered([UInt8])
        /// It ran out, was replaced, or the server lost it.
        case gone
    }

    /// Someone may be waiting at a terminal for these, so they give up sooner than the others.
    private static let relayTimeout: TimeInterval = 8

    private func relay(_ method: String, _ path: String, token: String, body: [String: Any]? = nil) throws -> [String: Any] {
        let (status, json) = try call(method, "/api/lease-relay/" + path, token: token, body: body, timeout: Self.relayTimeout)
        guard status != 404 || (json["error"] as? [String: Any])?["code"] as? String != "NOT_FOUND" else {
            throw VaultError("Your Relocker server is older than this, and can't carry lease requests yet. Update it.", code: "NOT_FOUND")
        }
        guard status == 200 else { throw Self.refusal(status, json) }
        return json
    }

    /// The keys an iPhone is offering this Mac, and the device that offers them. Nil when none is.
    /// They are only what the server says they are, until the owner has typed their fingerprint.
    public func phoneOffer(token: String) throws -> (deviceID: String, keys: [UInt8])? {
        let json = try relay("GET", "phone-key", token: token)
        guard let offer = json["offer"] as? [String: Any] else { return nil }
        guard let device = offer["device"] as? String, Encoding.isUUIDv4(device), let keys = (offer["keys"] as? String).flatMap({ try? Encoding.fromBase64URL($0) }) else {
            throw VaultError("Your server's answer about the iPhone's keys couldn't be read.")
        }
        return (device, keys)
    }

    public func sendLeaseRequest(token: String, id: String, device: String, sealed: [UInt8]) throws {
        _ = try relay("PUT", "request", token: token, body: ["id": id, "device": device, "sealed": Encoding.base64URL(sealed)])
    }

    public func leaseAnswer(token: String, id: String) throws -> RelayedAnswer {
        let json = try relay("GET", "request/\(id)", token: token)
        switch json["state"] as? String {
        case "waiting": return .waiting
        case "gone": return .gone
        case "answered":
            // Text that isn't an answer at all is passed on as one that won't open.
            return .answered((json["answer"] as? String).flatMap { try? Encoding.fromBase64URL($0) } ?? [])
        default: throw VaultError("Your server's answer about the lease request couldn't be read.")
        }
    }

    /// Says what became of a request, for the iPhone to show: started, refused or expired.
    public func reportLease(token: String, id: String, result: String) throws {
        _ = try relay("PUT", "request/\(id)/result", token: token, body: ["result": result])
    }

    public func withdrawLeaseRequest(token: String, id: String) throws {
        _ = try relay("DELETE", "request/\(id)", token: token)
    }

    /// Sends event names for the web app's activity list. Nothing about what was signed, or when.
    public func audit(token: String, events: [String]) throws {
        guard !events.isEmpty else { return }
        let (status, json) = try call("POST", "/api/audit", token: token, body: ["events": events.prefix(100).map { ["event": $0] }])
        guard status == 201 else { throw Self.refusal(status, json) }
    }
}

/// A link in progress: where to send the browser, and what must come back.
public struct LinkRequest: Equatable {
    public let url: URL
    public let redirectURI: String
    let state: String
    let verifier: String
}

public enum VaultLinking {
    /// Starts a link the way native apps do (RFC 8252): a one-time secret whose hash goes to the
    /// server now, and a redirect to a listener on this Mac alone.
    public static func begin(origin: URL, port: Int, label: String) throws -> LinkRequest {
        let verifier = Encoding.base64URL(Encoding.randomBytes(32)), state = Encoding.base64URL(Encoding.randomBytes(32))
        let challenge = Encoding.base64URL(Array(SHA256.hash(data: Data(verifier.utf8))))
        let redirect = "http://127.0.0.1:\(port)/callback"
        var parts = URLComponents()
        parts.queryItems = [
            URLQueryItem(name: "client", value: "agent"), URLQueryItem(name: "redirect_uri", value: redirect),
            URLQueryItem(name: "response_type", value: "code"), URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: challenge), URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "label", value: String(label.prefix(60)))
        ]
        guard let query = parts.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B"),
            let url = URL(string: "\(origin.absoluteString)/api/auth/authorize?\(query)")
        else { throw VaultError("The link's address couldn't be made.") }
        return LinkRequest(url: url, redirectURI: redirect, state: state, verifier: verifier)
    }

    /// Reads the first line of what the browser sent to the listener. Returns the code when this
    /// is the redirect for `request`, nil when it is something else to ignore (another path, or
    /// a state that isn't ours: any program on this Mac can knock on the port), and throws when
    /// the link was refused in the web app.
    public static func code(fromRequestLine line: String, request: LinkRequest) throws -> String? {
        let words = line.split(separator: " ")
        guard words.count == 3, words[0] == "GET", words[1].hasPrefix("/callback"), words[2].hasPrefix("HTTP/1."),
            let parts = URLComponents(string: "http://127.0.0.1" + words[1]),
            parts.path == "/callback"
        else { return nil }
        func value(_ name: String) -> String? {
            let found = (parts.queryItems ?? []).filter { $0.name == name }
            return found.count == 1 ? found[0].value : nil
        }
        guard let state = value("state"), Encoding.constantTimeEqual(Array(state.utf8), Array(request.state.utf8)) else { return nil }
        if value("error") != nil { throw VaultError("Linking was refused in the web app.") }
        guard let code = value("code"), (20...200).contains(code.count), code.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }) else { return nil }
        return code
    }

    /// The vault's `agent` collection key: unwrapped if your vault has the collection, made and
    /// registered if it doesn't. The master password and Secret Key are used here, in the
    /// command you ran, and what is derived from them is wiped before this returns.
    public static func agentKey(client: VaultClient, token: String, masterPassword: String, secretKey: Bytes) throws -> (keysetID: String, key: Bytes) {
        // Twice: another device may change the vault's keys between the read and the write.
        for attempt in 0..<2 {
            let keyset = try client.keyset(token: token)
            var keys: AccountKeys
            do {
                keys = try KeySchedule.accountKeys(masterPassword: masterPassword, secretKey: secretKey, keysetId: keyset.id, kdf: keyset.kdf)
            } catch {
                throw VaultError("The keys couldn't be derived: \(error.localizedDescription)")
            }
            defer { keys.wipe() }
            if let held = keyset.collections["agent"] {
                guard let key = try? CollectionKeys.unwrap(muk: keys.muk, keysetId: keyset.id, collection: .agent, wrappedKey: held.wrappedKey),
                    (try? CollectionKeys.writeVerifier(key)) == held.writeVerifier
                else { throw VaultError("The master password or Secret Key isn't right.", code: "INVALID_CREDENTIALS") }
                return (keyset.id, key)
            }
            let key = CollectionKeys.generate()
            do {
                try client.addAgentCollection(
                    token: token, keyset: keyset,
                    wrappedKey: try CollectionKeys.wrap(muk: keys.muk, keysetId: keyset.id, collection: .agent, collectionKey: key),
                    writeVerifier: try CollectionKeys.writeVerifier(key), authKey: keys.authKey)
                return (keyset.id, key)
            } catch let error as VaultError where attempt == 0 && ["COLLECTION_EXISTS", "KEYSET_VERSION_CONFLICT", "KEYSET_CHANGED"].contains(error.code ?? "") {
                continue
            }
        }
        throw VaultError("Your vault's keys kept changing while this Mac was linking. Try again.")
    }
}
