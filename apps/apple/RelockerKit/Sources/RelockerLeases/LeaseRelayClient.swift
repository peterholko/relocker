import Foundation
import RelockerCore

/// Why the owner's server didn't do what the iPhone asked of it, in the app's own words.
public enum LeaseRelayFailure: Error, Equatable, LocalizedError {
    case offline
    /// The server is older than this, or its Mac service is turned off.
    case notCarried
    /// The iPhone's link to the vault was removed or ran out.
    case linkEnded
    /// The request ran out, was withdrawn, or was replaced.
    case gone
    /// Something else holding this iPhone's link answered first.
    case answeredAlready
    case refused(String)

    public var errorDescription: String? {
        switch self {
        case .offline: return "Your server can't be reached."
        case .notCarried: return "Your server doesn't carry lease requests. It may need an update, or MAC_SERVICE turned on. Copy and paste works without it."
        case .linkEnded: return "This iPhone's link to your vault ended. Link it again in Relocker."
        case .gone: return "That request ran out or was replaced."
        case .answeredAlready: return "That request already has another answer, so this one wasn't sent."
        case let .refused(why): return why
        }
    }

    init(_ error: Error) {
        guard let error = error as? APIError else {
            // An answer that doesn't read: not a server that knows these routes.
            self = error is DecodingError ? .notCarried : .refused(error.localizedDescription)
            return
        }
        switch error {
        case .offline: self = .offline
        case let .server(status, code, _):
            switch code {
            case "REQUEST_GONE": self = .gone
            case "ALREADY_ANSWERED": self = .answeredAlready
            case _ where status == 401: self = .linkEnded
            case _ where status == 404: self = .notCarried
            default: self = .refused(error.localizedDescription)
            }
        }
    }
}

/// The iPhone's side of the letterbox on the owner's server (apps/worker/src/routes/lease-relay.ts).
/// Nothing it says is trusted: it may hide or lose a request, or make one up, and the owner's
/// signature over what was read is still what decides.
public struct LeaseRelayClient: Sendable {
    /// One call as this iPhone, under the named link to the vault (`RelockerDevice.call`). The app
    /// passes it in: nothing here knows about the vault.
    public typealias Call = @Sendable (_ method: String, _ path: String, _ json: Data?, _ link: String) async throws -> Data

    /// What the Mac told the server about how a request ended.
    public enum Result: String, Sendable { case started, refused, expired }

    public enum State: Equatable, Sendable {
        case waiting(sealed: Bytes)
        case answered
        case ended(Result)
    }

    /// The one request the server holds for this iPhone.
    public struct Held: Equatable, Sendable {
        public let id: String
        public let state: State
        /// Seconds until the server drops it. Never more than a request lasts, whatever it says.
        public let expiresIn: Int
    }

    private let call: Call

    public init(call: @escaping Call) {
        self.call = call
    }

    /// Leaves this iPhone's public keys for the Mac to fetch, and returns how long they wait there.
    public func offer(_ offer: PhoneOffer, link: String) async throws -> Int {
        struct Answer: Decodable { var expiresIn: Int }
        let answer: Answer = try await send("PUT", "phone-key", ["keys": Encoding.base64URL(offer.bytes)], link: link)
        return Self.bounded(answer.expiresIn)
    }

    public func held(link: String) async throws -> Held? {
        struct Answer: Decodable {
            struct Request: Decodable {
                var id: String
                var state: String
                var expiresIn: Int
                var sealed: String?
            }

            var request: Request?
        }
        let answer: Answer = try await send("GET", "request", nil, link: link)
        guard let request = answer.request else { return nil }
        // The ID goes into an address later on.
        guard request.id.range(of: #"\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z"#, options: .regularExpression) != nil else { throw LeaseRelayFailure.notCarried }
        let state: State
        switch request.state {
        case "waiting":
            guard let sealed = request.sealed.flatMap({ try? Encoding.fromBase64URL($0) }) else { throw LeaseRelayFailure.notCarried }
            state = .waiting(sealed: sealed)
        case "answered": state = .answered
        default:
            guard let result = Result(rawValue: request.state) else { throw LeaseRelayFailure.notCarried }
            state = .ended(result)
        }
        return Held(id: request.id, state: state, expiresIn: Self.bounded(request.expiresIn))
    }

    /// Sends the sealed answer. The server takes one, and the same one again.
    public func answer(_ sealed: Bytes, to id: String, link: String) async throws {
        struct Answer: Decodable { var ok: Bool }
        let _: Answer = try await send("PUT", "request/\(id)/answer", ["answer": Encoding.base64URL(sealed)], link: link)
    }

    private func send<T: Decodable>(_ method: String, _ path: String, _ body: [String: String]?, link: String) async throws -> T {
        do {
            let json = try body.map { try JSONEncoder().encode($0) }
            return try JSONDecoder().decode(T.self, from: try await call(method, "/api/lease-relay/\(path)", json, link))
        } catch {
            throw LeaseRelayFailure(error)
        }
    }

    private static func bounded(_ seconds: Int) -> Int { min(max(seconds, 0), LeaseRequest.lifetime) }
}
