import AuthenticationServices
import Foundation
import RelockerApple
import RelockerCore

/// `relocker-checks live`: the Swift client against a real Worker over HTTP.
/// apps/web/test/apple.interop.test.ts runs it with a vault the TypeScript
/// web client set up, and checks what this creates and changes from the web side.
public enum LiveCheck {
    public struct Output: Codable {
        public var logins: [String]
        public var passkeys: [String]
        /// One passkey of each key type, each with an assertion for the web side to verify.
        public var created: [Created]
        /// The login saved from an offer iOS might make, and the web's own login given a new password.
        public var savedLogin: String
        public var updatedLogin: String
    }

    public struct Created: Codable {
        public var algorithm: String
        public var id: String
        public var credentialId: String
        public var clientDataHash: String
        public var authenticatorData: String
        public var signature: String
    }

    public static func run(environment: [String: String]) async throws -> Output {
        guard let origin = environment["RELOCKER_LIVE_URL"].flatMap(URL.init(string:)),
              let token = environment["RELOCKER_LIVE_TOKEN"],
              let password = environment["RELOCKER_LIVE_PASSWORD"],
              let secretKeyText = environment["RELOCKER_LIVE_SECRET_KEY"] else {
            throw CheckFailure(description: "Set RELOCKER_LIVE_URL, RELOCKER_LIVE_TOKEN, RELOCKER_LIVE_PASSWORD and RELOCKER_LIVE_SECRET_KEY.")
        }
        let api = RelockerAPI(origin: origin, token: token)
        // The call the app and AutoFill make on unlocking, to learn of a revocation.
        guard try await api.session().authenticated else {
            throw CheckFailure(description: "the Worker didn't recognize the device token")
        }
        let secretKey = try PrintableKeyFormat.secretKey.parse(secretKeyText)
        let (keys, unlocked) = try await VaultEngine.firstUnlock(service: api, masterPassword: password, secretKey: secretKey)
        var state = try await VaultEngine.sync(service: api, state: unlocked, keys: keys)
        var made: [(id: String, passkey: Passkeys.NewPasskey)] = []
        for algorithm in PasskeyAlgorithm.allCases {
            let passkey = try PasskeyChecks.passkey(algorithm, userHandle: Encoding.randomBytes(16), title: "\(algorithm.rawValue) on example.com")
            let (created, id) = try await VaultEngine.create(service: api, state: state, keys: keys, payload: passkey.payload)
            state = try await VaultEngine.sync(service: api, state: created, keys: keys)
            try await api.audit(event: "passkey.used", itemId: id)
            made.append((id, passkey))
        }
        // Passwords saved as AutoFill saves them: a new login, then the web's login changed.
        func offer(_ site: String, user: String) throws -> PasswordOffer {
            let configuration = RelockerConfiguration(origin: origin, client: "ios", keychainGroup: nil, appGroup: nil)
            let service = ASCredentialServiceIdentifier(identifier: site, type: .URL)
            guard let made = PasswordOffer(service: service, username: user, password: "saved on the iPhone", configuration: configuration, appBundle: nil) else {
                throw CheckFailure(description: "no offer for \(site)")
            }
            return made
        }
        let new = try offer("https://shop.example.net/join", user: "me@example.net")
        let (withNew, savedLogin) = try await VaultEngine.create(service: api, state: state, keys: keys, payload: new.payload(username: new.username))
        let changed = try offer("https://login.example.com/", user: "owner@example.com")
        guard let web = changed.suggested(in: VaultEngine.contents(state: withNew, keys: keys)) else {
            throw CheckFailure(description: "the web's login wasn't suggested for its new password")
        }
        state = try await VaultEngine.update(service: api, state: withNew, keys: keys, id: web.id) { changed.updating($0, username: changed.username) }
        // From the copy before that, the real server must refuse it.
        do {
            _ = try await VaultEngine.update(service: api, state: withNew, keys: keys, id: web.id) { $0.setting("password", "from an old copy") }
            throw CheckFailure(description: "an update from an old copy was accepted")
        } catch let APIError.server(status, code, _) {
            guard status == 409, code == "VERSION_CONFLICT" else { throw CheckFailure(description: "refused with \(status) \(code)") }
        }
        state = try await VaultEngine.sync(service: api, state: state, keys: keys)
        let contents = VaultEngine.contents(state: state, keys: keys)
        guard contents.unreadable.isEmpty, state.warnings.isEmpty else {
            throw CheckFailure(description: "unreadable \(contents.unreadable), warnings \(state.warnings)")
        }
        // Sign as AutoFill does, from the copy that came back through sync and decryption.
        let created = try made.map { entry in
            guard let stored = contents.passkeys.first(where: { $0.id == entry.id }) else {
                throw CheckFailure(description: "the passkey \(entry.id) didn't come back from the vault")
            }
            let clientDataHash = Encoding.randomBytes(32)
            let assertion = try Passkeys.assert(stored, clientDataHash: clientDataHash)
            return Created(
                algorithm: stored.algorithm.rawValue,
                id: entry.id,
                credentialId: Encoding.base64URL(entry.passkey.credentialId),
                clientDataHash: Encoding.base64URL(clientDataHash),
                authenticatorData: Encoding.base64URL(assertion.authenticatorData),
                signature: Encoding.base64URL(assertion.signature)
            )
        }
        return Output(logins: contents.logins.map(\.title), passkeys: contents.passkeys.map(\.title), created: created, savedLogin: savedLogin, updatedLogin: web.id)
    }
}
