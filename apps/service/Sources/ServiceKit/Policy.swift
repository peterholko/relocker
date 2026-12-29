import Foundation

/// A server binding the service has checked: the server's own signature over the session ID
/// verified against the host key it claims.
public struct VerifiedBind: Equatable {
    public let hostKey: [UInt8]
    public let sessionID: [UInt8]
    public let isForwarding: Bool
}

/// What one connection to the signing socket has told the service so far.
public struct ConnectionState {
    /// OpenSSH's own agent keeps at most this many per connection.
    public static let maximumBinds = 16

    public private(set) var binds: [VerifiedBind] = []

    public init() {}

    /// Whether this connection reaches the service through another server. When `ssh -A` passes an
    /// SSH agent on, it first binds the connection to the server it passes through, marked as
    /// forwarding; the far side's own sign-ins follow on the same connection.
    public var isForwarded: Bool { binds.contains { $0.isForwarding } }

    /// Records a `session-bind` message if the server's signature verifies. A binding that
    /// doesn't verify, repeats a session, or is one too many is refused and changes nothing.
    public mutating func bind(_ bind: SessionBind) -> Bool {
        guard binds.count < Self.maximumBinds, (20...64).contains(bind.sessionID.count) else { return false }
        guard !binds.contains(where: { $0.sessionID == bind.sessionID }) else { return false }
        guard HostKey.verify(keyBlob: bind.hostKey, signature: bind.signature, data: bind.sessionID) else { return false }
        binds.append(VerifiedBind(hostKey: bind.hostKey, sessionID: bind.sessionID, isForwarding: bind.isForwarding))
        return true
    }
}

/// The lease as the request rules see it: what it covers. Its timing is the lease book's job.
public struct LeaseCover: Equatable {
    public let repositories: [String]
    public let hosts: [LeaseHost]

    public init(repositories: [String], hosts: [LeaseHost]) {
        self.repositories = repositories
        self.hosts = hosts
    }
}

/// Why something was refused, in a word scripts and agents can rely on. The commands print it as
/// "relocker: <reason>: …" and exit with 77. The words never change; new ones may be added.
public enum RefusalReason: String, Equatable, Sendable {
    /// The service is locked: nothing is served until it is unlocked at the Mac.
    case locked
    /// No lease is running.
    case leaseRequired = "lease_required"
    /// A lease is running, but it doesn't name this repository, server, account or key.
    case scopeDenied = "scope_denied"
}

public struct SignRefusal: Error, Equatable, CustomStringConvertible {
    public let description: String
    public let reason: RefusalReason?
    public init(_ description: String, reason: RefusalReason? = nil) {
        self.description = description
        self.reason = reason
    }

    static let noLease = SignRefusal("Relocker: no active agent lease. Run `relocker lease renew`, or `relocker lease start` on the Mac.", reason: .leaseRequired)
    static let locked = SignRefusal("Relocker is locked. Unlock it at the Mac, then start a lease.", reason: .locked)
}

/// A request the rules allow, and what it is, in words fit for a prompt and a log.
public struct SignGrant: Equatable {
    public enum Action: Equatable {
        /// A sign-in. `host` is nil when the client didn't say which server (an unbound sign-in).
        case login(user: String, hostFingerprint: String?, hostName: String?, forwarded: Bool)
        case commit
    }

    public let key: KeyRecord
    /// Whether the key's own access control will raise a system prompt. True for personal keys.
    public let needsPresence: Bool
    public let action: Action

    public init(key: KeyRecord, needsPresence: Bool, action: Action) {
        self.key = key
        self.needsPresence = needsPresence
        self.action = action
    }

    /// Sanitizes and bounds an untrusted SSH username before placing it in a prompt sentence.
    private static func safeUser(_ user: String) -> String {
        let cleaned = String(user.unicodeScalars.filter { $0.value >= 0x21 && $0.value <= 0x7e })
        if cleaned.isEmpty { return "(unnamed)" }
        return cleaned.count > 32 ? String(cleaned.prefix(32)) + "…" : cleaned
    }

    /// One line for the system prompt and the log. Names come only from the key's pinned servers.
    public var summary: String {
        switch action {
        case .commit:
            return "sign a commit with \(key.name)"
        case let .login(user, fingerprint, name, forwarded):
            let server: String
            switch (name, fingerprint) {
            case let (name?, _): server = name
            case let (nil, fingerprint?): server = "an unnamed server (\(fingerprint))"
            case (nil, nil): server = "an unknown server"
            }
            return "sign in to \(server) as \(Self.safeUser(user)) with \(key.name)" + (forwarded ? ", passed on by another server" : "")
        }
    }
}

/// The rules for the signing socket. Everything not allowed here is refused, and nothing here
/// depends on who is asking: a caller's identity is logged and shown, never used to decide.
public enum Policy {
    /// The keys a caller may see. Agent keys appear only while a lease would let them sign.
    public static func visibleKeys(_ keys: [KeyRecord], lease: LeaseCover?) -> [KeyRecord] {
        keys.filter { key in
            switch key.kind {
            case .personal: return true
            case .agentSigning: return lease.map { !$0.repositories.isEmpty } ?? false
            case .agentSSH: return lease.map { cover in LeaseHost.offered(by: key).contains { cover.hosts.contains($0) } } ?? false
            }
        }
    }

    public static func decide(
        keyBlob: [UInt8], data: [UInt8], flags: UInt32, keys: [KeyRecord], connection: ConnectionState, lease: LeaseCover?
    ) -> Result<SignGrant, SignRefusal> {
        guard let key = keys.first(where: { $0.publicBlob == keyBlob }) else { return .failure(SignRefusal("Relocker doesn't hold that key.")) }
        // The flags choose an RSA hash. Relocker's keys are P-384, so any flag is a mistake or a probe.
        guard flags == 0 else { return .failure(SignRefusal("Signature flags aren't accepted for this key.")) }
        // A request that comes through another server is that server using the key. Agent keys
        // never allow it, for sign-ins or for signatures; a personal key only if it says so.
        if connection.isForwarded, !(key.kind == .personal && key.allowForwarding) {
            return .failure(SignRefusal("The request was passed on by another server, which \(key.name) doesn't allow."))
        }
        let payload: SignPayload
        do {
            payload = try SignPayload.classify(data)
        } catch {
            return .failure(SignRefusal("The data to sign is neither a sign-in nor a git signature: \(error)"))
        }

        switch payload {
        case let .sshsig(namespace, _, _):
            guard namespace == "git" else { return .failure(SignRefusal("Only git signatures are made, not \"\(namespace)\" ones.")) }
            guard key.purposes.contains(.gitSigning) else { return .failure(SignRefusal("\(key.name) doesn't sign commits.")) }
            switch key.kind {
            case .personal:
                return .success(SignGrant(key: key, needsPresence: true, action: .commit))
            case .agentSigning:
                guard let lease, !lease.repositories.isEmpty else { return .failure(.noLease) }
                return .success(SignGrant(key: key, needsPresence: false, action: .commit))
            case .agentSSH:
                return .failure(SignRefusal("\(key.name) doesn't sign commits."))
            }

        case let .userAuth(request):
            guard request.keyBlob == keyBlob, request.algorithm == SSHPublicKey.p384Type else {
                return .failure(SignRefusal("The sign-in names a different key than the one asked to sign it."))
            }
            guard key.purposes.contains(.login), key.kind != .agentSigning else { return .failure(SignRefusal("\(key.name) doesn't sign in to servers.")) }

            guard let bind = connection.binds.first(where: { $0.sessionID == request.sessionID }) else {
                // No verified server for this session: the client didn't say, or lied.
                guard key.kind == .personal, key.allowUnbound else {
                    return .failure(SignRefusal("The sign-in doesn't say which server it is for, so it is refused."))
                }
                return .success(SignGrant(key: key, needsPresence: true, action: .login(user: request.user, hostFingerprint: nil, hostName: nil, forwarded: false)))
            }
            if let named = request.hostKey, named != bind.hostKey {
                return .failure(SignRefusal("The sign-in names a different server than the connection it came from."))
            }
            // A binding marked as forwarding names a server passed through, not one being signed in to.
            if bind.isForwarding {
                return .failure(SignRefusal("The sign-in is bound to a server it only passes through."))
            }
            let fingerprint = HostKey.fingerprint(bind.hostKey)
            let pinned = key.hosts.first { $0.fingerprint == fingerprint }
            let action = SignGrant.Action.login(user: request.user, hostFingerprint: fingerprint, hostName: pinned?.name, forwarded: connection.isForwarded)
            switch key.kind {
            case .personal:
                return .success(SignGrant(key: key, needsPresence: true, action: action))
            case .agentSSH:
                guard let lease else { return .failure(.noLease) }
                // Require publickey-hostbound-v00@openssh.com so a compromised leased host cannot
                // act as a session-bind signing oracle for another unleased server sharing this key.
                guard let named = request.hostKey, named == bind.hostKey else {
                    return .failure(SignRefusal("An agent SSH sign-in must bind the server's host key."))
                }
                // The server must be one the key knows, as the account it was added with, and the
                // lease must name that server, that account and this key.
                guard let pinned, let account = pinned.user else {
                    return .failure(SignRefusal("Relocker: that server isn't in the current lease. Ask for it with `relocker lease renew --hosts`.", reason: .scopeDenied))
                }
                guard request.user == account else {
                    return .failure(SignRefusal("Relocker: \(key.name) signs in to \(pinned.name) only as \(account).", reason: .scopeDenied))
                }
                let keyID = HostKey.fingerprint(key.publicBlob)
                guard lease.hosts.contains(where: { $0.fingerprint == fingerprint && $0.user == account && $0.key == keyID }) else {
                    return .failure(SignRefusal("Relocker: that server isn't in the current lease. Ask for it with `relocker lease renew --hosts`.", reason: .scopeDenied))
                }
                return .success(SignGrant(key: key, needsPresence: false, action: action))
            case .agentSigning:
                return .failure(SignRefusal("\(key.name) doesn't sign in to servers."))
            }
        }
    }
}
