import Foundation
import RelockerLeases

/// A server a key may sign in to: the name the owner gave it, the host key that is the server,
/// and the account on it.
public struct PinnedHost: Equatable, Hashable, Codable {
    public let name: String
    public let fingerprint: String
    /// The account the key signs in as. An agent SSH key signs in as this account and no other.
    /// Nil for a personal key's server, where it only names the server in the prompt, and for an
    /// agent SSH key's server recorded before Relocker kept the account: such a server can't be
    /// in a lease until it is added again.
    public let user: String?

    public init(name: String, fingerprint: String, user: String? = nil) {
        self.name = name
        self.fingerprint = fingerprint
        self.user = user
    }
}

/// One way in to a server, as a lease names it: the server by its host key, the account on it,
/// and the agent SSH key that signs. A sign-in must match all three; the name is only shown.
/// `deploy@vps` never lets an agent in as `admin@vps`, even when both accounts take the same key.
public struct LeaseHost: Equatable, Hashable, Codable {
    public let name: String
    /// The server's host key, as OpenSSH prints its fingerprint.
    public let fingerprint: String
    public let user: String
    /// The agent SSH key's fingerprint.
    public let key: String

    public init(name: String, fingerprint: String, user: String, key: String) {
        self.name = name
        self.fingerprint = fingerprint
        self.user = user
        self.key = key
    }

    /// What the iPhone is asked to approve for this way in.
    var requestHost: LeaseRequest.Host { LeaseRequest.Host(name: name, fingerprint: fingerprint, user: user, key: key) }

    init(_ host: LeaseRequest.Host) {
        self.init(name: host.name, fingerprint: host.fingerprint, user: host.user, key: host.key)
    }

    /// The order leases and requests list them in: server, account, key, by bytes.
    static func before(_ left: LeaseHost, _ right: LeaseHost) -> Bool {
        for (a, b) in zip([left.fingerprint, left.user, left.key], [right.fingerprint, right.user, right.key]) where a != b {
            return Array(a.utf8).lexicographicallyPrecedes(Array(b.utf8))
        }
        return false
    }

    /// The ways in an agent SSH key offers: one for each server it knows with an account.
    /// Servers recorded without one are left out, so they can't be leased.
    public static func offered(by key: KeyRecord) -> [LeaseHost] {
        guard key.kind == .agentSSH else { return [] }
        let id = HostKey.fingerprint(key.publicBlob)
        return key.hosts.compactMap { host in host.user.map { LeaseHost(name: host.name, fingerprint: host.fingerprint, user: $0, key: id) } }
    }
}

public enum KeyKind: String, Codable {
    /// The owner's own key. Every use raises a system prompt, and it is never part of a lease.
    case personal
    /// Signs commits for AI agents, during a lease. It signs nothing else.
    case agentSigning
    /// Signs AI agents in to the owner's servers, during a lease that names the server.
    case agentSSH
}

public enum KeyPurpose: String, Codable {
    case login
    case gitSigning = "git_signing"
}

public struct KeyRecordError: Error, Equatable, CustomStringConvertible {
    public let description: String
}

/// What the service knows about one key. The private half is elsewhere: in the Secure Enclave,
/// reached through the keychain (Full mode) or a handle (Limited mode).
public struct KeyRecord: Equatable, Codable {
    public let id: String
    public let name: String
    public let kind: KeyKind
    public let purposes: Set<KeyPurpose>
    /// The public key as SSH writes it.
    public let publicBlob: [UInt8]
    /// The servers this key knows by host key. For an agent SSH key these are the only servers
    /// it can ever sign in to; for a personal key they only supply names for the prompt.
    public let hosts: [PinnedHost]
    /// Whether a sign-in passed on by another server (agent forwarding) is signed. Personal keys only.
    public let allowForwarding: Bool
    /// Whether a sign-in from a client that doesn't say which server it is for is signed. Personal keys only.
    public let allowUnbound: Bool

    public init(
        id: String, name: String, kind: KeyKind, purposes: Set<KeyPurpose>, publicBlob: [UInt8], hosts: [PinnedHost] = [],
        allowForwarding: Bool = false, allowUnbound: Bool = false
    ) throws {
        self.id = id
        self.name = name
        self.kind = kind
        self.purposes = purposes
        self.publicBlob = publicBlob
        self.hosts = hosts
        self.allowForwarding = allowForwarding
        self.allowUnbound = allowUnbound
        try validate()
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(String.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        kind = try values.decode(KeyKind.self, forKey: .kind)
        purposes = try values.decode(Set<KeyPurpose>.self, forKey: .purposes)
        publicBlob = try values.decode([UInt8].self, forKey: .publicBlob)
        hosts = try values.decode([PinnedHost].self, forKey: .hosts)
        allowForwarding = try values.decode(Bool.self, forKey: .allowForwarding)
        allowUnbound = try values.decode(Bool.self, forKey: .allowUnbound)
        // A record read back from disk is held to the same rules as a new one.
        try validate()
    }

    /// The rules each kind of key lives by. They are checked when a record is made and again when
    /// it is read back, so a saved record can't give an agent key more than its kind allows.
    private func validate() throws {
        guard !purposes.isEmpty else { throw KeyRecordError(description: "A key needs a purpose.") }
        switch kind {
        case .personal:
            break
        case .agentSigning:
            guard purposes == [.gitSigning], hosts.isEmpty, !allowForwarding, !allowUnbound else {
                throw KeyRecordError(description: "The agent signing key signs commits and nothing else.")
            }
        case .agentSSH:
            guard purposes == [.login], !allowForwarding, !allowUnbound else {
                throw KeyRecordError(description: "The agent SSH key signs in to its own servers and nothing else.")
            }
        }
        guard Set(hosts.map(\.fingerprint)).count == hosts.count else { throw KeyRecordError(description: "A server is listed twice.") }
        guard hosts.allSatisfy({ $0.user.map(SSHSettings.isSimpleName) ?? true }) else {
            throw KeyRecordError(description: "A server's account name isn't one ssh would send.")
        }
    }
}
