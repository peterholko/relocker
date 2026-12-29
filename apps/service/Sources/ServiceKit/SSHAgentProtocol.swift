import Foundation

/// The SSH agent protocol (draft-ietf-sshm-ssh-agent and OpenSSH's PROTOCOL.agent), as far as
/// Relocker speaks it. A request that isn't one of these, or that doesn't parse exactly, is
/// answered with a failure and nothing else happens.
public enum SSHAgentMessage {
    public static let failure: UInt8 = 5
    public static let success: UInt8 = 6
    public static let requestIdentities: UInt8 = 11
    public static let identitiesAnswer: UInt8 = 12
    public static let signRequest: UInt8 = 13
    public static let signResponse: UInt8 = 14
    public static let extensionRequest: UInt8 = 27

    /// OpenSSH's own limit on one agent message.
    public static let maximumLength = 256 * 1024

    public static let sessionBindExtension = "session-bind@openssh.com"
}

/// What `ssh` tells the service about the connection a later signature is for (PROTOCOL.agent,
/// "session-bind@openssh.com"). The signature is the server's, over the session ID, made with
/// its host key.
public struct SessionBind: Equatable {
    public let hostKey: [UInt8]
    public let sessionID: [UInt8]
    public let signature: [UInt8]
    public let isForwarding: Bool

    public init(hostKey: [UInt8], sessionID: [UInt8], signature: [UInt8], isForwarding: Bool) {
        self.hostKey = hostKey
        self.sessionID = sessionID
        self.signature = signature
        self.isForwarding = isForwarding
    }
}

public enum SSHAgentRequest: Equatable {
    case requestIdentities
    case sign(keyBlob: [UInt8], data: [UInt8], flags: UInt32)
    case sessionBind(SessionBind)
    /// A message type or extension Relocker doesn't serve: adding or removing keys, locking, and so on.
    case refused(String)

    public static func parse(_ payload: [UInt8]) throws -> SSHAgentRequest {
        var reader = SSHReader(payload)
        let type = try reader.byte()
        switch type {
        case SSHAgentMessage.requestIdentities:
            try reader.finish()
            return .requestIdentities
        case SSHAgentMessage.signRequest:
            let keyBlob = try reader.string()
            let data = try reader.string()
            let flags = try reader.uint32()
            try reader.finish()
            return .sign(keyBlob: keyBlob, data: data, flags: flags)
        case SSHAgentMessage.extensionRequest:
            let name = try reader.text()
            guard name == SSHAgentMessage.sessionBindExtension else { return .refused("extension \(name)") }
            let hostKey = try reader.string()
            let sessionID = try reader.string()
            let signature = try reader.string()
            let isForwarding = try reader.bool()
            try reader.finish()
            return .sessionBind(SessionBind(hostKey: hostKey, sessionID: sessionID, signature: signature, isForwarding: isForwarding))
        default:
            return .refused("message type \(type)")
        }
    }
}

public enum SSHAgentResponse {
    public static let failure: [UInt8] = [SSHAgentMessage.failure]
    public static let success: [UInt8] = [SSHAgentMessage.success]

    public static func identities(_ keys: [(blob: [UInt8], comment: String)]) -> [UInt8] {
        var writer = SSHWriter()
        writer.byte(SSHAgentMessage.identitiesAnswer)
        writer.uint32(UInt32(keys.count))
        for key in keys {
            writer.string(key.blob)
            writer.string(key.comment)
        }
        return writer.bytes
    }

    public static func signature(_ blob: [UInt8]) -> [UInt8] {
        var writer = SSHWriter()
        writer.byte(SSHAgentMessage.signResponse)
        writer.string(blob)
        return writer.bytes
    }
}

/// A sign-in request, as `ssh` asks the service to sign it (RFC 4252, section 7, and OpenSSH's
/// host-bound variant).
public struct UserAuthRequest: Equatable {
    public static let hostBoundMethod = "publickey-hostbound-v00@openssh.com"

    public let sessionID: [UInt8]
    public let user: String
    public let service: String
    public let method: String
    public let algorithm: String
    public let keyBlob: [UInt8]
    /// The server's host key, present only with the host-bound method.
    public let hostKey: [UInt8]?
}

/// What a sign request asks the key to sign. Only these two shapes exist for Relocker; any other
/// bytes are refused, so a key can't be made to sign something nobody can name.
public enum SignPayload: Equatable {
    /// A file or git signature (OpenSSH's PROTOCOL.sshsig).
    case sshsig(namespace: String, hashAlgorithm: String, hash: [UInt8])
    case userAuth(UserAuthRequest)

    private static let magic = Array("SSHSIG".utf8)
    private static let userAuthMessage: UInt8 = 50

    public static func classify(_ data: [UInt8]) throws -> SignPayload {
        // The two can't be confused: a sign-in request starts with a length, and "SSHS" read as a
        // length is over a gigabyte, far past the message limit.
        if data.starts(with: magic) {
            var reader = SSHReader(Array(data.dropFirst(magic.count)))
            let namespace = try reader.text()
            let reserved = try reader.string()
            let hashAlgorithm = try reader.text()
            let hash = try reader.string()
            try reader.finish()
            guard !namespace.isEmpty else { throw SSHWireError("A signature needs a namespace.") }
            guard reserved.isEmpty else { throw SSHWireError("The reserved field must be empty.") }
            switch (hashAlgorithm, hash.count) {
            case ("sha256", 32), ("sha512", 64): break
            default: throw SSHWireError("The hash must be SHA-256 or SHA-512, at its full length.")
            }
            return .sshsig(namespace: namespace, hashAlgorithm: hashAlgorithm, hash: hash)
        }

        var reader = SSHReader(data)
        let sessionID = try reader.string()
        guard (20...64).contains(sessionID.count) else { throw SSHWireError("The session ID has an unexpected length.") }
        guard try reader.byte() == userAuthMessage else { throw SSHWireError("Not a sign-in request or a signature.") }
        let user = try reader.text()
        let service = try reader.text()
        let method = try reader.text()
        guard try reader.bool() else { throw SSHWireError("A sign-in request to sign must carry a signature.") }
        let algorithm = try reader.text()
        let keyBlob = try reader.string()
        guard service == "ssh-connection" else { throw SSHWireError("The sign-in is for an unexpected service.") }
        var hostKey: [UInt8]?
        switch method {
        case "publickey": break
        case UserAuthRequest.hostBoundMethod: hostKey = try reader.string()
        default: throw SSHWireError("Only public-key sign-ins are signed.")
        }
        try reader.finish()
        return .userAuth(UserAuthRequest(sessionID: sessionID, user: user, service: service, method: method, algorithm: algorithm, keyBlob: keyBlob, hostKey: hostKey))
    }
}
