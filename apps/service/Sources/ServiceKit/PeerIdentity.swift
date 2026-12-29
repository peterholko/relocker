import Darwin
import Foundation
import Security

/// Who a running program is, according to its code signature.
public struct CodeIdentity: Equatable {
    public let pid: pid_t
    public let identifier: String?
    public let teamID: String?
    /// The hash of the code directory: two programs share it only if they are the same build.
    public let cdHash: Data?
    public let isAdHoc: Bool
    public let hasHardenedRuntime: Bool
    public let path: String?
    public let entitlements: [String: Any]

    public static func == (left: CodeIdentity, right: CodeIdentity) -> Bool {
        left.pid == right.pid && left.identifier == right.identifier && left.teamID == right.teamID && left.cdHash == right.cdHash
    }

    public var summary: String {
        let signer = teamID.map { "team \($0)" } ?? (isAdHoc ? "ad hoc" : "unsigned")
        return "\(identifier ?? "?") (\(signer), pid \(pid))"
    }
}

public struct PeerIdentityError: Error, CustomStringConvertible {
    public let description: String
}

public enum PeerIdentity {
    // From <Security/CSCommon.h>: the bits of a code signature's flags.
    private static let adHocFlag: UInt32 = 0x0002
    private static let runtimeFlag: UInt32 = 0x1_0000

    /// The audit token of whoever is on the other end of a connected Unix socket. Unlike a PID, it
    /// can't be reused by another process between the check and the use.
    public static func auditToken(ofPeer fd: Int32) throws -> audit_token_t {
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0,
            Int(size) == MemoryLayout<audit_token_t>.size else {
            throw PeerIdentityError(description: "The peer's audit token couldn't be read: \(String(cString: strerror(errno)))")
        }
        return token
    }

    private static func code(for token: audit_token_t) throws -> SecCode {
        var token = token
        let attributes = [kSecGuestAttributeAudit: Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)] as CFDictionary
        var code: SecCode?
        let status = SecCodeCopyGuestWithAttributes(nil, attributes, SecCSFlags(), &code)
        guard status == errSecSuccess, let code else {
            throw PeerIdentityError(description: "No running code matches the audit token (status \(status)).")
        }
        return code
    }

    private static func identity(of code: SecCode, pid: pid_t) throws -> CodeIdentity {
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess, let staticCode else {
            throw PeerIdentityError(description: "The program's file couldn't be found.")
        }
        var information: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation)
        guard SecCodeCopySigningInformation(staticCode, flags, &information) == errSecSuccess, let info = information as? [String: Any] else {
            throw PeerIdentityError(description: "The program's signature couldn't be read.")
        }
        let signatureFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        return CodeIdentity(
            pid: pid,
            identifier: info[kSecCodeInfoIdentifier as String] as? String,
            teamID: info[kSecCodeInfoTeamIdentifier as String] as? String,
            cdHash: info[kSecCodeInfoUnique as String] as? Data,
            isAdHoc: signatureFlags & adHocFlag != 0,
            hasHardenedRuntime: signatureFlags & runtimeFlag != 0,
            path: (info[kSecCodeInfoMainExecutable as String] as? URL)?.path,
            entitlements: info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
        )
    }

    public static func identity(for token: audit_token_t) throws -> CodeIdentity {
        // The fifth word of an audit token is the process ID.
        try identity(of: code(for: token), pid: pid_t(bitPattern: token.val.5))
    }

    public static func own() throws -> CodeIdentity {
        var code: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &code) == errSecSuccess, let code else {
            throw PeerIdentityError(description: "This program's own signature couldn't be read.")
        }
        return try identity(of: code, pid: getpid())
    }

    /// Whether the running program behind the token is validly signed and meets a code
    /// requirement, such as `anchor apple generic and certificate leaf[subject.OU] = "TEAMID"`.
    /// macOS checks the running code, not just the file it came from.
    public static func satisfies(_ token: audit_token_t, requirement text: String) -> Bool {
        validity(token, requirement: text) == errSecSuccess
    }

    /// The same check, returning macOS's status so a refusal can be explained.
    public static func validity(_ token: audit_token_t, requirement text: String) -> OSStatus {
        var requirement: SecRequirement?
        let parsed = SecRequirementCreateWithString(text as CFString, SecCSFlags(), &requirement)
        guard parsed == errSecSuccess, let requirement else { return parsed == errSecSuccess ? errSecParam : parsed }
        // A caller that has already exited matches no running code: that is a refusal too.
        guard let code = try? code(for: token) else { return errSecCSNoSuchCode }
        return SecCodeCheckValidity(code, SecCSFlags(), requirement)
    }
}
