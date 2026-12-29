import CryptoKit
import Foundation
import LocalAuthentication
import RelockerCore
import Security

// Approving leases for the owner's Mac (docs/ssh-and-agent-credentials.md, "Approving from your
// iPhone"). The request and approval lines are next to this file, shared with the Mac service.
// This is the iPhone's side of them: what it signs, and what it remembers afterwards.

/// Whatever holds the iPhone's approval key. On an iPhone that is the Secure Enclave, which signs
/// only after Face ID. The checks use a key in memory.
public protocol ApprovalSigner: Sendable {
    /// The key's public half: an ML-DSA-87 public key, 2,592 bytes.
    var publicKey: Bytes { get }
    /// An ML-DSA-87 signature of `message`: 4,627 bytes.
    func sign(_ message: Bytes) async throws -> Bytes
}

/// A refusal from the approval flow, in words the screen shows as they are.
public struct LeaseApprovalError: Error, Equatable, LocalizedError {
    public let message: String

    public init(_ message: String) {
        self.message = message
    }

    public var errorDescription: String? { message }
}

/// The last lease approved on this iPhone. The app keeps it in the Keychain, on this iPhone only,
/// so it stays out of backups.
public struct ApprovedLease: Codable, Equatable, Sendable {
    /// The request's line, as it was signed.
    public var request: String
    /// The line of the key that signed it. A new key starts with nothing approved.
    public var key: String
    public var approved: Date

    public init(request: String, key: String, approved: Date) {
        self.request = request
        self.key = key
        // Whole seconds, so that a record reads back equal to what was written.
        self.approved = Date(timeIntervalSince1970: floor(approved.timeIntervalSince1970))
    }
}

/// A request read from a pasted line, with what it adds to the last lease approved here. Only
/// `LeaseApprover.read` makes one, so whatever is signed was parsed first and can be shown in full.
public struct LeaseReview: Equatable {
    public let request: LeaseRequest
    public let differences: LeaseDifferences

    /// How old the request looks by this iPhone's clock.
    public enum Age: Equatable {
        /// Made `seconds` ago, and the Mac should still have it open.
        case open(seconds: Int)
        /// Made longer ago than the Mac keeps a request open.
        case expired(seconds: Int)
        /// Dated later than this iPhone's clock: the Mac's clock or this one is wrong.
        case ahead(seconds: Int)
    }

    /// Two clocks are rarely the same to the second, so a request dated up to a minute from now
    /// counts as just made.
    public func age(at now: Date) -> Age {
        let seconds = Int(floor(now.timeIntervalSince1970)) - request.issued
        if seconds < -60 { return .ahead(seconds: -seconds) }
        let age = max(0, seconds)
        return age < LeaseRequest.lifetime ? .open(seconds: age) : .expired(seconds: age)
    }
}

/// The approval flow: read a pasted request, say what's new in it, and sign it. The key is
/// reachable only through here, and `approve` takes nothing but a request that `read` returned,
/// so the key never signs bytes that someone else chose.
public struct LeaseApprover: Sendable {
    private let signer: any ApprovalSigner
    /// The line that carries the key's public half to the Mac, for `relocker phone add`.
    public let keyLine: String
    /// What the owner compares with the Mac's prompt when enrolling.
    public let fingerprint: String

    /// Refuses a signer whose public half isn't an ML-DSA-87 key.
    public init(signer: any ApprovalSigner) throws {
        self.signer = signer
        do {
            keyLine = try PhoneApprovalKey.line(publicKey: signer.publicKey)
        } catch let error as LeaseFormatError {
            throw LeaseApprovalError(error.description)
        }
        fingerprint = PhoneApprovalKey.fingerprint(publicKey: signer.publicKey)
    }

    /// The request that new ones are compared against: the last one this key approved. One that an
    /// earlier key approved, or that no longer reads, counts as none. That marks everything in the
    /// next request as new, which is the careful way to be wrong.
    public func lastRequest(_ lease: ApprovedLease?) -> LeaseRequest? {
        guard let lease, lease.key == keyLine else { return nil }
        return try? LeaseRequest.parse(line: lease.request)
    }

    /// Reads a pasted line. Nothing is signed or remembered here.
    public func read(_ line: String, lastApproved: ApprovedLease?) throws -> LeaseReview {
        do {
            let request = try LeaseRequest.parse(line: line)
            return LeaseReview(request: request, differences: request.differences(from: lastRequest(lastApproved)))
        } catch let error as LeaseFormatError {
            // The same words, as an error whose `localizedDescription` the screens can show.
            throw LeaseApprovalError(error.description)
        }
    }

    /// Signs the request, then hands it to `record` to keep as the last one approved, then returns
    /// the approval. In that order: a signature that failed records nothing, and an approval that
    /// couldn't be recorded is never handed out, so the next request is always compared with
    /// every lease that left this iPhone approved.
    public func approve(
        _ review: LeaseReview, now: Date = Date(), record: @Sendable (ApprovedLease) async throws -> Void
    ) async throws -> LeaseApproval {
        let request = review.request
        let signature = try await signer.sign(LeaseApproval.message(for: request))
        // The Mac would refuse a signature that doesn't verify. Checking here means the owner
        // hears about it now, not after pasting it back, and the request isn't remembered as approved.
        guard let approval = try? LeaseApproval(nonce: request.nonce, signature: signature),
              approval.approves(request, phoneKey: signer.publicKey) else {
            throw LeaseApprovalError("The approval key didn't sign the request properly. Nothing was approved.")
        }
        try await record(ApprovedLease(request: request.line, key: keyLine, approved: now))
        return approval
    }
}

/// The approval key itself, as CryptoKit makes and uses it. It is here, not in the app, so that
/// the checks on the Mac make the same calls as the iPhone does: on the Mac's own Secure Enclave,
/// with a key that asks for nothing where an iPhone's asks for Face ID.
///
/// The Keychain has no item type for an ML-DSA key. So a key in the Secure Enclave is kept by
/// its handle: a blob that only this device's chip can use, and only as the key's access control
/// allows. The handle is not the key.
@available(iOS 26.0, macOS 26.0, *)
public enum ApprovalKeyOperations {
    /// Makes a key in the Secure Enclave. Making one asks for nothing, whatever using it will take.
    public static func makeEnclaveKey(access: SecAccessControl) throws -> (handle: Data, publicKey: Bytes) {
        let context = LAContext()
        context.interactionNotAllowed = true
        let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access, authenticationContext: context)
        return (key.dataRepresentation, Bytes(key.publicKey.rawRepresentation))
    }

    /// Signs with the key itself, so whatever its access control asks for (Face ID, on an iPhone)
    /// is asked now, in `context`'s words. It waits for that answer: call it off the main thread.
    /// The handle must name the key whose public half is `publicKey`: another one never signs in
    /// its place.
    public static func sign(_ message: Bytes, enclaveKey handle: Data, publicKey: Bytes, context: LAContext) throws -> Bytes {
        let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: handle, authenticationContext: context)
        guard Bytes(key.publicKey.rawRepresentation) == publicKey else { throw changed }
        return Bytes(try key.signature(for: Data(message)))
    }

    /// A key in memory, for the simulator (which has no Secure Enclave) and the checks. `seed` is
    /// the whole private key.
    public static func makeSoftwareKey() throws -> (seed: Data, publicKey: Bytes) {
        let key = try MLDSA87.PrivateKey()
        return (key.seedRepresentation, Bytes(key.publicKey.rawRepresentation))
    }

    public static func sign(_ message: Bytes, softwareKey seed: Data, publicKey: Bytes) throws -> Bytes {
        let key = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
        guard Bytes(key.publicKey.rawRepresentation) == publicKey else { throw changed }
        return Bytes(try key.signature(for: Data(message)))
    }

    private static let changed = LeaseApprovalError("This iPhone's approval key changed. Close this screen and open it again.")
}
