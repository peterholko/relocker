import Foundation
import RelockerCore
import RelockerLeases

/// This iPhone's two approval keys, as they are found: the one that signs, and the one that opens
/// requests carried by the owner's server.
public struct HeldApprovalKey {
    public let signer: any ApprovalSigner
    /// Nil for a key from before requests were carried, when the second key couldn't be added.
    /// It then approves by copy and paste only.
    public let sealing: Sealing?

    public struct Sealing {
        /// Both public halves, as the Mac enrolls them.
        public let offer: PhoneOffer
        /// The sealing key's private half.
        public let seed: Data

        public init(offer: PhoneOffer, seed: Data) {
            self.offer = offer
            self.seed = seed
        }
    }

    public init(signer: any ApprovalSigner, sealing: Sealing?) {
        self.signer = signer
        self.sealing = sealing
    }
}

/// Where the approval keys are kept: the app's own Keychain group (`ApprovalKeychain`), or memory
/// in the checks. None of it asks for Face ID. Only a signature does.
public protocol ApprovalKeyStore: ApprovalKeyPlace {
    /// Nil when there is no key this build can use.
    func load() throws -> HeldApprovalKey?
    /// `link` names the vault link the keys belong to.
    func create(link: String) throws -> HeldApprovalKey
    func lastApproved() throws -> ApprovedLease?
    func saveLastApproved(_ lease: ApprovedLease) throws
}
