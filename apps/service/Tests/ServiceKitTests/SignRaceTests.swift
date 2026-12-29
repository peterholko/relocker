import Foundation
import RelockerCore
import RelockerLeases
import Testing
@testable import ServiceKit

private final class LockDuringSign: KeySigner {
    let key: TestKey
    var beforeReturn: (() -> Void)?

    init(key: TestKey) { self.key = key }

    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] {
        beforeReturn?()
        return self.key.sign(Data(data))
    }
}

private struct UnusedApprover: MacApprover {
    func approve(_ bytes: Data, with approver: ServiceKit.LeaseApprover, reason: String) throws -> [UInt8] {
        throw LeaseError("Approval isn't used by this test.")
    }
}

struct SignRaceTests {
    @Test func lockWhileSigningDoesNotReturnSignature() throws {
        let key = TestKey()
        let signer = LockDuringSign(key: key)
        let record = try KeyRecord(
            id: "personal", name: "personal", kind: .personal, purposes: [.gitSigning], publicBlob: key.blob
        )
        let core = ServiceCore(
            macName: "Mac", keys: [record], repositories: [], approvalKeys: nil, phone: nil,
            signer: signer, approver: UnusedApprover()
        )
        core.unlock()
        signer.beforeReturn = { core.lock(because: .locked) }

        let signed = core.sign(
            keyBlob: key.blob, data: signatureData(), flags: 0,
            connection: ConnectionState(), caller: "a test"
        )
        #expect(signed == .failure(SignRefusal("Relocker locked or its permissions changed while signing. Try again.")))
    }
}
