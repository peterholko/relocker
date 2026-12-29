import CryptoKit
import Foundation
import Security
@testable import ServiceKit

/// A software P-384 key standing in for a Secure Enclave key.
struct TestKey {
    let key = P384.Signing.PrivateKey()
    var point: [UInt8] { Array(key.publicKey.x963Representation) }
    var blob: [UInt8] { try! SSHPublicKey.p384Blob(x963: point) }
    func sign(_ message: Data) -> [UInt8] { Array(try! key.signature(for: message).rawRepresentation) }
}

/// A software ML-DSA-87 key standing in for an approval key: one of the Mac's two, or the iPhone's.
struct TestApprovalKey {
    let key = try! MLDSA87.PrivateKey()
    var publicKey: [UInt8] { Array(key.publicKey.rawRepresentation) }
    func sign(_ message: Data) -> [UInt8] { Array(try! key.signature(for: message)) }
}

/// A server with a P-384 host key.
struct TestServer {
    let key = P384.Signing.PrivateKey()
    let name: String

    var blob: [UInt8] { try! SSHPublicKey.p384Blob(x963: Array(key.publicKey.x963Representation)) }

    /// The server as an agent SSH key knows it: signing in as `deploy`, the account the sample
    /// sign-ins use.
    var pinned: PinnedHost { PinnedHost(name: name, fingerprint: HostKey.fingerprint(blob), user: "deploy") }

    /// The server as a lease names it, for the agent SSH key `key` (any key, when the test doesn't care).
    func leased(by key: [UInt8]? = nil, user: String = "deploy") -> LeaseHost {
        LeaseHost(name: name, fingerprint: HostKey.fingerprint(blob), user: user, key: key.map(HostKey.fingerprint) ?? TestServer.anyKey)
    }

    /// An agent SSH key's fingerprint, for lease tests that never sign.
    static let anyKey = HostKey.fingerprint(Array("a test agent SSH key".utf8))

    func bind(sessionID: [UInt8], forwarding: Bool = false, signing other: [UInt8]? = nil) -> SessionBind {
        let signature = try! SSHPublicKey.p384SignatureBlob(rawSignature: Array(try! key.signature(for: Data(other ?? sessionID)).rawRepresentation))
        return SessionBind(hostKey: blob, sessionID: sessionID, signature: signature, isForwarding: forwarding)
    }
}

func sessionID(_ seed: UInt8) -> [UInt8] { [UInt8](repeating: seed, count: 32) }

/// The bytes `ssh` asks an SSH agent to sign for a sign-in.
func signInData(session: [UInt8], user: String = "deploy", keyBlob: [UInt8], hostKey: [UInt8]?, algorithm: String = "ecdsa-sha2-nistp384", service: String = "ssh-connection") -> [UInt8] {
    var writer = SSHWriter()
    writer.string(session)
    writer.byte(50)
    writer.string(user)
    writer.string(service)
    writer.string(hostKey == nil ? "publickey" : "publickey-hostbound-v00@openssh.com")
    writer.bool(true)
    writer.string(algorithm)
    writer.string(keyBlob)
    if let hostKey { writer.string(hostKey) }
    return writer.bytes
}

/// The bytes `ssh-keygen -Y sign` and git ask an SSH agent to sign.
func signatureData(namespace: String = "git") -> [UInt8] {
    var writer = SSHWriter()
    writer.raw(Array("SSHSIG".utf8))
    writer.string(namespace)
    writer.string("")
    writer.string("sha512")
    writer.string([UInt8](repeating: 7, count: 64))
    return writer.bytes
}

final class TestClock: ServiceClock {
    var wall = 1_796_342_400
    var continuous = 5_000
    /// Time passes on both clocks.
    func advance(_ seconds: Int) {
        wall += seconds
        continuous += seconds
    }
}

/// Whether this Mac's Secure Enclave really makes keys, which the hardware tests need. These are
/// the tests that run on a real Mac only; everything else is portable and runs anywhere.
///
/// `SecureEnclave.isAvailable` isn't enough: GitHub's Mac runners say yes, then refuse to make a
/// key ("LAContext.externalizedContext failed"). So this asks the chip itself, once: it makes a
/// throwaway ML-KEM key, the kind the service's unlock key is, under a context that forbids any
/// prompt. Making a key never shows anything; the key is dropped at once and stored nowhere.
///
/// With RELOCKER_REQUIRE_HARDWARE=1 in the environment, `HardwareRequirementTests` fails when
/// the chip isn't usable, so a run on a real Mac can't quietly skip these tests.
enum RealEnclave {
    static let works: Bool = {
        guard SecureEnclave.isAvailable else { return false }
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error) else { return false }
        return (try? EnclaveCalls.shared.run("checking the Secure Enclave", limit: EnclaveCalls.silentLimit) {
            try SecureEnclave.MLKEM1024.PrivateKey(accessControl: control, authenticationContext: EnclaveKey.silent())
        }) != nil
    }()

    static var isRequired: Bool { ProcessInfo.processInfo.environment["RELOCKER_REQUIRE_HARDWARE"] == "1" }
}

/// The system's Secure Enclave helper has been seen to stop answering when several tests use it
/// at once, so the tests that touch it take turns.
///
/// Their suites are also marked `.serialized`. The test runner has one thread per processor,
/// and a test waiting here keeps one: with a whole suite waiting at once, nothing was left for
/// the background work other tests were waiting on, and the run stopped for good.
let enclaveTurn = NSLock()
