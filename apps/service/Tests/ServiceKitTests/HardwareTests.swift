import CoreGraphics
import CryptoKit
import Foundation
import RelockerLeases
import Testing
@testable import ServiceKit

final class MemoryAnchor: GenerationAnchor {
    var value: Int?
    var failsToSave = false
    func load() throws -> Int? { value }
    func save(_ generation: Int) throws {
        if failsToSave { throw StateStoreError(description: "the anchor can't be written") }
        value = generation
    }
}

/// These use this Mac's Secure Enclave, with keys that are thrown away. Nothing here raises a
/// prompt: where a real key would, the test checks that it refuses when prompts aren't allowed.
@Suite(.enabled(if: RealEnclave.works), .serialized) struct HardwareTests {
    let password = Data("derived from the service key".utf8)

    func record(_ id: String, _ kind: KeyKind, _ stored: StoredKey) throws -> KeyRecord {
        try KeyRecord(id: id, name: id, kind: kind, purposes: kind == .agentSigning ? [.gitSigning] : [.login], publicBlob: try SSHPublicKey.p384Blob(x963: stored.publicKey))
    }

    @Test func agentKeysSignSilentlyWithTheApplicationPasswordOnly() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let stored = try HardwareKeys.create(access: .applicationPassword, applicationPassword: password)
        let key = try record("agent", .agentSSH, stored)
        let data = Array("sign me".utf8)

        let hardware = HardwareKeys(keys: ["agent": stored], approval: nil, applicationPassword: password, allowsPrompts: false)
        let signature = try hardware.sign(with: key, data: data, reason: nil)
        #expect(Signatures.p384Verifies(signature, over: Data(data), publicPoint: stored.publicKey))
        // The key is a P-384 one, held by a handle that isn't the key, and it signs as SSH expects.
        #expect(stored.algorithm == .p384 && stored.publicKey.count == EnclaveKey.pointLength && signature.count == EnclaveKey.signatureLength)
        #expect(!stored.handle.isEmpty && Array(stored.handle) != stored.publicKey)
        #expect(try SSHReader(key.publicBlob).peekText() == "ecdsa-sha2-nistp384")
        #expect(HostKey.verify(keyBlob: key.publicBlob, signature: try SSHPublicKey.p384SignatureBlob(rawSignature: signature), data: data))
        #expect(!Signatures.p384Verifies(signature, over: Data("something else".utf8), publicPoint: stored.publicKey))

        // Another service key means another password, and the chip refuses.
        let locked = HardwareKeys(keys: ["agent": stored], approval: nil, applicationPassword: Data("some other password".utf8), allowsPrompts: false)
        #expect(throws: (any Error).self) { try locked.sign(with: key, data: data, reason: nil) }
        // A handle used directly, with no password at all, is refused too.
        #expect(throws: (any Error).self) { try EnclaveKey(handle: stored.handle, publicPoint: stored.publicKey).sign(Data(data), context: EnclaveKey.silent()) }

        hardware.remove(id: "agent")
        #expect(throws: HardwareKeyError.self) { try hardware.sign(with: key, data: data, reason: nil) }
    }

    @Test func aKeyIsUsedOnlyAsItsKindAllows() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        // A handle made with no protection, filed as an agent key: refused, because an agent
        // key must be one that needs the application password.
        let open = try HardwareKeys.create(access: .open, applicationPassword: password)
        let hardware = HardwareKeys(keys: ["a": open], approval: nil, applicationPassword: password, allowsPrompts: false)
        #expect(throws: HardwareKeyError.self) { try hardware.sign(with: try record("a", .agentSSH, open), data: [1], reason: nil) }
        // A record that names another key than the handle holds.
        let other = try HardwareKeys.create(access: .applicationPassword, applicationPassword: password)
        hardware.add(other, id: "b")
        let mismatched = try KeyRecord(id: "b", name: "b", kind: .agentSSH, purposes: [.login], publicBlob: try SSHPublicKey.p384Blob(x963: open.publicKey))
        #expect(throws: HardwareKeyError.self) { try hardware.sign(with: mismatched, data: [1], reason: nil) }
    }

    @Test func keysThatNeedThePromptRefuseWithoutIt() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        // Making these raises nothing. Using them would raise the system prompt, so with prompts
        // not allowed they must refuse, not sign.
        let personal = try HardwareKeys.create(access: .presence, applicationPassword: password)
        let watch = try HardwareKeys.createApprovalKey(access: .presence)
        let passwordOnly = try HardwareKeys.createApprovalKey(access: .password)
        let hardware = HardwareKeys(keys: ["me": personal], approval: (watch, passwordOnly), applicationPassword: password, allowsPrompts: false)
        let key = try record("me", .personal, personal)
        #expect(throws: (any Error).self) { try hardware.sign(with: key, data: [1, 2, 3], reason: "sign in to vps") }
        #expect(throws: HardwareKeyError.self) { try hardware.sign(with: key, data: [1, 2, 3], reason: nil) }
        #expect(throws: (any Error).self) { try hardware.approve(Data([1]), with: .macWatchOrPassword, reason: "start a lease") }
        #expect(throws: (any Error).self) { try hardware.approve(Data([1]), with: .macPassword, reason: "enroll an iPhone") }
        #expect(throws: HardwareKeyError.self) { try hardware.approve(Data([1]), with: .phone, reason: "x") }
        // Used directly by its handle, the key still needs the prompt: with none allowed, it refuses.
        #expect(throws: (any Error).self) { try EnclaveKey(handle: personal.handle, publicPoint: personal.publicKey).sign(Data([1]), context: EnclaveKey.silent()) }
        #expect(throws: (any Error).self) { try EnclaveApprovalKey(handle: watch.handle, publicKey: watch.publicKey).sign(Data([1]), context: EnclaveKey.silent()) }
        #expect(throws: (any Error).self) { try EnclaveApprovalKey(handle: passwordOnly.handle, publicKey: passwordOnly.publicKey).sign(Data([1]), context: EnclaveKey.silent()) }
    }

    @Test func approvalKeysAreMLDSAKeysInTheSecureEnclave() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        // `.open` stands in for the prompt, which a test can't answer.
        let short = try HardwareKeys.createApprovalKey(access: .open), long = try HardwareKeys.createApprovalKey(access: .open)
        #expect(short.algorithm == .mldsa87 && short.publicKey.count == ApprovalSignature.publicKeyLength)
        // The real protection policy still refuses unprotected approval keys.
        let standard = HardwareKeys(keys: [:], approval: (short, long), applicationPassword: password, allowsPrompts: false)
        #expect(throws: HardwareKeyError.self) { try standard.approve(Data([1]), with: .macWatchOrPassword, reason: "start a lease") }
        #expect(throws: HardwareKeyError.self) { try standard.approve(Data([1]), with: .macPassword, reason: "enroll an iPhone") }
        let hardware = HardwareKeys(keys: [:], approval: (short, long), applicationPassword: password, allowsPrompts: false,
                                    approvalAccess: (.open, .open))
        let terms = Data("the terms of a lease".utf8)
        let signature = try hardware.approve(terms, with: .macWatchOrPassword, reason: "start a lease")
        #expect(signature.count == ApprovalSignature.length)
        #expect(Signatures.approvalVerifies(signature, over: terms, publicKey: short.publicKey))
        #expect(!Signatures.approvalVerifies(signature, over: terms, publicKey: long.publicKey), "each approval key signs as itself")
        #expect(!Signatures.approvalVerifies(signature, over: Data("other terms".utf8), publicKey: short.publicKey))
        #expect(Signatures.approvalVerifies(try hardware.approve(terms, with: .macPassword, reason: "enroll an iPhone"), over: terms, publicKey: long.publicKey))
        // The state the service keeps holds the handle and says which kind of key it names.
        #expect(try JSONDecoder().decode(StoredKey.self, from: try JSONEncoder().encode(short)) == short)

        // An SSH key filed as an approval key approves nothing, and an approval key signs nothing for SSH.
        let ssh = try HardwareKeys.create(access: .open, applicationPassword: password)
        #expect(ssh.algorithm == .p384)
        let mixed = HardwareKeys(keys: ["k": short], approval: (ssh, ssh), applicationPassword: password, allowsPrompts: false, personalAccess: .open)
        #expect(throws: HardwareKeyError.self) { try mixed.approve(terms, with: .macWatchOrPassword, reason: "start a lease") }
        let filed = try KeyRecord(id: "k", name: "k", kind: .personal, purposes: [.login], publicBlob: try SSHPublicKey.p384Blob(x963: ssh.publicKey))
        #expect(throws: HardwareKeyError.self) { try mixed.sign(with: filed, data: [1], reason: "sign in") }
        // An approval is the system prompt being answered, never a password of Relocker's own.
        #expect(throws: HardwareKeyError.self) { try HardwareKeys.createApprovalKey(access: .applicationPassword) }
    }

    @Test func theServiceKeyOpensOnlyWithThisMacAndTheBindingSecret() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let serviceKey = (0..<32).map { UInt8($0) }, binding = [UInt8](repeating: 9, count: 32)
        // `.open` stands in for the prompt, which a test can't answer.
        let envelope = try LocalUnlock.seal(serviceKey: serviceKey, bindingSecret: binding, access: .open, screenUnlockedOnly: false)
        #expect(try LocalUnlock.open(envelope, bindingSecret: binding, reason: "unlock", allowsPrompts: false) == serviceKey)
        // It survives being written to disk and read back.
        let reread = try JSONDecoder().decode(UnlockEnvelope.self, from: try JSONEncoder().encode(envelope))
        #expect(try LocalUnlock.open(reread, bindingSecret: binding, reason: "unlock", allowsPrompts: false) == serviceKey)

        // Without this build's secret, or with any part of the file changed, it doesn't open.
        #expect(throws: HardwareKeyError.self) { try LocalUnlock.open(envelope, bindingSecret: [UInt8](repeating: 8, count: 32), reason: "unlock", allowsPrompts: false) }
        var changed = envelope
        changed.sealedKey[20] ^= 1
        #expect(throws: HardwareKeyError.self) { try LocalUnlock.open(changed, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }
        changed = envelope
        changed.encapsulated[100] ^= 1
        #expect(throws: HardwareKeyError.self) { try LocalUnlock.open(changed, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }
        // The record of which key it is, changed alone, and the version, changed in memory.
        changed = envelope
        changed.enclavePublic[100] ^= 1
        #expect(throws: HardwareKeyError.self) { try LocalUnlock.open(changed, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }
        changed = envelope
        changed.version = 1
        #expect(throws: HardwareKeyError.self) { try LocalUnlock.open(changed, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }
        // What was sent to some other key, in place of what was sent to this Mac's.
        changed = envelope
        changed.encapsulated = Array(try MLKEM1024.PrivateKey().publicKey.encapsulate().encapsulated)
        #expect(throws: HardwareKeyError.self) { try LocalUnlock.open(changed, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }
        // A file from before the unlock key changed kind is named as that, not opened or guessed at.
        let old = #"{"version":1,"enclaveKey":"AA==","enclavePublic":[4],"ephemeralPublic":[4],"sealedKey":[1]}"#
        #expect(throws: UnlockEnvelope.OtherVersion(found: 1)) { try JSONDecoder().decode(UnlockEnvelope.self, from: Data(old.utf8)) }
        #expect(UnlockEnvelope.OtherVersion(found: 1).isOlder && !UnlockEnvelope.OtherVersion(found: 3).isOlder)
        // Another Mac's, or another, Secure Enclave key in its place.
        let other = try LocalUnlock.seal(serviceKey: serviceKey, bindingSecret: binding, access: .open, screenUnlockedOnly: false)
        changed = envelope
        changed.enclaveKey = other.enclaveKey
        #expect(throws: HardwareKeyError.self) { try LocalUnlock.open(changed, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }

        // An envelope that needs the prompt stays shut when prompts aren't allowed.
        let prompting = try LocalUnlock.seal(serviceKey: serviceKey, bindingSecret: binding, access: .presence, screenUnlockedOnly: false)
        #expect(throws: (any Error).self) { try LocalUnlock.open(prompting, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }
        // The real one can't even be made while the screen is locked, and says why.
        if let locked = CGSessionCopyCurrentDictionary() as? [String: Any], locked["CGSSessionScreenIsLocked"] as? Bool == true {
            #expect(throws: HardwareKeyError.self) { try LocalUnlock.seal(serviceKey: serviceKey, bindingSecret: binding) }
        } else {
            let real = try LocalUnlock.seal(serviceKey: serviceKey, bindingSecret: binding)
            #expect(throws: (any Error).self) { try LocalUnlock.open(real, bindingSecret: binding, reason: "unlock", allowsPrompts: false) }
        }
    }
}

@Suite struct StateStoreTests {
    @Test func aSecondWriterCannotUndoTheFirst() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-two-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let store = StateStore(url: folder.appendingPathComponent("state.sealed"), anchor: MemoryAnchor()), key = [UInt8](repeating: 7, count: 32)
        var first = ServiceState()
        try store.save(&first, serviceKey: key)
        // Another copy of Relocker reads the state and changes it twice, as `relocker link` does.
        var second = try #require(try store.load(serviceKey: key))
        second.repositories = ["octo/app"]
        try store.save(&second, serviceKey: key)
        try store.save(&second, serviceKey: key)
        // The first copy, still holding what it read earlier, is refused, and nothing is lost.
        first.repositories = ["octo/old"]
        #expect(throws: StateStoreError.self) { try store.save(&first, serviceKey: key) }
        #expect(try store.load(serviceKey: key)?.repositories == ["octo/app"])
        // Setting up again starts over, whatever an earlier install left behind.
        var fresh = ServiceState()
        try store.save(&fresh, serviceKey: key, fresh: true)
        #expect(try store.load(serviceKey: key)?.generation == 1)
    }

    func store(_ anchor: MemoryAnchor = MemoryAnchor()) -> (StateStore, URL) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-state-\(UUID().uuidString)")
        return (StateStore(url: folder.appendingPathComponent("state.sealed"), anchor: anchor), folder)
    }

    let key = [UInt8](repeating: 3, count: 32)

    @Test func savesSealedAndReadsBack() throws {
        let (store, folder) = store()
        defer { try? FileManager.default.removeItem(at: folder) }
        #expect(try store.load(serviceKey: key) == nil)
        var state = ServiceState()
        state.repositories = ["octo/app"]
        try store.save(&state, serviceKey: key)
        #expect(state.generation == 1)
        #expect(try store.load(serviceKey: key) == state)
        // On disk it is sealed, for this user only, and opens under no other key.
        let raw = try Data(contentsOf: store.url)
        #expect(raw.range(of: Data("octo/app".utf8)) == nil)
        #expect(try FileManager.default.attributesOfItem(atPath: store.url.path)[.posixPermissions] as? Int == 0o600)
        #expect(throws: StateStoreError.self) { try store.load(serviceKey: [UInt8](repeating: 4, count: 32)) }
        var changed = raw
        changed[changed.count - 1] ^= 1
        try changed.write(to: store.url)
        #expect(throws: StateStoreError.self) { try store.load(serviceKey: key) }
    }

    @Test func refusesAnOlderCopyAndAMissingFile() throws {
        let anchor = MemoryAnchor()
        let (store, folder) = store(anchor)
        defer { try? FileManager.default.removeItem(at: folder) }
        var state = ServiceState()
        try store.save(&state, serviceKey: key)
        let yesterday = try Data(contentsOf: store.url)
        state.repositories = ["octo/app"]
        try store.save(&state, serviceKey: key)
        #expect(anchor.value == 2)

        try yesterday.write(to: store.url)
        #expect(throws: StateStoreError.self) { try store.load(serviceKey: key) }
        // Deleting the keychain generation anchor must fail closed while state.sealed exists.
        anchor.value = nil
        #expect(throws: StateStoreError.self) { try store.load(serviceKey: key) }
        anchor.value = 2
        try FileManager.default.removeItem(at: store.url)
        #expect(throws: StateStoreError.self) { try store.load(serviceKey: key) }
    }

    @Test func aSaveCutShortAfterTheFileIsStillRead() throws {
        let anchor = MemoryAnchor()
        let (store, folder) = store(anchor)
        defer { try? FileManager.default.removeItem(at: folder) }
        var state = ServiceState()
        try store.save(&state, serviceKey: key)
        anchor.failsToSave = true
        state.repositories = ["octo/app"]
        #expect(throws: StateStoreError.self) { try store.save(&state, serviceKey: key) }
        // The file is at 2 and the anchor still at 1: the newer file is accepted, and the anchor catches up.
        anchor.failsToSave = false
        #expect(try store.load(serviceKey: key)?.repositories == ["octo/app"])
        #expect(anchor.value == 2)
    }
}

/// A run that must cover the hardware (RELOCKER_REQUIRE_HARDWARE=1, on a real Mac) fails here
/// rather than skipping the Secure Enclave tests without a word.
@Suite struct HardwareRequirementTests {
    @Test func theSecureEnclaveIsUsableWhenARunRequiresIt() {
        guard RealEnclave.isRequired else { return }
        #expect(RealEnclave.works, "RELOCKER_REQUIRE_HARDWARE=1, but this Mac's Secure Enclave made no key, so the hardware tests would be skipped.")
    }
}
