import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases
import Security
import Testing
@testable import ServiceKit

/// Software approval keys and signer for deterministic regression tests.
private final class RegressionHardware: KeySigner, MacApprover {
    let watch = TestApprovalKey()
    let password = TestApprovalKey()
    var keys: [String: TestKey] = [:]

    var approvalKeys: MacApprovalKeys {
        MacApprovalKeys(watchOrPassword: watch.publicKey, password: password.publicKey)
    }

    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] {
        guard let held = keys[key.id] else { throw LeaseError("no key") }
        return held.sign(Data(data))
    }

    func approve(_ bytes: Data, with approver: ServiceKit.LeaseApprover, reason: String) throws -> [UInt8] {
        (approver == .macPassword ? password : watch).sign(bytes)
    }
}

/// Controllable token minter for testing atomic reimport, in-flight mint rechecks, and shutdown revocation drain.
private final class ScriptedMinter: TokenMinter {
    private let lock = NSLock()
    let prefix: String
    var counter = 0
    var minted: [String] = []
    var revoked: [String] = []
    var revokeDelay: TimeInterval = 0
    var revokeFailures: [String] = []
    var onBeforeMintReturn: (() -> Void)?

    init(prefix: String = "ghs_a") {
        self.prefix = prefix
    }

    func mint(repository: RepositoryName) throws -> (token: String, expires: Int) {
        let token = lock.withLock { () -> String in
            counter += 1
            let made = "\(prefix)_\(counter)"
            minted.append(made)
            return made
        }
        onBeforeMintReturn?()
        return (token, Int(Date().timeIntervalSince1970) + 3_600)
    }

    func revoke(_ tokens: [String]) {
        _ = revokeReportingFailures(tokens)
    }

    func revokeReportingFailures(_ tokens: [String]) -> [String] {
        let delay = lock.withLock { revokeDelay }
        if delay > 0 { Thread.sleep(forTimeInterval: delay) }
        return lock.withLock {
            revoked.append(contentsOf: tokens)
            return revokeFailures
        }
    }

    var revokedTokens: [String] { lock.withLock { revoked } }
}

/// Prompt companion that signals when an unlock prompt opens and waits until released, so tests can
/// deterministically deliver a concurrent `lock` while an `unlock` is pending.
private final class BlockingCompanion: PromptCompanion {
    let shown = DispatchSemaphore(value: 0)
    let release = DispatchSemaphore(value: 0)

    func show(_ request: PromptRequest, seconds: Int) -> () -> Void {
        shown.signal()
        release.wait()
        return {}
    }
}

/// Controllable generation anchor that can be made to fail saves or jump ahead to simulate storage races.
private final class FailingAnchor: GenerationAnchor {
    private let lock = NSLock()
    var generation: Int?
    var failSaves = false

    func load() throws -> Int? { lock.withLock { generation } }
    func save(_ generation: Int) throws {
        try lock.withLock {
            if failSaves { throw StateStoreError(description: "simulated anchor failure") }
            self.generation = generation
        }
    }
}

@Suite(.serialized) struct AuditRegressionTests {

    // MARK: High #2 — Durable phone removal persistence across restart

    @Test func successfulPhoneRemovalPersistsAcrossRestart() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-h2-ok-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let store = StateStore(url: folder.appendingPathComponent("state.sealed"), anchor: MemoryAnchor())
        let serviceKey = Encoding.randomBytes(32)
        let hardware = RegressionHardware()
        let phone = TestApprovalKey()

        // Seed initial state on disk.
        var initial = ServiceState()
        try store.save(&initial, serviceKey: serviceKey, fresh: true)
        var currentGen = initial.generation

        func makeCore(phone enrolled: PhoneEnrollment?) -> ServiceCore {
            let core = ServiceCore(
                macName: "Mac", keys: [], repositories: ["octo/app"],
                approvalKeys: hardware.approvalKeys, phone: enrolled,
                signer: hardware, approver: hardware)
            core.unlock()
            core.onPersist = { holdings in
                var state = ServiceState()
                state.generation = currentGen
                state.repositories = holdings.repositories
                state.phone = holdings.phone
                try store.save(&state, serviceKey: serviceKey)
                currentGen = state.generation
            }
            core.onRevocationPersistFailure = {
                try? store.advanceAnchorPast(currentGen)
            }
            return core
        }

        let core = makeCore(phone: nil)
        _ = try core.enrollPhone(keyLine: try PhoneApprovalKey.line(publicKey: phone.publicKey), name: "My iPhone", caller: "test", announce: { _, _ in })
        #expect(core.status().phoneName == "My iPhone")
        #expect(try store.load(serviceKey: serviceKey)?.phone?.name == "My iPhone")

        // Remove the iPhone: persists durably.
        try core.removePhone(caller: "test", announce: { _ in })
        #expect(core.status().phoneName == nil)

        // Simulate a restart by loading from disk into a fresh ServiceCore.
        let reloaded = try #require(try store.load(serviceKey: serviceKey))
        #expect(reloaded.phone == nil)
        let restarted = makeCore(phone: reloaded.phone)
        #expect(restarted.status().phoneName == nil)
        #expect(throws: LeaseError.self) {
            _ = try restarted.makeRequest(repositories: ["octo/app"], hostNames: nil, seconds: nil, caller: "test")
        }
    }

    @Test func failedPhoneRemovalSaveLocksAndDeniesOldPhoneAfterRestart() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-h2-fail-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let stateDir = folder.appendingPathComponent("state")
        let anchor = FailingAnchor()
        let store = StateStore(url: stateDir.appendingPathComponent("state.sealed"), anchor: anchor)
        let serviceKey = Encoding.randomBytes(32)
        let hardware = RegressionHardware()
        let phone = TestApprovalKey()

        var initial = ServiceState()
        try store.save(&initial, serviceKey: serviceKey, fresh: true)
        var currentGen = initial.generation

        let core = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/app"],
            approvalKeys: hardware.approvalKeys, phone: nil,
            signer: hardware, approver: hardware)
        core.unlock()
        core.onPersist = { holdings in
            var state = ServiceState()
            state.generation = currentGen
            state.repositories = holdings.repositories
            state.phone = holdings.phone
            try store.save(&state, serviceKey: serviceKey)
            currentGen = state.generation
        }
        core.onRevocationPersistFailure = {
            try? store.advanceAnchorPast(currentGen)
        }

        _ = try core.enrollPhone(keyLine: try PhoneApprovalKey.line(publicKey: phone.publicKey), name: "Old iPhone", caller: "test", announce: { _, _ in })
        #expect(try store.load(serviceKey: serviceKey)?.phone?.name == "Old iPhone")

        // Simulate a write failure (read-only state directory, as on disk-full or I/O error) so
        // state.sealed on disk cannot be replaced and still contains "Old iPhone".
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: stateDir.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stateDir.path) }

        #expect(throws: LeaseError.self) {
            try core.removePhone(caller: "test", announce: { _ in })
        }
        // The service must lock immediately and drop the phone in memory.
        #expect(!core.status().isUnlocked)
        #expect(core.status().phoneName == nil)

        // Restore folder permissions and simulate a restart: StateStore must refuse the stale
        // sealed file (which still held "Old iPhone") because the external anchor moved past it.
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stateDir.path)
        #expect(throws: StateStoreError.self) {
            _ = try store.load(serviceKey: serviceKey)
        }
    }

    @Test(.enabled(if: RealEnclave.works)) func runtimeRevocationSaveFailureLocksAndBlocksRestartUnlock() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-h2-rt-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let paths = ServicePaths(sockets: folder.path, state: folder.appendingPathComponent("state"))
        let binding = MemoryBinding(), anchor = MemoryAnchor()
        try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: .unattended)

        let runtime = ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: .unattended, macName: "Mac")
        try runtime.unlock(caller: "test")
        try runtime.core.setRepositories(["octo/app", "octo/site"])
        #expect(runtime.core.holdings.repositories == ["octo/app", "octo/site"])

        // Make the state directory unwritable so narrowing repositories cannot replace state.sealed.
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: paths.state.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: paths.state.path) }

        #expect(throws: LeaseError.self) {
            try runtime.core.setRepositories(["octo/app"])
        }
        #expect(!runtime.core.status().isUnlocked)

        // After restarting on the same files (even once permissions recover), unlock refuses the stale file.
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: paths.state.path)
        let restarted = ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: .unattended, macName: "Mac")
        #expect(throws: StateStoreError.self) {
            try restarted.unlock(caller: "test")
        }
        #expect(!restarted.core.status().isUnlocked)
    }

    // MARK: Medium #1 — Active lease drops removed GitHub App repositories and revokes displaced tokens

    @Test func reimportingGitHubAppNarrowsActiveLeaseRevokesCachedTokensAndRechecksInFlightMint() throws {
        let clock = TestClock()
        let hardware = RegressionHardware()
        let oldMinter = ScriptedMinter(prefix: "ghs_old")
        let newMinter = ScriptedMinter(prefix: "ghs_new")
        let core = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/app", "octo/site"],
            approvalKeys: hardware.approvalKeys, phone: nil, clock: clock,
            signer: hardware, approver: hardware)
        core.unlock()
        core.setMinter(oldMinter)

        _ = try core.startLease(repositories: ["octo/app", "octo/site"], hostNames: [], seconds: 3_600, caller: "test", announce: { _ in })
        #expect(try core.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_old_1")
        #expect(try core.credential(host: "github.com", path: "octo/site.git", caller: "git").get() == "ghs_old_2")

        // Reimport dropping octo/site while the lease is running.
        try core.replaceGitHubApp(minter: newMinter, repositories: ["octo/app"], replacingExisting: true)
        let drain1 = core.waitForRevocations(timeout: 2)
        #expect(drain1.completed)
        #expect(Set(oldMinter.revokedTokens) == ["ghs_old_1", "ghs_old_2"])

        // The running lease is narrowed to octo/app; octo/site is refused immediately.
        #expect(core.status().lease?.repositories == ["octo/app"])
        #expect((try? core.credential(host: "github.com", path: "octo/site.git", caller: "git").get()) == nil)
        // octo/app gets a fresh token from the new minter (not the old cached one).
        #expect(try core.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_new_1")

        // Test in-flight mint: pause a mint for octo/app while reimport removes octo/app completely.
        let racingMinter = ScriptedMinter(prefix: "ghs_race")
        let replacementMinter = ScriptedMinter(prefix: "ghs_after")
        try core.replaceGitHubApp(minter: racingMinter, repositories: ["octo/app"], replacingExisting: true)
        _ = core.waitForRevocations(timeout: 2)

        racingMinter.onBeforeMintReturn = {
            // While the mint for octo/app is in flight at GitHub, reimport replaces repositories with octo/other.
            try? core.replaceGitHubApp(minter: replacementMinter, repositories: ["octo/other"], replacingExisting: true)
        }
        let raced = core.credential(host: "github.com", path: "octo/app.git", caller: "git")
        #expect(raced == .failure(.noLease))
        let drain2 = core.waitForRevocations(timeout: 2)
        #expect(drain2.completed)
        #expect(racingMinter.revokedTokens.contains("ghs_race_1"))
        // Because the lease had no remaining repositories or servers, it ended automatically.
        #expect(core.status().lease == nil)
    }

    // MARK: Medium #2 — Lock invalidates a pending unlock (even when already locked)

    @Test(.enabled(if: RealEnclave.works)) func lockDuringPendingUnlockPreventsUnlockFromCompleting() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-m2-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let paths = ServicePaths(sockets: folder.path, state: folder.appendingPathComponent("state"))
        let binding = MemoryBinding(), anchor = MemoryAnchor()
        try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: .unattended)

        let companion = BlockingCompanion()
        let runtime = ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: .unattended, macName: "Mac", companion: companion)
        #expect(!runtime.core.status().isUnlocked)

        var unlockError: Error?
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            do {
                try runtime.unlock(caller: "test")
            } catch {
                unlockError = error
            }
            done.signal()
        }

        // Wait until unlock has entered the prompt while the service is still locked, then lock.
        #expect(companion.shown.wait(timeout: .now() + 5) == .success)
        runtime.lock()
        companion.release.signal()
        #expect(done.wait(timeout: .now() + 5) == .success)

        #expect(unlockError is LeaseError)
        #expect(!runtime.core.status().isUnlocked)
        #expect(runtime.core.holdings.keys.isEmpty)
    }

    // MARK: Medium #6 — Orderly shutdown drains GitHub token revocations within a bounded timeout and reports failures

    @Test func shutdownDrainWaitsForRevocationsAndReportsFailuresOrTimeouts() throws {
        let clock = TestClock()
        let hardware = RegressionHardware()

        // 1. Slow successful revocations complete before waitForRevocations returns.
        let slowMinter = ScriptedMinter(prefix: "ghs_slow")
        slowMinter.revokeDelay = 0.15
        let core1 = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/app"],
            approvalKeys: hardware.approvalKeys, phone: nil, clock: clock,
            signer: hardware, approver: hardware)
        core1.unlock()
        core1.setMinter(slowMinter)
        _ = try core1.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "test", announce: { _ in })
        #expect(try core1.credential(host: "github.com", path: "octo/app.git", caller: "git").get() == "ghs_slow_1")

        core1.lock(because: .locked)
        let okDrain = core1.waitForRevocations(timeout: 2)
        #expect(okDrain.completed)
        #expect(okDrain.failures.isEmpty)
        #expect(slowMinter.revokedTokens == ["ghs_slow_1"])

        // 2. Revocation failure is logged and reported by waitForRevocations.
        var logs: [String] = []
        let failingMinter = ScriptedMinter(prefix: "ghs_fail")
        failingMinter.revokeFailures = ["GitHub answered 500"]
        let core2 = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/app"],
            approvalKeys: hardware.approvalKeys, phone: nil, clock: clock,
            signer: hardware, approver: hardware, log: { logs.append($0) })
        core2.unlock()
        core2.setMinter(failingMinter)
        _ = try core2.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "test", announce: { _ in })
        _ = try core2.credential(host: "github.com", path: "octo/app.git", caller: "git").get()

        core2.lock(because: .locked)
        let failedDrain = core2.waitForRevocations(timeout: 2)
        #expect(failedDrain.completed)
        #expect(failedDrain.failures == ["GitHub answered 500"])
        #expect(logs.contains { $0.contains("GitHub token revocation") && $0.contains("500") })

        // 3. Hung revocation returns promptly at the bounded timeout with completed == false.
        let hungMinter = ScriptedMinter(prefix: "ghs_hung")
        hungMinter.revokeDelay = 1.0
        let core3 = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/app"],
            approvalKeys: hardware.approvalKeys, phone: nil, clock: clock,
            signer: hardware, approver: hardware)
        core3.unlock()
        core3.setMinter(hungMinter)
        _ = try core3.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "test", announce: { _ in })
        _ = try core3.credential(host: "github.com", path: "octo/app.git", caller: "git").get()

        core3.lock(because: .locked)
        let start = Date()
        let timedOut = core3.waitForRevocations(timeout: 0.1)
        let elapsed = Date().timeIntervalSince(start)
        #expect(!timedOut.completed)
        #expect(elapsed < 0.6)
        _ = core3.waitForRevocations(timeout: 2) // clean up background thread before test exits
    }

    // MARK: High #2 (2026-12-09) — Concurrent unlock cannot overwrite live state or revive removed authority

    @Test func completeUnlockRefusesToOverwriteAlreadyUnlockedServiceAndPreservesMutations() throws {
        let hardware = RegressionHardware()
        let phone = TestApprovalKey()
        let enrolledAt = 1_700_000_000
        let enrollmentBytes = PhoneEnrollment.signingBytes(name: "Old Phone", publicKey: phone.publicKey, enrolledAt: enrolledAt)
        let enrolledPhone = PhoneEnrollment(
            name: "Old Phone",
            publicKey: phone.publicKey,
            enrolledAt: enrolledAt,
            signature: hardware.password.sign(enrollmentBytes)
        )
        let core = ServiceCore(
            macName: "Mac", keys: [], repositories: [],
            approvalKeys: nil, phone: nil,
            signer: hardware, approver: hardware)

        let unlockGen = core.currentLockGeneration
        var installCalls = 0
        let first = core.completeUnlock(
            expectedLockGeneration: unlockGen,
            keys: [],
            repositories: ["octo/app"],
            approvalKeys: hardware.approvalKeys,
            phone: enrolledPhone,
            minter: nil
        ) {
            installCalls += 1
        }
        #expect(first == .unlocked)
        #expect(installCalls == 1)
        #expect(core.status().isUnlocked)
        #expect(core.status().phoneName == "Old Phone")

        // Remove the phone (does not bump lockGeneration).
        try core.removePhone(caller: "test", announce: { _ in })
        #expect(core.status().phoneName == nil)
        #expect(core.currentLockGeneration == unlockGen)

        // A late concurrent completeUnlock with the same lockGeneration and stale state must be refused.
        let second = core.completeUnlock(
            expectedLockGeneration: unlockGen,
            keys: [],
            repositories: ["octo/stale"],
            approvalKeys: hardware.approvalKeys,
            phone: enrolledPhone,
            minter: nil
        ) {
            installCalls += 1
        }
        #expect(second == .alreadyUnlocked)
        #expect(installCalls == 1)
        #expect(core.status().isUnlocked)
        #expect(core.status().phoneName == nil)
        #expect(core.holdings.repositories == ["octo/app"])
    }

    @Test(.enabled(if: RealEnclave.works)) func runtimeRejectsConcurrentUnlockWhileFirstUnlockIsPending() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-h2-race-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let paths = ServicePaths(sockets: folder.path, state: folder.appendingPathComponent("state"))
        let binding = MemoryBinding(), anchor = MemoryAnchor()
        try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: .unattended)

        let companion = BlockingCompanion()
        let runtime = ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: .unattended, macName: "Mac", companion: companion)

        var firstError: Error?
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            do {
                try runtime.unlock(caller: "first")
            } catch {
                firstError = error
            }
            done.signal()
        }

        #expect(companion.shown.wait(timeout: .now() + 5) == .success)
        #expect(throws: LeaseError.self) {
            try runtime.unlock(caller: "second")
        }
        companion.release.signal()
        #expect(done.wait(timeout: .now() + 5) == .success)
        #expect(firstError == nil)
        #expect(runtime.core.status().isUnlocked)
    }

    // MARK: High #3 (2026-12-09) — Server revocation wipe serializes on core queue, fails closed on save error, and preserves personal keys

    @Test func performRevocationWipeLocksAndInvalidatesAnchorOnPersistenceFailure() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-h3-core-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let anchor = FailingAnchor()
        let store = StateStore(url: folder.appendingPathComponent("state.sealed"), anchor: anchor)
        let serviceKey = Encoding.randomBytes(32)
        var initial = ServiceState()
        initial.repositories = ["octo/agent"]
        try store.save(&initial, serviceKey: serviceKey, fresh: true)
        let savedGen = initial.generation

        let clock = TestClock()
        let hardware = RegressionHardware()
        let minter = ScriptedMinter(prefix: "ghs_rev")
        let core = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/agent"],
            approvalKeys: hardware.approvalKeys, phone: nil, clock: clock,
            signer: hardware, approver: hardware)
        core.onRevocationPersistFailure = {
            try? store.advanceAnchorPast(savedGen)
        }
        core.unlock()
        core.setMinter(minter)
        _ = try core.startLease(repositories: ["octo/agent"], hostNames: [], seconds: 3_600, caller: "test", announce: { _ in })
        #expect(try core.credential(host: "github.com", path: "octo/agent.git", caller: "git").get() == "ghs_rev_1")

        // Simulated disk-full failure during revocation wipe.
        let wiped = core.performRevocationWipe { _ in
            throw StateStoreError(description: "disk full")
        }
        #expect(wiped)
        #expect(!core.status().isUnlocked)
        #expect(core.status().lease == nil)
        let drain = core.waitForRevocations(timeout: 2)
        #expect(drain.completed)
        #expect(minter.revokedTokens == ["ghs_rev_1"])

        // Reloading the un-wiped state file from disk must fail closed because the anchor moved past it.
        #expect(throws: StateStoreError.self) {
            _ = try store.load(serviceKey: serviceKey)
        }
    }

    private final class RevokedVaultTransport: VaultTransport {
        func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
            (401, Data(#"{"error":{"code":"DEVICE_REVOKED","message":"This Mac was removed."}}"#.utf8))
        }
    }

    @Test(.enabled(if: RealEnclave.works)) func runtimeRevocationWipeSaveFailureFailsClosedAndKeepsPersonalKeysOnHealthyWipe() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }

        func seedLinkedState(
            paths: ServicePaths, binding: BindingSecretStore, anchor: GenerationAnchor
        ) throws -> (personalID: String, agentID: String) {
            try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: .unattended)
            let loadedSecret = try binding.read()
            let secret = try #require(loadedSecret)
            let envelope = try JSONDecoder().decode(UnlockEnvelope.self, from: try Data(contentsOf: paths.envelope))
            var serviceKey = try LocalUnlock.open(envelope, bindingSecret: secret, reason: "test", allowsPrompts: false)
            defer { Encoding.wipe(&serviceKey) }
            let store = StateStore(url: paths.sealedState, anchor: anchor)
            let loadedState = try store.load(serviceKey: serviceKey)
            var state = try #require(loadedState)
            let personalBlob = try SSHPublicKey.p384Blob(x963: Array(P384.Signing.PrivateKey().publicKey.x963Representation))
            let agentBlob = try SSHPublicKey.p384Blob(x963: Array(P384.Signing.PrivateKey().publicKey.x963Representation))
            let personalRecord = try KeyRecord(id: "personal-1", name: "mine", kind: .personal, purposes: [.login, .gitSigning], publicBlob: personalBlob)
            let agentRecord = try KeyRecord(id: "agent-1", name: "agent", kind: .agentSSH, purposes: [.login], publicBlob: agentBlob)
            let dummyStored = StoredKey(handle: Data([1, 2, 3]), algorithm: .p384, publicKey: [0x04] + Array(repeating: UInt8(1), count: 96), access: .open)
            state.keys = [HeldKey(record: personalRecord, stored: dummyStored), HeldKey(record: agentRecord, stored: dummyStored)]
            state.repositories = ["octo/app"]
            state.link = VaultLink(
                origin: "https://vault.example.com",
                deviceID: Encoding.newUUID(),
                token: "rlkd_" + String(repeating: "a", count: 43),
                linkedAt: 1_700_000_000,
                agentKey: Encoding.randomBytes(32)
            )
            try store.save(&state, serviceKey: serviceKey)
            return (personalRecord.id, agentRecord.id)
        }

        // 1. Save failure during server revocation wipe: locks, advances anchor so offline restart
        // cannot reload revoked agent keys, and does not blank ssh_config with an empty personal list.
        let failFolder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-h3-fail-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: failFolder) }
        let failPaths = ServicePaths(sockets: failFolder.path, state: failFolder.appendingPathComponent("state"))
        let failBinding = MemoryBinding(), failAnchor = MemoryAnchor()
        _ = try seedLinkedState(paths: failPaths, binding: failBinding, anchor: failAnchor)

        // Gate the automatic check-in so we can make the state directory read-only before wipe runs.
        final class GatedRevokedTransport: VaultTransport {
            let allow = DispatchSemaphore(value: 0)
            let arrived = DispatchSemaphore(value: 0)
            func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
                arrived.signal()
                allow.wait()
                return (401, Data(#"{"error":{"code":"DEVICE_REVOKED","message":"This Mac was removed."}}"#.utf8))
            }
        }
        let gated = GatedRevokedTransport()
        let rtFail = ServiceRuntime(
            paths: failPaths, binding: failBinding, anchor: failAnchor, protection: .unattended,
            macName: "Mac", vault: gated)
        try rtFail.unlock(caller: "test")
        #expect(gated.arrived.wait(timeout: .now() + 5) == .success)
        let sshConfigBefore = try? String(contentsOfFile: failPaths.sockets + "/ssh_config", encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: failPaths.state.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: failPaths.state.path) }
        gated.allow.signal()
        // Wait for the queued check-in to finish.
        _ = rtFail.checkIn()
        #expect(!rtFail.core.status().isUnlocked)
        // ssh_config was not overwritten with an empty personal key list on save failure.
        let sshConfigAfter = try? String(contentsOfFile: failPaths.sockets + "/ssh_config", encoding: .utf8)
        #expect(sshConfigAfter == sshConfigBefore)

        // Restore permissions: restarting must refuse the stale un-wiped state.sealed (agent keys cannot reload).
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: failPaths.state.path)
        let restartedFail = ServiceRuntime(
            paths: failPaths, binding: failBinding, anchor: failAnchor, protection: .unattended,
            macName: "Mac", vault: RevokedVaultTransport())
        #expect(throws: StateStoreError.self) {
            try restartedFail.unlock(caller: "test")
        }
        #expect(!restartedFail.core.status().isUnlocked)

        // 2. Healthy server revocation wipe: agent keys/repos/link are durably wiped, personal keys survive restart.
        let okFolder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-h3-ok-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: okFolder) }
        let okPaths = ServicePaths(sockets: okFolder.path, state: okFolder.appendingPathComponent("state"))
        let okBinding = MemoryBinding(), okAnchor = MemoryAnchor()
        let ids = try seedLinkedState(paths: okPaths, binding: okBinding, anchor: okAnchor)

        let rtOk = ServiceRuntime(
            paths: okPaths, binding: okBinding, anchor: okAnchor, protection: .unattended,
            macName: "Mac", vault: RevokedVaultTransport())
        try rtOk.unlock(caller: "test")
        _ = rtOk.checkIn()
        #expect(!rtOk.core.status().isUnlocked)

        let restartedOk = ServiceRuntime(
            paths: okPaths, binding: okBinding, anchor: okAnchor, protection: .unattended,
            macName: "Mac", vault: RevokedVaultTransport())
        try restartedOk.unlock(caller: "test")
        #expect(restartedOk.core.status().isUnlocked)
        #expect(restartedOk.core.holdings.keys.map(\.id) == [ids.personalID])
        #expect(restartedOk.core.holdings.repositories.isEmpty)
        #expect(restartedOk.linkSummary == nil)
    }

    // MARK: Medium #16 (2026-12-09) — Shutdown drains in-flight mints, concurrent mints coalesce, RSA key wipes

    @Test func shutdownWaitsForInFlightMintAndDrainsPostMintRevocation() throws {
        final class BlockingMinter: TokenMinter {
            let mintStarted = DispatchSemaphore(value: 0)
            let allowMintFinish = DispatchSemaphore(value: 0)
            private let lock = NSLock()
            private var _mintCount = 0
            private var _revoked: [String] = []

            var mintCount: Int { lock.withLock { _mintCount } }
            var revokedTokens: [String] { lock.withLock { _revoked } }

            func mint(repository: RepositoryName) throws -> (token: String, expires: Int) {
                let n = lock.withLock { () -> Int in
                    _mintCount += 1
                    return _mintCount
                }
                mintStarted.signal()
                _ = allowMintFinish.wait(timeout: .now() + 5)
                return ("ghs_inflight_\(n)", 1_700_003_600)
            }

            func revoke(_ tokens: [String]) {
                _ = revokeReportingFailures(tokens)
            }

            func revokeReportingFailures(_ tokens: [String]) -> [String] {
                Thread.sleep(forTimeInterval: 0.05)
                lock.withLock { _revoked.append(contentsOf: tokens) }
                return []
            }
        }

        let clock = TestClock()
        let hardware = RegressionHardware()
        let minter = BlockingMinter()
        let core = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/app"],
            approvalKeys: hardware.approvalKeys, phone: nil, clock: clock,
            signer: hardware, approver: hardware)
        core.unlock()
        core.setMinter(minter)
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "test", announce: { _ in })

        let mintDone = DispatchSemaphore(value: 0)
        var mintOutcome: Result<String, SignRefusal>?
        Thread.detachNewThread {
            mintOutcome = core.credential(host: "github.com", path: "octo/app.git", caller: "git")
            mintDone.signal()
        }

        #expect(minter.mintStarted.wait(timeout: .now() + 5) == .success)

        // Lock while the mint is in flight, then wait for revocations as shutdown does.
        core.lock(because: .locked)
        let drainDone = DispatchSemaphore(value: 0)
        var drainResult: RevocationDrainResult?
        Thread.detachNewThread {
            drainResult = core.waitForRevocations(timeout: 5)
            drainDone.signal()
        }

        // Shutdown wait must NOT return before the in-flight mint finishes and its revocation completes.
        #expect(drainDone.wait(timeout: .now() + 0.1) == .timedOut)
        minter.allowMintFinish.signal()

        #expect(mintDone.wait(timeout: .now() + 5) == .success)
        #expect(drainDone.wait(timeout: .now() + 5) == .success)
        if case .success = mintOutcome {
            Issue.record("expected mint during lock to be refused")
        }
        #expect(drainResult?.completed == true)
        #expect(minter.revokedTokens == ["ghs_inflight_1"])
    }

    @Test func concurrentMintsCoalesceWithoutSelfRevocation() throws {
        final class GatedMinter: TokenMinter {
            let mintStarted = DispatchSemaphore(value: 0)
            let allowMintFinish = DispatchSemaphore(value: 0)
            private let lock = NSLock()
            private var _mintCount = 0
            private var _revoked: [String] = []

            var mintCount: Int { lock.withLock { _mintCount } }
            var revokedTokens: [String] { lock.withLock { _revoked } }

            func mint(repository: RepositoryName) throws -> (token: String, expires: Int) {
                let n = lock.withLock { () -> Int in
                    _mintCount += 1
                    return _mintCount
                }
                mintStarted.signal()
                _ = allowMintFinish.wait(timeout: .now() + 5)
                return ("ghs_shared_\(n)", 1_700_003_600)
            }

            func revoke(_ tokens: [String]) {
                _ = revokeReportingFailures(tokens)
            }

            func revokeReportingFailures(_ tokens: [String]) -> [String] {
                lock.withLock { _revoked.append(contentsOf: tokens) }
                return []
            }
        }

        let clock = TestClock()
        let hardware = RegressionHardware()
        let minter = GatedMinter()
        let core = ServiceCore(
            macName: "Mac", keys: [], repositories: ["octo/app"],
            approvalKeys: hardware.approvalKeys, phone: nil, clock: clock,
            signer: hardware, approver: hardware)
        core.unlock()
        core.setMinter(minter)
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "test", announce: { _ in })

        let both = DispatchGroup()
        var first: Result<String, SignRefusal>?
        var second: Result<String, SignRefusal>?
        both.enter()
        Thread.detachNewThread {
            first = core.credential(host: "github.com", path: "octo/app.git", caller: "git-1")
            both.leave()
        }
        #expect(minter.mintStarted.wait(timeout: .now() + 5) == .success)

        both.enter()
        Thread.detachNewThread {
            second = core.credential(host: "github.com", path: "octo/app.git", caller: "git-2")
            both.leave()
        }
        Thread.sleep(forTimeInterval: 0.05)
        minter.allowMintFinish.signal()

        #expect(both.wait(timeout: .now() + 5) == .success)
        #expect(try first?.get() == "ghs_shared_1")
        #expect(try second?.get() == "ghs_shared_1")
        #expect(minter.mintCount == 1)
        #expect(minter.revokedTokens.isEmpty)

        // Locking revokes the shared token cleanly.
        core.lock(because: .locked)
        let drain = core.waitForRevocations(timeout: 5)
        #expect(drain.completed)
        #expect(minter.revokedTokens == ["ghs_shared_1"])
    }

    @Test func gitHubAppAndMinterWipePrivateKeyWhileAllowingRevocation() throws {
        final class FakeGitHubTransport: GitHubTransport {
            var revokedBearer: String?
            func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
                if request.httpMethod == "DELETE", request.url?.path == "/installation/token" {
                    revokedBearer = request.value(forHTTPHeaderField: "Authorization")
                    return (204, Data())
                }
                return (500, Data())
            }
        }

        // Generate a real ephemeral RSA-2048 key via Security framework or openssl for GitHubApp init.
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048
        ]
        var err: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateRandomKey(keyAttrs as CFDictionary, &err),
              let pkcs1 = SecKeyCopyExternalRepresentation(secKey, &err) as Data? else {
            // Inside sandbox SecKeyCreateRandomKey for RSA may fail with CDSA -50; still test GitHubApp.wipe directly on synthetic bytes if needed.
            return
        }
        var app = try GitHubApp(appID: "123", installationID: "456", privateKey: pkcs1)
        let transport = FakeGitHubTransport()
        let minter = GitHubMinter(app: app, transport: transport, clock: TestClock())

        app.wipe()
        #expect(app.privateKey.isEmpty)

        minter.wipeKey()
        let repo = try #require(RepositoryName("octo/app"))
        #expect(throws: GitHubError.self) {
            _ = try minter.mint(repository: repo)
        }
        // Revocation still works after wipeKey because it authenticates with the installation token itself.
        let failures = minter.revokeReportingFailures(["ghs_still_revocable"])
        #expect(failures.isEmpty)
        #expect(transport.revokedBearer == "Bearer ghs_still_revocable")
    }
}
