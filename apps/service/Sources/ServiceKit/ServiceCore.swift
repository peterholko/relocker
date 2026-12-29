import Foundation
import RelockerCore
import RelockerLeases

/// Signs with a key's private half. The real one reaches the Secure Enclave; for a personal key
/// the key's own access control raises the system prompt, showing `reason`.
public protocol KeySigner {
    /// Returns the raw signature, r and s, 32 bytes each.
    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8]
}

/// Asks one of the Mac's approval keys to sign. The key's access control raises the system
/// prompt, showing `reason`; a refused or timed-out prompt throws.
public protocol MacApprover {
    func approve(_ bytes: Data, with approver: LeaseApprover, reason: String) throws -> [UInt8]
}

public struct LeaseStatus: Equatable {
    public let isUnlocked: Bool
    public let lease: ActiveLease?
    public let secondsLeft: Int?
    public let phoneName: String?
    /// Whether requests can go to that iPhone through your server, with nothing pasted.
    public var phoneTakesRequests = false
    /// Seconds since the service last reached your server, or nil if it hasn't since unlocking.
    public var secondsSinceCheckIn: Int? = nil
    /// Whether a lease over 24 hours could start now.
    public var linkIsHealthy = false
    /// Whether the service stays unlocked when the screen locks (a lease, or the window after one).
    public var keepsUnlockedWithScreen = false
    /// GitHub tokens the service asked GitHub to revoke and couldn't: copies may work until they
    /// expire, within the hour.
    public var failedRevocations = 0
}

public struct RevocationDrainResult: Equatable {
    public let completed: Bool
    public let failures: [String]
}

public enum UnlockOutcome: Equatable {
    case unlocked
    case alreadyUnlocked
    case cancelledByLock
}

/// The service's decisions in one place: which keys exist, whether a lease is running, and what
/// each request gets. Sockets call in; hardware is reached through `KeySigner` and `MacApprover`.
/// Every decision is made on one queue. Prompts are waited for off it, so a prompt nobody
/// answers doesn't stop agents signing under a lease.
public final class ServiceCore {
    private let queue = DispatchQueue(label: "relocker.service.core")
    private let clock: ServiceClock
    private let signer: KeySigner
    private let approver: MacApprover
    private let companion: PromptCompanion
    private let log: (String) -> Void
    private let onEvent: (LeaseEvent) -> Void
    /// Persists durable state changes synchronously inside `queue`, serialized with the mutation.
    /// Throwing prevents acknowledgement of the change; revocation failures also lock the service.
    public var onPersist: (Holdings) throws -> Void = { _ in }
    /// Called inside `queue` when a security-sensitive removal/revocation could not be persisted,
    /// before locking, so the runtime can invalidate the stale sealed file's generation anchor.
    public var onRevocationPersistFailure: () -> Void = {}
    /// Called outside `queue` after a durable change succeeded (for best-effort side effects like ssh_config).
    public var onAfterChange: () -> Void = {}
    /// Called with the name of each thing worth a line in the web app's activity list. It may be
    /// called from the core's own queue, so it must return at once and never call back in.
    public var onAudit: (String) -> Void = { _ in }

    private var keys: [KeyRecord]
    private var repositories: [String]
    private var approvalKeys: MacApprovalKeys?
    private var phone: PhoneEnrollment?
    private var gate = PromptGate()
    private var book: LeaseBook!
    private final class PendingMint {
        let epoch: UInt64
        let done = DispatchGroup()
        var result: Result<String, SignRefusal> = .failure(.noLease)

        init(epoch: UInt64) {
            self.epoch = epoch
            done.enter()
        }
    }

    /// Makes GitHub tokens. Nil while locked, and when no GitHub App was imported.
    private var minter: TokenMinter?
    /// Live tokens handed out under the current lease, by lowercased repository. None outlive the lease.
    private var tokens: [String: [(token: String, expires: Int)]] = [:]
    /// Coalesces concurrent cold-cache mints for the same repository under the same policy epoch.
    private var pendingMints: [String: PendingMint] = [:]
    /// Invalidates a signature that was authorized before a lock or lease change.
    private var authorizationEpoch: UInt64 = 0
    /// Invalidates an in-flight GitHub token mint when the App, allowlist, lease or lock changes.
    private var githubPolicyEpoch: UInt64 = 0
    /// Incremented on every lock request (even while already locked) so pending unlocks cannot finish afterwards.
    private var lockGeneration: UInt64 = 0
    /// Tracks in-flight `minter.mint()` calls so orderly shutdown waits for post-mint revocations too.
    private let inFlightMints = DispatchGroup()
    /// Tracks queued GitHub token revocations so orderly shutdown can wait a bounded window.
    private let revocations = DispatchGroup()
    private let revocationLock = NSLock()
    private var revocationFailures: [String] = []

    public init(
        macName: String, keys: [KeyRecord], repositories: [String], approvalKeys: MacApprovalKeys?, phone: PhoneEnrollment?,
        clock: ServiceClock = SystemClock(), signer: KeySigner, approver: MacApprover, companion: PromptCompanion = NoCompanion(),
        log: @escaping (String) -> Void = { _ in }, onEvent: @escaping (LeaseEvent) -> Void = { _ in }
    ) {
        self.clock = clock
        self.signer = signer
        self.approver = approver
        self.companion = companion
        self.log = log
        self.onEvent = onEvent
        self.keys = keys
        self.repositories = repositories
        self.approvalKeys = approvalKeys
        self.phone = phone
        book = LeaseBook(
            clock: clock, macName: macName,
            allowedRepositories: { [unowned self] in self.repositories },
            allowedHosts: { [unowned self] in self.agentHosts },
            approvalKeys: { [unowned self] in self.approvalKeys },
            phone: { [unowned self] in self.phone })
    }

    /// Every way in an agent SSH key offers: server, account and key. Only these can be in a lease.
    private var agentHosts: [LeaseHost] {
        keys.flatMap(LeaseHost.offered(by:))
    }

    private func emit(_ events: [LeaseEvent]) {
        for event in events {
            authorizationEpoch &+= 1
            githubPolicyEpoch &+= 1
            switch event {
            case let .started(lease):
                log("lease started until \(lease.end), approved by \(lease.approver.rawValue)")
                onAudit("lease.started")
            case let .ended(reason):
                log("lease ended: \(reason)")
                onAudit("lease.ended")
                revokeTokens()
            case .locked:
                lockGeneration &+= 1
                revokeTokens()
                minter?.wipeKey()
                minter = nil
                pendingMints = [:]
                // Locked means nothing is known any more: the records go with the keys.
                keys = []
                repositories = []
                approvalKeys = nil
                phone = nil
                log("locked")
            }
            onEvent(event)
        }
    }

    private func enqueueRevocation(_ tokensToRevoke: [String], using minter: TokenMinter?) {
        guard !tokensToRevoke.isEmpty, let minter else { return }
        let group = revocations
        let failureLock = revocationLock
        let logger = log
        group.enter()
        // A caller may synchronously wait for this group during shutdown. A global-queue worker
        // can be starved by other blocking work, leaving the revocation unstarted until after the
        // timeout. Capture `group` strongly so deallocation never races an active `leave()`.
        Thread.detachNewThread { [weak self] in
            defer { group.leave() }
            let failures = minter.revokeReportingFailures(tokensToRevoke)
            guard !failures.isEmpty else { return }
            if let self {
                failureLock.withLock { self.revocationFailures.append(contentsOf: failures) }
            }
            let count = failures.count
            logger(
                "warning: \(count) GitHub token revocation\(count == 1 ? "" : "s") failed (\(failures[0])); "
                    + "handed-out tokens may remain valid up to 1 hour until expiry")
        }
    }

    /// Forgets the lease's tokens and tells GitHub to stop honouring them. GitHub is told off
    /// the queue: a slow answer mustn't hold up anything else. Orderly shutdown waits a bounded
    /// window via `waitForRevocations(timeout:)`.
    private func revokeTokens() {
        let old = tokens.values.flatMap { $0.map(\.token) }
        tokens = [:]
        pendingMints = [:]
        enqueueRevocation(old, using: minter)
    }

    /// Gives in-flight mints and queued GitHub token revocations a shared bounded window to finish
    /// before exiting, and drains any failures recorded so the caller can report them to the owner.
    public func waitForRevocations(timeout: TimeInterval = 5) -> RevocationDrainResult {
        let deadline = DispatchTime.now() + timeout
        let mintsDone = inFlightMints.wait(timeout: deadline) == .success
        let revocationsDone = revocations.wait(timeout: deadline) == .success
        let failures = revocationLock.withLock { () -> [String] in
            defer { revocationFailures.removeAll() }
            return revocationFailures
        }
        return RevocationDrainResult(completed: mintsDone && revocationsDone, failures: failures)
    }

    private func currentHoldings() -> Holdings {
        Holdings(keys: keys, repositories: repositories, phone: phone)
    }

    /// Persists the current in-memory holdings serialized on `queue` (used for non-structural metadata updates).
    public func persistCurrentHoldings() throws {
        try queue.sync {
            guard book.isUnlocked else { return }
            try onPersist(currentHoldings())
        }
    }

    private func failRevocationPersistence(_ description: String, error: Error) -> LeaseError {
        onRevocationPersistFailure()
        lockGeneration &+= 1
        authorizationEpoch &+= 1
        githubPolicyEpoch &+= 1
        emit(book.lock(because: .locked))
        log("error: \(description) couldn't be saved (\(error)); locked to deny stale authority")
        return LeaseError("\(description) couldn't be saved (\(error)). Relocker has locked; verify the state file before unlocking again.")
    }

    // MARK: The credentials socket

    public func setMinter(_ minter: TokenMinter?) {
        queue.sync {
            let oldMinter = self.minter
            let oldTokens = tokens.values.flatMap { $0.map(\.token) }
            tokens = [:]
            pendingMints = [:]
            githubPolicyEpoch &+= 1
            self.minter = minter
            oldMinter?.wipeKey()
            enqueueRevocation(oldTokens, using: oldMinter)
        }
    }

    /// Replaces the GitHub App minter and repository allowlist atomically: persists first, revokes
    /// displaced cached tokens, and narrows or ends any active lease so removed repositories lose
    /// access immediately. Call `authorize` first.
    public func replaceGitHubApp(
        minter newMinter: TokenMinter?, repositories newRepositories: [String], replacingExisting: Bool,
        beforePersist: () -> Void = {}, rollback: () -> Void = {}
    ) throws {
        try queue.sync {
            guard book.isUnlocked else { throw LeaseError("Relocker locked while that was under way.") }
            let oldMinter = self.minter
            let oldRepositories = self.repositories
            let oldTokens = self.tokens
            self.repositories = newRepositories
            beforePersist()
            do {
                try onPersist(currentHoldings())
            } catch {
                if replacingExisting {
                    // Fail closed if replacing/narrowing an existing App could not be durably saved.
                    self.tokens = [:]
                    self.pendingMints = [:]
                    enqueueRevocation(oldTokens.values.flatMap { $0.map(\.token) }, using: oldMinter)
                    throw failRevocationPersistence("The GitHub App change", error: error)
                }
                self.repositories = oldRepositories
                rollback()
                throw LeaseError("The GitHub App couldn't be saved: \(error)")
            }
            self.minter = newMinter
            authorizationEpoch &+= 1
            githubPolicyEpoch &+= 1
            self.pendingMints = [:]
            if replacingExisting {
                // Reimporting replaces the App/installation: drop and revoke every cached token from the old minter.
                self.tokens = [:]
                oldMinter?.wipeKey()
                enqueueRevocation(oldTokens.values.flatMap { $0.map(\.token) }, using: oldMinter)
            } else {
                let allowed = Set(newRepositories.map { $0.lowercased() })
                var displaced: [String] = []
                for (repo, entries) in self.tokens where !allowed.contains(repo) {
                    displaced.append(contentsOf: entries.map(\.token))
                    self.tokens.removeValue(forKey: repo)
                }
                enqueueRevocation(displaced, using: oldMinter ?? newMinter)
            }
            emit(book.enforceAllowedPolicy())
        }
        onAfterChange()
    }

    /// Replaces the repositories a lease may name, narrowing or ending any affected active lease
    /// and revoking cached tokens for removed repositories. Call `authorize` first.
    public func setRepositories(_ repositories: [String]) throws {
        try queue.sync {
            guard book.isUnlocked else { throw LeaseError("Relocker locked while that was under way.") }
            let previous = self.repositories
            let allowed = Set(repositories.map { $0.lowercased() })
            let removedAny = previous.contains { !allowed.contains($0.lowercased()) }
            self.repositories = repositories
            do {
                try onPersist(currentHoldings())
            } catch {
                if removedAny {
                    throw failRevocationPersistence("The repository update", error: error)
                }
                self.repositories = previous
                throw LeaseError("The repository list couldn't be saved: \(error)")
            }
            authorizationEpoch &+= 1
            githubPolicyEpoch &+= 1
            self.pendingMints = [:]
            var displaced: [String] = []
            for (repo, entries) in self.tokens where !allowed.contains(repo) {
                displaced.append(contentsOf: entries.map(\.token))
                self.tokens.removeValue(forKey: repo)
            }
            enqueueRevocation(displaced, using: self.minter)
            emit(book.enforceAllowedPolicy())
        }
        onAfterChange()
    }

    /// A token for the one repository git asked about: only during a lease that names it and only
    /// while the current GitHub App allowlist still includes it, good for an hour, and limited to that repository.
    public func credential(host: String, path: String, caller: Caller) -> Result<String, SignRefusal> {
        guard let wanted = RepositoryName(host: host, path: path) else {
            return .failure(SignRefusal("Relocker only gives credentials for repositories on github.com."))
        }
        enum Step {
            case held(String)
            case wait(PendingMint)
            case mint(RepositoryName, TokenMinter, UInt64, PendingMint)
            case refuse(SignRefusal)
        }
        let step: Step = queue.sync {
            emit(book.tick())
            guard book.isUnlocked else { return .refuse(.locked) }
            guard let lease = book.active else { return .refuse(.noLease) }
            guard self.repositories.contains(where: { wanted.matches($0) }),
                  let leased = lease.repositories.first(where: { wanted.matches($0) }),
                  let repository = RepositoryName(leased)
            else {
                return .refuse(SignRefusal("Relocker: \(wanted.full) isn't in the current lease. Ask for it with `relocker lease renew --repos`.", reason: .scopeDenied))
            }
            let key = repository.full.lowercased()
            // A token with less than five minutes left is replaced, so a push doesn't die halfway.
            if let held = tokens[key]?.last, held.expires - clock.wall > 300 { return .held(held.token) }
            if let pending = pendingMints[key], pending.epoch == githubPolicyEpoch {
                return .wait(pending)
            }
            guard let minter else {
                return .refuse(SignRefusal("Relocker has no GitHub App to make tokens with. Import one with `relocker github-app import`."))
            }
            let pending = PendingMint(epoch: githubPolicyEpoch)
            pendingMints[key] = pending
            inFlightMints.enter()
            return .mint(repository, minter, githubPolicyEpoch, pending)
        }
        switch step {
        case let .refuse(refusal):
            log("no token for \(caller): \(refusal)")
            return .failure(refusal)
        case let .held(token):
            return .success(token)
        case let .wait(pending):
            pending.done.wait()
            return pending.result
        case let .mint(repository, minter, epoch, pending):
            let key = repository.full.lowercased()
            let outcome: Result<String, SignRefusal>
            do {
                let minted = try minter.mint(repository: repository)
                // The lease, GitHub App, or allowlist may have changed while GitHub was answering.
                // Recheck current policy and epoch; revoke the token instead of handing it out if revoked.
                let stillAllowed = queue.sync { () -> Bool in
                    if pendingMints[key] === pending { pendingMints.removeValue(forKey: key) }
                    emit(book.tick())
                    guard book.isUnlocked,
                          githubPolicyEpoch == epoch,
                          self.repositories.contains(where: { repository.matches($0) }),
                          let lease = book.active,
                          lease.repositories.contains(where: { repository.matches($0) })
                    else { return false }
                    // Retain earlier live tokens for this lease (rather than revoking them mid-push);
                    // all of them are revoked together when the lease ends, locks, or drops the repo.
                    var list = (tokens[key] ?? []).filter { $0.expires > clock.wall }
                    list.append(minted)
                    tokens[key] = list
                    return true
                }
                if stillAllowed {
                    log("token issued to \(caller) for \(repository.full)")
                    onAudit("github.token_minted")
                    outcome = .success(minted.token)
                } else {
                    enqueueRevocation([minted.token], using: minter)
                    outcome = .failure(.noLease)
                }
            } catch {
                queue.sync {
                    if pendingMints[key] === pending { pendingMints.removeValue(forKey: key) }
                }
                log("no token for \(caller): \(error)")
                outcome = .failure(SignRefusal("Relocker: \(error)"))
            }
            pending.result = outcome
            pending.done.leave()
            // Leave AFTER any post-mint revocation has already entered `revocations`.
            inFlightMints.leave()
            return outcome
        }
    }

    // MARK: What the service holds

    /// Monotonic counter bumped on every lock request (including while already locked).
    public var currentLockGeneration: UInt64 {
        queue.sync { lockGeneration }
    }

    /// Puts in place what the sealed state held, and unlocks. Called once the service's key has
    /// been opened.
    public func load(keys: [KeyRecord], repositories: [String], approvalKeys: MacApprovalKeys?, phone: PhoneEnrollment?) {
        queue.sync {
            authorizationEpoch &+= 1
            githubPolicyEpoch &+= 1
            self.keys = keys
            self.repositories = repositories
            self.approvalKeys = approvalKeys
            self.phone = phone
            book.unlock()
        }
    }

    /// Atomically verifies no lock landed since `expectedLockGeneration` and the service is still
    /// locked, runs `install` to install runtime hardware keys, loads state and marks the service
    /// unlocked. Refuses to overwrite an already-unlocked service or finish after a lock.
    public func completeUnlock(
        expectedLockGeneration: UInt64,
        keys: [KeyRecord],
        repositories: [String],
        approvalKeys: MacApprovalKeys?,
        phone: PhoneEnrollment?,
        minter: TokenMinter?,
        install: () -> Void
    ) -> UnlockOutcome {
        queue.sync {
            guard lockGeneration == expectedLockGeneration else { return .cancelledByLock }
            guard !book.isUnlocked else { return .alreadyUnlocked }
            authorizationEpoch &+= 1
            githubPolicyEpoch &+= 1
            install()
            self.keys = keys
            self.repositories = repositories
            self.approvalKeys = approvalKeys
            self.phone = phone
            self.minter = minter
            book.unlock()
            return .unlocked
        }
    }

    /// Serializes a server-initiated revocation wipe on `queue` alongside all other mutations and
    /// locks with `.revoked`. If `perform` throws (storage could not persist the wiped state),
    /// invalidates the stale sealed file's external anchor before locking so revoked agent keys
    /// cannot reload on restart.
    @discardableResult
    public func performRevocationWipe(_ perform: (_ holdings: Holdings) throws -> Bool) -> Bool {
        queue.sync {
            guard book.isUnlocked else { return false }
            let applied: Bool
            do {
                applied = try perform(currentHoldings())
            } catch {
                onRevocationPersistFailure()
                lockGeneration &+= 1
                authorizationEpoch &+= 1
                githubPolicyEpoch &+= 1
                emit(book.lock(because: .revoked))
                log("error: the wiped state couldn't be saved (\(error)); locked and invalidated stale state so revoked agent keys can't reload")
                return true
            }
            guard applied else { return false }
            lockGeneration &+= 1
            authorizationEpoch &+= 1
            githubPolicyEpoch &+= 1
            emit(book.lock(because: .revoked))
            return true
        }
    }

    public struct Holdings: Equatable {
        public let keys: [KeyRecord]
        public let repositories: [String]
        public let phone: PhoneEnrollment?
    }

    /// What is held now, for saving and for `relocker ssh list`.
    public var holdings: Holdings {
        queue.sync { Holdings(keys: keys, repositories: repositories, phone: phone) }
    }

    private static func isPlainName(_ name: String) -> Bool {
        (1...64).contains(name.count) && name == name.trimmingCharacters(in: .whitespaces)
            && name.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value != 0x7f && !$0.properties.isDefaultIgnorableCodePoint }
    }

    /// A name the asker chose and the owner will read inside a prompt: short, and made of letters,
    /// digits, spaces and a few marks. It can't close a quotation, start a sentence of its own, or
    /// change how the words around it are drawn.
    static func isShownName(_ name: String) -> Bool {
        guard (1...32).contains(name.unicodeScalars.count), name == name.trimmingCharacters(in: .whitespaces) else { return false }
        return name.unicodeScalars.allSatisfy { scalar in
            if " -_'()\u{2019}".unicodeScalars.contains(scalar) { return true }
            guard !scalar.properties.isDefaultIgnorableCodePoint else { return false }
            switch scalar.properties.generalCategory {
            case .uppercaseLetter, .lowercaseLetter, .titlecaseLetter, .otherLetter, .decimalNumber: return true
            default: return false
            }
        }
    }

    /// Asks the owner to approve a change to what the service holds: the password-only approval
    /// key signs a description of it, behind its system prompt. Every key and server change goes
    /// through here first. `fields` is what is being changed, old and new, as the prompt shows it.
    /// `title` heads the window beside the prompt, and isn't signed.
    public func authorize(_ summary: String, title: String, fields: [(String, String)], caller: Caller, announce: (String) -> Void) throws {
        guard queue.sync(execute: { book.isUnlocked }) else { throw LeaseError("Relocker is locked. Unlock it first.", reason: .locked) }
        let code = String(format: "%06d", Int.random(in: 0..<1_000_000))
        announce(code)
        let json = JSONValue.object([("change", .string(summary)), ("code", .string(code))] + fields.map { ($0.0, JSONValue.string($0.1)) })
        let bytes = Data(Array("relocker-management-v1".utf8) + [0] + Array(json.stringified().utf8))
        let request = PromptRequest.change(title: title, summary: summary, fields: fields, code: code, caller: caller)
        let signature = try prompting(request) { try approver.approve(bytes, with: .macPassword, reason: $0) }
        try queue.sync {
            guard let approvalKeys, Signatures.approvalVerifies(signature, over: bytes, publicKey: approvalKeys.password) else {
                throw LeaseError("The approval didn't verify.")
            }
            log("approved for \(caller): \(summary)")
        }
    }

    /// Adds a key that was just made, persisting atomically and rolling back if saving fails. Call `authorize` first.
    public func add(_ record: KeyRecord, beforePersist: () throws -> Void = {}, rollback: () -> Void = {}) throws {
        try queue.sync {
            guard book.isUnlocked else { throw LeaseError("Relocker locked while that was under way.") }
            guard Self.isPlainName(record.name) else { throw LeaseError("A key's name must be plain text, at most 64 characters.") }
            guard !keys.contains(where: { $0.name == record.name || $0.id == record.id }) else { throw LeaseError("There is already a key called \(record.name).") }
            keys.append(record)
            do {
                try beforePersist()
                try onPersist(currentHoldings())
            } catch {
                keys.removeAll { $0.id == record.id }
                rollback()
                throw LeaseError("The key couldn't be saved: \(error)")
            }
        }
        onAfterChange()
    }

    public func key(named name: String) throws -> KeyRecord {
        try queue.sync {
            guard let key = keys.first(where: { $0.name == name }) else { throw LeaseError("There is no key called \(name).") }
            return key
        }
    }

    /// Removes a key's record and persists durably. Call `authorize` first. Narrowed leases drop
    /// servers that belonged to the key; a failed save locks the service and invalidates stale state.
    public func removeKey(id: String, beforePersist: () -> Void = {}) throws {
        try queue.sync {
            guard book.isUnlocked else { throw LeaseError("Relocker locked while that was under way.") }
            keys.removeAll { $0.id == id }
            beforePersist()
            authorizationEpoch &+= 1
            emit(book.enforceAllowedPolicy())
            do {
                try onPersist(currentHoldings())
            } catch {
                throw failRevocationPersistence("Removing the key", error: error)
            }
        }
        onAfterChange()
    }

    /// Replaces the servers a key knows and persists durably. Call `authorize` first.
    public func setHosts(
        _ hosts: [PinnedHost], forKey id: String, isRemoval: Bool = false,
        beforePersist: () -> Void = {}, rollback: () -> Void = {}
    ) throws {
        try queue.sync {
            guard book.isUnlocked else { throw LeaseError("Relocker locked while that was under way.") }
            guard let index = keys.firstIndex(where: { $0.id == id }) else { throw LeaseError("That key is gone.") }
            let old = keys[index]
            guard hosts.allSatisfy({ Self.isPlainName($0.name) }) else { throw LeaseError("A server's name must be plain text, at most 64 characters.") }
            guard Set(hosts.map(\.name)).count == hosts.count else { throw LeaseError("Two servers can't share a name.") }
            let updated: KeyRecord
            do {
                updated = try KeyRecord(
                    id: old.id, name: old.name, kind: old.kind, purposes: old.purposes, publicBlob: old.publicBlob, hosts: hosts,
                    allowForwarding: old.allowForwarding, allowUnbound: old.allowUnbound)
            } catch {
                throw LeaseError("\(error)")
            }
            keys[index] = updated
            beforePersist()
            if isRemoval {
                authorizationEpoch &+= 1
                emit(book.enforceAllowedPolicy())
            }
            do {
                try onPersist(currentHoldings())
            } catch {
                if isRemoval {
                    throw failRevocationPersistence("Removing the server", error: error)
                }
                keys[index] = old
                rollback()
                throw LeaseError("The server change couldn't be saved: \(error)")
            }
        }
        onAfterChange()
    }

    // MARK: The signing socket

    public func visibleKeys() -> [KeyRecord] {
        queue.sync {
            emit(book.tick())
            return Policy.visibleKeys(keys, lease: book.active?.cover)
        }
    }

    /// Decides a sign request and, if it is allowed, signs. Returns the SSH signature blob.
    public func sign(keyBlob: [UInt8], data: [UInt8], flags: UInt32, connection: ConnectionState, caller: Caller) -> Result<[UInt8], SignRefusal> {
        let (decision, epoch): (Result<SignGrant, SignRefusal>, UInt64) = queue.sync {
            emit(book.tick())
            let decision = Policy.decide(keyBlob: keyBlob, data: data, flags: flags, keys: keys, connection: connection, lease: book.active?.cover)
            if case let .success(grant) = decision, grant.needsPresence, !gate.begin(now: clock.continuous) {
                return (.failure(SignRefusal("Another prompt is waiting, or too many were refused. Try again in a few minutes.")), authorizationEpoch)
            }
            return (decision, authorizationEpoch)
        }
        switch decision {
        case let .failure(refusal):
            log("refused for \(caller): \(refusal)")
            onAudit("ssh.refused")
            return .failure(refusal)
        case let .success(grant):
            // A personal key raises its own prompt, and gets the window beside it. An agent key
            // signing under a lease raises nothing, and shows nothing.
            let request = grant.needsPresence ? PromptRequest.keyUse(grant, caller: caller) : nil
            let close = request.map { companion.show($0, seconds: Self.promptSeconds) } ?? {}
            let result = Result { try signer.sign(with: grant.key, data: data, reason: request?.reason) }
            close()
            if grant.needsPresence {
                let approved = (try? result.get()) != nil
                queue.sync { gate.finish(approved: approved, now: clock.continuous) }
            }
            do {
                let blob = try SSHPublicKey.p384SignatureBlob(rawSignature: try result.get())
                let stillAllowed = queue.sync { () -> Bool in
                    emit(book.tick())
                    guard authorizationEpoch == epoch, book.isUnlocked else { return false }
                    if case let .success(current) = Policy.decide(
                        keyBlob: keyBlob, data: data, flags: flags, keys: keys, connection: connection, lease: book.active?.cover
                    ) {
                        return current == grant
                    }
                    return false
                }
                guard stillAllowed else {
                    log("not signed for \(caller): \(grant.summary) (the service locked or its permissions changed)")
                    return .failure(SignRefusal("Relocker locked or its permissions changed while signing. Try again."))
                }
                log("signed for \(caller): \(grant.summary)")
                onAudit("ssh.signed")
                return .success(blob)
            } catch {
                log("not signed for \(caller): \(grant.summary) (\(error))")
                return .failure(SignRefusal("The signature wasn't made: \(error)"))
            }
        }
    }

    // MARK: The approvals socket

    public func status() -> LeaseStatus {
        queue.sync {
            emit(book.tick())
            let enrolled = try? book.enrolledPhone()
            return LeaseStatus(
                isUnlocked: book.isUnlocked, lease: book.active, secondsLeft: book.secondsLeft, phoneName: enrolled?.name,
                phoneTakesRequests: enrolled?.relay != nil,
                secondsSinceCheckIn: book.secondsSinceCheckIn, linkIsHealthy: book.linkIsHealthy,
                keepsUnlockedWithScreen: book.isUnlocked && !book.locksWithScreen(),
                failedRevocations: revocationLock.withLock { revocationFailures.count })
        }
    }

    /// Servers are named as the owner named them at the Mac. A name that could mean two ways in
    /// (two servers, two accounts or two agent keys) is refused rather than guessed at.
    private func hosts(named names: [String]) throws -> [LeaseHost] {
        try names.map { name in
            let matches = agentHosts.filter { $0.name == name }
            guard let match = matches.first else {
                let recordedWithoutAccount = keys.contains { $0.kind == .agentSSH && $0.hosts.contains { $0.name == name && $0.user == nil } }
                if recordedWithoutAccount {
                    throw LeaseError(
                        "\(name) was added before Relocker recorded which account an agent signs in as, so it can't be leased. "
                            + "Add it again at the Mac: `relocker host rm \(name)`, then `relocker host add \(name) <user>@<address>`.")
                }
                throw LeaseError("\(name) isn't a server the agent SSH key knows.", reason: .scopeDenied)
            }
            guard Set(matches).count == 1 else { throw LeaseError("\(name) could mean more than one server, account or key. Rename one at the Mac.") }
            return match
        }
    }

    public func makeRequest(repositories: [String]?, hostNames: [String]?, seconds: Int?, caller: Caller) throws -> LeaseRequest {
        try queue.sync {
            emit(book.tick())
            let length = seconds ?? LeaseLimits.standard
            let request = try book.makeRequest(
                repositories: repositories, hosts: try hostNames.map(hosts(named:)), duration: length,
                warnings: length > LeaseLimits.long ? [LeaseLimits.longWarning] : [])
            log("lease request made for \(caller)")
            return request
        }
    }

    /// The iPhone that may approve leases, if its record still holds.
    var enrolledPhone: PhoneEnrollment? {
        queue.sync { try? book.enrolledPhone() }
    }

    /// The last request for the iPhone, by its number, and how it stands. Nil before the first.
    public var lastRequest: (nonce: [UInt8], standing: RequestStanding)? {
        queue.sync {
            emit(book.tick())
            return book.lastRequest
        }
    }

    public func standing(of nonce: [UInt8]) -> RequestStanding {
        queue.sync {
            emit(book.tick())
            return book.standing(of: nonce)
        }
    }

    func declineRequest(_ nonce: [UInt8]) {
        queue.sync {
            book.declineRequest(nonce)
            log("lease request declined on the iPhone")
        }
    }

    public func accept(approvalLine: String, caller: Caller) throws -> ActiveLease {
        try queue.sync {
            let events = try book.accept(approvalLine: approvalLine)
            emit(events)
            guard case let .started(lease)? = events.last else { throw LeaseError("The lease didn't start.") }
            log("iPhone approval handed in by \(caller)")
            return lease
        }
    }

    // MARK: The management socket

    /// A line for the service's log from outside the core.
    public func note(_ line: String) {
        log(line)
    }

    /// The service reached your server and wasn't told this Mac is revoked. A lease over 24
    /// hours ends when this hasn't happened for six.
    public func noteCheckIn() {
        queue.sync { book.noteCheckIn() }
    }

    public func unlock() {
        queue.sync {
            authorizationEpoch &+= 1
            book.unlock()
        }
    }

    public func lock(because reason: LeaseEnd) {
        queue.sync {
            // Invalidate any pending unlock even if the service is already locked.
            lockGeneration &+= 1
            authorizationEpoch &+= 1
            githubPolicyEpoch &+= 1
            emit(book.lock(because: reason))
        }
    }

    /// Whether the service should lock now that the screen has.
    public func screenLocked() {
        queue.sync {
            emit(book.tick())
            if book.locksWithScreen() {
                lockGeneration &+= 1
                emit(book.lock(because: .locked))
            }
        }
    }

    static func describe(_ seconds: Int) -> String {
        func counted(_ number: Int, _ unit: String) -> String { "\(number) \(unit)\(number == 1 ? "" : "s")" }
        return seconds % 86_400 == 0 ? counted(seconds / 86_400, "day") : seconds % 3_600 == 0 ? counted(seconds / 3_600, "hour") : counted(seconds / 60, "minute")
    }

    /// How long the window beside a prompt may stay up: the prompt's own minute, and the time the
    /// Secure Enclave call is given after it. The window goes sooner, when the prompt does.
    static let promptSeconds = 60 + Int(EnclaveCalls.promptGrace)

    /// Runs a prompt: one at a time, and none for a while after three refusals. While `body`
    /// waits for the owner, the window beside the prompt explains `request`; it goes when `body`
    /// returns or throws. `body` gets the reason to hand to macOS.
    public func prompting<T>(_ request: PromptRequest, _ body: (_ reason: String) throws -> T) throws -> T {
        try prompting(preparing: { request }, body)
    }

    /// As `prompting(_:_:)`, for a prompt whose words take work that belongs behind the same gate:
    /// a lease's look at GitHub. A refusal from the gate shows nothing.
    func prompting<T>(preparing prepare: () throws -> PromptRequest, _ body: (_ reason: String) throws -> T) throws -> T {
        guard queue.sync(execute: { gate.begin(now: clock.continuous) }) else {
            throw LeaseError("Another prompt is waiting, or too many were refused. Try again in a few minutes.")
        }
        let result = Result { () throws -> T in
            let request = try prepare()
            let close = companion.show(request, seconds: Self.promptSeconds)
            defer { close() }
            return try body(request.reason)
        }
        queue.sync { gate.finish(approved: (try? result.get()) != nil, now: clock.continuous) }
        return try result.get()
    }

    /// Starts a lease at the Mac. The service writes the prompt itself, from the request, with a
    /// short code that `announce` hands back to the command first: the owner approves only a
    /// prompt whose code matches the one in their terminal.
    ///
    /// Before the prompt, the repositories' rules are read from GitHub. What falls short goes to
    /// `notes`, for the terminal, and into the prompt. The check never stops a lease: you decide.
    public func startLease(
        repositories: [String], hostNames: [String], seconds: Int?, caller: Caller, announce: (String) -> Void, notes report: ([String]) -> Void = { _ in }
    ) throws -> ActiveLease {
        let (terms, minter) = try queue.sync { () -> (LeaseTerms, TokenMinter?) in
            emit(book.tick())
            return (try book.terms(repositories: repositories, hosts: try hosts(named: hostNames), duration: seconds ?? LeaseLimits.standard), self.minter)
        }
        let approver = LeaseBook.approver(for: terms)
        // One at a time, and none for a while after three refusals. The check of the
        // repositories sits behind the same gate as the prompt, so a program asking for leases
        // in a loop gets three questions to GitHub in ten minutes, not one per try.
        let signature = try prompting(preparing: { () -> PromptRequest in
            // Off the queue: GitHub can be slow, and agents under a running lease mustn't wait for it.
            let notes = (terms.end - terms.start > LeaseLimits.long ? [LeaseLimits.longWarning] : [])
                + (minter?.notes(on: terms.repositories.compactMap(RepositoryName.init)) ?? [])
            if !notes.isEmpty {
                notes.forEach { log("lease check for \(caller): \($0)") }
                report(notes)
            }
            let code = String(format: "%06d", Int.random(in: 0..<1_000_000))
            announce(code)
            let end = Date(timeIntervalSince1970: TimeInterval(terms.end)).formatted(date: .abbreviated, time: .shortened)
            // The code comes before the notes, so that a long list can't push it out of the prompt.
            return PromptRequest.lease(
                length: Self.describe(terms.end - terms.start), until: end, repositories: terms.repositories, servers: terms.hosts.map { "\($0.user)@\($0.name)" },
                notes: notes, code: code, caller: caller)
        }) { try self.approver.approve(terms.signingBytes, with: approver, reason: $0) }
        return try queue.sync {
            let events = try book.start(terms, signature: signature, by: approver)
            emit(events)
            guard case let .started(lease)? = events.last else { throw LeaseError("The lease didn't start.") }
            return lease
        }
    }

    /// Enrolls the iPhone that may approve leases. The prompt shows the key's fingerprint, to
    /// compare with the iPhone's screen, and a code, to compare with the terminal that asked. It
    /// needs the Mac password. `announce` hands both to the command before the prompt appears.
    ///
    /// This is enrolling by a pasted key line. The iPhone can then approve by pasting only.
    public func enrollPhone(keyLine: String, name: String, caller: Caller, announce: (_ fingerprint: String, _ code: String) -> Void) throws -> String {
        let phoneKey: [UInt8]
        do {
            phoneKey = try PhoneApprovalKey.parse(line: keyLine)
        } catch {
            throw LeaseError("\(error)")
        }
        return try enrollPhone(
            key: phoneKey, relay: nil, fingerprint: PhoneApprovalKey.fingerprint(publicKey: phoneKey), name: name, caller: caller, announce: announce)
    }

    /// Enrolls the iPhone whose keys came from your server. `typed` is their fingerprint, typed by
    /// the owner from the iPhone's screen: what stops a server from putting its own keys in. The
    /// device's name is only where to send a request, which nobody but the iPhone can read.
    func enrollPhone(
        offer: PhoneOffer, deviceID: String, typed: String, name: String, caller: Caller, announce: (_ fingerprint: String, _ code: String) -> Void
    ) throws -> String {
        let matches: Bool
        do {
            matches = try offer.matches(typed: typed)
        } catch {
            throw LeaseError("\(error)")
        }
        guard matches else {
            throw LeaseError(
                "The keys your server has don't have that fingerprint, so nothing was enrolled. Look at the iPhone again and type it once more. "
                    + "If it still doesn't match, the server is not giving this Mac your iPhone's keys: don't enroll.")
        }
        return try enrollPhone(
            key: offer.approvalKey, relay: PhoneEnrollment.Relay(sealingKey: offer.sealingKey, deviceID: deviceID), fingerprint: offer.fingerprint,
            name: name, caller: caller, announce: announce)
    }

    private func enrollPhone(
        key phoneKey: [UInt8], relay: PhoneEnrollment.Relay?, fingerprint: String, name: String, caller: Caller,
        announce: (_ fingerprint: String, _ code: String) -> Void
    ) throws -> String {
        guard Self.isShownName(name) else {
            throw LeaseError("The iPhone's name can hold letters, digits, spaces and - _ ' ( ) only, and at most 32 characters.")
        }
        guard queue.sync(execute: { book.isUnlocked }) else { throw LeaseError("Relocker is locked. Unlock it first.", reason: .locked) }
        let code = String(format: "%06d", Int.random(in: 0..<1_000_000))
        announce(fingerprint, code)
        let enrolledAt = clock.wall
        let bytes = PhoneEnrollment.signingBytes(name: name, publicKey: phoneKey, relay: relay, enrolledAt: enrolledAt)
        // The fingerprint and the code come before anything the asker chose. Whatever a name
        // says, it says after them.
        let request = PromptRequest.phone(fingerprint: fingerprint, name: name, code: code, caller: caller)
        let signature = try prompting(request) { try approver.approve(bytes, with: .macPassword, reason: $0) }
        let enrollment = PhoneEnrollment(name: name, publicKey: phoneKey, relay: relay, enrolledAt: enrolledAt, signature: signature)
        try queue.sync {
            guard book.isUnlocked else { throw LeaseError("Relocker locked while that was under way.") }
            guard let approvalKeys, enrollment.isValid(approvalKeys: approvalKeys) else { throw LeaseError("The approval didn't verify.") }
            let previous = phone
            phone = enrollment
            do {
                try onPersist(currentHoldings())
            } catch {
                phone = previous
                throw LeaseError("The iPhone enrollment couldn't be saved: \(error)")
            }
            // A request that is waiting was made for the iPhone this one replaces.
            book.clearPendingRequest()
            log("iPhone \(name) enrolled (\(fingerprint))")
        }
        onAfterChange()
        return fingerprint
    }

    /// Removes the iPhone. Like every change to who may approve, it goes through the password-only
    /// approval key's prompt first. Acknowledged only after durable persistence; on save failure,
    /// the service invalidates the stale sealed state and locks so the removed iPhone cannot regain authority.
    public func removePhone(caller: Caller, announce: (String) -> Void) throws {
        guard let name = queue.sync(execute: { phone?.name }) else { throw LeaseError("No iPhone is enrolled to approve leases.") }
        // A record from before names were limited may hold one that shouldn't be shown in a prompt.
        try authorize(
            "stop an iPhone from approving agent leases", title: "Stop an iPhone approving leases", fields: Self.isShownName(name) ? [("iPhone", name)] : [],
            caller: caller, announce: announce)
        try queue.sync {
            guard book.isUnlocked else { throw LeaseError("Relocker locked while that was under way.") }
            phone = nil
            authorizationEpoch &+= 1
            book.clearPendingRequest()
            do {
                try onPersist(currentHoldings())
            } catch {
                throw failRevocationPersistence("Removing the iPhone", error: error)
            }
            log("iPhone removed by \(caller)")
        }
        onAfterChange()
    }

    /// The enrollment record, for the service to save.
    public var phoneEnrollment: PhoneEnrollment? { queue.sync { phone } }
}
