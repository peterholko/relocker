import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases

/// The secret that ties the service's sealed key to this exact build of Relocker. In Limited
/// mode it is an item in the login keychain, which macOS lets only the build that made it read.
public protocol BindingSecretStore {
    /// The secret, or nil if this build never made one. It must never raise a dialog.
    func read() throws -> [UInt8]?
    func create() throws -> [UInt8]
}

/// What each kind of key takes to use. There is one real answer, `standard`. Tests pass another,
/// in code, because nobody is there to answer a prompt; no setting, argument or environment
/// variable can choose it.
public struct Protection {
    public var personal: KeyAccess
    /// The approval key for leases up to a day.
    public var approvalShort: KeyAccess
    /// The approval key for longer leases and for every change to keys, servers and the iPhone.
    public var approvalLong: KeyAccess
    public var unlock: KeyAccess
    public var allowsPrompts: Bool
    /// Whether the key that opens the service's key works only while the screen is unlocked.
    public var unlockNeedsUnlockedScreen = true

    public static let standard = Protection(personal: .presence, approvalShort: .presence, approvalLong: .password, unlock: .presence, allowsPrompts: true)

    public init(personal: KeyAccess, approvalShort: KeyAccess, approvalLong: KeyAccess, unlock: KeyAccess, allowsPrompts: Bool) {
        self.personal = personal
        self.approvalShort = approvalShort
        self.approvalLong = approvalLong
        self.unlock = unlock
        self.allowsPrompts = allowsPrompts
    }
}

public struct ServicePaths {
    /// The folder the sockets are made in. Kept apart from the state so that a sandbox can be
    /// allowed the one and denied the other.
    public let sockets: String
    public let state: URL

    public init(sockets: String, state: URL) {
        self.sockets = sockets
        self.state = state
    }

    public var envelope: URL { state.appendingPathComponent("unlock.json") }
    public var sealedState: URL { state.appendingPathComponent("state.sealed") }
    /// Setups the installer replaced, each kept with the build that can open it.
    public var replaced: URL { state.deletingLastPathComponent().appendingPathComponent("replaced") }

    public static var standard: ServicePaths {
        let environment = ProcessInfo.processInfo.environment
        let base = NSHomeDirectory() + "/Library/Application Support/Relocker"
        return ServicePaths(
            sockets: environment["RELOCKER_SERVICE_DIR"] ?? base + "/service",
            state: URL(fileURLWithPath: environment["RELOCKER_STATE_DIR"] ?? base + "/state"))
    }
}

/// What the management socket can ask for beyond leases: unlocking, and changes to keys and servers.
public protocol ServiceManaging: AnyObject {
    func unlock(caller: Caller, announce: (String) -> Void) throws
    func createKey(name: String, kind: KeyKind, caller: Caller, announce: (String) -> Void) throws -> KeyRecord
    func removeKey(name: String, caller: Caller, announce: (String) -> Void) throws
    func addHost(name: String, address: String, port: Int, user: String?, hostKey: String, keyName: String?, caller: Caller, announce: (String) -> Void) throws -> (key: KeyRecord, host: PinnedHost)
    func servers() -> [ServerEntry]
    /// Which mode the service is in, for `relocker doctor`. Nil where nobody worked it out.
    func currentMode() -> ModeSummary?
    func importGitHubApp(appID: String, installationID: String, keyFile: String, repositories: [String], caller: Caller, announce: (String) -> Void) throws
    func removeHost(name: String, keyName: String?, caller: Caller, announce: (String) -> Void) throws
    /// Enrolls the iPhone whose keys your server has, if `fingerprint`, typed from its screen, is theirs.
    func enrollPhone(
        fingerprint: String, name: String, caller: Caller, announce: (_ fingerprint: String, _ code: String) -> Void
    ) throws -> String
    /// This Mac's link to your server, for `relocker link` and the doctor. Nil when locked or unlinked.
    var linkSummary: LinkSummary? { get }
}

/// What can be said about the link without saying anything secret.
public struct LinkSummary: Equatable {
    public let origin: String
    public let linkedAt: Int
    /// False when linking stopped before the master password step.
    public let isComplete: Bool
    /// What the last check-in found, in a word, and when. Nil before the first one.
    public let lastCheckIn: (result: String, at: Int)?

    public static func == (left: LinkSummary, right: LinkSummary) -> Bool {
        left.origin == right.origin && left.linkedAt == right.linkedAt && left.isComplete == right.isComplete
            && left.lastCheckIn?.result == right.lastCheckIn?.result && left.lastCheckIn?.at == right.lastCheckIn?.at
    }
}

/// What `relocker link` needs from the person running it. Each is asked for in the command they
/// typed, and none of it crosses a socket.
public struct LinkSteps {
    /// Shows the address to approve the link at, and opens it in the browser.
    public var open: (URL) -> Void
    public var secretKey: () throws -> String
    public var masterPassword: () throws -> String
    public var say: (String) -> Void

    public init(open: @escaping (URL) -> Void, secretKey: @escaping () throws -> String, masterPassword: @escaping () throws -> String, say: @escaping (String) -> Void) {
        self.open = open
        self.secretKey = secretKey
        self.masterPassword = masterPassword
        self.say = say
    }
}

/// The hardware seam while the service may be locked: nothing signs until it is unlocked.
final class SwitchableHardware: KeySigner, MacApprover {
    private let lock = NSLock()
    private var hardware: HardwareKeys?

    func set(_ hardware: HardwareKeys?) {
        lock.withLock { self.hardware = hardware }
    }

    private func current() throws -> HardwareKeys {
        guard let hardware = lock.withLock({ hardware }) else { throw HardwareKeyError("Relocker is locked.") }
        return hardware
    }

    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] {
        try current().sign(with: key, data: data, reason: reason)
    }

    func approve(_ bytes: Data, with approver: LeaseApprover, reason: String) throws -> [UInt8] {
        try current().approve(bytes, with: approver, reason: reason)
    }

    func add(_ key: StoredKey, id: String) throws {
        try current().add(key, id: id)
    }

    func remove(id: String) {
        (try? current())?.remove(id: id)
    }
}

/// The service as it runs: the core's decisions, joined to this Mac's Secure Enclave and to the
/// sealed files on disk. Locked, it holds nothing. Unlocking opens the service's key behind the
/// system prompt, and reads everything else with it.
public final class ServiceRuntime: ServiceManaging {
    public private(set) var core: ServiceCore!
    /// Takes lease requests to the iPhone through your server.
    public private(set) var courier: LeaseCourier!
    private let paths: ServicePaths
    private let binding: BindingSecretStore
    private let store: StateStore
    private let protection: Protection
    private let log: (String) -> Void
    private let hardware = SwitchableHardware()

    /// Check-ins take turns, in the order they were asked for. Two never ask the server at once,
    /// and one that has returned has done what its answer called for, a wipe and lock included.
    private let checkIns = DispatchQueue(label: "relocker.check-in")
    private let mutex = NSLock()
    private var unlocking = false
    private var serviceKey: [UInt8]?
    private var held: [String: StoredKey] = [:]
    private var approval: (short: StoredKey, long: StoredKey)?
    private var generation = 0
    private var serverEntries: [ServerEntry] = []
    private var githubApp: GitHubApp?
    private var link: VaultLink?
    private var lastCheckIn: (result: String, at: Int)?
    /// Event names waiting to go to the server's activity list.
    private var events: [String] = []
    private let transport: GitHubTransport
    private let vault: VaultTransport
    private let clock: ServiceClock
    /// This program's own path, for the ProxyCommand in the ssh settings it writes. Nil writes none.
    public var relockerPath: String?
    /// Works out the service's mode when asked; the real service sets it.
    public var modeSummary: () -> ModeSummary? = { nil }
    public func currentMode() -> ModeSummary? { modeSummary() }

    /// Called when a lease starts, with what it covers. It is called from the core's queue, so it
    /// must return at once: the real service posts a macOS notification from it.
    public var onLeaseStarted: (ActiveLease) -> Void = { _ in }

    public init(
        paths: ServicePaths, binding: BindingSecretStore, anchor: GenerationAnchor, protection: Protection, macName: String,
        clock: ServiceClock = SystemClock(), transport: GitHubTransport = URLSessionGitHubTransport(), vault: VaultTransport = URLSessionVaultTransport(),
        companion: PromptCompanion = NoCompanion(), log: @escaping (String) -> Void = { _ in },
        later: ((_ seconds: Int, _ work: @escaping () -> Void) -> Void)? = nil
    ) {
        self.transport = transport
        self.vault = vault
        self.clock = clock
        self.paths = paths
        self.binding = binding
        self.protection = protection
        self.log = log
        store = StateStore(url: paths.sealedState, anchor: anchor)
        core = ServiceCore(
            macName: macName, keys: [], repositories: [], approvalKeys: nil, phone: nil, clock: clock, signer: hardware, approver: hardware,
            companion: companion, log: log,
            // Locked means forgetting: the key, the handles, everything opened with them.
            onEvent: { [weak self] event in
                if event == .locked { self?.forget() }
                if case let .started(lease) = event { self?.onLeaseStarted(lease) }
            })
        core.onPersist = { [weak self] holdings in
            guard let self else { return }
            try self.persist(holdings)
        }
        core.onRevocationPersistFailure = { [weak self] in
            self?.invalidateStateAnchor()
        }
        core.onAfterChange = { [weak self] in
            self?.writeSettings()
        }
        core.onAudit = { [weak self] in self?.record($0) }
        let link: () -> LeaseCourier.Link? = { [weak self] in self?.courierLink }
        let checkIn: () -> Void = { [weak self] in self?.checkIns.async { _ = self?.checkInInTurn() } }
        courier = later.map { LeaseCourier(core: core, transport: vault, clock: clock, link: link, checkIn: checkIn, log: log, later: $0) }
            ?? LeaseCourier(core: core, transport: vault, clock: clock, link: link, checkIn: checkIn, log: log)
    }

    private var courierLink: LeaseCourier.Link? {
        mutex.withLock { link.map { LeaseCourier.Link(origin: $0.origin, token: $0.token) } }
    }

    private static func applicationPassword(_ serviceKey: [UInt8]) -> Data {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: serviceKey), info: Data("relocker-application-password-v1".utf8), outputByteCount: 32)
            .withUnsafeBytes { Data($0) }
    }

    // MARK: Setting up

    public static func isSetUp(_ paths: ServicePaths) -> Bool {
        FileManager.default.fileExists(atPath: paths.envelope.path)
    }

    /// Makes the service's key, seals it, and makes the approval keys. Run once, by the command;
    /// it raises no prompt. The service's key is a random one of its own, and stays so: linking
    /// stores the vault's `agent` key inside the state this key seals, because the agent keys'
    /// application password comes from this key and can't be changed once a key is made.
    public static func setUp(
        paths: ServicePaths, binding: BindingSecretStore, anchor: GenerationAnchor, protection: Protection, storage: ServiceStorage = .loginKeychain,
        setupID: String? = nil
    ) throws {
        guard !isSetUp(paths) else { throw LeaseError("Relocker's service is already set up on this Mac.") }
        guard HardwareKeys.isAvailable else { throw LeaseError("This Mac has no Secure Enclave, which Relocker's service needs.") }
        try FileManager.default.createDirectory(at: paths.state, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var serviceKey = Encoding.randomBytes(32)
        defer { Encoding.wipe(&serviceKey) }
        let secret = try binding.read() ?? binding.create()
        var envelope = try LocalUnlock.seal(
            serviceKey: serviceKey, bindingSecret: secret, access: protection.unlock, screenUnlockedOnly: protection.unlockNeedsUnlockedScreen)
        envelope.storage = storage
        envelope.setupID = setupID

        var state = ServiceState()
        state.approvalWatchOrPassword = try HardwareKeys.createApprovalKey(access: protection.approvalShort)
        state.approvalPassword = try HardwareKeys.createApprovalKey(access: protection.approvalLong)
        try StateStore(url: paths.sealedState, anchor: anchor).save(&state, serviceKey: serviceKey, fresh: true)
        // The envelope goes last: its presence is what says the setup finished.
        guard FileManager.default.createFile(atPath: paths.envelope.path, contents: try JSONEncoder().encode(envelope), attributes: [.posixPermissions: 0o600]) else {
            throw LeaseError("The service's key couldn't be written.")
        }
    }

    /// The file that holds the service's sealed key. Each way it can be unusable is said apart,
    /// with what starting over would cost.
    private static func envelope(at paths: ServicePaths) throws -> UnlockEnvelope {
        guard let data = try? Data(contentsOf: paths.envelope) else {
            throw LeaseError("Relocker's service isn't set up on this Mac. Run `relocker setup` first.")
        }
        let startingOver =
            "To start over, remove \(paths.state.path) and run `relocker setup`. That makes new keys: every key the old setup held, for SSH and for approvals, is lost with its files."
        do {
            return try JSONDecoder().decode(UnlockEnvelope.self, from: data)
        } catch let other as UnlockEnvelope.OtherVersion {
            throw LeaseError(other.isOlder ? "\(other.description) This build can't open it. \(startingOver)" : "\(other.description) Use that version.")
        } catch {
            throw LeaseError("The file that holds the service's key is damaged. \(startingOver)")
        }
    }

    /// Whether what `isSetUp` found is a setup this build can use. Throws the reason if not.
    public static func checkSetUp(_ paths: ServicePaths) throws {
        _ = try envelope(at: paths)
    }

    /// Where the setup keeps its binding secret and generation number. Throws if it isn't set up.
    public static func recordedStorage(_ paths: ServicePaths) throws -> ServiceStorage {
        try envelope(at: paths).storage
    }

    /// The name the setup's keychain items carry, or nil for a setup from before they had one.
    static func recordedSetup(_ paths: ServicePaths) throws -> (storage: ServiceStorage, setupID: String?) {
        let envelope = try envelope(at: paths)
        return (envelope.storage, envelope.setupID)
    }

    // MARK: Unlocking and locking

    /// Opens the service's key behind the system prompt. The prompt carries a short code that
    /// `announce` hands to the command first, as every other prompt of the service's does: you
    /// approve only the prompt whose code your terminal shows.
    public func unlock(caller: Caller, announce: (String) -> Void = { _ in }) throws {
        let shouldUnlock: Bool? = mutex.withLock {
            if serviceKey != nil { return nil }
            if unlocking { return false }
            unlocking = true
            return true
        }
        guard let started = shouldUnlock else { return }
        guard started else {
            throw LeaseError("Another unlock is already in progress. Try again in a moment.")
        }
        defer { mutex.withLock { unlocking = false } }
        let unlockGeneration = core.currentLockGeneration
        let envelope = try Self.envelope(at: paths)
        guard let secret = try binding.read() else {
            throw LeaseError("This build of Relocker has no secret in your keychain, so it can't open the service's key. It was set up by another build.")
        }
        let code = String(format: "%06d", Int.random(in: 0..<1_000_000))
        announce(code)
        var key = try core.prompting(.unlock(code: code, caller: caller)) {
            try LocalUnlock.open(envelope, bindingSecret: secret, reason: $0, allowsPrompts: protection.allowsPrompts)
        }
        defer { Encoding.wipe(&key) }
        guard var state = try store.load(serviceKey: key) else { throw LeaseError("Relocker's state file is missing. Set the service up again.") }
        guard let short = state.approvalWatchOrPassword, let long = state.approvalPassword else { throw LeaseError("Relocker's state has no approval keys.") }
        let keys = Dictionary(uniqueKeysWithValues: state.keys.map { ($0.record.id, $0.stored) })
        let hardwareKeys = HardwareKeys(
            keys: keys, approval: (short, long), applicationPassword: Self.applicationPassword(key), allowsPrompts: protection.allowsPrompts,
            personalAccess: protection.personal,
            approvalAccess: (protection.approvalShort, protection.approvalLong))
        let minter = state.githubApp.map { GitHubMinter(app: $0, transport: transport, clock: clock) }
        // Check the lock generation and locked state atomically with installing hardware keys and
        // marking unlocked: a lock or an earlier unlock wins and prevents overwriting live state.
        let outcome = core.completeUnlock(
            expectedLockGeneration: unlockGeneration,
            keys: state.keys.map(\.record),
            repositories: state.repositories,
            approvalKeys: state.approvalKeys,
            phone: state.phone,
            minter: minter
        ) {
            hardware.set(hardwareKeys)
            mutex.withLock {
                if serviceKey != nil { Encoding.wipe(&serviceKey!) }
                if link?.agentKey != nil { Encoding.wipe(&link!.agentKey!) }
                githubApp?.wipe()
                serviceKey = key
                held = keys
                approval = (short, long)
                generation = state.generation
                serverEntries = state.servers
                githubApp = state.githubApp
                link = state.link
                lastCheckIn = nil
                events = []
            }
        }
        switch outcome {
        case .unlocked:
            break
        case .alreadyUnlocked:
            minter?.wipeKey()
            state.githubApp?.wipe()
            return
        case .cancelledByLock:
            minter?.wipeKey()
            state.githubApp?.wipe()
            log("unlock cancelled because Relocker was locked while waiting")
            throw LeaseError("Relocker was locked while unlocking. Unlock again.")
        }
        writeSettings()
        log("unlocked for \(caller)")
        // Ask the server straight away whether this Mac is still welcome, without holding the unlock
        // up. It is queued before the unlock returns, so any check-in asked for later comes after it.
        if state.link != nil { checkIns.async { [weak self] in _ = self?.checkInInTurn() } }
    }

    public func lock() {
        core.lock(because: .locked)
    }

    /// Called when the core locks, for whatever reason. Nothing here calls back into the core.
    private func forget() {
        courier.forget(link: courierLink)
        hardware.set(nil)
        mutex.withLock {
            // In place: wiping a copy would leave the key itself in memory.
            if serviceKey != nil { Encoding.wipe(&serviceKey!) }
            serviceKey = nil
            held = [:]
            approval = nil
            serverEntries = []
            githubApp?.wipe()
            githubApp = nil
            if link?.agentKey != nil { Encoding.wipe(&link!.agentKey!) }
            link = nil
            lastCheckIn = nil
            events = []
        }
    }

    public func servers() -> [ServerEntry] {
        mutex.withLock { serverEntries }
    }

    /// Writes the ssh settings and public key files into the service's folder. They hold nothing
    /// secret, so they stay there while the service is locked.
    private func writeSettings() {
        let keys = core.holdings.keys
        guard core.status().isUnlocked else { return }
        do {
            try SSHSettings.write(folder: paths.sockets, keys: keys, servers: servers(), relocker: relockerPath)
        } catch {
            log("the ssh settings couldn't be written: \(error)")
        }
    }

    /// Persists `holdings` and the runtime's matching state durably. Called from `core.queue` so
    /// mutation and persistence are strictly serialized; throws on any storage or anchor failure.
    private func persist(_ holdings: ServiceCore.Holdings) throws {
        try mutex.withLock {
            guard let serviceKey, let approval else {
                throw LeaseError("Relocker is locked.")
            }
            var state = ServiceState()
            state.generation = generation
            state.keys = holdings.keys.compactMap { record in held[record.id].map { HeldKey(record: record, stored: $0) } }
            state.approvalWatchOrPassword = approval.short
            state.approvalPassword = approval.long
            state.phone = holdings.phone
            state.repositories = holdings.repositories
            // A server no key knows any more is dropped.
            let known = Set(holdings.keys.flatMap(\.hosts).map(\.name))
            let filteredServers = serverEntries.filter { known.contains($0.name) }
            state.servers = filteredServers
            state.githubApp = githubApp
            state.link = link
            try store.save(&state, serviceKey: serviceKey)
            generation = state.generation
            serverEntries = filteredServers
        }
    }

    /// Invalidates the stale on-disk state generation in the external anchor when a revocation
    /// could not be persisted, so a subsequent restart refuses to load the unrevoked state.
    private func invalidateStateAnchor() {
        let current = mutex.withLock { generation }
        do {
            try store.advanceAnchorPast(current)
        } catch {
            log("warning: couldn't advance state generation anchor after failed revocation save: \(error)")
        }
    }

    // MARK: Keys and servers

    private func unlockedKey() throws -> [UInt8] {
        guard let key = mutex.withLock({ serviceKey }) else { throw LeaseError("Relocker is locked. Unlock it first.") }
        return key
    }

    public func createKey(name: String, kind: KeyKind, caller: Caller, announce: (String) -> Void) throws -> KeyRecord {
        let serviceKey = try unlockedKey()
        guard (try? core.key(named: name)) == nil else { throw LeaseError("There is already a key called \(name).") }
        guard SSHSettings.isSimpleName(name) else {
            throw LeaseError("Name the key with letters, digits, dots, dashes and underscores only, starting with a letter or digit.")
        }
        let what: String
        let purposes: Set<KeyPurpose>
        switch kind {
        case .personal: (what, purposes) = ("your own key, which asks you each time it is used", [.login, .gitSigning])
        case .agentSSH: (what, purposes) = ("a key that signs AI agents in to your servers during a lease", [.login])
        case .agentSigning: (what, purposes) = ("a key that signs AI agents' commits during a lease", [.gitSigning])
        }
        try core.authorize("create the key \"\(name)\": \(what)", title: "Create a key", fields: [], caller: caller, announce: announce)
        let stored = try HardwareKeys.create(access: kind == .personal ? protection.personal : .applicationPassword, applicationPassword: Self.applicationPassword(serviceKey))
        let record: KeyRecord
        do {
            record = try KeyRecord(id: Encoding.newUUID(), name: name, kind: kind, purposes: purposes, publicBlob: try SSHPublicKey.p384Blob(x963: stored.publicKey))
        } catch {
            throw LeaseError("\(error)")
        }
        try core.add(
            record,
            beforePersist: {
                mutex.withLock { held[record.id] = stored }
                try hardware.add(stored, id: record.id)
            },
            rollback: {
                mutex.withLock { _ = held.removeValue(forKey: record.id) }
                hardware.remove(id: record.id)
            }
        )
        return record
    }

    public func removeKey(name: String, caller: Caller, announce: (String) -> Void) throws {
        let record = try core.key(named: name)
        try core.authorize("remove the key \"\(name)\" for good", title: "Remove a key", fields: [], caller: caller, announce: announce)
        try core.removeKey(id: record.id) {
            mutex.withLock { _ = held.removeValue(forKey: record.id) }
            hardware.remove(id: record.id)
        }
    }

    /// The key a server is added to or removed from: the named one, or the only agent SSH key.
    private func hostKeyRecord(_ keyName: String?) throws -> KeyRecord {
        if let keyName { return try core.key(named: keyName) }
        let candidates = core.holdings.keys.filter { $0.kind == .agentSSH }
        guard candidates.count == 1 else {
            throw LeaseError(candidates.isEmpty ? "There is no agent SSH key yet. Make one with `relocker ssh new`." : "Say which key with --key: there is more than one agent SSH key.")
        }
        return candidates[0]
    }

    public func addHost(
        name: String, address: String, port: Int = 22, user: String? = nil, hostKey line: String, keyName: String?, caller: Caller, announce: (String) -> Void
    ) throws -> (key: KeyRecord, host: PinnedHost) {
        let record = try hostKeyRecord(keyName)
        guard record.kind != .agentSigning else { throw LeaseError("\(record.name) signs commits and doesn't sign in to servers.") }
        guard SSHSettings.isSimpleName(name) else {
            throw LeaseError("Name the server with letters, digits, dots, dashes and underscores only, starting with a letter or digit.")
        }
        guard SSHSettings.isAddress(address), (1...65_535).contains(port) else { throw LeaseError("Give the server's address as a host name or an IP address, and a port from 1 to 65535.") }
        guard user.map(SSHSettings.isSimpleName) ?? true else { throw LeaseError("The user name on the server isn't one ssh would accept.") }
        // An agent SSH key signs in as one account on each server, and as no other: say which.
        if record.kind == .agentSSH, user == nil {
            throw LeaseError("Say which account \(record.name) signs in as on \(name): relocker host add \(name) <user>@\(address). It will sign in as that account only.")
        }
        // The server's public host key, as `known_hosts` or a .pub file writes it: a type and base64.
        let fields = line.split(whereSeparator: \.isWhitespace)
        guard fields.count >= 2, let blob = Data(base64Encoded: String(fields[1])), (try? SSHReader(Array(blob)).peekText()) == String(fields[0]) else {
            throw LeaseError("That isn't a host key line: it should be a key type and the key, as `ssh-keyscan` prints them.")
        }
        guard !HostKey.isOn256BitCurve(Array(blob)) else {
            throw LeaseError("That host key is on a 256-bit curve (\(fields[0])), and Relocker doesn't know a server by one. Give the server's RSA host key instead: `ssh-keyscan -t rsa <address>` prints it.")
        }
        guard HostKey.isKnownType(Array(blob)) else { throw LeaseError("That isn't a host key Relocker can check: it reads RSA, P-384 and P-521 public key lines.") }
        let hostKey = Array(blob)
        let host = PinnedHost(name: name, fingerprint: HostKey.fingerprint(hostKey), user: user)
        guard !record.hosts.contains(where: { $0.name == name || $0.fingerprint == host.fingerprint }) else {
            throw LeaseError("\(record.name) already knows a server with that name or that host key.")
        }
        try core.authorize(
            "let \"\(record.name)\" sign in to the server \"\(name)\"" + (user.map { " as \($0)" } ?? ""), title: "Add a server",
            fields: [("address", port == 22 ? address : "\(address) port \(port)"), ("account", user ?? "as ssh chooses"), ("host key", host.fingerprint)],
            caller: caller, announce: announce)
        let previousServers = mutex.withLock { serverEntries }
        let entry = ServerEntry(name: name, address: address, port: port, user: user, hostKey: "\(fields[0]) \(fields[1])")
        try core.setHosts(
            record.hosts + [host],
            forKey: record.id,
            isRemoval: false,
            beforePersist: {
                mutex.withLock {
                    serverEntries.removeAll { $0.name == name }
                    serverEntries.append(entry)
                }
            },
            rollback: {
                mutex.withLock { serverEntries = previousServers }
            }
        )
        return (record, host)
    }

    /// Takes a private GitHub App: its numbers, the key file GitHub gave for it, and the
    /// repositories it is installed on. The service reads the key file itself, so the key never
    /// crosses a socket. Importing again replaces the App and its repositories atomically,
    /// narrowing or ending any affected active lease and revoking displaced cached tokens.
    public func importGitHubApp(appID: String, installationID: String, keyFile: String, repositories: [String], caller: Caller, announce: (String) -> Void) throws {
        _ = try unlockedKey()
        let names = repositories.compactMap(RepositoryName.init)
        guard names.count == repositories.count, !names.isEmpty, names.count <= 50 else {
            throw LeaseError("List the repositories as owner/name, at least one and at most 50.")
        }
        guard Set(names.map { $0.full.lowercased() }).count == names.count else { throw LeaseError("A repository is listed twice.") }
        // One installation belongs to one account, and a token is asked for by repository name alone.
        guard Set(names.map { $0.owner.lowercased() }).count == 1 else {
            throw LeaseError("The repositories belong to more than one account. A GitHub App installation covers one account.")
        }
        let pem = try Self.readBoundedKeyFile(keyFile)
        var app: GitHubApp
        do {
            app = try GitHubApp(appID: appID, installationID: installationID, privateKey: try GitHubApp.privateKey(fromPEM: pem))
        } catch {
            throw LeaseError("\(error)")
        }
        do {
            try core.authorize(
                "let agents get GitHub tokens through App \(appID), during leases", title: "Import a GitHub App", fields: [("repositories", names.map(\.full).joined(separator: ", "))],
                caller: caller, announce: announce)
        } catch {
            app.wipe()
            throw error
        }
        var previousApp = mutex.withLock { githubApp }
        let newMinter = GitHubMinter(app: app, transport: transport, clock: clock)
        do {
            try core.replaceGitHubApp(
                minter: newMinter,
                repositories: names.map(\.full),
                replacingExisting: previousApp != nil,
                beforePersist: {
                    mutex.withLock { githubApp = app }
                },
                rollback: {
                    mutex.withLock { githubApp = previousApp }
                }
            )
            previousApp?.wipe()
        } catch {
            newMinter.wipeKey()
            app.wipe()
            throw error
        }
    }

    /// Reads a PEM key file safely: refuses symlinks, FIFOs/devices, and files over 64 KiB.
    private static func readBoundedKeyFile(_ path: String) throws -> String {
        let limit = 64 * 1024
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
        guard fd >= 0 else { throw LeaseError("The key file \(path) couldn't be read.") }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size >= 0, info.st_size <= limit else {
            throw LeaseError("The key file \(path) must be a regular file of at most 64 KiB.")
        }
        var data = Data()
        var chunk = [UInt8](repeating: 0, count: 4_096)
        defer {
            Encoding.wipe(&chunk)
            if !data.isEmpty {
                data.withUnsafeMutableBytes { raw in
                    if let base = raw.baseAddress {
                        _ = memset_s(base, raw.count, 0, raw.count)
                    }
                }
            }
        }
        while true {
            let count = Darwin.read(fd, &chunk, chunk.count)
            if count < 0 {
                if errno == EINTR { continue }
                throw LeaseError("The key file \(path) couldn't be read.")
            }
            if count == 0 { break }
            if data.count + count > limit {
                throw LeaseError("The key file \(path) must be at most 64 KiB.")
            }
            data.append(contentsOf: chunk[0..<count])
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw LeaseError("The key file \(path) isn't valid UTF-8 text.")
        }
        return text
    }

    public func removeHost(name: String, keyName: String?, caller: Caller, announce: (String) -> Void) throws {
        let record = try hostKeyRecord(keyName)
        guard record.hosts.contains(where: { $0.name == name }) else { throw LeaseError("\(record.name) knows no server called \(name).") }
        try core.authorize(
            "stop \"\(record.name)\" signing in to the server \"\(name)\"", title: "Remove a server", fields: [], caller: caller, announce: announce)
        try core.setHosts(record.hosts.filter { $0.name != name }, forKey: record.id, isRemoval: true)
    }

    /// Fetches the keys the iPhone put on your server, and enrolls them if they are the ones whose
    /// fingerprint the owner typed. The check comes before the prompt, and the prompt still shows
    /// the fingerprint and who asked: typing protects the owner only when they are the one typing.
    public func enrollPhone(
        fingerprint: String, name: String, caller: Caller, announce: (_ fingerprint: String, _ code: String) -> Void
    ) throws -> String {
        _ = try unlockedKey()
        guard let link = courierLink else {
            throw LeaseError("This Mac isn't linked to your Relocker server, which brings the iPhone's keys here. Link it with `relocker link`.")
        }
        let found: (deviceID: String, keys: [UInt8])?
        do {
            found = try VaultClient(origin: link.origin, transport: vault).phoneOffer(token: link.token)
        } catch {
            throw LeaseError("\(error)")
        }
        guard let found else {
            throw LeaseError("No iPhone's keys are waiting at your server. On the iPhone, open Relocker, then Settings > Approve Leases for a Mac, and try again while the fingerprint is on its screen.")
        }
        let offer: PhoneOffer
        do {
            offer = try PhoneOffer.parse(bytes: found.keys)
        } catch {
            throw LeaseError("\(error)")
        }
        return try core.enrollPhone(offer: offer, deviceID: found.deviceID, typed: fingerprint, name: name, caller: caller, announce: announce)
    }

    // MARK: The link to your Relocker server

    public var linkSummary: LinkSummary? {
        mutex.withLock { link.map { LinkSummary(origin: $0.origin, linkedAt: $0.linkedAt, isComplete: $0.agentKey != nil, lastCheckIn: lastCheckIn) } }
    }

    /// Notes something for the web app's activity list. Called from the core's queue, so it only
    /// takes a note; sending happens elsewhere. A start of a lease goes at once.
    private func record(_ event: String) {
        let sendNow: Bool = mutex.withLock {
            guard link != nil else { return false }
            // A handful of each kind per batch: the list is for you to read, not a count of signatures.
            guard events.count < 100, events.filter({ $0 == event }).count < 20 else { return false }
            events.append(event)
            return event == "lease.started"
        }
        if sendNow { DispatchQueue.global().async { [weak self] in self?.sendEvents() } }
    }

    /// Sends what was noted. If the server can't be reached, the notes wait for the next time.
    public func sendEvents() {
        let (linked, waiting): (VaultLink?, [String]) = mutex.withLock {
            let waiting = events
            events = []
            return (link, waiting)
        }
        guard let linked, !waiting.isEmpty, let client = try? VaultClient(origin: linked.origin, transport: vault) else { return }
        do {
            try client.audit(token: linked.token, events: waiting)
        } catch {
            mutex.withLock { if link != nil { events = Array((waiting + events).prefix(100)) } }
        }
    }

    /// Asks your server whether this Mac is still welcome. The service does this when it is
    /// unlocked and every few minutes after. Nil when it is locked or was never linked.
    ///
    /// Only an explicit "revoked" wipes. A token that ran out, a server that forgot this Mac, a
    /// server that can't be reached: none of those stops work, and none is treated as revoked.
    ///
    /// It waits for any check-in already under way, the one an unlock starts included. So when it
    /// answers "revoked", this Mac is already wiped and locked; and after another check-in has
    /// wiped it, it answers nil.
    @discardableResult
    public func checkIn() -> CheckIn? {
        checkIns.sync { checkInInTurn() }
    }

    /// Only ever run on `checkIns`.
    private func checkInInTurn() -> CheckIn? {
        dispatchPrecondition(condition: .onQueue(checkIns))
        guard let linked = mutex.withLock({ link }), let client = try? VaultClient(origin: linked.origin, transport: vault) else { return nil }
        var answer = client.checkIn(token: linked.token)
        let word: String
        switch answer {
        case .ok:
            word = "ok"
            core.noteCheckIn()
            sendEvents()
            // The link still stands, so an attempt to replace it never reached the server.
            if linked.replacing == true {
                mutex.withLock { if link?.token == linked.token { link?.replacing = nil } }
                do {
                    try core.persistCurrentHoldings()
                } catch {
                    log("the state couldn't be saved after check-in: \(error)")
                }
            }
        case .revoked where linked.replacing == true:
            // This link was being traded in when linking stopped: the server revoked it as part
            // of that, and nobody removed the Mac. Nothing is wiped.
            answer = .relink("this Mac's link was being replaced when linking stopped")
            word = "link again: this Mac's link was being replaced when linking stopped"
        case .revoked:
            word = "revoked"
            wipe(checked: linked.token)
        case let .relink(why):
            word = "link again: \(why)"
        case .off:
            word = "the Mac service is turned off at your server"
        case let .unreachable(why):
            word = "no answer: \(why)"
        }
        let changed: Bool = mutex.withLock {
            guard link != nil else { return false }
            let changed = lastCheckIn?.result != word
            lastCheckIn = (word, clock.wall)
            return changed
        }
        if changed { log("check-in with your server: \(word)") }
        return answer
    }

    /// What revoking this Mac in the web app does here: the agent keys, the GitHub App, the
    /// servers and the link are removed from the sealed state, any lease ends, its tokens are
    /// revoked, and the service locks. **Your personal keys are kept:** a server that lied about
    /// a revocation must not be able to destroy a key you can't make again. So are the approval
    /// keys and the iPhone's enrollment, which open nothing by themselves.
    ///
    /// `token` is the link the server called revoked. If the service has locked, or been linked
    /// anew, since that question was asked, nothing is wiped. What is kept is read from the
    /// sealed file, not from what happens to be in memory, so nothing that is still being loaded
    /// can be mistaken for nothing to keep.
    private func wipe(checked token: String) {
        var keptPersonal: [KeyRecord]?
        let wiped = core.performRevocationWipe { _ in
            try mutex.withLock {
                guard let serviceKey, link?.token == token else { return false }
                guard var state = try store.load(serviceKey: serviceKey) else {
                    throw StateStoreError(description: "the state file is missing")
                }
                state.keys = state.keys.filter { $0.record.kind == .personal }
                state.repositories = []
                state.servers = []
                state.githubApp = nil
                state.link = nil
                try store.save(&state, serviceKey: serviceKey)
                generation = state.generation
                keptPersonal = state.keys.map(\.record)
                // Clear agent-only runtime state immediately; `performRevocationWipe` locks right
                // after on `core.queue`, running `forget()` before any other mutation can proceed.
                if link?.agentKey != nil { Encoding.wipe(&link!.agentKey!) }
                link = nil
                events = []
                let kept = Set(state.keys.map(\.record.id))
                held = held.filter { kept.contains($0.key) }
                githubApp = nil
                serverEntries = []
                return true
            }
        }
        guard wiped else { return }
        log("this Mac was removed from your vault: the agent keys, the GitHub App and the link are wiped")
        // Only rewrite ssh_config when the wiped personal key list was durably loaded and saved;
        // never write an empty key list after a failed save.
        if let personal = keptPersonal {
            try? SSHSettings.write(folder: paths.sockets, keys: personal, servers: [], relocker: relockerPath)
        }
    }

    /// `relocker link`: links this Mac to your server and gets the vault's `agent` key. It runs
    /// in the command you typed, not in the service, so the master password, the Secret Key and
    /// what they derive never cross a socket. The service must be locked while it runs, and
    /// reads the link from its sealed state at the next unlock.
    ///
    /// The steps: open the service's key (one system prompt, with a code); send the browser to
    /// approve; trade the code it brings back for this Mac's token, and save that at once; then
    /// ask for the Secret Key and master password, and unwrap or make the `agent` key.
    public static func link(
        origin: String, label: String, paths: ServicePaths, binding: BindingSecretStore, anchor: GenerationAnchor, protection: Protection,
        vault: VaultTransport = URLSessionVaultTransport(), clock: ServiceClock = SystemClock(), steps: LinkSteps, announce: (String) -> Void
    ) throws -> LinkSummary {
        let client = try VaultClient(origin: origin, transport: vault)
        let envelope = try Self.envelope(at: paths)
        guard let secret = try binding.read() else {
            throw LeaseError("This build of Relocker has no secret in your keychain, so it can't open the service's key. It was set up by another build.")
        }
        let code = String(format: "%06d", Int.random(in: 0..<1_000_000))
        announce(code)
        // Raised by this command, not by the service: it gets the sentence, and no window.
        var serviceKey = try LocalUnlock.open(
            envelope, bindingSecret: secret, reason: PromptRequest.link(host: client.origin.host ?? origin, code: code).reason, allowsPrompts: protection.allowsPrompts)
        defer { Encoding.wipe(&serviceKey) }
        let store = StateStore(url: paths.sealedState, anchor: anchor)
        guard var state = try store.load(serviceKey: serviceKey) else { throw LeaseError("Relocker's state file is missing. Set the service up again.") }

        // A link that stopped before the master password step is picked up where it stopped, as
        // long as the server still honours it. Otherwise this is a new link.
        var linked = state.link
        let sameServer = linked?.origin == client.origin.absoluteString
        var startsOver = linked == nil || !sameServer || linked?.agentKey != nil || linked?.replacing == true
        if !startsOver, let unfinished = linked {
            switch client.checkIn(token: unfinished.token) {
            case .ok: break
            case .relink, .revoked: startsOver = true
            case .off: throw VaultError("Your server has the Mac service turned off. Set MAC_SERVICE to on there, and deploy.", code: "MAC_SERVICE_OFF")
            case let .unreachable(why): throw VaultError("Your server gave no answer (\(why)). Nothing was changed.")
            }
        }
        if startsOver {
            let listener = try LoopbackListener()
            let request = try VaultLinking.begin(origin: client.origin, port: listener.port, label: label)
            steps.open(request.url)
            let returned = try listener.waitForCode(timeout: 300) { try VaultLinking.code(fromRequestLine: $0, request: request) }
            // Linking again replaces this Mac's earlier link at the same server, and no other device.
            let previous = sameServer ? linked?.token : nil
            if previous != nil {
                // Noted on disk before the server is asked. The server revokes the old link in
                // the same step that makes the new one; if its answer never arrives, the note is
                // what tells a later check-in that "revoked" doesn't mean the Mac was removed.
                state.link?.replacing = true
                try store.save(&state, serviceKey: serviceKey)
            }
            let made: (token: String, deviceID: String)
            do {
                made = try client.exchange(code: returned, redirectURI: request.redirectURI, verifier: request.verifier, previousToken: previous)
            } catch let error as VaultError where error.code != nil && previous != nil {
                // The server said no, in so many words, before it touched the old link.
                state.link?.replacing = nil
                try store.save(&state, serviceKey: serviceKey)
                throw error
            }
            linked = VaultLink(origin: client.origin.absoluteString, deviceID: made.deviceID, token: made.token, linkedAt: clock.wall)
            state.link = linked
            // Saved now: if anything after this fails, the token isn't lost and the link can be finished.
            try store.save(&state, serviceKey: serviceKey)
            steps.say("This Mac is linked. Now the keys.")
        } else {
            steps.say("This Mac was linked before, but never got the vault's key. Finishing that now.")
        }
        guard var link = linked else { throw LeaseError("The link was lost.") }

        var lastError: Error = VaultError("The master password or Secret Key isn't right.")
        for _ in 0..<3 {
            do {
                var secretKey = try PrintableKeyFormat.secretKey.parse(try steps.secretKey())
                defer { Encoding.wipe(&secretKey) }
                let found = try VaultLinking.agentKey(client: client, token: link.token, masterPassword: try steps.masterPassword(), secretKey: secretKey)
                link.keysetID = found.keysetID
                link.agentKey = found.key
                state.link = link
                try store.save(&state, serviceKey: serviceKey)
                return LinkSummary(origin: link.origin, linkedAt: link.linkedAt, isComplete: true, lastCheckIn: nil)
            } catch let error as VaultError where error.code == "INVALID_CREDENTIALS" {
                lastError = error
                steps.say("\(error) Try again.")
            } catch let error as RelockerError {
                lastError = VaultError(error.localizedDescription)
                steps.say("\(error.localizedDescription) Try again.")
            }
        }
        throw lastError
    }
}
