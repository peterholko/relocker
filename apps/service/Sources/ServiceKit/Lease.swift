import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases

/// Two clocks, in whole seconds. A lease is timed on the one that keeps counting through sleep
/// and can't be set, and also ends at the wall-clock time the owner was shown, whichever is first.
public protocol ServiceClock {
    /// Seconds since 1970, as the Mac's clock says.
    var wall: Int { get }
    /// Seconds on a clock that only moves forward, asleep or awake.
    var continuous: Int { get }
}

public struct SystemClock: ServiceClock {
    public init() {}
    public var wall: Int { Int(Date().timeIntervalSince1970) }
    // CLOCK_MONOTONIC_RAW keeps counting while the Mac sleeps; CLOCK_UPTIME_RAW would not.
    public var continuous: Int { Int(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000_000_000) }
}

public enum LeaseLimits {
    /// What the prompt, the terminal and the iPhone say about a lease over 24 hours.
    public static let longWarning =
        "This lease is longer than 24 hours. Agents can use it all that time, and it ends early if the Mac can't reach your server for 6 hours."

    /// A lease asked for without a length, at the Mac or of the iPhone: one hour. Anything
    /// longer is asked for in so many words.
    public static let standard = 60 * 60
    public static let longest = LeaseRequest.longestLease
    public static let shortest = 60
    /// A lease asked of the iPhone lasts at least this long, so that the ten minutes a request
    /// may wait for its approval don't use it up.
    public static let shortestByPhone = 15 * 60
    /// Past this, a lease needs the password-only approval key at the Mac, and regular check-ins.
    public static let long = 24 * 60 * 60
    public static let checkInWindow = 6 * 60 * 60
    /// A lease over 24 hours starts only if the service reached your server this recently (it
    /// checks in every five minutes). Without that, revoking the Mac from the web app might never
    /// reach it, and the lease would only end at its six-hour check-in deadline.
    public static let healthyLink = 15 * 60
    /// How long the service stays unlocked, serving nothing, after a lease runs out, so that the
    /// next one can be approved from the iPhone.
    public static let renewWindow = 7 * 24 * 60 * 60
    public static let requestLifetime = LeaseRequest.lifetime
}

public enum LeaseApprover: String, Equatable, Codable {
    /// The Mac's approval key that accepts a Watch or the password.
    case macWatchOrPassword
    /// The Mac's approval key that accepts only the password.
    case macPassword
    case phone
}

public enum LeaseEnd: Equatable {
    case expired
    case checkInDeadline
    /// `relocker lease end`.
    case ended
    case locked
    case revoked
    /// A new lease took its place.
    case replaced
}

public struct LeaseError: Error, Equatable, CustomStringConvertible {
    public let description: String
    /// Set where the refusal is one scripts should tell apart: locked, or outside what was set up.
    public let reason: RefusalReason?
    public init(_ description: String, reason: RefusalReason? = nil) {
        self.description = description
        self.reason = reason
    }
}

public struct ActiveLease: Equatable {
    public let repositories: [String]
    public let hosts: [LeaseHost]
    /// Wall-clock start and end, as the owner was shown them.
    public let start: Int
    public let end: Int
    public let approver: LeaseApprover
    /// When it ends on the clock that can't be set.
    let deadline: Int
    /// Whether it must keep checking in with the server (leases over 24 hours).
    let needsCheckIns: Bool

    public var cover: LeaseCover { LeaseCover(repositories: repositories, hosts: hosts) }
}

/// The words of the notification a lease's start posts on the Mac. Only names: nothing secret.
public enum LeaseNotice {
    public static func words(for lease: ActiveLease, now: Int) -> (title: String, body: String) {
        var covers: [String] = []
        if !lease.repositories.isEmpty { covers.append(lease.repositories.joined(separator: ", ")) }
        if !lease.hosts.isEmpty { covers.append(lease.hosts.map { "\($0.user)@\($0.name)" }.joined(separator: ", ")) }
        let end = Date(timeIntervalSince1970: TimeInterval(lease.end)).formatted(date: .abbreviated, time: .shortened)
        let approved = lease.approver == .phone ? "Approved on your iPhone." : "Approved at this Mac."
        return (
            "Agent lease started",
            "Until \(end) (\(ServiceCore.describe(max(0, lease.end - now)))): \(covers.joined(separator: "; ")). \(approved) Agents keep working while the screen is locked."
        )
    }
}

/// What the lease book did, for the service to act on: log it, notify, revoke tokens, forget keys.
public enum LeaseEvent: Equatable {
    case started(ActiveLease)
    case ended(LeaseEnd)
    /// The service must lock now: forget the `agent` key and everything opened with it.
    case locked
}

/// The Mac's two approval keys, by their public halves. Both are ML-DSA-87 keys.
public struct MacApprovalKeys: Equatable, Codable {
    public let watchOrPassword: [UInt8]
    public let password: [UInt8]

    public init(watchOrPassword: [UInt8], password: [UInt8]) {
        self.watchOrPassword = watchOrPassword
        self.password = password
    }

    func key(for approver: LeaseApprover) -> [UInt8]? {
        switch approver {
        case .macWatchOrPassword: return watchOrPassword
        case .macPassword: return password
        case .phone: return nil
        }
    }
}

/// What a lease covers and when it ends, before it is approved. At the Mac an approval key signs
/// these exact bytes; the key's access control raises the system prompt.
public struct LeaseTerms: Equatable {
    public let repositories: [String]
    public let hosts: [LeaseHost]
    public let start: Int
    public let end: Int

    public init(repositories: [String], hosts: [LeaseHost], start: Int, end: Int) {
        self.repositories = repositories.sorted()
        self.hosts = hosts.sorted(by: LeaseHost.before)
        self.start = start
        self.end = end
    }

    /// The bytes a Mac approval key signs. The label keeps the signature from meaning anything
    /// else. v2 names each server's account and agent key, as the iPhone's request does.
    public var signingBytes: Data {
        let json = JSONValue.object([
            ("repositories", .array(repositories.map { .string($0) })),
            ("hosts", .array(hosts.map {
                .object([("name", .string($0.name)), ("fingerprint", .string($0.fingerprint)), ("user", .string($0.user)), ("key", .string($0.key))])
            })),
            ("start", .number(Double(start))),
            ("end", .number(Double(end)))
        ])
        return Data(Array("relocker-lease-mac-v2".utf8) + [0] + Array(json.stringified().utf8))
    }
}

/// The iPhone that may approve leases, as the service keeps it: its key, and the Mac's
/// password-only approval key's signature over it. The record is checked every time it is used,
/// so replacing the iPhone's key means getting past the owner's Mac password.
public struct PhoneEnrollment: Equatable, Codable {
    public let name: String
    /// The iPhone's approval key: an ML-DSA-87 public key.
    public let publicKey: [UInt8]
    /// What sending it requests through your server takes. Nil for an iPhone enrolled by pasting
    /// its key, which approves by pasting too.
    public let relay: Relay?
    public let enrolledAt: Int
    public let signature: [UInt8]

    public struct Relay: Equatable, Codable {
        /// The iPhone's ML-KEM-1024 public key, which requests are sealed to.
        public let sealingKey: [UInt8]
        /// The iPhone's name at your server, which hands a request to that device alone.
        public let deviceID: String

        public init(sealingKey: [UInt8], deviceID: String) {
            self.sealingKey = sealingKey
            self.deviceID = deviceID
        }
    }

    /// A record without `relay` signs what it always has, so an iPhone enrolled before there was
    /// one stays enrolled. One with it signs all of it under another label: neither key can be
    /// swapped, and the second can't be taken off or added.
    public static func signingBytes(name: String, publicKey: [UInt8], relay: Relay? = nil, enrolledAt: Int) -> Data {
        var fields: [(String, JSONValue)] = [("name", .string(name)), ("key", .string(Encoding.base64URL(publicKey)))]
        if let relay { fields += [("sealingKey", .string(Encoding.base64URL(relay.sealingKey))), ("device", .string(relay.deviceID))] }
        fields.append(("enrolledAt", .number(Double(enrolledAt))))
        let label = relay == nil ? "relocker-phone-enrollment-v1" : "relocker-phone-enrollment-v2"
        return Data(Array(label.utf8) + [0] + Array(JSONValue.object(fields).stringified().utf8))
    }

    public init(name: String, publicKey: [UInt8], relay: Relay? = nil, enrolledAt: Int, signature: [UInt8]) {
        self.name = name
        self.publicKey = publicKey
        self.relay = relay
        self.enrolledAt = enrolledAt
        self.signature = signature
    }

    public func isValid(approvalKeys: MacApprovalKeys) -> Bool {
        Signatures.approvalVerifies(
            signature, over: Self.signingBytes(name: name, publicKey: publicKey, relay: relay, enrolledAt: enrolledAt), publicKey: approvalKeys.password)
    }
}

enum Signatures {
    /// An approval key's signature: ML-DSA-87, on the Mac and the iPhone alike.
    static func approvalVerifies(_ signature: [UInt8], over message: Data, publicKey: [UInt8]) -> Bool {
        ApprovalSignature.verifies(signature, over: Array(message), publicKey: publicKey)
    }

    /// An SSH key's signature, as r and s.
    static func p384Verifies(_ rawSignature: [UInt8], over message: Data, publicPoint: [UInt8]) -> Bool {
        guard
            let key = try? P384.Signing.PublicKey(x963Representation: Data(publicPoint)),
            let signature = try? P384.Signing.ECDSASignature(rawRepresentation: Data(rawSignature))
        else { return false }
        return key.isValidSignature(signature, for: message)
    }
}

/// Slows prompts down when they keep being refused, so that a program can't wear the owner down:
/// after three refused or timed-out prompts within ten minutes, none is raised for ten minutes.
public struct PromptGate {
    public static let window = 10 * 60
    public static let limit = 3

    private var refusals: [Int] = []
    private var blockedUntil = 0
    public private(set) var isPending = false

    public init() {}

    /// Whether a prompt may be raised now. Only one is ever pending.
    public mutating func begin(now: Int) -> Bool {
        guard !isPending, now >= blockedUntil else { return false }
        isPending = true
        return true
    }

    public mutating func finish(approved: Bool, now: Int) {
        isPending = false
        guard !approved else { return }
        refusals = refusals.filter { now - $0 < Self.window } + [now]
        if refusals.count >= Self.limit {
            blockedUntil = now + Self.window
            refusals = []
        }
    }
}

/// Limits the requests sent to the iPhone by themselves, so that a program can't wear the owner
/// down there either: five in ten minutes, and after three in a row that were declined or never
/// answered, none for ten minutes. It stops only the sending. A request can always be pasted, so
/// nothing that uses the limit up can keep the owner from a lease.
public struct SendGate {
    public static let window = 10 * 60
    public static let limit = 5
    public static let missesInARow = 3

    private var sent: [Int] = []
    private var misses = 0
    private var blockedUntil = 0

    public init() {}

    /// Why nothing may be sent now, or nil when it may.
    public func refusal(now: Int) -> String? {
        func minutes(until time: Int) -> String { ServiceCore.describe((max(1, time - now) + 59) / 60 * 60) }
        if now < blockedUntil {
            return "The last \(Self.missesInARow) requests were declined or not answered, so Relocker sends none for another \(minutes(until: blockedUntil))."
        }
        let recent = sent.filter { now - $0 < Self.window }
        guard recent.count >= Self.limit, let oldest = recent.first else { return nil }
        return "\(Self.limit) requests went to your iPhone in the last ten minutes. Relocker can send the next in \(minutes(until: oldest + Self.window))."
    }

    public mutating func noteSent(now: Int) {
        sent = sent.filter { now - $0 < Self.window } + [now]
    }

    /// How a request that was sent ended: approved, or declined or never answered. One that another
    /// request took the place of counts as sent and not as either.
    public mutating func noteEnd(approved: Bool, now: Int) {
        misses = approved ? 0 : misses + 1
        if misses >= Self.missesInARow {
            blockedUntil = now + Self.window
            misses = 0
        }
    }
}

/// How a request for the iPhone stands.
public enum RequestStanding: Equatable {
    case waiting(secondsLeft: Int)
    case approved(until: Int)
    case declined
    case ranOut
    /// Something else ended it: a lease started at the Mac, a newer request, another iPhone
    /// enrolled, or a server or repository it named that isn't set up any more.
    case dropped
}

/// Leases: starting them, timing them, ending them, and taking approvals from the iPhone. It
/// decides nothing about a single signature (that is `Policy`), and touches no key or socket.
/// It isn't thread-safe: the service calls it from one queue.
public final class LeaseBook {
    private let clock: ServiceClock
    private let macName: String
    /// What a lease may cover at most: the GitHub App's repositories and the agent SSH key's servers.
    private let allowedRepositories: () -> [String]
    private let allowedHosts: () -> [LeaseHost]
    private let approvalKeys: () -> MacApprovalKeys?
    private let phone: () -> PhoneEnrollment?

    public private(set) var isUnlocked = false
    private var lease: ActiveLease?
    /// After a lease ran out: until when, on the continuous clock, the iPhone may start the next.
    private var renewableUntil: Int?
    private var lastCheckIn = 0
    /// When the service last reached your server and wasn't told it is revoked, on the
    /// continuous clock. Nil until it has, and again after a lock.
    private var lastSuccessfulCheckIn: Int?
    /// The last lease's cover, for a renewal that asks for "the same again".
    private var lastCover: LeaseCover?
    private var pending: (request: LeaseRequest, expires: Int)?
    /// How the last request that isn't waiting any more ended, by its number.
    private var settled: (nonce: [UInt8], how: RequestStanding)?

    public init(
        clock: ServiceClock, macName: String, allowedRepositories: @escaping () -> [String], allowedHosts: @escaping () -> [LeaseHost],
        approvalKeys: @escaping () -> MacApprovalKeys?, phone: @escaping () -> PhoneEnrollment?
    ) {
        self.clock = clock
        self.macName = macName
        self.allowedRepositories = allowedRepositories
        self.allowedHosts = allowedHosts
        self.approvalKeys = approvalKeys
        self.phone = phone
    }

    // MARK: Unlocking and locking

    public func unlock() {
        isUnlocked = true
    }

    /// `relocker lock`, `relocker lease end`, a revocation: each ends any lease and locks at once,
    /// with no window for the iPhone afterwards.
    public func lock(because reason: LeaseEnd) -> [LeaseEvent] {
        var events: [LeaseEvent] = []
        if lease != nil { events.append(.ended(reason)) }
        if isUnlocked { events.append(.locked) }
        lease = nil
        renewableUntil = nil
        pending = nil
        settled = nil
        isUnlocked = false
        lastSuccessfulCheckIn = nil
        return events
    }

    /// Events produced when read-only queries advance the clock, held until `tick()` drains them
    /// so `.ended` / `.locked` transitions are never dropped.
    private var bufferedEvents: [LeaseEvent] = []

    /// Whether the service should lock when the screen does: yes, unless a lease is running or the
    /// window after one is still open.
    public func locksWithScreen() -> Bool {
        advance()
        return isUnlocked && lease == nil && renewableUntil == nil
    }

    // MARK: Time passing

    private func advance() {
        let now = clock.continuous
        if let active = lease {
            if now >= active.deadline || clock.wall >= active.end {
                // The window for the iPhone runs from when the lease was due to end, not from
                // whenever the service next looked.
                bufferedEvents += expire(.expired, windowFrom: min(now, active.deadline))
            } else if active.needsCheckIns, now - lastCheckIn > LeaseLimits.checkInWindow {
                bufferedEvents += expire(.checkInDeadline, windowFrom: now)
            }
        }
        if lease == nil, let until = renewableUntil, now >= until {
            renewableUntil = nil
            pending = nil
            settled = nil
            isUnlocked = false
            bufferedEvents.append(.locked)
        }
        if let waiting = pending, now >= waiting.expires { settlePending(.ranOut) }
    }

    private func settlePending(_ how: RequestStanding) {
        guard let waiting = pending else { return }
        settled = (waiting.request.nonce, how)
        pending = nil
    }

    /// Applies whatever time has done since the last call and drains any buffered transitions.
    public func tick() -> [LeaseEvent] {
        advance()
        let events = bufferedEvents
        bufferedEvents.removeAll()
        return events
    }

    /// Re-applies the current repository and server allowlists to any active lease, pending phone
    /// request and saved renewal cover. If nothing in an active lease remains allowed, the lease ends.
    public func enforceAllowedPolicy() -> [LeaseEvent] {
        var events = tick()
        let allowedRepos = Set(allowedRepositories().map { $0.lowercased() })
        let allowedHostSet = Set(allowedHosts())

        if let active = lease {
            let remainingRepos = active.repositories.filter { allowedRepos.contains($0.lowercased()) }
            let remainingHosts = active.hosts.filter { allowedHostSet.contains($0) }
            if remainingRepos.isEmpty && remainingHosts.isEmpty {
                events += expire(.ended, windowFrom: clock.continuous)
            } else if remainingRepos != active.repositories || remainingHosts != active.hosts {
                lease = ActiveLease(
                    repositories: remainingRepos, hosts: remainingHosts, start: active.start, end: active.end,
                    approver: active.approver, deadline: active.deadline, needsCheckIns: active.needsCheckIns)
            }
        }
        if let cover = lastCover {
            let remainingRepos = cover.repositories.filter { allowedRepos.contains($0.lowercased()) }
            let remainingHosts = cover.hosts.filter { allowedHostSet.contains($0) }
            lastCover = (remainingRepos.isEmpty && remainingHosts.isEmpty) ? nil : LeaseCover(repositories: remainingRepos, hosts: remainingHosts)
        }
        if let waiting = pending {
            let reposOk = waiting.request.repositories.allSatisfy { allowedRepos.contains($0.lowercased()) }
            let hostsOk = waiting.request.hosts.allSatisfy { allowedHostSet.contains(LeaseHost($0)) }
            if !reposOk || !hostsOk {
                settlePending(.dropped)
            }
        }
        return events
    }

    /// Cancels any waiting iPhone lease request: the enrolled iPhone was removed, or another took
    /// its place.
    public func clearPendingRequest() {
        settlePending(.dropped)
    }

    /// The request waiting for an approval, or the last one that was, by its number.
    public var lastRequest: (nonce: [UInt8], standing: RequestStanding)? {
        advance()
        if let waiting = pending { return (waiting.request.nonce, .waiting(secondsLeft: max(0, waiting.expires - clock.continuous))) }
        return settled.map { ($0.nonce, $0.how) }
    }

    /// How one request stands. One that neither waits nor was the last to has been replaced.
    public func standing(of nonce: [UInt8]) -> RequestStanding {
        guard let last = lastRequest, last.nonce == nonce else { return .dropped }
        return last.standing
    }

    /// The owner turned the request down on the iPhone. Nothing starts, and it can't be approved
    /// by pasting either. A request that isn't the one waiting is left as it is.
    public func declineRequest(_ nonce: [UInt8]) {
        advance()
        guard pending?.request.nonce == nonce else { return }
        settlePending(.declined)
    }

    private func expire(_ reason: LeaseEnd, windowFrom start: Int) -> [LeaseEvent] {
        lease = nil
        renewableUntil = start + LeaseLimits.renewWindow
        return [.ended(reason)]
    }

    /// The service reached the server and wasn't told it is revoked.
    public func noteCheckIn() {
        lastCheckIn = clock.continuous
        lastSuccessfulCheckIn = clock.continuous
    }

    /// Seconds since the service last reached your server, or nil if it hasn't since unlocking.
    public var secondsSinceCheckIn: Int? {
        lastSuccessfulCheckIn.map { max(0, clock.continuous - $0) }
    }

    /// Whether a lease over 24 hours may start: the Mac is linked and reached your server lately.
    public var linkIsHealthy: Bool {
        secondsSinceCheckIn.map { $0 <= LeaseLimits.healthyLink } ?? false
    }

    private func requireHealthyLink(forLength length: Int) throws {
        guard length > LeaseLimits.long, !linkIsHealthy else { return }
        let last = secondsSinceCheckIn.map { "The last one was \($0 / 60) minutes ago." } ?? "It hasn't reached your server since it was unlocked."
        throw LeaseError(
            "A lease over 24 hours needs this Mac linked to your Relocker server and checking in, so that removing the Mac in the web app is sure to end it. "
                + "\(last) Ask for 24 hours or less, or link the Mac with `relocker link`.")
    }

    public var active: ActiveLease? {
        advance()
        return lease
    }

    /// Seconds left in the lease, for `relocker lease status` and the reminder near the end.
    public var secondsLeft: Int? {
        guard let active else { return nil }
        return max(0, min(active.deadline - clock.continuous, active.end - clock.wall))
    }

    // MARK: Starting a lease

    private func check(repositories: [String], hosts: [LeaseHost], start: Int, end: Int) throws {
        guard end - start >= LeaseLimits.shortest else { throw LeaseError("A lease lasts at least a minute.") }
        guard end - start <= LeaseLimits.longest else { throw LeaseError("A lease lasts at most 7 days.") }
        try check(repositories: repositories, hosts: hosts)
    }

    private func check(repositories: [String], hosts: [LeaseHost]) throws {
        guard isUnlocked else { throw LeaseError("Relocker is locked. Unlock it at the Mac first.", reason: .locked) }
        guard !repositories.isEmpty || !hosts.isEmpty else { throw LeaseError("A lease needs at least one repository or server.") }
        let allowed = Set(allowedRepositories())
        if let extra = repositories.first(where: { !allowed.contains($0) }) {
            throw LeaseError("\(extra) isn't one of the GitHub App's repositories.", reason: .scopeDenied)
        }
        // Servers are matched by host key, account, agent key and name together, as they were set up at the Mac.
        let known = Set(allowedHosts())
        if let extra = hosts.first(where: { !known.contains($0) }) {
            throw LeaseError("\(extra.user)@\(extra.name) isn't a way in the agent SSH key knows. Add it at the Mac first.", reason: .scopeDenied)
        }
    }

    private func begin(repositories: [String], hosts: [LeaseHost], end: Int, approver: LeaseApprover) -> [LeaseEvent] {
        let now = clock.continuous, wall = clock.wall
        let started = ActiveLease(
            repositories: repositories, hosts: hosts, start: wall, end: end, approver: approver,
            deadline: now + (end - wall), needsCheckIns: end - wall > LeaseLimits.long)
        var events: [LeaseEvent] = []
        if lease != nil { events.append(.ended(.replaced)) }
        lease = started
        renewableUntil = nil
        lastCheckIn = now
        lastCover = started.cover
        // A request for the iPhone was made against the lease this one replaces. It is stale.
        settlePending(.dropped)
        events.append(.started(started))
        return events
    }

    /// The terms for a lease asked for at the Mac, to be shown in the prompt and signed.
    public func terms(repositories: [String], hosts: [LeaseHost], duration: Int) throws -> LeaseTerms {
        advance()
        guard duration >= LeaseLimits.shortest else { throw LeaseError("A lease lasts at least a minute.") }
        guard duration <= LeaseLimits.longest else { throw LeaseError("A lease lasts at most 7 days.") }
        let start = clock.wall
        let (end, overflow) = start.addingReportingOverflow(duration)
        guard !overflow else { throw LeaseError("A lease lasts at most 7 days.") }
        try check(repositories: repositories, hosts: hosts, start: start, end: end)
        try requireHealthyLink(forLength: duration)
        return LeaseTerms(repositories: repositories, hosts: hosts, start: start, end: end)
    }

    /// Which approval key a lease at the Mac needs: past 24 hours, the password-only one.
    public static func approver(for terms: LeaseTerms) -> LeaseApprover {
        terms.end - terms.start > LeaseLimits.long ? .macPassword : .macWatchOrPassword
    }

    /// Starts a lease approved at the Mac. `signature` is the approval key's, over the terms'
    /// signing bytes; a prompt whose result was merely claimed gets nothing.
    public func start(_ terms: LeaseTerms, signature: [UInt8], by approver: LeaseApprover) throws -> [LeaseEvent] {
        let earlier = tick()
        guard approver == Self.approver(for: terms) else { throw LeaseError("That lease needs the other approval key.") }
        guard let key = approvalKeys()?.key(for: approver), Signatures.approvalVerifies(signature, over: terms.signingBytes, publicKey: key) else {
            throw LeaseError("The approval didn't verify.")
        }
        // The owner may take a while over the prompt, but not long enough to approve stale terms.
        guard clock.wall - terms.start <= 5 * 60, clock.wall >= terms.start else { throw LeaseError("The approval took too long. Start again.") }
        try check(repositories: terms.repositories, hosts: terms.hosts, start: terms.start, end: terms.end)
        try requireHealthyLink(forLength: terms.end - terms.start)
        return earlier + begin(repositories: terms.repositories, hosts: terms.hosts, end: terms.end, approver: approver)
    }

    // MARK: Approving from the iPhone

    func enrolledPhone() throws -> PhoneEnrollment {
        guard let keys = approvalKeys(), let enrolled = phone(), enrolled.isValid(approvalKeys: keys) else {
            throw LeaseError("No iPhone is enrolled to approve leases. Enroll one at the Mac with `relocker phone add`.")
        }
        return enrolled
    }

    /// Makes a request for the iPhone. Whatever isn't named stays as in the current or last
    /// lease, so with nothing named it asks for the same again. A new request replaces the one
    /// before it, unless it asks for the same thing: then the one that is waiting is returned. An
    /// agent that retries mustn't take a request away while the owner is reading it.
    public func makeRequest(repositories: [String]?, hosts: [LeaseHost]?, duration: Int?, warnings: [String] = []) throws -> LeaseRequest {
        advance()
        guard isUnlocked else {
            throw LeaseError("Relocker is locked, so the iPhone can't start a lease. Unlock it and start one at the Mac.", reason: .locked)
        }
        _ = try enrolledPhone()
        guard repositories != nil || hosts != nil || lastCover != nil else {
            throw LeaseError("There is no earlier lease to renew. Say which repositories and servers you want.")
        }
        let wantedRepositories = repositories ?? lastCover?.repositories ?? []
        let wantedHosts = hosts ?? lastCover?.hosts ?? []
        let length = duration ?? LeaseLimits.standard
        guard length >= LeaseLimits.shortestByPhone else { throw LeaseError("A lease approved on the iPhone lasts at least 15 minutes.") }
        guard length <= LeaseLimits.longest else { throw LeaseError("A lease lasts at most 7 days.") }
        let issued = clock.wall
        let (until, overflow) = issued.addingReportingOverflow(length)
        guard !overflow else { throw LeaseError("A lease lasts at most 7 days.") }
        try check(repositories: wantedRepositories, hosts: wantedHosts, start: issued, end: until)
        try requireHealthyLink(forLength: length)
        let request: LeaseRequest
        do {
            request = try LeaseRequest(
                nonce: Encoding.randomBytes(LeaseRequest.nonceLength), mac: macName, repositories: wantedRepositories,
                hosts: wantedHosts.map(\.requestHost), issued: issued, until: until, warnings: warnings)
        } catch {
            throw LeaseError("\(error)")
        }
        if let waiting = pending, Self.asksForTheSame(request, as: waiting.request) { return waiting.request }
        pending = (request, clock.continuous + LeaseLimits.requestLifetime)
        return request
    }

    /// The same repositories and ways in, for as long or until the same time. (`--until 18:00`
    /// asked for twice is a different length each time, and may round to the next second.)
    private static func asksForTheSame(_ new: LeaseRequest, as old: LeaseRequest) -> Bool {
        new.repositories == old.repositories && new.hosts == old.hosts && (new.duration == old.duration || abs(new.until - old.until) <= 2)
    }

    /// Takes an approval line from the iPhone. It must sign the request this service is holding,
    /// with the enrolled iPhone's key, in time. An approval works once.
    public func accept(approvalLine: String) throws -> [LeaseEvent] {
        let earlier = tick()
        guard isUnlocked else { throw LeaseError("Relocker is locked, so the iPhone can't start a lease.", reason: .locked) }
        let enrolled = try enrolledPhone()
        let approval: LeaseApproval
        do {
            approval = try LeaseApproval.parse(line: approvalLine)
        } catch {
            throw LeaseError("\(error)")
        }
        guard let waiting = pending else {
            throw LeaseError("No request is waiting for an approval. It may have run out: make a new one with `relocker lease renew`.")
        }
        guard approval.approves(waiting.request, phoneKey: enrolled.publicKey) else {
            throw LeaseError("That approval isn't for the request Relocker is holding, or isn't from the enrolled iPhone.")
        }
        // Used up now, whatever comes next: an approval works once.
        settlePending(.dropped)
        let hosts = waiting.request.hosts.map(LeaseHost.init)
        // The request was checked when it was made; check again, since keys and servers can change.
        try check(repositories: waiting.request.repositories, hosts: hosts)
        guard waiting.request.until > clock.wall else { throw LeaseError("That lease would already be over.") }
        try requireHealthyLink(forLength: waiting.request.duration)
        let events = begin(repositories: waiting.request.repositories, hosts: hosts, end: waiting.request.until, approver: .phone)
        settled = (waiting.request.nonce, .approved(until: waiting.request.until))
        return earlier + events
    }
}
