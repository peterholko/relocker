import Combine
import Foundation
import RelockerCore
import RelockerLeases

/// What the "Approve Leases for a Mac" screens work from: this iPhone's approval keys, the last
/// lease it approved, and the request waiting at the owner's server, if there is one. It belongs to
/// Relocker's optional Mac service. Nothing is made until the owner taps Set Up, and the vault
/// knows nothing about it: the app hands it the Keychain group to use and a way to call the
/// server, and tells it when the app comes and goes and when the iPhone is unlinked.
///
/// None of this needs the vault unlocked. The approval key asks for Face ID itself, each time.
@MainActor
public final class LeaseApprovalsModel: ObservableObject {
    /// A call to the owner's server, as this iPhone: what the app passes in.
    public typealias RelayCall = LeaseRelayClient.Call

    public enum Key {
        case notLoaded
        /// Not set up yet. A key stays on the iPhone it was made on, so a new iPhone starts here too.
        case missing
        /// The only way to the key. It signs nothing but a request it read itself.
        case ready(LeaseApprover)
        case unavailable(String)
    }

    /// This iPhone's public keys, on their way to the Mac that enrolls them.
    public enum Offering: Equatable {
        case none
        case sending
        /// At the server until then, for `relocker phone add` to fetch.
        case waiting(until: Date)
        case failed(LeaseRelayFailure)
    }

    /// What came of a check the owner asked for, when there is no request to show for it.
    public enum Checked: Equatable {
        case notYet, asking, nothingWaiting
        case failed(LeaseRelayFailure)
    }

    /// How often the server is asked for a request, and for how long after the app comes to the
    /// front. It is also asked while a request on the screen is open.
    public struct Pace: Sendable {
        public var interval: Duration
        public var window: Duration

        public init(interval: Duration = .seconds(3), window: Duration = .seconds(120)) {
            self.interval = interval
            self.window = window
        }
    }

    /// Looked up when the app comes to the front, or a screen opens.
    @Published public private(set) var key = Key.notLoaded
    @Published public private(set) var offering = Offering.none
    @Published public private(set) var checked = Checked.notYet
    /// What came from the Mac, for the app to show over everything else. It never turns into
    /// another request while it's being read.
    @Published public private(set) var arrival: LeaseArrival?
    @Published private var lastApproved: ApprovedLease?

    private let store: any ApprovalKeyStore
    private let unavailable: String?
    private let currentLink: () throws -> String?
    private let relay: LeaseRelayClient?
    private let pace: Pace
    /// Asks the system for time to finish a call after the app has left the screen, and returns
    /// what ends it. An owner who has just approved goes straight back to the agent's chat.
    private let stayAwake: @MainActor () -> @MainActor () -> Void
    private var sealing: HeldApprovalKey.Sealing?
    private var watching: Task<Void, Never>?
    /// Requests the owner put away without an answer, until the app has been left and opened again.
    private var putAway: Set<String> = []
    /// Raised each time the app closes this part. An approval still waiting for Face ID then
    /// records nothing and hands nothing out.
    private var generation = 0

    /// `unavailable`, if given, is why this build can't approve leases at all, and is all the
    /// screen then shows. `currentLink` names the link to the vault this iPhone has now, nil when it
    /// has none, and throws when that can't be told (`RelockerDevice.linkName`). `relay` makes a
    /// call to the owner's server. Without it, approving is by copy and paste only.
    public init(
        store: any ApprovalKeyStore, unavailable: String? = nil, currentLink: @escaping () throws -> String?,
        relay: RelayCall? = nil, pace: Pace = Pace(), stayAwake: @escaping @MainActor () -> @MainActor () -> Void = { {} }
    ) {
        self.store = store
        self.unavailable = unavailable
        self.currentLink = currentLink
        self.relay = relay.map(LeaseRelayClient.init(call:))
        self.pace = pace
        self.stayAwake = stayAwake
    }

    // MARK: The key

    /// Deletes an approval key that outlived the link it was made under, and drops it from the
    /// screen. The app asks this at launch and each time it comes to the front: the AutoFill
    /// extension can learn of a removal, and wipe the link, while the app isn't running, and it has
    /// no access to this key. Until a deletion works, the key is blocked and each call tries again.
    @discardableResult
    public func settle() -> ApprovalStanding {
        guard unavailable == nil else { return .noKey }
        let standing = ApprovalEnrollment.settle(store, currentLink: currentLink)
        if standing != .current, case .ready = key { close() }
        return standing
    }

    /// Finds the approval key, without asking for Face ID: only a signature does that.
    public func load() {
        if let unavailable {
            key = .unavailable(unavailable)
            return
        }
        do {
            switch settle() {
            case let .blocked(message), let .unknown(message):
                use(nil, .unavailable(message))
                return
            case .noKey, .current:
                break
            }
            if let held = try store.load() {
                use(held, .ready(try LeaseApprover(signer: held.signer)))
                lastApproved = try store.lastApproved()
            } else {
                use(nil, .missing)
            }
        } catch {
            use(nil, .unavailable(error.localizedDescription))
        }
    }

    private func use(_ held: HeldApprovalKey?, _ key: Key) {
        self.key = key
        sealing = held?.sealing
        lastApproved = nil
    }

    public func setUp() throws {
        guard unavailable == nil else { return }
        guard let link = try currentLink() else { throw LeaseApprovalError("Link this iPhone to your vault first.") }
        let held = try store.create(link: link)
        use(held, .ready(try LeaseApprover(signer: held.signer)))
        offering = .none
        watch()
    }

    /// Deletes the keys, and with them the memory of what was approved. The next key starts with
    /// nothing approved, so its first request shows everything as new.
    public func remove() throws {
        generation += 1
        stopWatching()
        arrival = nil
        offering = .none
        try store.removeKey()
        use(nil, .missing)
    }

    /// When this iPhone's key last approved a lease, if it has.
    public var lastLeaseApproved: Date? {
        guard case let .ready(approver) = key, approver.lastRequest(lastApproved) != nil else { return nil }
        return lastApproved?.approved
    }

    // MARK: Enrolling at the Mac

    /// What the owner types at the Mac. Nil when this iPhone can't be reached through the server.
    public var offerFingerprint: String? { relay == nil ? nil : sealing?.offer.fingerprint }

    /// Leaves this iPhone's public keys at the server, for `relocker phone add` to fetch. They are
    /// worth nothing to anyone else, and the fingerprint typed at the Mac tells them from others.
    public func offerKeys() async {
        guard let relay, let sealing, offering != .sending else { return }
        let started = generation
        offering = .sending
        do {
            try requireCurrent()
            guard let link = try currentLink() else { throw LeaseRelayFailure.linkEnded }
            let seconds = try await relay.offer(sealing.offer, link: link)
            guard started == generation else { return }
            offering = .waiting(until: Date().addingTimeInterval(TimeInterval(seconds)))
            // The first request may follow as soon as the Mac has enrolled this iPhone.
            watch()
        } catch {
            guard started == generation else { return }
            offering = .failed(error as? LeaseRelayFailure ?? .refused(error.localizedDescription))
        }
    }

    // MARK: Approving a pasted request

    /// Reads a pasted request and marks what the last approved lease didn't have.
    public func read(_ line: String) throws -> LeaseReview {
        guard case let .ready(approver) = key else { throw LeaseApprovalError("Set up this iPhone's approval key first.") }
        return try approver.read(line, lastApproved: lastApproved)
    }

    /// Signs the request behind Face ID and returns the approval line. The lease is recorded as
    /// the last one approved before the line is handed out.
    public func approve(_ review: LeaseReview) async throws -> String {
        try await sign(review).line
    }

    private func sign(_ review: LeaseReview) async throws -> LeaseApproval {
        guard case let .ready(approver) = key else { throw LeaseApprovalError("Set up this iPhone's approval key first.") }
        // Before Face ID is asked for, and again before the approval is handed out (`record`): the
        // link may have gone since the screen opened, or while Face ID was up.
        try requireCurrent()
        let started = generation
        return try await approver.approve(review) { lease in
            try await self.record(lease, since: started)
        }
    }

    private func record(_ lease: ApprovedLease, since started: Int) throws {
        guard started == generation else {
            throw LeaseApprovalError("Relocker closed while Face ID was up. Nothing was approved.")
        }
        try requireCurrent()
        try store.saveLastApproved(lease)
        lastApproved = lease
    }

    private func requireCurrent() throws {
        switch settle() {
        case .current: return
        case .noKey: throw LeaseApprovalError("This iPhone's link to your vault was removed, and its approval key with it. Nothing was approved.")
        case let .blocked(message), let .unknown(message): throw LeaseApprovalError(message)
        }
    }

    // MARK: The request at the server

    /// The app is in front. Looks for the key and, only if there is one, asks the server for a
    /// request: every few seconds for two minutes, and for as long as one is on the screen.
    /// Coming back from a system prompt or the Control Center counts too, and disturbs nothing.
    public func cameToFront() {
        let standing = settle()
        if case .ready = key, standing == .current { return watch() }
        load()
        watch()
    }

    /// Asks now, because the owner said so, and for two more minutes. One put away before shows again.
    public func checkNow() async {
        guard relay != nil, sealing != nil, case .ready = key, checked != .asking else { return }
        putAway = []
        checked = .asking
        let started = generation
        let found = await ask()
        guard started == generation else { return }
        switch found {
        case .answered: checked = arrival == nil ? .nothingWaiting : .notYet
        case let .failed(why): checked = .failed(why)
        case .dropped: checked = .notYet
        }
        watch()
    }

    private func stopWatching() {
        watching?.cancel()
        watching = nil
    }

    private func watch() {
        stopWatching()
        guard relay != nil, sealing != nil, case .ready = key else { return }
        let pace = pace
        watching = Task { [weak self] in
            let end = ContinuousClock.now + pace.window
            while !Task.isCancelled {
                switch await self?.ask() {
                // Out of reach, or asked to wait: what is on the screen stays, until its own time is up.
                case .answered, .failed(.offline), .failed(.refused): break
                // Nothing that asking again would change, or nobody left to ask for.
                case .failed, .dropped, nil: return
                }
                guard !Task.isCancelled else { return }
                if ContinuousClock.now >= end, self?.followsArrival != true { return }
                try? await Task.sleep(for: pace.interval)
            }
        }
    }

    private enum Asked {
        case answered
        case failed(LeaseRelayFailure)
        /// The app has been left, or the asking called off, since.
        case dropped
    }

    /// The server may still have something to say about what is on the screen.
    private var followsArrival: Bool {
        guard case let .request(current) = arrival else { return false }
        switch current.stage {
        case .reading, .signing, .sending, .unsent, .sent: return true
        case .declined, .ended, .over: return false
        }
    }

    /// Asks once, and shows what there is to show.
    private func ask() async -> Asked {
        guard let relay, let sealing, case .ready = key else { return .dropped }
        let started = generation
        do {
            guard let link = try currentLink() else { throw LeaseRelayFailure.linkEnded }
            let held = try await relay.held(link: link)
            guard started == generation, !Task.isCancelled else { return .dropped }
            take(held, sealing)
            return .answered
        } catch {
            return started == generation ? .failed(error as? LeaseRelayFailure ?? .refused(error.localizedDescription)) : .dropped
        }
    }

    /// Sets what the server holds beside what is on the screen.
    private func take(_ held: LeaseRelayClient.Held?, _ sealing: HeldApprovalKey.Sealing) {
        if case .request(var current) = arrival {
            if let held, held.id == current.id {
                switch held.state {
                case .waiting:
                    return
                case .answered:
                    // Not by this screen, which would be past reading by now.
                    if current.canBeAnswered { current.stage = .over(.answeredAlready) }
                case let .ended(result):
                    // `signing` and `sending` find out for themselves.
                    if current.canBeAnswered || current.stage == .sent { current.stage = .ended(result) }
                }
            } else if current.canBeAnswered {
                // Never swapped for the new one: the owner is in the middle of reading this one.
                current.stage = .over(held == nil ? .ranOut : .replaced)
            }
            arrival = .request(current)
            return
        }
        guard let held, case let .waiting(sealed) = held.state, !putAway.contains(held.id) else {
            if case .unreadable = arrival { arrival = nil }
            return
        }
        if case .unreadable(held.id) = arrival { return }
        arrival = open(sealed, held, sealing)
    }

    /// Face ID is up for the request on the screen.
    public var isSigningArrival: Bool {
        if case let .request(current) = arrival { return current.stage == .signing }
        return false
    }

    private func open(_ sealed: Bytes, _ held: LeaseRelayClient.Held, _ sealing: HeldApprovalKey.Sealing) -> LeaseArrival {
        guard #available(iOS 26.0, macOS 26.0, *), case let .ready(approver) = key,
            let opened = try? LeaseRelay.open(sealed, offer: sealing.offer, seed: sealing.seed),
            let review = try? approver.read(opened.request.line, lastApproved: lastApproved)
        else { return .unreadable(held.id) }
        return .request(WaitingLease(
            id: held.id, review: review, until: Date().addingTimeInterval(TimeInterval(held.expiresIn)), answerKey: opened.answerKey))
    }

    /// Changes the request on the screen, if it is still the one named.
    private func update(_ id: String, _ change: (inout WaitingLease) -> Void) {
        guard case .request(var current) = arrival, current.id == id else { return }
        change(&current)
        arrival = .request(current)
    }

    /// Signs the request on the screen behind Face ID, and sends the approval to the Mac.
    public func approveArrival() async {
        guard case let .request(current) = arrival, current.stage == .reading else { return }
        guard !current.hasRunOut(at: Date()) else { return update(current.id) { $0.stage = .over(.ranOut) } }
        update(current.id) { $0.stage = .signing }
        do {
            let approval = try await sign(current.review)
            // From here on the owner has said yes, so it is sent even if the app has been left since.
            await send(try current.answerKey.seal(.approved(approval)), approving: true, for: current.id)
        } catch {
            update(current.id) {
                $0.stage = .reading
                $0.problem = error.localizedDescription
            }
        }
    }

    /// Says no. It takes no Face ID: it starts nothing.
    public func declineArrival() async {
        guard case let .request(current) = arrival, current.stage == .reading else { return }
        do {
            await send(try current.answerKey.seal(.declined), approving: false, for: current.id)
        } catch {
            update(current.id) { $0.problem = error.localizedDescription }
        }
    }

    /// The same answer once more, after it couldn't be sent. No second Face ID.
    public func sendAgain() async {
        guard case let .request(current) = arrival, case let .unsent(answer, approving, _) = current.stage else { return }
        await send(answer, approving: approving, for: current.id)
    }

    private func send(_ answer: Bytes, approving: Bool, for id: String) async {
        guard let relay else { return }
        update(id) {
            $0.stage = .sending
            $0.problem = nil
        }
        let finished = stayAwake()
        defer { finished() }
        do {
            guard let link = try currentLink() else { throw LeaseRelayFailure.linkEnded }
            try await relay.answer(answer, to: id, link: link)
            update(id) { $0.stage = approving ? .sent : .declined }
            // Two more minutes of asking, for what the Mac made of it.
            if approving, arrival != nil { watch() }
        } catch LeaseRelayFailure.gone {
            update(id) { $0.stage = .over(.ranOut) }
        } catch LeaseRelayFailure.answeredAlready {
            update(id) { $0.stage = .over(.answeredAlready) }
        } catch {
            update(id) { $0.stage = .unsent(answer, approving: approving, why: error.localizedDescription) }
        }
    }

    /// Puts away what is on the screen, and looks for another. A request put away unanswered shows
    /// again the next time the app is opened, if it's still waiting.
    public func dismissArrival() {
        switch arrival {
        case let .request(current):
            // Face ID is up, or the answer is on its way: there is nothing to put away yet.
            guard current.stage != .signing, current.stage != .sending else { return }
            putAway.insert(current.id)
        case let .unreadable(id): putAway.insert(id)
        case nil: return
        }
        arrival = nil
        watch()
    }

    // MARK: Closing

    /// The app has left the screen. What it held is dropped, and so is an approval still waiting
    /// for Face ID. One already signed is still sent.
    public func close() {
        generation += 1
        stopWatching()
        arrival = nil
        putAway = []
        offering = .none
        checked = .notYet
        use(nil, .notLoaded)
    }

    /// This iPhone is no longer linked to the vault: forgotten here, or removed in the web app.
    /// Its approval key goes with the rest of what the app kept. If that fails, the key is blocked
    /// all the same, because its link is gone, and `settle` tries again.
    public func forget() {
        close()
        settle()
    }
}

/// What came from the Mac through the owner's server.
public enum LeaseArrival: Equatable {
    case request(WaitingLease)
    /// Sealed to other keys than this iPhone has now, or damaged. The Mac probably enrolled an
    /// earlier key.
    case unreadable(String)
}

/// A request waiting at the server, opened, and how far answering it has come.
public struct WaitingLease: Equatable {
    public enum Stage: Equatable {
        case reading
        /// Face ID is up.
        case signing
        case sending
        /// Answered, and the answer couldn't be sent. It is kept, to send again.
        case unsent(Bytes, approving: Bool, why: String)
        /// Approved and at the server. The Mac hasn't said what it made of it.
        case sent
        case declined
        /// What the server says the Mac reported. It comes with no proof.
        case ended(LeaseRelayClient.Result)
        /// It can't be answered from here any more.
        case over(Over)
    }

    public enum Over: Equatable {
        case ranOut, replaced, answeredAlready
    }

    /// The server's name for it, which says nothing about it.
    public let id: String
    public let review: LeaseReview
    /// When the Mac stops waiting, by this iPhone's clock.
    public let until: Date
    let answerKey: LeaseAnswerKey
    public internal(set) var stage = Stage.reading
    /// Why the last try didn't sign.
    public internal(set) var problem: String?

    public func hasRunOut(at now: Date) -> Bool { now >= until }

    /// Nothing has been sent, and nothing is on its way.
    var canBeAnswered: Bool {
        switch stage {
        case .reading, .unsent: return true
        default: return false
        }
    }
}
