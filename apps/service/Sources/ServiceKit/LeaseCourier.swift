import Foundation
import RelockerCore
import RelockerLeases

/// Takes a lease request to the enrolled iPhone through your Relocker server, and brings the
/// answer back, so that nothing has to be copied and pasted (docs/ssh-and-agent-credentials.md,
/// "Approving from your iPhone").
///
/// It decides nothing. What it sends is sealed to the iPhone, and an approval it receives goes
/// through `ServiceCore.accept(approvalLine:)`, the same check a pasted one gets. If any of this
/// fails, pasting still works.
///
/// It asks the server only while a request is waiting: every 2 seconds for two minutes, then
/// every 5. All its calls take turns on one queue, so a request that replaces another can't be
/// overtaken by it. The core never waits for that queue, so it may be called from the core's own.
public final class LeaseCourier {
    /// The server and this Mac's token for it. The courier keeps no copy: it asks each time, and
    /// gets nothing once the service has locked.
    struct Link: Equatable {
        let origin: String
        let token: String
    }

    public enum Delivery: Equatable {
        case sent
        /// The same request is on the iPhone already.
        case alreadyThere
        /// Why it wasn't sent. It can still be pasted.
        case notSent(String)
    }

    /// How a request that was made is getting to the iPhone.
    public enum Carriage: Equatable {
        case notSent
        case sent
        /// It was sent, and no answer can come this way any more.
        case failed(String)
    }

    private struct Carried {
        /// The server's name for it. Random: it says nothing about the request.
        let id: String
        let nonce: [UInt8]
        let answerKey: LeaseAnswerKey
        let sentAt: Int
        var failure: String?
    }

    static let eagerSeconds = 2 * 60
    static let eagerPause = 2, pause = 5

    private let core: ServiceCore
    private let transport: VaultTransport
    private let clock: ServiceClock
    private let link: () -> Link?
    private let checkIn: () -> Void
    private let log: (String) -> Void
    private let later: (_ seconds: Int, _ work: @escaping () -> Void) -> Void
    private let queue = DispatchQueue(label: "relocker.lease-courier")
    /// Guards the two below, and is never held across a call to the core or the server.
    private let mutex = NSLock()
    private var carried: Carried?
    private var gate = SendGate()

    /// `checkIn` asks the service to check in with the server. It is the only thing a refusal
    /// here leads to: whether this Mac was removed is for a check-in to find out.
    init(
        core: ServiceCore, transport: VaultTransport, clock: ServiceClock, link: @escaping () -> Link?, checkIn: @escaping () -> Void,
        log: @escaping (String) -> Void,
        later: @escaping (_ seconds: Int, _ work: @escaping () -> Void) -> Void = { seconds, work in
            DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(seconds), execute: work)
        }
    ) {
        self.core = core
        self.transport = transport
        self.clock = clock
        self.link = link
        self.checkIn = checkIn
        self.log = log
        self.later = later
    }

    // MARK: Sending

    /// Sends a request the core has just made, or says why not. It returns once the server has
    /// answered, which takes a few seconds at most.
    public func send(_ request: LeaseRequest) -> Delivery {
        queue.sync {
            let before = mutex.withLock { carried }
            if let before, before.nonce == request.nonce, before.failure == nil { return .alreadyThere }
            // Something else may have been asked for while this waited its turn.
            guard case .waiting = core.standing(of: request.nonce) else { return .notSent("The request isn't waiting any more.") }
            let delivery = attempt(request)
            // What was on the iPhone is out of date, whether or not this one took its place there.
            if case .notSent = delivery, let before { putAway(before) }
            return delivery
        }
    }

    private func attempt(_ request: LeaseRequest) -> Delivery {
        guard let phone = core.enrolledPhone else { return .notSent("No iPhone is enrolled to approve leases.") }
        guard let relay = phone.relay, let offer = try? PhoneOffer(approvalKey: phone.publicKey, sealingKey: relay.sealingKey) else {
            return .notSent("Your iPhone was enrolled by pasting its key. Enroll it again with `relocker phone add`, with nothing after it, to approve without pasting.")
        }
        guard let link = link(), let client = try? VaultClient(origin: link.origin, transport: transport) else {
            return .notSent("This Mac isn't linked to your Relocker server. Link it with `relocker link`.")
        }
        if let refusal = mutex.withLock({ gate.refusal(now: clock.continuous) }) { return .notSent(refusal) }
        let id = Encoding.newUUID()
        let answerKey: LeaseAnswerKey
        do {
            let sealed = try LeaseRelay.seal(request, for: offer)
            answerKey = sealed.answerKey
            try client.sendLeaseRequest(token: link.token, id: id, device: relay.deviceID, sealed: sealed.sealed)
        } catch {
            noteRefusal(error)
            // Without an answer there is no telling whether the server has it.
            if (error as? VaultError)?.code == nil { try? client.withdrawLeaseRequest(token: link.token, id: id) }
            return .notSent("\(error)")
        }
        mutex.withLock {
            gate.noteSent(now: clock.continuous)
            carried = Carried(id: id, nonce: request.nonce, answerKey: answerKey, sentAt: clock.continuous)
        }
        // The service may have locked meanwhile. Then nobody is left to take the answer.
        guard self.link() != nil else {
            mutex.withLock { carried = nil }
            try? client.withdrawLeaseRequest(token: link.token, id: id)
            return .notSent("Relocker locked.")
        }
        log("lease request sent to \(phone.name) through your server")
        watch(id, in: Self.eagerPause)
        return .sent
    }

    /// Takes back a request that another replaced, if it is still out.
    private func putAway(_ old: Carried) {
        mutex.withLock { if carried?.id == old.id { carried = nil } }
        guard old.failure == nil, let link = link(), let client = try? VaultClient(origin: link.origin, transport: transport) else { return }
        try? client.withdrawLeaseRequest(token: link.token, id: old.id)
    }

    /// The server said this Mac isn't welcome. Only a check-in may act on that.
    private func noteRefusal(_ error: Error) {
        guard let code = (error as? VaultError)?.code, ["DEVICE_REVOKED", "TOKEN_EXPIRED", "TOKEN_UNKNOWN"].contains(code) else { return }
        checkIn()
    }

    // MARK: Waiting for the answer

    private func watch(_ id: String, in seconds: Int) {
        later(seconds) { [weak self] in
            guard let self else { return }
            queue.sync {
                // A newer request has a watch of its own.
                guard let carried = self.mutex.withLock({ self.carried }), carried.id == id, let next = self.ask(carried) else { return }
                self.watch(id, in: next)
            }
        }
    }

    /// Asks once. Returns the seconds until the next time, or nil when there is nothing to wait for.
    private func ask(_ carried: Carried) -> Int? {
        guard carried.failure == nil, let link = link(), let client = try? VaultClient(origin: link.origin, transport: transport) else { return nil }
        func report(_ result: String) { try? client.reportLease(token: link.token, id: carried.id, result: result) }
        func finish(approved: Bool?) {
            mutex.withLock {
                if self.carried?.id == carried.id { self.carried = nil }
                if let approved { gate.noteEnd(approved: approved, now: clock.continuous) }
            }
        }
        func fail(_ words: String, missed: Bool = true) {
            mutex.withLock {
                if self.carried?.id == carried.id { self.carried?.failure = words }
                if missed { gate.noteEnd(approved: false, now: clock.continuous) }
            }
            log("no answer can come through your server: \(words)")
        }

        switch core.standing(of: carried.nonce) {
        case .waiting:
            break
        case .approved:
            // The approval was pasted.
            finish(approved: true)
            report("started")
            return nil
        case .ranOut:
            finish(approved: false)
            report("expired")
            log("the lease request ran out with no answer")
            return nil
        case .declined, .dropped:
            finish(approved: nil)
            try? client.withdrawLeaseRequest(token: link.token, id: carried.id)
            return nil
        }

        let found: VaultClient.RelayedAnswer
        do {
            found = try client.leaseAnswer(token: link.token, id: carried.id)
        } catch {
            noteRefusal(error)
            switch (error as? VaultError)?.code {
            case "DEVICE_REVOKED"?, "TOKEN_EXPIRED"?, "TOKEN_UNKNOWN"?, "MAC_SERVICE_OFF"?, "NOT_FOUND"?:
                fail("\(error)")
                return nil
            default:
                // Offline, or a server having a bad moment. The request is good for ten minutes.
                return Self.pause
            }
        }
        switch found {
        case .waiting:
            return clock.continuous - carried.sentAt < Self.eagerSeconds ? Self.eagerPause : Self.pause
        case .gone:
            fail("Your server doesn't have the request any more.")
            return nil
        case let .answered(sealed):
            let answer: LeaseAnswer
            do {
                answer = try carried.answerKey.open(sealed)
            } catch {
                // Never a decline: only the iPhone can make one of those.
                fail("An answer came that your iPhone didn't make for this request.")
                report("refused")
                return nil
            }
            switch answer {
            case .declined:
                core.declineRequest(carried.nonce)
                finish(approved: false)
                try? client.withdrawLeaseRequest(token: link.token, id: carried.id)
            case let .approved(approval):
                do {
                    _ = try core.accept(approvalLine: approval.line, caller: "your iPhone, through your server")
                    finish(approved: true)
                    report("started")
                } catch {
                    fail("\(error)", missed: false)
                    report("refused")
                }
            }
            return nil
        }
    }

    // MARK: For the rest of the service

    /// How the request with this number is getting to the iPhone.
    public func carriage(of nonce: [UInt8]) -> Carriage {
        guard let carried = mutex.withLock({ carried }), carried.nonce == nonce else { return .notSent }
        return carried.failure.map(Carriage.failed) ?? .sent
    }

    /// The service is locking: forgets the request, and takes it back from the server with the
    /// link there was until now. It is called from the core's queue, so it only leaves word.
    func forget(link: Link?) {
        let last: Carried? = mutex.withLock {
            defer { carried = nil }
            return carried
        }
        guard let last, last.failure == nil, let link, let client = try? VaultClient(origin: link.origin, transport: transport) else { return }
        queue.async { try? client.withdrawLeaseRequest(token: link.token, id: last.id) }
    }

    /// Gives a request being taken back a moment to go, before the service exits.
    public func finish(timeout: TimeInterval) {
        let done = DispatchGroup()
        queue.async(group: done) {}
        _ = done.wait(timeout: .now() + timeout)
    }
}
