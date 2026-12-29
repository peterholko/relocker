import Foundation
import RelockerCore
import RelockerLeases
import RelockerLeasesUI

/// The owner's server and the Mac behind it, as far as the iPhone can tell: one request at a time,
/// one answer each, and the Mac's own key for opening the answer.
@available(iOS 26.0, macOS 26.0, *)
private final class RelayDesk: @unchecked Sendable {
    struct Held {
        var id: String
        var sealed: Bytes
        var answer: String?
        var result: String?
        var expiresIn = 600
    }

    private let lock = NSLock()
    private var held: Held?
    private var answerKeys: [String: LeaseAnswerKey] = [:]
    private var log: [String] = []
    private var _keys: Bytes?
    private var _failure: APIError?
    private var _failsAnswers: APIError?
    private var _raw: String?
    private var _pausesAnswers = false

    var calls: [String] { lock.withLock { log } }
    var keys: Bytes? { lock.withLock { _keys } }
    /// What every call gets instead of an answer.
    var failure: APIError? { get { lock.withLock { _failure } } set { lock.withLock { _failure = newValue } } }
    /// What only sending an answer gets.
    var failsAnswers: APIError? { get { lock.withLock { _failsAnswers } } set { lock.withLock { _failsAnswers = newValue } } }
    /// Said in place of the request, word for word.
    var raw: String? { get { lock.withLock { _raw } } set { lock.withLock { _raw = newValue } } }
    var pausesAnswers: Bool { get { lock.withLock { _pausesAnswers } } set { lock.withLock { _pausesAnswers = newValue } } }

    /// The Mac asks, sealing to the keys it enrolled. Whatever was waiting is replaced.
    @discardableResult
    func ask(_ request: LeaseRequest, of offer: PhoneOffer, expiresIn: Int = 600) throws -> String {
        let (sealed, answerKey) = try LeaseRelay.seal(request, for: offer), id = Encoding.newUUID()
        lock.withLock {
            held = Held(id: id, sealed: sealed, expiresIn: expiresIn)
            answerKeys[id] = answerKey
        }
        return id
    }

    func end(_ id: String, _ result: String) { lock.withLock { if held?.id == id { held?.result = result } } }
    func withdraw() { lock.withLock { held = nil } }
    func answerElsewhere() { lock.withLock { held?.answer = "someone else's" } }

    /// The answer to a request, as the Mac opens it.
    func opened(_ id: String) throws -> LeaseAnswer? {
        let (key, answer) = lock.withLock { (answerKeys[id], held?.id == id ? held?.answer : nil) }
        guard let key, let answer else { return nil }
        return try key.open(try Encoding.fromBase64URL(answer))
    }

    func call(_ method: String, _ path: String, _ json: Data?, _ link: String) async throws -> Data {
        lock.withLock { log.append("\(method) \(path) \(link)") }
        if let failure { throw failure }
        func refuse(_ status: Int, _ code: String) -> APIError { .server(status: status, code: code, message: "") }
        let body = try json.map { try JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
        let place = "/api/lease-relay/"
        switch (method, String(path.dropFirst(place.count))) {
        case ("PUT", "phone-key"):
            let bytes = try Encoding.fromBase64URL(body["keys"] ?? "")
            lock.withLock { _keys = bytes }
            return Data(#"{"ok":true,"expiresIn":600}"#.utf8)
        case ("GET", "request"):
            if let raw { return Data(raw.utf8) }
            guard let held = lock.withLock({ held }) else { return Data(#"{"request":null}"#.utf8) }
            let state = held.result ?? (held.answer == nil ? "waiting" : "answered")
            let sealed = state == "waiting" ? #","sealed":"\#(Encoding.base64URL(held.sealed))""# : ""
            return Data(#"{"request":{"id":"\#(held.id)","state":"\#(state)","expiresIn":\#(held.expiresIn)\#(sealed)}}"#.utf8)
        case ("PUT", let name) where name.hasPrefix("request/") && name.hasSuffix("/answer"):
            while pausesAnswers { try await Task.sleep(for: .milliseconds(5)) }
            if let failsAnswers { throw failsAnswers }
            let id = String(name.dropFirst("request/".count).dropLast("/answer".count))
            return try lock.withLock {
                guard held?.id == id, held?.result == nil else { throw refuse(404, "REQUEST_GONE") }
                if let answer = held?.answer, answer != body["answer"] { throw refuse(409, "ALREADY_ANSWERED") }
                held?.answer = body["answer"]
                return Data(#"{"ok":true}"#.utf8)
            }
        default:
            throw refuse(404, "NOT_FOUND")
        }
    }
}

/// Stands in for the app's own Keychain group.
@available(iOS 26.0, macOS 26.0, *)
private final class MemoryKeyStore: ApprovalKeyStore {
    var kept: (link: String, key: HeldApprovalKey)?
    var last: ApprovedLease?
    /// The signer the next key gets.
    var nextSigner: () -> any ApprovalSigner = { CheckSigner() }
    var withoutSealingKey = false

    func keptKey() throws -> KeptApprovalKey? { kept.map { KeptApprovalKey(link: $0.link) } }
    func removeKey() throws { (kept, last) = (nil, nil) }
    func load() throws -> HeldApprovalKey? { kept?.key }
    func lastApproved() throws -> ApprovedLease? { last }
    func saveLastApproved(_ lease: ApprovedLease) throws { last = lease }

    func create(link: String) throws -> HeldApprovalKey {
        let signer = nextSigner(), made = try LeaseRelay.makeSealingKey()
        let offer = try PhoneOffer(approvalKey: signer.publicKey, sealingKey: made.publicKey)
        let key = HeldApprovalKey(signer: signer, sealing: withoutSealingKey ? nil : HeldApprovalKey.Sealing(offer: offer, seed: made.seed))
        kept = (link, key)
        last = nil
        return key
    }
}

/// A signer that waits, as the key does while Face ID is up.
@available(iOS 26.0, macOS 26.0, *)
private final class WaitingSigner: ApprovalSigner, @unchecked Sendable {
    let key = CheckSigner()
    private let lock = NSLock()
    private var _up = false, _answer: Bool?
    var publicKey: Bytes { key.publicKey }
    var isUp: Bool { lock.withLock { _up } }
    func answer(_ recognized: Bool) { lock.withLock { _answer = recognized } }

    func sign(_ message: Bytes) async throws -> Bytes {
        lock.withLock { (_up, _answer) = (true, nil) }
        defer { lock.withLock { _up = false } }
        while true {
            if let answer = lock.withLock({ _answer }) {
                guard answer else { throw LeaseApprovalError("Face ID was cancelled.") }
                return try await key.sign(message)
            }
            try await Task.sleep(for: .milliseconds(5))
        }
    }
}

/// The iPhone's side of a request carried by the owner's server: what shows, when it may be answered,
/// and what is sent.
@available(iOS 26.0, macOS 26.0, *)
enum LeaseArrivalChecks {
    /// A linked iPhone with its keys made, and a server and Mac for it.
    @MainActor
    private final class Phone {
        /// What the model reaches after the check is done with the phone: its last round of asking
        /// may still be under way.
        private final class Surroundings {
            var link: String? = "link-1"
            /// Times asked of the system to finish something, and not yet given back.
            var held = 0
        }

        let desk = RelayDesk()
        let store = MemoryKeyStore()
        let model: LeaseApprovalsModel
        private let around = Surroundings()
        var link: String? { get { around.link } set { around.link = newValue } }
        var held: Int { around.held }

        init(signer: (any ApprovalSigner)? = nil, window: Duration = .seconds(20), setUp: Bool = true) throws {
            if let signer { store.nextSigner = { signer } }
            let desk = desk, around = around
            model = LeaseApprovalsModel(
                store: store, currentLink: { around.link },
                relay: { try await desk.call($0, $1, $2, $3) }, pace: .init(interval: .milliseconds(10), window: window),
                stayAwake: {
                    around.held += 1
                    return { around.held -= 1 }
                })
            if setUp { _ = try store.create(link: "link-1") }
        }

        var offer: PhoneOffer { store.kept!.key.sealing!.offer }
        var request: WaitingLease? { if case let .request(request) = model.arrival { return request } else { return nil } }
        var stage: WaitingLease.Stage? { request?.stage }

        func until(_ what: String, file: StaticString = #fileID, line: UInt = #line, _ done: () throws -> Bool) async throws {
            for _ in 0..<1_000 {
                if try done() { return }
                try await Task.sleep(for: .milliseconds(5))
            }
            throw CheckFailure(description: "waited for \(what) (\(file):\(line))")
        }

        /// Long enough for several more rounds of asking.
        func aWhile() async throws { try await Task.sleep(for: .milliseconds(80)) }
    }

    static func sample(_ repository: String = "octo/app", length: Int = 3_600) throws -> LeaseRequest {
        try LeaseRequest(
            nonce: Encoding.randomBytes(16), mac: "Mac mini", repositories: [repository], hosts: [], issued: Int(Date().timeIntervalSince1970),
            until: Int(Date().timeIntervalSince1970) + length)
    }

    static func run(_ run: CheckRun) async {
        await enrolling(run)
        await answering(run)
        await changing(run)
        await leaving(run)
    }

    @MainActor
    private static func enrolling(_ run: CheckRun) async {
        await run.check("lease arrival: only an iPhone with a key asks the server anything") {
            let phone = try Phone(setUp: false)
            phone.model.cameToFront()
            try await phone.aWhile()
            try expectEqual(phone.desk.calls, [], "no key")
            guard case .missing = phone.model.key else { throw CheckFailure(description: "not offered to set up") }

            // A key from before, with nothing to open requests with, approves by pasting only.
            phone.store.withoutSealingKey = true
            try phone.model.setUp()
            phone.model.cameToFront()
            try await phone.aWhile()
            try expectEqual(phone.desk.calls, [], "no sealing key")
            try expect(phone.model.offerFingerprint == nil, "offered keys it doesn't have")
        }

        await run.check("lease arrival: the keys left for the Mac are the ones the fingerprint on the screen names") {
            let phone = try Phone(setUp: false)
            try phone.model.setUp()
            await phone.model.offerKeys()
            guard case let .waiting(until) = phone.model.offering else { throw CheckFailure(description: "not offered: \(phone.model.offering)") }
            try expect((590...601).contains(until.timeIntervalSinceNow), "ten minutes")
            let offered = try PhoneOffer.parse(bytes: try phone.desk.keys.unwrap("no keys left"))
            try expectEqual(offered, phone.offer)
            try expect(try offered.matches(typed: try phone.model.offerFingerprint.unwrap("no fingerprint")), "what the owner types at the Mac")

            for (failure, expected) in [
                (APIError.offline, LeaseRelayFailure.offline),
                (.server(status: 404, code: "NOT_FOUND", message: ""), .notCarried),
                (.server(status: 401, code: "TOKEN_EXPIRED", message: ""), .linkEnded)
            ] {
                phone.desk.failure = failure
                await phone.model.offerKeys()
                try expectEqual(phone.model.offering, .failed(expected))
            }
        }

        await run.check("lease arrival: a server's odd answers show nothing and crash nothing") {
            let phone = try Phone()
            let sealed = Encoding.base64URL(try LeaseRelay.seal(try sample(), for: phone.offer).sealed)
            for raw in [
                "", "[]", "<html>", #"{"request":{}}"#, #"{"request":{"id":"../../api/items","state":"waiting","expiresIn":600,"sealed":"\#(sealed)"}}"#,
                #"{"request":{"id":"\#(Encoding.newUUID())","state":"approved","expiresIn":600}}"#,
                #"{"request":{"id":"\#(Encoding.newUUID())","state":"waiting","expiresIn":600}}"#
            ] {
                phone.desk.raw = raw
                phone.model.cameToFront()
                try await phone.aWhile()
                try expect(phone.model.arrival == nil, "shown for \(raw.prefix(60))")
            }
            // It can't make a request last longer than the Mac waits.
            phone.desk.raw = #"{"request":{"id":"\#(Encoding.newUUID())","state":"waiting","expiresIn":999999999,"sealed":"\#(sealed)"}}"#
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            try expect(phone.request!.until.timeIntervalSinceNow <= 600, "waits \(phone.request!.until.timeIntervalSinceNow) seconds")
        }
    }

    @MainActor
    private static func answering(_ run: CheckRun) async {
        await run.check("lease arrival: a request shows by itself, and the approval the Mac gets is for exactly it") {
            let signer = CheckSigner(), phone = try Phone(signer: signer)
            phone.model.cameToFront()
            let request = try sample(), id = try phone.desk.ask(request, of: phone.offer)
            try await phone.until("the request") { phone.request != nil }
            try expectEqual(phone.request?.review.request, request)
            try expect(phone.request!.review.differences.isFirst, "nothing was approved here before")
            try expect(signer.signed.isEmpty, "showing it signs nothing")

            await phone.model.approveArrival()
            guard case let .approved(approval) = try phone.desk.opened(id) else { throw CheckFailure(description: "no approval reached the Mac") }
            try expect(approval.approves(request, phoneKey: signer.publicKey), "the Mac's check")
            try expectEqual(phone.stage, .sent)
            try expectEqual(phone.held, 0, "time asked of the system and never given back")
            phone.desk.end(id, "started")
            try await phone.until("the result") { phone.stage == .ended(.started) }

            // The next one is measured against it.
            phone.model.dismissArrival()
            try phone.desk.ask(try sample(), of: phone.offer)
            try await phone.until("the renewal") { phone.request != nil }
            try expect(phone.request!.review.differences.isSameLease, "a renewal isn't marked as one")
        }

        await run.check("lease arrival: declining signs nothing, and the Mac can tell it from an approval") {
            let signer = CheckSigner(), phone = try Phone(signer: signer)
            let id = try phone.desk.ask(try sample(), of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            await phone.model.declineArrival()
            try expectEqual(try phone.desk.opened(id), .declined)
            try expectEqual(phone.stage, .declined)
            try expect(signer.signed.isEmpty && phone.store.last == nil, "declining signed or remembered something")
            await phone.model.approveArrival()
            try expect(signer.signed.isEmpty, "approved after declining")
        }

        await run.check("lease arrival: Face ID refused goes back to the request, with the reason, to try again") {
            let signer = WaitingSigner(), phone = try Phone(signer: signer)
            let id = try phone.desk.ask(try sample(), of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            let first = Task { await phone.model.approveArrival() }
            try await phone.until("Face ID") { signer.isUp }
            try expect(phone.model.isSigningArrival, "the app isn't told Face ID is up")
            phone.model.dismissArrival()
            try expect(phone.request != nil, "put away while Face ID was up")
            signer.answer(false)
            await first.value
            try expectEqual(phone.stage, .reading)
            try expectEqual(phone.request?.problem, "Face ID was cancelled.")
            try expect(try phone.desk.opened(id) == nil && phone.store.last == nil, "sent or remembered")

            let second = Task { await phone.model.approveArrival() }
            try await phone.until("Face ID again") { signer.isUp }
            signer.answer(true)
            await second.value
            try expectEqual(phone.stage, .sent)
        }

        await run.check("lease arrival: an approval that couldn't be sent is sent again as it was, with no second Face ID") {
            let signer = CheckSigner(), phone = try Phone(signer: signer)
            let request = try sample(), id = try phone.desk.ask(request, of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            phone.desk.failsAnswers = .offline
            await phone.model.approveArrival()
            guard case let .unsent(_, approving, why) = phone.stage else { throw CheckFailure(description: "not kept: \(String(describing: phone.stage))") }
            try expect(approving && why.contains("can't be reached"), "says \(why)")
            try await phone.aWhile()
            phone.desk.failsAnswers = nil
            await phone.model.sendAgain()
            try expectEqual(phone.stage, .sent)
            try expectEqual(signer.signed.count, 1, "signed again")
            guard case let .approved(approval) = try phone.desk.opened(id) else { throw CheckFailure(description: "no approval reached the Mac") }
            try expect(approval.approves(request, phoneKey: signer.publicKey), "the Mac's check")
        }

        await run.check("lease arrival: a request for other keys says so once, and can't be approved") {
            let phone = try Phone(), earlier = try Phone()
            let id = try phone.desk.ask(try sample(), of: earlier.offer)
            phone.model.cameToFront()
            try await phone.until("the notice") { phone.model.arrival == .unreadable(id) }
            await phone.model.approveArrival()
            await phone.model.declineArrival()
            try expect(!phone.desk.calls.contains { $0.contains("/answer") }, "answered what it couldn't read")
            phone.model.dismissArrival()
            try await phone.aWhile()
            try expect(phone.model.arrival == nil, "said again after it was put away")
        }
    }

    @MainActor
    private static func changing(_ run: CheckRun) async {
        await run.check("lease arrival: a newer request never takes the place of the one being read") {
            let signer = CheckSigner(), phone = try Phone(signer: signer)
            let first = try phone.desk.ask(try sample("octo/app"), of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            let second = try phone.desk.ask(try sample("octo/secrets"), of: phone.offer)
            try await phone.until("the notice") { phone.stage == .over(.replaced) }
            try expectEqual(phone.request?.id, first)
            try expectEqual(phone.request?.review.request.repositories, ["octo/app"], "swapped under the owner's finger")
            await phone.model.approveArrival()
            await phone.model.declineArrival()
            try expect(signer.signed.isEmpty && !phone.desk.calls.contains { $0.contains("/answer") }, "a replaced request was answered")
            phone.model.dismissArrival()
            try await phone.until("the new one") { phone.request?.id == second }
        }

        await run.check("lease arrival: one replaced while Face ID is up is never approved in the new one's place") {
            let signer = WaitingSigner(), phone = try Phone(signer: signer)
            try phone.desk.ask(try sample("octo/app"), of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            let approving = Task { await phone.model.approveArrival() }
            try await phone.until("Face ID") { signer.isUp }
            let second = try phone.desk.ask(try sample("octo/secrets"), of: phone.offer)
            try await phone.aWhile()
            try expectEqual(phone.stage, .signing, "changed while Face ID was up")
            signer.answer(true)
            await approving.value
            try expect(try phone.desk.opened(second) == nil, "the new request got an answer")
            guard case .over = phone.stage else { throw CheckFailure(description: "shown as \(String(describing: phone.stage))") }
        }

        await run.check("lease arrival: one that ran out, was withdrawn or was answered elsewhere can't be approved") {
            let signer = CheckSigner()
            @MainActor func reading(expiresIn: Int = 600) async throws -> Phone {
                let phone = try Phone(signer: signer)
                try phone.desk.ask(try sample(), of: phone.offer, expiresIn: expiresIn)
                phone.model.cameToFront()
                try await phone.until("the request") { phone.request != nil }
                return phone
            }
            // Its time is up by this iPhone's clock, with the server out of reach.
            let late = try await reading(expiresIn: 0)
            late.desk.failure = .offline
            await late.model.approveArrival()
            try expectEqual(late.stage, .over(.ranOut))

            let withdrawn = try await reading()
            withdrawn.desk.withdraw()
            try await withdrawn.until("the notice") { withdrawn.stage == .over(.ranOut) }
            await withdrawn.model.approveArrival()

            let elsewhere = try await reading()
            elsewhere.desk.answerElsewhere()
            try await elsewhere.until("the notice") { elsewhere.stage == .over(.answeredAlready) }
            await elsewhere.model.approveArrival()
            try expect(signer.signed.isEmpty, "signed one that was over")

            // Approved by pasting meanwhile: the Mac says it started.
            let pasted = try await reading()
            pasted.desk.end(pasted.request!.id, "started")
            try await pasted.until("the result") { pasted.stage == .ended(.started) }
        }
    }

    @MainActor
    private static func leaving(_ run: CheckRun) async {
        await run.check("lease arrival: leaving the app while Face ID is up approves nothing") {
            let signer = WaitingSigner(), phone = try Phone(signer: signer)
            let id = try phone.desk.ask(try sample(), of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            let approving = Task { await phone.model.approveArrival() }
            try await phone.until("Face ID") { signer.isUp }
            phone.model.close()
            try expect(phone.model.arrival == nil, "still on the screen")
            signer.answer(true)
            await approving.value
            try expect(try phone.desk.opened(id) == nil && phone.store.last == nil, "sent or remembered")
            // It is still waiting, so it shows again.
            phone.model.cameToFront()
            try await phone.until("the request again") { phone.stage == .reading }
        }

        await run.check("lease arrival: one already approved is still sent after the owner leaves the app") {
            let phone = try Phone()
            let request = try sample(), id = try phone.desk.ask(request, of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            phone.desk.pausesAnswers = true
            let approving = Task { await phone.model.approveArrival() }
            try await phone.until("sending") { phone.stage == .sending }
            try expectEqual(phone.held, 1, "the system wasn't asked for time")
            phone.model.close()
            phone.desk.pausesAnswers = false
            await approving.value
            guard case .approved = try phone.desk.opened(id) else { throw CheckFailure(description: "the approval was lost") }
            try expect(phone.model.arrival == nil && phone.held == 0, "left something behind")
        }

        await run.check("lease arrival: the server is asked only while the app is in front, and for a while") {
            let phone = try Phone(window: .milliseconds(60))
            phone.model.cameToFront()
            try await phone.until("the window to pass") { phone.desk.calls.count >= 2 }
            try await Task.sleep(for: .milliseconds(150))
            let asked = phone.desk.calls.count
            try await phone.aWhile()
            try expectEqual(phone.desk.calls.count, asked, "still asking after its time")
            try expect(phone.desk.calls.allSatisfy { $0 == "GET /api/lease-relay/request link-1" }, "asked for something else: \(phone.desk.calls)")

            // Checking asks again, and says when there was nothing.
            await phone.model.checkNow()
            try expectEqual(phone.model.checked, .nothingWaiting)
            phone.desk.failure = .server(status: 404, code: "NOT_FOUND", message: "")
            await phone.model.checkNow()
            try expectEqual(phone.model.checked, .failed(.notCarried))
            phone.desk.failure = nil
            // A request on the screen is followed past the window.
            let id = try phone.desk.ask(try sample(), of: phone.offer)
            await phone.model.checkNow()
            try expect(phone.request != nil && phone.model.checked == .notYet, "not found by checking")
            try await Task.sleep(for: .milliseconds(150))
            phone.desk.end(id, "expired")
            try await phone.until("the result") { phone.stage == .ended(.expired) }
            try await phone.aWhile()
            let ended = phone.desk.calls.count
            try await phone.aWhile()
            try expectEqual(phone.desk.calls.count, ended, "still asking about one that is over")

            phone.model.cameToFront()
            phone.model.close()
            let closed = phone.desk.calls.count
            try await phone.aWhile()
            try expect(phone.desk.calls.count <= closed + 1, "still asking after the app was left")
        }

        await run.check("lease arrival: one put away unanswered comes back when the app is next opened, not before") {
            let phone = try Phone()
            let id = try phone.desk.ask(try sample(), of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            phone.model.dismissArrival()
            // Back from a system prompt or the Control Center.
            phone.model.cameToFront()
            try await phone.aWhile()
            try expect(phone.model.arrival == nil, "nagged")
            await phone.model.checkNow()
            try expect(phone.request?.id == id, "not shown when the owner asked")
            phone.model.dismissArrival()
            phone.model.close()
            phone.model.cameToFront()
            try await phone.until("the request again") { phone.request?.id == id }
        }

        await run.check("lease arrival: a link that ended takes the key with it, and nothing is approved or asked") {
            let signer = WaitingSigner(), phone = try Phone(signer: signer)
            let id = try phone.desk.ask(try sample(), of: phone.offer)
            phone.model.cameToFront()
            try await phone.until("the request") { phone.request != nil }
            let approving = Task { await phone.model.approveArrival() }
            try await phone.until("Face ID") { signer.isUp }
            phone.link = "link-2"
            signer.answer(true)
            await approving.value
            try expect(try phone.desk.opened(id) == nil, "approved under another link")
            try expect(phone.store.kept == nil, "the key outlived its link")
            let asked = phone.desk.calls.count
            phone.model.cameToFront()
            try await phone.aWhile()
            try expectEqual(phone.desk.calls.count, asked, "asked with no key")
        }
    }
}
