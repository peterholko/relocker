import Foundation
import RelockerCore
import RelockerLeases
import Testing
@testable import RelockerCommands
@testable import ServiceKit

/// The server's letterbox for lease requests, in memory, with the answers the real one gives
/// (apps/worker/src/routes/lease-relay.ts). Both sides of it are here: what the Mac calls goes
/// through `answer`, and a test plays the iPhone with the rest.
final class RelayBox: @unchecked Sendable {
    struct Message {
        var id: String
        var device: String
        var sealed: [UInt8]
        var answer: [UInt8]?
        var result: String?
    }

    private let lock = NSLock()
    private var held: Message?
    private var sends = 0
    private var asks = 0
    private var offered: (device: String, keys: [UInt8])?
    /// Refuses the next calls with this status and code.
    private var refusing: (Int, String)?

    var message: Message? { lock.withLock { held } }
    var sent: Int { lock.withLock { sends } }
    var asked: Int { lock.withLock { asks } }
    func put(answer: [UInt8]) { lock.withLock { held?.answer = answer } }
    func lose() { lock.withLock { held = nil } }
    func offer(_ keys: [UInt8], from device: String) { lock.withLock { offered = (device, keys) } }
    func refuse(_ refusal: (Int, String)?) { lock.withLock { refusing = refusal } }

    func answer(_ method: String, _ path: String, _ body: [String: Any]) -> (status: Int, json: [String: Any]) {
        lock.withLock {
            if let refusing { return (refusing.0, ["error": ["code": refusing.1, "message": "refused"]]) }
            let parts = path.split(separator: "/").map(String.init)
            switch (method, parts.first, parts.dropFirst().first, parts.dropFirst(2).first) {
            case ("GET", "phone-key"?, nil, nil):
                return (200, ["offer": offered.map { ["device": $0.device, "keys": Encoding.base64URL($0.keys), "expiresIn": 600] as [String: Any] } ?? NSNull()])
            case ("PUT", "request"?, nil, nil):
                guard let id = body["id"] as? String, let device = body["device"] as? String, let sealed = (body["sealed"] as? String).flatMap({ try? Encoding.fromBase64URL($0) }),
                    LeaseRelay.sealedLengths.contains(sealed.count)
                else { return (400, ["error": ["code": "INVALID_REQUEST"]]) }
                held = Message(id: id, device: device, sealed: sealed)
                sends += 1
                return (200, ["ok": true, "expiresIn": 600])
            case let ("GET", "request"?, id?, nil):
                asks += 1
                guard let held, held.id == id, held.result == nil else { return (200, ["state": "gone"]) }
                return (200, held.answer.map { ["state": "answered", "answer": Encoding.base64URL($0)] } ?? ["state": "waiting"])
            case let ("PUT", "request"?, id?, "result"?):
                guard held?.id == id, held?.result == nil else { return (404, ["error": ["code": "REQUEST_GONE"]]) }
                held?.result = body["result"] as? String
                return (200, ["ok": true])
            case let ("DELETE", "request"?, id?, nil):
                if held?.id == id { held = nil }
                return (200, ["ok": true])
            default:
                return (404, ["error": ["code": "NOT_FOUND"]])
            }
        }
    }
}

/// The owner's iPhone: both its keys, in software, and what it does with a request it is handed.
struct TestPhone {
    let approval = TestApprovalKey()
    let seed: Data
    let offer: PhoneOffer
    let deviceID = Encoding.newUUID()

    init() throws {
        let sealing = try LeaseRelay.makeSealingKey()
        seed = sealing.seed
        offer = try PhoneOffer(approvalKey: approval.publicKey, sealingKey: sealing.publicKey)
    }

    func open(_ box: RelayBox) throws -> (request: LeaseRequest, answerKey: LeaseAnswerKey) {
        let message = try #require(box.message)
        #expect(message.device == deviceID, "the server is told to hand it to this iPhone")
        return try LeaseRelay.open(message.sealed, offer: offer, seed: seed)
    }

    func approval(of request: LeaseRequest, signedBy key: TestApprovalKey? = nil) throws -> LeaseApproval {
        try LeaseApproval(nonce: request.nonce, signature: (key ?? approval).sign(Data(LeaseApproval.message(for: request))))
    }

    @discardableResult
    func approve(_ box: RelayBox) throws -> LeaseRequest {
        let opened = try open(box)
        box.put(answer: try opened.answerKey.seal(.approved(try approval(of: opened.request))))
        return opened.request
    }

    func decline(_ box: RelayBox) throws {
        box.put(answer: try open(box).answerKey.seal(.declined))
    }
}

private final class RelayTransport: VaultTransport {
    let box = RelayBox()
    var offline = false
    /// Takes the message and loses the server's answer.
    var losesAnswers = false
    var tokens: Set<String> = []
    func send(_ request: URLRequest) throws -> (status: Int, body: Data) {
        if offline { throw VaultError("Your Relocker server couldn't be reached: offline") }
        tokens.insert(request.value(forHTTPHeaderField: "Authorization") ?? "")
        let body = request.httpBody.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        let path = request.url?.path.replacingOccurrences(of: "/api/lease-relay/", with: "") ?? ""
        let answer = box.answer(request.httpMethod ?? "", path, body)
        if losesAnswers, request.httpMethod == "PUT" { throw VaultError("Your Relocker server didn't answer in time.") }
        return (answer.status, try JSONSerialization.data(withJSONObject: answer.json))
    }
}

private final class Approvals: KeySigner, MacApprover {
    let watch = TestApprovalKey(), password = TestApprovalKey()
    var reasons: [String] = []
    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] { throw SocketError("nothing signs here") }
    func approve(_ bytes: Data, with approver: ServiceKit.LeaseApprover, reason: String) throws -> [UInt8] {
        reasons.append(reason)
        return (approver == .macPassword ? password : watch).sign(bytes)
    }
}

/// A courier between an unlocked core with an iPhone enrolled, and the box. Time passes only when
/// a test says so.
private final class Round {
    let clock = TestClock(), transport = RelayTransport(), hands = Approvals()
    let phone: TestPhone
    let core: ServiceCore
    var courier: LeaseCourier!
    var link: LeaseCourier.Link? = LeaseCourier.Link(origin: "https://vault.example", token: "rlkd_the-token")
    var checkIns = 0
    var log: [String] = []
    /// What the courier asked to do later, and after how many seconds.
    var due: [(at: Int, work: () -> Void)] = []
    var pauses: [Int] = []
    var box: RelayBox { transport.box }

    init(enroll: Bool = true) throws {
        phone = try TestPhone()
        let keys = MacApprovalKeys(watchOrPassword: hands.watch.publicKey, password: hands.password.publicKey)
        core = ServiceCore(
            macName: "Mac mini", keys: [], repositories: ["octo/app", "octo/site"], approvalKeys: keys, phone: nil, clock: clock, signer: hands, approver: hands)
        courier = LeaseCourier(
            core: core, transport: transport, clock: clock, link: { [unowned self] in link }, checkIn: { [unowned self] in checkIns += 1 },
            log: { [unowned self] in log.append($0) },
            later: { [unowned self] seconds, work in
                pauses.append(seconds)
                due.append((clock.continuous + seconds, work))
            })
        core.unlock()
        if enroll {
            _ = try core.enrollPhone(offer: phone.offer, deviceID: phone.deviceID, typed: phone.offer.fingerprint, name: "iPhone", caller: "a test", announce: { _, _ in })
        }
    }

    func ask(_ repositories: [String]? = ["octo/app"], seconds: Int? = nil) throws -> LeaseRequest {
        try core.makeRequest(repositories: repositories, hostNames: nil, seconds: seconds, caller: "a test")
    }

    func send(_ repositories: [String] = ["octo/app"], seconds: Int? = nil) throws -> LeaseCourier.Delivery {
        courier.send(try ask(repositories, seconds: seconds))
    }

    /// Lets time pass, doing what falls due on the way.
    func pass(_ seconds: Int) {
        let end = clock.continuous + seconds
        while let next = due.indices.min(by: { due[$0].at < due[$1].at }), due[next].at <= end {
            let item = due.remove(at: next)
            clock.advance(max(0, item.at - clock.continuous))
            item.work()
        }
        clock.advance(end - clock.continuous)
    }

    func refusal(_ delivery: LeaseCourier.Delivery) -> String? {
        if case let .notSent(why) = delivery { return why }
        return nil
    }
}

@Suite struct CourierTests {
    @Test func aRequestGoesToTheIPhoneAndItsApprovalStartsTheLease() throws {
        let round = try Round()
        #expect(try round.send() == .sent)
        #expect(round.transport.tokens == ["Bearer rlkd_the-token"])
        // The server holds nothing it could read.
        let held = try #require(round.box.message)
        let text = String(decoding: held.sealed, as: UTF8.self)
        #expect(!text.contains("octo") && !text.contains("Mac mini"))

        round.pass(6)
        #expect(round.core.status().lease == nil)
        let request = try round.phone.approve(round.box)
        #expect(request.repositories == ["octo/app"] && request.mac == "Mac mini")
        round.pass(2)
        let lease = try #require(round.core.status().lease)
        #expect(lease.approver == .phone && lease.end == request.until)
        #expect(round.box.message?.result == "started")
        #expect(round.core.standing(of: request.nonce) == .approved(until: request.until))
        // Nothing more is asked of the server.
        let asked = round.box.asked
        round.pass(3_000)
        #expect(round.box.asked == asked && round.due.isEmpty)
    }

    @Test func theServerIsAskedOftenAtFirstAndOnlyWhileARequestWaits() throws {
        let round = try Round()
        round.pass(1_000)
        #expect(round.due.isEmpty && round.box.asked == 0)
        let request = try round.ask()
        #expect(round.courier.send(request) == .sent)
        round.pass(LeaseLimits.requestLifetime + 5)
        #expect(round.pauses.prefix(60).allSatisfy { $0 == 2 } && round.pauses.dropFirst(61).allSatisfy { $0 == 5 })
        #expect((150...165).contains(round.box.asked), "\(round.box.asked) questions for a request nobody answered")
        #expect(round.due.isEmpty)
        #expect(round.core.standing(of: request.nonce) == .ranOut && round.box.message?.result == "expired")
        // An approval that comes after that starts nothing.
        round.pass(600)
        #expect(round.core.status().lease == nil)
    }

    @Test func aDeclineEndsTheRequestAndCannotBeUndoneByPasting() throws {
        let round = try Round()
        let request = try round.ask()
        #expect(round.courier.send(request) == .sent)
        try round.phone.decline(round.box)
        round.pass(2)
        #expect(round.core.standing(of: request.nonce) == .declined)
        #expect(round.box.message == nil, "nothing is left at the server")
        let line = try round.phone.approval(of: request).line
        #expect(throws: LeaseError.self) { try round.core.accept(approvalLine: line, caller: "a test") }
        // The same thing asked for again is a new request.
        #expect(try round.ask().nonce != request.nonce)
    }

    @Test func whatTheIPhoneDidntMakeStartsNothingAndIsNoDecline() throws {
        // Junk, an answer made for another request, and one from someone who only has public keys.
        for forge in 0..<3 {
            let round = try Round()
            let request = try round.ask()
            #expect(round.courier.send(request) == .sent)
            switch forge {
            case 0: round.box.put(answer: Encoding.randomBytes(LeaseAnswerKey.sealedLength))
            case 1: round.box.put(answer: [])
            default:
                let other = try LeaseRelay.seal(request, for: round.phone.offer)
                round.box.put(answer: try other.answerKey.seal(.approved(try round.phone.approval(of: request))))
            }
            round.pass(2)
            #expect(round.core.status().lease == nil && round.box.message?.result == "refused")
            guard case .failed = round.courier.carriage(of: request.nonce) else { Issue.record("not failed"); return }
            // It spoils only this way back: the request still waits, for pasting or for sending again.
            guard case .waiting = round.core.standing(of: request.nonce) else { Issue.record("not waiting"); return }
            #expect(round.courier.send(try round.ask()) == .sent && round.box.sent == 2)
            try round.phone.approve(round.box)
            round.pass(2)
            #expect(round.core.status().lease != nil)
        }
    }

    @Test func anApprovalByAnotherKeyIsRefusedLikeAPastedOne() throws {
        let round = try Round()
        let request = try round.ask()
        #expect(round.courier.send(request) == .sent)
        let opened = try round.phone.open(round.box)
        round.box.put(answer: try opened.answerKey.seal(.approved(try round.phone.approval(of: request, signedBy: TestApprovalKey()))))
        round.pass(2)
        #expect(round.core.status().lease == nil && round.box.message?.result == "refused")
        _ = try round.core.accept(approvalLine: try round.phone.approval(of: request).line, caller: "a test")
        #expect(round.core.status().lease != nil, "the real approval still works, pasted")
    }

    @Test func askingAgainForTheSameThingSendsNothing() throws {
        let round = try Round()
        let first = try round.ask()
        #expect(round.courier.send(first) == .sent)
        round.pass(60)
        for _ in 0..<10 { #expect(try round.send() == .alreadyThere) }
        #expect(round.box.sent == 1)
        try round.phone.approve(round.box)
        round.pass(2)
        #expect(round.core.status().lease != nil)
        // Once answered, the same thing again is a new request.
        #expect(try round.send() == .sent)
        #expect(round.box.sent == 2)
    }

    @Test func aDifferentRequestReplacesTheOneOnTheIPhone() throws {
        let round = try Round()
        let first = try round.ask()
        #expect(round.courier.send(first) == .sent)
        let opened = try round.phone.open(round.box)
        #expect(try round.send(["octo/site"]) == .sent)
        // The answer to the first, put where the second's belongs, opens nothing.
        round.box.put(answer: try opened.answerKey.seal(.approved(try round.phone.approval(of: first))))
        round.pass(2)
        #expect(round.core.status().lease == nil)
        #expect(round.core.standing(of: first.nonce) == .dropped)
    }

    @Test func aRequestNobodySentTakesTheOldOneBack() throws {
        let round = try Round()
        #expect(try round.send() == .sent)
        // Made with --paste: never handed to the courier. It notices at its next question.
        _ = try round.ask(["octo/site"])
        round.pass(2)
        #expect(round.box.message == nil && round.due.isEmpty)
        // And one that couldn't be sent takes it back at once.
        #expect(try round.send() == .sent)
        round.box.refuse((409, "PHONE_LINK_EXPIRED"))
        let why = try #require(round.refusal(try round.send(["octo/site"])))
        #expect(why.contains("still works by pasting"))
        round.box.refuse(nil)
        round.pass(2)
        #expect(round.due.isEmpty)
    }

    @Test func aPastedApprovalAndALeaseAtTheMacEndTheWait() throws {
        let round = try Round()
        let request = try round.ask()
        #expect(round.courier.send(request) == .sent)
        _ = try round.core.accept(approvalLine: try round.phone.approval(of: request).line, caller: "a test")
        round.pass(2)
        #expect(round.box.message?.result == "started", "the iPhone hears that it worked")

        #expect(try round.send(["octo/site"]) == .sent)
        _ = try round.core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in })
        round.pass(2)
        #expect(round.box.message == nil && round.due.isEmpty)
    }

    @Test func lockingForgetsTheRequestAndTakesItBack() throws {
        let round = try Round()
        let request = try round.ask()
        #expect(round.courier.send(request) == .sent)
        let link = round.link
        round.core.lock(because: .locked)
        round.link = nil
        round.courier.forget(link: link)
        round.courier.finish(timeout: 5)
        #expect(round.box.message == nil && round.courier.carriage(of: request.nonce) == .notSent)
        round.pass(600)
        #expect(round.box.asked == 0)
    }

    @Test func whenItCannotBeSentItSaysWhyAndTheLineStillWorks() throws {
        let round = try Round()
        let link = round.link
        round.link = nil
        #expect(round.refusal(try round.send())?.contains("relocker link") == true)
        round.link = link
        round.transport.offline = true
        #expect(round.refusal(try round.send())?.contains("couldn't be reached") == true)
        round.transport.offline = false
        round.box.refuse((404, "NOT_FOUND"))
        #expect(round.refusal(try round.send())?.contains("older than this") == true)
        round.box.refuse((403, "MAC_SERVICE_OFF"))
        #expect(round.refusal(try round.send())?.contains("MAC_SERVICE") == true)
        round.box.refuse((409, "PHONE_REMOVED"))
        #expect(round.refusal(try round.send())?.contains("relocker phone add") == true)
        #expect(round.checkIns == 0)
        round.box.refuse((401, "DEVICE_REVOKED"))
        #expect(round.refusal(try round.send()) != nil)
        #expect(round.checkIns == 1 && round.core.status().isUnlocked, "a refusal asks for a check-in, and wipes nothing itself")
        round.box.refuse(nil)
        // Taken, and the answer lost: it is taken back, since nobody will look for an answer.
        round.transport.losesAnswers = true
        #expect(round.refusal(try round.send()) != nil)
        #expect(round.box.message == nil)
        round.transport.losesAnswers = false
        // All that time one request was waiting, and it can be pasted.
        _ = try round.core.accept(approvalLine: try round.phone.approval(of: try round.ask()).line, caller: "a test")
        #expect(round.core.status().lease != nil)
        #expect(round.due.isEmpty)
    }

    @Test func aServerThatGoesAwayForAWhileIsAskedAgain() throws {
        let round = try Round()
        #expect(try round.send() == .sent)
        round.transport.offline = true
        round.pass(60)
        round.transport.offline = false
        try round.phone.approve(round.box)
        round.pass(5)
        #expect(round.core.status().lease != nil)
        // One that says it has lost the request isn't.
        let request = try round.ask(["octo/site"])
        #expect(round.courier.send(request) == .sent)
        round.box.lose()
        round.pass(2)
        #expect(round.due.isEmpty)
        guard case .failed = round.courier.carriage(of: request.nonce) else { Issue.record("not failed"); return }
    }

    @Test func sendingStopsAtItsLimitAndPastingDoesNot() throws {
        let round = try Round()
        // Five in ten minutes, each for something else.
        for index in 0..<5 { #expect(try round.send(seconds: 3_600 + index * 60) == .sent) }
        let sixth = try round.ask(seconds: 7_200)
        #expect(round.refusal(round.courier.send(sixth))?.contains("5 requests went to your iPhone") == true)
        #expect(round.box.sent == 5 && round.box.message == nil, "the fifth is out of date, so it is taken back")
        _ = try round.core.accept(approvalLine: try round.phone.approval(of: sixth).line, caller: "a test")
        #expect(round.core.status().lease != nil)
        round.pass(600)
        #expect(try round.send() == .sent)
    }

    @Test func threeUnansweredOrDeclinedRequestsPauseSending() throws {
        let round = try Round()
        for index in 0..<3 {
            #expect(try round.send(seconds: 3_600 + index * 60) == .sent)
            if index == 1 { round.pass(LeaseLimits.requestLifetime + 5) } else { try round.phone.decline(round.box); round.pass(2) }
        }
        #expect(round.refusal(try round.send())?.contains("declined or not answered") == true)
        round.pass(600)
        #expect(try round.send() == .sent)
    }

    @Test func theLimitCounts() {
        var gate = SendGate()
        for now in 0..<5 {
            #expect(gate.refusal(now: now) == nil)
            gate.noteSent(now: now)
        }
        #expect(gate.refusal(now: 5) != nil && gate.refusal(now: 599) != nil && gate.refusal(now: 600) == nil, "the first has left the window")
        // An approval clears what came before it.
        var misses = SendGate()
        for approved in [false, false, true, false, false] { misses.noteEnd(approved: approved, now: 1_000) }
        #expect(misses.refusal(now: 1_000) == nil)
        misses.noteEnd(approved: false, now: 1_000)
        #expect(misses.refusal(now: 1_599) != nil && misses.refusal(now: 1_600) == nil)
        misses.noteEnd(approved: false, now: 1_700)
        #expect(misses.refusal(now: 1_700) == nil, "the count starts over after a pause")
    }

    // MARK: Enrolling

    @Test func theTypedFingerprintDecidesWhichKeysAreEnrolled() throws {
        let round = try Round(enroll: false)
        let attacker = try TestPhone()
        func enroll(_ offer: PhoneOffer, typed: String) throws -> String {
            try round.core.enrollPhone(offer: offer, deviceID: round.phone.deviceID, typed: typed, name: "iPhone", caller: "a test", announce: { _, _ in })
        }
        // The server puts in its own keys, or only its own sealing key.
        let mixed = try PhoneOffer(approvalKey: round.phone.offer.approvalKey, sealingKey: attacker.offer.sealingKey)
        for offer in [attacker.offer, mixed] {
            #expect(throws: LeaseError.self) { try enroll(offer, typed: round.phone.offer.fingerprint) }
        }
        #expect(throws: LeaseError.self) { try enroll(round.phone.offer, typed: String(round.phone.offer.fingerprint.dropLast())) }
        #expect(round.hands.reasons.isEmpty && round.core.status().phoneName == nil, "no prompt was raised for any of them")

        let typed = round.phone.offer.fingerprint.lowercased().replacingOccurrences(of: "-", with: " ")
        #expect(try enroll(round.phone.offer, typed: typed) == round.phone.offer.fingerprint)
        let reason = try #require(round.hands.reasons.last)
        #expect(reason.contains("fingerprint is \(round.phone.offer.fingerprint). Code "), "the prompt still shows it, and who asked")
        #expect(round.core.status().phoneTakesRequests)
    }

    @Test func neitherKeyOfARecordCanBeSwappedOrTakenOff() throws {
        let round = try Round()
        let keys = MacApprovalKeys(watchOrPassword: round.hands.watch.publicKey, password: round.hands.password.publicKey)
        let genuine = try #require(round.core.phoneEnrollment), relay = try #require(genuine.relay)
        #expect(genuine.isValid(approvalKeys: keys))
        let other = try TestPhone()
        let changed: [PhoneEnrollment.Relay?] = [
            .init(sealingKey: other.offer.sealingKey, deviceID: relay.deviceID), .init(sealingKey: relay.sealingKey, deviceID: other.deviceID), nil
        ]
        for relay in changed {
            #expect(!PhoneEnrollment(name: genuine.name, publicKey: genuine.publicKey, relay: relay, enrolledAt: genuine.enrolledAt, signature: genuine.signature).isValid(approvalKeys: keys))
        }
        #expect(try JSONDecoder().decode(PhoneEnrollment.self, from: JSONEncoder().encode(genuine)) == genuine)
    }

    @Test func aRecordFromBeforeThereWasASecondKeyStillWorksByPasting() throws {
        let round = try Round(enroll: false)
        let name = "iPhone", enrolledAt = 1_796_000_000
        // Its signing bytes, written out as the version before this one wrote them.
        let old = Data(Array("relocker-phone-enrollment-v1".utf8) + [0]
            + Array(#"{"name":"iPhone","key":"\#(Encoding.base64URL(round.phone.approval.publicKey))","enrolledAt":1796000000}"#.utf8))
        #expect(PhoneEnrollment.signingBytes(name: name, publicKey: round.phone.approval.publicKey, enrolledAt: enrolledAt) == old)
        let stored: [String: Any] = [
            "name": name, "publicKey": round.phone.approval.publicKey.map(Int.init), "enrolledAt": enrolledAt, "signature": round.hands.password.sign(old).map(Int.init)
        ]
        let record = try JSONDecoder().decode(PhoneEnrollment.self, from: JSONSerialization.data(withJSONObject: stored))
        round.core.load(
            keys: [], repositories: ["octo/app"],
            approvalKeys: MacApprovalKeys(watchOrPassword: round.hands.watch.publicKey, password: round.hands.password.publicKey), phone: record)
        let status = round.core.status()
        #expect(status.phoneName == "iPhone" && !status.phoneTakesRequests)
        let request = try round.ask()
        #expect(round.refusal(round.courier.send(request))?.contains("relocker phone add") == true)
        #expect(round.box.sent == 0)
        _ = try round.core.accept(approvalLine: try round.phone.approval(of: request).line, caller: "a test")
    }

    @Test func enrollingAnotherIPhoneDropsTheWaitingRequest() throws {
        let round = try Round()
        let request = try round.ask()
        #expect(round.courier.send(request) == .sent)
        let next = try TestPhone()
        _ = try round.core.enrollPhone(offer: next.offer, deviceID: next.deviceID, typed: next.offer.fingerprint, name: "New iPhone", caller: "a test", announce: { _, _ in })
        #expect(round.core.standing(of: request.nonce) == .dropped)
        try round.phone.approve(round.box)
        round.pass(2)
        #expect(round.core.status().lease == nil && round.box.message == nil)
    }

    // MARK: The socket and the command

    @Test func theApprovalsSocketSendsAndSaysHowItStands() throws {
        let round = try Round()
        let folder = "/tmp/rl-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let server = try SocketServer(directory: folder, core: round.core, courier: round.courier)
        server.start()
        defer {
            server.stop()
            try? FileManager.default.removeItem(atPath: folder)
        }
        func ask(_ request: [String: Any]) throws -> [String: Any] { try ServiceClient.send(request, to: folder + "/" + SocketServer.approvals) }
        func waited() throws -> (status: Int32, words: String, reason: String?)? { Commands.waited(try ask(["op": "progress"])) }

        #expect(try waited()?.words.contains("no request has been made") == true)
        let pasted = try ask(["op": "request", "repositories": ["octo/app"]])
        #expect(pasted["delivery"] == nil && pasted["notSent"] == nil && round.box.sent == 0, "sending is asked for, never assumed")
        #expect(try waited()?.words.contains("wasn't sent") == true)

        let sent = try ask(["op": "request", "repositories": ["octo/app"], "send": true])
        #expect(sent["delivery"] as? String == "sent" && sent["line"] as? String == pasted["line"] as? String)
        #expect(try waited() == nil, "it is waiting")
        round.clock.advance(60)
        let again = try ask(["op": "request", "repositories": ["octo/app"], "send": true])
        #expect(again["delivery"] as? String == "alreadyThere" && again["validFor"] as? Int == 540)

        try round.phone.approve(round.box)
        round.pass(2)
        let approved = try waited()
        #expect(approved?.status == 0 && approved?.words.hasPrefix("Approved on your iPhone. The lease runs until ") == true)

        _ = try ask(["op": "request", "repositories": ["octo/site"], "send": true])
        try round.phone.decline(round.box)
        round.pass(2)
        let declined = try waited()
        #expect(declined?.status == 77 && declined?.reason == "declined")

        round.core.lock(because: .locked)
        let locked = try waited()
        #expect(locked?.status == 77 && locked?.reason == "locked")
    }
}

@Suite(.enabled(if: RealEnclave.works), .serialized) struct CourierRuntimeTests {
    /// The whole of the Mac's side, as it runs: linked, with the iPhone's keys brought by the
    /// server, the enrollment sealed on disk, and a request approved after a restart.
    @Test func enrollingAndApprovingThroughALinkedServer() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try LinkedMac()
        let phone = try TestPhone()
        let first = mac.start()
        #expect(throws: LeaseError.self) { try first.enrollPhone(fingerprint: phone.offer.fingerprint, name: "iPhone", caller: "a test", announce: { _, _ in }) }
        try first.unlock(caller: "a test")
        func enroll(_ typed: String) throws { _ = try first.enrollPhone(fingerprint: typed, name: "iPhone", caller: "a test", announce: { _, _ in }) }
        #expect(throws: LeaseError.self, "no iPhone has offered its keys") { try enroll(phone.offer.fingerprint) }
        mac.box.offer(Array(phone.offer.bytes.dropLast()), from: phone.deviceID)
        #expect(throws: LeaseError.self, "they were cut short") { try enroll(phone.offer.fingerprint) }
        mac.box.offer(try TestPhone().offer.bytes, from: phone.deviceID)
        #expect(throws: LeaseError.self, "they are someone else's") { try enroll(phone.offer.fingerprint) }
        #expect(first.core.status().phoneName == nil)
        mac.box.offer(phone.offer.bytes, from: phone.deviceID)
        try enroll(phone.offer.fingerprint)
        try mac.addServer(to: first)
        first.lock()

        let second = mac.start()
        try second.unlock(caller: "a test")
        #expect(second.core.status().phoneTakesRequests)
        let request = try second.core.makeRequest(repositories: nil, hostNames: ["vps"], seconds: nil, caller: "a test")
        #expect(second.courier.send(request) == .sent)
        try phone.approve(mac.box)
        mac.runDue()
        #expect(second.core.status().lease?.approver == .phone && mac.box.message?.result == "started")

        // Locking takes a waiting request back, with the link it had until then.
        let next = try second.core.makeRequest(repositories: nil, hostNames: ["vps"], seconds: 7_200, caller: "a test")
        #expect(second.courier.send(next) == .sent)
        second.lock()
        second.courier.finish(timeout: 5)
        #expect(mac.box.message == nil)
    }

    @Test func onlyACheckInWipesWhateverTheRelaySays() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let mac = try LinkedMac()
        let phone = try TestPhone()
        let runtime = mac.start()
        try runtime.unlock(caller: "a test")
        mac.box.offer(phone.offer.bytes, from: phone.deviceID)
        _ = try runtime.enrollPhone(fingerprint: phone.offer.fingerprint, name: "iPhone", caller: "a test", announce: { _, _ in })
        try mac.addServer(to: runtime)
        // The relay says the Mac was removed, and the check-in it leads to says it wasn't.
        mac.box.refuse((401, "DEVICE_REVOKED"))
        let request = try runtime.core.makeRequest(repositories: nil, hostNames: ["vps"], seconds: nil, caller: "a test")
        guard case .notSent = runtime.courier.send(request) else { Issue.record("it was sent"); return }
        #expect(runtime.checkIn() == .ok)
        #expect(runtime.core.status().isUnlocked && runtime.linkSummary != nil && runtime.core.holdings.keys.map(\.name) == ["deploy"])
    }
}
