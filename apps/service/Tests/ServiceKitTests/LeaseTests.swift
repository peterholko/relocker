import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases
import Testing
@testable import ServiceKit

/// A lease book with software keys standing in for the Mac's approval keys and the iPhone's.
private final class Fixture {
    let clock = TestClock()
    let watchKey = TestApprovalKey()
    let passwordKey = TestApprovalKey()
    let phoneKey = TestApprovalKey()
    let vps = TestServer(name: "vps")
    let db = TestServer(name: "db")
    var repositories = ["octo/app", "octo/site"]
    lazy var hosts = [vps.leased(), db.leased()]
    var enrollment: PhoneEnrollment?
    var approvalKeys: MacApprovalKeys? { MacApprovalKeys(watchOrPassword: watchKey.publicKey, password: passwordKey.publicKey) }
    lazy var book = LeaseBook(
        clock: clock, macName: "Mac mini", allowedRepositories: { [unowned self] in repositories }, allowedHosts: { [unowned self] in hosts },
        approvalKeys: { [unowned self] in approvalKeys }, phone: { [unowned self] in enrollment })

    /// Unlocked, it has also just reached the server, as a linked Mac does every five minutes.
    init(unlocked: Bool = true, phone: Bool = true) {
        if unlocked {
            book.unlock()
            book.noteCheckIn()
        }
        if phone { enroll(phoneKey, signedBy: passwordKey) }
    }

    func enroll(_ phone: TestApprovalKey, signedBy key: TestApprovalKey) {
        let signature = key.sign(PhoneEnrollment.signingBytes(name: "iPhone", publicKey: phone.publicKey, enrolledAt: clock.wall))
        enrollment = PhoneEnrollment(name: "iPhone", publicKey: phone.publicKey, enrolledAt: clock.wall, signature: signature)
    }

    /// Starts a lease the way the Mac's prompt would: the right approval key signs the terms.
    @discardableResult
    func startAtMac(repositories: [String] = ["octo/app"], hosts: [LeaseHost]? = nil, duration: Int = LeaseLimits.standard) throws -> [LeaseEvent] {
        let terms = try book.terms(repositories: repositories, hosts: hosts ?? [vps.leased()], duration: duration)
        let approver = LeaseBook.approver(for: terms)
        let key = approver == .macPassword ? passwordKey : watchKey
        return try book.start(terms, signature: key.sign(terms.signingBytes), by: approver)
    }

    /// What the iPhone does with a request: sign it.
    func approve(_ request: LeaseRequest, with key: TestApprovalKey? = nil) -> String {
        let signature = (key ?? phoneKey).sign(Data(LeaseApproval.message(for: request)))
        return try! LeaseApproval(nonce: request.nonce, signature: signature).line
    }
}

@Suite struct LeaseTests {
    // MARK: At the Mac

    @Test func aLeaseStartsOnlyWithTheRightKeysSignature() throws {
        let fixture = Fixture()
        let terms = try fixture.book.terms(repositories: ["octo/app"], hosts: [fixture.vps.leased()], duration: 3_600)
        #expect(LeaseBook.approver(for: terms) == .macWatchOrPassword)
        // A claimed approval with no signature: nothing at all, zeros of a signature's length, and
        // zeros of the length a P-256 signature had. Then a signature by the wrong key, and one
        // over other terms.
        for empty in [0, ApprovalSignature.length, 64] {
            #expect(throws: LeaseError.self) { try fixture.book.start(terms, signature: [UInt8](repeating: 0, count: empty), by: .macWatchOrPassword) }
        }
        #expect(throws: LeaseError.self) { try fixture.book.start(terms, signature: fixture.phoneKey.sign(terms.signingBytes), by: .macWatchOrPassword) }
        let wider = LeaseTerms(repositories: ["octo/app", "octo/site"], hosts: terms.hosts, start: terms.start, end: terms.end)
        #expect(throws: LeaseError.self) { try fixture.book.start(wider, signature: fixture.watchKey.sign(terms.signingBytes), by: .macWatchOrPassword) }
        #expect(fixture.book.active == nil)

        // An approval key of the old kind, a P-256 key, approves nothing, however well it signs.
        let old = TestKey()
        let oldBook = LeaseBook(
            clock: fixture.clock, macName: "Mac mini", allowedRepositories: { ["octo/app"] }, allowedHosts: { [fixture.vps.leased()] },
            approvalKeys: { MacApprovalKeys(watchOrPassword: old.point, password: old.point) }, phone: { nil })
        oldBook.unlock()
        let oldTerms = try oldBook.terms(repositories: ["octo/app"], hosts: [fixture.vps.leased()], duration: 3_600)
        #expect(throws: LeaseError.self) { try oldBook.start(oldTerms, signature: old.sign(oldTerms.signingBytes), by: .macWatchOrPassword) }
        #expect(oldBook.active == nil)

        let events = try fixture.book.start(terms, signature: fixture.watchKey.sign(terms.signingBytes), by: .macWatchOrPassword)
        guard case let .started(lease)? = events.last else { Issue.record("no lease started"); return }
        #expect(lease.repositories == ["octo/app"] && lease.hosts == [fixture.vps.leased()] && lease.approver == .macWatchOrPassword)
        #expect(lease.end == fixture.clock.wall + 3_600)
        #expect(fixture.book.active == lease)
        #expect(fixture.book.secondsLeft == 3_600)
    }

    @Test func leasesOverADayNeedThePasswordOnlyKey() throws {
        let fixture = Fixture()
        let terms = try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 3 * 86_400)
        #expect(LeaseBook.approver(for: terms) == .macPassword)
        // The Watch-or-password key signing a long lease is refused, even with a good signature.
        #expect(throws: LeaseError.self) { try fixture.book.start(terms, signature: fixture.watchKey.sign(terms.signingBytes), by: .macWatchOrPassword) }
        #expect(throws: LeaseError.self) { try fixture.book.start(terms, signature: fixture.watchKey.sign(terms.signingBytes), by: .macPassword) }
        _ = try fixture.book.start(terms, signature: fixture.passwordKey.sign(terms.signingBytes), by: .macPassword)
        #expect(fixture.book.active != nil)
        // Exactly 24 hours is not "over a day".
        let day = try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 86_400)
        #expect(LeaseBook.approver(for: day) == .macWatchOrPassword)
    }

    @Test func aLeaseCoversOnlyWhatWasSetUp() throws {
        let fixture = Fixture()
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: ["octo/secret"], hosts: [], duration: 3_600) }
        let stranger = TestServer(name: "vps")
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: [], hosts: [stranger.leased()], duration: 3_600) }
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: [], hosts: [], duration: 3_600) }
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 7 * 86_400 + 1) }
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 10) }
        _ = try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 7 * 86_400)

        // Terms approved before a repository was removed from the GitHub App no longer start a lease.
        let terms = try fixture.book.terms(repositories: ["octo/site"], hosts: [], duration: 3_600)
        fixture.repositories = ["octo/app"]
        #expect(throws: LeaseError.self) { try fixture.book.start(terms, signature: fixture.watchKey.sign(terms.signingBytes), by: .macWatchOrPassword) }
        // Nor do terms the owner sat on for too long.
        let slow = try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 3_600)
        fixture.clock.advance(6 * 60)
        #expect(throws: LeaseError.self) { try fixture.book.start(slow, signature: fixture.watchKey.sign(slow.signingBytes), by: .macWatchOrPassword) }

        let locked = Fixture(unlocked: false)
        #expect(throws: LeaseError.self) { try locked.book.terms(repositories: ["octo/app"], hosts: [], duration: 3_600) }
    }

    // MARK: Time

    @Test func aLeaseEndsOnTimeWhateverTheMacsClockSays() throws {
        let fixture = Fixture()
        try fixture.startAtMac(duration: 3_600)
        fixture.clock.advance(3_599)
        #expect(fixture.book.active != nil)
        fixture.clock.advance(1)
        #expect(fixture.book.active == nil)

        // Setting the clock back doesn't extend a lease: the other clock keeps counting.
        let back = Fixture()
        try back.startAtMac(duration: 3_600)
        back.clock.wall -= 86_400
        back.clock.continuous += 3_600
        #expect(back.book.tick() == [.ended(.expired)])
        // Setting it forward ends the lease at the time the owner was shown.
        let forward = Fixture()
        try forward.startAtMac(duration: 3_600)
        forward.clock.wall += 3_600
        #expect(forward.book.tick() == [.ended(.expired)])
    }

    @Test func longLeasesEndWithoutCheckInsAndShortOnesDont() throws {
        let long = Fixture()
        try long.startAtMac(duration: 3 * 86_400)
        long.clock.advance(5 * 3_600)
        long.book.noteCheckIn()
        long.clock.advance(6 * 3_600)
        #expect(long.book.active != nil)
        long.clock.advance(1)
        #expect(long.book.tick() == [.ended(.checkInDeadline)])
        #expect(long.book.isUnlocked, "the iPhone can still start the next lease")

        let day = Fixture()
        try day.startAtMac(duration: 86_400)
        day.clock.advance(23 * 3_600)
        #expect(day.book.active != nil)
    }

    @Test func afterALeaseRunsOutTheServiceWaitsSevenDaysThenLocks() throws {
        let fixture = Fixture()
        try fixture.startAtMac(duration: 3_600)
        #expect(!fixture.book.locksWithScreen())
        fixture.clock.advance(3_600)
        #expect(fixture.book.tick() == [.ended(.expired)])
        #expect(fixture.book.isUnlocked && !fixture.book.locksWithScreen())

        // The window runs from when the lease was due to end, even if nobody looked for days.
        fixture.clock.advance(7 * 86_400 - 1)
        #expect(fixture.book.tick() == [])
        let request = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
        let events = try fixture.book.accept(approvalLine: fixture.approve(request))
        guard case let .started(lease)? = events.last else { Issue.record("no lease started"); return }
        #expect(lease.approver == .phone)

        let late = Fixture()
        try late.startAtMac(duration: 3_600)
        late.clock.advance(3_600 + 7 * 86_400)
        #expect(late.book.tick() == [.ended(.expired), .locked])
        #expect(!late.book.isUnlocked)
        #expect(throws: LeaseError.self) { try late.book.makeRequest(repositories: nil, hosts: nil, duration: nil) }
    }

    @Test func endingOrLockingLeavesNoWindow() throws {
        for reason in [LeaseEnd.ended, .locked, .revoked] {
            let fixture = Fixture()
            try fixture.startAtMac()
            let request = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
            #expect(fixture.book.lock(because: reason) == [.ended(reason), .locked])
            #expect(!fixture.book.isUnlocked && fixture.book.active == nil)
            // An approval for a request made before the lock is worth nothing after it.
            #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(request)) }
        }
        let idle = Fixture()
        #expect(idle.book.locksWithScreen(), "unlocked with no lease: locks with the screen")
        #expect(idle.book.lock(because: .locked) == [.locked])
        #expect(idle.book.lock(because: .locked) == [])
    }

    // MARK: The iPhone

    @Test func theIPhoneRenewsTheSameLeaseForAnHour() throws {
        let fixture = Fixture()
        try fixture.startAtMac(repositories: ["octo/site", "octo/app"], hosts: [fixture.vps.leased()], duration: 3_600)
        fixture.clock.advance(1_800)
        let request = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
        #expect(request.mac == "Mac mini" && request.repositories == ["octo/app", "octo/site"])
        #expect(request.hosts == [LeaseRequest.Host(name: "vps", fingerprint: fixture.vps.leased().fingerprint, user: "deploy", key: TestServer.anyKey)])
        #expect(request.issued == fixture.clock.wall && request.until == fixture.clock.wall + 3_600, "an hour unless asked otherwise")
        #expect(request.warnings.isEmpty)
        // The line is what travels, and it reads back as the same request.
        #expect(try LeaseRequest.parse(line: request.line) == request)

        fixture.clock.advance(120)
        let events = try fixture.book.accept(approvalLine: " " + fixture.approve(request) + "\n")
        guard events.count == 2, events[0] == .ended(.replaced), case let .started(lease) = events[1] else { Issue.record("unexpected \(events)"); return }
        #expect(lease.end == request.until && lease.start == fixture.clock.wall && lease.approver == .phone)
        #expect(fixture.book.secondsLeft == 3_600 - 120)
        // Changing only the servers keeps the repositories, and the other way round.
        let moved = try fixture.book.makeRequest(repositories: nil, hosts: [fixture.db.leased()], duration: 7_200)
        #expect(moved.repositories == ["octo/app", "octo/site"] && moved.hosts.map(\.name) == ["db"] && moved.duration == 7_200)
    }

    @Test func aLeaseNamesTheAccountAndKeyAndTheMacSignsThem() throws {
        let fixture = Fixture()
        // Another account on a known server, or another agent key, isn't a way in the Mac set up.
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: [], hosts: [fixture.vps.leased(user: "admin")], duration: 3_600) }
        let otherKey = fixture.vps.leased(by: TestKey().blob)
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: [], hosts: [otherKey], duration: 3_600) }
        let terms = try fixture.book.terms(repositories: [], hosts: [fixture.vps.leased()], duration: 3_600)
        let signed = String(decoding: terms.signingBytes, as: UTF8.self)
        #expect(signed.hasPrefix("relocker-lease-mac-v2\u{0}"))
        #expect(signed.contains("\"user\":\"deploy\"") && signed.contains("\"key\":\"\(TestServer.anyKey)\""))
    }

    @Test func aLeaseOverADayNeedsAMacThatIsCheckingIn() throws {
        let fixture = Fixture()
        // Just reached the server: a long lease may start, at the Mac or from the iPhone.
        #expect(fixture.book.linkIsHealthy && fixture.book.secondsSinceCheckIn == 0)
        _ = try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 3 * 86_400)
        // Fifteen minutes on with no check-in, it may not. A day or less still may.
        fixture.clock.advance(LeaseLimits.healthyLink + 1)
        #expect(!fixture.book.linkIsHealthy)
        #expect(throws: LeaseError.self) { try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 86_400 + 60) }
        #expect(throws: LeaseError.self) { try fixture.book.makeRequest(repositories: ["octo/app"], hosts: nil, duration: 2 * 86_400) }
        _ = try fixture.book.terms(repositories: ["octo/app"], hosts: [], duration: 86_400)
        _ = try fixture.book.makeRequest(repositories: ["octo/app"], hosts: nil, duration: 86_400)
        // A Mac that never reached a server (one that isn't linked) gets no long lease at all.
        let unlinked = Fixture(unlocked: false)
        unlinked.book.unlock()
        #expect(unlinked.book.secondsSinceCheckIn == nil)
        do {
            _ = try unlinked.book.terms(repositories: ["octo/app"], hosts: [], duration: 7 * 86_400)
            Issue.record("an unlinked Mac started a week-long lease")
        } catch let error as LeaseError {
            #expect(error.description.contains("relocker link"))
        }
        // A lock forgets the last check-in: the next unlock checks in afresh.
        fixture.book.noteCheckIn()
        _ = fixture.book.lock(because: .locked)
        fixture.book.unlock()
        #expect(!fixture.book.linkIsHealthy)
    }

    @Test func aLeaseOverADayIsMarkedOnTheIPhone() throws {
        let fixture = Fixture()
        try fixture.startAtMac()
        // The core adds the warning; the book carries what it is given into the signed request.
        let request = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: 3 * 86_400, warnings: [LeaseLimits.longWarning])
        #expect(request.warnings == [LeaseLimits.longWarning])
        #expect(try LeaseRequest.parse(line: request.line).warnings == [LeaseLimits.longWarning], "the iPhone can read it")
    }

    @Test func aLeasesStartIsAnnouncedInWordsWithNothingSecret() throws {
        let fixture = Fixture()
        let events = try fixture.startAtMac(repositories: ["octo/app"], hosts: [fixture.vps.leased()], duration: 3_600)
        guard case let .started(lease)? = events.last else { Issue.record("no lease started"); return }
        let words = LeaseNotice.words(for: lease, now: fixture.clock.wall)
        #expect(words.title == "Agent lease started")
        #expect(words.body.contains("(1 hour): octo/app; deploy@vps. Approved at this Mac. Agents keep working while the screen is locked."))
        #expect(!words.body.contains("SHA256"), "names only")
    }

    @Test func aLeaseStartedAtTheMacDropsTheIPhoneRequestItReplaces() throws {
        let fixture = Fixture()
        try fixture.startAtMac()
        let request = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
        try fixture.startAtMac(repositories: ["octo/site"])
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(request)) }
        #expect(fixture.book.active?.repositories == ["octo/site"])
    }

    @Test func anApprovalWorksOnceForOneRequestFromOnePhone() throws {
        let fixture = Fixture()
        try fixture.startAtMac()
        let first = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
        let second = try fixture.book.makeRequest(repositories: ["octo/app", "octo/site"], hosts: nil, duration: nil)
        #expect(first.nonce != second.nonce)
        // An approval of the request that was replaced, one from another phone, and nonsense.
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(first)) }
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(second, with: TestApprovalKey())) }
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: "relocker-lease-approval:AAAA") }
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: second.line) }
        // A signature by the right phone over a request that names more than the service's copy does.
        let widened = try LeaseRequest(
            nonce: second.nonce, mac: second.mac, repositories: second.repositories, hosts: second.hosts + [fixture.db.leased().requestHost],
            issued: second.issued, until: second.until)
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(widened)) }

        // None of those used the request up. The real approval works, once.
        let line = fixture.approve(second)
        _ = try fixture.book.accept(approvalLine: line)
        #expect(fixture.book.active?.repositories == ["octo/app", "octo/site"])
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: line) }
    }

    @Test func theSameRequestAskedForAgainIsTheSameRequest() throws {
        let fixture = Fixture()
        try fixture.startAtMac()
        let first = try fixture.book.makeRequest(repositories: ["octo/site", "octo/app"], hosts: [fixture.vps.leased()], duration: 3_600)
        fixture.clock.advance(60)
        // In any order, and as "until six" asked for a minute later.
        #expect(try fixture.book.makeRequest(repositories: ["octo/app", "octo/site"], hosts: [fixture.vps.leased()], duration: nil) == first)
        #expect(try fixture.book.makeRequest(repositories: ["octo/app", "octo/site"], hosts: [fixture.vps.leased()], duration: 3_540) == first)
        // It gets no longer to wait for that.
        #expect(fixture.book.standing(of: first.nonce) == .waiting(secondsLeft: LeaseLimits.requestLifetime - 60))
        for (repositories, hosts, duration) in [(["octo/app"], [fixture.vps.leased()], 3_600), (["octo/app"], [fixture.db.leased()], 3_600), (["octo/app"], [fixture.db.leased()], 7_200)] {
            let before = fixture.book.lastRequest?.nonce
            #expect(try fixture.book.makeRequest(repositories: repositories, hosts: hosts, duration: duration).nonce != before)
        }
        #expect(fixture.book.standing(of: first.nonce) == .dropped)
    }

    @Test func aRequestWaitsTenMinutes() throws {
        let fixture = Fixture()
        try fixture.startAtMac()
        let request = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
        fixture.clock.advance(LeaseLimits.requestLifetime - 1)
        _ = try fixture.book.accept(approvalLine: fixture.approve(request))

        let late = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
        fixture.clock.advance(LeaseLimits.requestLifetime)
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(late)) }
    }

    @Test func theIPhoneCannotGoPastWhatWasSetUpAtTheMac() throws {
        let fixture = Fixture()
        try fixture.startAtMac()
        #expect(throws: LeaseError.self) { try fixture.book.makeRequest(repositories: ["octo/secret"], hosts: nil, duration: nil) }
        #expect(throws: LeaseError.self) { try fixture.book.makeRequest(repositories: nil, hosts: [TestServer(name: "vps").leased()], duration: nil) }
        #expect(throws: LeaseError.self) { try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: 7 * 86_400 + 1) }
        #expect(throws: LeaseError.self) { try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: 60) }
        _ = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: 7 * 86_400)

        // A server removed from the agent SSH key between the request and its approval.
        let request = try fixture.book.makeRequest(repositories: nil, hosts: [fixture.db.leased()], duration: nil)
        fixture.hosts = [fixture.vps.leased()]
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(request)) }

        // With no earlier lease there is nothing to renew, but a named lease can still be asked for.
        let fresh = Fixture()
        #expect(throws: LeaseError.self) { try fresh.book.makeRequest(repositories: nil, hosts: nil, duration: nil) }
        let named = try fresh.book.makeRequest(repositories: ["octo/app"], hosts: nil, duration: nil)
        #expect(named.hosts.isEmpty)
        let events = try fresh.book.accept(approvalLine: fresh.approve(named))
        #expect(events.count == 1)
    }

    @Test func onlyAPhoneEnrolledWithTheMacPasswordCounts() throws {
        let none = Fixture(phone: false)
        try none.startAtMac()
        #expect(throws: LeaseError.self) { try none.book.makeRequest(repositories: nil, hosts: nil, duration: nil) }

        // A record put in place by something that couldn't use the password-only approval key:
        // signed by the other approval key, by the phone itself, or copied over another phone's key.
        let fixture = Fixture()
        try fixture.startAtMac()
        let request = try fixture.book.makeRequest(repositories: nil, hosts: nil, duration: nil)
        let intruder = TestApprovalKey()
        fixture.enroll(intruder, signedBy: fixture.watchKey)
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(request, with: intruder)) }
        fixture.enroll(intruder, signedBy: intruder)
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(request, with: intruder)) }
        fixture.enroll(fixture.phoneKey, signedBy: fixture.passwordKey)
        let genuine = fixture.enrollment!
        fixture.enrollment = PhoneEnrollment(name: genuine.name, publicKey: intruder.publicKey, enrolledAt: genuine.enrolledAt, signature: genuine.signature)
        #expect(throws: LeaseError.self) { try fixture.book.accept(approvalLine: fixture.approve(request, with: intruder)) }
        fixture.enrollment = genuine
        _ = try fixture.book.accept(approvalLine: fixture.approve(request))
    }

    // MARK: Prompts

    @Test func promptsBackOffAfterThreeRefusals() {
        var gate = PromptGate()
        var now = 1_000
        do { let begun = gate.begin(now: now); #expect(begun) }
        do { let begun = gate.begin(now: now); #expect(!begun, "only one prompt at a time") }
        gate.finish(approved: true, now: now)
        for _ in 0..<2 {
            do { let begun = gate.begin(now: now); #expect(begun) }
            gate.finish(approved: false, now: now)
            now += 60
        }
        do { let begun = gate.begin(now: now); #expect(begun) }
        gate.finish(approved: false, now: now)
        do { let begun = gate.begin(now: now + 1); #expect(!begun) }
        do { let begun = gate.begin(now: now + PromptGate.window - 1); #expect(!begun) }
        do { let begun = gate.begin(now: now + PromptGate.window); #expect(begun) }
        gate.finish(approved: false, now: now + PromptGate.window)

        // Refusals spread over more than ten minutes don't add up.
        var slow = PromptGate()
        for step in 0..<6 {
            let begun = slow.begin(now: step * 400)
            #expect(begun)
            slow.finish(approved: false, now: step * 400)
        }
    }
}
