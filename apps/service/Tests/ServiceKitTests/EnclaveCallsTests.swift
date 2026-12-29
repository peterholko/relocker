import Foundation
import Testing
@testable import ServiceKit

/// A call that blocks until the test lets it go, standing in for a Secure Enclave helper that
/// has stopped answering.
private final class Blocked: @unchecked Sendable {
    private let gate = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var count = 0

    var started: Int { lock.withLock { count } }

    func wait() -> Int {
        lock.withLock { count += 1 }
        gate.wait()
        return 7
    }

    func release(_ times: Int = 1) {
        for _ in 0..<times { gate.signal() }
    }
}

private func eventually(_ condition: () -> Bool) -> Bool {
    for _ in 0..<200 {
        if condition() { return true }
        usleep(10_000)
    }
    return condition()
}

struct EnclaveCallsTests {
    private struct Refused: Error {}

    @Test func aCallThatAnswersGivesItsAnswerOrItsError() throws {
        let calls = EnclaveCalls()
        #expect(try calls.run("a test", limit: 5) { 42 } == 42)
        #expect(throws: Refused.self) { try calls.run("a test", limit: 5) { throw Refused() } as Int }
        #expect(calls.waiting == 0)
    }

    @Test func aCallThatNeverAnswersIsGivenUpOn() throws {
        let calls = EnclaveCalls()
        let blocked = Blocked()
        var gaveUp = false
        let began = Date()
        #expect(throws: EnclaveTimeout.self) {
            _ = try calls.run("a test", limit: 0.2, giveUp: { gaveUp = true }) { blocked.wait() }
        }
        #expect(Date().timeIntervalSince(began) < 3)
        #expect(gaveUp)
        #expect(calls.waiting == 1)
        // The next call isn't held up by the one still out.
        #expect(try calls.run("a test", limit: 5) { 1 } == 1)
        // When the helper answers after all, the count comes back down.
        blocked.release()
        #expect(eventually { calls.waiting == 0 })
    }

    @Test func pastAFewStuckCallsNewOnesAreRefusedAtOnce() throws {
        let calls = EnclaveCalls(most: 2)
        let blocked = Blocked()
        for _ in 0..<2 {
            #expect(throws: EnclaveTimeout.self) { _ = try calls.run("a test", limit: 0.1) { blocked.wait() } }
        }
        #expect(calls.waiting == 2)
        var ran = false
        do {
            _ = try calls.run("a test", limit: 5) { () -> Int in
                ran = true
                return 1
            }
            Issue.record("the call should have been refused")
        } catch let timeout as EnclaveTimeout {
            #expect(timeout.seconds == nil)
            #expect(timeout.description.contains("stopped answering"))
        }
        #expect(!ran)
        #expect(blocked.started == 2)
        // Once they come back, calls are tried again.
        blocked.release(2)
        #expect(eventually { calls.waiting == 0 })
        #expect(try calls.run("a test", limit: 5) { 3 } == 3)
    }

    @Test func aStuckSigningKeyDoesNotHoldTheServiceUp() throws {
        // The hardware seam, with the Secure Enclave's place taken by the limit alone: what the
        // service sees when a signature never comes back is an error, within the limit.
        let calls = EnclaveCalls()
        let blocked = Blocked()
        let began = Date()
        let result = Result { try calls.run("signing", limit: 0.2) { blocked.wait() } }
        guard case let .failure(error) = result, let timeout = error as? EnclaveTimeout else {
            Issue.record("expected a timeout")
            return
        }
        #expect(timeout.what == "signing")
        #expect("\(timeout)".contains("didn't answer"))
        #expect(Date().timeIntervalSince(began) < 3)
        blocked.release()
        #expect(eventually { calls.waiting == 0 })
    }
}
