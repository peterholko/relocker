import Foundation

/// A Secure Enclave call that didn't come back in time.
public struct EnclaveTimeout: Error, Equatable, CustomStringConvertible {
    public let what: String
    /// How long the call was waited for. Nil when it wasn't tried at all, because too many
    /// earlier calls are still out.
    public let seconds: TimeInterval?
    public let waiting: Int

    public var description: String {
        guard let seconds else {
            return "This Mac's Secure Enclave has stopped answering: \(waiting) call\(waiting == 1 ? " is" : "s are") still waiting on it, "
                + "so this one (\(what)) wasn't tried. Restart Relocker's service, which ends any lease."
        }
        return "This Mac's Secure Enclave didn't answer within \(seconds < 1 ? "a second" : "\(Int(seconds.rounded())) seconds") (\(what)). "
            + (waiting > 1 ? "\(waiting) calls are still waiting on it. " : "")
            + "If it keeps happening, restart Relocker's service, which ends any lease."
    }
}

/// Every call into the Secure Enclave goes through one of these, so that none can hold the
/// service forever. The chip is reached through a system helper, and that helper has been seen to
/// stop answering: two unlocks once waited ten minutes and never came back.
///
/// A call that runs out of time is given up on, not stopped: macOS offers no way to cancel it.
/// It keeps its thread until the helper answers, so the calls still out are counted, and past a
/// few of them new calls are refused at once. A program asking for signatures in a loop then
/// costs the service a handful of threads, not one per request.
public final class EnclaveCalls: @unchecked Sendable {
    /// The service's own. The tests of the limit itself make their own, so that a call they leave
    /// stuck on purpose isn't counted against anything else.
    public static let shared = EnclaveCalls()

    /// A call that shows nothing normally takes a few hundredths of a second.
    public static let silentLimit: TimeInterval = 15
    /// How long past a prompt's own time limit its call may take to come back.
    public static let promptGrace: TimeInterval = 15

    private let lock = NSLock()
    private var out = 0
    private let most: Int

    /// `most` is how many given-up calls may still be out before new ones are refused.
    public init(most: Int = 4) {
        self.most = most
    }

    /// How many calls were given up on and still haven't returned.
    public var waiting: Int { lock.withLock { out } }

    private final class Outcome<T> {
        var result: Result<T, Error>?
        var givenUp = false
    }

    /// Runs `body` on a thread of its own and waits `limit` seconds for it. `giveUp` runs if
    /// the time runs out: use it to take a prompt off the screen.
    public func run<T>(_ what: String, limit: TimeInterval, giveUp: () -> Void = {}, _ body: @escaping () throws -> T) throws -> T {
        let stuck = waiting
        guard stuck < most else { throw EnclaveTimeout(what: what, seconds: nil, waiting: stuck) }
        let outcome = Outcome<T>()
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread { [self] in
            let result = Result { try body() }
            lock.withLock {
                outcome.result = result
                if outcome.givenUp { out -= 1 }
            }
            done.signal()
        }
        _ = done.wait(timeout: .now() + limit)
        // Decided under the lock, so a call finishing at the last moment is either used or counted, never both.
        let finished: Result<T, Error>? = lock.withLock {
            if outcome.result == nil {
                outcome.givenUp = true
                out += 1
            }
            return outcome.result
        }
        guard let finished else {
            giveUp()
            throw EnclaveTimeout(what: what, seconds: limit, waiting: waiting)
        }
        return try finished.get()
    }
}
