import Foundation
import RelockerApple
import RelockerCore

/// The anchor in memory, standing in for the Keychain items. `failSaves` and `failReads` stand in
/// for a Keychain that refuses a write or a read.
final class MemoryAnchor: CacheAnchor, @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int?
    private var saltValue: Bytes?
    var failSaves = false
    var failReads = false

    struct Refused: Error {}

    func load() throws -> Int? {
        try lock.withLock {
            if failReads { throw Refused() }
            return value
        }
    }

    func save(_ generation: Int) throws {
        try lock.withLock {
            if failSaves { throw Refused() }
            value = generation
        }
    }

    func salt(creating: Bool) throws -> Bytes? {
        try lock.withLock {
            if failReads { throw Refused() }
            if saltValue == nil, creating { saltValue = Encoding.randomBytes(32) }
            return saltValue
        }
    }

    func forgetSalt() { lock.withLock { saltValue = nil } }

    func delete() {
        lock.withLock {
            value = nil
            saltValue = nil
        }
    }
}

enum CacheChecks {
    static func temporaryCache(_ anchor: MemoryAnchor = MemoryAnchor()) -> (CacheStore, URL) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-cache-\(UUID().uuidString)")
        return (CacheStore(fileURL: directory.appendingPathComponent("vault-cache.sealed"), anchor: anchor), directory)
    }

    static func newKeys() -> VaultKeys {
        VaultKeys(keysetId: Encoding.newUUID(), keys: [.logins: Encoding.randomBytes(32), .passkeys: Encoding.randomBytes(32)])
    }

    static func run(_ run: CheckRun) {
        run.check("the device cache refuses an older copy and notices a deleted one") {
            let anchor = MemoryAnchor()
            let (cache, directory) = temporaryCache(anchor)
            defer { try? FileManager.default.removeItem(at: directory) }
            let keys = newKeys()

            try expect(try cache.load(keys: keys) == nil, "no copy and no anchor: a fresh device")

            var state = VaultState(keys: keys)
            state.cursor = 5
            try cache.save(state, keys: keys)
            let first = try cache.load(keys: keys)
            try expectEqual(first?.cursor, 5)
            try expectEqual(first?.generation, 1)
            try expectEqual(try anchor.load(), 1)
            let old = try Data(contentsOf: cache.fileURL)

            // A later save, from the state as loaded or from one that never saw the first save.
            state.cursor = 9
            try cache.save(state, keys: keys)
            try expectEqual(try cache.load(keys: keys)?.generation, 2)

            // Putting the older sealed copy back is refused.
            try old.write(to: cache.fileURL)
            do {
                _ = try cache.load(keys: keys)
                throw CheckFailure(description: "an older copy was accepted")
            } catch let problem as CacheStore.Problem {
                try expectEqual(problem, .rolledBack)
            }

            // Deleting the copy while the anchor says one was saved is noticed.
            try FileManager.default.removeItem(at: cache.fileURL)
            do {
                _ = try cache.load(keys: keys)
                throw CheckFailure(description: "a deleted copy went unnoticed")
            } catch let problem as CacheStore.Problem {
                try expectEqual(problem, .missing)
            }

            // Forgetting the device clears both, so the next link starts clean.
            try cache.save(state, keys: keys)
            try cache.delete()
            try expect(try anchor.load() == nil, "anchor deleted")
            try expect(try anchor.salt(creating: false) == nil, "salt deleted")
            try expect(try cache.load(keys: keys) == nil, "nothing left after forgetting")
        }

        // Finding 4: a failed anchor write, or a Keychain read error, left an older copy accepted silently.
        run.check("the cache fails closed when its anchor can't be written or read") {
            let anchor = MemoryAnchor()
            let (cache, directory) = temporaryCache(anchor)
            defer { try? FileManager.default.removeItem(at: directory) }
            let keys = newKeys()
            var state = VaultState(keys: keys)
            state.marks = ["item": 2]
            try cache.save(state, keys: keys)
            let old = try Data(contentsOf: cache.fileURL)
            state = try cache.load(keys: keys).unwrap("saved copy")
            state.marks = ["item": 7]

            // A save whose generation can't be recorded fails, and the recorded one still stands.
            anchor.failSaves = true
            try expectThrows("a save whose anchor write failed") { try cache.save(state, keys: keys) }
            anchor.failSaves = false
            try expectEqual(try anchor.load(), 1)
            try cache.save(state, keys: keys)
            try old.write(to: cache.fileURL)
            do {
                _ = try cache.load(keys: keys)
                throw CheckFailure(description: "an older copy was accepted after a failed anchor write")
            } catch let problem as CacheStore.Problem {
                try expectEqual(problem, .rolledBack)
            }

            // An anchor that can't be read isn't "no anchor".
            anchor.failReads = true
            do {
                _ = try cache.load(keys: keys)
                throw CheckFailure(description: "a copy was used without its anchor")
            } catch let problem as CacheStore.Problem {
                try expectEqual(problem, .unverifiable)
            }
            try FileManager.default.removeItem(at: cache.fileURL)
            try expectThrows("a deleted copy went unnoticed while the anchor couldn't be read") { _ = try cache.load(keys: keys) }
            anchor.failReads = false

            // A copy sealed before this device had a salt is fetched again, never trusted unchecked.
            try cache.save(state, keys: keys)
            anchor.forgetSalt()
            do {
                _ = try cache.load(keys: keys)
                throw CheckFailure(description: "a copy without this device's salt was used")
            } catch let problem as CacheStore.Problem {
                try expectEqual(problem, .earlierVersion)
            }
        }

        run.check("the sealed cache is left out of backups") {
            let (cache, directory) = temporaryCache()
            defer { try? FileManager.default.removeItem(at: directory) }
            let keys = newKeys()
            try cache.save(VaultState(keys: keys), keys: keys)
            try cache.save(VaultState(keys: keys), keys: keys)
            let values = try cache.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
            try expectEqual(values.isExcludedFromBackup, true)
        }
    }
}
