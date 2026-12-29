import Foundation
import RelockerApple
import RelockerCore
import RelockerLeases

/// Stands in for the app's own Keychain group, where the approval key is. Only the app has it:
/// nothing that plays the AutoFill extension below is given one.
private final class CheckApprovalPlace: ApprovalKeyPlace {
    var key: KeptApprovalKey?
    var failsReads = false
    var failsRemovals = false
    /// Says it deleted the key, and didn't.
    var keepsQuietly = false

    init(_ key: KeptApprovalKey? = nil) { self.key = key }

    func keptKey() throws -> KeptApprovalKey? {
        if failsReads { throw CheckFailure(description: "approval key read refused") }
        return key
    }

    func removeKey() throws {
        if failsRemovals { throw CheckFailure(description: "approval key deletion refused") }
        if !keepsQuietly { key = nil }
    }
}

/// Checks for what must be gone once a link is: the device's copy, and the approval key that was
/// made under it, whichever process learns of the removal and whatever refuses to be deleted.
enum WipeChecks {
    private static func opened() async throws -> DeviceUnderTest {
        let test = try DeviceUnderTest()
        try await test.linkAgain()
        test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
        _ = try await test.firstUnlock()
        return test
    }

    private static func place(for device: RelockerDevice) throws -> CheckApprovalPlace {
        CheckApprovalPlace(KeptApprovalKey(link: try device.linkName().unwrap("linked")))
    }

    static func run(_ run: CheckRun) async {
        await run.check("S3: each link has a name of this device's own, and only a link that stands gives one") {
            let test = try await opened()
            defer { test.cleanUp() }
            let first = try test.device.linkName().unwrap("linked")
            try expect(first != test.keychain.device?.deviceId, "the link is named by what the server chose")
            try expectEqual(try test.anotherProcess().linkName(), first, "another process")
            try await test.linkAgain()
            try expect(try test.device.linkName() != first, "a new link kept the old one's name")
            await test.device.forget()
            try expect(try test.device.linkName() == nil, "a forgotten link still has a name")

            try await test.linkAgain()
            test.keychain.failDeviceReads = true
            do {
                _ = try test.device.linkName()
                throw CheckFailure(description: "an unreadable link passed for none")
            } catch let failure as CheckFailure where failure.description.contains("refused") {}
        }

        await run.check("S3: AutoFill learns of a removal first, with the app not running: the next launch deletes the approval key") {
            let test = try await opened()
            defer { test.cleanUp() }
            let place = try place(for: test.device)
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: test.device.linkName), .current)

            let autoFill = test.anotherProcess()
            test.transport.revoked = true
            await autoFill.record("login.filled", itemId: Encoding.newUUID())
            try test.expectWiped("after AutoFill's call")
            try expect(place.key != nil, "AutoFill can't reach the key, so it is still there")

            let restarted = test.anotherProcess()
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: restarted.linkName), .noKey)
            try expect(place.key == nil, "the key outlived its link")
        }

        await run.check("S3: the app learns of a removal first, and deletes the approval key") {
            let test = try await opened()
            defer { test.cleanUp() }
            let place = try place(for: test.device)
            test.transport.revoked = true
            try expectEqual(await test.device.checkLink(), .removed)
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: test.device.linkName), .noKey)
            try expect(place.key == nil, "the key outlived its link")
        }

        await run.check("S3: linking again before the app noticed anything doesn't revive the old approval key") {
            let test = try await opened()
            defer { test.cleanUp() }
            let old = try place(for: test.device)
            let autoFill = test.anotherProcess()
            test.transport.revoked = true
            _ = await autoFill.checkLink()
            try await test.linkAgain()
            try expectEqual(ApprovalEnrollment.settle(old, currentLink: test.device.linkName), .noKey)
            try expect(old.key == nil, "the old key passed for the new link's")

            // Replacing a link that had only lapsed is a new link too.
            let lapsed = try place(for: test.device)
            try await test.linkAgain()
            try expectEqual(ApprovalEnrollment.settle(lapsed, currentLink: test.device.linkName), .noKey)

            // A late answer about the old link leaves the new one, and its key, alone.
            let new = try place(for: test.device)
            let token = try test.keychain.device.unwrap("link").token
            test.transport.delay = .milliseconds(150)
            let late = Task { await test.device.checkLink() }
            try await Task.sleep(for: .milliseconds(50))
            test.transport.delay = nil
            test.transport.revoke(token: token)
            try await test.linkAgain()
            let newest = try place(for: test.device)
            _ = await late.value
            try expectEqual(ApprovalEnrollment.settle(newest, currentLink: test.device.linkName), .current, "a stale answer ended the new link's key")
            try expectEqual(ApprovalEnrollment.settle(new, currentLink: test.device.linkName), .noKey)
        }

        await run.check("S3: an approval key with no link on record isn't trusted, and is deleted") {
            let test = try await opened()
            defer { test.cleanUp() }
            let place = CheckApprovalPlace(KeptApprovalKey(link: nil))
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: test.device.linkName), .noKey)
            try expect(place.key == nil, "kept")
            // Nor does "no link" match "no link on record".
            await test.device.forget()
            place.key = KeptApprovalKey(link: nil)
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: test.device.linkName), .noKey)
        }

        await run.check("S3: an approval key that can't be deleted is blocked, said, and tried again") {
            let test = try await opened()
            defer { test.cleanUp() }
            let place = try place(for: test.device)
            await test.device.forget()
            func blocked(_ label: String) throws {
                guard case let .blocked(message) = ApprovalEnrollment.settle(place, currentLink: test.device.linkName) else {
                    throw CheckFailure(description: "\(label): not blocked")
                }
                try expect(message.contains("couldn't be deleted") && message.contains("relocker phone rm"), "\(label): \(message)")
            }
            place.failsRemovals = true
            try blocked("a refused deletion")
            place.failsRemovals = false
            place.keepsQuietly = true
            try blocked("a deletion that did nothing")
            place.keepsQuietly = false
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: test.device.linkName), .noKey)
            try expect(place.key == nil, "tried again, and gone")
        }

        await run.check("an optional part's call to the server goes out under its own link only, and a removal it learns of wipes") {
            let test = try await opened()
            defer { test.cleanUp() }
            let link = try test.device.linkName().unwrap("linked")
            _ = try await test.device.call("GET", "/api/session", under: link)
            let seen = test.transport.seenAuthorizations.count
            do {
                _ = try await test.device.call("GET", "/api/session", under: "an earlier link")
                throw CheckFailure(description: "sent under another link")
            } catch let error as APIError { try expectEqual(error.code, "NOT_LINKED") }
            try expectEqual(test.transport.seenAuthorizations.count, seen, "the token was sent")
            test.transport.revoked = true
            do {
                _ = try await test.device.call("GET", "/api/session", under: link)
                throw CheckFailure(description: "answered after the removal")
            } catch let error as APIError { try expectEqual(error.code, "DEVICE_REVOKED") }
            try test.expectWiped("after the call")
        }

        await run.check("S3: what can't be read is neither used nor deleted") {
            let test = try await opened()
            defer { test.cleanUp() }
            let place = try place(for: test.device)
            func unknown(_ label: String) throws {
                guard case .unknown = ApprovalEnrollment.settle(place, currentLink: test.device.linkName) else {
                    throw CheckFailure(description: "\(label): not told apart")
                }
                try expect(place.key != nil, "\(label): deleted on a guess")
            }
            place.failsReads = true
            try unknown("the key")
            place.failsReads = false
            test.keychain.failDeviceReads = true
            try unknown("the link")
            test.keychain.failDeviceReads = false
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: test.device.linkName), .current)
        }

        await run.check("S3: a wipe the Keychain refuses leaves nothing in use, says so, and is finished later by another process") {
            for revoked in [true, false] {
                let label = revoked ? "removed" : "forgotten"
                let test = try await opened()
                defer { test.cleanUp() }
                let place = try place(for: test.device)
                test.keychain.failDeletes = true
                if revoked {
                    test.transport.revoked = true
                    try expectEqual(await test.device.checkLink(), .removed, label)
                    test.transport.revoked = false
                } else {
                    await test.device.forget()
                }
                try expect(test.keychain.keys != nil && test.keychain.device != nil, "\(label): the check deleted them after all")
                try expect(test.device.takeNotice()?.contains("couldn't be deleted") == true, "\(label): the owner isn't told")

                let other = test.anotherProcess()
                for (name, device) in [("this process", test.device), ("another", other)] {
                    try expect(device.wipeIncomplete && !device.isLinked && !device.hasKeys, "\(label), \(name): what is left still counts")
                    let seen = test.transport.seenAuthorizations.count
                    do {
                        _ = try await device.unlock()
                        throw CheckFailure(description: "\(label), \(name): what is left opened")
                    } catch let error as APIError {
                        try expectEqual(error.code, "NOT_LINKED")
                    }
                    try expectEqual(test.transport.seenAuthorizations.count, seen, "\(label), \(name): the old token was sent")
                }
                try expectEqual(ApprovalEnrollment.settle(place, currentLink: other.linkName), .noKey, "\(label): the approval key waits for none of this")

                // No new link is put on top of what is left.
                do {
                    try await test.linkAgain(other)
                    throw CheckFailure(description: "\(label): linked over an unfinished wipe")
                } catch is DeviceWipeIncomplete {}

                test.keychain.failDeletes = false
                await other.cleanUpOriginMismatch()
                try expect(!test.device.wipeIncomplete, "\(label): still unfinished")
                try test.expectWiped(label)
                try expectEqual(test.keychain.pins != nil, revoked, "\(label): only a removal keeps the pins")
                try await test.linkAgain()
                try expect(test.device.isLinked, "\(label): can't link again")
            }
        }

        await run.check("S3: a copy that can't be deleted from the disk keeps the wipe unfinished") {
            let test = try await opened()
            defer { test.cleanUp() }
            let folder = test.cache.fileURL.deletingLastPathComponent().path
            try expectEqual(chmod(folder, 0o500), 0)
            await test.device.forget()
            chmod(folder, 0o700)
            try expect(FileManager.default.fileExists(atPath: test.cache.fileURL.path), "the check deleted it after all")
            try expect(test.keychain.keys == nil, "one refusal stopped the rest")
            try expect(test.device.wipeIncomplete, "called finished with the copy still there")
            _ = await test.anotherProcess().checkLink()
            try expect(!test.device.wipeIncomplete, "not finished later")
            try test.expectWiped("later")
        }

        await run.check("a removal learned of while the Keychain can't be read ends the link at once, and wipes at the next opening") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try await test.linkAgain()
            test.service.put(try test.vault.row(Encoding.newUUID(), loginPayload("Bank")))
            let vault = try await test.firstUnlock()
            let place = try place(for: test.device)
            // A sync is under way as the iPhone locks, and the server's answer is that it was removed.
            test.transport.hold()
            let syncing = Task { try await test.device.sync(vault) }
            try await test.transport.untilHeld()
            test.keychain.failDeviceReads = true
            test.transport.revoked = true
            test.transport.release()
            do {
                _ = try await syncing.value
                throw CheckFailure(description: "the sync went through")
            } catch let error as APIError { try expectEqual(error.code, "DEVICE_REVOKED") }
            try expect(test.keychain.device != nil && test.keychain.keys != nil, "wiped without knowing which link is here")
            try expect(!test.device.isLinked, "still linked while the Keychain can't be read")

            // Unlocked again, and kept offline so the server can't say it a second time.
            test.keychain.failDeviceReads = false
            test.transport.offline = true
            let other = test.anotherProcess()
            for (name, device) in [("this process", test.device), ("another", other)] {
                try expect(!device.isLinked && !device.hasKeys, "\(name): the removed link counts again")
                try expect(try device.linkName() == nil, "\(name): the removed link still has a name")
            }
            do {
                _ = try await test.device.refreshForAutoFill(vault)
                throw CheckFailure(description: "a copy still in memory was offered")
            } catch let error as APIError { try expectEqual(error.code, "NOT_LINKED") }
            do {
                _ = try await other.unlock()
                throw CheckFailure(description: "the removed link opened")
            } catch let error as APIError { try expectEqual(error.code, "NOT_LINKED") }
            try test.expectWiped("at the next opening")
            try expect(test.keychain.pins != nil, "a removal keeps the pins")
            try expect(other.takeNotice()?.contains("removed") == true, "the owner isn't told")
            try expectEqual(ApprovalEnrollment.settle(place, currentLink: other.linkName), .noKey)
            test.transport.offline = false
            try await test.linkAgain()
            try expect(test.device.isLinked, "can't link again")
        }

        await run.check("a late removal of an old link, noted while the Keychain can't be read, leaves a newer link alone") {
            let test = try await opened()
            defer { test.cleanUp() }
            let token = try test.keychain.device.unwrap("link").token
            test.transport.delay = .milliseconds(150)
            let late = Task { await test.device.checkLink() }
            try await Task.sleep(for: .milliseconds(50))
            test.transport.delay = nil
            test.transport.revoke(token: token)
            try await test.linkAgain()
            _ = try await test.firstUnlock()
            let newer = try test.device.linkName().unwrap("linked")
            test.keychain.failDeviceReads = true
            _ = await late.value
            test.keychain.failDeviceReads = false
            for device in [test.device, test.anotherProcess()] {
                try expect(device.isLinked && device.hasKeys, "the newer link was ended")
                try expectEqual(await device.checkLink(), .linked)
                try expectEqual(try device.linkName(), newer)
            }
            try expect(test.keychain.keys != nil && !test.identities.current.isEmpty, "the newer link lost something")
        }

        await run.check("a Keychain that can't be read is no removal, and a due one is carried out before linking again") {
            let test = try await opened()
            defer { test.cleanUp() }
            test.keychain.failDeviceReads = true
            _ = await test.device.checkLink()
            await test.device.cleanUpOriginMismatch()
            test.keychain.failDeviceReads = false
            try expect(test.device.isLinked && test.device.hasKeys, "a failed read wiped the device")

            test.transport.delay = .milliseconds(100)
            let late = Task { await test.device.checkLink() }
            try await Task.sleep(for: .milliseconds(30))
            test.transport.delay = nil
            test.transport.revoked = true
            test.keychain.failDeviceReads = true
            try expectEqual(await late.value, .removed)
            do {
                try await test.linkAgain()
                throw CheckFailure(description: "linked with the removed link's copy still here")
            } catch is DeviceWipeIncomplete {}
            test.keychain.failDeviceReads = false
            try await test.linkAgain()
            try expect(test.keychain.keys == nil && !test.device.hasKeys, "the removed link's keys passed to the new one")
            try expect(!FileManager.default.fileExists(atPath: test.cache.fileURL.path), "the removed link's copy passed to the new one")
            try expect(test.device.isLinked && !test.device.wipeIncomplete, "not linked again")
        }

        await run.check("S3: forgetting during an unfinished removal deletes the pins too") {
            let test = try await opened()
            defer { test.cleanUp() }
            test.keychain.failDeletes = true
            test.transport.revoked = true
            _ = await test.device.checkLink()
            await test.device.forget()
            test.keychain.failDeletes = false
            await test.device.cleanUpOriginMismatch()
            try expect(!test.device.wipeIncomplete, "unfinished")
            try expect(test.keychain.pins == nil, "the pins outlived Forget")
        }
    }
}
