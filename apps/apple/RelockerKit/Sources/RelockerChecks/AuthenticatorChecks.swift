import AuthenticatorCore
import Foundation
import RelockerCore

/// Relocker OTP's logic: codes, setup links, its sealed store and its backups.
enum AuthenticatorChecks {
    static func run(_ run: CheckRun) {
        run.check("authenticator: TOTP matches all of RFC 6238's vectors") {
            let seeds: [OTPAlgorithm: String] = [
                .sha1: "12345678901234567890",
                .sha256: "12345678901234567890123456789012",
                .sha512: "1234567890123456789012345678901234567890123456789012345678901234"
            ]
            let vectors: [(Int, String, String, String)] = [
                (59, "94287082", "46119246", "90693936"),
                (1_111_111_109, "07081804", "68084774", "25091201"),
                (1_111_111_111, "14050471", "67062674", "99943326"),
                (1_234_567_890, "89005924", "91819424", "93441116"),
                (2_000_000_000, "69279037", "90698825", "38618901"),
                (20_000_000_000, "65353130", "77737706", "47863826")
            ]
            for (time, sha1, sha256, sha512) in vectors {
                for (algorithm, expected) in [(OTPAlgorithm.sha1, sha1), (.sha256, sha256), (.sha512, sha512)] {
                    let account = OTPAccount(issuer: "RFC", name: "6238", seed: Encoding.utf8(seeds[algorithm]!), algorithm: algorithm, digits: 8)
                    try expectEqual(account.code(at: Date(timeIntervalSince1970: TimeInterval(time))), expected, "\(algorithm) T=\(time)")
                }
            }
            let short = OTPAccount(issuer: "", name: "x", seed: Encoding.utf8(seeds[.sha1]!), period: 60)
            // T=119 is step 1 of 60 seconds, the step RFC 6238 uses for T=59; 6 digits are the last 6 of 8.
            try expectEqual(short.code(at: Date(timeIntervalSince1970: 119)), "287082", "60-second step 1")
            try expectEqual(short.secondsRemaining(at: Date(timeIntervalSince1970: 119)), 1)
            try expectEqual(short.secondsRemaining(at: Date(timeIntervalSince1970: 120)), 60)
        }

        run.check("authenticator: reads setup links the way sites write them") {
            let google = try OTPAccount.parse(setupLink: "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
            try expectEqual(google.issuer, "Example")
            try expectEqual(google.name, "alice@google.com")
            try expectEqual(google.secret, "JBSWY3DPEHPK3PXP")
            try expectEqual([google.digits, google.period], [6, 30])
            try expectEqual(google.algorithm, .sha1)

            let full = try OTPAccount.parse(
                setupLink: " otpauth://totp/ACME%20Co:john.doe%40email.com?secret=hxdm vjec jjws rb3h wizr 4ifu gftm xboz&issuer=ACME%20Co&algorithm=sha256&digits=8&period=60 "
            )
            try expectEqual(full.issuer, "ACME Co")
            try expectEqual(full.name, "john.doe@email.com")
            try expectEqual(full.algorithm, .sha256)
            try expectEqual([full.digits, full.period], [8, 60])

            let labelOnly = try OTPAccount.parse(setupLink: "OTPAUTH://TOTP/Relocker:owner?secret=JBSWY3DPEHPK3PXP====")
            try expectEqual(labelOnly.issuer, "Relocker")
            try expectEqual(labelOnly.name, "owner")
            let issuerWins = try OTPAccount.parse(setupLink: "otpauth://totp/Old:me?secret=JBSWY3DPEHPK3PXP&issuer=New")
            try expectEqual(issuerWins.issuer, "New")
            let unnamed = try OTPAccount.parse(setupLink: "otpauth://totp/?secret=JBSWY3DPEHPK3PXP")
            try expectEqual(unnamed.title, "", "names are asked for before saving")
            try expectThrows("an unnamed account isn't saved") { try unnamed.validate() }

            for bad in [
                "https://example.com/?secret=JBSWY3DPEHPK3PXP",
                "otpauth://hotp/Example:a?secret=JBSWY3DPEHPK3PXP&counter=1",
                "otpauth-migration://offline?data=AAAA",
                "otpauth://totp/Example:a",
                "otpauth://totp/Example:a?secret=not-base32!",
                "otpauth://totp/Example:a?secret=ABCD",
                "otpauth://totp/Example:a?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
                "otpauth://totp/Example:a?secret=JBSWY3DPEHPK3PXP&digits=9",
                "otpauth://totp/Example:a?secret=JBSWY3DPEHPK3PXP&period=0",
                "otpauth://totp/Example:a?secret=JBSWY3DPEHPK3PXP&secret=KRSXG5DTMVZWK5DT"
            ] {
                try expectThrows(bad) { _ = try OTPAccount.parse(setupLink: bad) }
            }
        }

        run.check("authenticator: typed setup keys are read leniently and checked") {
            let typed = try OTPAccount.manual(issuer: " GitHub ", name: "octocat", setupKey: "jbsw y3dp-ehpk 3pxp")
            try expectEqual(typed.issuer, "GitHub")
            try expectEqual(typed.secret, "JBSWY3DPEHPK3PXP")
            try expectThrows("garbage") { _ = try OTPAccount.manual(issuer: "A", name: "", setupKey: "hello world!") }
            try expectThrows("too short") { _ = try OTPAccount.manual(issuer: "A", name: "", setupKey: "ABCDEFGH") }
            try expectThrows("no name") { _ = try OTPAccount.manual(issuer: " ", name: "", setupKey: "JBSWY3DPEHPK3PXP") }
            try expectThrows("long name") {
                _ = try OTPAccount.manual(issuer: String(repeating: "x", count: 201), name: "", setupKey: "JBSWY3DPEHPK3PXP")
            }
        }

        run.check("authenticator: refuses duplicates and restores only what's missing") {
            var state = AuthenticatorState()
            let github = try OTPAccount.manual(issuer: "GitHub", name: "me", setupKey: "JBSWY3DPEHPK3PXP")
            let shop = try OTPAccount.manual(issuer: "Shop", name: "me", setupKey: "KRSXG5DTMVZWK5DT")
            try state.add(github)
            try expect(state.changedSinceBackup, "an add marks a change")
            try expectThrows("same seed under another name") {
                try state.add(try OTPAccount.manual(issuer: "Copy", name: "", setupKey: "jbswy3dpehpk3pxp"))
            }
            try state.add(try OTPAccount.manual(issuer: "Other period", name: "", setupKey: "JBSWY3DPEHPK3PXP", period: 60))
            try expectThrows("rename to nothing") { try state.edit(github.id, issuer: "", name: " ", group: nil) }
            try state.edit(github.id, issuer: "GitHub", name: "octocat", group: nil)
            try expectEqual(state.accounts.first?.name, "octocat")

            state.changedSinceBackup = false
            let result = state.restore([github, shop])
            try expectEqual([result.added, result.skipped], [1, 1])
            try expect(state.changedSinceBackup, "a restore that adds marks a change")
            try expect(state.accounts.last?.id != shop.id, "a restored account gets a new ID")
            try expectEqual(state.sortedAccounts.map(\.title), ["GitHub", "Other period", "Shop"])
            state.changedSinceBackup = false
            try expectEqual(state.restore([shop]).added, 0)
            try expect(!state.changedSinceBackup, "a restore that adds nothing changes nothing")
            state.delete(github.id)
            try expectEqual(state.accounts.count, 2)
        }

        run.check("authenticator: groups sort the accounts, and changing them never loses one") {
            var state = AuthenticatorState()
            try expectEqual(state.groups, ["Personal", "Work"], "the groups to start with")
            var github = try OTPAccount.manual(issuer: "GitHub", name: "me", setupKey: "JBSWY3DPEHPK3PXP")
            github.group = "Work"
            let shop = try OTPAccount.manual(issuer: "Shop", name: "me", setupKey: "KRSXG5DTMVZWK5DT")
            let bank = try OTPAccount.manual(issuer: "Bank", name: "me", setupKey: "MFRGGZDFMZTWQ2LK")
            for account in [github, shop, bank] { try state.add(account) }
            try expectEqual(state.accounts(in: nil).map(\.title), ["Bank", "GitHub", "Shop"], "all of them")
            try expectEqual(state.accounts(in: "Work").map(\.title), ["GitHub"])
            try expectEqual(state.accounts(in: "Personal").count, 0)
            do {
                try state.add(try OTPAccount.manual(issuer: "Again", name: "", setupKey: "JBSWY3DPEHPK3PXP"))
                throw CheckFailure(description: "the same account was added twice")
            } catch let AuthenticatorError.invalidSetup(message) {
                try expect(message.contains("GitHub, in Work"), "says where it is: \(message)")
            }

            state.changedSinceBackup = false
            state.select("Work")
            try expectEqual(state.selectedGroup, "Work")
            try state.saveGroup(nil, name: " Clients ", members: [])
            try expectEqual(state.groups, ["Clients", "Personal", "Work"], "trimmed, and in order")
            try expect(!state.changedSinceBackup, "looking at a group, or adding an empty one, needs no backup")

            for (name, why) in [("", "no name"), (" work", "the same name in another case"), ("all", "the name of the whole list"),
                                (String(repeating: "x", count: 31), "too long"), ("a\nb", "two lines")] {
                try expectThrows(why) { try state.saveGroup(nil, name: name, members: []) }
            }
            try expectThrows("a group that's gone") { try state.saveGroup("Gone", name: "Back", members: []) }
            try expectThrows("moving to a group that's gone") { try state.edit(shop.id, issuer: "Shop", name: "me", group: "Gone") }
            try expect(!state.changedSinceBackup, "a refused change changes nothing")

            // Renamed, with Shop ticked and GitHub unticked, while the list shows it.
            try state.saveGroup("Work", name: "Office", members: [shop.id])
            try expectEqual(state.groups, ["Clients", "Office", "Personal"])
            try expectEqual(state.selectedGroup, "Office", "still the one on screen")
            try expectEqual(state.accounts(in: "Office").map(\.title), ["Shop"])
            try expectEqual(state.accounts.first { $0.id == github.id }?.group, nil, "unticked: in no group")
            try expect(state.changedSinceBackup, "a backup holds the groups, so one is due")
            // Ticking an account in another group moves it, and case alone can change.
            try state.saveGroup("Personal", name: "personal", members: [shop.id, bank.id])
            try expectEqual(state.accounts(in: "personal").map(\.title), ["Bank", "Shop"])
            try expectEqual(state.accounts(in: "Office").count, 0)

            state.select("personal")
            state.changedSinceBackup = false
            state.deleteGroup("personal")
            try expectEqual(state.accounts.count, 3, "deleting a group keeps its accounts")
            try expect(state.accounts.allSatisfy { $0.group == nil } && state.changedSinceBackup, "in no group now")
            try expectEqual(state.selectedGroup, nil, "back to every account")
            state.select("personal")
            try expectEqual(state.selectedGroup, nil, "a group that's gone can't be shown")
        }

        run.check("authenticator: backups carry groups, and stores and backups from before them still open") {
            var state = AuthenticatorState()
            var github = try OTPAccount.manual(issuer: "GitHub", name: "me", setupKey: "JBSWY3DPEHPK3PXP")
            github.group = "Work"
            var shop = try OTPAccount.manual(issuer: "Shop", name: "me", setupKey: "KRSXG5DTMVZWK5DT")
            shop.group = "Clients"
            var bank = try OTPAccount.manual(issuer: "Bank", name: "me", setupKey: "MFRGGZDFMZTWQ2LK")
            bank.group = nil
            try state.saveGroup(nil, name: "Clients", members: [])
            for account in [github, shop, bank] { try state.add(account) }
            let key = BackupKey.generate()
            let backup = try BackupArchive.seal(state.accounts, key: key)
            try expect(!String(decoding: backup, as: UTF8.self).contains("Clients"), "group names are encrypted")

            // Restored where Work is spelled in another case and Clients doesn't exist.
            var other = AuthenticatorState()
            try other.saveGroup("Work", name: "WORK", members: [])
            other.restore(try BackupArchive.open(backup, key: key))
            try expectEqual(other.groups, ["Clients", "Personal", "WORK"])
            try expectEqual(other.sortedAccounts.map(\.group), [nil, "WORK", "Clients"])
            // An account that's already here stays in the group it's in.
            var kept = AuthenticatorState()
            try kept.add(try OTPAccount.manual(issuer: "GitHub", name: "me", setupKey: "JBSWY3DPEHPK3PXP"))
            kept.restore([github])
            try expectEqual(kept.accounts.map(\.group), [nil])

            var invalid = github
            invalid.group = " "
            try expectThrows("a blank group in a backup") { _ = try BackupArchive.seal([invalid], key: key) }

            // Exactly what the app wrote before there were groups.
            let old = """
            {"accounts":[{"added":"2026-12-01T10:00:00Z","algorithm":"SHA1","digits":6,"id":"6F1B1E0C-3B0B-4B5E-9C59-0D7B0B1C9C11",\
            "issuer":"Relocker","name":"owner","period":30,"secret":"JBSWY3DPEHPK3PXP"}],"backupKeyConfirmed":false,\
            "changedSinceBackup":true,"version":1}
            """
            let folder = FileManager.default.temporaryDirectory.appendingPathComponent("authenticator-check-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: folder) }
            let store = LocalStore(url: folder.appendingPathComponent("accounts.sealed"))
            let storeKey = Encoding.randomBytes(32)
            let sealed = try Primitives.aesGCMSeal(
                key: storeKey, plaintext: Encoding.utf8(old), aad: Encoding.utf8("relocker/authenticator-local/v1")
            )
            try Data(Encoding.utf8("RLAUTHL1") + sealed).write(to: store.url)
            var loaded = try store.load(key: storeKey)
            try expectEqual(loaded.accounts.map(\.title), ["Relocker"], "the account is there")
            try expectEqual(loaded.groups, ["Personal", "Work"])
            try expectEqual(loaded.accounts.first?.group, nil)
            // And once saved with groups, it opens with them.
            try loaded.saveGroup("Work", name: "Work", members: Set(loaded.accounts.map(\.id)))
            loaded.select("Work")
            try store.save(loaded, key: storeKey)
            try expectEqual(try store.load(key: storeKey), loaded)
        }

        run.check("authenticator: backup keys round-trip and refuse typos and other keys") {
            let key = BackupKey.generate()
            try expect(key.text.hasPrefix("RLAB-"), "prefix")
            try expectEqual(key.text.count, 5 + 58 + 11, "58 characters in 12 groups")
            try expectEqual(try BackupKey(text: key.text.lowercased().replacingOccurrences(of: "-", with: " ")), key)
            var typo = Array(key.text)
            typo[10] = typo[10] == "A" ? "B" : "A"
            try expectThrows("one wrong character") { _ = try BackupKey(text: String(typo)) }
            let secretKey = try PrintableKeyFormat.secretKey.format(key.bytes)
            try expectThrows("a Relocker Secret Key") { _ = try BackupKey(text: secretKey) }
            try expect(key.id.count == 16 && key.id != BackupKey.generate().id, "key IDs")
        }

        run.check("authenticator: backups open only with their key and only unchanged") {
            let key = BackupKey.generate()
            let accounts = [
                try OTPAccount.manual(issuer: "Relocker", name: "owner", setupKey: "JBSWY3DPEHPK3PXP"),
                try OTPAccount.manual(issuer: "Shop", name: "me", setupKey: "KRSXG5DTMVZWK5DT", algorithm: .sha512, digits: 8, period: 60)
            ]
            let now = Date(timeIntervalSince1970: 1_800_000_000)
            let data = try BackupArchive.seal(accounts, key: key, now: now)
            try expect(!String(decoding: data, as: UTF8.self).contains("Relocker"), "names are encrypted")
            try expectEqual(try BackupArchive.header(data), BackupArchive.Header(keyId: key.id, created: now))
            try expectEqual(try BackupArchive.open(data, key: key), accounts)

            do {
                _ = try BackupArchive.open(data, key: BackupKey.generate())
                throw CheckFailure(description: "another key opened the backup")
            } catch AuthenticatorError.wrongBackupKey {}

            var envelope = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            envelope["created"] = "2030-01-01T00:00:00Z"
            let redated = try JSONSerialization.data(withJSONObject: envelope)
            try expectThrows("a changed date") { _ = try BackupArchive.open(redated, key: key) }

            envelope = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            var sealed = Bytes(Data(base64Encoded: envelope["sealed"] as! String)!)
            sealed[20] ^= 1
            envelope["sealed"] = Data(sealed).base64EncodedString()
            try expectThrows("a flipped bit") { _ = try BackupArchive.open(try JSONSerialization.data(withJSONObject: envelope), key: key) }

            for bad in [Data("{}".utf8), Data("not json".utf8), Data(count: BackupArchive.maxBytes + 1)] {
                try expectThrows("not a backup") { _ = try BackupArchive.header(bad) }
            }
            var newer = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            newer["version"] = 2
            try expectThrows("a newer version") { _ = try BackupArchive.header(try JSONSerialization.data(withJSONObject: newer)) }

            var invalid = accounts[0]
            invalid.digits = 9
            try expectThrows("seal refuses an invalid account") { _ = try BackupArchive.seal([invalid], key: key) }

            // Craft an archive containing an invalid account directly to confirm open() also refuses it.
            let forgedCreated = "2026-12-08T00:00:00Z"
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let forgedPayload = try encoder.encode(["accounts": [invalid]])
            let forgedAAD = Encoding.utf8("\(BackupArchive.format)/v1\n\(key.id)\n\(forgedCreated)")
            let forgedKey = Primitives.hkdfSHA256(key.bytes, salt: [], info: Encoding.utf8("relocker/authenticator-backup/v1/encryption"))
            let forgedSealed = try Primitives.aesGCMSeal(key: forgedKey, plaintext: Bytes(forgedPayload), aad: forgedAAD)
            let forgedEnvelope: [String: Any] = [
                "format": BackupArchive.format, "version": 1, "keyId": key.id,
                "created": forgedCreated, "sealed": Encoding.base64(forgedSealed)
            ]
            try expectThrows("an invalid account inside") {
                _ = try BackupArchive.open(try JSONSerialization.data(withJSONObject: forgedEnvelope), key: key)
            }

            // M11: trailing newline in keyId or trailing junk in created must be rejected.
            var nlKeyId = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            nlKeyId["keyId"] = key.id + "\n"
            try expectThrows("newline in keyId") {
                _ = try BackupArchive.header(try JSONSerialization.data(withJSONObject: nlKeyId))
            }
            var junkCreated = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            junkCreated["created"] = "2026-12-08T00:00:00Z\nextra"
            try expectThrows("trailing newline in created") {
                _ = try BackupArchive.header(try JSONSerialization.data(withJSONObject: junkCreated))
            }
        }

        run.check("authenticator: export validates account and size limits and splits oversized stores cleanly") {
            let key = BackupKey.generate()
            func makeAccounts(_ count: Int, issuerPrefix: String = "Svc", namePrefix: String = "acct", seedBytes: Int = 10) -> [OTPAccount] {
                (0..<count).map { index in
                    var seed = Bytes(repeating: 0, count: seedBytes)
                    seed[0] = UInt8((index >> 24) & 0xff)
                    seed[1] = UInt8((index >> 16) & 0xff)
                    seed[2] = UInt8((index >> 8) & 0xff)
                    seed[3] = UInt8(index & 0xff)
                    seed[4] = 0x5a
                    return OTPAccount(issuer: "\(issuerPrefix)-\(index)", name: "\(namePrefix)-\(index)", seed: seed)
                }
            }

            // Exactly at the account limit (2,000): single export succeeds and round-trips through restore.
            let atAccountLimit = makeAccounts(BackupArchive.maxAccounts)
            let exactArchive = try BackupArchive.seal(atAccountLimit, key: key)
            try expect(exactArchive.count <= BackupArchive.maxBytes, "2,000 normal accounts exceeded 4 MiB")
            let reopenedExact = try BackupArchive.open(exactArchive, key: key)
            try expectEqual(reopenedExact.count, BackupArchive.maxAccounts)

            // Over the account limit (2,001): single seal refuses, while sealParts yields two restorable archives.
            let overAccountLimit = makeAccounts(BackupArchive.maxAccounts + 1)
            try expectThrows("single archive past 2,000 accounts") { _ = try BackupArchive.seal(overAccountLimit, key: key) }
            let accountParts = try BackupArchive.sealParts(overAccountLimit, key: key)
            try expectEqual(accountParts.count, 2)
            var restoredByCount = AuthenticatorState()
            for part in accountParts {
                try expect(part.count <= BackupArchive.maxBytes, "split archive exceeded maxBytes")
                let opened = try BackupArchive.open(part, key: key)
                try expect(opened.count <= BackupArchive.maxAccounts, "split archive exceeded maxAccounts")
                restoredByCount.restore(opened)
            }
            try expectEqual(restoredByCount.accounts.count, overAccountLimit.count)

            // Under the account limit (1,900) but over the 4 MiB encoded archive size limit:
            // 190 4-byte UTF-8 characters per field (~760 bytes each) + 128-byte seed (~205 base32 chars)
            // pushes 1,900 accounts past 4 MiB after base64 framing while staying <= 2,000 accounts.
            let widePrefix = String(repeating: "🔑", count: 190)
            let overByteLimit = makeAccounts(1_900, issuerPrefix: widePrefix, namePrefix: widePrefix, seedBytes: 128)
            try expectThrows("single archive past 4 MiB") { _ = try BackupArchive.seal(overByteLimit, key: key) }
            let byteParts = try BackupArchive.sealParts(overByteLimit, key: key)
            try expect(byteParts.count >= 2, "oversized-by-bytes store did not split into multiple archives")
            var restoredByBytes = AuthenticatorState()
            for part in byteParts {
                try expect(part.count <= BackupArchive.maxBytes, "byte-split part exceeded 4 MiB: \(part.count)")
                let opened = try BackupArchive.open(part, key: key)
                try expect(opened.count <= BackupArchive.maxAccounts, "byte-split part exceeded 2,000 accounts")
                restoredByBytes.restore(opened)
            }
            try expectEqual(restoredByBytes.accounts.count, overByteLimit.count)
        }

        run.check("authenticator: the local store is sealed, kept out of backups and set aside when unreadable") {
            let folder = FileManager.default.temporaryDirectory.appendingPathComponent("authenticator-check-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: folder) }
            let store = LocalStore(url: folder.appendingPathComponent("accounts.sealed"))
            let key = Encoding.randomBytes(32)

            try expectEqual(try store.load(key: key), AuthenticatorState(), "no file yet")
            var state = AuthenticatorState()
            try state.add(try OTPAccount.manual(issuer: "Relocker", name: "owner", setupKey: "JBSWY3DPEHPK3PXP"))
            state.backupKey = BackupKey.generate().text
            try store.save(state, key: key)
            let raw = try Data(contentsOf: store.url)
            try expect(!String(decoding: raw, as: UTF8.self).contains("Relocker"), "sealed on disk")
            try expect(try store.url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true, "excluded from backups")
            try expectEqual(try store.load(key: key), state)

            do {
                _ = try store.load(key: Encoding.randomBytes(32))
                throw CheckFailure(description: "another key opened the store")
            } catch AuthenticatorError.unreadableStore {}

            // A file that's there but can't be read is never "no accounts": saving after that
            // would replace every account with whatever was added next.
            try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: store.url.path)
            do {
                let loaded = try store.load(key: key)
                throw CheckFailure(description: "an unreadable file loaded as \(loaded.accounts.count) accounts")
            } catch AuthenticatorError.storeNotRead {}
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: store.url.path)
            try expectEqual(try store.load(key: key), state, "untouched once it can be read again")

            try store.setAside()
            try expect(!store.exists, "moved aside")
            let kept = try FileManager.default.contentsOfDirectory(atPath: folder.path)
            try expect(kept.contains { $0.hasPrefix("accounts-unreadable-") }, "kept, not deleted")
        }
    }
}
