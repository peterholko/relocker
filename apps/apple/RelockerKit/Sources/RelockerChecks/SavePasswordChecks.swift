import AuthenticationServices
import Foundation
import RelockerApple
import RelockerCore
import RelockerUI

/// Saving a password iOS offers (iOS 26.2 and later): what is refused, what is written, and that the
/// owner is never told of a save that didn't happen.
enum SavePasswordChecks {
    /// What a save sheet told iOS.
    private final class Told {
        var saved = 0
        var cancelled = 0
    }

    private static let vaultOrigin = URL(string: "https://vault.example")!

    private static func offer(
        _ identifier: String, _ type: ASCredentialServiceIdentifier.IdentifierType = .URL,
        user: String = "Bank-user", password: String = "a new password", origin: URL = vaultOrigin
    ) -> PasswordOffer? {
        PasswordOffer(
            service: ASCredentialServiceIdentifier(identifier: identifier, type: type), username: user, password: password,
            configuration: RelockerConfiguration(origin: origin, client: "ios", keychainGroup: nil, appGroup: nil),
            appBundle: "dev.relocker"
        )
    }

    @available(iOS 26.2, macOS 26.2, *)
    private static func appOffer(_ id: String, named name: String, user: String = "me") -> PasswordOffer? {
        PasswordOffer(
            service: ASCredentialServiceIdentifier(identifier: id, type: .app, displayName: name), username: user, password: "a new password",
            configuration: RelockerConfiguration(origin: vaultOrigin, client: "ios", keychainGroup: nil, appGroup: nil),
            appBundle: "dev.relocker"
        )
    }

    private static func sheet(_ test: DeviceUnderTest, _ offer: PasswordOffer, _ told: Told) async -> ProviderModel {
        await ProviderModel(
            request: .savePassword(offer),
            finish: completion(told),
            device: test.device,
            lastSaved: LastSavedPassword()
        )
    }

    private static func completion(_ told: Told) -> ProviderCompletion {
        ProviderCompletion(
            password: { _, _ in }, assertion: { _ in }, registration: { _ in },
            saved: { told.saved += 1 }, cancel: { _ in told.cancelled += 1 }, configured: {}
        )
    }

    /// A linked device whose vault holds these rows.
    private static func device(_ rows: [(id: String, payload: JSONValue)] = []) async throws -> DeviceUnderTest {
        let test = try DeviceUnderTest()
        try test.link()
        for row in rows { test.service.put(try test.vault.row(row.id, row.payload)) }
        _ = try await test.firstUnlock()
        return test
    }

    /// The server's copy of an item, opened: what every other device will get.
    private static func stored(_ test: DeviceUnderTest, _ id: String) throws -> (version: Int, payload: JSONValue) {
        let row = try test.service.rows.first { $0.row.id == id }.unwrap("the item is on the server").row
        let locator = ItemLocator(keysetId: test.vault.keysetId, collection: .logins, itemId: id, rowVersion: row.rowVersion)
        return (row.rowVersion, try Items.decrypt(try row.ciphertext.unwrap("ciphertext"), locator: locator, collectionKey: test.vault.keys[.logins]!))
    }

    private static func ids(_ test: DeviceUnderTest) -> [String] { test.service.rows.map(\.row.id) }

    static func run(_ run: CheckRun) async {
        run.check("Relocker never offers to save its own master password, nor a password it can't place") {
            for own in ["https://vault.example/login", "https://VAULT.example./unlock", "http://vault.example/", "https://vault.example:8443/"] {
                try expect(offer(own) == nil, "\(own) was offered")
            }
            try expect(offer("vault.example", .domain) == nil, "the vault's bare domain was offered")
            // Another site beside the vault is just a site.
            try expect(offer("https://example/") != nil && offer("https://notvault.example/") != nil, "a neighbour was refused")
            try expect(offer("https://bank.com/", password: "") == nil, "an empty password was offered")
            for unplaced in ["", "not a site", "ftp://bank.com/", "https://user:pw@bank.com/", "javascript:alert(1)"] {
                try expect(offer(unplaced) == nil, "\"\(unplaced)\" was offered")
            }
        }

        if #available(iOS 26.2, macOS 26.2, *) {
            await run.check("an app's password is saved under the app's name, never over a login, and never Relocker's own") {
                for own in ["app://ABCDE12345.dev.relocker", "app://ABCDE12345.dev.relocker.authenticator", "app://", "ABCDE12345.dev.relocker", "ABCDE12345.dev.relocker.authenticator", "dev.relocker", "dev.relocker.mac"] {
                    try expect(appOffer(own, named: "Relocker") == nil, "\(own) was offered")
                }
                try expect(appOffer("ABCDE12345.dev.relockers", named: "Another") != nil, "another developer's app was refused")

                // An app picks its own name, so a familiar one must not reach the login that has it.
                let id = Encoding.newUUID()
                let test = try await device([(id, loginPayload("Bank"))])
                defer { test.cleanUp() }
                let posing = try appOffer("app://EVIL000000.com.evil", named: "Bank\n\u{7}", user: "Bank-user").unwrap("an app's offer")
                try expectEqual(posing.place, .app(id: "EVIL000000.com.evil", name: "Bank"))
                let opened = try await test.device.unlock()
                try expect(posing.updatable(in: opened.contents).isEmpty && posing.suggested(in: opened.contents) == nil, "offered to update a login")
                do {
                    _ = try await test.device.saveLogin(posing, username: "Bank-user", updating: id, in: opened)
                    throw CheckFailure(description: "an app changed a site's login")
                } catch is RelockerError {}
                try expectEqual(try stored(test, id).version, 1)
                let saved = try await test.device.saveLogin(posing, username: "Bank-user", in: opened)
                let login = try saved.contents.logins.first { $0.id != id }.unwrap("the new login")
                try expectEqual([login.title, login.username, login.password], ["Bank", "Bank-user", "a new password"])
                try expect(login.hosts.isEmpty, "an app's login claims a site")
                try expect(posing.isSaved(in: saved.contents), "saving it again would make a second one")
                try expectEqual(try appOffer("ABCDE12345.com.long", named: String(repeating: "a", count: 5_000)).unwrap("offer").place,
                                .app(id: "ABCDE12345.com.long", name: String(repeating: "a", count: 100)))
            }
        } else {
            run.leaveOut("saving an app's password: naming an app needs iOS 26.2 or macOS 26.2")
        }

        await run.check("iOS asking again about the password just saved is answered once, briefly, and for that one alone") {
            var time = Date(timeIntervalSince1970: 1_800_000_000)
            let last = LastSavedPassword(now: { time })
            let saved = try offer("https://shop.example.com/join").unwrap("an offer")
            try expect(!last.take(saved), "answered before any save")
            last.remember(saved)
            for other in [offer("https://example.com/join"), offer("https://shop.example.com/", user: "other"),
                          offer("https://shop.example.com/", password: "a new passwor\u{64}!")] {
                try expect(!last.take(try other.unwrap("an offer")), "another offer was called saved")
            }
            // The page moved on, as it does after signing up; the site is the same.
            try expect(last.take(try offer("https://shop.example.com/welcome").unwrap("an offer")), "the same offer was asked about again")
            try expect(!last.take(saved), "answered twice")
            for wait: TimeInterval in [300, -1] {
                last.remember(saved)
                time += wait
                try expect(!last.take(saved), "still remembered after \(wait) seconds")
            }

            // Only a save that was confirmed is remembered.
            let test = try await device()
            defer { test.cleanUp() }
            let told = Told()
            let model = await ProviderModel(request: .savePassword(saved), finish: completion(told), device: test.device, lastSaved: last)
            await model.unlock()
            test.transport.loseNextWriteAnswer()
            await model.savePassword(username: "Bank-user")
            try expect(!last.take(saved), "remembered a save that wasn't confirmed")

            let again = await ProviderModel(request: .savePassword(try offer("https://example.net/").unwrap("an offer")), finish: completion(told), device: test.device, lastSaved: last)
            await again.unlock()
            await again.savePassword(username: "Bank-user")
            try expectEqual(told.saved, 1)
            try expect(last.take(try offer("https://example.net/").unwrap("an offer")), "a confirmed save wasn't remembered")
        }

        await run.check("a new password is saved as the web app would save it, and fills on that site") {
            let test = try await device()
            defer { test.cleanUp() }
            let told = Told()
            let made = try offer("https://shop.example.com/join", user: " me@example.com\n").unwrap("an offer")
            let model = await sheet(test, made, told)
            await model.unlock()
            try expect(await model.vault != nil, "the sheet opened")
            try expectEqual(told.saved, 0, "saved before the owner agreed")
            try expect(ids(test).isEmpty, "written before the owner agreed")
            await model.savePassword(username: "me@example.com ")
            // A second tap, and one after that.
            await model.savePassword(username: "me@example.com ")
            try expectEqual(told.saved, 1)
            try expectEqual(ids(test).count, 1)
            try expectEqual(try stored(test, ids(test)[0]).payload, .object([
                ("v", 1), ("type", "login"), ("title", "shop.example.com"), ("favorite", false), ("archived", false),
                ("hosts", .array([.object([("host", "shop.example.com"), ("match", "domain")])])),
                ("username", "me@example.com"), ("password", "a new password")
            ]))
            // This device has it too, for the app and the next AutoFill, with nothing left to sync.
            let again = try await test.anotherProcess().unlock()
            try expect(HostMatching.match(host: "shop.example.com", rules: again.contents.logins[0].hosts) != nil, "it doesn't fill where it was saved")
            try expectEqual(HostMatching.match(host: "other.example.com", rules: again.contents.logins[0].hosts), nil)
            // A host many owners share is saved for itself alone.
            let shared = try offer("https://github.io/").unwrap("an offer").payload(username: "")
            try expectEqual(shared["hosts"], .array([.object([("host", "github.io"), ("match", "exact")])]))
        }

        await run.check("a changed password replaces only the password: codes, notes, sites and unknown fields stay") {
            let id = Encoding.newUUID()
            let before = loginPayload("Bank").setting("notes", "Ask for Sam").setting("favorite", true)
                .setting("fromTheFuture", .object([("kept", .array([1, "two", .null]))]))
            let test = try await device([(id, before), (Encoding.newUUID(), loginPayload("Shop", host: "shop.net"))])
            defer { test.cleanUp() }
            let told = Told()
            let model = await sheet(test, try offer("https://login.example.com/password", user: "bank-USER").unwrap("an offer"), told)
            await model.unlock()
            let contents = try await model.vault.unwrap("open").contents
            let offered = try await model.offer.unwrap("the offer")
            try expectEqual(offered.updatable(in: contents).map(\.id), [id])
            try expectEqual(offered.suggested(in: contents)?.id, id)
            await model.savePassword(username: "bank-USER", updating: id)
            try expectEqual(told.saved, 1)
            let after = try stored(test, id)
            try expectEqual(after.version, 2)
            try expectEqual(after.payload, before.setting("password", "a new password"))
            try expectEqual(ids(test).count, 2, "a second login appeared")
            try expectEqual(try await test.anotherProcess().unlock().contents.logins.first { $0.id == id }?.password, "a new password")
        }

        await run.check("only a login for that site and username can be updated, and none is guessed among several") {
            func login(_ title: String, user: String, host: String = "example.com", archived: Bool = false) -> (id: String, payload: JSONValue) {
                (Encoding.newUUID(), loginPayload(title, host: host).setting("username", .string(user)).setting("archived", .bool(archived)))
            }
            let rows = [login("Mine", user: "me"), login("Work", user: "work"), login("Bare", user: ""),
                        login("Old", user: "me", archived: true), login("Elsewhere", user: "me", host: "example.org")]
            let test = try await device(rows)
            defer { test.cleanUp() }
            let opened = try await test.device.unlock()
            /// The titles offered, then the one suggested.
            func titles(_ user: String, _ site: String = "https://example.com/") throws -> [String] {
                let made = try offer(site, user: user).unwrap("an offer")
                return made.updatable(in: opened.contents).map(\.title) + ["-> \(made.suggested(in: opened.contents)?.title ?? "none")"]
            }
            try expectEqual(try titles("ME"), ["Bare", "Mine", "-> Mine"])
            // A password alone could belong to any of them: the owner chooses.
            try expectEqual(try titles(""), ["Bare", "Mine", "Work", "-> none"])
            // One without a username is the only one it could be.
            try expectEqual(try titles("new"), ["Bare", "-> Bare"])
            try expectEqual(try titles("me", "https://example.org/"), ["Elsewhere", "-> Elsewhere"])
            try expectEqual(try titles("me", "https://evil-example.com/"), ["-> none"], "a lookalike site")

            // Asked for one it can't be, the device refuses, whatever the sheet says.
            for wrong in [rows[1], rows[3], rows[4]] {
                do {
                    _ = try await test.device.saveLogin(try offer("https://example.com/", user: "me").unwrap("an offer"), username: "me", updating: wrong.id, in: opened)
                    throw CheckFailure(description: "\(wrong.payload["title"]?.stringValue ?? "") was updated")
                } catch is RelockerError {}
                try expectEqual(try stored(test, wrong.id).version, 1)
            }
            // The username typed now fills the gap in one that had none, and changes no other.
            _ = try await test.device.saveLogin(try offer("https://example.com/", user: "new").unwrap("an offer"), username: "new", updating: rows[2].id, in: opened)
            try expectEqual(try stored(test, rows[2].id).payload["username"], "new")
        }

        await run.check("a password the vault already has ends the request without a question or a write") {
            let id = Encoding.newUUID()
            let test = try await device([(id, loginPayload("Bank"))])
            defer { test.cleanUp() }
            for user in ["Bank-user", "BANK-USER ", ""] {
                let told = Told()
                await sheet(test, try offer("https://example.com/", user: user, password: "Bank-password").unwrap("an offer"), told).unlock()
                try expectEqual(told.saved, 1, "\"\(user)\"")
            }
            // The same letters spelled another way are another password to a site.
            let accented = Encoding.newUUID()
            test.service.put(try test.vault.row(accented, loginPayload("Café", host: "cafe.com").setting("password", "caf\u{E9}")))
            let told = Told()
            await sheet(test, try offer("https://cafe.com/", user: "Café-user", password: "cafe\u{301}").unwrap("an offer"), told).unlock()
            try expectEqual(told.saved, 0, "a different password was taken for the saved one")
            try expectEqual(try stored(test, id).version, 1)
            try expectEqual(ids(test).count, 2)
        }

        await run.check("a save whose answer is lost isn't called saved, and trying again never saves it twice") {
            // A new login, then an update.
            for updates in [false, true] {
                let id = Encoding.newUUID()
                let test = try await device(updates ? [(id, loginPayload("Bank"))] : [])
                defer { test.cleanUp() }
                let told = Told()
                let model = await sheet(test, try offer("https://example.com/").unwrap("an offer"), told)
                await model.unlock()
                test.transport.loseNextWriteAnswer()
                await model.savePassword(username: "Bank-user", updating: updates ? id : nil)
                try expectEqual(told.saved, 0, "called saved without an answer")
                try expect(await model.error?.contains("couldn't be saved") == true, "the owner isn't told")
                await model.savePassword(username: "Bank-user", updating: updates ? id : nil)
                try expectEqual(told.saved, 1)
                try expectEqual(ids(test).count, 1, "saved twice")
                try expectEqual(try stored(test, ids(test)[0]).version, updates ? 2 : 1)
            }
        }

        await run.check("a login changed elsewhere meanwhile is never overwritten by an older copy of it") {
            let id = Encoding.newUUID()
            let test = try await device([(id, loginPayload("Bank"))])
            defer { test.cleanUp() }
            let told = Told()
            let model = await sheet(test, try offer("https://example.com/").unwrap("an offer"), told)
            await model.unlock()
            let elsewhere = loginPayload("Bank").setting("notes", "Added on the web")
            test.service.put(try test.vault.row(id, elsewhere, version: 2))
            await model.savePassword(username: "Bank-user", updating: id)
            try expectEqual(told.saved, 0)
            let refusal = await model.error ?? "no error"
            try expect(refusal.contains("changed somewhere else"), refusal)
            try expectEqual(try stored(test, id).payload, elsewhere)
            // Trying again reads the newer copy first, so both changes stand.
            await model.savePassword(username: "Bank-user", updating: id)
            try expectEqual(told.saved, 1)
            try expectEqual(try stored(test, id).version, 3)
            try expectEqual(try stored(test, id).payload, elsewhere.setting("password", "a new password"))
        }

        await run.check("offline, nothing is saved or kept for later, and the saved-copy offer can't get round it") {
            let test = try await device([(Encoding.newUUID(), loginPayload("Bank"))])
            defer { test.cleanUp() }
            let told = Told()
            let model = await sheet(test, try offer("https://example.com/", user: "someone").unwrap("an offer"), told)
            test.transport.offline = true
            await model.unlock()
            try expect(await model.offlinePending, "the outage wasn't noticed")
            await model.useOfflineCopy()
            try expect(await model.offlinePending, "the saved copy was accepted for a save")
            await model.savePassword(username: "someone")
            try expectEqual(told.saved, 0)
            test.transport.offline = false
            await model.retryRefresh()
            try expect(await !model.offlinePending, "still offline")
            try expectEqual(told.saved, 0, "saved on reconnecting without being asked")
            // The outage comes back at the tap, then again at the next.
            test.transport.offline = true
            await model.savePassword(username: "someone")
            await model.savePassword(username: "someone")
            try expect(await model.error?.contains("couldn't be saved") == true, "the owner isn't told")
            try expectEqual(told.saved, 0)
            try expectEqual(ids(test).count, 1)
            test.transport.offline = false
            await model.savePassword(username: "someone")
            try expectEqual(told.saved, 1)
            try expectEqual(ids(test).count, 2)
        }

        await run.check("a device removed on the web saves nothing and wipes itself") {
            let test = try await device([(Encoding.newUUID(), loginPayload("Bank"))])
            defer { test.cleanUp() }
            let told = Told()
            let model = await sheet(test, try offer("https://example.com/", user: "someone").unwrap("an offer"), told)
            await model.unlock()
            test.transport.revoked = true
            await model.savePassword(username: "someone")
            try expectEqual(told.saved, 0)
            try test.expectWiped("after the refused save")
            test.transport.revoked = false
            try expectEqual(ids(test).count, 1)
        }

        await run.check("an update answered with another version is refused") {
            let id = Encoding.newUUID()
            let test = try await device([(id, loginPayload("Bank"))])
            defer { test.cleanUp() }
            test.service.updatedVersionError = 5
            do {
                _ = try await test.device.saveLogin(try offer("https://example.com/").unwrap("an offer"), username: "Bank-user", updating: id, in: try await test.device.unlock())
                throw CheckFailure(description: "a version it wasn't sealed for was accepted")
            } catch let failure as VaultEngine.Failure {
                try expectEqual(failure, .unexpectedVersion)
            }
        }

        #if os(macOS)
        await run.check("the sheet names the site and what it will change, and keeps the password hidden until asked") {
            guard await ScreenRenderer.drawsSwiftUI() else { throw CheckFailure(description: "SwiftUI drew nothing off screen") }
            func text(_ site: String, type: ASCredentialServiceIdentifier.IdentifierType = .URL, user: String = "Bank-user", rows: [(id: String, payload: JSONValue)], shown: Bool = false, offline: Bool = false) async throws -> String {
                let test = try await device(rows)
                defer { test.cleanUp() }
                let model = await sheet(test, try offer(site, type, user: user).unwrap("an offer"), Told())
                test.transport.offline = offline
                await model.unlock()
                return try await MainActor.run {
                    ScreenRenderer.drawnText(try ScreenGallery.savePassword(model, showsPassword: shown).unwrap("the sheet"))
                }
            }
            let bank = [(id: Encoding.newUUID(), payload: loginPayload("Bank"))]
            let update = try await text("https://example.com/", rows: bank)
            for words in ["example.com", "Update Bank (Bank-user)", "A new login", "Update Password", "doesn't keep the old one"] {
                try expect(update.contains(words), "\"\(words)\" missing from: \(update)")
            }
            try expect(!update.contains("a new password"), "the password was shown unasked")
            try expect(!update.contains("standard HTTPS"), "a normal page was warned about")
            try expect(try await text("https://example.com/", rows: bank, shown: true).contains("a new password"), "Show doesn't show it")
            let new = try await text("http://example.com/", rows: [])
            for words in ["Save Login", "standard HTTPS"] {
                try expect(new.contains(words), "\"\(words)\" missing from: \(new)")
            }
            // In an app nothing is known of a page, so nothing is said of one.
            let native = try await text("bank.example", type: .domain, rows: [])
            try expect(native.contains("in an app that goes with this website") && !native.contains("standard HTTPS"), native)
            try expect(!new.contains("Update"), "an update was offered with nothing to update: \(new)")
            let offline = try await text("https://example.com/", rows: bank, offline: true)
            try expect(offline.contains("can't be saved yet") && offline.contains("Try again"), "offline isn't explained: \(offline)")
            try expect(!offline.contains("Update") && !offline.contains("Save Login"), "a save was offered offline: \(offline)")
        }
        #endif
    }
}
