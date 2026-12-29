import AuthenticationServices
import Foundation
import RelockerApple
import RelockerCore
import RelockerUI
#if os(macOS)
import AppKit
#endif

/// The shared app model and the AutoFill choices, on the Mac, against a device wired to fakes.
enum AppChecks {
    static func run(_ run: CheckRun) async {
        // Finding 1: the locked app asked the server nothing, so a revoked device could still be unlocked.
        await run.check("the locked app asks whether it's still linked, and a revoked device wipes itself") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            _ = try await test.firstUnlock()
            let model = await AppModel(device: test.device)
            try expectEqual(await model.screen, .locked)

            await model.checkIn()
            try expectEqual(await model.screen, .locked, "still linked: stays locked")

            test.transport.revoked = true
            await model.checkIn()
            try expectEqual(await model.screen, .notLinked)
            try expect(await model.notice?.contains("removed") == true, "the owner is told")
            try test.expectWiped("after coming back to the app")
        }

        await run.check("the app won't open a revoked device, even when Unlock is the first thing it does") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            _ = try await test.firstUnlock()
            let model = await AppModel(device: test.device)
            test.transport.revoked = true
            await model.unlock()
            try expect(await model.vault == nil, "a revoked device opened")
            try expectEqual(await model.screen, .notLinked)
            try test.expectWiped("after Unlock")
        }

        // The locked screen's Unlock button used to flash between the privacy cover and Face ID.
        await run.check("opening the app marks the unlock prompt before the cover lifts, and clears the mark however it ends") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            _ = try await test.firstUnlock()
            let model = await AppModel(device: test.device)
            /// Comes to the front, and says what the very next frame would be drawn from.
            func comeBack() async -> (marked: Bool, opening: Task<Void, Never>) {
                await MainActor.run {
                    let opening = model.cameToFront()
                    return (model.unlocking, opening)
                }
            }

            let launch = await comeBack()
            try expect(launch.marked, "the first frame after the cover would show the Unlock button")
            await launch.opening.value
            try expectEqual(await model.screen, .unlocked)
            try expect(await !model.unlocking, "still marked once open")

            // Lock: coming back raises nothing by itself.
            await model.lock()
            let pressed = await comeBack()
            try expect(!pressed.marked, "Lock was followed by a prompt")
            await pressed.opening.value
            try expectEqual(await model.screen, .locked, "Lock was undone")

            // Cancelled: the button and the reason are there, and it isn't asked again unasked.
            test.keychain.promptCancelled = true
            await model.lock(offerUnlockOnReturn: true)
            let cancelled = await comeBack()
            try expect(cancelled.marked, "not marked on coming back")
            await cancelled.opening.value
            try expectEqual(await model.screen, .locked)
            try expect(await !model.unlocking, "no Unlock button after cancelling")
            try expect(await model.error?.contains("cancelled") == true, "nothing said why")
            let again = await comeBack()
            try expect(!again.marked, "asked again after cancelling")
            await again.opening.value

            // Locked in the background while the prompt is still being answered: it stays locked, and
            // the mark doesn't outlive the unlock it was for.
            test.keychain.promptCancelled = false
            await model.lock(offerUnlockOnReturn: true)
            test.transport.delay = .milliseconds(200)
            let overtaken = await comeBack()
            await model.lock(offerUnlockOnReturn: true)
            await overtaken.opening.value
            try expectEqual(await model.screen, .locked, "a lock was undone")
            try expect(await !model.unlocking, "stuck without an Unlock button")
            let next = await comeBack()
            try expect(next.marked, "the next time isn't offered")
            await next.opening.value
            try expectEqual(await model.screen, .unlocked)
        }

        // Finding 2, at the app: a first unlock still waiting on the server when the owner forgets.
        await run.check("Forget in the app wins over a first unlock that's still under way") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let model = await AppModel(device: test.device)
            try expectEqual(await model.screen, .firstUnlock)
            test.transport.hold()
            let secretKey = try PrintableKeyFormat.secretKey.format(test.vault.secretKey)
            let unlock = Task { await model.firstUnlock(masterPassword: test.vault.password, typedSecretKey: secretKey) }
            try await test.transport.untilHeld()
            await model.forget()
            test.transport.release()
            await unlock.value
            try expectEqual(await model.screen, .notLinked)
            try expect(await model.vault == nil, "the vault opened after Forget")
            let shown = await model.error
            try expect(shown == nil, "an error was shown for work dropped on purpose: \(shown ?? "")")
            try test.expectWiped("after Forget")
        }

        // Finding 6: the scanned Secret Key's time limit was checked only on lock and on return.
        await run.check("a scanned Secret Key is cleared when its time is up, with the app left open") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            let model = await AppModel(device: test.device)
            let secretKey = try PrintableKeyFormat.secretKey.format(test.vault.secretKey)
            await MainActor.run {
                model.scannedSecretKeyLifetime = 0.2
                model.scannedSecretKey = secretKey
            }
            try expect(await model.scannedSecretKey != nil, "kept while its time lasts")
            try await Task.sleep(for: .milliseconds(600))
            try expect(await model.scannedSecretKey == nil, "still held after its time was up")
            // And used after its time, it's refused with a reason rather than taken.
            await MainActor.run { model.scannedSecretKey = secretKey }
            try await Task.sleep(for: .milliseconds(300))
            await model.firstUnlock(masterPassword: test.vault.password, typedSecretKey: "")
            try expect(await model.vault == nil, "opened with an expired key")
            try expect(test.keychain.keys == nil, "keys stored with an expired key")
        }

        // A direct password identity omits the requesting page; stale identities from older
        // builds must never authorize a password. Passkeys are still checked against the vault.
        await run.check("direct password identities are refused while passkeys stay bound to the vault") {
            let vault = FakeVault()
            let keys = VaultKeys(keysetId: vault.keysetId, keys: [.logins: vault.keys[.logins]!, .passkeys: vault.keys[.passkeys]!])
            let service = FakeService(keyset: try vault.keysetResponse())
            let made = try Passkeys.create(algorithm: .es384, rpId: "example.com", userName: "owner@example.com", userDisplayName: "Owner", userHandle: [1, 2, 3])
            let ids = (live: Encoding.newUUID(), exact: Encoding.newUUID(), archived: Encoding.newUUID(), passkey: Encoding.newUUID(), oldPasskey: Encoding.newUUID())
            let rows = [
                try vault.row(ids.live, loginPayload("Live", host: "example.com", match: "domain")),
                try vault.row(ids.exact, loginPayload("Narrowed", host: "example.com", match: "exact")),
                try vault.row(ids.archived, loginPayload("Archived", host: "example.com", match: "domain").setting("archived", true)),
                try vault.row(ids.passkey, made.payload, collection: .passkeys),
                try vault.row(ids.oldPasskey, made.payload.setting("archived", true), collection: .passkeys)
            ]
            rows.forEach(service.put)
            let state = try await VaultEngine.sync(service: service, state: VaultState(keys: keys), keys: keys)
            let contents = VaultEngine.contents(state: state, keys: keys)
            try expectEqual(contents.unreadable, [])

            func login(_ id: String, _ site: String, _ type: ASCredentialServiceIdentifier.IdentifierType = .domain) -> String? {
                let identity = ASPasswordCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: site, type: type), user: "u", recordIdentifier: id
                )
                return AutoFillChoice.login(for: identity, in: contents)?.title
            }
            try expectEqual(login(ids.live, "example.com"), nil, "a valid old password identity")
            try expectEqual(login(ids.live, "Example.COM."), nil, "a normalized old password identity")
            try expectEqual(login(ids.live, "other.example"), nil, "another site")
            try expectEqual(login(ids.live, "https://example.com/", .URL), nil, "an old URL identity")
            try expectEqual(login(ids.exact, "example.com"), nil, "a rule narrowed to exact since the list was written")
            try expectEqual(login(ids.archived, "example.com"), nil, "archived since the list was written")

            func passkey(_ id: String?, rpId: String, credentialId: Bytes) -> String? {
                let identity = ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: rpId, userName: "owner@example.com", credentialID: Data(credentialId), userHandle: Data([1, 2, 3]), recordIdentifier: id
                )
                return AutoFillChoice.passkey(for: identity, in: contents)?.id
            }
            try expectEqual(passkey(ids.passkey, rpId: "example.com", credentialId: made.credentialId), ids.passkey)
            try expectEqual(passkey(ids.passkey, rpId: "evil.example", credentialId: made.credentialId), nil, "another relying party")
            try expectEqual(passkey(ids.passkey, rpId: "example.com", credentialId: Encoding.randomBytes(16)), nil, "another credential")
            try expectEqual(passkey(ids.oldPasskey, rpId: "example.com", credentialId: made.credentialId), nil, "an archived passkey")
        }

        // The Mac's first-run checklist keeps its dismissal beside the notice. Forgetting the device
        // clears it, so linking again starts with the checklist.
        await run.check("the first-run checklist stays dismissed across launches, and comes back after Forget") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            _ = try await test.firstUnlock()
            let first = await AppModel(device: test.device, screenLocks: NotificationCenter())
            try expect(await first.showsChecklist, "a newly linked device shows it")
            await first.dismissChecklist()
            try expect(await !first.showsChecklist, "dismissed")
            let later = await AppModel(device: test.device, screenLocks: NotificationCenter())
            try expect(await !later.showsChecklist, "still dismissed at the next launch")
            await later.forget()
            try expect(await later.showsChecklist, "back after Forget")
        }

        #if os(macOS)
        // The Mac app's screen-lock observer was on the window's view: with every window closed, an
        // unlocked vault stayed open across a screen lock. A private center stands in for the
        // distributed one, so the check posts nothing to other apps.
        await run.check("the Mac app locks when the screen locks, with no window open, and a sync under way doesn't reopen it") {
            let test = try DeviceUnderTest()
            defer { test.cleanUp() }
            try test.link()
            _ = try await test.firstUnlock()
            let screenLocks = NotificationCenter()
            let model = await AppModel(device: test.device, screenLocks: screenLocks)
            await model.unlock()
            try expect(await model.vault != nil, "unlocked")

            test.transport.hold()
            let sync = Task { await model.sync() }
            try await test.transport.untilHeld()
            screenLocks.post(name: AppModel.screenLocked, object: nil)
            for _ in 0..<100 where await model.vault != nil {
                try await Task.sleep(for: .milliseconds(10))
            }
            try expect(await model.vault == nil, "still unlocked after the screen locked")
            test.transport.release()
            await sync.value
            try expect(await model.vault == nil, "the sync that was under way reopened the vault")
            try expectEqual(await model.screen, .locked)
        }

        // Without SwiftUI's own content, a screen check could pass on AppKit's parts alone.
        let noScreens = "SwiftUI drew nothing off screen in this process, so its screens can't be checked"
        let swiftUIDraws = await ScreenRenderer.drawsSwiftUI()
        let headlessGitHubActions = ProcessInfo.processInfo.environment["GITHUB_ACTIONS"] == "true" && !swiftUIDraws

        // `relocker-checks render-ui` is how the screens are looked at, so each must draw. Off screen,
        // from a sample vault on the in-memory device: no window, no Keychain, no clipboard.
        if headlessGitHubActions {
            // Hosted runners can construct these views without drawing SwiftUI into an invisible
            // window. Keep the fixture and gallery coverage, and name the missing visual check.
            await run.check("every gallery state exists for a sample vault") {
                let (model, test) = try await ScreenRenderer.sampleModel(empty: false)
                defer { test.cleanUp() }
                let counts = await (model.contents.logins.count, model.contents.passkeys.count)
                try expect(counts == (8, 3), "the sample vault opened whole: \(counts)")
                try await MainActor.run {
                    defer { ScreenGallery.prepare("", model: model) }
                    for name in ScreenGallery.names {
                        ScreenGallery.prepare(name, model: model)
                        try expect(ScreenGallery.view(name, model: model) != nil, "ScreenGallery has no state named \(name)")
                    }
                }
            }
            run.leaveOut("every screen in the gallery draws, from a sample vault: \(noScreens)")
        } else {
            await run.check("every screen in the gallery draws, from a sample vault") {
                try expect(swiftUIDraws, noScreens)
                let (model, test) = try await ScreenRenderer.sampleModel(empty: false)
                defer { test.cleanUp() }
                let counts = await (model.contents.logins.count, model.contents.passkeys.count)
                try expect(counts == (8, 3), "the sample vault opened whole: \(counts)")
                for name in ScreenGallery.names {
                    try expect(try await ScreenRenderer.drawsSomething(name, model: model), "\(name) drew nothing")
                }
                let (locked, lockedTest) = try await ScreenRenderer.lockedModel()
                defer { lockedTest.cleanUp() }
                try expect(await locked.screen == .locked, "the locked sample is locked")
                try expect(try await ScreenRenderer.drawsSomething("settings-general", model: locked), "Settings while locked drew nothing")
            }
        }

        // Locked, the model holds nothing decrypted, so no screen has anything of the vault to show.
        await run.check("a locked app holds nothing from the vault for a screen to show") {
            let (locked, test) = try await ScreenRenderer.lockedModel()
            defer { test.cleanUp() }
            try expect(await locked.screen == .locked, "locked")
            try expect(await locked.vault == nil, "the unlocked vault was kept")
            let counts = await (locked.contents.logins.count, locked.contents.passkeys.count)
            try expect(counts == (0, 0), "decrypted items were kept: \(counts)")
        }

        // And none shows any. Each screen is drawn into a PDF and its words read back, after checking
        // that this sees an open vault's words.
        if headlessGitHubActions {
            run.leaveOut("a locked app draws nothing from the vault, in its window or in Settings: \(noScreens)")
        } else {
            await run.check("a locked app draws nothing from the vault, in its window or in Settings") {
                try expect(swiftUIDraws, noScreens)
                let (open, openTest) = try await ScreenRenderer.sampleModel(empty: false)
                defer { openTest.cleanUp() }
                let (locked, lockedTest) = try await ScreenRenderer.lockedModel()
                defer { lockedTest.cleanUp() }
                let held: [String] = await MainActor.run {
                    open.contents.logins.flatMap { [$0.title, $0.username] + $0.hosts.map(\.host) }
                        + open.contents.passkeys.flatMap { [$0.title, $0.rpId, $0.userName, $0.userDisplayName] }
                }.filter { $0.count >= 4 }
                try expect(held.count > 20, "the sample vault's words: \(held)")

                let shown = try await screenText("vault-login", open)
                try expect(shown.contains("GitHub") && shown.contains("alex-example"), "an open vault's words weren't read: \(shown.prefix(300))")
                let settings = try await screenText("settings-account", open)
                let server = await open.origin
                try expect(settings.contains(server), "Settings' words weren't read: \(settings.prefix(300))")

                try expect(await locked.screen == .locked, "the locked sample is locked")
                // RootView shows the locked screen; the vault window and Settings are drawn too, in case
                // either is ever shown while locked.
                for state in ["locked", "vault", "settings-general", "settings-account", "settings-about"] {
                    let words = try await screenText(state, locked)
                    let leaks = held.filter(words.contains)
                    try expect(leaks.isEmpty, "\(state), locked, shows \(leaks)")
                }
            }
        }

        // A shortcut used twice, or one macOS or a standard menu already has, would silently run
        // something else. Search takes ⌘F on purpose: it replaces the Find menu.
        run.check("the Mac's shortcuts are all different, and none is one macOS or a standard menu already uses") {
            let symbols = MacShortcut.all.map(\.symbols)
            try expectEqual(Set(symbols).count, symbols.count, "a shortcut used twice: \(symbols)")
            let taken: Set<String> = [
                // Edit, the app menu, File and Window
                "⌘C", "⌘V", "⌘X", "⌘A", "⌘Z", "⇧⌘Z", "⌥⇧⌘V", "⌘Q", "⌘H", "⌥⌘H", "⌘W", "⌥⌘W", "⌘M", "⌥⌘M",
                "⌘N", "⌘,", "⌘`", "⌘P", "⌘S", "⌘T", "⇧⌘\\", "⇧⌘/",
                // Find and Spelling, which other apps' text fields have. (⌥⌘C, Copy Style, is a
                // Format menu's, and this app has none.)
                "⌘E", "⌘G", "⇧⌘G", "⌘J", "⌥⌘F", "⌘;", "⇧⌘;",
                // View, and macOS itself
                "⌃⌘S", "⌃⌘F", "⌃⌘Q", "⌃⌘D", "⌃⌘ ", "⌘ ", "⌥⌘ ", "⇧⌘3", "⇧⌘4", "⇧⌘5", "⌥⌘D", "⌥⌘⎋"
            ]
            let clashes = symbols.filter(taken.contains)
            try expect(clashes.isEmpty, "already taken: \(clashes)")
            try expectEqual(MacShortcut.copyPassword.symbols, "⇧⌘C", "how the menus write a shortcut")
        }

        // Finding 7: a copied password could outlive a lock or quit. A private pasteboard stands in
        // for the real one, which the checks never touch.
        run.check("a copied secret is cleared later only if the clipboard still holds it") {
            let board = NSPasteboard(name: NSPasteboard.Name("dev.relocker.checks.\(UUID().uuidString)"))
            defer { board.releaseGlobally() }
            Clipboard.copy("hunter2", to: board)
            try expectEqual(board.string(forType: .string), "hunter2")
            Clipboard.clearIfOurs(board)
            try expectEqual(board.string(forType: .string), nil, "ours: cleared")
            Clipboard.copy("hunter2", to: board)
            board.clearContents()
            board.setString("something the owner copied since", forType: .string)
            Clipboard.clearIfOurs(board)
            try expectEqual(board.string(forType: .string), "something the owner copied since", "not ours: left alone")
        }
        #endif
    }

    #if os(macOS)
    /// The words a gallery state draws.
    @MainActor
    private static func screenText(_ state: String, _ model: AppModel) throws -> String {
        ScreenGallery.prepare(state, model: model)
        defer { ScreenGallery.prepare("", model: model) }
        guard let view = ScreenGallery.view(state, model: model) else {
            throw CheckFailure(description: "ScreenGallery has no state named \(state)")
        }
        return ScreenRenderer.drawnText(view)
    }
    #endif
}
