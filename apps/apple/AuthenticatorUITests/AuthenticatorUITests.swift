import AuthenticatorCore
import RelockerCore
import XCTest

/// Walks the Authenticator the way a person would: add an account by its setup key, check its
/// code, copy it, rename it, sort it into groups, make and confirm a backup key, export a backup,
/// delete the account, restore it, replace the key, and lock. Run it with scripts/authenticator-ui-test.sh, which approves the Face ID
/// prompts from the host (a test can't) and starts from a fresh install.
final class AuthenticatorUITests: XCTestCase {
    private let app = XCUIApplication()
    private let setupKey = "JBSWY3DPEHPK3PXP"
    override func setUp() {
        continueAfterFailure = false
    }

    func testAccountsBackupAndRestore() throws {
        app.launch()
        XCTAssertTrue(app.navigationBars["Authenticator"].waitForExistence(timeout: 90), "Face ID unlocks the app")

        // Add by typing the setup key, spaced and lowercase as people type it.
        tapWhenReady(app.buttons["Add Account"].firstMatch)
        tapWhenReady(app.buttons["Type a setup key"])
        type("Relocker TEST", into: app.textFields["Service, such as GitHub"])
        type("owner", into: app.textFields["Account, such as your email"])
        type("jbsw y3dp ehpk 3pxp", into: app.textFields["Setup key"])
        tapWhenReady(app.buttons["Save Account"])

        // Saved before its code shows. Leaving the app with the sheet open (to type the code
        // somewhere else) locks it and closes the sheet; the account must still be there.
        XCTAssertTrue(app.navigationBars["Account Added"].waitForExistence(timeout: 5), "saved, then shown")
        XCTAssertFalse(app.buttons["Cancel"].exists, "nothing to cancel once saved")

        // This sheet shows the new account's code. In the app switcher (in front, but not active)
        // the cover must be up over it: a cover on the root view alone sits behind sheets.
        openAppSwitcher()
        let shield = app.descendants(matching: .any)["privacyShield"]
        XCTAssertTrue(shield.waitForExistence(timeout: 5), "the cover is up over the sheet")
        XCTAssertEqual(app.state, .runningForeground, "still in the app switcher, not sent to the background")
        keepScreenshot("app-switcher-over-sheet")
        // Out of the switcher and back into the app: the cover lifts again.
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(eventually { !shield.exists }, "the cover lifts once the app is in front again")

        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.navigationBars["Authenticator"].waitForExistence(timeout: 90), "Face ID unlocks it again")
        let row = element(labelled: "Relocker TEST owner")
        XCTAssertTrue(row.waitForExistence(timeout: 5), "the account is listed")
        try expectCurrentCode(on: row)

        row.tap()
        XCTAssertTrue(element(labelPrefix: "Copied").waitForExistence(timeout: 3), "tapping copies the code")

        // Rename.
        row.swipeLeft()
        tapWhenReady(app.buttons["Edit"])
        let account = app.textFields["Account, such as your email"]
        account.tap()
        account.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 10) + "renamed")
        tapWhenReady(app.buttons["Save"])
        let renamed = element(labelled: "Relocker TEST renamed")
        XCTAssertTrue(renamed.waitForExistence(timeout: 5), "the new name shows")

        // Personal and Work are there from the start, and empty. Fill Work from its empty list.
        let switcher = app.segmentedControls.firstMatch
        tapWhenReady(switcher.buttons["Work"])
        XCTAssertTrue(element(labelled: "No accounts in Work yet").waitForExistence(timeout: 5), "Work is empty")
        XCTAssertFalse(renamed.exists, "an account in no group isn't in Work")
        keepScreenshot("work-empty")
        tapWhenReady(app.buttons["Choose Accounts"])
        tapWhenReady(app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Relocker TEST'")).firstMatch)
        keepScreenshot("work-choose")
        tapWhenReady(app.navigationBars["Work"].buttons["Save"])
        XCTAssertTrue(renamed.waitForExistence(timeout: 5), "ticked, so it's in Work")
        keepScreenshot("work-filled")
        tapWhenReady(switcher.buttons["Personal"])
        XCTAssertTrue(element(labelled: "No accounts in Personal yet").waitForExistence(timeout: 5), "and not in Personal")

        // A group of its own, which the account moves to from its edit screen.
        addGroup("Clients")
        tapWhenReady(switcher.buttons["All"])
        XCTAssertTrue(renamed.waitForExistence(timeout: 5), "All shows it whatever its group")
        XCTAssertTrue(text(of: renamed).contains("in Work"), "and says which: \(text(of: renamed))")
        keepScreenshot("all")
        renamed.swipeLeft()
        tapWhenReady(app.buttons["Edit"])
        tapWhenReady(app.descendants(matching: .any)["groupPicker"].firstMatch)
        tapInFront("Clients")
        tapWhenReady(app.navigationBars["Edit Account"].buttons["Save"])
        tapWhenReady(switcher.buttons["Clients"])
        XCTAssertTrue(renamed.waitForExistence(timeout: 5), "moved to Clients")

        // Locking doesn't lose the place, and deleting the group doesn't lose the account.
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(renamed.waitForExistence(timeout: 90), "unlocked again")
        XCTAssertTrue(switcher.buttons["Clients"].isSelected, "still showing Clients")
        tapWhenReady(app.buttons["Groups"])
        tapInFront("Clients")
        XCTAssertTrue(app.navigationBars["Clients"].waitForExistence(timeout: 5), "the group opens")
        tapWhenReady(app.buttons["Delete Group"].firstMatch)
        XCTAssertTrue(element(labelled: "Delete the group Clients?").waitForExistence(timeout: 5), "deleting asks first")
        let deleteGroup = app.buttons.matching(identifier: "Delete Group")
        deleteGroup.element(boundBy: deleteGroup.count - 1).tap()
        XCTAssertTrue(app.navigationBars["Groups"].waitForExistence(timeout: 5), "deleted")
        tapWhenReady(app.navigationBars["Groups"].buttons["Done"])
        XCTAssertTrue(renamed.waitForExistence(timeout: 5), "the account is still here, under All")
        XCTAssertFalse(text(of: renamed).contains(", in "), "in no group: \(text(of: renamed))")

        // Into Work again, for the backup to bring back.
        tapWhenReady(switcher.buttons["Work"])
        tapWhenReady(app.buttons["Choose Accounts"])
        tapWhenReady(app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Relocker TEST'")).firstMatch)
        tapWhenReady(app.navigationBars["Work"].buttons["Save"])
        XCTAssertTrue(renamed.waitForExistence(timeout: 5), "back in Work")

        // A backup key, shown once and typed back.
        tapWhenReady(app.buttons["Backups"])
        let lastBackup = app.descendants(matching: .any)["lastBackup"]
        XCTAssertTrue(lastBackup.waitForExistence(timeout: 5))
        XCTAssertTrue(text(of: lastBackup).contains("Never"), "no backup yet: \(text(of: lastBackup))")
        tapWhenReady(app.buttons["Create Backup Key"])
        let shown = element(labelPrefix: "RLAB-")
        XCTAssertTrue(shown.waitForExistence(timeout: 5), "the key is shown")
        let keyText = shown.label.components(separatedBy: .whitespacesAndNewlines).joined()
        XCTAssertNoThrow(try BackupKey(text: keyText), "the shown key is a valid backup key")
        let field = app.textFields["backupKeyField"]
        type(String(keyText.dropLast()) + (keyText.hasSuffix("A") ? "B" : "A"), into: field)
        tapWhenReady(app.buttons["Confirm"])
        // One wrong character fails the key's checksum before it's even compared.
        XCTAssertTrue(element(labelPrefix: "That isn't a valid backup key").waitForExistence(timeout: 3), "a mistyped key is refused")
        field.tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 80))
        field.typeText(keyText.lowercased())
        tapWhenReady(app.buttons["Confirm"])
        XCTAssertTrue(app.buttons["Show Backup Key"].waitForExistence(timeout: 5), "the key is confirmed")

        // Export through the system's file picker, which waits for Face ID.
        let save = app.buttons.matching(NSPredicate(format: "label IN {'Save', 'Move'}")).firstMatch
        try withoutFaceID {
            tapWhenReady(app.buttons["Export Encrypted Backup"])
            XCTAssertFalse(save.waitForExistence(timeout: 4), "an export asks for Face ID")
        }
        XCTAssertTrue(save.waitForExistence(timeout: 15), "the file picker opens")
        save.tap()
        XCTAssertTrue(eventually { !self.text(of: lastBackup).contains("Never") }, "the backup is recorded")
        tapWhenReady(app.buttons["Done"].firstMatch)

        // Delete, then restore from the file.
        renamed.swipeLeft()
        tapWhenReady(app.buttons["Delete"].firstMatch)
        XCTAssertTrue(element(labelled: "Delete Relocker TEST?").waitForExistence(timeout: 5), "deleting asks first")
        let deletes = app.buttons.matching(identifier: "Delete")
        deletes.element(boundBy: deletes.count - 1).tap()
        XCTAssertTrue(app.buttons["Add Account"].firstMatch.waitForExistence(timeout: 5), "the list is empty")

        tapWhenReady(app.buttons["Backups"])
        tapWhenReady(app.buttons["Restore from a Backup"])
        let file = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Relocker OTP 2'")).firstMatch
        XCTAssertTrue(file.waitForExistence(timeout: 15), "the backup is in the picker")
        file.tap()
        let restore = app.buttons["Restore 1 Account"]
        XCTAssertTrue(restore.waitForExistence(timeout: 10), "the app's own key opens its backup")
        restore.tap()
        XCTAssertTrue(element(labelPrefix: "Restored 1 account").waitForExistence(timeout: 5))
        tapWhenReady(app.buttons["Done"].firstMatch)
        tapWhenReady(app.buttons["Done"].firstMatch)
        let restored = element(labelled: "Relocker TEST renamed")
        XCTAssertTrue(switcher.buttons["Work"].waitForExistence(timeout: 5) && switcher.buttons["Work"].isSelected, "Work is showing")
        XCTAssertTrue(restored.waitForExistence(timeout: 5), "the account is back, in its group")
        try expectCurrentCode(on: restored)

        // Replacing the key waits for Face ID too, and then shows a new one.
        tapWhenReady(app.buttons["Backups"])
        try withoutFaceID {
            tapWhenReady(app.buttons["Replace Backup Key"])
            tapWhenReady(app.buttons["Replace Key"])
            XCTAssertFalse(shown.waitForExistence(timeout: 4), "replacing the key asks for Face ID")
        }
        XCTAssertTrue(shown.waitForExistence(timeout: 15), "the new key is shown")
        XCTAssertNotEqual(shown.label.components(separatedBy: .whitespacesAndNewlines).joined(), keyText, "a new key")
        tapWhenReady(app.navigationBars["Backup Key"].buttons["Done"])
        tapWhenReady(app.navigationBars["Backups"].buttons["Done"])

        // Lock.
        tapWhenReady(app.buttons["Lock"])
        XCTAssertTrue(app.staticTexts["Relocker OTP"].waitForExistence(timeout: 5), "locked")
        XCTAssertFalse(restored.exists, "nothing shows while locked")

        // After Lock nothing unlocks by itself: the button is there, and it works.
        let unlock = app.buttons["Unlock"]
        XCTAssertTrue(unlock.waitForExistence(timeout: 5), "the locked screen offers Unlock")
        RunLoop.current.run(until: Date().addingTimeInterval(2))
        XCTAssertTrue(unlock.exists, "still locked")
        keepScreenshot("locked")
        unlock.tap()
        XCTAssertTrue(restored.waitForExistence(timeout: 90), "Unlock opens it again")

        // With more than three groups, the switcher is a menu.
        addGroup("Clients")
        addGroup("Family")
        XCTAssertTrue(eventually { !switcher.exists }, "too many to show side by side")
        let menu = app.descendants(matching: .any)["groupSwitcher"].firstMatch
        tapWhenReady(menu)
        tapInFront("Family")
        XCTAssertTrue(element(labelled: "No accounts in Family yet").waitForExistence(timeout: 5), "Family is showing")
        keepScreenshot("switcher-menu")
        tapWhenReady(menu)
        tapInFront("Work")
        XCTAssertTrue(restored.waitForExistence(timeout: 5), "and back to Work")
    }

    /// While `work` runs, no Face ID prompt is answered: the script that approves them waits for
    /// this file to go.
    private func withoutFaceID(_ work: () -> Void) throws {
        let hold = try XCTUnwrap(ProcessInfo.processInfo.environment["FACE_HOLD"], "run this with scripts/authenticator-ui-test.sh")
        XCTAssertTrue(FileManager.default.createFile(atPath: hold, contents: nil), "the script can be told to wait")
        defer { try? FileManager.default.removeItem(atPath: hold) }
        // An approval may already be on its way.
        RunLoop.current.run(until: Date().addingTimeInterval(3))
        work()
    }

    private func addGroup(_ name: String) {
        tapWhenReady(app.buttons["Groups"])
        tapWhenReady(app.buttons["New Group"])
        type(name, into: app.textFields["Group name"])
        tapWhenReady(app.navigationBars["New Group"].buttons["Save"])
        XCTAssertTrue(app.navigationBars["Groups"].waitForExistence(timeout: 5), "\(name) is saved")
        tapWhenReady(app.navigationBars["Groups"].buttons["Done"])
    }

    /// Taps the button in a menu or a sheet whose label starts with a name. The switcher behind it
    /// has a button for each group too, which a query finds first but nobody could tap.
    private func tapInFront(_ name: String, file: StaticString = #filePath, line: UInt = #line) {
        let buttons = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", name))
        XCTAssertTrue(eventually { buttons.allElementsBoundByIndex.contains(where: \.isHittable) }, "\(name) can be tapped", file: file, line: line)
        buttons.allElementsBoundByIndex.first(where: \.isHittable)?.tap()
    }

    private func keepScreenshot(_ name: String) {
        let picture = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        picture.name = name
        picture.lifetime = .keepAlways
        add(picture)
    }

    /// Swipes up from the bottom edge and pauses, as a person does to see their open apps.
    private func openAppSwitcher() {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let bottom = springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.995))
        let middle = springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.6))
        bottom.press(forDuration: 0.05, thenDragTo: middle, withVelocity: .slow, thenHoldForDuration: 1)
    }

    /// Sheets animate in, so each tap waits for its button.
    private func tapWhenReady(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: 10), "\(element) appears", file: file, line: line)
        element.tap()
    }

    private func text(of element: XCUIElement) -> String {
        "\(element.label) \(element.value as? String ?? "")"
    }

    private func eventually(timeout: TimeInterval = 10, _ condition: @escaping () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            RunLoop.current.run(until: Date().addingTimeInterval(0.5))
        }
        return condition()
    }

    private func type(_ text: String, into field: XCUIElement) {
        XCTAssertTrue(field.waitForExistence(timeout: 5), "\(field) exists")
        field.tap()
        field.typeText(text)
    }

    private func element(labelled label: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", label)).firstMatch
    }

    private func element(labelPrefix prefix: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", prefix)).firstMatch
    }

    /// The row's spoken value holds its code, digit by digit. It must be this step's or the last.
    private func expectCurrentCode(on row: XCUIElement) throws {
        let reference = try OTPAccount.manual(issuer: "x", name: "", setupKey: setupKey)
        let shown = (row.value as? String ?? "").filter(\.isNumber).prefix(6)
        let now = Date()
        let expected = [reference.code(at: now), reference.code(at: now.addingTimeInterval(-30))]
        XCTAssertTrue(expected.contains(String(shown)), "shown \(shown), expected one of \(expected)")
    }
}
