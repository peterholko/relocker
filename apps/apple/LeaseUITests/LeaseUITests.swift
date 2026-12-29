import RelockerCore
import RelockerLeases
import XCTest

/// Approving a Mac's leases on Relocker's own screens, in an app that plays the server and the Mac
/// (LeaseTestHost). Once with nothing pasted: enroll, read the request that shows by itself,
/// approve, decline, and meet a newer one while reading. Once by copy and paste. The simulator has
/// no Secure Enclave, so its key is software and asks for no Face ID. Run it with
/// scripts/lease-ui-test.sh.
final class LeaseUITests: XCTestCase {
    private let app = XCUIApplication()
    /// The request RelockerKit's checks hold against Python and OpenSSL (`LeaseChecks.line`): a
    /// Mac mini asking for octo/app, octo/site and deploy@vps, for a day from 4 December 2026.
    private let leaseRequest =
        "relocker-lease-request:eyJ2IjoyLCJub25jZSI6IkFBRUNBd1FGQmdjSUNRb0xEQTBPRHciLCJtYWMiOiJNYWMgbWluaSIsInJlcG9zaXRvcmllcyI6WyJvY3RvL2FwcCIsIm9jdG8vc2l0ZSJdLCJob3N0cyI6W3sibmFtZSI6InZwcyIsImZpbmdlcnByaW50IjoiU0hBMjU2OktjMktUUXRuc0oyUElvYkRHTS9QdnkxTlpLOXNSS24xY0ZHT2JWNUZod1EiLCJ1c2VyIjoiZGVwbG95Iiwia2V5IjoiU0hBMjU2OklCNG50N05NS3ZneVI4Y3VjRkg1aTVHN2RBOEdvZEs1S1JSbmJBbmluaHcifV0sImlzc3VlZCI6MTc5NjM0MjQwMCwidW50aWwiOjE3OTY0Mjg4MDAsIndhcm5pbmdzIjpbIm9jdG8vc2l0ZSBpcyBwdWJsaWMiXX0"

    override func setUp() {
        continueAfterFailure = false
    }

    func testRequestsThatArriveByThemselves() throws {
        app.launch()
        setUpAfresh()

        // Enrolling: the fingerprint to type is the one of the keys the server was given.
        let fingerprint = app.descendants(matching: .any)["offerFingerprint"]
        XCTAssertTrue(fingerprint.waitForExistence(timeout: 10), "the fingerprint shows straight after Set Up")
        keep("enroll")
        tapWhenReady(app.buttons["Done"].firstMatch)
        let atMac = app.descendants(matching: .any)["macFingerprint"]
        XCTAssertTrue(atMac.waitForExistence(timeout: 5))
        XCTAssertEqual(fingerprintText, atMac.label, "the Mac would be given other keys")

        // A request shows by itself, with everything in it marked as new.
        tapWhenReady(app.buttons["Ask for octo/app"])
        XCTAssertTrue(app.navigationBars["Lease Request"].waitForExistence(timeout: 15), "the request shows by itself")
        XCTAssertTrue(element(labelPrefix: "This iPhone's key hasn't approved a lease before").exists, "a first lease is marked as new")
        keep("arrival-first")
        scroll(to: element(labelContaining: "octo/app"))
        approve()
        XCTAssertTrue(element(labelContaining: "Your server reports: lease started").waitForExistence(timeout: 15), "the result shows")
        keep("arrival-started")
        tapWhenReady(app.buttons["Done"].firstMatch)
        expectMac("Started octo/app")

        // The same again is a renewal. Declining it reaches the Mac as a no.
        tapWhenReady(app.buttons["Ask for octo/app"])
        XCTAssertTrue(element(labelPrefix: "Same as the last lease you approved here").waitForExistence(timeout: 15), "a renewal says so")
        keep("arrival-renewal")
        scroll(to: app.buttons["Decline"])
        app.buttons["Decline"].tap()
        XCTAssertTrue(element(labelContaining: "Declined").waitForExistence(timeout: 10))
        tapWhenReady(app.buttons["Done"].firstMatch)
        expectMac("Declined octo/app")

        // It shows over another sheet too, and what it asks for beyond the last lease is marked.
        tapWhenReady(app.buttons["Ask for octo/secrets Soon"])
        tapWhenReady(app.buttons["Approve Leases for a Mac"])
        XCTAssertTrue(app.navigationBars["Lease Request"].waitForExistence(timeout: 20), "a request shows over an open sheet")
        XCTAssertTrue(element(labelPrefix: "New: octo/secrets").waitForExistence(timeout: 5), "what is new is marked")
        keep("arrival-over-sheet")
        tapWhenReady(app.buttons["Not Now"])
        XCTAssertTrue(app.navigationBars["Approve Leases"].waitForExistence(timeout: 5), "what was open is still there")
        tapWhenReady(app.buttons["Done"].firstMatch)

        // A newer one never takes the place of the one being read.
        tapWhenReady(app.buttons["Ask Twice"])
        XCTAssertTrue(app.navigationBars["Lease Request"].waitForExistence(timeout: 15))
        XCTAssertTrue(element(labelContaining: "A newer request replaced this one").waitForExistence(timeout: 20), "said so")
        XCTAssertFalse(app.buttons["Approve with Face ID"].exists, "the old one can still be approved")
        XCTAssertFalse(app.staticTexts["octo/secrets"].exists, "swapped while it was being read")
        keep("arrival-replaced")
        tapWhenReady(app.buttons["Show the New Request"])
        XCTAssertTrue(element(labelPrefix: "New: octo/secrets").waitForExistence(timeout: 15), "the new one, opened by the owner")
        approve()
        XCTAssertTrue(element(labelContaining: "Your server reports: lease started").waitForExistence(timeout: 15))
        tapWhenReady(app.buttons["Done"].firstMatch)
        expectMac("Started octo/secrets")
    }

    /// Copy and paste. Sets up the key that approves leases, removes it and sets it up again, then reads the
    /// request above, approves it and checks the approval the way the Mac will: against the request
    /// and the key the app showed. The same request again must then read as a renewal. The
    /// simulator has no Secure Enclave, so its key is software and asks for no Face ID.
    func testApprovingALease() throws {
        app.launch()
        tapWhenReady(app.buttons["Approve Leases for a Mac"])

        // The simulator's Keychain can outlive an uninstall, so a key may be there already.
        let setUp = app.buttons["Set Up"]
        let keyLine = app.descendants(matching: .any)["approvalKeyLine"]
        if setUp.waitForExistence(timeout: 3) { setUp.tap() }
        showPasting()
        scroll(to: keyLine)
        let firstKey = keyLine.label

        // Removing asks first, and says what it costs.
        scroll(to: app.buttons["Remove Key"])
        app.buttons["Remove Key"].tap()
        XCTAssertTrue(element(labelPrefix: "Leases can then no longer be approved from this iPhone").waitForExistence(timeout: 5), "removing asks first")
        let removes = app.buttons.matching(identifier: "Remove Key")
        removes.element(boundBy: removes.count - 1).tap()
        tapWhenReady(setUp)
        showPasting()
        scroll(to: keyLine)
        XCTAssertNotEqual(keyLine.label, firstKey, "a new key each time")

        keep("lease-key")
        let shownKey = try PhoneApprovalKey.parse(line: keyLine.label)
        let fingerprint = app.descendants(matching: .any)["approvalKeyFingerprint"]
        XCTAssertTrue(text(of: fingerprint).contains(PhoneApprovalKey.fingerprint(publicKey: shownKey)), "the fingerprint is the shown key's: \(text(of: fingerprint))")

        // A line that isn't a request is refused in plain words.
        let field = app.textFields["leaseRequestField"]
        scroll(to: field)
        type("relocker-lease-approval:AAAA", into: field)
        tapWhenReady(app.buttons["Read Request"])
        XCTAssertTrue(element(labelPrefix: "This isn't a lease request from Relocker.").waitForExistence(timeout: 5), "an approval isn't a request")
        field.tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 40))

        // The request, with everything in it, all of it new to this key.
        field.typeText(leaseRequest)
        tapWhenReady(app.buttons["Read Request"])
        XCTAssertTrue(app.navigationBars["Lease Request"].waitForExistence(timeout: 5), "the request is read")
        let mac = app.descendants(matching: .any)["leaseMac"]
        XCTAssertTrue(text(of: mac).contains("Mac mini"), "the Mac's name: \(text(of: mac))")
        XCTAssertTrue(element(labelPrefix: "This iPhone's key hasn't approved a lease before").exists, "a first lease is marked as new")
        keep("lease-request-first")
        for shown in ["octo/app", "octo/site", "deploy@vps", "SHA256:Kc2KTQtnsJ2PIobDGM/Pvy1NZK9sRKn1cFGObV5FhwQ", "SHA256:IB4nt7NMKvgyR8cucFH5i5G7dA8GodK5KRRnbAninhw"] {
            scroll(to: element(labelContaining: shown))
        }
        let length = app.descendants(matching: .any)["leaseLength"]
        scroll(to: length)
        XCTAssertTrue(text(of: length).contains("1 day"), "the lease's length: \(text(of: length))")
        // The Mac's warning, and the note that the Mac keeps a request open for 10 minutes only.
        scroll(to: element(labelContaining: "octo/site is public"))
        scroll(to: element(labelContaining: "10 minutes"))

        let approve = app.buttons["Approve with Face ID"]
        scroll(to: approve)
        keep("lease-request-end")
        approve.tap()
        let approvalLine = app.descendants(matching: .any)["approvalLine"]
        XCTAssertTrue(approvalLine.waitForExistence(timeout: 30), "the approval shows")
        let approval = try LeaseApproval.parse(line: approvalLine.label)
        XCTAssertTrue(approval.approves(try LeaseRequest.parse(line: leaseRequest), phoneKey: shownKey), "the approval is for this request, by the key shown")
        XCTAssertFalse(approval.approves(try LeaseRequest.parse(line: leaseRequest), phoneKey: try PhoneApprovalKey.parse(line: firstKey)), "and not by the removed key")
        XCTAssertTrue(app.buttons["Copy Approval"].exists, "it can be copied")
        keep("lease-approved")
        tapWhenReady(app.buttons["Done"].firstMatch)

        // The same request again is a renewal, and says so. It was remembered in the Keychain.
        tapWhenReady(app.buttons["Approve Leases for a Mac"])
        showPasting()
        scroll(to: field)
        type(leaseRequest, into: field)
        tapWhenReady(app.buttons["Read Request"])
        XCTAssertTrue(element(labelPrefix: "Same as the last lease you approved here").waitForExistence(timeout: 5), "a renewal says so")
        keep("lease-request-renewal")
        let decline = app.buttons["Don't approve"]
        scroll(to: decline)
        decline.tap()
        XCTAssertTrue(field.waitForExistence(timeout: 5), "declining goes back, with nothing approved")
        XCTAssertFalse(approvalLine.exists)
        tapWhenReady(app.buttons["Done"].firstMatch)
    }

    /// The simulator's Keychain can outlive an uninstall, so a key may be there already.
    private func setUpAfresh() {
        tapWhenReady(app.buttons["Approve Leases for a Mac"])
        let setUp = app.buttons["Set Up"]
        if !setUp.waitForExistence(timeout: 3) {
            scroll(to: app.buttons["Remove Key"])
            app.buttons["Remove Key"].tap()
            let removes = app.buttons.matching(identifier: "Remove Key")
            XCTAssertTrue(element(labelPrefix: "Leases can then no longer be approved").waitForExistence(timeout: 5))
            removes.element(boundBy: removes.count - 1).tap()
        }
        tapWhenReady(setUp)
        let fingerprint = app.descendants(matching: .any)["offerFingerprint"]
        if fingerprint.waitForExistence(timeout: 10) {
            // Spoken letter by letter, so read back the same way.
            fingerprintText = fingerprint.label.replacingOccurrences(of: ", ", with: "-").replacingOccurrences(of: " ", with: "")
        }
    }

    private var fingerprintText = ""

    private func approve() {
        let approve = app.buttons["Approve with Face ID"]
        scroll(to: approve)
        approve.tap()
    }

    private func expectMac(_ words: String, file: StaticString = #filePath, line: UInt = #line) {
        let heard = app.descendants(matching: .any)["macHeard"]
        XCTAssertTrue(heard.waitForExistence(timeout: 5), file: file, line: line)
        XCTAssertEqual(heard.label, words, file: file, line: line)
    }

    private func showPasting() {
        let button = app.buttons["Copy and Paste Instead"]
        if button.waitForExistence(timeout: 5) {
            scroll(to: button)
            button.tap()
        }
    }

    /// Rows further down a form don't exist until they're scrolled to. A short drag each time, with
    /// no flick, so nothing on the way is skipped.
    private func scroll(to element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        for _ in 0..<16 where !(element.exists && element.isHittable) {
            let from = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5))
            from.press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.25)))
        }
        XCTAssertTrue(element.exists, "\(element) appears", file: file, line: line)
    }

    /// Keeps a picture of the screen with the test's results, to look over afterwards.
    private func keep(_ name: String) {
        let picture = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        picture.name = name
        picture.lifetime = .keepAlways
        add(picture)
    }

    private func element(labelContaining part: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", part)).firstMatch
    }

    /// Sheets animate in, so each tap waits for its button.
    private func tapWhenReady(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: 10), "\(element) appears", file: file, line: line)
        element.tap()
    }

    private func text(of element: XCUIElement) -> String {
        "\(element.label) \(element.value as? String ?? "")"
    }

    private func type(_ text: String, into field: XCUIElement) {
        XCTAssertTrue(field.waitForExistence(timeout: 5), "\(field) exists")
        field.tap()
        field.typeText(text)
    }

    private func element(labelPrefix prefix: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", prefix)).firstMatch
    }
}
