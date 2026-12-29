import Foundation
import RelockerCore
import RelockerLeases
import Testing
@testable import ServiceKit

/// Stands in for the window, the approval keys and the personal key at once, and writes down
/// what happens to each, in order.
final class PromptRecorder: PromptCompanion, KeySigner, MacApprover {
    private let lock = NSLock()
    private(set) var events: [String] = []
    private(set) var shown: [PromptRequest] = []
    /// What the approver or signer was given to show.
    private(set) var reasons: [String] = []
    var refuse = false
    var keys: [String: TestKey] = [:]
    let watchKey = TestApprovalKey(), passwordKey = TestApprovalKey()

    private func note(_ event: String) { lock.withLock { events.append(event) } }

    func clear() {
        lock.withLock {
            events = []
            shown = []
            reasons = []
        }
    }

    func show(_ request: PromptRequest, seconds: Int) -> () -> Void {
        lock.withLock { shown.append(request) }
        note("show")
        return { [self] in note("close") }
    }

    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] {
        guard let reason else {
            note("sign without a prompt")
            return keys[key.id]!.sign(Data(data))
        }
        lock.withLock { reasons.append(reason) }
        note("sign")
        if refuse { throw LeaseError("refused") }
        return keys[key.id]!.sign(Data(data))
    }

    func approve(_ bytes: Data, with approver: ServiceKit.LeaseApprover, reason: String) throws -> [UInt8] {
        lock.withLock { reasons.append(reason) }
        note("approve")
        if refuse { throw LeaseError("refused") }
        return (approver == .macPassword ? passwordKey : watchKey).sign(bytes)
    }
}

struct PromptCompanionTests {
    let recorder = PromptRecorder()
    let vps = TestServer(name: "vps")
    let personal = TestKey(), signing = TestKey(), ssh = TestKey()
    let phoneKey = TestApprovalKey()

    private func core() throws -> ServiceCore {
        recorder.keys = ["p": personal, "s": signing, "a": ssh]
        let core = ServiceCore(
            macName: "Mac mini",
            keys: [
                try KeyRecord(id: "p", name: "my key", kind: .personal, purposes: [.login, .gitSigning], publicBlob: personal.blob),
                try KeyRecord(id: "s", name: "agent signing key", kind: .agentSigning, purposes: [.gitSigning], publicBlob: signing.blob),
                try KeyRecord(id: "a", name: "agent SSH key", kind: .agentSSH, purposes: [.login], publicBlob: ssh.blob, hosts: [vps.pinned])
            ],
            repositories: ["octo/app"], approvalKeys: MacApprovalKeys(watchOrPassword: recorder.watchKey.publicKey, password: recorder.passwordKey.publicKey),
            phone: nil, signer: recorder, approver: recorder, companion: recorder)
        core.unlock()
        return core
    }

    /// What one prompt did, and whether the window explained the same words the prompt showed.
    private func expectOnePrompt(_ step: String, of kind: PromptRequest.Kind, _ sourceLocation: SourceLocation = #_sourceLocation) {
        #expect(recorder.events == ["show", step, "close"], sourceLocation: sourceLocation)
        #expect(recorder.shown.map(\.kind) == [kind], sourceLocation: sourceLocation)
        #expect(recorder.shown.map(\.reason) == recorder.reasons, "the window explains the prompt's own words", sourceLocation: sourceLocation)
        recorder.clear()
    }

    @Test func everyPromptShowsTheWindowFirstAndTakesItAwayAfter() throws {
        let core = try core()
        var codes: [String] = []

        try core.authorize("let \"trial\" sign in to the server \"vps\"", title: "Add a server", fields: [("address", "203.0.113.7")], caller: "a test", announce: { codes.append($0) })
        #expect(recorder.shown.first?.title == "Add a server" && recorder.shown.first?.code == codes.last)
        expectOnePrompt("approve", of: .change)

        _ = try core.startLease(repositories: ["octo/app"], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { codes.append($0) })
        #expect(recorder.shown.first?.code == codes.last)
        expectOnePrompt("approve", of: .lease)

        _ = try core.enrollPhone(keyLine: try PhoneApprovalKey.line(publicKey: phoneKey.publicKey), name: "iPhone", caller: "a test", announce: { codes.append($1) })
        #expect(recorder.shown.first?.trailing == "The iPhone will be called iPhone" && recorder.shown.first?.code == codes.last)
        expectOnePrompt("approve", of: .phone)

        try core.removePhone(caller: "a test", announce: { codes.append($0) })
        #expect(recorder.shown.first?.title == "Stop an iPhone approving leases")
        expectOnePrompt("approve", of: .change)

        // The personal key: no code, since no terminal announces one.
        #expect(try core.sign(keyBlob: personal.blob, data: signatureData(), flags: 0, connection: ConnectionState(), caller: "a test").get().isEmpty == false)
        #expect(recorder.shown.first?.code == nil)
        expectOnePrompt("sign", of: .keyUse)

        // An agent key signing under the lease raises no prompt, and shows nothing.
        #expect(try core.sign(keyBlob: signing.blob, data: signatureData(), flags: 0, connection: ConnectionState(), caller: "a test").get().isEmpty == false)
        #expect(recorder.events == ["sign without a prompt"] && recorder.shown.isEmpty)
    }

    @Test func theWindowGoesWhenThePromptIsRefusedAndTheGateShowsNothing() throws {
        let core = try core()
        recorder.refuse = true
        #expect(throws: LeaseError.self) { try core.authorize("remove the key \"k\" for good", title: "Remove a key", fields: [], caller: "a test", announce: { _ in }) }
        expectOnePrompt("approve", of: .change)
        #expect(throws: (any Error).self) { try core.sign(keyBlob: personal.blob, data: signatureData(), flags: 0, connection: ConnectionState(), caller: "a test").get() }
        expectOnePrompt("sign", of: .keyUse)
        #expect(throws: LeaseError.self) { try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }) }
        expectOnePrompt("approve", of: .lease)

        // Three refusals: the gate turns the next ones away before any prompt, and no window opens.
        recorder.refuse = false
        #expect(throws: LeaseError.self) { try core.authorize("remove the key \"k\" for good", title: "Remove a key", fields: [], caller: "a test", announce: { _ in }) }
        #expect(throws: (any Error).self) { try core.sign(keyBlob: personal.blob, data: signatureData(), flags: 0, connection: ConnectionState(), caller: "a test").get() }
        #expect(throws: LeaseError.self) { try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }) }
        #expect(recorder.events.isEmpty && recorder.shown.isEmpty)
    }
}

/// The real companion, with ordinary programs standing in for the window's. None draws anything.
@Suite(.serialized) struct WindowCompanionTests {
    final class Said: @unchecked Sendable {
        private let lock = NSLock()
        private var lines: [String] = []
        func append(_ line: String) { lock.withLock { lines.append(line) } }
        var all: [String] { lock.withLock { lines } }
    }

    let request = PromptRequest.lease(
        length: "1 hour", until: "Dec 5, 2026 at 1:44 AM", repositories: ["octo/app"], servers: ["vps"], notes: ["octo/app isn't protected."], code: "008912",
        caller: "a test")

    private func ends(_ process: Process) -> Bool {
        for _ in 0..<250 where process.isRunning { usleep(20_000) }
        return !process.isRunning
    }

    @Test func theProgramEndsWhenThePromptDoes() throws {
        // cat reads until its input ends, as the window's program does.
        let said = Said()
        let cat = WindowCompanion(tool: URL(fileURLWithPath: "/bin/cat"), arguments: [], log: said.append)
        let launched = try #require(cat.launch(request, seconds: 75))
        usleep(200_000)
        #expect(launched.process.isRunning, "it waits for the prompt to end")
        launched.close()
        #expect(ends(launched.process))
        launched.close()
        #expect(said.all.isEmpty)
    }

    @Test func theProgramIsSentOneLineThatReadsBackAsTheRequest() throws {
        // The window's program has its output thrown away, so tee, which also writes its input
        // to a file, stands in to show what was sent.
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-window-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: file) }
        let tee = WindowCompanion(tool: URL(fileURLWithPath: "/usr/bin/tee"), arguments: [file.path])
        let launched = try #require(tee.launch(request, seconds: 75))
        launched.close()
        #expect(ends(launched.process))
        let sent = try Data(contentsOf: file)
        #expect(sent.last == 0x0a && sent.filter { $0 == 0x0a }.count == 1, "one line")
        #expect(try JSONDecoder().decode(PromptWindowMessage.self, from: sent) == PromptWindowMessage(request: request, seconds: 75))
    }

    @Test func aProgramThatEndsBeforeItIsToldChangesNothing() throws {
        let said = Said()
        let gone = WindowCompanion(tool: URL(fileURLWithPath: "/usr/bin/true"), arguments: [], log: said.append)
        // More than a pipe holds, so the write is still going when `true` has ended: it fails, and
        // without the signal that would end this program.
        var long = request
        long.notes = [String(repeating: "x", count: 1 << 20)]
        let launched = try #require(gone.launch(long, seconds: 75))
        launched.close()
        launched.queue.sync {}
        #expect(ends(launched.process))
        #expect(said.all.count == 1 && said.all.first?.contains("couldn't be told") == true, "\(said.all)")
        // Through `show`, as the service calls it.
        let close = gone.show(request, seconds: 75)
        close()
        close()
    }

    @Test func aProgramThatIsntThereChangesNothing() {
        let said = Said()
        let missing = WindowCompanion(tool: URL(fileURLWithPath: "/nonexistent/relocker"), log: said.append)
        #expect(missing.launch(request, seconds: 75) == nil)
        let close = missing.show(request, seconds: 75)
        close()
        close()
        #expect(said.all.count == 2 && said.all.allSatisfy { $0.contains("couldn't be started") })
    }
}

struct PromptWindowContentTests {
    private func request(details: Int = 0, notes: Int = 0) -> PromptRequest {
        PromptRequest(
            kind: .change, title: "Add a server", action: "let \"trial\" sign in to the server \"vps\"", details: (1...max(1, details)).prefix(details).map { .init("field \($0)", "value \($0)") },
            code: "120045", asked: "Asked from iTerm2", notes: (1...max(1, notes)).prefix(notes).map { "note \($0)" })
    }

    @Test func whatTheWindowShowsIsCutToFit() {
        let long = String(repeating: "a", count: 300)
        var tooLong = request()
        tooLong.action = long
        tooLong.title = long
        tooLong.details = [.init("address", long)]
        tooLong.notes = [long]
        tooLong.asked = long
        tooLong.trailing = long
        let content = PromptWindowContent(tooLong)
        for text in [content.title, content.action, content.rows[0].value, content.notes[0], content.asked!, content.trailing!] {
            #expect(text.count == 200 && text.hasSuffix("\u{2026}"))
        }
        let fits = String(repeating: "b", count: 200)
        #expect(PromptWindowContent.cut(fits) == fits)

        // Twelve details and six notes at most, then how many more.
        let many = PromptWindowContent(request(details: 15, notes: 9))
        #expect(many.rows.count == 12 && many.rows.last?.value == "value 12" && many.moreRows == "and 3 more")
        #expect(many.notes.count == 6 && many.notes.last == "note 6" && many.moreNotes == "and 3 more")
        let enough = PromptWindowContent(request(details: 12, notes: 6))
        #expect(enough.rows.count == 12 && enough.moreRows == nil && enough.notes.count == 6 && enough.moreNotes == nil)
        let none = PromptWindowContent(request())
        #expect(none.rows.isEmpty && none.moreRows == nil && none.notes.isEmpty && none.moreNotes == nil)

        // A smaller window shows fewer, and counts the rest.
        let smaller = many.trimmed(rows: 2, notes: 1)
        #expect(smaller.rows.count == 2 && smaller.moreRows == "and 13 more" && smaller.notes == ["note 1"] && smaller.moreNotes == "and 8 more")
        #expect(enough.trimmed(rows: 12, notes: 6) == enough)
    }

    @Test func stringsAreDrawnAsTheyAreStored() {
        var odd = request()
        odd.action = "unlock\nitself\u{2028}now"
        odd.asked = "Asked by \u{202E}evil\u{202C} and\u{200B}more\tthings"
        odd.details = [.init("iPhone", "Pat"), .init("host key", "SHA256:abc"), .init("Fingerprint", "0a1b-2c3d-4e5f-6a7b-8c9d"), .init("address", "203.0.113.7")]
        let content = PromptWindowContent(odd)
        #expect(content.action == "Unlock itself now")
        #expect(content.asked == "Asked by evil andmore things")
        #expect(content.rows.map(\.label) == ["iPhone", "Host key", "Fingerprint", "Address"])
        #expect(content.rows.map(\.isFingerprint) == [false, true, true, false])
        #expect(content.code == "120 045")
        for name in ["vps", "beef", "203.0.113.7", "octo/app", "a-b", ""] {
            #expect(!PromptWindowContent.looksLikeFingerprint(name), "\(name)")
        }
    }

    @Test func longRunsGetPlacesToBreakAndNothingElse() {
        let fingerprint = "SHA256:3vYk0n8qJ2a9Lr1c7XpQe5tWm4ZbHf6gUoAsDdKiNyE"
        let broken = PromptWindowContent.breakable(fingerprint)
        #expect(broken.replacingOccurrences(of: "\u{200B}", with: "") == fingerprint)
        #expect(broken.split(separator: "\u{200B}").allSatisfy { $0.count <= PromptWindowContent.breakEvery })
        // Words, addresses and lists that can already break are left alone.
        for plain in ["Start an agent lease for 1 hour", "build-runner-07.eu-central-2.internal.an-organisation", "octo/service-1, octo/service-2"] {
            #expect(PromptWindowContent.breakable(plain) == plain)
        }
    }
}
