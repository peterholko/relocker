import Foundation
import Testing
@testable import ServiceKit

struct PromptRequestTests {
    private func chain(_ names: String...) -> [ProcessStep] {
        names.enumerated().map { ProcessStep(pid: pid_t(900 - $0.offset), name: $0.element) }
    }

    private var fromITerm: Caller { Callers.caller(for: chain("relocker", "zsh", "login", "iTerm2")) }

    private func personalGrant(_ action: SignGrant.Action) throws -> SignGrant {
        SignGrant(key: try KeyRecord(id: "p", name: "mine", kind: .personal, purposes: [.login, .gitSigning], publicBlob: TestKey().blob), needsPresence: true, action: action)
    }

    /// One request of each kind, as the service builds them.
    private func oneOfEach() throws -> [PromptRequest] {
        [
            .unlock(code: "434771", caller: fromITerm),
            .link(host: "vault.example.com", code: "000001"),
            .change(
                title: "Add a server", summary: "let \"trial\" sign in to the server \"vps\"", fields: [("address", "203.0.113.7"), ("host key", "SHA256:abc")],
                code: "120045", caller: fromITerm),
            .lease(length: "1 hour", until: "Dec 5, 2026 at 1:44 AM", repositories: [], servers: ["vps"], notes: [], code: "008912", caller: fromITerm),
            .phone(fingerprint: "0a1b-2c3d-4e5f-6a7b-8c9d", name: "Pat\u{2019}s iPhone", code: "555123", caller: fromITerm),
            .keyUse(
                try personalGrant(.login(user: "peter", hostFingerprint: "SHA256:abc", hostName: "vps", forwarded: false)),
                caller: Callers.caller(for: chain("ssh", "zsh", "claude", "zsh", "login", "iTerm2")))
        ]
    }

    @Test func eachKindReadsAsTheOwnerShouldSeeIt() throws {
        let reasons = try oneOfEach().map(\.reason)
        #expect(reasons == [
            "unlock itself. Code 434 771. Asked from iTerm2",
            "link itself to your vault at vault.example.com. Code 000 001",
            "let \"trial\" sign in to the server \"vps\" (address: 203.0.113.7; host key: SHA256:abc). Code 120 045. Asked from iTerm2",
            "start an agent lease for 1 hour, until Dec 5, 2026 at 1:44 AM, for servers vps. Code 008 912. Asked from iTerm2. Agents keep working while the screen is locked",
            "let an iPhone approve agent leases. Its key's fingerprint is 0a1b-2c3d-4e5f-6a7b-8c9d. Code 555 123. Asked from iTerm2. The iPhone will be called Pat\u{2019}s iPhone",
            "sign in to vps as peter with mine. Asked by the AI agent claude, through ssh"
        ])
        #expect(try oneOfEach().map(\.kind) == PromptRequest.Kind.allCases, "every kind is covered")
        #expect(try oneOfEach().map(\.fromAgent) == [false, false, false, false, false, true])
        #expect(try oneOfEach().map(\.title) == [
            "Unlock Relocker", "Link to your vault", "Add a server", "Start a lease", "Let an iPhone approve leases", "Use your personal key"
        ])
    }

    @Test func theDetailsAreLaidOutForTheWindow() throws {
        let lease = PromptRequest.lease(
            length: "1 day", until: "Dec 6, 2026 at 9:00 AM", repositories: ["octo/app", "octo/web"], servers: ["vps"], notes: [], code: "123456", caller: "a test")
        #expect(lease.details == [.init("Length", "1 day"), .init("Until", "Dec 6, 2026 at 9:00 AM"), .init("Repositories", "octo/app, octo/web"), .init("Servers", "vps")])
        #expect(lease.reason.hasPrefix("start an agent lease for 1 day, until Dec 6, 2026 at 9:00 AM, for octo/app, octo/web and servers vps. Code 123 456"))

        // A personal key's: the server by name, by host key when it has none, and nothing for a commit.
        #expect(PromptRequest.keyUse(try personalGrant(.login(user: "git", hostFingerprint: "SHA256:xyz", hostName: nil, forwarded: false)), caller: "a test").details == [
            .init("Key", "mine"), .init("Server's host key", "SHA256:xyz"), .init("User", "git")
        ])
        let commit = PromptRequest.keyUse(try personalGrant(.commit), caller: "a test")
        #expect(commit.details == [.init("Key", "mine")])
        #expect(commit.code == nil && commit.reason == "sign a commit with mine. Asked by a test")
        #expect(PromptRequest.phone(fingerprint: "0a1b-2c3d", name: "n", code: "111111", caller: "a test").details == [.init("Fingerprint", "0a1b-2c3d")])
    }

    @Test func theCodeComesBeforeAnythingLongOrChosen() {
        let notes = (1...30).map { "octo/repo\($0), main, by its rulesets: no review is required and force pushes are allowed." }
        let lease = PromptRequest.lease(
            length: "7 days", until: "Dec 12, 2026 at 9:00 AM", repositories: (1...30).map { "octo/repo\($0)" }, servers: [], notes: notes, code: "987654",
            caller: "a test")
        let reason = lease.reason
        let code = reason.range(of: "Code 987 654. Asked by a test. Check first: ")
        #expect(code != nil)
        #expect(code!.lowerBound < reason.range(of: notes[0])!.lowerBound)

        var named = PromptRequest.phone(fingerprint: "0a1b-2c3d", name: "Pat", code: "246810", caller: "a test")
        named.notes = notes
        let phone = named.reason
        let codeAt = phone.range(of: "Code 246 810")!.lowerBound
        #expect(codeAt < phone.range(of: "Check first")!.lowerBound && codeAt < phone.range(of: "The iPhone will be called Pat")!.lowerBound)
        #expect(phone.hasSuffix("The iPhone will be called Pat"))
    }

    @Test func aReasonIsOneLineWithNoFullStopAtTheEnd() throws {
        var requests = try oneOfEach()
        // Notes from GitHub end with full stops, and words from elsewhere may hold line breaks.
        for index in requests.indices {
            requests[index].notes = ["octo/app isn't protected.", "two\nlines\u{2028}and\u{2029}more\r\n\u{85}."]
        }
        requests.append(PromptRequest.keyUse(try personalGrant(.login(user: "evil\nuser.", hostFingerprint: nil, hostName: nil, forwarded: true)), caller: "a test"))
        requests.append(PromptRequest(kind: .change, title: "t", action: "end with a stop.", code: "123456", trailing: "and another. "))
        for request in requests {
            let reason = request.reason
            let breaksLine = reason.contains(where: \.isNewline)
            #expect(!breaksLine, "\(request.kind)")
            #expect(!reason.hasSuffix("."), "\(request.kind)")
            #expect(!reason.contains(".."), "\(request.kind)")
        }
    }

    @Test func codesAreGroupedInThrees() {
        #expect(PromptRequest.grouped("434771") == "434 771")
        #expect(PromptRequest.grouped("000001") == "000 001")
        for unchanged in ["12345", "1234567", "12a456", "", "١٢٣٤٥٦", "434 771"] {
            #expect(PromptRequest.grouped(unchanged) == unchanged, "\(unchanged)")
        }
    }

    @Test func aCallerSaysWhoAskedInFewWords() {
        // An AI agent is in the chain, and the program that connected is the agent or relocker.
        #expect(Callers.caller(for: chain("relocker", "zsh", "claude", "zsh", "login", "Terminal")).asked == "Asked by the AI agent claude")
        #expect(Callers.caller(for: chain("claude", "zsh", "login", "Terminal")).asked == "Asked by the AI agent claude")
        // An AI agent is in it, and another program connected.
        #expect(Callers.caller(for: chain("ssh", "zsh", "claude", "Terminal")).asked == "Asked by the AI agent claude, through ssh")
        // No agent: relocker, from a terminal.
        #expect(Callers.caller(for: chain("relocker", "zsh", "login", "iTerm2")).asked == "Asked from iTerm2")
        // No agent: another program, from a terminal.
        #expect(Callers.caller(for: chain("ssh", "zsh", "login", "iTerm2")).asked == "Asked by ssh, from iTerm2")
        // Only one program.
        #expect(Callers.caller(for: chain("relocker")).asked == "Asked by relocker")
        // Nothing could be identified.
        #expect(Callers.caller(for: []).asked == "Asked by an unidentified program")
        // Names that aren't plain are not shown.
        #expect(Callers.caller(for: chain("ssh", Callers.name(file: "odd name!", startedAs: []), "iTerm2")).asked == "Asked by ssh, from iTerm2")
        #expect(Callers.caller(for: chain(Callers.name(file: "x\ny", startedAs: []), "iTerm2")).asked == "Asked by a-program, from iTerm2")
    }

    @Test func aCallerCanBeNamedInCode() {
        let caller: Caller = "a test"
        #expect(caller.description == "a test" && caller.asked == "Asked by a test" && caller.agent == nil)
        // Log lines print the long form.
        #expect("\(caller)" == "a test")
        #expect("\(Callers.caller(for: chain("relocker", "zsh", "Terminal")))" == "relocker (pid 900), run from Terminal")
    }

    @Test func aRequestSurvivesJSON() throws {
        for request in try oneOfEach() {
            let message = PromptWindowMessage(request: request, seconds: 75)
            let decoded = try JSONDecoder().decode(PromptWindowMessage.self, from: try JSONEncoder().encode(message))
            #expect(decoded == message)
            #expect(decoded.request.reason == request.reason)
        }
    }
}
