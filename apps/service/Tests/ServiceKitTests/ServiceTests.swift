import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases
import Testing
@testable import ServiceKit

/// Software keys behind the service's two hardware seams.
private final class SoftwareHardware: KeySigner, MacApprover {
    var keys: [String: TestKey] = [:]
    let watchKey = TestApprovalKey()
    let passwordKey = TestApprovalKey()
    var refusePrompts = false
    var reasons: [String] = []

    func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] {
        if let reason {
            reasons.append(reason)
            if refusePrompts { throw LeaseError("refused") }
        }
        return keys[key.id]!.sign(Data(data))
    }

    func approve(_ bytes: Data, with approver: ServiceKit.LeaseApprover, reason: String) throws -> [UInt8] {
        reasons.append(reason)
        if refusePrompts { throw LeaseError("refused") }
        return (approver == .macPassword ? passwordKey : watchKey).sign(bytes)
    }
}

@Suite struct OldServerRecordTests {
    /// A server an agent SSH key learned before Relocker kept the account can't be leased, and
    /// the refusal says how to add it again.
    @Test func aServerWithoutItsAccountIsRefusedWithWhatToDo() throws {
        let hardware = SoftwareHardware()
        let ssh = TestKey(), vps = TestServer(name: "vps")
        let old = PinnedHost(name: "vps", fingerprint: vps.pinned.fingerprint)
        let core = ServiceCore(
            macName: "Mac mini", keys: [try KeyRecord(id: "a", name: "agent SSH key", kind: .agentSSH, purposes: [.login], publicBlob: ssh.blob, hosts: [old])],
            repositories: ["octo/app"], approvalKeys: MacApprovalKeys(watchOrPassword: hardware.watchKey.publicKey, password: hardware.passwordKey.publicKey),
            phone: nil, signer: hardware, approver: hardware)
        core.unlock()
        do {
            _ = try core.startLease(repositories: [], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { _ in })
            Issue.record("a server without its account was leased")
        } catch let error as LeaseError {
            #expect(error.description.contains("relocker host rm vps") && error.description.contains("relocker host add vps <user>@<address>"))
        }
        #expect(hardware.reasons.isEmpty, "no prompt was raised for it")
    }
}

@Suite struct LongLeaseWarningTests {
    /// Past 24 hours, the terminal, the Mac's prompt and the iPhone's request all say so.
    @Test func aLeaseOverADayIsWarnedAboutEverywhere() throws {
        let hardware = SoftwareHardware()
        let phone = TestApprovalKey()
        let core = ServiceCore(
            macName: "Mac mini", keys: [], repositories: ["octo/app"],
            approvalKeys: MacApprovalKeys(watchOrPassword: hardware.watchKey.publicKey, password: hardware.passwordKey.publicKey),
            phone: PhoneEnrollment(
                name: "iPhone", publicKey: phone.publicKey, enrolledAt: 1,
                signature: hardware.passwordKey.sign(PhoneEnrollment.signingBytes(name: "iPhone", publicKey: phone.publicKey, enrolledAt: 1))),
            signer: hardware, approver: hardware)
        core.unlock()
        core.noteCheckIn()
        var told: [String] = []
        _ = try core.startLease(repositories: ["octo/app"], hostNames: [], seconds: 2 * 86_400, caller: "a test", announce: { _ in }, notes: { told = $0 })
        #expect(told == [LeaseLimits.longWarning])
        #expect(hardware.reasons.last?.contains("Check first: " + LeaseLimits.longWarning.dropLast()) == true)
        let long = try core.makeRequest(repositories: nil, hostNames: nil, seconds: 3 * 86_400, caller: "a test")
        #expect(long.warnings == [LeaseLimits.longWarning])
        let short = try core.makeRequest(repositories: nil, hostNames: nil, seconds: nil, caller: "a test")
        #expect(short.warnings.isEmpty && short.duration == 3_600)
    }
}

/// A running service in a temporary folder, with its three sockets.
private final class RunningService {
    let hardware = SoftwareHardware()
    let vps = TestServer(name: "vps")
    let phoneKey = TestApprovalKey()
    let directory: String
    let core: ServiceCore
    let server: SocketServer
    let signing = TestKey(), ssh = TestKey(), personal = TestKey()
    var events: [LeaseEvent] = []

    /// `ranBy`, when given, is the chain of programs every request is taken to have come through,
    /// and the service turns AI agents away as the real one does.
    init(ranBy chain: [ProcessStep]? = nil) throws {
        // Socket paths are limited to 104 bytes, so the folder's path is kept short.
        directory = "/tmp/rl-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        hardware.keys = ["s": signing, "a": ssh, "p": personal]
        let records = [
            try KeyRecord(id: "p", name: "my key", kind: .personal, purposes: [.login, .gitSigning], publicBlob: personal.blob),
            try KeyRecord(id: "s", name: "agent signing key", kind: .agentSigning, purposes: [.gitSigning], publicBlob: signing.blob),
            try KeyRecord(id: "a", name: "agent SSH key", kind: .agentSSH, purposes: [.login], publicBlob: ssh.blob, hosts: [vps.pinned])
        ]
        core = ServiceCore(
            macName: "Mac mini", keys: records, repositories: ["octo/app"],
            approvalKeys: MacApprovalKeys(watchOrPassword: hardware.watchKey.publicKey, password: hardware.passwordKey.publicKey), phone: nil,
            signer: hardware, approver: hardware)
        if let chain {
            server = try SocketServer(directory: directory, core: core, turnsAgentsAway: true, ancestry: { _ in chain })
        } else {
            server = try SocketServer(directory: directory, core: core)
        }
        server.start()
        core.unlock()
    }

    deinit {
        server.stop()
        try? FileManager.default.removeItem(atPath: directory)
    }

    func path(_ socket: String) -> String { directory + "/" + socket }

    func control(_ socket: String, _ request: [String: Any]) throws -> [String: Any] {
        try ServiceClient.send(request, to: path(socket))
    }

    /// One SSH agent exchange on its own connection.
    func exchange(_ frames: [UInt8]...) throws -> [[UInt8]] {
        let connection = try UnixConnection.connect(path: path(SocketServer.signing))
        defer { connection.close() }
        return try frames.map {
            try connection.writeFrame($0)
            return try connection.readFrame() ?? []
        }
    }

    func signRequest(_ key: TestKey, _ data: [UInt8]) -> [UInt8] {
        var writer = SSHWriter()
        writer.byte(SSHAgentMessage.signRequest)
        writer.string(key.blob)
        writer.string(data)
        writer.uint32(0)
        return writer.bytes
    }

    func bindRequest(_ bind: SessionBind) -> [UInt8] {
        var writer = SSHWriter()
        writer.byte(SSHAgentMessage.extensionRequest)
        writer.string(SSHAgentMessage.sessionBindExtension)
        writer.string(bind.hostKey)
        writer.string(bind.sessionID)
        writer.string(bind.signature)
        writer.bool(bind.isForwarding)
        return writer.bytes
    }

    func enrollPhone() throws {
        let line = try PhoneApprovalKey.line(publicKey: phoneKey.publicKey)
        let answer = try control(SocketServer.management, ["op": "phone-add", "line": line, "name": "iPhone"])
        #expect(answer["ok"] as? Bool == true)
    }
}

/// Reads the key blobs out of an identities answer.
private func listedKeys(_ answer: [UInt8]) throws -> [[UInt8]] {
    var reader = SSHReader(answer)
    #expect(try reader.byte() == SSHAgentMessage.identitiesAnswer)
    return try (0..<Int(try reader.uint32())).map { _ in
        let blob = try reader.string()
        _ = try reader.string()
        return blob
    }
}

@Suite(.serialized) struct ServiceTests {
    @Test func agentsSignOnlyDuringALeaseOverTheSockets() throws {
        let service = try RunningService()
        let session = sessionID(3)
        let signIn = service.signRequest(service.ssh, signInData(session: session, keyBlob: service.ssh.blob, hostKey: service.vps.blob))
        let bind = service.bindRequest(service.vps.bind(sessionID: session))

        // No lease: agent keys aren't listed, and nothing signs.
        #expect(try listedKeys(try service.exchange([SSHAgentMessage.requestIdentities])[0]) == [service.personal.blob])
        #expect(try service.exchange(bind, signIn) == [SSHAgentResponse.success, SSHAgentResponse.failure])
        #expect(try service.exchange(service.signRequest(service.signing, signatureData())) == [SSHAgentResponse.failure])

        // A lease started at the Mac: the command gets the prompt's code first.
        var codes: [String] = []
        let started = try ServiceClient.send(["op": "lease-start", "repositories": ["octo/app"], "hosts": ["vps"], "seconds": 3_600], to: service.path(SocketServer.management)) {
            codes.append($0["code"] as? String ?? "")
        }
        #expect(started["ok"] as? Bool == true)
        #expect(codes.count == 1 && codes[0].count == 6)
        #expect(service.hardware.reasons.last?.contains("Code \(PromptRequest.grouped(codes[0])). Asked ") == true)
        #expect(service.hardware.reasons.last?.contains("octo/app and servers deploy@vps") == true)
        #expect(service.hardware.reasons.last?.hasSuffix("Agents keep working while the screen is locked") == true)
        #expect(try listedKeys(try service.exchange([SSHAgentMessage.requestIdentities])[0]).count == 3)

        // The sign-in is signed once the server has proved itself on the same connection.
        let answers = try service.exchange(bind, signIn)
        #expect(answers[0] == SSHAgentResponse.success)
        var reader = SSHReader(answers[1])
        #expect(try reader.byte() == SSHAgentMessage.signResponse)
        let signature = try reader.string()
        #expect(HostKey.verify(keyBlob: service.ssh.blob, signature: signature, data: signInData(session: session, keyBlob: service.ssh.blob, hostKey: service.vps.blob)))
        // The binding belongs to its connection: the same request on a new one is refused.
        #expect(try service.exchange(signIn) == [SSHAgentResponse.failure])
        #expect(try service.exchange(service.signRequest(service.signing, signatureData()))[0].first == SSHAgentMessage.signResponse)

        // Ending the lease stops both at once.
        #expect(try service.control(SocketServer.management, ["op": "lease-end"])["ok"] as? Bool == true)
        #expect(try service.exchange(bind, signIn)[1] == SSHAgentResponse.failure)
        #expect(try service.exchange(service.signRequest(service.signing, signatureData())) == [SSHAgentResponse.failure])
    }

    @Test func aLeaseIsRenewedThroughTheApprovalsSocket() throws {
        let service = try RunningService()
        // No iPhone enrolled yet.
        _ = try service.control(SocketServer.management, ["op": "lease-start", "repositories": ["octo/app"], "hosts": ["vps"]])
        #expect(try service.control(SocketServer.approvals, ["op": "request"])["ok"] as? Bool == false)

        // A name is read inside the prompt, after the fingerprint and the code. One that could
        // pass for part of the prompt, or redraw it, is refused before any prompt is raised.
        let line = try PhoneApprovalKey.line(publicKey: service.phoneKey.publicKey)
        let prompts = service.hardware.reasons.count
        let forged = "X\". Its key's fingerprint is 0000-1111-2222-3333-4444.\u{202e}"
        for name in [forged, "a\u{202e}b", "two\u{2028}lines", "say \"this\"", "a. b", "tab\there", " padded", "", String(repeating: "n", count: 33), "zero\u{200b}width"] {
            #expect(try service.control(SocketServer.management, ["op": "phone-add", "line": line, "name": name])["ok"] as? Bool == false, "\(name.debugDescription)")
        }
        #expect(service.hardware.reasons.count == prompts, "none of them reached a prompt")
        #expect(try service.control(SocketServer.management, ["op": "phone-add", "line": line, "name": "Peter\u{2019}s iPhone (18 Pro)"])["ok"] as? Bool == true)
        let named = try #require(service.hardware.reasons.last)
        #expect(named.hasSuffix("The iPhone will be called Peter\u{2019}s iPhone (18 Pro)"))
        // Whatever the name says, it says after the code and who asked.
        let code = try #require(named.range(of: #"Code \d{3} \d{3}\. Asked "#, options: .regularExpression))
        #expect(code.upperBound < named.range(of: "The iPhone will be called")!.lowerBound)

        try service.enrollPhone()
        let fingerprint = PhoneApprovalKey.fingerprint(publicKey: service.phoneKey.publicKey)
        let reason = try #require(service.hardware.reasons.last)
        #expect(reason.hasPrefix("let an iPhone approve agent leases. Its key's fingerprint is \(fingerprint). Code "))
        #expect(reason.range(of: #"Code \d{3} \d{3}\. Asked "#, options: .regularExpression) != nil, "the prompt carries a code, as the others do")
        let status = try service.control(SocketServer.approvals, ["op": "status"])
        #expect(status["phone"] as? String == "iPhone")
        let leased = try #require((status["lease"] as? [String: Any])?["hosts"] as? [[String: String]])
        #expect(leased.map { $0["name"] } == ["vps"] && leased.map { $0["user"] } == ["deploy"])

        let asked = try service.control(SocketServer.approvals, ["op": "request"])
        let request = try LeaseRequest.parse(line: try #require(asked["line"] as? String))
        #expect(request.repositories == ["octo/app"] && request.hosts.map(\.name) == ["vps"] && request.duration == 3_600)
        #expect(asked["carriedForward"] as? [String] == ["repositories", "hosts"], "nothing was named, so all of it was carried forward")
        #expect((asked["hosts"] as? [[String: String]])?.first?["user"] == "deploy")

        // Signed by some other phone, then by the enrolled one.
        let wrong = try LeaseApproval(nonce: request.nonce, signature: TestApprovalKey().sign(Data(LeaseApproval.message(for: request)))).line
        #expect(try service.control(SocketServer.approvals, ["op": "approve", "line": wrong])["ok"] as? Bool == false)
        let right = try LeaseApproval(nonce: request.nonce, signature: service.phoneKey.sign(Data(LeaseApproval.message(for: request)))).line
        let approved = try service.control(SocketServer.approvals, ["op": "approve", "line": right])
        #expect(approved["until"] as? Int == request.until)
        #expect(try service.control(SocketServer.approvals, ["op": "approve", "line": right])["ok"] as? Bool == false, "an approval works once")
        #expect((try service.control(SocketServer.approvals, ["op": "status"])["lease"] as? [String: Any])?["approvedBy"] as? String == "phone")

        // What the socket in the sandbox can't ask for.
        #expect(try service.control(SocketServer.approvals, ["op": "request", "repositories": ["octo/secret"]])["ok"] as? Bool == false)
        #expect(try service.control(SocketServer.approvals, ["op": "request", "hosts": ["elsewhere"]])["ok"] as? Bool == false)
        #expect(try service.control(SocketServer.approvals, ["op": "request", "seconds": 8 * 86_400])["ok"] as? Bool == false)
        #expect(try service.control(SocketServer.approvals, ["op": "request", "seconds": true])["ok"] as? Bool == false)
    }

    @Test func eachSocketRefusesTheOthersRequests() throws {
        let service = try RunningService()
        // Management requests on the approvals socket, which a sandbox can reach.
        for op in ["lease-start", "lease-end", "lock", "phone-add", "phone-remove"] {
            let answer = try service.control(SocketServer.approvals, ["op": op, "repositories": ["octo/app"], "line": "x"])
            #expect(answer["ok"] as? Bool == false, "\(op) on approvals.sock")
        }
        #expect(try service.control(SocketServer.approvals, ["op": "status"])["unlocked"] as? Bool == true, "none of them locked the service")
        // Control messages on the signing socket are not SSH agent messages.
        let connection = try UnixConnection.connect(path: service.path(SocketServer.signing))
        try connection.writeFrame(Array(#"{"op":"lease-start","repositories":["octo/app"]}"#.utf8))
        #expect(try connection.readFrame() == SSHAgentResponse.failure)
        connection.close()
        // SSH agent messages on the control sockets end the connection without an answer.
        for socket in [SocketServer.approvals, SocketServer.management] {
            let other = try UnixConnection.connect(path: service.path(socket))
            try other.writeFrame([SSHAgentMessage.requestIdentities])
            #expect(try other.readFrame() == nil)
            other.close()
        }
        // The SSH agent requests Relocker doesn't serve: add a key, remove all keys, lock.
        for type: UInt8 in [17, 19, 22, 25] {
            #expect(try service.exchange([type, 0, 0, 0, 0]) == [SSHAgentResponse.failure])
        }
    }

    @Test func refusedPromptsStartNothingAndBackOff() throws {
        let service = try RunningService()
        service.hardware.refusePrompts = true
        for _ in 0..<3 {
            #expect(try service.control(SocketServer.management, ["op": "lease-start", "repositories": ["octo/app"]])["ok"] as? Bool == false)
        }
        #expect(service.hardware.reasons.count == 3)
        // The fourth doesn't reach the owner at all, even once prompts would be approved.
        service.hardware.refusePrompts = false
        let fourth = try service.control(SocketServer.management, ["op": "lease-start", "repositories": ["octo/app"]])
        #expect(fourth["ok"] as? Bool == false && service.hardware.reasons.count == 3)
        #expect(try service.control(SocketServer.approvals, ["op": "status"])["lease"] == nil)
    }

    @Test func thePersonalKeyPromptsAndSaysWhatFor() throws {
        let service = try RunningService()
        let answer = try service.exchange(service.signRequest(service.personal, signatureData()))
        #expect(answer[0].first == SSHAgentMessage.signResponse)
        #expect(service.hardware.reasons.last?.hasPrefix("sign a commit with my key. Asked ") == true)
        service.hardware.refusePrompts = true
        #expect(try service.exchange(service.signRequest(service.personal, signatureData())) == [SSHAgentResponse.failure])
    }

    @Test func removingTheIPhoneTakesTheSamePromptAsEnrollingIt() throws {
        let service = try RunningService()
        let management = SocketServer.management
        #expect(try service.control(management, ["op": "phone-remove"])["ok"] as? Bool == false, "there is none to remove")
        #expect(service.hardware.reasons.isEmpty, "and no prompt for that")
        try service.enrollPhone()

        service.hardware.refusePrompts = true
        #expect(try service.control(management, ["op": "phone-remove"])["ok"] as? Bool == false)
        #expect(try service.control(SocketServer.approvals, ["op": "status"])["phone"] as? String == "iPhone", "a refused prompt removes nothing")
        service.hardware.refusePrompts = false
        #expect(try service.control(management, ["op": "phone-remove"])["ok"] as? Bool == true)
        let reason = try #require(service.hardware.reasons.last)
        #expect(reason.hasPrefix("stop an iPhone from approving agent leases (iPhone: iPhone). Code "))
        #expect(try service.control(SocketServer.approvals, ["op": "status"])["phone"] == nil)
    }

    @Test func changesAskedForByAnAIAgentAreTurnedAway() throws {
        let agent = [ProcessStep(pid: 50, name: "relocker"), ProcessStep(pid: 40, name: "zsh"), ProcessStep(pid: 30, name: "claude"), ProcessStep(pid: 20, name: "Terminal")]
        let service = try RunningService(ranBy: agent)
        let management = SocketServer.management
        let line = try PhoneApprovalKey.line(publicKey: service.phoneKey.publicKey)
        let changes: [[String: Any]] = [
            ["op": "lease-start", "repositories": ["octo/app"]], ["op": "phone-add", "line": line, "name": "iPhone"], ["op": "phone-remove"],
            ["op": "unlock"], ["op": "key-new", "name": "k", "kind": "agentSSH"], ["op": "key-remove", "name": "my key"],
            ["op": "host-add", "name": "h", "address": "a.example", "hostKey": "ssh-rsa AAAA"], ["op": "host-remove", "name": "vps"],
            ["op": "github-import", "appId": "1", "installationId": "2", "keyFile": "/nonexistent", "repositories": ["octo/app"]]
        ]
        for change in changes {
            let answer = try service.control(management, change)
            #expect(answer["ok"] as? Bool == false, "\(change["op"] ?? "")")
            #expect((answer["error"] as? String)?.contains("asked for by an AI agent (claude, pid 30)") == true, "\(change["op"] ?? "")")
        }
        // No prompt was raised for any of them, and nothing changed.
        #expect(service.hardware.reasons.isEmpty)
        #expect(service.core.status().lease == nil && service.core.status().phoneName == nil)

        // Looking, and taking access away, stay open to an agent. So does asking for the iPhone's approval.
        #expect(try service.control(management, ["op": "status"])["ok"] as? Bool == true)
        #expect(try service.control(management, ["op": "keys"])["ok"] as? Bool == true)
        #expect(try service.control(SocketServer.approvals, ["op": "status"])["ok"] as? Bool == true)
        #expect(try service.control(management, ["op": "lease-end"])["ok"] as? Bool == true)

        // The same requests from your own terminal go through to their prompts.
        let own = try RunningService(ranBy: [ProcessStep(pid: 50, name: "relocker"), ProcessStep(pid: 40, name: "zsh"), ProcessStep(pid: 20, name: "Terminal")])
        #expect(try own.control(management, ["op": "lease-start", "repositories": ["octo/app"]])["ok"] as? Bool == true)
        #expect(own.hardware.reasons.last?.contains(". Asked from Terminal") == true)
    }

    @Test func theCommandChecksWhoIsListening() throws {
        // The service in this very process is the same build as the client: it passes.
        let service = try RunningService()
        #expect(try ServiceClient.send(["op": "status"], to: service.path(SocketServer.management), checkingListener: true)["ok"] as? Bool == true)

        // Another program listening where the service's socket should be gets nothing sent to it.
        let folder = "/tmp/rl-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let impostor = Process(), heard = Pipe()
        impostor.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
        impostor.arguments = ["-lU", folder + "/" + SocketServer.management]
        impostor.standardOutput = heard
        try impostor.run()
        defer { impostor.terminate() }
        for _ in 0..<100 where !FileManager.default.fileExists(atPath: folder + "/" + SocketServer.management) { usleep(20_000) }
        #expect(throws: ListenerMismatch.self) {
            _ = try ServiceClient.send(["op": "lease-start", "repositories": ["octo/app"]], to: folder + "/" + SocketServer.management, checkingListener: true)
        }
        impostor.terminate()
        impostor.waitUntilExit()
        #expect(heard.fileHandleForReading.availableData.isEmpty)
    }

    @Test func theSocketFolderMustBePrivate() throws {
        let open = "/tmp/rl-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: open, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
        defer { try? FileManager.default.removeItem(atPath: open) }
        let service = try RunningService()
        #expect(throws: SocketError.self) { try SocketServer(directory: open, core: service.core) }
        // The sockets themselves are for this user only.
        let mode = try FileManager.default.attributesOfItem(atPath: service.path(SocketServer.management))[.posixPermissions] as? Int
        #expect(mode == 0o600)
    }
}
