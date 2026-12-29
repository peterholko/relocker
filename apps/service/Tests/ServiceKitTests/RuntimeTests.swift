import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases
import Testing
@testable import ServiceKit

final class MemoryBinding: BindingSecretStore {
    var secret: [UInt8]?
    func read() throws -> [UInt8]? { secret }
    func create() throws -> [UInt8] {
        secret = Encoding.randomBytes(32)
        return secret!
    }
}

extension ServiceRuntime {
    /// A server by its host key blob, at an address the test doesn't use, signed in to as `user`.
    @discardableResult
    func addHost(
        name: String, hostKey: [UInt8], user: String? = "deploy", keyName: String?, caller: Caller, announce: (String) -> Void
    ) throws -> (key: KeyRecord, host: PinnedHost) {
        var reader = SSHReader(hostKey)
        let type = (try? reader.text()) ?? "ssh-unknown"
        return try addHost(
            name: name, address: "server.example", user: user, hostKey: "\(type) \(Data(hostKey).base64EncodedString())", keyName: keyName, caller: caller,
            announce: announce)
    }
}

extension Protection {
    /// For tests: nothing needs a prompt, and none may appear. Agent keys keep their real protection.
    /// The tests also run with the screen locked and nobody at the Mac, so their unlock key isn't
    /// tied to an unlocked screen.
    private static func runsWithScreenLocked(_ protection: Protection) -> Protection {
        var protection = protection
        protection.unlockNeedsUnlockedScreen = false
        return protection
    }

    static let unattended = runsWithScreenLocked(Protection(personal: .open, approvalShort: .open, approvalLong: .open, unlock: .open, allowsPrompts: false))
    /// As `unattended`, but changes to keys and long leases need the password prompt, which can't appear: so they are refused.
    static let unanswered = runsWithScreenLocked(Protection(personal: .open, approvalShort: .open, approvalLong: .password, unlock: .open, allowsPrompts: false))
}

/// A service on disk in a temporary folder, with this Mac's Secure Enclave behind it. It can be
/// "restarted" by making a new runtime over the same files.
private final class Installed {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-runtime-\(UUID().uuidString)")
    let binding = MemoryBinding()
    let anchor = MemoryAnchor()
    let clock = TestClock()
    let vps = TestServer(name: "vps")
    var protection = Protection.unattended
    var paths: ServicePaths { ServicePaths(sockets: folder.path, state: folder.appendingPathComponent("state")) }

    init(setUp: Bool = true) throws {
        if setUp { try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: protection) }
    }

    deinit { try? FileManager.default.removeItem(at: folder) }

    func start(companion: PromptCompanion = NoCompanion()) -> ServiceRuntime {
        ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: protection, macName: "Mac mini", clock: clock, companion: companion)
    }

    /// A sign-in to `server` as ssh would ask for it, on a connection the server has proved itself on.
    func signIn(_ runtime: ServiceRuntime, with key: KeyRecord, to server: TestServer) -> Result<[UInt8], SignRefusal> {
        var connection = ConnectionState()
        _ = connection.bind(server.bind(sessionID: sessionID(7)))
        return runtime.core.sign(
            keyBlob: key.publicBlob, data: signInData(session: sessionID(7), keyBlob: key.publicBlob, hostKey: server.blob), flags: 0,
            connection: connection, caller: "a test")
    }
}

@Suite(.enabled(if: RealEnclave.works), .serialized) struct RuntimeTests {
    @Test func aLeasedAgentSignsInWithAKeyHeldInTheSecureEnclave() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let installed = try Installed()
        let runtime = installed.start()
        #expect(!runtime.core.status().isUnlocked)
        #expect(throws: LeaseError.self) { try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in }) }

        try runtime.unlock(caller: "a test")
        var codes: [String] = []
        let deploy = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { codes.append($0) })
        let commits = try runtime.createKey(name: "commits", kind: .agentSigning, caller: "a test", announce: { codes.append($0) })
        let added = try runtime.addHost(name: "vps", hostKey: installed.vps.blob, keyName: nil, caller: "a test", announce: { codes.append($0) })
        #expect(added.host == installed.vps.pinned && codes.count == 3)
        try runtime.core.setRepositories(["octo/app"])
        let withHost = try runtime.core.key(named: "deploy")

        // No lease yet: the key exists and is refused.
        #expect(installed.signIn(runtime, with: withHost, to: installed.vps) == .failure(.noLease))
        // Cover both the server and repository before using the SSH and signing agent keys.
        _ = try runtime.core.startLease(repositories: ["octo/app"], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { _ in })
        let signature = try installed.signIn(runtime, with: withHost, to: installed.vps).get()
        #expect(HostKey.verify(keyBlob: deploy.publicBlob, signature: signature, data: signInData(session: sessionID(7), keyBlob: deploy.publicBlob, hostKey: installed.vps.blob)))
        let commit = try runtime.core.sign(keyBlob: commits.publicBlob, data: signatureData(), flags: 0, connection: ConnectionState(), caller: "a test").get()
        #expect(HostKey.verify(keyBlob: commits.publicBlob, signature: commit, data: signatureData()))
        // A server the key was never set up for.
        #expect(throws: (any Error).self) { try installed.signIn(runtime, with: withHost, to: TestServer(name: "vps")).get() }
    }

    @Test func lockingForgetsEverythingAndARestartReadsItBack() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let installed = try Installed()
        var runtime = installed.start()
        try runtime.unlock(caller: "a test")
        _ = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in })
        _ = try runtime.addHost(name: "vps", hostKey: installed.vps.blob, keyName: "deploy", caller: "a test", announce: { _ in })
        let phone = TestApprovalKey()
        _ = try runtime.core.enrollPhone(keyLine: try PhoneApprovalKey.line(publicKey: phone.publicKey), name: "iPhone", caller: "a test", announce: { _, _ in })
        let deploy = try runtime.core.key(named: "deploy")
        _ = try runtime.core.startLease(repositories: [], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { _ in })
        #expect((try? installed.signIn(runtime, with: deploy, to: installed.vps).get()) != nil)

        runtime.lock()
        #expect(!runtime.core.status().isUnlocked && runtime.core.holdings.keys.isEmpty)
        #expect((try? installed.signIn(runtime, with: deploy, to: installed.vps).get()) == nil)
        // On disk there is nothing to read: no key name, no server, no handle in the clear.
        let sealed = try Data(contentsOf: installed.paths.sealedState)
        #expect(sealed.range(of: Data("deploy".utf8)) == nil && sealed.range(of: Data("vps".utf8)) == nil)

        // A new process over the same files.
        runtime = installed.start()
        try runtime.unlock(caller: "a test")
        #expect(runtime.core.holdings.keys == [deploy])
        #expect(runtime.core.status().phoneName == "iPhone")
        #expect(runtime.core.status().lease == nil, "a lease doesn't outlive a restart")
        // The iPhone can start the next one, and the same Secure Enclave key signs again.
        let request = try runtime.core.makeRequest(repositories: nil, hostNames: ["vps"], seconds: nil, caller: "a test")
        let approval = try LeaseApproval(nonce: request.nonce, signature: phone.sign(Data(LeaseApproval.message(for: request)))).line
        _ = try runtime.core.accept(approvalLine: approval, caller: "a test")
        #expect((try? installed.signIn(runtime, with: deploy, to: installed.vps).get()) != nil)
    }

    @Test func anOlderCopyOfTheStateOrAnotherBuildIsRefused() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let installed = try Installed()
        let runtime = installed.start()
        try runtime.unlock(caller: "a test")
        _ = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in })
        _ = try runtime.addHost(name: "vps", hostKey: installed.vps.blob, keyName: nil, caller: "a test", announce: { _ in })
        let withServer = try Data(contentsOf: installed.paths.sealedState)
        try runtime.removeHost(name: "vps", keyName: nil, caller: "a test", announce: { _ in })
        runtime.lock()

        // Yesterday's file, in which the key could still reach the server.
        try withServer.write(to: installed.paths.sealedState)
        let restored = installed.start()
        #expect(throws: StateStoreError.self) { try restored.unlock(caller: "a test") }
        #expect(!restored.core.status().isUnlocked)

        // Another build has no way to this build's secret, so the service's key stays shut.
        let other = try Installed()
        let secret = other.binding.secret
        other.binding.secret = Encoding.randomBytes(32)
        #expect(throws: HardwareKeyError.self) { try other.start().unlock(caller: "a test") }
        other.binding.secret = nil
        #expect(throws: LeaseError.self) { try other.start().unlock(caller: "a test") }
        other.binding.secret = secret
        try other.start().unlock(caller: "a test")
    }

    @Test func aSetupFromBeforeTheUnlockKeyChangedKindIsNamedAsThat() throws {
        // No Secure Enclave is touched: the file is refused by its version, before anything is opened.
        let old = try Installed(setUp: false)
        try FileManager.default.createDirectory(at: old.paths.state, withIntermediateDirectories: true)
        try Data(#"{"version":1,"enclaveKey":"AA==","enclavePublic":[4],"ephemeralPublic":[4],"sealedKey":[1]}"#.utf8).write(to: old.paths.envelope)
        #expect(ServiceRuntime.isSetUp(old.paths), "the file is there")
        for attempt in [{ try ServiceRuntime.checkSetUp(old.paths) }, { try old.start().unlock(caller: "a test") }] {
            do {
                try attempt()
                Issue.record("an older build's setup was taken as this build's")
            } catch let error as LeaseError {
                #expect(error.description.contains("older build") && error.description.contains("is lost with its files"), "\(error)")
                #expect(error.description.contains(old.paths.state.path), "it says where the files are")
            }
        }
        // A newer one says to use that version, and doesn't suggest removing anything.
        try Data(#"{"version":3}"#.utf8).write(to: old.paths.envelope)
        #expect(throws: LeaseError("This Mac's Relocker service was set up by a newer version of Relocker. Use that version.")) { try ServiceRuntime.checkSetUp(old.paths) }
        // And a file that isn't one at all is called damaged.
        try Data("not json".utf8).write(to: old.paths.envelope)
        do {
            try ServiceRuntime.checkSetUp(old.paths)
            Issue.record("a damaged file passed")
        } catch let error as LeaseError {
            #expect(error.description.hasPrefix("The file that holds the service's key is damaged."))
        }
    }

    @Test func unlockingShowsTheWindowAndTakesItAway() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let installed = try Installed()
        let recorder = PromptRecorder()
        var codes: [String] = []

        // Another build's secret: the service's key doesn't open, and the window still goes.
        let secret = installed.binding.secret
        installed.binding.secret = Encoding.randomBytes(32)
        #expect(throws: HardwareKeyError.self) { try installed.start(companion: recorder).unlock(caller: "a test", announce: { codes.append($0) }) }
        #expect(recorder.events == ["show", "close"])
        #expect(recorder.shown.first?.kind == .unlock && recorder.shown.first?.code == codes.last)
        recorder.clear()

        installed.binding.secret = secret
        let runtime = installed.start(companion: recorder)
        try runtime.unlock(caller: "a test", announce: { codes.append($0) })
        #expect(runtime.core.status().isUnlocked)
        #expect(recorder.events == ["show", "close"])
        #expect(recorder.shown.first?.reason == "unlock itself. Code \(PromptRequest.grouped(codes.last ?? "")). Asked by a test")
        // Unlocked already: no prompt, and no window.
        recorder.clear()
        try runtime.unlock(caller: "a test")
        #expect(recorder.events.isEmpty)
    }

    @Test func setUpHappensOnceAndUnlockNeedsIt() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let fresh = try Installed(setUp: false)
        #expect(throws: LeaseError.self) { try fresh.start().unlock(caller: "a test") }
        try ServiceRuntime.setUp(paths: fresh.paths, binding: fresh.binding, anchor: fresh.anchor, protection: fresh.protection)
        #expect(throws: LeaseError.self) { try ServiceRuntime.setUp(paths: fresh.paths, binding: fresh.binding, anchor: fresh.anchor, protection: fresh.protection) }
        try ServiceRuntime.checkSetUp(fresh.paths)
        // The files are for this user only.
        for url in [fresh.paths.envelope, fresh.paths.sealedState] {
            #expect(try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int == 0o600)
        }
        let runtime = fresh.start()
        try runtime.unlock(caller: "a test")
        try runtime.unlock(caller: "a test")
        #expect(runtime.core.status().isUnlocked)
    }

    @Test func changesAreRefusedWhenTheirPromptGoesUnanswered() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let installed = try Installed(setUp: false)
        installed.protection = .unanswered
        try ServiceRuntime.setUp(paths: installed.paths, binding: installed.binding, anchor: installed.anchor, protection: installed.protection)
        let runtime = installed.start()
        try runtime.unlock(caller: "a test")
        // Each of these needs the password-only approval key, whose prompt can't appear here.
        #expect(throws: (any Error).self) { try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in }) }
        #expect(throws: (any Error).self) { try runtime.core.enrollPhone(keyLine: try PhoneApprovalKey.line(publicKey: TestApprovalKey().publicKey), name: "iPhone", caller: "a test", announce: { _, _ in }) }
        #expect(runtime.core.holdings.keys.isEmpty && runtime.core.holdings.phone == nil)
        // After three refused prompts no fourth is raised for a while, whatever it is for.
        #expect(throws: (any Error).self) { try runtime.createKey(name: "again", kind: .agentSigning, caller: "a test", announce: { _ in }) }
        #expect(throws: LeaseError.self) { try runtime.core.startLease(repositories: [], hostNames: [], seconds: 3_600, caller: "a test", announce: { _ in }) }
    }

    @Test func keysAndServersKeepToTheirRules() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        let installed = try Installed()
        let runtime = installed.start()
        try runtime.unlock(caller: "a test")
        #expect(throws: LeaseError.self) { try runtime.addHost(name: "vps", hostKey: installed.vps.blob, keyName: nil, caller: "a test", announce: { _ in }) }
        _ = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in })
        #expect(throws: LeaseError.self) { try runtime.createKey(name: "deploy", kind: .agentSigning, caller: "a test", announce: { _ in }) }
        _ = try runtime.createKey(name: "commits", kind: .agentSigning, caller: "a test", announce: { _ in })
        #expect(throws: LeaseError.self) { try runtime.addHost(name: "vps", hostKey: installed.vps.blob, keyName: "commits", caller: "a test", announce: { _ in }) }
        #expect(throws: LeaseError.self) { try runtime.addHost(name: "vps", hostKey: [0, 0, 0, 3, 1, 2, 3], keyName: nil, caller: "a test", announce: { _ in }) }
        // An agent SSH key signs in as one named account, so a server without one is refused.
        #expect(throws: LeaseError.self) { try runtime.addHost(name: "vps", hostKey: installed.vps.blob, user: nil, keyName: nil, caller: "a test", announce: { _ in }) }
        _ = try runtime.addHost(name: "vps", hostKey: installed.vps.blob, keyName: nil, caller: "a test", announce: { _ in })
        #expect(runtime.core.holdings.keys.first { $0.name == "deploy" }?.hosts.map(\.user) == ["deploy"])
        // The same server under another name, and another server under the same name.
        #expect(throws: LeaseError.self) { try runtime.addHost(name: "vps2", hostKey: installed.vps.blob, keyName: nil, caller: "a test", announce: { _ in }) }
        #expect(throws: LeaseError.self) { try runtime.addHost(name: "vps", hostKey: TestServer(name: "x").blob, keyName: nil, caller: "a test", announce: { _ in }) }

        try runtime.removeKey(name: "deploy", caller: "a test", announce: { _ in })
        #expect(runtime.core.holdings.keys.map(\.name) == ["commits"])
        #expect(throws: LeaseError.self) { try runtime.removeKey(name: "deploy", caller: "a test", announce: { _ in }) }
        #expect(throws: LeaseError.self) { try runtime.core.startLease(repositories: [], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { _ in }) }
    }
}

/// Runs a program and returns what it printed, or nil if it failed.
private func run(_ path: String, _ arguments: [String]) -> String? {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = arguments
    let output = Pipe()
    process.standardOutput = output
    process.standardError = Pipe()
    guard (try? process.run()) != nil else { return nil }
    let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    return process.terminationStatus == 0 ? text : nil
}

@Suite(.enabled(if: RealEnclave.works), .serialized) struct RealSSHTests {
    /// The whole path with nothing stood in: the real service's sockets, a key in this Mac's
    /// Secure Enclave, the ssh settings the service writes, OpenSSH's own `ssh`, and a real `sshd`.
    @Test func sshSignsInThroughTheServiceWithAnEnclaveKey() throws {
        enclaveTurn.lock()
        defer { enclaveTurn.unlock() }
        // Socket paths are limited to 104 bytes, so the folder's path is kept short.
        let folder = "/tmp/rl-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let paths = ServicePaths(sockets: folder, state: URL(fileURLWithPath: folder + "/state"))
        let binding = MemoryBinding(), anchor = MemoryAnchor()
        try ServiceRuntime.setUp(paths: paths, binding: binding, anchor: anchor, protection: .unattended)
        let runtime = ServiceRuntime(paths: paths, binding: binding, anchor: anchor, protection: .unattended, macName: "Mac mini")
        // The built `relocker`, for the settings' ProxyCommand. Without it the settings connect directly.
        let built = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(".build/debug/relocker").path
        runtime.relockerPath = FileManager.default.isExecutableFile(atPath: built) ? built : nil
        let sockets = try SocketServer(directory: folder, core: runtime.core, manager: runtime)
        sockets.start()
        defer { sockets.stop() }
        try runtime.unlock(caller: "a test")
        let deploy = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "a test", announce: { _ in })

        // A server of our own, which accepts only the agent SSH key.
        #expect(run("/usr/bin/ssh-keygen", ["-q", "-t", "ecdsa", "-b", "384", "-N", "", "-f", folder + "/host"]) != nil)
        try (SSHSettings.publicLine(deploy) + "\n").write(toFile: folder + "/authorized_keys", atomically: true, encoding: .utf8)
        let port = Int.random(in: 44_000..<46_000)
        let server = Process()
        server.executableURL = URL(fileURLWithPath: "/usr/sbin/sshd")
        server.arguments = [
            "-D", "-e", "-f", "/dev/null", "-p", String(port), "-o", "ListenAddress=127.0.0.1", "-o", "HostKey=\(folder)/host",
            "-o", "AuthorizedKeysFile=\(folder)/authorized_keys", "-o", "StrictModes=no", "-o", "UsePAM=no", "-o", "PidFile=none",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no"
        ]
        server.standardError = Pipe()
        try server.run()
        defer { server.terminate() }
        Thread.sleep(forTimeInterval: 1)

        let hostKey = try String(contentsOfFile: folder + "/host.pub", encoding: .utf8)
        _ = try runtime.addHost(name: "vps", address: "127.0.0.1", port: port, user: NSUserName(), hostKey: hostKey, keyName: nil, caller: "a test", announce: { _ in })
        let ssh = ["-F", folder + "/" + SSHSettings.configFile, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "vps", "echo", "relocker-ok"]

        // The settings exist, but with no lease the key isn't even offered.
        #expect(FileManager.default.fileExists(atPath: folder + "/keys/deploy.pub"))
        #expect(run("/usr/bin/ssh", ssh) == nil)
        _ = try runtime.core.startLease(repositories: [], hostNames: ["vps"], seconds: 3_600, caller: "a test", announce: { _ in })
        #expect(run("/usr/bin/ssh", ssh) == "relocker-ok\n")
        // The lease names this account on that server. Another account there gets no signature.
        let asRoot = ["-F", folder + "/" + SSHSettings.configFile, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-l", "root", "vps", "echo", "relocker-ok"]
        #expect(run("/usr/bin/ssh", asRoot) == nil)
        // A server at the same address showing another host key is refused by ssh itself.
        var config = try String(contentsOfFile: folder + "/" + SSHSettings.configFile, encoding: .utf8)
        #expect(config.contains("StrictHostKeyChecking yes") && config.contains("ForwardAgent no") && config.contains("ControlPath none"))
        // And ssh is told to use nothing on a 256-bit curve: not for the server's key, the sign-in or the key exchange.
        let cryptoLines = config.split(separator: "\n").filter { $0.contains("HostKeyAlgorithms") || $0.contains("PubkeyAcceptedAlgorithms") || $0.contains("KexAlgorithms") }
        #expect(cryptoLines.count == 3)
        #expect(!cryptoLines.contains { $0.contains("nistp256") || $0.contains("ed25519") || $0.contains("curve25519-sha256") })
        // Ending the lease ends it for ssh too, and locking leaves the settings but no way to sign.
        runtime.core.lock(because: .ended)
        #expect(run("/usr/bin/ssh", ssh) == nil)
        config = try String(contentsOfFile: folder + "/" + SSHSettings.configFile, encoding: .utf8)
        #expect(config.contains("Host vps"))
    }
}
