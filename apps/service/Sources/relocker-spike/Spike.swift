import ServiceKit
import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// The S1 spike: each check answers one of the plan's go/no-go questions on this Mac. Nothing
/// here holds a real key, and every key it makes is thrown away.
enum Spike {
    enum Outcome: String {
        case pass = "PASS"
        case fail = "FAIL"
        /// Not a failure of the design: the check can't run in this build, or needs a person.
        case needs = "NEEDS"
        case info = "INFO"
    }

    struct Finding {
        let outcome: Outcome
        let name: String
        let detail: String
    }

    static func run(_ arguments: [String]) -> Int32 {
        let findings: [Finding]
        switch arguments.first {
        case "report":
            findings = identity() + enclave() + applicationPassword() + peer() + keychain(group: option("--group", in: arguments)) + loginKeychain() + xcode()
        case "identity": findings = identity()
        case "enclave": findings = enclave()
        case "app-password": findings = applicationPassword()
        case "peer": findings = peer()
        case "keychain": findings = keychain(group: option("--group", in: arguments))
        case "xcode": findings = xcode()
        case "login-keychain": findings = loginKeychain()
        case "keychain-leave": findings = keychainLeave(group: option("--group", in: arguments))
        case "keychain-take":
            findings = keychainTake(group: option("--group", in: arguments), expectRefusal: option("--expect", in: arguments) == "refused")
        case "keychain-clear": findings = keychainClear(group: option("--group", in: arguments))
        case "export-after-approval": findings = exportAfterApproval(group: option("--group", in: arguments))
        case "login-leave": findings = loginLeave()
        case "login-take": findings = loginTake(quiet: arguments.contains("--quiet"), expectRefusal: option("--expect", in: arguments) == "refused")
        case "login-clear": findings = loginClear()
        case "login-handoff":
            guard let newBuild = option("--to", in: arguments) else {
                print("login-handoff needs --to <the new build's relocker>")
                return 64
            }
            findings = loginHandoff(to: newBuild)
        case "login-receive": return loginReceive()
        case "serve-demo":
            print("serve-demo moved to relocker-harness, which is also the `relocker` command it is checked with.")
            return 64
        case "launch-file":
            // A launch file for scripts/check-launchd.sh: another name, and folders of its own.
            guard let label = option("--label", in: arguments), let sockets = option("--dir", in: arguments), let state = option("--state", in: arguments),
                let log = option("--log", in: arguments), let program = option("--program", in: arguments) ?? Bundle.main.executableURL?.resolvingSymlinksInPath().path,
                let file = try? LaunchAgent.file(program: program, log: log, label: label, folders: (sockets, state))
            else {
                print("launch-file needs --label, --dir, --state and --log, with absolute paths")
                return 64
            }
            print(file, terminator: "")
            return 0
        case "presence-probe": return arguments.contains("--untouched") ? SpikePresence.untouched() : SpikePresence.run()
        case "locked-run":
            guard let log = option("--log", in: arguments) else {
                print("locked-run needs --log <file>")
                return 64
            }
            return lockedRun(
                group: option("--group", in: arguments), log: log,
                minutes: option("--minutes", in: arguments).flatMap(Double.init) ?? 75,
                interval: option("--interval", in: arguments).flatMap(Double.init) ?? 30
            )
        case "peer-client":
            return peerClient(path: arguments.dropFirst().first ?? "")
        case "signing-socket":
            guard let directory = option("--dir", in: arguments) else {
                print("signing-socket needs --dir <folder>")
                return 64
            }
            let access: SigningSocketSpike.Access = arguments.contains("--watch") ? .watch : arguments.contains("--presence") ? .presence : .none
            return SigningSocketSpike.serve(directory: directory, access: access, timeout: option("--timeout", in: arguments).flatMap(TimeInterval.init))
        default:
            print("Unknown spike command. Run `relocker` for the list.")
            return 64
        }
        for finding in findings {
            print("\(finding.outcome.rawValue.padding(toLength: 5, withPad: " ", startingAt: 0)) \(finding.name)\(finding.detail.isEmpty ? "" : ": \(finding.detail)")")
        }
        return findings.contains { $0.outcome == .fail } ? 1 : 0
    }

    static func option(_ name: String, in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: name), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }

    static func attempt(_ name: String, _ body: () throws -> String) -> Finding {
        do {
            return Finding(outcome: .pass, name: name, detail: try body())
        } catch let failure as Expected {
            return Finding(outcome: failure.outcome, name: name, detail: failure.detail)
        } catch {
            return Finding(outcome: .fail, name: name, detail: "\(error)")
        }
    }

    struct Expected: Error {
        let outcome: Outcome
        let detail: String
    }

    static func hex(_ data: Data, limit: Int = 8) -> String {
        data.prefix(limit).map { String(format: "%02x", $0) }.joined()
    }

    static func statusText(_ status: OSStatus) -> String {
        "\(status) (\(SecCopyErrorMessageString(status, nil) as String? ?? "?"))"
    }

    // MARK: How this build is signed

    static func identity() -> [Finding] {
        var findings: [Finding] = []
        do {
            let own = try PeerIdentity.own()
            findings.append(Finding(outcome: .info, name: "This build", detail: own.summary + (own.cdHash.map { ", cdhash \(hex($0))…" } ?? "")))
            findings.append(Finding(outcome: own.hasHardenedRuntime ? .pass : .info, name: "Hardened runtime", detail: own.hasHardenedRuntime ? "on" : "off"))
            let debuggable = own.entitlements["com.apple.security.get-task-allow"] as? Bool ?? false
            findings.append(Finding(
                outcome: debuggable ? .fail : .pass,
                name: "No debugging entitlement",
                detail: debuggable ? "get-task-allow is set: any program running as you could read this build's memory" : ""
            ))
            let groups = own.entitlements["keychain-access-groups"] as? [String] ?? []
            findings.append(Finding(
                outcome: groups.isEmpty ? .needs : .pass,
                name: "Keychain access group",
                detail: groups.isEmpty ? "none: this build can't use keychain items restricted to your team" : groups.joined(separator: ", ")
            ))
            if let path = own.path {
                let bundle = URL(fileURLWithPath: path).deletingLastPathComponent().deletingLastPathComponent()
                let profile = bundle.appendingPathComponent("embedded.provisionprofile").path
                findings.append(Finding(outcome: .info, name: "Provisioning profile in the bundle", detail: FileManager.default.fileExists(atPath: profile) ? "present" : "absent"))
                findings.append(pathOwnership(of: path))
            }
        } catch {
            findings.append(Finding(outcome: .fail, name: "This build's signature", detail: "\(error)"))
        }
        return findings
    }

    /// Full mode needs every folder above the program to be root's and not writable by anyone else.
    static func pathOwnership(of path: String) -> Finding {
        var current = URL(fileURLWithPath: path).resolvingSymlinksInPath()
        var loose: [String] = []
        while current.path != "/" {
            var information = stat()
            if stat(current.path, &information) == 0, information.st_uid != 0 || information.st_mode & 0o022 != 0 {
                loose.append(current.path)
            }
            current = current.deletingLastPathComponent()
        }
        return Finding(
            outcome: loose.isEmpty ? .pass : .info,
            name: "Root-owned install path",
            detail: loose.isEmpty ? "" : "\(loose.count) folder(s) or files on the path aren't root's, starting with \(loose.last ?? "")"
        )
    }

    // MARK: Secure Enclave keys held by handle

    static func enclave() -> [Finding] {
        guard EnclaveKey.isAvailable else {
            return [Finding(outcome: .fail, name: "Secure Enclave", detail: "not available on this Mac")]
        }
        let message = Data("relocker spike".utf8)
        var key: EnclaveKey?
        return [
            Finding(outcome: .pass, name: "Secure Enclave", detail: "available"),
            attempt("A key with no presence requirement is created and signs with no prompt") {
                let started = Date()
                let created = try EnclaveKey.create()
                key = created
                let signature = try created.sign(message, context: EnclaveKey.silent())
                guard created.verifies(signature, for: message) else { throw Expected(outcome: .fail, detail: "the signature doesn't verify") }
                return String(format: "%.0f ms", Date().timeIntervalSince(started) * 1000)
            },
            attempt("The key works again from its handle alone") {
                guard let key else { throw Expected(outcome: .fail, detail: "no key") }
                let reloaded = EnclaveKey(handle: key.handle, publicPoint: key.publicPoint)
                guard reloaded.verifies(try reloaded.sign(message, context: EnclaveKey.silent()), for: message) else { throw Expected(outcome: .fail, detail: "the signature doesn't verify") }
                return "handle is \(key.handle.count) bytes"
            }
        ]
    }

    // MARK: A Secure Enclave key that also needs an application password

    static func context(password: String?) -> LAContext {
        let context = LAContext()
        // Never raise a prompt from a check: a refusal is the answer wanted.
        context.interactionNotAllowed = true
        if let password {
            _ = context.setCredential(Data(password.utf8), type: .applicationPassword)
        }
        return context
    }

    static func applicationPassword() -> [Finding] {
        guard EnclaveKey.isAvailable else { return [] }
        let message = Data("relocker spike".utf8)
        var key: EnclaveKey?
        return [
            attempt("A Secure Enclave key can require an application password") {
                key = try EnclaveKey.create(flags: [.applicationPassword], context: context(password: "the right one"))
                return ""
            },
            attempt("It signs, with no prompt, when given the right password") {
                guard let key else { throw Expected(outcome: .fail, detail: "no key") }
                guard key.verifies(try key.sign(message, context: context(password: "the right one")), for: message) else {
                    throw Expected(outcome: .fail, detail: "the signature doesn't verify")
                }
                return ""
            },
            attempt("It refuses a wrong password") {
                guard let key else { throw Expected(outcome: .fail, detail: "no key") }
                if (try? key.sign(message, context: context(password: "a wrong one"))) != nil {
                    throw Expected(outcome: .fail, detail: "it signed with a wrong password")
                }
                return ""
            },
            attempt("It refuses to sign with no password") {
                guard let key else { throw Expected(outcome: .fail, detail: "no key") }
                if (try? key.sign(message, context: context(password: nil))) != nil {
                    throw Expected(outcome: .fail, detail: "it signed with no password")
                }
                return ""
            }
        ]
    }

    // MARK: Who is on the other end of a socket

    static func scratchDirectory() throws -> String {
        // Unix socket paths are limited to 103 bytes, so the per-user temporary folder is used as it is.
        let path = (NSTemporaryDirectory() as NSString).appendingPathComponent("relocker-spike-\(getpid())")
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return path
    }

    static func peer() -> [Finding] {
        var findings: [Finding] = []
        do {
            let directory = try scratchDirectory()
            defer { try? FileManager.default.removeItem(atPath: directory) }
            let path = (directory as NSString).appendingPathComponent("peer.sock")
            let listener = try UnixListener(path: path)
            defer { listener.close() }

            let child = Process()
            child.executableURL = URL(fileURLWithPath: Bundle.main.executablePath ?? CommandLine.arguments[0])
            child.arguments = ["spike", "peer-client", path]
            try child.run()

            // The client stays connected until this side closes, as a real caller waiting for its
            // answer does: once a caller exits, its audit token matches no running code.
            let connection = try listener.accept()
            let token = try PeerIdentity.auditToken(ofPeer: connection.fd)
            let peer = try PeerIdentity.identity(for: token)
            let own = try PeerIdentity.own()

            findings.append(Finding(
                outcome: peer.pid == child.processIdentifier ? .pass : .fail,
                name: "The service reads its caller's audit token",
                detail: peer.summary
            ))
            findings.append(Finding(
                outcome: peer.cdHash != nil && peer.cdHash == own.cdHash ? .pass : .fail,
                name: "It can tell the caller is this same build",
                detail: ""
            ))
            if let cdHash = own.cdHash {
                let exact = "cdhash H\"\(cdHash.map { String(format: "%02x", $0) }.joined())\""
                let status = PeerIdentity.validity(token, requirement: exact)
                findings.append(Finding(
                    outcome: status == errSecSuccess ? .pass : .fail,
                    name: "A code requirement naming this build accepts the caller",
                    detail: status == errSecSuccess ? "" : "\(statusText(status)) for \(exact)"
                ))
            }
            // -67050 is "code failed to satisfy specified code requirement(s)": a refusal of this
            // caller, not a failure to look it up.
            let other = PeerIdentity.validity(token, requirement: "identifier \"com.example.somebody-else\"")
            findings.append(Finding(
                outcome: other == errSecCSReqFailed ? .pass : .fail,
                name: "A code requirement naming another program refuses the caller",
                detail: other == errSecCSReqFailed ? "" : "expected a refusal of the requirement, got \(statusText(other))"
            ))

            // The other direction: the command checking the service it connected to.
            if let frame = try connection.readFrame(), let reply = String(bytes: frame, encoding: .utf8) {
                let expected = "pid=\(getpid()) cdhash=\(own.cdHash.map { hex($0, limit: 32) } ?? "")"
                findings.append(Finding(
                    outcome: reply == expected ? .pass : .fail,
                    name: "The command reads the listener's audit token and sees this build",
                    detail: reply == expected ? "" : "got \(reply)"
                ))
            } else {
                findings.append(Finding(outcome: .fail, name: "The command reads the listener's audit token", detail: "no answer from the client"))
            }
            connection.close()
            child.waitUntilExit()
            let gone = PeerIdentity.validity(token, requirement: "anchor apple generic or not anchor apple generic")
            findings.append(Finding(
                outcome: gone == errSecSuccess ? .fail : .pass,
                name: "Once the caller has exited, its audit token is accepted by no requirement",
                detail: gone == errSecSuccess ? "a dead caller's token still passed" : ""
            ))
        } catch {
            findings.append(Finding(outcome: .fail, name: "Peer identification", detail: "\(error)"))
        }
        return findings
    }

    static func peerClient(path: String) -> Int32 {
        do {
            let connection = try UnixConnection.connect(path: path)
            defer { connection.close() }
            let listener = try PeerIdentity.identity(for: PeerIdentity.auditToken(ofPeer: connection.fd))
            try connection.writeFrame(Array("pid=\(listener.pid) cdhash=\(listener.cdHash.map { hex($0, limit: 32) } ?? "")".utf8))
            // Wait for the listener to hang up, so it can check this process while it still runs.
            _ = try? connection.read(exactly: 1)
            return 0
        } catch {
            FileHandle.standardError.write(Data("peer-client: \(error)\n".utf8))
            return 1
        }
    }

    // MARK: A developer account stored in Xcode

    static func xcode() -> [Finding] {
        // Xcode keeps the accounts added in its settings in its preferences. Only their number is
        // reported: the names are email addresses.
        let defaults = UserDefaults(suiteName: "com.apple.dt.Xcode")
        var accounts = 0
        for list in (defaults?.dictionary(forKey: "DVTDeveloperAccountManagerAppleIDLists") ?? [:]).values {
            accounts += (list as? [Any])?.count ?? 0
        }
        // Xcode also remembers the teams of accounts it has used, whether or not one is signed in now.
        let teams = (defaults?.dictionary(forKey: "IDEProvisioningTeamByIdentifier") ?? [:]).values.reduce(0) { $0 + (($1 as? [Any])?.count ?? 0) }
        let keyFolders = ["~/.appstoreconnect/private_keys", "~/private_keys", "~/.private_keys"].map { ($0 as NSString).expandingTildeInPath }
        let keyFiles = keyFolders.flatMap { (try? FileManager.default.contentsOfDirectory(atPath: $0)) ?? [] }.filter { $0.hasSuffix(".p8") }
        return [
            Finding(
                outcome: accounts == 0 ? .pass : .fail,
                name: "No developer account stored in Xcode",
                detail: accounts == 0
                    ? (teams == 0 ? "" : "it remembers \(teams) team(s) from earlier, which grants nothing: `xcodebuild -allowProvisioningUpdates` answers \"No Accounts\"")
                    : "\(accounts) stored: `xcodebuild -allowProvisioningUpdates` can make a signing identity for your team with no password"
            ),
            Finding(outcome: keyFiles.isEmpty ? .pass : .fail, name: "No App Store Connect API key files", detail: keyFiles.isEmpty ? "" : "\(keyFiles.count) found")
        ]
    }
}
