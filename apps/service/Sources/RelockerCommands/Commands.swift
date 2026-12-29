import ServiceKit
import Foundation

/// The commands that talk to the running service over its sockets. They hold no keys and decide
/// nothing: the service does both.
enum Commands {
    /// Returned for a command this file doesn't know, so that the caller prints the usage.
    static let unknown: Int32 = -1
    /// A refusal: locked, lease_required or scope_denied. A script can tell it from a command that
    /// ran and failed, which keeps its own status.
    static let refused: Int32 = 77
    /// The service didn't answer, or something other than this build of Relocker did.
    static let unavailable: Int32 = 69
    /// `relocker lease wait` gave up for now, and the request is still waiting: run it again.
    static let stillWaiting: Int32 = 75

    /// Why the last request to the service failed, as the word "relocker: <reason>: …" carries.
    static var lastReason: String?

    /// The exit status for the last failed request.
    static func failed() -> Int32 {
        switch lastReason {
        case "service_unavailable"?: return unavailable
        case nil: return 1
        default: return refused
        }
    }

    /// One line on standard error, "relocker: <reason>: <what happened>" when there is a reason.
    static func complain(_ message: String, reason: String? = nil) {
        let text = message.hasPrefix("Relocker: ") ? String(message.dropFirst(10)) : message
        FileHandle.standardError.write(Data("relocker: \(reason.map { "\($0): " } ?? "")\(text)\n".utf8))
    }

    static var serviceFolder: String {
        ProcessInfo.processInfo.environment["RELOCKER_SERVICE_DIR"] ?? NSHomeDirectory() + "/Library/Application Support/Relocker/service"
    }

    static func socket(_ name: String) -> String { serviceFolder + "/" + name }

    static func list(_ name: String, in arguments: [String]) -> [String]? {
        CLIOptions.option(name, in: arguments).map { $0.split(separator: ",").map(String.init) }
    }

    /// "24h", "7d", "90m" as seconds.
    static func duration(_ text: String?) throws -> Int? {
        guard let text else { return nil }
        guard let unit = text.last, let count = Int(text.dropLast()), count > 0, let scale = ["m": 60, "h": 3_600, "d": 86_400][unit] else {
            throw SocketError("Write a length as a number and m, h or d: 90m, 24h, 7d.")
        }
        let (total, overflow) = count.multipliedReportingOverflow(by: scale)
        guard !overflow, total <= LeaseLimits.longest else {
            throw SocketError("A lease lasts at most 7 days.")
        }
        return total
    }

    /// The lease's length from `--for 24h` or `--until 2026-12-10T18:00` (this Mac's time zone).
    static func length(in arguments: [String]) throws -> Int? {
        if let text = CLIOptions.option("--until", in: arguments) {
            guard CLIOptions.option("--for", in: arguments) == nil else { throw SocketError("Give --for or --until, not both.") }
            let format = DateFormatter()
            format.locale = Locale(identifier: "en_US_POSIX")
            for pattern in ["yyyy-MM-dd'T'HH:mm", "yyyy-MM-dd HH:mm", "yyyy-MM-dd"] {
                format.dateFormat = pattern
                if let date = format.date(from: text) {
                    let seconds = Int(date.timeIntervalSinceNow)
                    guard seconds > 0 else { throw SocketError("\(text) has already passed.") }
                    return seconds
                }
            }
            throw SocketError("Write the end as 2026-12-10T18:00, or 2026-12-10 for the start of that day.")
        }
        return try duration(CLIOptions.option("--for", in: arguments))
    }

    static func until(_ seconds: Int) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(date: .abbreviated, time: .shortened)
    }

    /// "1 hour", "3 days", "90 minutes".
    static func lengthWords(_ seconds: Int) -> String {
        func counted(_ number: Int, _ unit: String) -> String { "\(number) \(unit)\(number == 1 ? "" : "s")" }
        if seconds > 0, seconds % 86_400 == 0 { return counted(seconds / 86_400, "day") }
        if seconds > 0, seconds % 3_600 == 0 { return counted(seconds / 3_600, "hour") }
        return counted(seconds / 60, "minute")
    }

    /// One JSON object on standard output, keys sorted, nothing else on that line.
    static func printJSON(_ object: [String: Any]) {
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data("{}".utf8)
        print(String(decoding: data, as: UTF8.self))
    }

    /// `relocker lease status --json`: a stable shape for scripts and agents. A successful query
    /// exits 0 whatever it finds: "state" is locked, no_lease or active. It holds no secret, no
    /// approval line and no token.
    static func statusJSON(_ status: [String: Any]) -> [String: Any] {
        let unlocked = status["unlocked"] as? Bool == true
        var object: [String: Any] = [
            "version": 1,
            "state": !unlocked ? "locked" : status["lease"] == nil ? "no_lease" : "active",
            "unlocked": unlocked,
            "keepsUnlockedWithScreen": status["keepsUnlockedWithScreen"] as? Bool ?? false,
            "phone": status["phone"] ?? NSNull(),
            "link": [
                "healthy": status["linkHealthy"] as? Bool ?? false,
                "secondsSinceCheckIn": status["secondsSinceCheckIn"] ?? NSNull()
            ] as [String: Any],
            "lease": NSNull(),
            "failedRevocations": status["failedRevocations"] as? Int ?? 0
        ]
        if let lease = status["lease"] as? [String: Any] {
            object["lease"] = [
                "repositories": lease["repositories"] ?? [],
                "hosts": lease["hosts"] ?? [],
                "until": lease["until"] ?? 0,
                "secondsLeft": lease["secondsLeft"] ?? 0,
                "approvedBy": lease["approvedBy"] as? String == "phone" ? "phone" : "mac"
            ] as [String: Any]
        }
        return object
    }

    /// What to do with a request that the iPhone hasn't got: the line, and where it goes.
    static func pasteInstructions(line: String, validFor: Int) -> String {
        """
        Copy this line into Relocker on your iPhone, under Settings > Approve Leases for a Mac. It is good for \(lengthWords((max(validFor, 60) + 59) / 60 * 60)).

        \(line)

        Check what the iPhone shows, approve it, and hand the approval line back with:
          relocker lease approve <approval line>
        """
    }

    /// What `relocker lease wait` makes of the service's answer. Nil means ask again.
    static func waited(_ progress: [String: Any]) -> (status: Int32, words: String, reason: String?)? {
        guard progress["unlocked"] as? Bool == true else {
            return (refused, "Relocker is locked, so no request is waiting. Unlock it and start a lease at the Mac.", "locked")
        }
        let failure = progress["failure"] as? String
        switch progress["state"] as? String {
        case "approved"?:
            return (0, "Approved on your iPhone. The lease runs until \(until(progress["until"] as? Int ?? 0)).", nil)
        case "declined"?:
            return (refused, "you declined the request on your iPhone. No lease was started.", "declined")
        case "waiting"?:
            let pasting = "The request can still be pasted: ask again with --paste."
            if let failure { return (1, "\(failure) \(pasting)", nil) }
            guard progress["sent"] as? Bool == true else { return (1, "that request wasn't sent to your iPhone. \(pasting)", nil) }
            return nil
        case "ranOut"?:
            return (1, "the request ran out with no answer. Ask again with `relocker lease renew`.", nil)
        case "dropped"?:
            // An approval that couldn't start a lease uses its request up. The reason says why.
            return (1, failure ?? "the request isn't waiting any more: a lease was started at the Mac, or what it asked for changed.", nil)
        default:
            return (1, "no request has been made. Make one with `relocker lease renew`.", nil)
        }
    }

    /// `relocker lease wait`: asks the service every second, on a new connection each time, since
    /// the approvals socket drops one that has been idle for ten.
    static func wait(seconds: Int) -> Int32 {
        let end = Date(timeIntervalSinceNow: TimeInterval(seconds))
        while true {
            guard let progress = ask(SocketServer.approvals, ["op": "progress"]) else { return failed() }
            if let outcome = waited(progress) {
                if outcome.status == 0 { print(outcome.words) } else { complain(outcome.words, reason: outcome.reason) }
                return outcome.status
            }
            guard Date() < end else {
                let left = ((progress["secondsLeft"] as? Int ?? 0) + 59) / 60
                print("No answer yet. The request is good for another \(left) minute\(left == 1 ? "" : "s"): run `relocker lease wait` again.")
                return stillWaiting
            }
            sleep(1)
        }
    }

    /// Four lines for a coding agent's own instructions (Codex's or Claude Code's), printed for
    /// you to read and paste. Relocker writes them nowhere.
    static let agentInstructions = """
        Use Relocker for SSH and GitHub access. Check relocker lease status first.
        Use relocker ssh <alias> <command> for the VPS and the configured helper for Git.
        If access is missing, tell me the exact host or repository, reason and duration.
        Stop on refusal. Do not look for alternate credentials or modify the sandbox.
        """

    static func left(_ seconds: Int) -> String {
        seconds >= 3_600 ? "\(seconds / 3_600) h \(seconds % 3_600 / 60) min" : "\(seconds / 60) min"
    }

    /// Sends one request and returns the service's answer, or prints why it failed and keeps the
    /// reason in `lastReason`.
    static func ask(_ socketName: String, _ request: [String: Any], interim: ([String: Any]) -> Void = { _ in }) -> [String: Any]? {
        lastReason = nil
        do {
            // Verify the listener on every control socket is this exact build of Relocker.
            let answer = try ServiceClient.send(request, to: socket(socketName), checkingListener: true, interim: interim)
            guard answer["ok"] as? Bool == true else {
                lastReason = answer["reason"] as? String
                complain(answer["error"] as? String ?? "the service refused.", reason: lastReason)
                return nil
            }
            return answer
        } catch let error as ListenerMismatch {
            lastReason = "service_unavailable"
            complain("\(error)", reason: lastReason)
            return nil
        } catch {
            lastReason = "service_unavailable"
            complain("the service can't be reached (\(error)). Is it running? `relocker doctor` says more.", reason: lastReason)
            return nil
        }
    }

    /// `relocker ssh …`: plain `ssh` with the settings the service wrote, and nothing else. It is
    /// only a shorter way to type `ssh -F <the service's ssh_config>`, so `scp -S` and
    /// `rsync -e` can use it too. Inside a sandbox, `ssh` stays inside it.
    static func ssh(_ arguments: [String]) -> Int32 {
        let config = socket(SSHSettings.configFile)
        guard FileManager.default.isReadableFile(atPath: config) else {
            complain("there are no ssh settings yet. Unlock the service and add a server with `relocker host add`.")
            return 1
        }
        if let refusal = sshRefusal(arguments, config: config) {
            complain(refusal.message, reason: refusal.reason)
            return refusal.reason == "service_unavailable" ? unavailable : refused
        }
        let command = ["/usr/bin/ssh", "-F", config] + arguments
        var pointers = command.map { strdup($0) } + [nil]
        execv(command[0], &pointers)
        FileHandle.standardError.write(Data("Relocker: ssh couldn't be started.\n".utf8))
        return 1
    }

    /// ssh's options that take a value, so the destination can be told from them.
    static let sshOptionsWithValues = Set("BbcDEeFIiJLlmOoPpQRSWw")

    /// The destination `ssh` would go to, as (user, host): the first argument that is neither an
    /// option nor an option's value. Nil when there is none.
    static func sshDestination(_ arguments: [String]) -> (user: String?, host: String)? {
        var user: String?
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            if argument == "--" { index += 1; break }
            guard argument.hasPrefix("-"), argument.count > 1 else { break }
            let letters = Array(argument.dropFirst())
            for (offset, letter) in letters.enumerated() where sshOptionsWithValues.contains(letter) {
                let attached = String(letters[(offset + 1)...])
                let value = attached.isEmpty ? (index + 1 < arguments.count ? arguments[index + 1] : nil) : attached
                if letter == "l" { user = value }
                if attached.isEmpty { index += 1 }
                break
            }
            index += 1
        }
        guard index < arguments.count else { return nil }
        let destination = arguments[index]
        if let at = destination.lastIndex(of: "@") {
            return (String(destination[..<at]), String(destination[destination.index(after: at)...]))
        }
        return (user, destination)
    }

    /// The servers the service's ssh settings name, and the account each signs in as.
    static func configuredServers(_ config: String) -> [String: String?] {
        var servers: [String: String?] = [:]
        var current: String?
        for line in ((try? String(contentsOfFile: config, encoding: .utf8)) ?? "").split(separator: "\n") {
            let words = line.split(separator: " ", omittingEmptySubsequences: true)
            guard let first = words.first else { continue }
            if first == "Host", words.count == 2 {
                current = String(words[1])
                servers[String(words[1])] = .some(nil)
            } else if first == "User", words.count == 2, let host = current {
                servers[host] = .some(String(words[1]))
            }
        }
        return servers
    }

    /// Why `relocker ssh` would be refused, said before ssh runs: ssh itself only reports that
    /// "signing failed". Nil when the lease covers it, or when the destination isn't one of the
    /// service's servers, which ssh then handles as it would anyway.
    static func sshRefusal(_ arguments: [String], config: String) -> (reason: String, message: String)? {
        guard let destination = sshDestination(arguments), let configured = configuredServers(config)[destination.host] else { return nil }
        let status: [String: Any]
        do {
            status = try ServiceClient.send(["op": "status"], to: socket(SocketServer.approvals), checkingListener: true)
        } catch {
            return ("service_unavailable", "the service can't be reached (\(error)). Is it running? `relocker doctor` says more.")
        }
        guard status["unlocked"] as? Bool == true else {
            return ("locked", "Relocker is locked. Unlock it at the Mac with `relocker unlock`, then start a lease.")
        }
        guard let lease = status["lease"] as? [String: Any] else {
            return ("lease_required", "no lease is running. Ask for \(destination.host) with `relocker lease renew --hosts \(destination.host)`, or start one at the Mac.")
        }
        let hosts = lease["hosts"] as? [[String: String]] ?? []
        guard let leased = hosts.first(where: { $0["name"] == destination.host }) else {
            return ("scope_denied", "the lease doesn't name \(destination.host). Ask for it with `relocker lease renew --hosts \(destination.host)`.")
        }
        let user = destination.user ?? configured
        if let user, let account = leased["user"], user != account {
            return ("scope_denied", "the lease lets agents in to \(destination.host) as \(account) only, not as \(user).")
        }
        return nil
    }

    /// What git, or `relocker exec`, gets from the service for one repository: a one-hour token.
    static func token(host: String, path: String) -> String? {
        ask(SocketServer.credentials, ["op": "get", "host": host, "path": path])?["password"] as? String
    }

    /// `relocker git-credential get`: git's credential helper. It reads what git wants on
    /// standard input and answers with a token for that one repository. It never stores anything.
    static func gitCredential(_ arguments: [String]) -> Int32 {
        // git also asks helpers to store and erase. There is nothing to store: tokens come fresh.
        guard arguments.first == "get" else { return 0 }
        var wanted: [String: String] = [:]
        while let line = readLine(), !line.isEmpty {
            let parts = line.split(separator: "=", maxSplits: 1).map(String.init)
            if parts.count == 2 { wanted[parts[0]] = parts[1] }
        }
        // Anything that isn't a repository on github.com over HTTPS is somebody else's to answer.
        guard wanted["protocol"] == "https", let host = wanted["host"], host.lowercased() == "github.com" else { return 0 }
        guard let path = wanted["path"] else {
            FileHandle.standardError.write(Data("Relocker: git didn't say which repository. Set credential.https://github.com.useHttpPath to true.\n".utf8))
            return 1
        }
        guard let token = token(host: host, path: path), !token.contains("\n"), !token.contains("\r") else { return failed() }
        print("username=x-access-token\npassword=\(token)")
        return 0
    }

    /// `relocker exec --github --repo owner/name -- command …`: runs one command with a token
    /// for that repository in GH_TOKEN and GITHUB_TOKEN, for tools like `gh`.
    static func exec(_ arguments: [String]) -> Int32 {
        guard let dashes = arguments.firstIndex(of: "--"), dashes + 1 < arguments.count else {
            FileHandle.standardError.write(Data("Relocker: relocker exec --github --repo owner/name -- command [arguments]\n".utf8))
            return 64
        }
        let own = Array(arguments[..<dashes])
        guard own.contains("--github"), let repository = CLIOptions.option("--repo", in: own) else {
            FileHandle.standardError.write(Data("Relocker: relocker exec --github --repo owner/name -- command [arguments]\n".utf8))
            return 64
        }
        guard let token = token(host: "github.com", path: repository) else { return failed() }
        let command = Array(arguments[(dashes + 1)...])
        // Say who gets it. The token is a real bearer token: the command, and anything it starts,
        // can use it for up to an hour, and a copy outlives a revocation that fails.
        FileHandle.standardError.write(Data(
            "relocker: a one-hour token for \(repository) goes to \((command[0] as NSString).lastPathComponent) and whatever it starts, in GH_TOKEN and GITHUB_TOKEN.\n".utf8))
        setenv("GH_TOKEN", token, 1)
        setenv("GITHUB_TOKEN", token, 1)
        var pointers = command.map { strdup($0) } + [nil]
        execvp(command[0], &pointers)
        FileHandle.standardError.write(Data("Relocker: \(command[0]) couldn't be started.\n".utf8))
        return 127
    }

    /// Prints what to put in Claude Code's settings, and never writes it anywhere. The servers
    /// come from the running service, so run it after `relocker host add`.
    static func sandboxConfig() -> Int32 {
        let folder = serviceFolder
        var addresses: [String] = []
        var signingKey: String?
        if let answer = try? ServiceClient.send(["op": "keys"], to: socket(SocketServer.management), checkingListener: true), answer["ok"] as? Bool == true {
            addresses = (answer["servers"] as? [[String: Any]] ?? []).compactMap { $0["address"] as? String }
            signingKey = (answer["keys"] as? [[String: Any]] ?? []).first { $0["kind"] as? String == "agentSigning" }?["publicKey"] as? String
        }
        let state = ServicePaths.standard.state.path, replaced = ServicePaths.standard.replaced.path
        // Your own credentials stay out of an agent's reach: SSH keys, cloud keys, saved git
        // passwords, and the sessions of gh and Wrangler, which can do far more than a lease.
        let ownCredentials = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.git-credentials", "~/.config/gh", "~/.wrangler", "~/Library/Preferences/.wrangler", state, replaced]
        let settings: [String: Any] = [
            "sandbox": [
                "enabled": true, "failIfUnavailable": true, "allowUnsandboxedCommands": false,
                "filesystem": ["denyRead": ownCredentials],
                "network": [
                    "allowedDomains": ["github.com", "api.github.com"] + addresses.sorted(),
                    "allowUnixSockets": [folder + "/" + SocketServer.signing, folder + "/" + SocketServer.approvals, folder + "/" + SocketServer.credentials]
                ] as [String: Any]
            ] as [String: Any],
            "permissions": ["deny": ["Edit(~/.ssh/**)"] + ownCredentials.map { $0.hasSuffix("credentials") ? "Read(\($0))" : "Read(\($0)/**)" }],
            // git signs commits by asking the agent named here, which is Relocker's signing socket.
            "env": ["SSH_AUTH_SOCK": folder + "/" + SocketServer.signing]
        ]
        let json = (try? JSONSerialization.data(withJSONObject: settings, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
        print("Put this in Claude Code's settings (~/.claude/settings.json, or a project's .claude/settings.json).")
        print("Relocker prints it and changes nothing itself. The management socket is left out on purpose.\n")
        print(json)
        print("\nAgents reach your servers with:\n  relocker ssh <server> [command]\nwhich is ssh -F \"\(folder)/\(SSHSettings.configFile)\".")
        if addresses.isEmpty { print("No servers are listed yet: unlock the service and add them with `relocker host add`, then run this again.") }
        let relocker = Bundle.main.executableURL?.resolvingSymlinksInPath().path ?? "relocker"
        print("""

            For pushing over HTTPS with one-hour tokens, in your git settings (the empty line first
            stops macOS's own helper from saving the tokens):
              git config --global credential.https://github.com.helper ''
              \(GitHelper.command(program: relocker))
              git config --global credential.https://github.com.useHttpPath true
            """)
        if let signingKey {
            print("\nFor signed commits, in the repository agents work in:\n  git config gpg.format ssh\n  git config user.signingkey 'key::\(signingKey)'\n  git config commit.gpgsign true")
        }
        return 0
    }

    /// Prints the code a prompt will show, as soon as the service sends it.
    static func showCode(_ interim: [String: Any]) {
        if let code = interim["code"] as? String { print("A system prompt will appear. Approve it only if it shows code \(PromptRequest.grouped(code)).") }
    }

    static func run(_ arguments: [String]) -> Int32 {
        do {
            switch (arguments.first, arguments.dropFirst().first) {
            case ("lease", "status"), ("phone", "list"):
                let json = arguments.contains("--json")
                guard let status = ask(SocketServer.approvals, ["op": "status"]) else {
                    // A status query that couldn't be made says so in JSON too, on standard output.
                    if json { printJSON(["error": lastReason ?? "service_unavailable"]) }
                    return failed()
                }
                if json {
                    printJSON(statusJSON(status))
                    return 0
                }
                if let lease = status["lease"] as? [String: Any] {
                    let repositories = (lease["repositories"] as? [String] ?? []).joined(separator: ", ")
                    let hosts = (lease["hosts"] as? [[String: String]] ?? []).map { "\($0["user"] ?? "?")@\($0["name"] ?? "?")" }.joined(separator: ", ")
                    print("Lease active until \(until(lease["until"] as? Int ?? 0)) (\(left(lease["secondsLeft"] as? Int ?? 0)) left).")
                    if !repositories.isEmpty { print("  Repositories: \(repositories)") }
                    if !hosts.isEmpty { print("  Servers: \(hosts)") }
                    print("  Approved \(lease["approvedBy"] as? String == "phone" ? "on your iPhone" : "at the Mac").")
                    print("  Agents keep working while the screen is locked.")
                } else if status["unlocked"] as? Bool == true {
                    print("No lease is running. Relocker is unlocked, so `relocker lease renew` can start one from your iPhone.")
                } else {
                    print("No lease is running, and Relocker is locked. Unlock it and start a lease at the Mac.")
                }
                if status["unlocked"] as? Bool == true {
                    if let seconds = status["secondsSinceCheckIn"] as? Int {
                        print("Last check-in with your server: \(left(seconds)) ago\(status["linkHealthy"] as? Bool == true ? "" : ". Leases over 24 hours wait for the next one").")
                    } else {
                        print("No check-in with your server since unlocking: the Mac isn't linked, or the server can't be reached. Leases over 24 hours need one.")
                    }
                }
                if let failures = status["failedRevocations"] as? Int, failures > 0 {
                    print("GitHub didn't confirm revoking \(failures) token\(failures == 1 ? "" : "s"). A copy works until it expires, within the hour of being made.")
                }
                if let phone = status["phone"] {
                    print("iPhone enrolled to approve leases: \(phone).")
                    if status["phoneTakesRequests"] as? Bool != true {
                        print("  It approves by copy and paste. To approve without, enroll it again with `relocker phone add`.")
                    }
                } else {
                    print("No iPhone is enrolled to approve leases.")
                }
                return 0

            case ("lease", "renew"):
                var request: [String: Any] = ["op": "request", "send": !arguments.contains("--paste")]
                if let repositories = list("--repos", in: arguments) { request["repositories"] = repositories }
                if let hosts = list("--hosts", in: arguments) { request["hosts"] = hosts }
                if let seconds = try length(in: arguments) { request["seconds"] = seconds }
                guard let answer = ask(SocketServer.approvals, request), let line = answer["line"] as? String else { return failed() }
                // The whole request, and what of it came from the last lease rather than this command.
                let carried = Set(answer["carriedForward"] as? [String] ?? [])
                let repositories = answer["repositories"] as? [String] ?? []
                let hosts = (answer["hosts"] as? [[String: String]] ?? []).map { "\($0["user"] ?? "?")@\($0["name"] ?? "?")" }
                print("This asks your iPhone for a lease of \(lengthWords(answer["seconds"] as? Int ?? 0)), until \(until(answer["until"] as? Int ?? 0)), for:")
                print("  Repositories: \(repositories.isEmpty ? "none" : repositories.joined(separator: ", "))\(carried.contains("repositories") && !repositories.isEmpty ? "  (carried forward from the last lease)" : "")")
                print("  Servers: \(hosts.isEmpty ? "none" : hosts.joined(separator: ", "))\(carried.contains("hosts") && !hosts.isEmpty ? "  (carried forward from the last lease)" : "")")
                for warning in answer["warnings"] as? [String] ?? [] { print("  Warning: \(warning)") }
                let validFor = answer["validFor"] as? Int ?? 0
                switch answer["delivery"] as? String {
                case "sent"?:
                    print("\nSent to Relocker on your iPhone. Open the app, read the list, and approve with Face ID.")
                    print("It is good for 10 minutes. `relocker lease wait` says when it is answered.")
                case "alreadyThere"?:
                    print("\nThis request is on your iPhone already, so it wasn't sent again. It is good for another \(lengthWords((max(validFor, 60) + 59) / 60 * 60)).")
                    print("Open Relocker there, or run `relocker lease wait`.")
                default:
                    if let why = answer["notSent"] as? String { print("\nIt wasn't sent to your iPhone. \(why)") }
                    print("\n" + pasteInstructions(line: line, validFor: validFor))
                }
                return 0

            case ("lease", "wait"):
                return wait(seconds: 90)

            case ("lease", "approve"):
                guard arguments.count == 3 else { throw SocketError("Give the approval line from your iPhone: relocker lease approve <line>") }
                guard let answer = ask(SocketServer.approvals, ["op": "approve", "line": arguments[2]]) else { return failed() }
                print("Approved. The lease runs until \(until(answer["until"] as? Int ?? 0)).")
                return 0

            case ("lease", "start"):
                var request: [String: Any] = ["op": "lease-start", "repositories": list("--repos", in: arguments) ?? [], "hosts": list("--hosts", in: arguments) ?? []]
                if let seconds = try length(in: arguments) { request["seconds"] = seconds }
                let answer = ask(SocketServer.management, request) { interim in
                    if let notes = interim["notes"] as? [String] {
                        print("Before you approve:")
                        notes.forEach { print("  - \($0)") }
                    }
                    if let code = interim["code"] as? String { print("Approve the prompt only if it shows code \(PromptRequest.grouped(code)).") }
                }
                guard let answer else { return failed() }
                print("The lease runs until \(until(answer["until"] as? Int ?? 0)). Agents keep working while the screen is locked.")
                return 0

            case ("lease", "end"):
                guard ask(SocketServer.management, ["op": "lease-end"]) != nil else { return failed() }
                print("The lease has ended and Relocker is locked.")
                return 0

            case ("lock", nil):
                guard ask(SocketServer.management, ["op": "lock"]) != nil else { return failed() }
                print("Relocker is locked.")
                return 0

            case ("phone", "add"):
                let pasted = arguments.count >= 3 && !arguments[2].hasPrefix("--") ? arguments[2] : nil
                var request: [String: Any] = ["op": "phone-add", "name": CLIOptions.option("--name", in: arguments) ?? "iPhone"]
                if let pasted {
                    request["line"] = pasted
                } else {
                    // Typed, not compared: it is what stops a server from putting its own keys in.
                    print("On your iPhone, open Relocker, then Settings > Approve Leases for a Mac. It shows a fingerprint of 20 letters and digits.")
                    print("Type it here: ", terminator: "")
                    fflush(stdout)
                    guard let typed = readLine(), !typed.trimmingCharacters(in: .whitespaces).isEmpty else { throw SocketError("No fingerprint was typed, so nothing was enrolled.") }
                    request["fingerprint"] = typed
                }
                let answer = ask(SocketServer.management, request) { interim in
                    if let fingerprint = interim["fingerprint"] as? String, let code = interim["code"] as? String {
                        print("This key's fingerprint is \(fingerprint).\nA system prompt will appear. Approve it only if it shows code \(PromptRequest.grouped(code)), and your iPhone shows that fingerprint.")
                    }
                }
                guard answer != nil else { return failed() }
                print(
                    pasted == nil
                        ? "The iPhone can now approve leases. Try it with `relocker lease renew`."
                        : "The iPhone can now approve leases by copy and paste. To approve without, enroll it again with `relocker phone add`, with nothing after it.")
                return 0

            case ("agent-instructions", nil):
                // Printed, never written: you decide where they go.
                print(agentInstructions)
                return 0

            case ("setup", nil):
                return ServiceCommand.setUp()

            case ("sandbox-config", _):
                return sandboxConfig()

            case ("github-app", "import"):
                guard let appID = CLIOptions.option("--app-id", in: arguments), let installation = CLIOptions.option("--installation-id", in: arguments),
                    let key = CLIOptions.option("--key", in: arguments), let repositories = list("--repos", in: arguments)
                else {
                    throw SocketError("relocker github-app import --app-id <number> --installation-id <number> --key <the .pem file from GitHub> --repos owner/a,owner/b")
                }
                // The service reads the key file itself, so the key is never sent over a socket.
                let keyFile = URL(fileURLWithPath: key).standardizedFileURL.path
                let request: [String: Any] = ["op": "github-import", "appId": appID, "installationId": installation, "keyFile": keyFile, "repositories": repositories]
                guard ask(SocketServer.management, request, interim: showCode) != nil else { return failed() }
                print("Imported. The service now holds the App's key, sealed with its state.\nDelete \(keyFile) yourself: Relocker doesn't delete your files.")
                return 0

            case ("service", nil):
                return ServiceCommand.run()

            case ("service", "launch-file"):
                // Printed, never written: the installer puts it in place. It asks a build that it
                // hasn't put in place yet, so it names the path the program will have.
                guard let program = CLIOptions.option("--program", in: arguments) ?? Bundle.main.executableURL?.resolvingSymlinksInPath().path else {
                    throw SocketError("This program's own path couldn't be found.")
                }
                print(try LaunchAgent.file(program: program, log: LaunchAgent.logFile(home: NSHomeDirectory())), terminator: "")
                return 0

            case ("doctor", nil):
                return DoctorCommand.run()

            case ("unlock", nil):
                let answer = ask(SocketServer.management, ["op": "unlock"]) { interim in
                    if let code = interim["code"] as? String {
                        print("A system prompt will ask for your Mac password. Approve it only if it shows code \(PromptRequest.grouped(code)), and only because you just ran this.")
                    }
                }
                guard answer != nil else { return failed() }
                print("Relocker's service is unlocked.")
                return 0

            case ("ssh", "list"), ("ssh", "pub"), ("host", "list"):
                guard let answer = ask(SocketServer.management, ["op": "keys"]), let keys = answer["keys"] as? [[String: Any]] else { return failed() }
                if arguments[1] == "pub" {
                    guard arguments.count == 3, let key = keys.first(where: { $0["name"] as? String == arguments[2] }) else {
                        throw SocketError("Name one of your keys: relocker ssh pub <name>")
                    }
                    print(key["publicKey"] as? String ?? "")
                    return 0
                }
                if keys.isEmpty { print("The service holds no keys, or is locked.") }
                let kinds = ["personal": "your own key", "agentSSH": "agent SSH key", "agentSigning": "agent signing key"]
                for key in keys {
                    print("\(key["name"] as? String ?? "?")  (\(kinds[key["kind"] as? String ?? ""] ?? "?"))")
                    for host in key["hosts"] as? [[String: String]] ?? [] {
                        let account = host["user"].map { "as \($0)" } ?? (key["kind"] as? String == "agentSSH" ? "no account recorded: add it again to lease it" : "")
                        print("    server \(host["name"] ?? "?")  \(account)  \(host["fingerprint"] ?? "")")
                    }
                }
                return 0

            case ("ssh", "new"):
                let kinds = ["personal": "personal", "agent-ssh": "agentSSH", "agent-signing": "agentSigning"]
                guard arguments.count >= 3, !arguments[2].hasPrefix("--"), let kind = CLIOptions.option("--kind", in: arguments).flatMap({ kinds[$0] }) else {
                    throw SocketError("Say the name and the kind: relocker ssh new <name> --kind personal | agent-ssh | agent-signing")
                }
                guard let answer = ask(SocketServer.management, ["op": "key-new", "name": arguments[2], "kind": kind], interim: showCode),
                    let key = answer["key"] as? [String: Any]
                else { return failed() }
                print("Made. Its public half, to put where it should be accepted:\n\(key["publicKey"] as? String ?? "")")
                return 0

            case ("ssh", "rm"):
                guard arguments.count == 3 else { throw SocketError("Name the key: relocker ssh rm <name>") }
                guard ask(SocketServer.management, ["op": "key-remove", "name": arguments[2]], interim: showCode) != nil else { return failed() }
                print("Removed. Take its public half off your servers and GitHub too.")
                return 0

            case ("host", "add"):
                // The server's public host key: a file, or the line itself (its type and base64).
                let usage = """
                    relocker host add <name> <user>@<address>[:<port>] [--key <key name>]
                          Relocker fetches the server's host key and holds it against what your own ssh knows.
                          An agent SSH key signs in as <user> only: use a limited account, such as deploy.
                      relocker host add <name> <host key file, or the key line> --address <host name or IP> --user <name> [--port 22] [--key <key name>]
                          You give the host key yourself, taken from the server (cat /etc/ssh/ssh_host_rsa_key.pub).
                    """
                guard arguments.count >= 4 else { throw SocketError("Give the server a name and where it is:\n  \(usage)") }
                let rest = Array(arguments[3...]).prefix { !$0.hasPrefix("--") }
                var line = rest.joined(separator: " ")
                var address = CLIOptions.option("--address", in: arguments)
                var port: Int?
                var user = CLIOptions.option("--user", in: arguments)
                if let text = CLIOptions.option("--port", in: arguments) {
                    guard let number = Int(text) else { throw SocketError("The port must be a number.") }
                    port = number
                }
                if address == nil {
                    // The short form: where the server is, and Relocker finds the key.
                    guard rest.count == 1, let destination = HostKeyLookup.destination(rest[0]) else { throw SocketError("Say where the server is:\n  \(usage)") }
                    let found = try HostKeyLookup.find(address: destination.address, port: port ?? destination.port, around: LocalSurroundings())
                    (line, address, port, user) = (found.line, destination.address, port ?? destination.port, user ?? destination.user)
                    print("\(destination.address) shows this host key (\(found.kind)):\n  \(found.fingerprint)")
                    switch found.standing {
                    case .knownToSSH:
                        print("It is the key your own ssh already knows this server by.")
                    case .unseen:
                        print("""
                            Your own ssh has no key of this kind for this server, so only the network vouches for it.
                            Before you approve, check it on the server: `ssh-keygen -lf \(found.fileOnServer)` should print the same SHA256.
                            """)
                    }
                    print("The prompt will show the same fingerprint.")
                } else if rest.count == 1, let contents = try? String(contentsOfFile: rest[0], encoding: .utf8) {
                    line = contents.split(separator: "\n").first.map(String.init) ?? ""
                }
                var request: [String: Any] = ["op": "host-add", "name": arguments[2], "hostKey": line, "address": address ?? ""]
                if let port { request["port"] = port }
                if let user { request["user"] = user }
                if let key = CLIOptions.option("--key", in: arguments) { request["key"] = key }
                guard let answer = ask(SocketServer.management, request, interim: showCode) else { return failed() }
                let key = answer["key"] as? String ?? "The key"
                print("\(key) can now sign in to \(arguments[2]) (\(answer["fingerprint"] as? String ?? "")), during a lease that names it.")
                // Getting the public half onto the server is the one step left, and the access the owner has today can do it.
                let tool = Bundle.main.executableURL?.resolvingSymlinksInPath().path ?? "relocker"
                let target = "\(user.map { $0 + "@" } ?? "")\(address ?? "")"
                print("""
                    If \(key)'s public key isn't on the server yet, this adds it, using the access you have today:
                      "\(tool)" ssh pub \(key) | ssh\(port.map { $0 == 22 ? "" : " -p \($0)" } ?? "") \(target) 'mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys'
                    """)
                return 0

            case ("host", "rm"):
                guard arguments.count >= 3 else { throw SocketError("Name the server: relocker host rm <name> [--key <key name>]") }
                var request: [String: Any] = ["op": "host-remove", "name": arguments[2]]
                if let key = CLIOptions.option("--key", in: arguments) { request["key"] = key }
                guard ask(SocketServer.management, request, interim: showCode) != nil else { return failed() }
                print("Removed.")
                return 0

            case ("phone", "rm"):
                guard ask(SocketServer.management, ["op": "phone-remove"], interim: showCode) != nil else { return failed() }
                print("No iPhone can approve leases now.")
                return 0

            default:
                return unknown
            }
        } catch {
            FileHandle.standardError.write(Data("Relocker: \(error)\n".utf8))
            return 64
        }
    }
}
