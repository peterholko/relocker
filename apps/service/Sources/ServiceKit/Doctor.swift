import Foundation

/// One thing `relocker doctor` has to say.
public struct DoctorFinding: Equatable {
    public enum Level: String {
        /// As it should be.
        case ok
        /// Worth knowing; nothing to do.
        case note
        /// Something to change. The detail says what.
        case fix
        /// Couldn't be looked at from here, so nothing is known either way. Not the same as ok.
        case unchecked
    }

    public let level: Level
    public let title: String
    public let detail: String

    public init(_ level: Level, _ title: String, _ detail: String = "") {
        self.level = level
        self.title = title
        self.detail = detail
    }
}

public struct DoctorSection: Equatable {
    public let name: String
    public let findings: [DoctorFinding]

    public init(_ name: String, _ findings: [DoctorFinding]) {
        self.name = name
        self.findings = findings
    }
}

/// What the doctor can look at. The real one reads this Mac; the tests describe another. It
/// only ever reads: the doctor changes nothing.
public protocol DoctorSurroundings {
    var home: String { get }
    var environment: [String: String] { get }
    /// A file's text, or nil if it can't be read as text.
    func read(_ path: String) -> String?
    /// The names in a folder, or nil if it can't be opened.
    func list(_ folder: String) -> [String]?
    func exists(_ path: String) -> Bool
    /// Where a path leads once its links are followed.
    func resolve(_ path: String) -> String
    func owner(_ path: String) -> (uid: UInt32, mode: UInt16)?
    /// Runs a program and gives its exit status and what it printed. Nil if it couldn't start.
    func run(_ tool: String, _ arguments: [String]) -> (status: Int32, output: String)?
    /// A stored preference, by its domain (a name, or a plist's path without `.plist`) and key.
    func preference(_ domain: String, _ key: String) -> Any?
    /// What an access control list on the path allows. "It has none" and "it couldn't be read" are
    /// different answers: nothing is known about the second.
    func accessList(_ path: String) -> AccessList
}

/// What an access control list says about who may change a file or folder.
public enum AccessList: Equatable, Sendable {
    /// It has no list, or one that lets nobody write, add, delete or change anything.
    case harmless
    case letsOthersWrite
    case unreadable
}

/// Why a path isn't known to be root's alone to change.
public struct LoosePath: Equatable, CustomStringConvertible, Sendable {
    public enum Reason: Equatable, Sendable { case changeable, unknown }
    public let path: String
    public let reason: Reason

    public init(_ path: String, _ reason: Reason) {
        self.path = path
        self.reason = reason
    }

    public var description: String {
        reason == .changeable ? "\(path) can be changed by someone other than root" : "who can change \(path) couldn't be read"
    }
}

/// What the running service said about itself, for the doctor.
public struct ServiceReport: Equatable {
    public var isSetUp: Bool
    public var isRunning: Bool
    public var isUnlocked: Bool
    public var leaseUntil: Int?
    /// Secure Enclave calls the service gave up on that still haven't returned.
    public var enclaveWaiting: Int
    public var startsAtLogin: Bool
    /// The public halves of the keys the service holds, as `authorized_keys` would list them.
    public var publicKeys: [String]
    /// The program the launch file starts at login, when there is one.
    public var launchProgram: String?
    /// This command's own program, links followed.
    public var ownPath: String?
    /// Something answers on the service's socket, but not this exact build.
    public var otherBuildAnswers = false
    /// The mode the running service says it is in.
    public var mode: ModeSummary?
    public var repositories: [String]
    /// The link to your server, as the unlocked service describes it.
    public var link: Link?

    public struct Link: Equatable {
        public var origin: String
        public var isComplete: Bool
        /// What the last check-in found, in the service's words. Nil before the first.
        public var checkIn: String?
        /// When that was, in seconds since 1970.
        public var checkInAt: Int?

        public init(origin: String, isComplete: Bool, checkIn: String?, checkInAt: Int? = nil) {
            self.origin = origin
            self.isComplete = isComplete
            self.checkIn = checkIn
            self.checkInAt = checkInAt
        }
    }

    public init(
        isSetUp: Bool = false, isRunning: Bool = false, isUnlocked: Bool = false, leaseUntil: Int? = nil, enclaveWaiting: Int = 0,
        startsAtLogin: Bool = false, publicKeys: [String] = [], repositories: [String] = [], link: Link? = nil
    ) {
        self.link = link
        self.isSetUp = isSetUp
        self.isRunning = isRunning
        self.isUnlocked = isUnlocked
        self.leaseUntil = leaseUntil
        self.enclaveWaiting = enclaveWaiting
        self.startsAtLogin = startsAtLogin
        self.publicKeys = publicKeys
        self.repositories = repositories
    }
}

/// `relocker doctor`: a read-only look at this Mac for what would weaken Relocker's service. It
/// reports and says what to change, and changes nothing itself. It is a point-in-time check by
/// a program running as you: something else running as you could have changed what it sees.
public enum Doctor {
    // MARK: This build

    /// The mode this build runs in, and how it is signed. Full mode needs a signature by your
    /// team, the keychain access group, and an install only root can change. The doctor reads
    /// those; it doesn't try the keychain itself.
    public static func build(_ own: CodeIdentity?, around: DoctorSurroundings) -> [DoctorFinding] {
        guard let own else { return [DoctorFinding(.fix, "This build's signature couldn't be read", "Relocker can't tell what it is running as.")] }
        var findings: [DoctorFinding] = []
        var missing: [String] = []
        if own.teamID == nil || own.isAdHoc { missing.append("a signature by your developer team (this build is signed ad hoc)") }
        if !(own.entitlements["keychain-access-groups"] as? [String] ?? []).contains(where: { group in own.teamID.map { group.hasPrefix($0 + ".") } ?? false }) {
            missing.append("your team's keychain access group")
        }
        if let path = own.path {
            if let loose = loosePath(to: path, around: around) { missing.append("an install only root can change (\(loose))") }
        } else {
            missing.append("an install only root can change (where this program is couldn't be read)")
        }
        findings.append(missing.isEmpty
            ? DoctorFinding(.ok, "Full mode, by this build's signature and install")
            : DoctorFinding(.note, "Limited mode", "Full mode is missing: " + missing.joined(separator: "; ") + "."))
        findings.append(own.hasHardenedRuntime
            ? DoctorFinding(.ok, "Hardened runtime is on")
            : DoctorFinding(.fix, "Hardened runtime is off", "Another program running as you can load code into this build. Run the app that scripts/assemble.sh makes, not the binary in the build folder."))
        if own.entitlements["com.apple.security.get-task-allow"] as? Bool == true {
            findings.append(DoctorFinding(.fix, "This build can be debugged", "It carries get-task-allow, so any program running as you can read its memory. Don't hold real keys with it."))
        } else {
            findings.append(DoctorFinding(.ok, "No debugging entitlement"))
        }
        return findings
    }

    /// The topmost folder on the way to `path`, or the file itself, that isn't known to be root's
    /// alone to change: owned by someone else, writable by its group or everyone, or opened up by
    /// an access control list that lets someone write to it. A path whose owner or list can't be
    /// read counts too, because nothing is known about it. Links are followed first.
    public static func loosePath(to path: String, around: DoctorSurroundings) -> LoosePath? {
        var current = URL(fileURLWithPath: around.resolve(path))
        var loose: LoosePath?
        while current.path != "/" {
            let here = current.path
            if let owner = around.owner(here) {
                let list = around.accessList(here)
                if owner.uid != 0 || owner.mode & 0o022 != 0 || list == .letsOthersWrite {
                    loose = LoosePath(here, .changeable)
                } else if list == .unreadable {
                    loose = LoosePath(here, .unknown)
                }
            } else {
                loose = LoosePath(here, .unknown)
            }
            current = current.deletingLastPathComponent()
        }
        return loose
    }

    /// Whether the system-wide install is root's alone: the program that is running, the launch
    /// file that starts it, every folder above both, and that the one really starts the other.
    /// Anything that can't be read means no.
    public static func installIsLocked(program: String?, around: DoctorSurroundings, launchFile: String = LaunchAgent.systemPath) -> Bool {
        guard let program, loosePath(to: program, around: around) == nil, loosePath(to: launchFile, around: around) == nil else { return false }
        return around.read(launchFile).flatMap(LaunchAgent.program(in:)).map(around.resolve) == around.resolve(program)
    }

    /// What `relocker` means in a shell, from PATH. An alias or a shell function can't be seen
    /// from here, which is why the doctor prints the path to run it by.
    public static func command(ownPath: String?, around: DoctorSurroundings) -> [DoctorFinding] {
        guard let ownPath else { return [] }
        let own = around.resolve(ownPath)
        var findings = [DoctorFinding(.note, "Run Relocker by its full path", "\(own)\nA shell alias or function named relocker could stand in for it, and can't be seen from here.")]
        let folders = (around.environment["PATH"] ?? "").split(separator: ":").map(String.init)
        if let first = folders.map({ $0 + "/relocker" }).first(where: around.exists) {
            findings.append(around.resolve(first) == own
                ? DoctorFinding(.ok, "`relocker` on your PATH is this build")
                : DoctorFinding(.fix, "`relocker` on your PATH is another program", "\(first) comes first, and it isn't this build."))
        } else {
            findings.append(DoctorFinding(.note, "`relocker` isn't on your PATH", "Nothing to fix: run it by the path above."))
        }
        return findings
    }

    // MARK: Signing identities

    /// Whatever would let a program running as you sign a build as your team. Such a build could
    /// read Full mode's keychain items. Only numbers are reported: the names are yours.
    public static func signing(around: DoctorSurroundings) -> [DoctorFinding] {
        var findings: [DoctorFinding] = []
        if let listed = around.run("/usr/bin/security", ["find-identity", "-v", "-p", "codesigning"]) {
            let count = listed.output.split(separator: "\n").last.flatMap { Int($0.trimmingCharacters(in: .whitespaces).prefix { $0.isNumber }) } ?? 0
            findings.append(count == 0
                ? DoctorFinding(.ok, "No signing identity in your keychain search list")
                : DoctorFinding(
                    .fix, "\(count) signing identit\(count == 1 ? "y is" : "ies are") in your keychain search list",
                    "A program running as you may be able to sign as you with it. Keep it in a keychain of its own, locked, and outside the search list."))
        } else {
            findings.append(DoctorFinding(.note, "Signing identities weren't checked", "The security tool couldn't be run."))
        }
        if around.run("/usr/bin/security", ["find-generic-password", "-s", "com.apple.gke.notary.tool"])?.status == 0 {
            findings.append(DoctorFinding(.fix, "Notarization credentials are stored in your keychain", "notarytool can use them without asking. Remove them if you don't notarize from this Mac."))
        }
        let accounts = (around.preference("com.apple.dt.Xcode", "DVTDeveloperAccountManagerAppleIDLists") as? [String: Any] ?? [:]).values
            .reduce(0) { $0 + (($1 as? [Any])?.count ?? 0) }
        findings.append(accounts == 0
            ? DoctorFinding(.ok, "No developer account stored in Xcode")
            : DoctorFinding(
                .fix, "\(accounts) developer account\(accounts == 1 ? " is" : "s are") stored in Xcode",
                "xcodebuild can make a signing identity for your team with no password. Sign out in Xcode's settings when you aren't building for a device."))
        let keyFiles = ["/.appstoreconnect/private_keys", "/private_keys", "/.private_keys"]
            .flatMap { around.list(around.home + $0) ?? [] }.filter { $0.hasSuffix(".p8") }
        if !keyFiles.isEmpty {
            findings.append(DoctorFinding(.fix, "\(keyFiles.count) App Store Connect key file\(keyFiles.count == 1 ? "" : "s") on disk", "Any program running as you can read them. Keep them off this Mac, or in the vault."))
        }
        return findings
    }

    // MARK: SSH keys left on disk

    /// Whether a file's text is a private key, and whether a passphrase protects it.
    static func privateKey(_ text: String) -> (isKey: Bool, isProtected: Bool) {
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let begin = lines.first(where: { !$0.isEmpty }), begin.hasPrefix("-----BEGIN "), begin.hasSuffix("PRIVATE KEY-----") else { return (false, false) }
        if begin.contains("ENCRYPTED") || lines.contains(where: { $0.hasPrefix("Proc-Type:") && $0.contains("ENCRYPTED") }) { return (true, true) }
        guard begin.contains("OPENSSH") else { return (true, false) }
        // OpenSSH's own format names its cipher near the start: "none" means no passphrase.
        let body = lines.dropFirst().prefix { !$0.hasPrefix("-----") }.joined()
        let start = Data(base64Encoded: String(body.prefix(64))) ?? Data()
        let magic = Array("openssh-key-v1".utf8) + [0]
        guard start.count >= magic.count + 8, Array(start.prefix(magic.count)) == magic else { return (true, false) }
        let cipher = String(decoding: start.dropFirst(magic.count + 4).prefix(4), as: UTF8.self)
        return (true, cipher != "none")
    }

    public static func sshKeys(around: DoctorSurroundings, signingSocket: String) -> [DoctorFinding] {
        var findings: [DoctorFinding] = []
        let folder = around.home + "/.ssh"
        if let names = around.list(folder) {
            var found = 0
            for name in names.sorted() where !name.hasSuffix(".pub") && !["config", "known_hosts", "known_hosts.old", "authorized_keys"].contains(name) {
                guard let text = around.read(folder + "/" + name) else { continue }
                let key = privateKey(text)
                guard key.isKey else { continue }
                found += 1
                findings.append(DoctorFinding(
                    .fix, "~/.ssh/\(name) is a private key on disk",
                    key.isProtected
                        ? "It has a passphrase, but any program running as you can copy the file and guess at it."
                        : "It has no passphrase: any program running as you can copy it and use it."))
            }
            if found == 0 {
                findings.append(DoctorFinding(.ok, "No private key files in ~/.ssh"))
            } else {
                findings.append(DoctorFinding(
                    .note, "Retiring a key file",
                    "Make its replacement with `relocker ssh new`. Put the new public key wherever the old one is accepted. Check that you can sign in with it. Then remove the old public key there, and delete the file."))
            }
        } else if around.exists(folder) {
            findings.append(DoctorFinding(.unchecked, "~/.ssh couldn't be opened", "Run the doctor from your own terminal, outside any sandbox."))
        } else {
            findings.append(DoctorFinding(.ok, "No ~/.ssh folder"))
        }

        let socket = around.environment["SSH_AUTH_SOCK"]
        if socket == signingSocket {
            findings.append(DoctorFinding(.ok, "SSH_AUTH_SOCK points at Relocker's signing socket"))
        } else {
            findings.append(DoctorFinding(.note, "SSH_AUTH_SOCK points \(socket.map { "at \($0)" } ?? "nowhere")", "ssh and git ask that agent for keys unless a setting names Relocker's socket."))
            if let listed = around.run("/usr/bin/ssh-add", ["-l"]), listed.status == 0 {
                let count = listed.output.split(separator: "\n").count
                findings.append(DoctorFinding(.fix, "\(count) key\(count == 1 ? " is" : "s are") loaded in the system's ssh-agent", "Any program running as you can sign with \(count == 1 ? "it" : "them"). Empty the agent with `ssh-add -D` once Relocker holds the replacements."))
            } else {
                findings.append(DoctorFinding(.ok, "No keys loaded in the system's ssh-agent"))
            }
        }

        if let config = around.read(folder + "/config") {
            let shares = config.split(whereSeparator: \.isNewline).contains { line in
                let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" }).map { $0.lowercased() }
                return words.count >= 2 && words[0] == "controlmaster" && words[1] != "no"
            }
            findings.append(shares
                ? DoctorFinding(.fix, "~/.ssh/config shares connections (ControlMaster)", "A shared connection outlives the lease that opened it, and anything running as you can use it. Turn it off for servers that agents reach.")
                : DoctorFinding(.ok, "No shared SSH connections in ~/.ssh/config"))
        }
        return findings
    }

    // MARK: Keys on a 256-bit curve

    /// A key on a 256-bit curve, as the doctor names it.
    struct SmallCurve: Equatable {
        /// "Ed25519" or "P-256".
        let name: String
        let onSecurityKey: Bool
        var phrase: String { "\(name == "Ed25519" ? "an" : "a") \(name) key\(onSecurityKey ? " held on a security key" : "")" }
    }

    /// The 256-bit curve an SSH key type is on, or nil. A post-quantum hybrid that has Ed25519
    /// as one half isn't counted: its other half still holds.
    static func smallCurve(ofKeyType type: String) -> SmallCurve? {
        let name = type.lowercased()
        guard !name.contains("mldsa"), !name.contains("ml-dsa") else { return nil }
        if name.contains("25519") { return SmallCurve(name: "Ed25519", onSecurityKey: name.hasPrefix("sk-")) }
        if name.contains("nistp256") { return SmallCurve(name: "P-256", onSecurityKey: name.hasPrefix("sk-")) }
        return nil
    }

    /// The size of an RSA public key in bits, from its SSH blob.
    static func rsaBits(_ blob: [UInt8]) -> Int? {
        var reader = SSHReader(blob)
        guard (try? reader.text()) == "ssh-rsa", (try? reader.unsignedMpint()) != nil, let modulus = try? reader.unsignedMpint(), let first = modulus.first else { return nil }
        return modulus.count * 8 - first.leadingZeroBitCount
    }

    /// The public key in one line of a `.pub` file, `authorized_keys`, `known_hosts` or
    /// `ssh-add -L`. Whatever comes before it, options or host names, is skipped. A word only
    /// counts as a key's type when the key after it says the same type inside.
    static func publicKey(inLine line: String) -> (type: String, blob: [UInt8])? {
        let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        for (index, word) in words.enumerated() where index + 1 < words.count {
            guard let data = Data(base64Encoded: words[index + 1]), !data.isEmpty, (try? SSHReader(Array(data)).peekText()) == word else { continue }
            return (word, Array(data))
        }
        return nil
    }

    /// The key type inside a private key file in OpenSSH's own format, which carries its public
    /// half unencrypted even when a passphrase protects the rest.
    static func keyType(ofPrivateKey text: String) -> String? {
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let begin = lines.firstIndex(where: { !$0.isEmpty }), lines[begin] == "-----BEGIN OPENSSH PRIVATE KEY-----" else { return nil }
        // Enough of the file to reach the type: it comes before the key itself.
        var body = String(lines[(begin + 1)...].prefix { !$0.hasPrefix("-----") }.joined().prefix(1_024))
        body = String(body.prefix(body.count - body.count % 4))
        let magic = Array("openssh-key-v1".utf8) + [0]
        guard let start = Data(base64Encoded: body), start.count > magic.count, Array(start.prefix(magic.count)) == magic else { return nil }
        var reader = SSHReader(Array(start.dropFirst(magic.count)))
        // The cipher, how the passphrase is stretched and its settings, the number of keys, and
        // then the public key: its length, and its type first inside.
        guard (try? reader.string()) != nil, (try? reader.string()) != nil, (try? reader.string()) != nil, (try? reader.uint32()) != nil, (try? reader.uint32()) != nil else { return nil }
        return try? reader.text()
    }

    /// Keys of yours, and keys this Mac trusts, that are on a 256-bit curve: Ed25519 and P-256.
    /// Relocker makes none, and this finds the ones from before it.
    public static func smallCurveKeys(around: DoctorSurroundings, signingSocket: String) -> [DoctorFinding] {
        var findings: [DoctorFinding] = []
        let folder = around.home + "/.ssh"
        let names = (around.list(folder) ?? []).sorted()
        let notKeys = ["config", "known_hosts", "known_hosts.old", "authorized_keys"]

        func lines(_ text: String) -> [String] {
            text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") }
        }
        func curves(in text: String) -> [SmallCurve] {
            lines(text).compactMap { publicKey(inLine: $0) }.compactMap { smallCurve(ofKeyType: $0.type) }
        }
        /// "2 Ed25519, 1 P-256": how many of each kind were found.
        func tally(_ found: [SmallCurve]) -> String {
            ["Ed25519", "P-256"].compactMap { name in
                let count = found.filter { $0.name == name }.count
                return count == 0 ? nil : "\(count) \(name)"
            }.joined(separator: ", ")
        }

        // Your own keys: the public halves beside key files, and key files that have none.
        var own = 0
        for name in names where name.hasSuffix(".pub") {
            guard let text = around.read(folder + "/" + name), let key = lines(text).first.flatMap({ publicKey(inLine: $0) }) else { continue }
            if let curve = smallCurve(ofKeyType: key.type) {
                own += 1
                findings.append(DoctorFinding(.fix, "~/.ssh/\(name) is \(curve.phrase), on a 256-bit curve"))
            } else if let bits = rsaBits(key.blob), bits < 3_072 {
                findings.append(DoctorFinding(.note, "~/.ssh/\(name) is an RSA key of \(bits) bits", "That is under the 3072 bits the NSA's list asks of RSA. It isn't on a 256-bit curve."))
            }
        }
        for name in names where !name.hasSuffix(".pub") && !notKeys.contains(name) && !names.contains(name + ".pub") {
            guard let text = around.read(folder + "/" + name), let type = keyType(ofPrivateKey: text), let curve = smallCurve(ofKeyType: type) else { continue }
            own += 1
            findings.append(DoctorFinding(.fix, "~/.ssh/\(name) is \(curve.phrase), on a 256-bit curve"))
        }

        // Keys the system's ssh-agent is holding, which may come from anywhere.
        if around.environment["SSH_AUTH_SOCK"] != signingSocket, let listed = around.run("/usr/bin/ssh-add", ["-L"]), listed.status == 0 {
            let found = curves(in: listed.output)
            if !found.isEmpty {
                own += found.count
                findings.append(DoctorFinding(
                    .fix, "\(found.count) key\(found.count == 1 ? "" : "s") loaded in the system's ssh-agent \(found.count == 1 ? "is" : "are") on a 256-bit curve",
                    "\(tally(found)). `ssh-add -L` shows \(found.count == 1 ? "it" : "them"). A key here is often one of the files above."))
            }
        }
        if own > 0 {
            findings.append(DoctorFinding(
                .note, "Replacing a key on a 256-bit curve",
                "Relocker's own keys are P-384 keys in the Secure Enclave. Make the replacement with `relocker ssh new`. Put its public key wherever the old one is accepted: GitHub, and each server's authorized_keys. Check that you can sign in with it. Then remove the old public key there, and delete the old files here."))
        }

        // Keys of other machines that this Mac lets in.
        if let accepted = around.read(folder + "/authorized_keys") {
            let found = curves(in: accepted)
            if !found.isEmpty {
                findings.append(DoctorFinding(
                    .note, "\(found.count) key\(found.count == 1 ? "" : "s") in ~/.ssh/authorized_keys \(found.count == 1 ? "is" : "are") on a 256-bit curve",
                    "\(tally(found)). Each lets its holder sign in to this Mac while Remote Login is on. Replace each on the machine it belongs to, then here."))
            }
        }
        // And the keys this Mac knows servers by.
        if let known = around.read(folder + "/known_hosts") {
            let found = curves(in: known)
            if !found.isEmpty {
                findings.append(DoctorFinding(
                    .note, "\(found.count) server key\(found.count == 1 ? "" : "s") in ~/.ssh/known_hosts \(found.count == 1 ? "is" : "are") on a 256-bit curve",
                    "\(tally(found)). These are servers' own keys, not yours. On a server you run, make a P-384 host key (`ssh-keygen -t ecdsa -b 384`) or use its RSA one. The settings Relocker writes for `ssh` never accept a 256-bit host key."))
            }
        }

        if findings.isEmpty {
            if around.list(folder) == nil, around.exists(folder) {
                findings.append(DoctorFinding(.note, "~/.ssh couldn't be opened to look for keys on a 256-bit curve", "Run the doctor from your own terminal, outside any sandbox."))
            } else {
                findings.append(DoctorFinding(.ok, "No SSH key on a 256-bit curve in ~/.ssh or the system's ssh-agent"))
            }
        }
        return findings
    }

    // MARK: Claude Code's sandbox, and git

    private static func expand(_ path: String, home: String) -> String {
        path == "~" ? home : path.hasPrefix("~/") ? home + path.dropFirst(1) : path
    }

    public static func sandbox(around: DoctorSurroundings, serviceFolder: String, statePath: String) -> [DoctorFinding] {
        let file = around.home + "/.claude/settings.json"
        guard let text = around.read(file) else {
            return [DoctorFinding(.note, "Claude Code has no user settings file", "If you set its sandbox per project, compare those files with `relocker sandbox-config` yourself.")]
        }
        guard let settings = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            return [DoctorFinding(.fix, "~/.claude/settings.json isn't valid JSON", "Claude Code may be ignoring it.")]
        }
        guard let sandbox = settings["sandbox"] as? [String: Any] else {
            return [DoctorFinding(.fix, "Claude Code's sandbox isn't set up", "`relocker sandbox-config` prints what to put in \(file).")]
        }
        var findings: [DoctorFinding] = []
        func require(_ key: String, _ wanted: Bool, _ why: String) {
            findings.append(sandbox[key] as? Bool == wanted
                ? DoctorFinding(.ok, "sandbox.\(key) is \(wanted)")
                : DoctorFinding(.fix, "sandbox.\(key) should be \(wanted)", why))
        }
        require("enabled", true, "Without the sandbox, an agent's commands can read ~/.ssh and reach every socket.")
        require("failIfUnavailable", true, "Otherwise commands run unsandboxed when the sandbox can't start.")
        require("allowUnsandboxedCommands", false, "Otherwise a command that fails in the sandbox is retried outside it.")
        let denied = Set(((sandbox["filesystem"] as? [String: Any])?["denyRead"] as? [String] ?? []).map { expand($0, home: around.home) })
        // Setups the installer replaced are kept beside the state, and hold the same kind of files.
        let replaced = ServicePaths(sockets: serviceFolder, state: URL(fileURLWithPath: statePath)).replaced.path
        for path in [around.home + "/.ssh", statePath] + (around.exists(replaced) ? [replaced] : []) where !denied.contains(path) {
            findings.append(DoctorFinding(.fix, "The sandbox can read \(path)", "Add it to sandbox.filesystem.denyRead."))
        }
        if denied.contains(around.home + "/.ssh"), denied.contains(statePath) { findings.append(DoctorFinding(.ok, "The sandbox can't read ~/.ssh or Relocker's state")) }
        let sockets = Set(((sandbox["network"] as? [String: Any])?["allowUnixSockets"] as? [String] ?? []).map { expand($0, home: around.home) })
        if sockets.contains(serviceFolder + "/" + SocketServer.management) || sockets.contains(serviceFolder) {
            findings.append(DoctorFinding(.fix, "The sandbox can reach Relocker's management socket", "Take it out of sandbox.network.allowUnixSockets: agents must not be able to ask for changes."))
        } else {
            findings.append(DoctorFinding(.ok, "The management socket is out of the sandbox's reach"))
        }
        let missing = [SocketServer.signing, SocketServer.credentials, SocketServer.approvals].filter { !sockets.contains(serviceFolder + "/" + $0) }
        if !missing.isEmpty {
            findings.append(DoctorFinding(.note, "The sandbox can't reach \(missing.joined(separator: ", "))", "Agents in it can't use what that socket gives. `relocker sandbox-config` prints the lines."))
        }
        return findings
    }

    public static func git(around: DoctorSurroundings) -> [DoctorFinding] {
        guard let helpers = around.run("/usr/bin/git", ["config", "--global", "--get-all", "credential.https://github.com.helper"]) else {
            return [DoctorFinding(.unchecked, "git's settings weren't checked", "git couldn't be run.")]
        }
        var lines = helpers.output.components(separatedBy: "\n")
        if lines.last == "" { lines.removeLast() }
        guard helpers.status == 0, lines.contains(where: { $0.contains("relocker") && $0.contains("git-credential") }) else {
            return [DoctorFinding(.note, "git doesn't use Relocker's credential helper", "Agents can't push with one-hour tokens until it does. `relocker sandbox-config` prints the lines.")]
        }
        var findings: [DoctorFinding] = []
        if lines.contains(where: GitHelper.breaksAtASpace) {
            findings.append(DoctorFinding(
                .fix, "git can't start Relocker's credential helper", "Its path has a space in it and isn't quoted. `relocker sandbox-config` prints the line to use instead."))
        }
        findings.append(lines.first == ""
            ? DoctorFinding(.ok, "git's helper list for github.com starts empty")
            : DoctorFinding(.fix, "macOS's own helper will save Relocker's tokens", "Put an empty helper line first: git config --global credential.https://github.com.helper '' and then add Relocker's again."))
        let usesPath = around.run("/usr/bin/git", ["config", "--global", "--get", "credential.https://github.com.useHttpPath"])
        findings.append(usesPath?.output.trimmingCharacters(in: .whitespacesAndNewlines) == "true"
            ? DoctorFinding(.ok, "git tells the helper which repository it wants")
            : DoctorFinding(.fix, "git doesn't tell the helper which repository it wants", "Run: git config --global credential.https://github.com.useHttpPath true"))
        return findings
    }

    // MARK: Credentials any program running as you can use

    /// Names in the environment that hold a credential, by their usual names. Only the names are reported.
    static let tokenNames: Set<String> = [
        "GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY", "CF_API_TOKEN",
        "CF_API_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "NPM_TOKEN", "NODE_AUTH_TOKEN", "DIGITALOCEAN_ACCESS_TOKEN",
        "HCLOUD_TOKEN", "VERCEL_TOKEN", "NETLIFY_AUTH_TOKEN", "DOCKER_PASSWORD", "HF_TOKEN",
    ]

    static func looksLikeCredential(_ name: String) -> Bool {
        tokenNames.contains(name) || ["_TOKEN", "_API_KEY", "_SECRET", "_SECRET_KEY", "_PASSWORD", "_ACCESS_KEY"].contains { name.hasSuffix($0) }
    }

    /// What an agent running as you could use instead of asking Relocker: other SSH agents, git
    /// passwords saved in plain text, signed-in command-line tools, and tokens in the environment
    /// it inherits. Only names, paths and counts are shown: never a value.
    public static func credentials(around: DoctorSurroundings, signingSocket: String) -> [DoctorFinding] {
        var findings: [DoctorFinding] = []
        let home = around.home

        // Other SSH agents that ~/.ssh/config sends ssh to.
        if let config = around.read(home + "/.ssh/config") {
            let others = config.split(whereSeparator: \.isNewline).filter { line in
                // "IdentityAgent <path>", where the path may hold spaces inside quotes.
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard let gap = trimmed.firstIndex(where: { $0 == " " || $0 == "\t" || $0 == "=" }),
                    trimmed[..<gap].lowercased() == "identityagent" else { return false }
                let value = trimmed[gap...].trimmingCharacters(in: CharacterSet(charactersIn: " \t=")).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                let named = expand(value, home: home)
                return named != signingSocket && named.lowercased() != "none" && named != "SSH_AUTH_SOCK"
            }.count
            findings.append(others == 0
                ? DoctorFinding(.ok, "~/.ssh/config names no other SSH agent")
                : DoctorFinding(
                    .fix, "~/.ssh/config names another SSH agent (\(others) IdentityAgent line\(others == 1 ? "" : "s"))",
                    "ssh asks it for keys for the servers those lines cover, and any program running as you can ask it too. Keep keys agents mustn't use out of it, or keep agents' commands away from its socket."))
        }

        // git passwords and tokens saved where any program running as you can read them.
        if around.exists(home + "/.git-credentials") {
            findings.append(DoctorFinding(
                .fix, "~/.git-credentials keeps git passwords or tokens in plain text",
                "Any program running as you can read it. Revoke what it holds at its site, then delete the file."))
        }
        if let helpers = around.run("/usr/bin/git", ["config", "--global", "--get-all", "credential.helper"]), helpers.status == 0 {
            let named = helpers.output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            if named.contains(where: { $0.hasPrefix("store") }) {
                findings.append(DoctorFinding(.fix, "git saves passwords in plain text (credential.helper store)", "Remove that helper, and revoke what it saved."))
            }
            if named.contains(where: { $0.hasPrefix("osxkeychain") }) {
                findings.append(DoctorFinding(
                    .note, "git keeps passwords in your keychain (credential.helper osxkeychain)",
                    "Any program running as you can have git hand one over. For github.com, Relocker's lines put an empty helper first, which stops that."))
            }
        }

        // Signed-in command-line tools whose sessions sit in your home folder.
        let wrangler = [home + "/Library/Preferences/.wrangler/config/default.toml", home + "/.wrangler/config/default.toml", home + "/.config/.wrangler/config/default.toml"]
        for file in wrangler where around.exists(file) {
            guard let text = around.read(file) else {
                findings.append(DoctorFinding(.unchecked, "Wrangler's settings couldn't be read", file))
                continue
            }
            if text.contains("oauth_token") || text.contains("api_token") {
                findings.append(DoctorFinding(
                    .fix, "Wrangler is signed in to Cloudflare",
                    "\(file) holds its session. Any program running as you, agents included, can deploy with it and use what your Workers can reach. Sign out with `wrangler logout` when you aren't deploying, or deny the sandbox reading that folder."))
            }
        }
        let ghFolder = around.environment["GH_CONFIG_DIR"] ?? home + "/.config/gh"
        if let hosts = around.read(ghFolder + "/hosts.yml") {
            if hosts.contains("oauth_token:") {
                findings.append(DoctorFinding(.fix, "gh keeps its GitHub token in plain text", "\(ghFolder)/hosts.yml holds it. Any program running as you can read it."))
            } else if hosts.contains("user:") {
                findings.append(DoctorFinding(
                    .note, "gh is signed in to GitHub",
                    "Its token is in your keychain, and `gh auth token` hands it to any program running as you. It can do whatever your own account can: much more than a lease's one-hour, one-repository tokens."))
            }
        } else if around.exists(ghFolder + "/hosts.yml") {
            findings.append(DoctorFinding(.unchecked, "gh's settings couldn't be read", ghFolder + "/hosts.yml"))
        }

        // Credentials in the environment, which every program started from here inherits.
        let inherited = around.environment.keys.filter(looksLikeCredential).sorted()
        findings.append(inherited.isEmpty
            ? DoctorFinding(.ok, "No tokens in this shell's environment")
            : DoctorFinding(
                .fix, "\(inherited.count) credential\(inherited.count == 1 ? "" : "s") in this shell's environment: \(inherited.joined(separator: ", "))",
                "Every program started from this shell inherits \(inherited.count == 1 ? "it" : "them"), agents included. Unset \(inherited.count == 1 ? "it" : "them"), or start agents from a shell without \(inherited.count == 1 ? "it" : "them")."))
        return findings
    }

    // MARK: GitHub, through your own gh

    /// What the lease check can't see with the App's own token: the settings that only you may
    /// read. It asks through `gh`, as you, and only reads.
    public static func github(around: DoctorSurroundings, repositories: [String]) -> [DoctorFinding] {
        guard !repositories.isEmpty else {
            return [DoctorFinding(.note, "No repositories to check", "The service is locked or not running, or no GitHub App is imported.")]
        }
        let folders = (around.environment["PATH"] ?? "").split(separator: ":").map(String.init) + ["/opt/homebrew/bin", "/usr/local/bin"]
        guard let gh = folders.map({ $0 + "/gh" }).first(where: around.exists) else {
            return [DoctorFinding(.unchecked, "GitHub's settings weren't checked", "The gh tool isn't installed.")]
        }
        func ask(_ path: String) -> Any? {
            guard let answer = around.run(gh, ["api", path]), answer.status == 0 else { return nil }
            return try? JSONSerialization.jsonObject(with: Data(answer.output.utf8))
        }
        var findings: [DoctorFinding] = []
        for name in repositories {
            guard let repository = RepositoryName(name) else { continue }
            let base = "repos/\(repository.full)"
            let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
            guard let facts = ask(base) as? [String: Any], let branch = facts["default_branch"] as? String,
                !branch.isEmpty, branch.utf8.count <= 255,
                let escaped = branch.addingPercentEncoding(withAllowedCharacters: unreserved)
            else {
                findings.append(DoctorFinding(.unchecked, "\(name) couldn't be read through gh", "Is gh signed in, with access to it?"))
                continue
            }
            var open = (ask("\(base)/rules/branches/\(escaped)") as? [[String: Any]]).map(RepositoryRules.shortfalls) ?? ["its rules couldn't be read"]
            let classic = ask("\(base)/branches/\(escaped)/protection") != nil
            if let workflow = ask("\(base)/actions/permissions/workflow") as? [String: Any] {
                if workflow["can_approve_pull_request_reviews"] as? Bool == true { open.append("GitHub Actions may approve pull requests") }
                if workflow["default_workflow_permissions"] as? String == "write" { open.append("the default workflow token can write") }
            }
            let rulesets = ask("\(base)/rulesets") as? [[String: Any]] ?? []
            if !rulesets.contains(where: { $0["target"] as? String == "tag" && $0["enforcement"] as? String == "active" }) {
                open.append("no ruleset protects tags")
            }
            if open.isEmpty {
                findings.append(DoctorFinding(.ok, "\(name): nothing merges without your approval of the latest push"))
            } else {
                findings.append(DoctorFinding(
                    .fix, "\(name) falls short",
                    open.joined(separator: "; ") + "." + (classic ? " It also has branch protection of the older kind, which wasn't read: it may cover some of this." : "")))
            }
        }
        return findings
    }

    // MARK: This Mac

    public static func mac(around: DoctorSurroundings, publicKeys: [String]) -> [DoctorFinding] {
        var findings: [DoctorFinding] = []
        let vault = around.run("/usr/bin/fdesetup", ["status"])?.output ?? ""
        findings.append(vault.contains("FileVault is On")
            ? DoctorFinding(.ok, "FileVault is on")
            : vault.contains("FileVault is Off")
                ? DoctorFinding(.fix, "FileVault is off", "Without it, Relocker's sealed files and your keychain can be read from the disk of a stolen Mac. Turn it on in System Settings.")
                : DoctorFinding(.unchecked, "FileVault wasn't checked"))
        findings.append(around.preference("/Library/Preferences/com.apple.loginwindow", "autoLoginUser") == nil
            ? DoctorFinding(.ok, "Automatic login is off")
            : DoctorFinding(.fix, "Automatic login is on", "Whoever starts this Mac is signed in as you. Turn it off in System Settings, under Users & Groups."))
        if around.preference("/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates") as? Bool == true {
            findings.append(DoctorFinding(
                .fix, "macOS installs its updates by itself",
                "That restarts the Mac, and a restart ends the lease with no way to start one from your iPhone. Turn off \"Install macOS updates\" before you leave for days."))
        } else {
            findings.append(DoctorFinding(.ok, "macOS doesn't restart for updates by itself"))
        }
        if let services = around.run("/bin/launchctl", ["print-disabled", "system"])?.output,
            let line = services.split(separator: "\n").first(where: { $0.contains("\"com.openssh.sshd\"") }) {
            if line.contains("enabled") {
                findings.append(DoctorFinding(.note, "Remote Login is on", "Other machines can sign in to this Mac over SSH, with whatever ~/.ssh/authorized_keys accepts."))
            } else {
                findings.append(DoctorFinding(.ok, "Remote Login is off"))
            }
        }
        if let accepted = around.read(around.home + "/.ssh/authorized_keys") {
            let known = Set(publicKeys.compactMap { $0.split(separator: " ").dropFirst().first.map(String.init) })
            let entries = accepted.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") }
            let foreign = entries.filter { entry in !entry.split(separator: " ").contains { known.contains(String($0)) } }.count
            if foreign > 0 {
                findings.append(DoctorFinding(.note, "\(foreign) key\(foreign == 1 ? "" : "s") in ~/.ssh/authorized_keys that Relocker doesn't hold", "Each lets its holder sign in to this Mac while Remote Login is on. Remove any you don't recognise."))
            }
        }
        return findings
    }

    // MARK: The service

    public static func service(_ report: ServiceReport, now: Int) -> [DoctorFinding] {
        var findings: [DoctorFinding] = []
        guard report.isSetUp else {
            return [DoctorFinding(.note, "The service isn't set up on this Mac", "Run `relocker setup` when you want to use it. Until then there is nothing here to protect.")]
        }
        if report.otherBuildAnswers {
            findings.append(DoctorFinding(
                .note, "Another build of Relocker answers on the service's socket",
                "So this command asked it nothing. If you just updated Relocker, restart the service; if you are running a build from the build folder, use the installed app's program."))
        } else {
            findings.append(report.isRunning
                ? DoctorFinding(.ok, "The service is running" + (report.isUnlocked ? ", unlocked" : ", locked"))
                : DoctorFinding(.note, "The service isn't running", "Start it with `relocker service`, or install it to start when you log in."))
        }
        if let mode = report.mode {
            findings.append(mode.isFull
                ? DoctorFinding(.ok, "The service runs in Full mode", "Its secrets are in \(mode.group ?? "your team's keychain group"), it has used them since it started, and only root can change its program.")
                : DoctorFinding(.note, "The service runs in Limited mode", "Full mode still needs: " + mode.missing.joined(separator: "; ") + "."))
        }
        if let program = report.launchProgram {
            if !program.contains(".app/Contents/MacOS/") {
                findings.append(DoctorFinding(
                    .fix, "The launch file starts a program outside an app bundle",
                    "It should start the program inside Relocker Service.app, which carries its signature and icon. Install with scripts/install.sh."))
            } else if let own = report.ownPath, program != own {
                findings.append(DoctorFinding(
                    .fix, "The launch file starts another copy of Relocker",
                    "This command and the service it talks to must be the same build, or the command refuses to talk to it. Reinstall with scripts/install.sh --replace."))
            } else {
                findings.append(DoctorFinding(.ok, "The launch file starts this build's packaged program"))
            }
        }
        if report.isRunning {
            findings.append(report.startsAtLogin
                ? DoctorFinding(.ok, "It starts when you log in")
                : DoctorFinding(.note, "It doesn't start by itself", "After a restart of the Mac nothing runs until you start it."))
        }
        if let until = report.leaseUntil {
            let left = max(0, until - now)
            findings.append(DoctorFinding(.note, "A lease is running", "\(left / 3_600) h \(left % 3_600 / 60) min left. A restart of the Mac or the service ends it."))
        }
        if report.enclaveWaiting > 0 {
            findings.append(DoctorFinding(
                .fix, "The Secure Enclave has stopped answering \(report.enclaveWaiting) call\(report.enclaveWaiting == 1 ? "" : "s")",
                "Restart the service, which ends any lease. If it comes back after that, restart the Mac."))
        }
        if let link = report.link {
            if !link.isComplete {
                findings.append(DoctorFinding(.fix, "The link to \(link.origin) was never finished", "Run `relocker link \(link.origin)` again to give it the vault's key."))
            } else if link.checkIn == "ok", let at = link.checkInAt, now - at > LeaseLimits.healthyLink {
                findings.append(DoctorFinding(
                    .fix, "The last check-in with \(link.origin) was \((now - at) / 60) minutes ago",
                    "The service checks in every five minutes. Until it does again, removing this Mac in the web app may not reach it, and no lease over 24 hours can start."))
            } else if link.checkIn == "ok" {
                findings.append(DoctorFinding(.ok, "Linked to \(link.origin), and it answered the last check-in"))
            } else {
                findings.append(DoctorFinding(
                    .note, "Linked to \(link.origin)",
                    "Last check-in: \(link.checkIn ?? "none yet"). Until one succeeds, removing this Mac in the web app doesn't reach it, and a lease over 24 hours ends after six."))
            }
        } else if report.isRunning, report.isUnlocked {
            findings.append(DoctorFinding(
                .note, "Not linked to your vault",
                "Nothing reaches the web app's activity list, removing this Mac there does nothing here, and a lease over 24 hours ends after six. `relocker link` links it."))
        } else {
            findings.append(DoctorFinding(.unchecked, "The link to your vault can't be seen", "The service says nothing about it while it is locked or stopped."))
        }
        return findings
    }

    // MARK: The whole report

    public static func report(
        own: CodeIdentity?, service report: ServiceReport, serviceFolder: String, statePath: String, around: DoctorSurroundings, now: Int
    ) -> [DoctorSection] {
        [
            DoctorSection("This build", build(own, around: around) + command(ownPath: own?.path, around: around)),
            DoctorSection("The service", service(report, now: now)),
            DoctorSection("Signing as you", signing(around: around)),
            DoctorSection("SSH keys outside Relocker", sshKeys(around: around, signingSocket: serviceFolder + "/" + SocketServer.signing)),
            DoctorSection("Other credentials an agent could pick up", credentials(around: around, signingSocket: serviceFolder + "/" + SocketServer.signing)),
            DoctorSection("Keys on a 256-bit curve", smallCurveKeys(around: around, signingSocket: serviceFolder + "/" + SocketServer.signing)),
            DoctorSection("Claude Code's sandbox", sandbox(around: around, serviceFolder: serviceFolder, statePath: statePath)),
            DoctorSection("git", git(around: around)),
            DoctorSection("GitHub", github(around: around, repositories: report.repositories)),
            DoctorSection("This Mac", mac(around: around, publicKeys: report.publicKeys))
        ]
    }

    public static func render(_ sections: [DoctorSection]) -> String {
        var lines: [String] = []
        for section in sections where !section.findings.isEmpty {
            lines.append(section.name)
            for finding in section.findings {
                let mark = ["ok": "  ok  ", "note": " note ", "fix": " FIX  ", "unchecked": " n/a  "][finding.level.rawValue] ?? ""
                lines.append("\(mark) \(finding.title)")
                for detail in finding.detail.split(separator: "\n") where !detail.isEmpty { lines.append("        \(detail)") }
            }
            lines.append("")
        }
        let fixes = sections.flatMap(\.findings).filter { $0.level == .fix }.count
        let unchecked = sections.flatMap(\.findings).filter { $0.level == .unchecked }.count
        lines.append(fixes == 0 ? "Nothing to fix." : "\(fixes) thing\(fixes == 1 ? "" : "s") to fix, marked FIX above.")
        if unchecked > 0 {
            lines.append("\(unchecked) thing\(unchecked == 1 ? "" : "s") couldn't be checked, marked n/a: nothing is known about \(unchecked == 1 ? "it" : "them") either way.")
        }
        lines.append("The doctor changed nothing. It sees this Mac as a program running as you does, at this moment.")
        return lines.joined(separator: "\n")
    }
}

/// How git is told to run Relocker's credential helper. git gives the line to a shell, which would
/// split an unquoted path at a space, and the app's name has one.
public enum GitHelper {
    /// The setting's value: "!" makes it a shell command, with the program quoted.
    public static func value(program: String) -> String {
        var quoted = ""
        for character in program {
            if "\\\"$`".contains(character) { quoted.append("\\") }
            quoted.append(character)
        }
        return "!\"\(quoted)\" git-credential"
    }

    /// The command that adds it, to paste into a shell.
    public static func command(program: String) -> String {
        "git config --global --add credential.https://github.com.helper '" + value(program: program).replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Whether a helper line is Relocker's with a path that a shell would split.
    static func breaksAtASpace(_ line: String) -> Bool {
        guard line.hasPrefix("/"), let end = line.range(of: "/relocker git-credential") else { return false }
        return line[..<end.lowerBound].replacingOccurrences(of: "\\ ", with: "").contains(" ")
    }
}

/// This Mac, for the doctor.
public struct LocalSurroundings: DoctorSurroundings {
    public init() {}

    public var home: String { NSHomeDirectory() }
    public var environment: [String: String] { ProcessInfo.processInfo.environment }

    public func read(_ path: String) -> String? {
        // A key or a settings file is small. Anything larger isn't one, and isn't read.
        guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: 256 * 1024) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func list(_ folder: String) -> [String]? {
        try? FileManager.default.contentsOfDirectory(atPath: folder)
    }

    public func exists(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    public func resolve(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    }

    public func owner(_ path: String) -> (uid: UInt32, mode: UInt16)? {
        var information = stat()
        guard stat(path, &information) == 0 else { return nil }
        return (information.st_uid, information.st_mode)
    }

    public func run(_ tool: String, _ arguments: [String]) -> (status: Int32, output: String)? {
        let process = Process(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return nil }
        // Read as it runs, so that a long answer can't fill the pipe and stall the program.
        var data = Data()
        let read = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            data = output.fileHandleForReading.readDataToEndOfFile()
            read.signal()
        }
        // Nothing the doctor asks should take long. A program that hangs is stopped.
        if read.wait(timeout: .now() + 20) == .timedOut {
            process.terminate()
            return nil
        }
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    /// Reads the path's extended access control list, if it has one, as text, and looks for an
    /// "allow" entry that changes things. An entry for root alone wouldn't loosen anything, but
    /// lists are rare on these folders, so any such entry is reported. macOS answers "no such file"
    /// for a path without a list, and also for one that isn't there, so the path is looked up first.
    public func accessList(_ path: String) -> AccessList {
        var information = stat()
        guard lstat(path, &information) == 0 else { return .unreadable }
        errno = 0
        guard let acl = acl_get_link_np(path, ACL_TYPE_EXTENDED) else { return errno == ENOENT ? .harmless : .unreadable }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        guard let text = acl_to_text(acl, nil) else { return .unreadable }
        defer { acl_free(UnsafeMutableRawPointer(text)) }
        return Self.accessList(text: String(cString: text))
    }

    static func accessList(text: String) -> AccessList {
        let changes = ["write", "add_file", "add_subdirectory", "delete", "delete_child", "append", "writeattr", "writeextattr", "writesecurity", "chown"]
        let opens = text.split(separator: "\n").contains { entry in
            entry.split(separator: ":").contains("allow") && changes.contains { change in entry.contains(change) }
        }
        return opens ? .letsOthersWrite : .harmless
    }

    public func preference(_ domain: String, _ key: String) -> Any? {
        // A domain given as a path is the Mac's own settings file, read as it is.
        if domain.hasPrefix("/") { return NSDictionary(contentsOfFile: domain + ".plist")?[key] }
        return UserDefaults(suiteName: domain)?.object(forKey: key)
    }
}
