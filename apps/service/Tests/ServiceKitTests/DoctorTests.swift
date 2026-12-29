import Foundation
import Testing
@testable import ServiceKit

/// A Mac described by the test, for the doctor to look at.
private final class FakeMac: DoctorSurroundings {
    var home = "/Users/pat"
    var environment: [String: String] = ["PATH": "/usr/local/bin:/usr/bin"]
    var files: [String: String] = [:]
    var folders: [String: [String]] = [:]
    /// Folders that exist but can't be opened.
    var closed: Set<String> = []
    var owners: [String: (uid: UInt32, mode: UInt16)] = [:]
    var links: [String: String] = [:]
    var commands: [String: (status: Int32, output: String)] = [:]
    var preferences: [String: Any] = [:]
    private(set) var ran: [String] = []

    func read(_ path: String) -> String? { files[path] }
    func list(_ folder: String) -> [String]? { folders[folder] }
    func exists(_ path: String) -> Bool { files[path] != nil || folders[path] != nil || closed.contains(path) || links[path] != nil }
    func resolve(_ path: String) -> String { links[path] ?? path }
    func owner(_ path: String) -> (uid: UInt32, mode: UInt16)? { owners[path] }
    func run(_ tool: String, _ arguments: [String]) -> (status: Int32, output: String)? {
        let line = ([tool] + arguments).joined(separator: " ")
        ran.append(line)
        return commands[line]
    }
    func preference(_ domain: String, _ key: String) -> Any? { preferences["\(domain) \(key)"] }
    /// Folders whose access control list lets someone write to them.
    var openACLs: Set<String> = []
    /// Folders whose access control list can't be read.
    var unreadableACLs: Set<String> = []
    func accessList(_ path: String) -> AccessList { openACLs.contains(path) ? .letsOthersWrite : unreadableACLs.contains(path) ? .unreadable : .harmless }

    /// Makes a path and every folder above it root's alone, as Full mode's installer leaves them.
    func lock(_ path: String) {
        var current = URL(fileURLWithPath: path)
        while current.path != "/" {
            owners[current.path] = (0, 0o755)
            current = current.deletingLastPathComponent()
        }
    }
}

private let systemProgram = "/Library/Relocker/Relocker Service.app/Contents/MacOS/relocker"

private func titles(_ findings: [DoctorFinding], _ level: DoctorFinding.Level) -> [String] {
    findings.filter { $0.level == level }.map(\.title)
}

private func identity(team: String? = nil, adHoc: Bool = true, hardened: Bool = true, entitlements: [String: Any] = [:], path: String? = systemProgram) -> CodeIdentity {
    CodeIdentity(pid: 1, identifier: "relocker", teamID: team, cdHash: Data([1]), isAdHoc: adHoc, hasHardenedRuntime: hardened, path: path, entitlements: entitlements)
}

struct DoctorTests {
    private let service = "/Users/pat/Library/Application Support/Relocker/service"
    private let state = "/Users/pat/Library/Application Support/Relocker/state"

    @Test func tellsFullModeFromLimitedAndSaysWhatIsMissing() {
        let mac = FakeMac()
        mac.lock(systemProgram)
        let full = Doctor.build(identity(team: "TEAM123456", adHoc: false, entitlements: ["keychain-access-groups": ["TEAM123456.relocker"]]), around: mac)
        #expect(titles(full, .ok) == ["Full mode, by this build's signature and install", "Hardened runtime is on", "No debugging entitlement"])
        #expect(titles(full, .fix).isEmpty)

        // The same signature, installed where you can change it.
        mac.owners["/Library/Relocker/Relocker Service.app"] = (501, 0o755)
        let moved = Doctor.build(identity(team: "TEAM123456", adHoc: false, entitlements: ["keychain-access-groups": ["TEAM123456.relocker"]]), around: mac)
        #expect(moved.first?.title == "Limited mode")
        #expect(moved.first?.detail.contains("/Library/Relocker/Relocker Service.app can be changed by someone other than root") == true)
        #expect(moved.first?.detail.contains("signature") == false)

        // Another team's group is no help to this one, and an install that can't be found proves nothing.
        mac.lock(systemProgram)
        let foreign = Doctor.build(identity(team: "TEAM123456", adHoc: false, entitlements: ["keychain-access-groups": ["OTHERTEAM1.relocker"]]), around: mac)
        #expect(foreign.first?.title == "Limited mode" && foreign.first?.detail.contains("your team's keychain access group") == true)
        let lost = Doctor.build(identity(team: "TEAM123456", adHoc: false, entitlements: ["keychain-access-groups": ["TEAM123456.relocker"]], path: nil), around: mac)
        #expect(lost.first?.title == "Limited mode")

        // A build from the build folder: ad hoc, no hardened runtime, debuggable.
        let debug = Doctor.build(identity(hardened: false, entitlements: ["com.apple.security.get-task-allow": true]), around: mac)
        #expect(debug.first?.detail.contains("signed ad hoc") == true && debug.first?.detail.contains("keychain access group") == true)
        #expect(titles(debug, .fix) == ["Hardened runtime is off", "This build can be debugged"])
        #expect(titles(Doctor.build(nil, around: mac), .fix) == ["This build's signature couldn't be read"])
    }

    @Test func saysWhatRelockerMeansOnThePath() {
        let mac = FakeMac()
        let own = systemProgram
        #expect(titles(Doctor.command(ownPath: own, around: mac), .note).contains("`relocker` isn't on your PATH"))
        // A link on the PATH that leads to this build.
        mac.links["/usr/local/bin/relocker"] = own
        #expect(titles(Doctor.command(ownPath: own, around: mac), .ok) == ["`relocker` on your PATH is this build"])
        // Something else by that name comes first.
        mac.environment["PATH"] = "/Users/pat/bin:/usr/local/bin"
        mac.files["/Users/pat/bin/relocker"] = "#!/bin/sh"
        let shadowed = Doctor.command(ownPath: own, around: mac)
        #expect(titles(shadowed, .fix) == ["`relocker` on your PATH is another program"])
        #expect(shadowed.first?.detail.hasPrefix(own) == true)
    }

    @Test func countsWhatCouldSignAsYouWithoutNamingIt() {
        let mac = FakeMac()
        mac.commands["/usr/bin/security find-identity -v -p codesigning"] = (0, "     0 valid identities found\n")
        #expect(titles(Doctor.signing(around: mac), .ok) == ["No signing identity in your keychain search list", "No developer account stored in Xcode"])
        #expect(titles(Doctor.signing(around: mac), .fix).isEmpty)

        mac.commands["/usr/bin/security find-identity -v -p codesigning"] = (0, "  1) ABCDEF \"Apple Development: Pat Example (ABCDE12345)\"\n     1 valid identities found\n")
        mac.commands["/usr/bin/security find-generic-password -s com.apple.gke.notary.tool"] = (0, "keychain: …")
        mac.preferences["com.apple.dt.Xcode DVTDeveloperAccountManagerAppleIDLists"] = ["IDE.Prod": [["username": "pat@example.com"]]]
        mac.folders["/Users/pat/.appstoreconnect/private_keys"] = ["AuthKey_ABC.p8", "notes.txt"]
        let findings = Doctor.signing(around: mac)
        #expect(titles(findings, .fix) == [
            "1 signing identity is in your keychain search list", "Notarization credentials are stored in your keychain",
            "1 developer account is stored in Xcode", "1 App Store Connect key file on disk"
        ])
        // Names and addresses stay out of the report.
        #expect(!findings.contains { $0.title.contains("Pat") || $0.detail.contains("Pat") || $0.detail.contains("pat@") })
    }

    @Test func recognisesPrivateKeyFilesAsOpenSSHWritesThem() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-doctor-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        func make(_ name: String, _ arguments: [String]) throws -> String {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            process.arguments = ["-q", "-f", folder.appendingPathComponent(name).path] + arguments
            process.standardOutput = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            return try String(contentsOf: folder.appendingPathComponent(name), encoding: .utf8)
        }
        #expect(Doctor.privateKey(try make("plain", ["-t", "ed25519", "-N", ""])) == (true, false))
        #expect(Doctor.privateKey(try make("locked", ["-t", "ed25519", "-N", "a passphrase"])) == (true, true))
        #expect(Doctor.privateKey(try make("pem", ["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""])) == (true, false))
        #expect(Doctor.privateKey(try make("pem-locked", ["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "a passphrase"])) == (true, true))
        #expect(Doctor.privateKey(try String(contentsOf: folder.appendingPathComponent("plain.pub"), encoding: .utf8)) == (false, false))
        #expect(Doctor.privateKey("Host example\n  User pat\n") == (false, false))
        #expect(Doctor.privateKey("") == (false, false))
        // A key file cut short still counts as a key, and as unprotected: the careful way to be wrong.
        #expect(Doctor.privateKey("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n") == (true, false))
    }

    /// A public key line of the given type, with a key of the right shape behind it.
    private func line(_ type: String, comment: String = "pat@mac", rsaBytes: Int = 384) -> String {
        var blob = SSHWriter()
        blob.string(type)
        switch type {
        case "ssh-rsa":
            blob.mpint([1, 0, 1])
            blob.mpint([0x80] + [UInt8](repeating: 7, count: rsaBytes - 1))
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384":
            blob.string(String(type.dropFirst(11)))
            blob.string([4] + [UInt8](repeating: 9, count: type.hasSuffix("256") ? 64 : 96))
        default:
            blob.string([UInt8](repeating: 9, count: 32))
        }
        return "\(type) \(Data(blob.bytes).base64EncodedString()) \(comment)"
    }

    /// A private key file in OpenSSH's own format, as far as the doctor reads it.
    private func privateKeyFile(type: String, cipher: String = "none") -> String {
        var file = SSHWriter()
        file.raw(Array("openssh-key-v1".utf8) + [0])
        file.string(cipher)
        file.string(cipher == "none" ? "none" : "bcrypt")
        file.string(cipher == "none" ? [] : [UInt8](repeating: 3, count: 24))
        file.uint32(1)
        file.string(Array(Data(base64Encoded: String(line(type).split(separator: " ")[1]))!))
        file.string([UInt8](repeating: 5, count: 200))
        let body = Data(file.bytes).base64EncodedString()
        let wrapped = stride(from: 0, to: body.count, by: 70).map { String(body.dropFirst($0).prefix(70)) }.joined(separator: "\n")
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n\(wrapped)\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    @Test func tellsWhichKeyTypesAreOnA256BitCurve() {
        #expect(Doctor.smallCurve(ofKeyType: "ssh-ed25519")?.phrase == "an Ed25519 key")
        #expect(Doctor.smallCurve(ofKeyType: "ssh-ed25519-cert-v01@openssh.com")?.name == "Ed25519")
        #expect(Doctor.smallCurve(ofKeyType: "ecdsa-sha2-nistp256")?.phrase == "a P-256 key")
        #expect(Doctor.smallCurve(ofKeyType: "sk-ecdsa-sha2-nistp256@openssh.com")?.phrase == "a P-256 key held on a security key")
        #expect(Doctor.smallCurve(ofKeyType: "sk-ssh-ed25519@openssh.com")?.phrase == "an Ed25519 key held on a security key")
        // Bigger curves, RSA, and the post-quantum pair that has Ed25519 as one half.
        for fine in ["ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa", "ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa44-ed25519-cert-v01@openssh.com", ""] {
            #expect(Doctor.smallCurve(ofKeyType: fine) == nil, "\(fine)")
        }
        #expect(Doctor.rsaBits(Doctor.publicKey(inLine: line("ssh-rsa", rsaBytes: 256))!.blob) == 2_048)
        #expect(Doctor.rsaBits(Doctor.publicKey(inLine: line("ssh-rsa", rsaBytes: 512))!.blob) == 4_096)
        #expect(Doctor.rsaBits(Doctor.publicKey(inLine: line("ssh-ed25519"))!.blob) == nil)

        // A key is found after options or host names, and only where the key agrees with the word before it.
        #expect(Doctor.publicKey(inLine: "command=\"ssh-ed25519 x\",no-pty \(line("ssh-ed25519"))")?.type == "ssh-ed25519")
        #expect(Doctor.publicKey(inLine: "|1|aGFzaA==|aGFzaA== \(line("ecdsa-sha2-nistp256"))")?.type == "ecdsa-sha2-nistp256")
        let relabelled = "ssh-rsa " + line("ssh-ed25519").split(separator: " ")[1]
        #expect(Doctor.publicKey(inLine: relabelled) == nil)
        #expect(Doctor.publicKey(inLine: "ssh-ed25519 AAAA pat") == nil)
        #expect(Doctor.publicKey(inLine: "") == nil)

        #expect(Doctor.keyType(ofPrivateKey: privateKeyFile(type: "ssh-ed25519")) == "ssh-ed25519")
        #expect(Doctor.keyType(ofPrivateKey: privateKeyFile(type: "ssh-rsa", cipher: "aes256-ctr")) == "ssh-rsa")
        #expect(Doctor.keyType(ofPrivateKey: "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n") == nil)
        #expect(Doctor.keyType(ofPrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n") == nil)
        #expect(Doctor.keyType(ofPrivateKey: "") == nil)
    }

    /// The doctor's reading of a private key file is held against one `ssh-keygen` really made.
    @Test func readsTheKeyTypeFromARealKeyFile() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-doctor-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        for (name, arguments, type) in [
            ("a", ["-t", "ed25519", "-N", ""], "ssh-ed25519"), ("b", ["-t", "ed25519", "-N", "a passphrase"], "ssh-ed25519"),
            ("c", ["-t", "ecdsa", "-b", "256", "-N", ""], "ecdsa-sha2-nistp256"), ("d", ["-t", "ecdsa", "-b", "384", "-N", ""], "ecdsa-sha2-nistp384"),
            ("e", ["-t", "rsa", "-b", "3072", "-N", "a passphrase"], "ssh-rsa")
        ] {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            process.arguments = ["-q", "-f", folder.appendingPathComponent(name).path] + arguments
            process.standardOutput = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            #expect(Doctor.keyType(ofPrivateKey: try String(contentsOf: folder.appendingPathComponent(name), encoding: .utf8)) == type)
            let publicLine = try String(contentsOf: folder.appendingPathComponent(name + ".pub"), encoding: .utf8)
            #expect(Doctor.publicKey(inLine: publicLine.trimmingCharacters(in: .whitespacesAndNewlines))?.type == type)
        }
    }

    @Test func findsKeysOn256BitCurves() {
        let mac = FakeMac()
        mac.environment["SSH_AUTH_SOCK"] = "/private/tmp/com.apple.launchd.x/Listeners"
        mac.folders["/Users/pat/.ssh"] = [
            "id_ed25519", "id_ed25519.pub", "deploy.pub", "strong.pub", "big_rsa.pub", "small_rsa.pub", "hybrid.pub", "yubikey.pub", "lonely", "lonely384",
            "config", "known_hosts", "authorized_keys", "notes.pub"
        ]
        mac.files["/Users/pat/.ssh/id_ed25519"] = privateKeyFile(type: "ssh-ed25519")
        mac.files["/Users/pat/.ssh/id_ed25519.pub"] = line("ssh-ed25519") + "\n"
        mac.files["/Users/pat/.ssh/deploy.pub"] = line("ecdsa-sha2-nistp256") + "\n"
        mac.files["/Users/pat/.ssh/strong.pub"] = line("ecdsa-sha2-nistp384") + "\n"
        mac.files["/Users/pat/.ssh/big_rsa.pub"] = line("ssh-rsa") + "\n"
        mac.files["/Users/pat/.ssh/small_rsa.pub"] = line("ssh-rsa", rsaBytes: 256) + "\n"
        mac.files["/Users/pat/.ssh/hybrid.pub"] = line("ssh-mldsa44-ed25519@openssh.com") + "\n"
        mac.files["/Users/pat/.ssh/yubikey.pub"] = line("sk-ssh-ed25519@openssh.com") + "\n"
        mac.files["/Users/pat/.ssh/notes.pub"] = "not a key at all\n"
        // Key files with no public half beside them: the type is read from the file itself.
        mac.files["/Users/pat/.ssh/lonely"] = privateKeyFile(type: "ssh-ed25519", cipher: "aes256-ctr")
        mac.files["/Users/pat/.ssh/lonely384"] = privateKeyFile(type: "ecdsa-sha2-nistp384")
        mac.commands["/usr/bin/ssh-add -L"] = (0, [line("ssh-ed25519"), line("ecdsa-sha2-nistp384"), line("ecdsa-sha2-nistp256")].joined(separator: "\n") + "\n")
        mac.files["/Users/pat/.ssh/authorized_keys"] = "# laptops\nno-pty \(line("ssh-ed25519", comment: "laptop"))\n\(line("ecdsa-sha2-nistp384", comment: "relocker"))\n"
        mac.files["/Users/pat/.ssh/known_hosts"] = [
            "github.com \(line("ssh-ed25519", comment: ""))", "|1|aGFzaA==|aGFzaA== \(line("ecdsa-sha2-nistp256", comment: ""))", "vps \(line("ssh-rsa", comment: ""))",
            "vps \(line("ssh-ed25519", comment: ""))"
        ].joined(separator: "\n")

        let findings = Doctor.smallCurveKeys(around: mac, signingSocket: service + "/signing.sock")
        #expect(titles(findings, .fix) == [
            "~/.ssh/deploy.pub is a P-256 key, on a 256-bit curve",
            "~/.ssh/id_ed25519.pub is an Ed25519 key, on a 256-bit curve",
            "~/.ssh/yubikey.pub is an Ed25519 key held on a security key, on a 256-bit curve",
            "~/.ssh/lonely is an Ed25519 key, on a 256-bit curve",
            "2 keys loaded in the system's ssh-agent are on a 256-bit curve"
        ])
        #expect(titles(findings, .note) == [
            "~/.ssh/small_rsa.pub is an RSA key of 2048 bits", "Replacing a key on a 256-bit curve",
            "1 key in ~/.ssh/authorized_keys is on a 256-bit curve", "3 server keys in ~/.ssh/known_hosts are on a 256-bit curve"
        ])
        #expect(findings.first { $0.title.contains("ssh-agent") }?.detail.hasPrefix("1 Ed25519, 1 P-256.") == true)
        #expect(findings.first { $0.title.contains("known_hosts") }?.detail.hasPrefix("2 Ed25519, 1 P-256.") == true)
        #expect(titles(findings, .ok).isEmpty)
        #expect(findings.first { $0.title.hasPrefix("Replacing") }?.detail.contains("relocker ssh new") == true)

        // A Mac with only strong keys, and one whose agent is Relocker's own.
        let clean = FakeMac()
        clean.environment["SSH_AUTH_SOCK"] = service + "/signing.sock"
        clean.folders["/Users/pat/.ssh"] = ["strong.pub", "known_hosts"]
        clean.files["/Users/pat/.ssh/strong.pub"] = line("ecdsa-sha2-nistp384") + "\n"
        clean.files["/Users/pat/.ssh/known_hosts"] = "vps \(line("ecdsa-sha2-nistp384", comment: ""))\n"
        clean.commands["/usr/bin/ssh-add -L"] = (0, line("ssh-ed25519") + "\n")
        #expect(Doctor.smallCurveKeys(around: clean, signingSocket: service + "/signing.sock") == [DoctorFinding(.ok, "No SSH key on a 256-bit curve in ~/.ssh or the system's ssh-agent")])
        // No ~/.ssh at all, and one that can't be opened.
        #expect(titles(Doctor.smallCurveKeys(around: FakeMac(), signingSocket: service + "/signing.sock"), .ok).count == 1)
        let shut = FakeMac()
        shut.closed = ["/Users/pat/.ssh"]
        #expect(titles(Doctor.smallCurveKeys(around: shut, signingSocket: service + "/signing.sock"), .note) == ["~/.ssh couldn't be opened to look for keys on a 256-bit curve"])
    }

    @Test func readsWhereAServerIs() {
        #expect(HostKeyLookup.destination("peter@203.0.113.7") == HostKeyLookup.Destination(user: "peter", address: "203.0.113.7", port: 22))
        #expect(HostKeyLookup.destination("vps.example.com") == HostKeyLookup.Destination(user: nil, address: "vps.example.com", port: 22))
        #expect(HostKeyLookup.destination("deploy@vps.example.com:2222") == HostKeyLookup.Destination(user: "deploy", address: "vps.example.com", port: 2222))
        for bad in ["", "peter@", "@host", "peter@host:0", "peter@host:99999", "peter@host:abc", "pe ter@host", "peter@ho st", "peter@-oProxyCommand=x", "::1", "a:b:c", "ssh-rsa"] where bad != "ssh-rsa" {
            #expect(HostKeyLookup.destination(bad) == nil, "\(bad)")
        }
    }

    @Test func findsAServersHostKeyAndHoldsItAgainstWhatSSHKnows() throws {
        let scan = "/usr/bin/ssh-keyscan -T 5 -p 22 -t rsa,ecdsa,ed25519 vps.example"
        let lookUp = "/usr/bin/ssh-keygen -F vps.example -f /Users/pat/.ssh/known_hosts"
        let rsa = line("ssh-rsa", comment: ""), otherRSA = line("ssh-rsa", comment: "", rsaBytes: 512)
        let offered = ["vps.example \(line("ssh-ed25519", comment: ""))", "vps.example \(line("ecdsa-sha2-nistp256", comment: ""))", "vps.example \(rsa)"].joined(separator: "\n") + "\n"

        // The usual server: three host keys, of which only the RSA one is taken. The owner's ssh knows it.
        let mac = FakeMac()
        mac.commands[scan] = (0, offered)
        mac.commands[lookUp] = (0, "# Host vps.example found: line 3\nvps.example \(rsa)\n# Host vps.example found: line 4\nvps.example \(line("ssh-ed25519", comment: ""))\n")
        let found = try HostKeyLookup.find(address: "vps.example", around: mac)
        #expect(found.line == rsa.trimmingCharacters(in: .whitespaces))
        #expect(found.kind == "RSA, 3072 bits" && found.fileOnServer == "/etc/ssh/ssh_host_rsa_key.pub")
        #expect(found.standing == .knownToSSH)
        #expect(found.fingerprint == HostKey.fingerprint(Doctor.publicKey(inLine: rsa)!.blob))

        // The owner's ssh knows the server only by its Ed25519 key, or not at all: nothing vouches for the RSA one.
        mac.commands[lookUp] = (0, "vps.example \(line("ssh-ed25519", comment: ""))\n")
        #expect(try HostKeyLookup.find(address: "vps.example", around: mac).standing == .unseen)
        mac.commands[lookUp] = (1, "")
        #expect(try HostKeyLookup.find(address: "vps.example", around: mac).standing == .unseen)
        mac.commands[lookUp] = nil
        #expect(try HostKeyLookup.find(address: "vps.example", around: mac).standing == .unseen)

        // A different RSA key than the one ssh knows: refused, with both fingerprints.
        mac.commands[lookUp] = (0, "vps.example \(otherRSA)\n")
        #expect { try HostKeyLookup.find(address: "vps.example", around: mac) } throws: { error in
            let text = "\(error)"
            return text.contains("different host key") && text.contains(found.fingerprint) && text.contains("Nothing was added")
        }
        // One of two known keys matching is enough: a server's key may have been replaced once.
        mac.commands[lookUp] = (0, "vps.example \(otherRSA)\nvps.example \(rsa)\n")
        #expect(try HostKeyLookup.find(address: "vps.example", around: mac).standing == .knownToSSH)

        // A P-384 host key is taken before an RSA one.
        mac.commands[scan] = (0, offered + "vps.example \(line("ecdsa-sha2-nistp384", comment: ""))\n")
        mac.commands[lookUp] = (1, "")
        let strong = try HostKeyLookup.find(address: "vps.example", around: mac)
        #expect(strong.kind == "P-384" && strong.line.hasPrefix("ecdsa-sha2-nistp384 ") && strong.fileOnServer == "/etc/ssh/ssh_host_ecdsa_key.pub")

        // Only keys on a 256-bit curve, no answer, and no ssh-keyscan at all.
        mac.commands[scan] = (0, "vps.example \(line("ssh-ed25519", comment: ""))\n")
        #expect { try HostKeyLookup.find(address: "vps.example", around: mac) } throws: { "\($0)".contains("only host keys on a 256-bit curve (ssh-ed25519)") }
        mac.commands[scan] = (1, "")
        #expect { try HostKeyLookup.find(address: "vps.example", around: mac) } throws: { "\($0)".contains("didn't answer on port 22") }
        mac.commands[scan] = nil
        #expect(throws: HostKeyLookup.Failure.self) { try HostKeyLookup.find(address: "vps.example", around: mac) }
        // An address that would read as an option to ssh-keyscan never reaches it.
        #expect(throws: HostKeyLookup.Failure.self) { try HostKeyLookup.find(address: "-oProxyCommand=x", around: mac) }

        // Another port is asked for, and looked up, the way ssh writes it.
        let other = FakeMac()
        other.commands["/usr/bin/ssh-keyscan -T 5 -p 2222 -t rsa,ecdsa,ed25519 vps.example"] = (0, "[vps.example]:2222 \(rsa)\n")
        other.commands["/usr/bin/ssh-keygen -F [vps.example]:2222 -f /Users/pat/.ssh/known_hosts"] = (0, "[vps.example]:2222 \(rsa)\n")
        #expect(try HostKeyLookup.find(address: "vps.example", port: 2222, around: other).standing == .knownToSSH)
    }

    @Test func saysHowLongALeaseIsInPlainWords() {
        #expect(ServiceCore.describe(3_600) == "1 hour")
        #expect(ServiceCore.describe(7_200) == "2 hours")
        #expect(ServiceCore.describe(86_400) == "1 day")
        #expect(ServiceCore.describe(7 * 86_400) == "7 days")
        #expect(ServiceCore.describe(60) == "1 minute")
        #expect(ServiceCore.describe(5_400) == "90 minutes")
    }

    @Test func findsKeysLeftOnDiskAndInTheSystemsAgent() {
        let mac = FakeMac()
        mac.environment["SSH_AUTH_SOCK"] = "/private/tmp/com.apple.launchd.x/Listeners"
        mac.folders["/Users/pat/.ssh"] = ["id_ed25519", "id_ed25519.pub", "old_rsa", "config", "known_hosts", "notes"]
        mac.files["/Users/pat/.ssh/id_ed25519"] = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        mac.files["/Users/pat/.ssh/old_rsa"] = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n"
        mac.files["/Users/pat/.ssh/notes"] = "nothing secret"
        mac.files["/Users/pat/.ssh/config"] = "Host *\n  # ControlMaster no\n  controlmaster auto\n"
        mac.commands["/usr/bin/ssh-add -l"] = (0, "256 SHA256:aaa a (ED25519)\n256 SHA256:bbb b (ED25519)\n")
        let findings = Doctor.sshKeys(around: mac, signingSocket: service + "/signing.sock")
        #expect(titles(findings, .fix) == [
            "~/.ssh/id_ed25519 is a private key on disk", "~/.ssh/old_rsa is a private key on disk",
            "2 keys are loaded in the system's ssh-agent", "~/.ssh/config shares connections (ControlMaster)"
        ])
        #expect(findings.first { $0.title.contains("id_ed25519") }?.detail.contains("no passphrase") == true)
        #expect(findings.first { $0.title.contains("old_rsa") }?.detail.contains("has a passphrase") == true)
        #expect(titles(findings, .note).contains("Retiring a key file"))

        // A Mac whose only keys are Relocker's.
        let clean = FakeMac()
        clean.environment["SSH_AUTH_SOCK"] = service + "/signing.sock"
        clean.folders["/Users/pat/.ssh"] = ["config", "known_hosts"]
        clean.files["/Users/pat/.ssh/config"] = "Host vps\n  ControlMaster no\n"
        let fine = Doctor.sshKeys(around: clean, signingSocket: service + "/signing.sock")
        #expect(titles(fine, .fix).isEmpty && titles(fine, .note).isEmpty)
        #expect(titles(fine, .ok) == ["No private key files in ~/.ssh", "SSH_AUTH_SOCK points at Relocker's signing socket", "No shared SSH connections in ~/.ssh/config"])

        // Inside a sandbox the folder is there but closed: say so, and don't call it clean.
        let sandboxed = FakeMac()
        sandboxed.closed = ["/Users/pat/.ssh"]
        sandboxed.commands["/usr/bin/ssh-add -l"] = (1, "The agent has no identities.\n")
        let unseen = Doctor.sshKeys(around: sandboxed, signingSocket: service + "/signing.sock")
        #expect(titles(unseen, .unchecked).contains("~/.ssh couldn't be opened"))
        #expect(!titles(unseen, .ok).contains("No private key files in ~/.ssh"))
    }

    @Test func comparesClaudeCodesSandboxWithWhatRelockerNeeds() throws {
        let mac = FakeMac()
        #expect(titles(Doctor.sandbox(around: mac, serviceFolder: service, statePath: state), .note) == ["Claude Code has no user settings file"])
        let file = "/Users/pat/.claude/settings.json"
        mac.files[file] = "{ not json"
        #expect(titles(Doctor.sandbox(around: mac, serviceFolder: service, statePath: state), .fix) == ["~/.claude/settings.json isn't valid JSON"])
        mac.files[file] = #"{"model":"x"}"#
        #expect(titles(Doctor.sandbox(around: mac, serviceFolder: service, statePath: state), .fix) == ["Claude Code's sandbox isn't set up"])

        func settings(denyRead: [String], sockets: [String], extra: [String: Any] = [:]) throws -> String {
            var sandbox: [String: Any] = ["enabled": true, "failIfUnavailable": true, "allowUnsandboxedCommands": false,
                "filesystem": ["denyRead": denyRead], "network": ["allowUnixSockets": sockets]]
            sandbox.merge(extra) { $1 }
            return String(decoding: try JSONSerialization.data(withJSONObject: ["sandbox": sandbox]), as: UTF8.self)
        }
        let three = ["signing.sock", "credentials.sock", "approvals.sock"].map { service + "/" + $0 }
        mac.files[file] = try settings(denyRead: ["~/.ssh", "~/Library/Application Support/Relocker/state"], sockets: three)
        let good = Doctor.sandbox(around: mac, serviceFolder: service, statePath: state)
        #expect(titles(good, .fix).isEmpty && titles(good, .note).isEmpty)
        #expect(titles(good, .ok).count == 5)

        // The management socket let in, the state readable, and the escape hatches open.
        mac.files[file] = try settings(denyRead: ["~/.ssh"], sockets: three + [service + "/management.sock"], extra: ["allowUnsandboxedCommands": true, "failIfUnavailable": false])
        #expect(titles(Doctor.sandbox(around: mac, serviceFolder: service, statePath: state), .fix) == [
            "sandbox.failIfUnavailable should be true", "sandbox.allowUnsandboxedCommands should be false",
            "The sandbox can read \(state)", "The sandbox can reach Relocker's management socket"
        ])
        // The whole folder allowed lets the management socket in too.
        mac.files[file] = try settings(denyRead: ["~/.ssh", state], sockets: [service])
        #expect(titles(Doctor.sandbox(around: mac, serviceFolder: service, statePath: state), .fix) == ["The sandbox can reach Relocker's management socket"])
    }

    /// The replaced setups hold the same kind of files as the state, so a sandbox must not read them.
    @Test func replacedSetupsAreKeptFromTheSandboxToo() throws {
        let mac = FakeMac(), replaced = "/Users/pat/Library/Application Support/Relocker/replaced"
        mac.files["/Users/pat/.claude/settings.json"] = #"{"sandbox":{"filesystem":{"denyRead":["~/.ssh","\#(state)"]}}}"#
        func findings() -> [String] { titles(Doctor.sandbox(around: mac, serviceFolder: service, statePath: state), .fix) }
        #expect(!findings().contains("The sandbox can read \(replaced)"), "there are none")
        mac.folders[replaced] = ["20261212-090000"]
        #expect(findings().contains("The sandbox can read \(replaced)"))
    }

    /// git hands the setting to a shell with the operation after it. Run the same way, a program
    /// whose path has a space and a quote in it must start, and get its arguments.
    @Test func gitCanStartTheHelperWhateverItsPathHolds() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker $x \"git\" it's \(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let program = folder.appendingPathComponent("relocker")
        try "#!/bin/sh\necho \"got $*\"\n".write(to: program, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: program.path)
        let value = GitHelper.value(program: program.path)
        #expect(value.hasPrefix("!"))
        #expect(LocalSurroundings().run("/bin/sh", ["-c", String(value.dropFirst()) + " get"])?.output == "got git-credential get\n")
        // The command to paste hands git exactly that value.
        let pasted = GitHelper.command(program: program.path).replacingOccurrences(of: "git config", with: "printf '%s\\n'")
        #expect(LocalSurroundings().run("/bin/zsh", ["-fc", pasted])?.output.contains(value + "\n") == true)
    }

    @Test func checksGitsHelperLines() {
        let mac = FakeMac()
        let all = "/usr/bin/git config --global --get-all credential.https://github.com.helper"
        let path = "/usr/bin/git config --global --get credential.https://github.com.useHttpPath"
        mac.commands[all] = (1, "")
        #expect(titles(Doctor.git(around: mac), .note) == ["git doesn't use Relocker's credential helper"])
        mac.commands[all] = (0, "osxkeychain\n")
        #expect(titles(Doctor.git(around: mac), .note) == ["git doesn't use Relocker's credential helper"])

        mac.commands[all] = (0, GitHelper.value(program: systemProgram) + "\n")
        #expect(titles(Doctor.git(around: mac), .fix) == ["macOS's own helper will save Relocker's tokens", "git doesn't tell the helper which repository it wants"])

        mac.commands[all] = (0, "\n\(systemProgram) git-credential\n")
        #expect(titles(Doctor.git(around: mac), .fix).contains("git can't start Relocker's credential helper"))
        mac.commands[all] = (0, "\n" + GitHelper.value(program: systemProgram) + "\n")
        mac.commands[path] = (0, "true\n")
        #expect(titles(Doctor.git(around: mac), .fix).isEmpty)
        #expect(titles(Doctor.git(around: mac), .ok).count == 2)
    }

    @Test func readsWhatOnlyYouCanSeeOnGitHub() {
        let mac = FakeMac()
        #expect(titles(Doctor.github(around: mac, repositories: []), .note) == ["No repositories to check"])
        #expect(titles(Doctor.github(around: mac, repositories: ["octo/app"]), .unchecked) == ["GitHub's settings weren't checked"])

        mac.files["/usr/local/bin/gh"] = "gh"
        let gh = "/usr/local/bin/gh api repos/"
        let rules = #"[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":true,"require_last_push_approval":true}}]"#
        for name in ["octo/app", "octo/site"] {
            mac.commands[gh + name] = (0, #"{"default_branch":"main","private":true}"#)
            mac.commands[gh + name + "/rules/branches/main"] = (0, rules)
            mac.commands[gh + name + "/actions/permissions/workflow"] = (0, #"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#)
            mac.commands[gh + name + "/rulesets"] = (0, #"[{"target":"branch","enforcement":"active"},{"target":"tag","enforcement":"active"}]"#)
            mac.commands[gh + name + "/branches/main/protection"] = (1, "")
        }
        // The second repository lets Actions approve, lets workflows write, and guards tags only on paper.
        mac.commands[gh + "octo/site/actions/permissions/workflow"] = (0, #"{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}"#)
        mac.commands[gh + "octo/site/rulesets"] = (0, #"[{"target":"tag","enforcement":"evaluate"}]"#)
        mac.commands[gh + "octo/site/rules/branches/main"] = (0, "[]")
        mac.commands[gh + "octo/site/branches/main/protection"] = (0, "{}")
        let findings = Doctor.github(around: mac, repositories: ["octo/app", "octo/site", "octo/gone"])
        #expect(titles(findings, .ok) == ["octo/app: nothing merges without your approval of the latest push"])
        let site = findings.first { $0.title == "octo/site falls short" }
        #expect(site?.detail == "pull requests aren't required; force pushes aren't blocked; the branch can be deleted; GitHub Actions may approve pull requests; "
            + "the default workflow token can write; no ruleset protects tags. It also has branch protection of the older kind, which wasn't read: it may cover some of this.")
        #expect(titles(findings, .unchecked) == ["octo/gone couldn't be read through gh"])
    }

    @Test func looksAtTheMacItself() {
        let mac = FakeMac()
        mac.commands["/usr/bin/fdesetup status"] = (0, "FileVault is On.\n")
        mac.commands["/bin/launchctl print-disabled system"] = (0, "disabled services = {\n\t\"com.openssh.sshd\" => disabled\n}\n")
        let good = Doctor.mac(around: mac, publicKeys: [])
        #expect(titles(good, .fix).isEmpty && titles(good, .note).isEmpty)
        #expect(titles(good, .ok) == ["FileVault is on", "Automatic login is off", "macOS doesn't restart for updates by itself", "Remote Login is off"])

        mac.commands["/usr/bin/fdesetup status"] = (0, "FileVault is Off.\n")
        mac.commands["/bin/launchctl print-disabled system"] = (0, "disabled services = {\n\t\"com.openssh.sshd\" => enabled\n}\n")
        mac.preferences["/Library/Preferences/com.apple.loginwindow autoLoginUser"] = "pat"
        mac.preferences["/Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates"] = true
        mac.files["/Users/pat/.ssh/authorized_keys"] = "# mine\necdsa-sha2-nistp384 AAAAheld relocker\nssh-ed25519 AAAAother laptop\n\nno-pty ssh-ed25519 AAAAthird x\n"
        let bad = Doctor.mac(around: mac, publicKeys: ["ecdsa-sha2-nistp384 AAAAheld deploy"])
        #expect(titles(bad, .fix) == ["FileVault is off", "Automatic login is on", "macOS installs its updates by itself"])
        #expect(titles(bad, .note) == ["Remote Login is on", "2 keys in ~/.ssh/authorized_keys that Relocker doesn't hold"])
    }

    @Test func reportsOnTheServiceAndCountsWhatToFix() {
        #expect(Doctor.service(ServiceReport(), now: 0).map(\.title) == ["The service isn't set up on this Mac"])
        let stopped = Doctor.service(ServiceReport(isSetUp: true), now: 0)
        #expect(titles(stopped, .note) == ["The service isn't running"] && titles(stopped, .unchecked) == ["The link to your vault can't be seen"])
        let running = Doctor.service(ServiceReport(isSetUp: true, isRunning: true, isUnlocked: true, leaseUntil: 9_000, enclaveWaiting: 2, startsAtLogin: true), now: 1_800)
        #expect(titles(running, .ok) == ["The service is running, unlocked", "It starts when you log in"])
        #expect(running.first { $0.title == "A lease is running" }?.detail.hasPrefix("2 h 0 min left") == true)
        #expect(titles(running, .fix) == ["The Secure Enclave has stopped answering 2 calls"])
        #expect(titles(running, .note).contains("Not linked to your vault"))

        // The link, as the unlocked service describes it.
        func linked(_ link: ServiceReport.Link) -> [DoctorFinding] {
            Doctor.service(ServiceReport(isSetUp: true, isRunning: true, isUnlocked: true, startsAtLogin: true, link: link), now: 0)
        }
        #expect(titles(linked(.init(origin: "https://vault.example", isComplete: true, checkIn: "ok")), .ok).last == "Linked to https://vault.example, and it answered the last check-in")
        #expect(titles(linked(.init(origin: "https://vault.example", isComplete: false, checkIn: "ok")), .fix) == ["The link to https://vault.example was never finished"])
        let silent = linked(.init(origin: "https://vault.example", isComplete: true, checkIn: "no answer: your server answered 403"))
        #expect(silent.last?.level == .note && silent.last?.detail.contains("no answer: your server answered 403") == true)

        let text = Doctor.render([DoctorSection("The service", running), DoctorSection("Empty", [])])
        #expect(text.contains(" FIX   The Secure Enclave has stopped answering 2 calls"))
        #expect(text.contains("1 thing to fix") && !text.contains("Empty"))
        #expect(Doctor.render([DoctorSection("The service", stopped)]).contains("Nothing to fix."))
    }

    @Test func theLaunchFileStartsTheServiceByItsFullPath() throws {
        let text = try LaunchAgent.file(program: "/Users/pat/Applications/Relocker & Co.app/Contents/MacOS/relocker", log: "/Users/pat/Library/Logs/Relocker/service.log")
        let plist = try #require(try PropertyListSerialization.propertyList(from: Data(text.utf8), format: nil) as? [String: Any])
        #expect(plist["Label"] as? String == "dev.relocker.service")
        #expect(plist["ProgramArguments"] as? [String] == ["/Users/pat/Applications/Relocker & Co.app/Contents/MacOS/relocker", "service"])
        #expect(plist["RunAtLoad"] as? Bool == true && plist["KeepAlive"] as? Bool == true)
        #expect(plist["LimitLoadToSessionType"] as? String == "Aqua")
        #expect(plist["StandardErrorPath"] as? String == "/Users/pat/Library/Logs/Relocker/service.log")
        // The real file moves nothing: only a test's copy names other folders.
        #expect(plist["EnvironmentVariables"] == nil)
        let moved = try LaunchAgent.file(program: "/x/relocker", log: "/x/log", label: "dev.relocker.check", folders: ("/x/s", "/x/state"))
        let other = try #require(try PropertyListSerialization.propertyList(from: Data(moved.utf8), format: nil) as? [String: Any])
        #expect(other["EnvironmentVariables"] as? [String: String] == ["RELOCKER_SERVICE_DIR": "/x/s", "RELOCKER_STATE_DIR": "/x/state"])
        #expect(throws: SocketError.self) { try LaunchAgent.file(program: "relocker", log: "/x/log") }
        #expect(LaunchAgent.path(home: "/Users/pat") == "/Users/pat/Library/LaunchAgents/dev.relocker.service.plist")
    }

    @Test func findsOtherCredentialsAnAgentCouldPickUpAndShowsNoValue() {
        let mac = FakeMac()
        mac.files["/Users/pat/.ssh/config"] = "Host *\n  IdentityAgent \"~/Library/Group Containers/agent.sock\"\nHost vps\n  IdentityAgent \(service)/signing.sock\n"
        mac.files["/Users/pat/.git-credentials"] = "https://pat:ghp_secretvalue@github.com\n"
        mac.commands["/usr/bin/git config --global --get-all credential.helper"] = (0, "osxkeychain\nstore\n")
        mac.files["/Users/pat/Library/Preferences/.wrangler/config/default.toml"] = "oauth_token = \"cf-secret\"\nexpiration_time = \"2026\"\n"
        mac.files["/Users/pat/.config/gh/hosts.yml"] = "github.com:\n    user: pat\n    oauth_token: gho_secretvalue\n"
        mac.environment["GITHUB_TOKEN"] = "ghp_inherited"
        mac.environment["CLOUDFLARE_API_TOKEN"] = "cf_inherited"
        mac.environment["TERM_SESSION_ID"] = "w0t0p0"
        let findings = Doctor.credentials(around: mac, signingSocket: service + "/signing.sock")
        #expect(titles(findings, .fix) == [
            "~/.ssh/config names another SSH agent (1 IdentityAgent line)",
            "~/.git-credentials keeps git passwords or tokens in plain text",
            "git saves passwords in plain text (credential.helper store)",
            "Wrangler is signed in to Cloudflare",
            "gh keeps its GitHub token in plain text",
            "2 credentials in this shell's environment: CLOUDFLARE_API_TOKEN, GITHUB_TOKEN"
        ])
        #expect(titles(findings, .note) == ["git keeps passwords in your keychain (credential.helper osxkeychain)"])
        let shown = findings.map { $0.title + " " + $0.detail }.joined(separator: "\n")
        for secret in ["ghp_secretvalue", "cf-secret", "gho_secretvalue", "ghp_inherited", "cf_inherited"] {
            #expect(!shown.contains(secret), "\(secret) was shown")
        }

        // A clean Mac, and one whose gh token is in the keychain.
        let clean = FakeMac()
        clean.files["/Users/pat/.ssh/config"] = "Host vps\n  IdentityAgent \(service)/signing.sock\n"
        clean.files["/Users/pat/.config/gh/hosts.yml"] = "github.com:\n    user: pat\n    git_protocol: https\n"
        let quiet = Doctor.credentials(around: clean, signingSocket: service + "/signing.sock")
        #expect(titles(quiet, .fix).isEmpty)
        #expect(titles(quiet, .note) == ["gh is signed in to GitHub"])
        #expect(titles(quiet, .ok) == ["~/.ssh/config names no other SSH agent", "No tokens in this shell's environment"])
    }

    @Test func checksWhereTheLaunchFilePointsAndHowFreshTheCheckInIs() {
        let own = "/Users/pat/Applications/Relocker Service.app/Contents/MacOS/relocker"
        var report = ServiceReport(isSetUp: true, isRunning: true, isUnlocked: true, startsAtLogin: true)
        report.ownPath = own
        report.launchProgram = own
        #expect(titles(Doctor.service(report, now: 10_000), .ok).contains("The launch file starts this build's packaged program"))
        report.launchProgram = "/Users/pat/projects/relocker/apps/service/.build/debug/relocker"
        #expect(titles(Doctor.service(report, now: 10_000), .fix) == ["The launch file starts a program outside an app bundle"])
        report.launchProgram = systemProgram
        #expect(titles(Doctor.service(report, now: 10_000), .fix) == ["The launch file starts another copy of Relocker"])

        report.launchProgram = own
        var other = ServiceReport(isSetUp: true)
        other.otherBuildAnswers = true
        #expect(titles(Doctor.service(other, now: 10_000), .note).first == "Another build of Relocker answers on the service's socket")
        report.link = ServiceReport.Link(origin: "https://vault.example.com", isComplete: true, checkIn: "ok", checkInAt: 10_000 - 120)
        #expect(titles(Doctor.service(report, now: 10_000), .ok).contains("Linked to https://vault.example.com, and it answered the last check-in"))
        report.link?.checkInAt = 10_000 - 40 * 60
        #expect(titles(Doctor.service(report, now: 10_000), .fix) == ["The last check-in with https://vault.example.com was 40 minutes ago"])
    }

    @Test func whatCouldNotBeCheckedIsCountedApartFromWhatIsFine() {
        let text = Doctor.render([DoctorSection("Somewhere", [DoctorFinding(.ok, "Fine"), DoctorFinding(.unchecked, "Not looked at")])])
        #expect(text.contains(" n/a   Not looked at"))
        #expect(text.contains("Nothing to fix.") && text.contains("1 thing couldn't be checked, marked n/a"))
    }

    @Test func anAccessControlListThatLetsOthersWriteLoosensTheInstall() {
        let mac = FakeMac()
        let contents = "/Library/Relocker/Relocker Service.app/Contents"
        mac.lock(systemProgram)
        #expect(Doctor.loosePath(to: systemProgram, around: mac) == nil)
        mac.openACLs = [contents]
        #expect(Doctor.loosePath(to: systemProgram, around: mac) == LoosePath(contents, .changeable))
    }

    /// An ordinary Mac lets every administrator's programs write to /Applications. An install there
    /// is never locked, whoever owns the app itself.
    @Test func applicationsIsNeverALockedPlace() {
        let mac = FakeMac(), program = "/Applications/Relocker Service.app/Contents/MacOS/relocker"
        mac.lock(program)
        mac.owners["/Applications"] = (0, 0o775)
        #expect(Doctor.loosePath(to: program, around: mac) == LoosePath("/Applications", .changeable))
    }

    @Test func whatCouldNotBeReadDoesNotCountAsLocked() {
        let mac = FakeMac(), launchFile = LaunchAgent.systemPath
        mac.lock(systemProgram)
        mac.lock(launchFile)
        mac.files[launchFile] = try? LaunchAgent.file(program: systemProgram, log: "/Users/pat/log")
        #expect(Doctor.installIsLocked(program: systemProgram, around: mac))

        mac.owners["/Library/Relocker"] = nil
        #expect(Doctor.loosePath(to: systemProgram, around: mac) == LoosePath("/Library/Relocker", .unknown))
        #expect(!Doctor.installIsLocked(program: systemProgram, around: mac), "an owner that can't be read")
        mac.lock(systemProgram)
        mac.unreadableACLs = ["/Library/Relocker"]
        #expect(Doctor.loosePath(to: systemProgram, around: mac) == LoosePath("/Library/Relocker", .unknown))
        #expect(!Doctor.installIsLocked(program: systemProgram, around: mac), "an access control list that can't be read")
        mac.unreadableACLs = []
        #expect(!Doctor.installIsLocked(program: nil, around: mac), "a program that can't be found")
    }

    /// The program alone isn't the install: the launch file decides what runs at login.
    @Test func theLaunchFileIsPartOfTheLockedInstall() throws {
        let mac = FakeMac(), launchFile = LaunchAgent.systemPath
        mac.lock(systemProgram)
        mac.lock(launchFile)
        #expect(!Doctor.installIsLocked(program: systemProgram, around: mac), "there is none")
        mac.files[launchFile] = try LaunchAgent.file(program: "/Users/pat/relocker", log: "/Users/pat/log")
        #expect(!Doctor.installIsLocked(program: systemProgram, around: mac), "it starts something else")
        mac.files[launchFile] = try LaunchAgent.file(program: systemProgram, log: "/Users/pat/log")
        #expect(Doctor.installIsLocked(program: systemProgram, around: mac))
        mac.owners[launchFile] = (501, 0o644)
        #expect(!Doctor.installIsLocked(program: systemProgram, around: mac), "you can change it")
    }

    @Test func thisMacTellsNoAccessControlListFromOneItCantRead() throws {
        let mac = LocalSurroundings()
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-acl-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        #expect(mac.accessList(folder.path) == .harmless)
        #expect(mac.accessList(folder.path + "/missing") == .unreadable)
        #expect(mac.run("/bin/chmod", ["+a", "everyone deny delete", folder.path])?.status == 0)
        #expect(mac.accessList(folder.path) == .harmless)
        #expect(mac.run("/bin/chmod", ["+a", "everyone allow add_file", folder.path])?.status == 0)
        #expect(mac.accessList(folder.path) == .letsOthersWrite)
        #expect(mac.run("/bin/chmod", ["-N", folder.path])?.status == 0)
    }

    @Test func theServicesModeIsReportedAsItSaysIt() {
        var report = ServiceReport(isSetUp: true, isRunning: true, isUnlocked: true, startsAtLogin: true)
        report.mode = ModeSummary(storage: .teamKeychain, group: "TEAM123456.com.example.relocker.service", storageProven: true, installLocked: true)
        #expect(titles(Doctor.service(report, now: 0), .ok).contains("The service runs in Full mode"))
        report.mode = ModeSummary(storage: .loginKeychain, group: nil, storageProven: false, installLocked: false)
        let limited = Doctor.service(report, now: 0).first { $0.title == "The service runs in Limited mode" }
        #expect(limited?.detail.contains("install.sh --system") == true)
    }
}
