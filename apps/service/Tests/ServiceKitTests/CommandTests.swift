import Foundation
import Testing
@testable import RelockerCommands

/// The `relocker` command's own logic: what it reads from ssh's arguments, and the shape of what
/// scripts and agents get from it. Nothing here talks to a service.
@Suite struct CommandTests {
    @Test func theDestinationIsFoundAmongSSHOptions() {
        func destination(_ arguments: String) -> String? {
            Commands.sshDestination(arguments.split(separator: " ").map(String.init)).map { "\($0.user ?? "-")@\($0.host)" }
        }
        #expect(destination("vps uptime") == "-@vps")
        #expect(destination("deploy@vps uptime") == "deploy@vps")
        #expect(destination("-l admin vps") == "admin@vps")
        #expect(destination("-ladmin vps") == "admin@vps")
        #expect(destination("-p 2222 -o BatchMode=yes vps true") == "-@vps")
        #expect(destination("-vT -p2222 vps") == "-@vps")
        #expect(destination("-- vps") == "-@vps")
        #expect(destination("-v") == nil)
    }

    @Test func theServicesSSHSettingsGiveEachServersAccount() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-\(UUID().uuidString)")
        try """
            # Written by Relocker's service. Changes here are overwritten.

            Host vps
              HostName vps.example.com
              Port 22
              User deploy

            Host lab
              HostName 192.0.2.4
              Port 2222
            """.write(to: file, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: file) }
        let servers = Commands.configuredServers(file.path)
        #expect(servers["vps"] == .some("deploy"))
        #expect(servers["lab"] == .some(nil))
        #expect(servers["elsewhere"] == nil)
    }

    @Test func statusJSONHasAStableShapeAndNoSecrets() throws {
        let locked = Commands.statusJSON(["ok": true, "unlocked": false])
        #expect(locked["state"] as? String == "locked" && locked["version"] as? Int == 1)
        #expect(locked["lease"] is NSNull && (locked["link"] as? [String: Any])?["healthy"] as? Bool == false)

        let idle = Commands.statusJSON(["ok": true, "unlocked": true, "linkHealthy": true, "secondsSinceCheckIn": 120])
        #expect(idle["state"] as? String == "no_lease")
        #expect((idle["link"] as? [String: Any])?["secondsSinceCheckIn"] as? Int == 120)

        let host = ["name": "vps", "user": "deploy", "fingerprint": "SHA256:x", "key": "SHA256:y"]
        let active = Commands.statusJSON([
            "ok": true, "unlocked": true, "keepsUnlockedWithScreen": true,
            "lease": ["repositories": ["owner/project"], "hosts": [host], "until": 1_796_346_000, "secondsLeft": 3_000, "approvedBy": "macWatchOrPassword"] as [String: Any]
        ])
        #expect(active["state"] as? String == "active" && active["keepsUnlockedWithScreen"] as? Bool == true)
        let lease = try #require(active["lease"] as? [String: Any])
        #expect(lease["approvedBy"] as? String == "mac", "which Mac key approved it is the service's business")
        #expect((lease["hosts"] as? [[String: String]])?.first?["user"] == "deploy")
        let text = String(decoding: try JSONSerialization.data(withJSONObject: active, options: [.sortedKeys]), as: UTF8.self)
        #expect(!text.contains("relocker-lease") && !text.contains("password") && !text.contains("token"))
    }

    @Test func helpIsAnsweredBeforeAnythingRuns() {
        // `--help` anywhere before `--` prints help and does nothing else; after `--` it is the
        // command's own argument.
        #expect(CLI.topics["lease"]?.contains("relocker lease start --hosts vps --for 1h") == true)
        #expect(CLI.help.contains("lease_required") && CLI.help.contains("scope_denied"))
    }
}
