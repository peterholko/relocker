import Foundation
import Security
import Testing
@testable import ServiceKit

/// Full mode's choices, with no keychain touched: which store a setup uses, that a build never
/// drops to Limited mode by itself, what the team keychain's queries ask for, and how the mode
/// is reported. Reading and writing the real team keychain happens only in a build you signed.
@Suite struct FullModeTests {
    private func identity(team: String?, adHoc: Bool, groups: [String]?) -> CodeIdentity {
        CodeIdentity(
            pid: 1, identifier: "com.example.relocker.service", teamID: team, cdHash: Data([1]), isAdHoc: adHoc, hasHardenedRuntime: true,
            path: "/Library/Relocker/Relocker Service.app/Contents/MacOS/relocker", entitlements: groups.map { ["keychain-access-groups": $0] } ?? [:])
    }

    @Test func onlyATeamSignedBuildWithItsGroupIsEntitled() {
        let group = "TEAM123456.com.example.relocker.service"
        #expect(ServiceStorage.entitledGroup(identity(team: "TEAM123456", adHoc: false, groups: [group])) == group)
        #expect(ServiceStorage.entitledGroup(identity(team: nil, adHoc: true, groups: [group])) == nil, "ad hoc")
        #expect(ServiceStorage.entitledGroup(identity(team: "TEAM123456", adHoc: false, groups: nil)) == nil, "no profile, no group")
        #expect(ServiceStorage.entitledGroup(identity(team: "TEAM123456", adHoc: false, groups: ["OTHERTEAM1.app"])) == nil, "another team's group")
        #expect(ServiceStorage.entitledGroup(nil) == nil)
    }

    @Test func aNewSetupUsesTheGroupOnlyOnceItWorkedAndNeverFallsBack() throws {
        var probed: [String] = []
        #expect(try ServiceStorage.forNewSetup(group: nil) { probed.append($0); return .success(()) } == .loginKeychain)
        #expect(probed.isEmpty, "a Limited build tries no keychain group")
        #expect(try ServiceStorage.forNewSetup(group: "T.app") { probed.append($0); return .success(()) } == .teamKeychain)
        #expect(probed == ["T.app"])
        do {
            _ = try ServiceStorage.forNewSetup(group: "T.app") { _ in .failure(StateStoreError(description: "Writing a test item failed (-34018).")) }
            Issue.record("a group that didn't work was used, or dropped for the login keychain")
        } catch let error as LeaseError {
            #expect(error.description.contains("Nothing was set up") && error.description.contains("-34018"))
        }
    }

    @Test func aFullModeSetupRefusesABuildThatIsntSignedForIt() throws {
        #expect(throws: LeaseError.self) { try ServiceStorage.check(recorded: .teamKeychain, group: nil) }
        try ServiceStorage.check(recorded: .teamKeychain, group: "T.app")
        try ServiceStorage.check(recorded: .loginKeychain, group: nil)
        // A team build may open a Limited setup's files; the login keychain then decides, and it
        // lets only the build that made the item read it.
        try ServiceStorage.check(recorded: .loginKeychain, group: "T.app")
    }

    @Test func theRecordedStoreRefusesBeforeTouchingAnyKeychain() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("rl-full-\(UUID().uuidString.prefix(8))")
        defer { try? FileManager.default.removeItem(at: folder) }
        let paths = ServicePaths(sockets: folder.appendingPathComponent("s").path, state: folder.appendingPathComponent("state"))
        try FileManager.default.createDirectory(at: paths.state, withIntermediateDirectories: true)
        let envelope = UnlockEnvelope(version: UnlockEnvelope.version, enclaveKey: Data([1]), enclavePublic: [2], encapsulated: [3], sealedKey: [4], storage: .teamKeychain)
        try JSONEncoder().encode(envelope).write(to: paths.envelope)
        #expect(try ServiceRuntime.recordedStorage(paths) == .teamKeychain)
        let store = RecordedStore(paths: paths, group: nil)
        do {
            _ = try store.read()
            Issue.record("an unsigned build read a Full mode setup's secret")
        } catch let error as LeaseError {
            #expect(error.description.contains("set up in Full mode"))
        }
        #expect(store.lastWorked == nil)
    }

    @Test func anEnvelopeFromBeforeFullModeIsLimited() throws {
        let old = #"{"version":2,"enclaveKey":"AQ==","enclavePublic":[2],"encapsulated":[3],"sealedKey":[4]}"#
        #expect(try JSONDecoder().decode(UnlockEnvelope.self, from: Data(old.utf8)).storage == .loginKeychain)
        let full = UnlockEnvelope(version: UnlockEnvelope.version, enclaveKey: Data([1]), enclavePublic: [2], encapsulated: [3], sealedKey: [4], storage: .teamKeychain)
        #expect(try JSONDecoder().decode(UnlockEnvelope.self, from: JSONEncoder().encode(full)).storage == .teamKeychain)
    }

    @Test func theTeamKeychainsQueriesStayOnThisMacAndNeverPrompt() {
        let keychain = TeamKeychain(group: "TEAM123456.com.example.relocker.service", statePath: "/Users/pat/Library/Application Support/Relocker/state", setupID: nil)
        let query = keychain.item(keychain.binding)
        #expect(query[kSecAttrAccessGroup] as? String == "TEAM123456.com.example.relocker.service")
        #expect(query[kSecUseDataProtectionKeychain] as? Bool == true)
        #expect(query[kSecAttrSynchronizable] as? Bool == false)
        #expect(query[kSecUseAuthenticationUI] as? String == kSecUseAuthenticationUIFail as String)
        // The binding secret only while the screen is unlocked; the generation number, which a
        // save during a lease writes, after the first unlock. Neither ever leaves this Mac.
        #expect(keychain.addition(keychain.binding, Data())[kSecAttrAccessible] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #expect(keychain.addition(keychain.generation, Data())[kSecAttrAccessible] as? String == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        // The same names as Limited mode's items, so a look at the keychain finds them the same way.
        #expect(keychain.binding.hasPrefix("binding secret ") && keychain.generation.hasPrefix("state generation "))
    }

    /// In Limited mode only the build that made a keychain item can read or replace it. A new
    /// setup must therefore never meet the old one's items, which are kept for a restore.
    @Test func eachSetupHasKeychainItemsOfItsOwn() throws {
        let state = "/Users/pat/Library/Application Support/Relocker/state"
        let first = ServiceStorage.newSetupID(), second = ServiceStorage.newSetupID()
        #expect(first != second && first.count == 16)
        let tags = [nil, first, second].map { ServiceStorage.itemTag(statePath: state, setupID: $0) }
        #expect(Set(tags).count == 3)
        #expect(tags[0].count == 8, "a setup from before this keeps the name it has")
        #expect(Set(tags.map { TeamKeychain(group: "T.app", statePath: state, setupID: nil).binding == "binding secret \($0)" }) == [true, false])

        // The setup records its name, and a file without one is read as the old kind.
        let named = UnlockEnvelope(version: UnlockEnvelope.version, enclaveKey: Data([1]), enclavePublic: [2], encapsulated: [3], sealedKey: [4], setupID: first)
        #expect(try JSONDecoder().decode(UnlockEnvelope.self, from: JSONEncoder().encode(named)).setupID == first)
        let old = #"{"version":2,"enclaveKey":"AQ==","enclavePublic":[2],"encapsulated":[3],"sealedKey":[4]}"#
        #expect(try JSONDecoder().decode(UnlockEnvelope.self, from: Data(old.utf8)).setupID == nil)
    }

    /// The installers compare the launch file with the one they expect, key by key. They must
    /// accept what this program writes, spaces and all, and refuse anything more.
    @Test func theInstallersAcceptTheLaunchFileThisBuildWrites() throws {
        let scripts = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().path
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-launch-\(UUID().uuidString).plist")
        defer { try? FileManager.default.removeItem(at: file) }
        let program = "/Users/pat & co/Applications/Relocker Service.app/Contents/MacOS/relocker", log = "/Users/pat & co/Library/Logs/Relocker/service.log"
        func problem(_ text: String) throws -> String? {
            try text.write(to: file, atomically: true, encoding: .utf8)
            let script = ". \"$1/scripts/install-common.sh\"; not_the_launch_file_wanted \"$2\" \"$3\" \"$4\""
            return LocalSurroundings().run("/bin/bash", ["-c", script, "bash", scripts, file.path, program, log]).map(\.output)
        }
        let written = try LaunchAgent.file(program: program, log: log)
        #expect(try problem(written) == "")
        #expect(LaunchAgent.program(in: written) == program)
        #expect(try problem(written.replacingOccurrences(of: "<key>KeepAlive</key>", with: "<key>UserName</key><string>root</string><key>KeepAlive</key>")) != "")
        #expect(try problem(LaunchAgent.file(program: program, log: log, folders: ("/tmp/s", "/tmp/state"))) != "")
        #expect(try problem(LaunchAgent.file(program: "/Users/pat/other", log: log)) != "")
    }

    @Test func fullModeIsEarnedAndWhatIsMissingIsNamed() throws {
        let full = ModeSummary(storage: .teamKeychain, group: "T.app", storageProven: true, installLocked: true)
        #expect(full.isFull && full.missing.isEmpty)
        #expect(ModeSummary(json: full.json) == full)

        let unproven = ModeSummary(storage: .teamKeychain, group: "T.app", storageProven: false, installLocked: true)
        #expect(!unproven.isFull && unproven.missing == ["an unlock, which proves the keychain group works"])
        let limited = ModeSummary(storage: .loginKeychain, group: nil, storageProven: false, installLocked: false)
        #expect(!limited.isFull && limited.missing.count == 3)
        #expect(limited.missing.contains { $0.contains("install.sh --system") })
    }
}
