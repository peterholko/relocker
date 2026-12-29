import Foundation
import Testing
@testable import ServiceKit

@Suite struct PolicyTests {
    let vps = TestServer(name: "vps")
    let other = TestServer(name: "other")
    let personalKey = TestKey()
    let signingKey = TestKey()
    let sshKey = TestKey()

    var personal: KeyRecord { try! KeyRecord(id: "p", name: "my key", kind: .personal, purposes: [.login, .gitSigning], publicBlob: personalKey.blob, hosts: [vps.pinned]) }
    var agentSigning: KeyRecord { try! KeyRecord(id: "s", name: "agent signing key", kind: .agentSigning, purposes: [.gitSigning], publicBlob: signingKey.blob) }
    var agentSSH: KeyRecord { try! KeyRecord(id: "a", name: "agent SSH key", kind: .agentSSH, purposes: [.login], publicBlob: sshKey.blob, hosts: [vps.pinned, other.pinned]) }
    var keys: [KeyRecord] { [personal, agentSigning, agentSSH] }
    var lease: LeaseCover { LeaseCover(repositories: ["octo/app"], hosts: [vps.leased(by: sshKey.blob)]) }

    func connection(_ binds: SessionBind...) -> ConnectionState {
        var state = ConnectionState()
        for bind in binds {
            let bound = state.bind(bind)
            #expect(bound)
        }
        return state
    }

    func decide(_ key: TestKey, _ data: [UInt8], _ connection: ConnectionState = ConnectionState(), lease: LeaseCover?, flags: UInt32 = 0, keys: [KeyRecord]? = nil) -> Result<SignGrant, SignRefusal> {
        Policy.decide(keyBlob: key.blob, data: data, flags: flags, keys: keys ?? self.keys, connection: connection, lease: lease)
    }

    func refused(_ result: Result<SignGrant, SignRefusal>) -> Bool {
        if case .failure = result { return true }
        return false
    }

    // MARK: The agent SSH key

    @Test func agentSignsInToALeasedServerWithoutAPrompt() throws {
        let session = sessionID(1)
        let state = connection(vps.bind(sessionID: session))
        let grant = try decide(sshKey, signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob), state, lease: lease).get()
        #expect(!grant.needsPresence)
        #expect(grant.action == .login(user: "deploy", hostFingerprint: vps.pinned.fingerprint, hostName: "vps", forwarded: false))
        #expect(grant.summary == "sign in to vps as deploy with agent SSH key")
        // Classic "publickey" omits the server's host key and is vulnerable to a cross-server
        // session-bind oracle, so agent SSH keys refuse it and require publickey-hostbound-v00.
        #expect(refused(decide(sshKey, signInData(session: session, keyBlob: sshKey.blob, hostKey: nil), state, lease: lease)))
    }

    @Test func agentSignInNeedsALeaseThatNamesTheServer() {
        let session = sessionID(1)
        let data = signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob)
        #expect(decide(sshKey, data, connection(vps.bind(sessionID: session)), lease: nil) == .failure(.noLease))

        // A server the key knows, but this lease doesn't name.
        let elsewhere = signInData(session: session, keyBlob: sshKey.blob, hostKey: other.blob)
        #expect(refused(decide(sshKey, elsewhere, connection(other.bind(sessionID: session)), lease: lease)))
        // A server the lease names, but the key was never set up for.
        let stranger = TestServer(name: "vps")
        let wide = LeaseCover(repositories: [], hosts: [vps.leased(by: sshKey.blob), stranger.leased(by: sshKey.blob)])
        let strange = signInData(session: session, keyBlob: sshKey.blob, hostKey: stranger.blob)
        #expect(refused(decide(sshKey, strange, connection(stranger.bind(sessionID: session)), lease: wide)))
        // A lease for repositories only lends no server.
        #expect(refused(decide(sshKey, data, connection(vps.bind(sessionID: session)), lease: LeaseCover(repositories: ["octo/app"], hosts: []))))
    }

    @Test func agentSignInMatchesTheLeasedAccountAndKey() {
        let session = sessionID(1)
        let state = connection(vps.bind(sessionID: session))
        // Leased for deploy@vps. The same server and the same key, as another account, is refused,
        // even though that account would accept the key.
        let asAdmin = signInData(session: session, user: "admin", keyBlob: sshKey.blob, hostKey: vps.blob)
        let refusal = decide(sshKey, asAdmin, state, lease: lease)
        #expect(refusal == .failure(SignRefusal("Relocker: agent SSH key signs in to vps only as deploy.", reason: .scopeDenied)))
        // A lease naming another account on this server doesn't help either: the key was added for deploy.
        let adminLease = LeaseCover(repositories: [], hosts: [vps.leased(by: sshKey.blob, user: "admin")])
        #expect(refused(decide(sshKey, asAdmin, state, lease: adminLease)))
        #expect(refused(decide(sshKey, signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob), state, lease: adminLease)))

        // A lease naming deploy@vps for another agent SSH key lends nothing to this one.
        let secondKey = TestKey()
        let second = try! KeyRecord(id: "b", name: "second agent key", kind: .agentSSH, purposes: [.login], publicBlob: secondKey.blob, hosts: [vps.pinned])
        let forSecond = LeaseCover(repositories: [], hosts: [vps.leased(by: secondKey.blob)])
        let data = signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob)
        #expect(refused(decide(sshKey, data, state, lease: forSecond, keys: keys + [second])))
        let theirs = signInData(session: session, keyBlob: secondKey.blob, hostKey: vps.blob)
        #expect((try? decide(secondKey, theirs, state, lease: forSecond, keys: keys + [second]).get()) != nil)
        #expect(Policy.visibleKeys(keys + [second], lease: forSecond).map(\.id) == ["p", "b"], "only the leased key is offered")
    }

    @Test func aServerRecordedWithoutItsAccountIsNeverSignedInTo() {
        // What an agent SSH key's record looked like before Relocker kept the account.
        let old = PinnedHost(name: "vps", fingerprint: vps.pinned.fingerprint)
        let record = try! KeyRecord(id: "a", name: "agent SSH key", kind: .agentSSH, purposes: [.login], publicBlob: sshKey.blob, hosts: [old])
        #expect(LeaseHost.offered(by: record).isEmpty, "it can't be put in a lease")
        let session = sessionID(1)
        let data = signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob)
        #expect(refused(decide(sshKey, data, connection(vps.bind(sessionID: session)), lease: lease, keys: [personal, agentSigning, record])))
        // It still reads back, so the service opens and says what to do about it.
        let stored = try! JSONEncoder().encode(record)
        #expect(try! JSONDecoder().decode(KeyRecord.self, from: stored) == record)
        #expect(!String(decoding: stored, as: UTF8.self).contains("\"user\""))
    }

    @Test func aSignInMustBeBoundToAServerThatProvedItself() {
        let session = sessionID(1)
        let data = signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob)
        // Nothing bound: the request only claims the server.
        #expect(refused(decide(sshKey, data, lease: lease)))
        // Bound for another session.
        #expect(refused(decide(sshKey, data, connection(vps.bind(sessionID: sessionID(2))), lease: lease)))

        // Someone who has the leased server's public key, but not its private key, can't bind it:
        // the signature they offer was made by their own key.
        var forged = other.bind(sessionID: session)
        forged = SessionBind(hostKey: vps.blob, sessionID: session, signature: forged.signature, isForwarding: false)
        var state = ConnectionState()
        do { let bound = state.bind(forged); #expect(!bound) }
        #expect(refused(decide(sshKey, data, state, lease: lease)))
        // Nor does a real signature over something other than this session.
        do { let bound = state.bind(vps.bind(sessionID: session, signing: sessionID(9))); #expect(!bound) }

        // Bound to one server, while the request names another.
        let mixed = signInData(session: session, keyBlob: sshKey.blob, hostKey: other.blob)
        #expect(refused(decide(sshKey, mixed, connection(vps.bind(sessionID: session)), lease: lease)))
    }

    @Test func aServerCannotUseAnAgentKeyOnward() throws {
        // `ssh -A` to the leased server, and from there `ssh` on to it or to anywhere else: the
        // service sees the connection bound to the server passed through, then the far sign-in.
        let hop = sessionID(1), onward = sessionID(2)
        let throughVps = connection(vps.bind(sessionID: hop, forwarding: true), vps.bind(sessionID: onward))
        #expect(throughVps.isForwarded)
        let backIn = signInData(session: onward, keyBlob: sshKey.blob, hostKey: vps.blob)
        #expect(refused(decide(sshKey, backIn, throughVps, lease: lease)), "even to the leased server itself")
        // Nor does the passing server get commit signatures.
        #expect(refused(decide(signingKey, signatureData(), throughVps, lease: lease)))
        // A sign-in bound only to the forwarding mark is no sign-in at all.
        let onlyHop = connection(vps.bind(sessionID: hop, forwarding: true))
        #expect(refused(decide(sshKey, signInData(session: hop, keyBlob: sshKey.blob, hostKey: vps.blob), onlyHop, lease: lease)))

        // A personal key refuses too, unless it was set to allow forwarding.
        let mine = signInData(session: onward, keyBlob: personalKey.blob, hostKey: vps.blob)
        #expect(refused(decide(personalKey, mine, throughVps, lease: nil)))
        #expect(refused(decide(personalKey, signatureData(), throughVps, lease: nil)))
        let forwarding = try KeyRecord(id: "p", name: "my key", kind: .personal, purposes: [.login], publicBlob: personalKey.blob, allowForwarding: true)
        let grant = try decide(personalKey, mine, throughVps, lease: nil, keys: [forwarding]).get()
        #expect(grant.needsPresence)
        #expect(grant.summary.hasSuffix("passed on by another server"))
        #expect(refused(decide(personalKey, signInData(session: hop, keyBlob: personalKey.blob, hostKey: vps.blob), onlyHop, lease: nil, keys: [forwarding])))
    }

    // MARK: The agent signing key

    @Test func agentSigningKeySignsCommitsDuringALeaseAndNothingElse() throws {
        let grant = try decide(signingKey, signatureData(), lease: lease).get()
        #expect(!grant.needsPresence && grant.action == .commit)
        #expect(decide(signingKey, signatureData(), lease: nil) == .failure(.noLease))
        #expect(refused(decide(signingKey, signatureData(namespace: "file"), lease: lease)))
        #expect(refused(decide(signingKey, signatureData(namespace: "relocker-lease"), lease: lease)))

        let session = sessionID(1)
        let signIn = signInData(session: session, keyBlob: signingKey.blob, hostKey: vps.blob)
        #expect(refused(decide(signingKey, signIn, connection(vps.bind(sessionID: session)), lease: lease)))
        // And the agent SSH key signs no commits.
        #expect(refused(decide(sshKey, signatureData(), lease: lease)))
    }

    // MARK: The personal key

    @Test func personalKeyAlwaysNeedsThePrompt() throws {
        #expect(try decide(personalKey, signatureData(), lease: nil).get().needsPresence)
        #expect(try decide(personalKey, signatureData(), lease: lease).get().needsPresence)

        let session = sessionID(1)
        let known = try decide(personalKey, signInData(session: session, keyBlob: personalKey.blob, hostKey: vps.blob), connection(vps.bind(sessionID: session)), lease: lease).get()
        #expect(known.needsPresence && known.summary == "sign in to vps as deploy with my key")
        // A server the key has no name for is shown by its fingerprint, never by a name from elsewhere.
        let unnamed = try decide(personalKey, signInData(session: session, keyBlob: personalKey.blob, hostKey: other.blob), connection(other.bind(sessionID: session)), lease: nil).get()
        #expect(unnamed.summary == "sign in to an unnamed server (\(other.pinned.fingerprint)) as deploy with my key")
    }

    @Test func unboundSignInsNeedTheKeyToAllowThem() throws {
        let data = signInData(session: sessionID(1), keyBlob: personalKey.blob, hostKey: nil)
        #expect(refused(decide(personalKey, data, lease: nil)))
        let lenient = try KeyRecord(id: "p", name: "my key", kind: .personal, purposes: [.login], publicBlob: personalKey.blob, allowUnbound: true)
        let grant = try decide(personalKey, data, lease: nil, keys: [lenient]).get()
        #expect(grant.needsPresence && grant.summary == "sign in to an unknown server as deploy with my key")
    }

    // MARK: Everything else

    @Test func refusesWhatItCannotName() {
        let session = sessionID(1)
        let state = connection(vps.bind(sessionID: session))
        let good = signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob)
        #expect(refused(decide(TestKey(), good, state, lease: lease)), "a key Relocker doesn't hold")
        #expect(refused(decide(sshKey, good, state, lease: lease, flags: 2)), "signature flags")
        #expect(refused(decide(sshKey, [1, 2, 3], state, lease: lease)), "bytes that are neither shape")
        #expect(refused(decide(sshKey, [], state, lease: lease)))
        #expect(refused(decide(sshKey, good + [0], state, lease: lease)), "trailing bytes")
        // A sign-in that names the personal key, handed to the agent key to sign.
        #expect(refused(decide(sshKey, signInData(session: session, keyBlob: personalKey.blob, hostKey: vps.blob), state, lease: lease)))
        #expect(refused(decide(sshKey, signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob, algorithm: "ssh-ed25519"), state, lease: lease)))
        #expect(refused(decide(sshKey, signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob, service: "ssh-userauth"), state, lease: lease)))
    }

    @Test func agentKeysAreListedOnlyWhileALeaseCoversThem() {
        #expect(Policy.visibleKeys(keys, lease: nil).map(\.id) == ["p"])
        #expect(Policy.visibleKeys(keys, lease: lease).map(\.id) == ["p", "s", "a"])
        #expect(Policy.visibleKeys(keys, lease: LeaseCover(repositories: ["octo/app"], hosts: [])).map(\.id) == ["p", "s"])
        // A server-only lease never unlocks git commit signing.
        let serversOnly = LeaseCover(repositories: [], hosts: [vps.leased(by: sshKey.blob)])
        #expect(Policy.visibleKeys(keys, lease: serversOnly).map(\.id) == ["p", "a"])
        #expect(decide(signingKey, signatureData(), lease: serversOnly) == .failure(.noLease))
    }

    @Test func aConnectionKeepsFewBindingsAndNoRepeats() {
        var state = ConnectionState()
        do { let bound = state.bind(vps.bind(sessionID: sessionID(1))); #expect(bound) }
        do { let bound = state.bind(vps.bind(sessionID: sessionID(1))); #expect(!bound) }
        do { let bound = state.bind(other.bind(sessionID: sessionID(1))); #expect(!bound) }
        do { let bound = state.bind(vps.bind(sessionID: [1, 2, 3])); #expect(!bound) }
        for seed in 2...16 {
            let bound = state.bind(vps.bind(sessionID: sessionID(UInt8(seed))))
            #expect(bound)
        }
        do { let bound = state.bind(vps.bind(sessionID: sessionID(17))); #expect(!bound) }
        #expect(state.binds.count == ConnectionState.maximumBinds)
    }

    @Test func agentKeyRecordsCannotBeGivenMore() throws {
        #expect(throws: KeyRecordError.self) { try KeyRecord(id: "a", name: "x", kind: .agentSSH, purposes: [.login], publicBlob: [1], allowForwarding: true) }
        #expect(throws: KeyRecordError.self) { try KeyRecord(id: "a", name: "x", kind: .agentSSH, purposes: [.login], publicBlob: [1], allowUnbound: true) }
        #expect(throws: KeyRecordError.self) { try KeyRecord(id: "a", name: "x", kind: .agentSSH, purposes: [.login, .gitSigning], publicBlob: [1]) }
        #expect(throws: KeyRecordError.self) { try KeyRecord(id: "s", name: "x", kind: .agentSigning, purposes: [.login], publicBlob: [1]) }
        #expect(throws: KeyRecordError.self) { try KeyRecord(id: "s", name: "x", kind: .agentSigning, purposes: [.gitSigning], publicBlob: [1], hosts: [vps.pinned]) }
        #expect(throws: KeyRecordError.self) { try KeyRecord(id: "p", name: "x", kind: .personal, purposes: [], publicBlob: [1]) }

        // A saved record edited to allow forwarding is refused when it is read back.
        let saved = try JSONEncoder().encode(agentSSH)
        var edited = try JSONSerialization.jsonObject(with: saved) as! [String: Any]
        #expect(try JSONDecoder().decode(KeyRecord.self, from: saved) == agentSSH)
        edited["allowForwarding"] = true
        #expect(throws: KeyRecordError.self) { try JSONDecoder().decode(KeyRecord.self, from: JSONSerialization.data(withJSONObject: edited)) }
    }
}
