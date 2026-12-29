import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases
import Testing
@testable import ServiceKit

/// A small, repeatable random source, so a failure can be run again.
private struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// Changes a message the way a hostile or broken client might: flipped bits, cut-off ends,
/// lengths that lie, pieces repeated or spliced in from another message.
private func mutate(_ input: [UInt8], others: [[UInt8]], using random: inout SplitMix64) -> [UInt8] {
    var bytes = input
    for _ in 0..<Int.random(in: 1...4, using: &random) {
        switch Int.random(in: 0..<9, using: &random) {
        case 0 where !bytes.isEmpty:
            bytes[Int.random(in: 0..<bytes.count, using: &random)] ^= UInt8(1) << UInt8.random(in: 0..<8, using: &random)
        case 1 where !bytes.isEmpty:
            bytes[Int.random(in: 0..<bytes.count, using: &random)] = UInt8.random(in: 0...255, using: &random)
        case 2 where !bytes.isEmpty:
            bytes.removeLast(Int.random(in: 1...bytes.count, using: &random))
        case 3:
            bytes.insert(UInt8.random(in: 0...255, using: &random), at: Int.random(in: 0...bytes.count, using: &random))
        case 4 where bytes.count >= 4:
            // Overwrite four bytes with a length that lies.
            let at = Int.random(in: 0...bytes.count - 4, using: &random)
            let lies: [UInt32] = [0, 1, 0x7fff_ffff, 0xffff_ffff, 0x8000_0000, UInt32(bytes.count), UInt32(bytes.count - at), UInt32(max(0, bytes.count - at - 3)), 0x0004_0001]
            let value = lies.randomElement(using: &random)!
            bytes.replaceSubrange(at..<at + 4, with: [UInt8(value >> 24), UInt8(value >> 16 & 0xff), UInt8(value >> 8 & 0xff), UInt8(value & 0xff)])
        case 5 where !bytes.isEmpty:
            let from = Int.random(in: 0..<bytes.count, using: &random)
            let piece = Array(bytes[from..<min(bytes.count, from + Int.random(in: 1...32, using: &random))])
            bytes.insert(contentsOf: piece, at: Int.random(in: 0...bytes.count, using: &random))
        case 6:
            let other = others.randomElement(using: &random)!
            guard !other.isEmpty else { break }
            let from = Int.random(in: 0..<other.count, using: &random)
            bytes.insert(contentsOf: other[from..<min(other.count, from + Int.random(in: 1...48, using: &random))], at: Int.random(in: 0...bytes.count, using: &random))
        case 7 where !bytes.isEmpty:
            let at = Int.random(in: 0..<bytes.count, using: &random)
            bytes.removeSubrange(at..<min(bytes.count, at + Int.random(in: 1...8, using: &random)))
        default:
            bytes.append(contentsOf: (0..<Int.random(in: 1...8, using: &random)).map { _ in UInt8.random(in: 0...255, using: &random) })
        }
    }
    return bytes
}

@Suite struct FuzzTests {
    let vps = TestServer(name: "vps")
    let sshKey = TestKey(), signingKey = TestKey(), personalKey = TestKey()

    var keys: [KeyRecord] {
        [
            try! KeyRecord(id: "p", name: "my key", kind: .personal, purposes: [.login, .gitSigning], publicBlob: personalKey.blob, allowForwarding: true, allowUnbound: true),
            try! KeyRecord(id: "s", name: "agent signing key", kind: .agentSigning, purposes: [.gitSigning], publicBlob: signingKey.blob),
            try! KeyRecord(id: "a", name: "agent SSH key", kind: .agentSSH, purposes: [.login], publicBlob: sshKey.blob, hosts: [vps.pinned])
        ]
    }

    /// Well-formed SSH agent messages of every kind Relocker serves, to mutate from.
    var seeds: [[UInt8]] {
        let session = sessionID(4)
        let bind = vps.bind(sessionID: session)
        func sign(_ key: TestKey, _ data: [UInt8], flags: UInt32 = 0) -> [UInt8] {
            var writer = SSHWriter()
            writer.byte(SSHAgentMessage.signRequest)
            writer.string(key.blob)
            writer.string(data)
            writer.uint32(flags)
            return writer.bytes
        }
        var bound = SSHWriter()
        bound.byte(SSHAgentMessage.extensionRequest)
        bound.string(SSHAgentMessage.sessionBindExtension)
        bound.string(bind.hostKey)
        bound.string(bind.sessionID)
        bound.string(bind.signature)
        bound.bool(false)
        return [
            [SSHAgentMessage.requestIdentities],
            bound.bytes,
            sign(sshKey, signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob)),
            sign(sshKey, signInData(session: session, keyBlob: sshKey.blob, hostKey: nil)),
            sign(personalKey, signInData(session: session, keyBlob: personalKey.blob, hostKey: vps.blob)),
            sign(signingKey, signatureData()),
            sign(personalKey, signatureData(namespace: "file"), flags: 4)
        ]
    }

    /// The whole path a frame takes on the signing socket, with a lease that covers everything,
    /// so that nothing is refused merely for want of a lease.
    func feed(_ frame: [UInt8], state: inout ConnectionState) -> Bool {
        let lease = LeaseCover(repositories: ["octo/app"], hosts: [vps.leased(by: sshKey.blob)])
        guard let request = try? SSHAgentRequest.parse(frame) else { return false }
        switch request {
        case .requestIdentities, .refused: return false
        case let .sessionBind(bind): return state.bind(bind)
        case let .sign(keyBlob, data, flags):
            if case .success = Policy.decide(keyBlob: keyBlob, data: data, flags: flags, keys: keys, connection: state, lease: lease) { return true }
            return false
        }
    }

    @Test func mutatedSSHAgentMessagesNeverCrashAndRarelyPass() {
        var random = SplitMix64(state: 0x5EED_0001)
        let seeds = seeds
        var accepted = 0
        for round in 0..<60_000 {
            var state = ConnectionState()
            // Most rounds start from a connection the server has already bound, as a real one would be.
            if round % 3 != 0 { _ = feed(seeds[1], state: &state) }
            let frame = mutate(seeds.randomElement(using: &random)!, others: seeds, using: &random)
            if feed(frame, state: &state), !seeds.contains(frame) { accepted += 1 }
        }
        // A mutation can land on another valid message (a changed user name, say). It mustn't be common.
        #expect(accepted < 600, "\(accepted) mutated messages were accepted")
    }

    @Test func mutatedSignaturesAndKeysNeverVerify() throws {
        var random = SplitMix64(state: 0x5EED_0002)
        let session = sessionID(5)
        let bind = vps.bind(sessionID: session)
        #expect(HostKey.verify(keyBlob: bind.hostKey, signature: bind.signature, data: session))
        for _ in 0..<20_000 {
            let key = mutate(bind.hostKey, others: [bind.signature, session], using: &random)
            let signature = mutate(bind.signature, others: [bind.hostKey, session], using: &random)
            if key != bind.hostKey { #expect(!HostKey.verify(keyBlob: key, signature: bind.signature, data: session)) }
            if signature != bind.signature { #expect(!HostKey.verify(keyBlob: bind.hostKey, signature: signature, data: session)) }
            _ = HostKey.verify(keyBlob: key, signature: signature, data: session)
        }
    }

    @Test func mutatedLeaseLinesNeverCrashOrApprove() throws {
        var random = SplitMix64(state: 0x5EED_0003)
        let phone = TestApprovalKey()
        let request = try LeaseRequest(
            nonce: Array(0..<16), mac: "Mac mini", repositories: ["octo/app"], hosts: [vps.leased(by: sshKey.blob).requestHost],
            issued: 1_796_342_400, until: 1_796_428_800, warnings: ["octo/app is public"])
        let approval = try LeaseApproval(nonce: request.nonce, signature: phone.sign(Data(LeaseApproval.message(for: request))))
        #expect(approval.approves(request, phoneKey: phone.publicKey))
        let requestBytes = request.bytes, approvalBytes = approval.nonce + approval.signature
        for _ in 0..<30_000 {
            // Mutate the decoded bytes and the text of the line itself.
            let changed = mutate(requestBytes, others: [approvalBytes], using: &random)
            if let parsed = try? LeaseRequest.parse(line: LeaseRequest.linePrefix + Encoding.base64URL(changed)) {
                // Whatever parses is written in the one spelling, and the approval covers it only if it is the same request.
                #expect(parsed.bytes == changed)
                #expect(approval.approves(parsed, phoneKey: phone.publicKey) == (parsed == request))
            }
            let line = String(decoding: mutate(Array(request.line.utf8), others: [Array(approval.line.utf8)], using: &random), as: UTF8.self)
            _ = try? LeaseRequest.parse(line: line)

            let other = mutate(approvalBytes, others: [requestBytes], using: &random)
            if other != approvalBytes, let parsed = try? LeaseApproval.parse(line: LeaseApproval.linePrefix + Encoding.base64URL(other)) {
                #expect(!parsed.approves(request, phoneKey: phone.publicKey))
            }
            _ = try? PhoneApprovalKey.parse(line: PhoneApprovalKey.linePrefix + Encoding.base64URL(mutate(phone.publicKey, others: [approvalBytes], using: &random)))
        }
    }

    /// Hand-written hostile messages: each one is a way a parser has gone wrong somewhere before.
    @Test func hostileCorpusIsRefused() {
        func frame(_ build: (inout SSHWriter) -> Void) -> [UInt8] {
            var writer = SSHWriter()
            build(&writer)
            return writer.bytes
        }
        let session = sessionID(6)
        let good = signInData(session: session, keyBlob: sshKey.blob, hostKey: vps.blob)
        let corpus: [(String, [UInt8])] = [
            ("nothing", []),
            ("a type and nothing else", [SSHAgentMessage.signRequest]),
            ("a length of four gigabytes", [SSHAgentMessage.signRequest, 0xff, 0xff, 0xff, 0xff]),
            ("a length one past the end", [SSHAgentMessage.signRequest, 0, 0, 0, 2, 1]),
            ("identities with a tail", [SSHAgentMessage.requestIdentities, 0]),
            ("add identity", [17, 0, 0, 0, 0]),
            ("add smartcard key", [20, 0, 0, 0, 0, 0, 0, 0, 0]),
            ("remove all identities", [19]),
            ("lock", [22, 0, 0, 0, 0]),
            ("an unknown extension", frame { $0.byte(27); $0.string("query"); }),
            ("a bind with a boolean of 2", frame {
                let bind = vps.bind(sessionID: session)
                $0.byte(27); $0.string(SSHAgentMessage.sessionBindExtension); $0.string(bind.hostKey); $0.string(bind.sessionID); $0.string(bind.signature); $0.byte(2)
            }),
            ("an extension name with a line break", frame { $0.byte(27); $0.string("session-bind@openssh.com\n") }),
            ("a sign-in with a tail", frame { $0.byte(13); $0.string(sshKey.blob); $0.string(good + [0]); $0.uint32(0) }),
            ("a sign request with a tail", frame { $0.byte(13); $0.string(sshKey.blob); $0.string(good); $0.uint32(0); $0.byte(0) }),
            ("a sign-in whose user has a control character", frame {
                $0.byte(13); $0.string(sshKey.blob); $0.string(signInData(session: session, user: "root\u{1b}[2J", keyBlob: sshKey.blob, hostKey: vps.blob)); $0.uint32(0)
            }),
            ("a sign-in with no signature flag", frame {
                var data = good
                data[session.count + 4 + 1 + 4 + 6 + 4 + 14 + 4 + 34] = 0
                $0.byte(13); $0.string(sshKey.blob); $0.string(data); $0.uint32(0)
            }),
            ("a signature in the wrong namespace", frame { $0.byte(13); $0.string(signingKey.blob); $0.string(signatureData(namespace: "relocker-lease-approval-v2")); $0.uint32(0) }),
            ("SSHSIG with an empty namespace", frame { $0.byte(13); $0.string(signingKey.blob); $0.string(signatureData(namespace: "")); $0.uint32(0) }),
            ("SSHSIG magic and nothing else", frame { $0.byte(13); $0.string(signingKey.blob); $0.string(Array("SSHSIG".utf8)); $0.uint32(0) }),
            ("a short session ID", frame { $0.byte(13); $0.string(sshKey.blob); $0.string(signInData(session: [1, 2, 3], keyBlob: sshKey.blob, hostKey: vps.blob)); $0.uint32(0) }),
            ("an RSA SHA-1 flag", frame { $0.byte(13); $0.string(sshKey.blob); $0.string(good); $0.uint32(1) }),
            ("an empty key", frame { $0.byte(13); $0.string([]); $0.string(good); $0.uint32(0) })
        ]
        for (name, bytes) in corpus {
            var state = ConnectionState()
            _ = state.bind(vps.bind(sessionID: session))
            let accepted = feed(bytes, state: &state)
            #expect(!accepted, "\(name) was accepted")
        }
    }
}
