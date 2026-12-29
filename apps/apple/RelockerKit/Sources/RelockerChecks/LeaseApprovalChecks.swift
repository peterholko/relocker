import CryptoKit
import Foundation
import LocalAuthentication
import RelockerCore
import RelockerLeases
import Security

/// A signer for the checks: a key in memory, or whatever the check wants a signer to do wrong.
/// It remembers what it was asked to sign.
@available(iOS 26.0, macOS 26.0, *)
final class CheckSigner: ApprovalSigner, @unchecked Sendable {
    let publicKey: Bytes
    private let signing: (Bytes) throws -> Bytes
    private let lock = NSLock()
    private var messages: [Bytes] = []

    struct Refused: Error {}

    init(publicKey: Bytes, signing: @escaping (Bytes) throws -> Bytes) {
        self.publicKey = publicKey
        self.signing = signing
    }

    /// A working key.
    convenience init(_ key: MLDSA87.PrivateKey? = nil) {
        let key = key ?? (try! MLDSA87.PrivateKey())
        self.init(publicKey: Bytes(key.publicKey.rawRepresentation)) { message in
            Bytes(try key.signature(for: Data(message)))
        }
    }

    var signed: [Bytes] { lock.withLock { messages } }

    func sign(_ message: Bytes) async throws -> Bytes {
        lock.withLock { messages.append(message) }
        return try signing(message)
    }
}

/// Stands in for where the app keeps the last approved lease (the Keychain, on an iPhone). It
/// holds the record as it would be written, so `reload` reads it back as the app does after a restart.
@available(iOS 26.0, macOS 26.0, *)
final class CheckLeaseStore: @unchecked Sendable {
    private let lock = NSLock()
    private var saved: Data?
    private var failing = false
    private var count = 0

    init() throws {}

    var failsSaves: Bool {
        get { lock.withLock { failing } }
        set { lock.withLock { failing = newValue } }
    }

    var records: Int { lock.withLock { count } }

    func reload() throws -> ApprovedLease? {
        try lock.withLock { try saved.map { try JSONDecoder().decode(ApprovedLease.self, from: $0) } }
    }

    func record(_ lease: ApprovedLease) throws {
        try lock.withLock {
            if failing { throw CheckSigner.Refused() }
            saved = try JSONEncoder().encode(lease)
            count += 1
        }
    }
}

/// The iPhone's side of a lease approval: reading a pasted request, saying what's new in it,
/// signing it, and remembering it.
@available(iOS 26.0, macOS 26.0, *)
enum LeaseApprovalChecks {
    static func run(_ run: CheckRun) async {
        await run.check("lease approval flow: a pasted request is read, shown and signed, for that request and key only") {
            let signer = CheckSigner()
            let approver = try LeaseApprover(signer: signer)
            try expectEqual(approver.keyLine, try PhoneApprovalKey.line(publicKey: signer.publicKey))
            try expectEqual(approver.fingerprint, PhoneApprovalKey.fingerprint(publicKey: signer.publicKey))

            let request = try LeaseChecks.sample()
            let review = try approver.read("  \(LeaseChecks.line)\n", lastApproved: nil)
            try expectEqual(review.request, request, "what is shown is what the line holds")
            try expectEqual([review.request.mac] + review.request.repositories + review.request.warnings, ["Mac mini", "octo/app", "octo/site", "octo/site is public"])
            try expectEqual(review.request.hosts, [LeaseChecks.host()])
            try expect(review.differences.isFirst, "nothing was approved here before")
            try expect(signer.signed.isEmpty, "reading signs nothing")

            let store = try CheckLeaseStore()
            let now = Date(timeIntervalSince1970: 1_796_342_460.9)
            let approval = try await approver.approve(review, now: now) { try store.record($0) }
            try expectEqual(signer.signed.map(Encoding.hex), [LeaseChecks.message], "the key signs the request's message and nothing else")
            try expectEqual(try LeaseApproval.parse(line: approval.line), approval, "the line to copy back")
            try expect(approval.approves(request, phoneKey: signer.publicKey), "the Mac's check, with its own copy")
            try expect(!approval.approves(try LeaseChecks.sample(length: 86_401), phoneKey: signer.publicKey), "a lease one second longer")
            try expect(!approval.approves(try LeaseChecks.sample(repositories: ["octo/app", "octo/site", "octo/more"]), phoneKey: signer.publicKey), "an added repository")
            try expect(!approval.approves(try LeaseChecks.sample(nonce: Array(1..<17)), phoneKey: signer.publicKey), "another request")
            try expect(!approval.approves(request, phoneKey: CheckSigner().publicKey), "another iPhone's key")
            try expectEqual(
                try store.reload(),
                ApprovedLease(request: LeaseChecks.line, key: approver.keyLine, approved: Date(timeIntervalSince1970: 1_796_342_460)),
                "recorded once signed")

            try expectThrows("a key of another kind") {
                _ = try LeaseApprover(signer: CheckSigner(publicKey: Array(repeating: 4, count: 65)) { _ in [] })
            }
        }

        await run.check("lease approval flow: what's new is measured from the last approved lease, and survives a restart") {
            let signer = CheckSigner()
            let store = try CheckLeaseStore()
            let first = try LeaseApprover(signer: signer)
            _ = try await first.approve(try first.read(LeaseChecks.line, lastApproved: nil)) { try store.record($0) }

            // After a restart: a new approver for the same key, and the record read back from the file.
            let approver = try LeaseApprover(signer: signer)
            let renewal = try LeaseChecks.sample(issued: 1_796_400_000, nonce: Array(1..<17))
            try expect(try approver.read(renewal.line, lastApproved: try store.reload()).differences.isSameLease, "the same lease a day later is a renewal")

            let bigger = try LeaseChecks.sample(repositories: ["octo/app", "octo/site", "octo/secrets"], length: 3 * 86_400, nonce: Array(2..<18))
            let review = try approver.read(bigger.line, lastApproved: try store.reload())
            try expectEqual(review.differences.addedRepositories, ["octo/secrets"])
            try expectEqual(review.differences.longerBy, 2 * 86_400)
            try expect(review.differences.addsSomething && !review.differences.isSameLease, "marked as new")
            // Reading a request, however often, changes nothing: only an approval moves the mark.
            try expect(try approver.read(renewal.line, lastApproved: try store.reload()).differences.isSameLease, "a request that was only read isn't remembered")

            _ = try await approver.approve(review) { try store.record($0) }
            try expect(try approver.read(bigger.line, lastApproved: try store.reload()).differences.isSameLease, "once approved, it's the new mark")
            let back = try approver.read(renewal.line, lastApproved: try store.reload()).differences
            try expectEqual(back.removedRepositories, ["octo/secrets"])
            try expect(!back.addsSomething && !back.isSameLease, "less than before")

            // A new key starts with nothing approved, so its first request shows everything as new.
            let replaced = try LeaseApprover(signer: CheckSigner())
            try expect(try replaced.read(renewal.line, lastApproved: try store.reload()).differences.isFirst, "a lease another key approved isn't the mark")
            try expect(replaced.lastRequest(try store.reload()) == nil && approver.lastRequest(try store.reload()) == bigger, "the last request, by key")
            // So does a record that no longer reads.
            let damaged = ApprovedLease(request: String(bigger.line.dropLast(3)), key: approver.keyLine, approved: Date())
            try expect(try approver.read(renewal.line, lastApproved: damaged).differences.isFirst, "a damaged record counts as none")
        }

        await run.check("lease approval flow: a signature that fails or doesn't verify records nothing") {
            let request = try LeaseChecks.sample()
            let key = try MLDSA87.PrivateKey()
            let publicKey = Bytes(key.publicKey.rawRepresentation)
            let other = try MLDSA87.PrivateKey()
            let broken: [(String, CheckSigner)] = [
                ("Face ID cancelled", CheckSigner(publicKey: publicKey) { _ in throw CheckSigner.Refused() }),
                ("signed by another key", CheckSigner(publicKey: publicKey) { Bytes(try other.signature(for: Data($0))) }),
                ("signed something else", CheckSigner(publicKey: publicKey) { _ in Bytes(try key.signature(for: Data(request.bytes))) }),
                // ML-DSA can sign "for a purpose" (its context). An approval is signed with none.
                ("signed for a purpose", CheckSigner(publicKey: publicKey) { Bytes(try key.signature(for: Data($0), context: Data("lease".utf8))) }),
                ("a signature cut short", CheckSigner(publicKey: publicKey) { Bytes(try key.signature(for: Data($0)).dropLast()) }),
                ("a signature of the right length that is all zeros", CheckSigner(publicKey: publicKey) { _ in Bytes(repeating: 0, count: ApprovalSignature.length) }),
                ("no signature", CheckSigner(publicKey: publicKey) { _ in [] })
            ]
            for (label, signer) in broken {
                let store = try CheckLeaseStore()
                let approver = try LeaseApprover(signer: signer)
                let review = try approver.read(request.line, lastApproved: nil)
                try await expectThrows(label) { _ = try await approver.approve(review) { try store.record($0) } }
                try expectEqual(store.records, 0, "\(label): nothing recorded")
                try expect(try store.reload() == nil, "\(label): nothing on disk")
                try expect(try approver.read(request.line, lastApproved: try store.reload()).differences.isFirst, "\(label): still the first lease")
            }

            // The other way round: signed, but the record couldn't be saved. The approval isn't
            // handed out, so no lease is approved that the next request won't be compared with.
            let store = try CheckLeaseStore()
            let signer = CheckSigner(key)
            let approver = try LeaseApprover(signer: signer)
            let review = try approver.read(request.line, lastApproved: nil)
            store.failsSaves = true
            try await expectThrows("a record that can't be saved") { _ = try await approver.approve(review) { try store.record($0) } }
            try expect(try store.reload() == nil, "nothing recorded")
            store.failsSaves = false
            let approval = try await approver.approve(review) { try store.record($0) }
            try expect(approval.approves(request, phoneKey: publicKey) && store.records == 1, "and it works once the record can be saved")
        }

        run.check("lease approval flow: lines that aren't requests are refused in plain words") {
            let approver = try LeaseApprover(signer: CheckSigner())
            let good = String(decoding: try LeaseChecks.sample().bytes, as: UTF8.self)
            let bad: [(String, String)] = [
                ("", "This isn't a lease request from Relocker."),
                ("hello", "This isn't a lease request from Relocker."),
                ("otpauth://totp/Example:a?secret=JBSWY3DPEHPK3PXP", "This isn't a lease request from Relocker."),
                (LeaseChecks.approvalLine, "This isn't a lease request from Relocker."),
                (LeaseChecks.phoneLine, "This isn't a lease request from Relocker."),
                (LeaseChecks.line + " and again " + LeaseChecks.line, "There is more than one line of that kind here. Paste just one."),
                (String(LeaseChecks.line.dropLast(6)), "The line is damaged: part of it is missing or was changed."),
                (LeaseChecks.lineFor(String(good.dropLast(10))), "The request is damaged: part of it is missing or was changed."),
                (LeaseChecks.lineFor(good.replacingOccurrences(of: "\"v\":2", with: "\"v\":3")), "This request is in a newer form than this app understands. Update the app."),
                (
                    LeaseChecks.lineFor(good.replacingOccurrences(of: "\"v\":2", with: "\"v\":1")),
                    "This request comes from an older Relocker on the Mac, which doesn't say which account and key may sign in. Update Relocker on the Mac and ask again."
                ),
                (LeaseChecks.lineFor(good.replacingOccurrences(of: "1796428800", with: "1797000000")), "The lease is longer than 7 days."),
                (LeaseChecks.lineFor(good.replacingOccurrences(of: ",\"mac\"", with: ", \"mac\"")), "The request isn't written the way Relocker writes it.")
            ]
            for (line, words) in bad {
                do {
                    _ = try approver.read(line, lastApproved: nil)
                    throw CheckFailure(description: "read \(line.prefix(40).debugDescription) as a request")
                } catch let error as LeaseApprovalError {
                    // What a screen shows for any error: the same words LeaseRequest.parse gave.
                    try expectEqual((error as Error).localizedDescription, words, String(line.prefix(40)))
                }
            }
        }

        run.check("lease approval flow: a request's age, by this iPhone's clock") {
            let review = try LeaseApprover(signer: CheckSigner()).read(LeaseChecks.line, lastApproved: nil)
            func age(_ offset: Double) -> LeaseReview.Age { review.age(at: Date(timeIntervalSince1970: 1_796_342_400 + offset)) }
            try expectEqual(age(0), .open(seconds: 0))
            try expectEqual(age(125.7), .open(seconds: 125))
            try expectEqual(age(599), .open(seconds: 599))
            try expectEqual(age(600), .expired(seconds: 600), "the Mac's 10 minutes are up")
            try expectEqual(age(5 * 3_600), .expired(seconds: 18_000))
            try expectEqual(age(-60), .open(seconds: 0), "clocks a little apart")
            try expectEqual(age(-61), .ahead(seconds: 61))
        }

        await run.check("approval key: a key made the way the app makes one signs, and the Mac's check verifies it") {
            // The key the simulator uses. An iPhone's is the same kind of key, kept in the Secure Enclave.
            let made = try ApprovalKeyOperations.makeSoftwareKey()
            try expectEqual(made.publicKey.count, ApprovalSignature.publicKeyLength)
            let request = try LeaseChecks.sample()
            for _ in 0..<4 {
                let raw = try ApprovalKeyOperations.sign(LeaseApproval.message(for: request), softwareKey: made.seed, publicKey: made.publicKey)
                try expectEqual(raw.count, ApprovalSignature.length)
                try expect(try LeaseApproval(nonce: request.nonce, signature: raw).approves(request, phoneKey: made.publicKey), "verified as the Mac will")
            }
            let approver = try LeaseApprover(signer: CheckSigner(publicKey: made.publicKey) {
                try ApprovalKeyOperations.sign($0, softwareKey: made.seed, publicKey: made.publicKey)
            })
            let approval = try await approver.approve(try approver.read(request.line, lastApproved: nil)) { _ in }
            try expect(approval.approves(request, phoneKey: made.publicKey), "through the whole flow")

            // A stored key signs only as the key the screen showed. Another one never signs in its place.
            let other = try ApprovalKeyOperations.makeSoftwareKey()
            try expectThrows("another key under this key's name") {
                _ = try ApprovalKeyOperations.sign(LeaseApproval.message(for: request), softwareKey: other.seed, publicKey: made.publicKey)
            }
        }

        run.check("approval key: the Secure Enclave makes one and signs with it, where there is one") {
            // The calls an iPhone makes, on this Mac's chip. One difference: this key asks for
            // nothing, where an iPhone's asks for Face ID. Nothing can be shown either way: the
            // key is made and used under contexts that forbid it. The simulator has no chip.
            guard SecureEnclave.isAvailable else { return }
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], nil) else {
                throw CheckFailure(description: "the access control couldn't be made")
            }
            func silent() -> LAContext {
                let context = LAContext()
                context.interactionNotAllowed = true
                return context
            }
            let made = try ApprovalKeyOperations.makeEnclaveKey(access: access)
            try expectEqual(made.publicKey.count, ApprovalSignature.publicKeyLength)
            let request = try LeaseChecks.sample()
            let raw = try ApprovalKeyOperations.sign(LeaseApproval.message(for: request), enclaveKey: made.handle, publicKey: made.publicKey, context: silent())
            try expect(try LeaseApproval(nonce: request.nonce, signature: raw).approves(request, phoneKey: made.publicKey), "verified as the Mac will")
            let other = try ApprovalKeyOperations.makeEnclaveKey(access: access)
            try expectThrows("another key's handle under this key's name") {
                _ = try ApprovalKeyOperations.sign(LeaseApproval.message(for: request), enclaveKey: other.handle, publicKey: made.publicKey, context: silent())
            }
        }
    }
}
