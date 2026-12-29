import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases
import ServiceKit

// A check, not part of Relocker: it is never put in Relocker Service.app. It links the service to a
// real Relocker server and takes it through a check-in, a lease, activity events and a
// revocation, so that the Swift side can be tested against the server's own code
// (apps/web/test/service.interop.test.ts drives it and plays the web app).
//
// Nobody is there to answer a prompt, so the keychain is stood in for by memory and every key is
// made to need none. That is chosen here, in this program's code: the `relocker` tool has no
// setting, argument or variable that does the same.
//
//   RELOCKER_LIVE_URL=http://127.0.0.1:<port> RELOCKER_LIVE_PASSWORD=… RELOCKER_LIVE_SECRET_KEY=… \
//     relocker-link-check <an empty folder>
//
// It prints "AUTHORIZE <address>" for the driver to approve, then "READY <json>" once the Mac is
// linked and has a lease. After a line on standard input it links a second time ("AUTHORIZE"
// again, then "RELINKED <json>"). The next line is an iPhone's token, which the driver linked: the
// check plays that iPhone too, with software keys, and prints "PHONE <json>" once it has been
// enrolled, approved one lease and declined another. After a line sent once the driver has
// removed the iPhone, it tries to send it a request ("PHONEGONE <json>"). After another, sent
// once the driver has removed the Mac, it checks in and prints "RESULT <json>".

final class Memory: BindingSecretStore, GenerationAnchor {
    private var secret: [UInt8]?
    private var generation: Int?
    func read() throws -> [UInt8]? { secret }
    func create() throws -> [UInt8] {
        secret = Encoding.randomBytes(32)
        return secret!
    }
    func load() throws -> Int? { generation }
    func save(_ generation: Int) throws { self.generation = generation }
}

func emit(_ word: String, _ object: [String: Any]) {
    let json = String(decoding: (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8), as: UTF8.self)
    print("\(word) \(json)")
}

func fail(_ words: String) -> Never {
    FileHandle.standardError.write(Data("relocker-link-check: \(words)\n".utf8))
    exit(1)
}

func word(_ answer: CheckIn?) -> String {
    switch answer {
    case .ok?: return "ok"
    case .revoked?: return "revoked"
    case let .relink(why)?: return "relink: \(why)"
    case .off?: return "off"
    case let .unreachable(why)?: return "unreachable: \(why)"
    case nil: return "not linked"
    }
}

/// The owner's iPhone: the Relocker app's own calls to the server (`LeaseRelayClient`, over the vault's
/// own client), and its two keys, here in software.
struct Phone {
    static let link = "the check's link"
    let client: LeaseRelayClient
    let approvalKey = try! MLDSA87.PrivateKey()
    let seed: Data
    let offer: PhoneOffer

    init(origin: String, token: String) throws {
        let api = RelockerAPI(origin: URL(string: origin)!, token: token)
        client = LeaseRelayClient { method, path, json, _ in try await api.send(method, path, json: json, timeout: 8) }
        let sealing = try LeaseRelay.makeSealingKey()
        seed = sealing.seed
        offer = try PhoneOffer(approvalKey: Array(approvalKey.publicKey.rawRepresentation), sealingKey: sealing.publicKey)
    }

    func offerKeys() throws {
        let client = client, offer = offer
        let seconds = try waited { try await client.offer(offer, link: Self.link) }
        guard (1...600).contains(seconds) else { throw VaultError("the server keeps the iPhone's keys for \(seconds) seconds") }
    }

    func held() throws -> LeaseRelayClient.Held? {
        let client = client
        return try waited { try await client.held(link: Self.link) }
    }

    /// Whether the server shows the iPhone a request in this state, or none at all.
    func shows(_ state: LeaseRelayClient.State?) -> Bool {
        do { return try held()?.state == state } catch { return false }
    }

    func answer(_ make: (LeaseRequest) throws -> LeaseAnswer) throws {
        guard let held = try held(), case let .waiting(sealed) = held.state else { throw VaultError("no request reached the iPhone") }
        let opened = try LeaseRelay.open(sealed, offer: offer, seed: seed), client = client
        let answer = try opened.answerKey.seal(try make(opened.request))
        try waited { try await client.answer(answer, to: held.id, link: Self.link) }
    }

    func approve() throws {
        try answer { request in
            .approved(try LeaseApproval(nonce: request.nonce, signature: Array(try approvalKey.signature(for: Data(LeaseApproval.message(for: request))))))
        }
    }
}

final class Answered<T>: @unchecked Sendable { var result: Result<T, Error>? }

/// This program has nothing else to do meanwhile, so it waits for a call where it stands.
func waited<T: Sendable>(_ work: @escaping @Sendable () async throws -> T) throws -> T {
    let box = Answered<T>(), done = DispatchSemaphore(value: 0)
    Task.detached {
        do { box.result = .success(try await work()) } catch { box.result = .failure(error) }
        done.signal()
    }
    done.wait()
    return try box.result!.get()
}

/// Waits for what the service does by itself, on its own timers.
func waitFor(_ what: String, _ done: () -> Bool) throws {
    let end = Date(timeIntervalSinceNow: 20)
    while !done() {
        guard Date() < end else { throw VaultError("waited 20 seconds for \(what)") }
        usleep(100_000)
    }
}

setvbuf(stdout, nil, _IOLBF, 0)
let environment = ProcessInfo.processInfo.environment
guard CommandLine.arguments.count == 2, let origin = environment["RELOCKER_LIVE_URL"], let password = environment["RELOCKER_LIVE_PASSWORD"],
    let secretKey = environment["RELOCKER_LIVE_SECRET_KEY"]
else { fail("give a folder, and RELOCKER_LIVE_URL, RELOCKER_LIVE_PASSWORD and RELOCKER_LIVE_SECRET_KEY") }
guard HardwareKeys.isAvailable else { fail("this Mac has no Secure Enclave") }

let folder = URL(fileURLWithPath: CommandLine.arguments[1])
let paths = ServicePaths(sockets: folder.appendingPathComponent("s").path, state: folder.appendingPathComponent("state"))
let memory = Memory()
var protection = Protection(personal: .open, approvalShort: .open, approvalLong: .open, unlock: .open, allowsPrompts: false)
protection.unlockNeedsUnlockedScreen = false

do {
    try FileManager.default.createDirectory(atPath: paths.sockets, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try ServiceRuntime.setUp(paths: paths, binding: memory, anchor: memory, protection: protection)
    let steps = LinkSteps(
        open: { print("AUTHORIZE \($0.absoluteString)") }, secretKey: { secretKey }, masterPassword: { password },
        say: { FileHandle.standardError.write(Data("\($0)\n".utf8)) })
    let summary = try ServiceRuntime.link(
        origin: origin, label: "Interop Mac", paths: paths, binding: memory, anchor: memory, protection: protection, steps: steps, announce: { _ in })

    func start() -> ServiceRuntime {
        ServiceRuntime(paths: paths, binding: memory, anchor: memory, protection: protection, macName: "Interop Mac")
    }
    var runtime = start()
    try runtime.unlock(caller: "the check")
    let first = word(runtime.checkIn())

    _ = try runtime.createKey(name: "mine", kind: .personal, caller: "the check", announce: { _ in })
    _ = try runtime.createKey(name: "commits", kind: .agentSigning, caller: "the check", announce: { _ in })
    _ = try runtime.createKey(name: "deploy", kind: .agentSSH, caller: "the check", announce: { _ in })
    // A server's P-384 host key: Relocker doesn't know a server by a key on a 256-bit curve. The
    // agent SSH key signs in there as `deploy`, and as no other account.
    let hostSecret = P384.Signing.PrivateKey()
    let hostKey = try SSHPublicKey.p384Blob(x963: Array(hostSecret.publicKey.x963Representation))
    _ = try runtime.addHost(
        name: "vps", address: "vps.example", port: 22, user: "deploy", hostKey: "\(SSHPublicKey.p384Type) \(Data(hostKey).base64EncodedString())",
        keyName: "deploy", caller: "the check", announce: { _ in })

    // What ssh asks an SSH agent to sign to sign in to that server as `deploy`, on a connection the
    // server bound with its own signature. (Commits are signed only during a lease that names a
    // repository, which needs a GitHub App this check doesn't import.)
    let agentKey = try runtime.core.key(named: "deploy")
    func signsIn() -> Bool {
        let session = [UInt8](repeating: 9, count: 32)
        guard let proof = try? hostSecret.signature(for: Data(session)), let blob = try? SSHPublicKey.p384SignatureBlob(rawSignature: Array(proof.rawRepresentation))
        else { return false }
        var connection = ConnectionState()
        guard connection.bind(SessionBind(hostKey: hostKey, sessionID: session, signature: blob, isForwarding: false)) else { return false }
        var request = SSHWriter()
        request.string(session)
        request.byte(50)
        request.string("deploy")
        request.string("ssh-connection")
        request.string("publickey-hostbound-v00@openssh.com")
        request.bool(true)
        request.string(SSHPublicKey.p384Type)
        request.string(agentKey.publicBlob)
        request.string(hostKey)
        return (try? runtime.core.sign(keyBlob: agentKey.publicBlob, data: request.bytes, flags: 0, connection: connection, caller: "the check").get()) != nil
    }
    let before = signsIn()
    // Three days: long enough to need check-ins.
    _ = try runtime.core.startLease(repositories: [], hostNames: ["vps"], seconds: 3 * 86_400, caller: "the check", announce: { _ in })
    let during = signsIn()
    let second = word(runtime.checkIn())
    runtime.sendEvents()
    emit("READY", [
        "linked": summary.isComplete, "firstCheckIn": first, "secondCheckIn": second, "signedInBeforeLease": before, "signedInDuringLease": during,
        "lease": runtime.core.status().lease != nil, "keys": runtime.core.holdings.keys.map(\.name).sorted()
    ])

    // Linking again, as `relocker link` does it: the service locked, then the same steps.
    guard readLine() != nil else { fail("the driver went away") }
    runtime.lock()
    let again = try ServiceRuntime.link(
        origin: origin, label: "Interop Mac", paths: paths, binding: memory, anchor: memory, protection: protection, steps: steps, announce: { _ in })
    runtime = start()
    try runtime.unlock(caller: "the check")
    emit("RELINKED", ["linked": again.isComplete, "checkIn": word(runtime.checkIn()), "keys": runtime.core.holdings.keys.map(\.name).sorted()])

    // The iPhone: enrolled with keys the server carried, then asked twice.
    guard let token = readLine() else { fail("the driver went away") }
    let phone = try Phone(origin: origin, token: token)
    try phone.offerKeys()
    let stranger = try Phone(origin: origin, token: token)
    let wrong = (try? runtime.enrollPhone(fingerprint: stranger.offer.fingerprint, name: "iPhone", caller: "the check", announce: { _, _ in })) == nil
    _ = try runtime.enrollPhone(fingerprint: phone.offer.fingerprint, name: "iPhone", caller: "the check", announce: { _, _ in })
    func send(seconds: Int) throws -> LeaseRequest {
        let request = try runtime.core.makeRequest(repositories: nil, hostNames: ["vps"], seconds: seconds, caller: "the check")
        guard case .sent = runtime.courier.send(request) else { throw VaultError("the request wasn't sent") }
        return request
    }
    let wanted = try send(seconds: 3_600)
    let asked = Date()
    try phone.approve()
    try waitFor("the approved lease") { runtime.core.status().lease != nil }
    let took = Date().timeIntervalSince(asked)
    let approvedByPhone = runtime.core.status().lease?.approver == .phone && runtime.core.status().lease?.end == wanted.until
    try waitFor("the result") { phone.shows(.ended(.started)) }
    let turnedDown = try send(seconds: 7_200)
    try phone.answer { _ in .declined }
    try waitFor("the decline") { runtime.core.standing(of: turnedDown.nonce) == .declined }
    try waitFor("the request to be gone") { phone.shows(nil) }
    emit("PHONE", [
        "wrongFingerprintRefused": wrong, "enrolled": runtime.core.status().phoneTakesRequests, "leaseApprovedByPhone": approvedByPhone,
        "startedWithinFiveSeconds": took < 5, "sameLeaseAfterDecline": runtime.core.status().lease?.end == wanted.until
    ])

    guard readLine() != nil else { fail("the driver went away") }
    let last = try runtime.core.makeRequest(repositories: nil, hostNames: ["vps"], seconds: 10_800, caller: "the check")
    var reason = ""
    if case let .notSent(why) = runtime.courier.send(last) { reason = why }
    emit("PHONEGONE", ["notSent": reason])

    guard readLine() != nil else { fail("the driver went away") }
    let third = word(runtime.checkIn())
    let locked = !runtime.core.status().isUnlocked
    let leaseGone = runtime.core.status().lease == nil
    runtime = start()
    try runtime.unlock(caller: "the check")
    emit("RESULT", [
        "checkInAfterRevoke": third, "lockedByRevoke": locked, "leaseEndedByRevoke": leaseGone, "keysAfterWipe": runtime.core.holdings.keys.map(\.name).sorted(),
        "linkedAfterWipe": runtime.linkSummary != nil, "checkInAfterWipe": word(runtime.checkIn())
    ])
} catch {
    fail("\(error)")
}
