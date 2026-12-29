import ServiceKit
import Foundation
import LocalAuthentication
import Security

/// Serves one throwaway Secure Enclave key over the SSH agent protocol, and logs every request.
///
/// It exists to answer two S1 questions: do `ssh`, `ssh-keygen` and `git` on this Mac work with
/// such a key through an agent socket, and how many signatures does ordinary git work ask for
/// (each one would be a system prompt for the personal key). It signs anything well-formed that
/// it is asked to: there is no lease, no host check and no policy. It is not the service.
enum SigningSocketSpike {
    /// What every signature needs from the person at the Mac.
    enum Access {
        case none
        /// The system prompt: Touch ID where there is one, otherwise the Mac password.
        case presence
        /// An Apple Watch, or the Mac password.
        case watch

        var flags: SecAccessControlCreateFlags {
            switch self {
            case .none: return []
            case .presence: return [.userPresence]
            case .watch:
                return [.companion, .or, .devicePasscode]
            }
        }
    }

    /// `timeout` is the service's own limit on a prompt: after that many seconds it withdraws it.
    static func serve(directory: String, access: Access, timeout: TimeInterval?) -> Int32 {
        let presence = access != .none
        do {
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let key = try EnclaveKey.create(flags: access.flags)
            let blob = try SSHPublicKey.p384Blob(x963: key.publicPoint)
            let line = SSHPublicKey.line(type: SSHPublicKey.p384Type, blob: blob, comment: "relocker-spike")
            try (line + "\n").write(toFile: (directory as NSString).appendingPathComponent("key.pub"), atomically: true, encoding: .utf8)

            let log = RequestLog(path: (directory as NSString).appendingPathComponent("requests.log"))
            let listener = try UnixListener(path: (directory as NSString).appendingPathComponent("signing.sock"))
            print("listening: \(listener.path)")
            print("public key: \(line)")
            print(presence ? "every signature raises the system prompt" : "no presence requirement: nothing prompts")

            while true {
                let connection = try listener.accept()
                DispatchQueue.global().async {
                    handle(connection, key: key, blob: blob, presence: presence, timeout: timeout, log: log)
                }
            }
        } catch {
            FileHandle.standardError.write(Data("signing-socket: \(error)\n".utf8))
            return 1
        }
    }

    private static func handle(_ connection: UnixConnection, key: EnclaveKey, blob: [UInt8], presence: Bool, timeout: TimeInterval?, log: RequestLog) {
        defer { connection.close() }
        let caller = (try? PeerIdentity.identity(for: PeerIdentity.auditToken(ofPeer: connection.fd)))
        let who = caller.map { "\($0.path.map { ($0 as NSString).lastPathComponent } ?? "?") pid=\($0.pid)" } ?? "unknown caller"
        var bound: SessionBind?
        do {
            while let frame = try connection.readFrame() {
                let request: SSHAgentRequest
                do {
                    request = try SSHAgentRequest.parse(frame)
                } catch {
                    log.write("refused unparseable (\(error)) from \(who)")
                    try connection.writeFrame(SSHAgentResponse.failure)
                    continue
                }
                switch request {
                case .requestIdentities:
                    log.write("identities from \(who)")
                    try connection.writeFrame(SSHAgentResponse.identities([(blob: blob, comment: "relocker-spike")]))
                case .sessionBind(let bind):
                    bound = bind
                    var hostKey = SSHReader(bind.hostKey)
                    let type = (try? hostKey.text()) ?? "?"
                    log.write("session-bind hostkey=\(type) forwarded=\(bind.isForwarding) from \(who)")
                    try connection.writeFrame(SSHAgentResponse.success)
                case .sign(let keyBlob, let data, let flags):
                    guard keyBlob == blob else {
                        log.write("refused sign for a key this socket doesn't hold, from \(who)")
                        try connection.writeFrame(SSHAgentResponse.failure)
                        continue
                    }
                    let reason: String
                    do {
                        switch try SignPayload.classify(data) {
                        case .sshsig(let namespace, let hashAlgorithm, _):
                            log.write("sign sshsig namespace=\(namespace) hash=\(hashAlgorithm) flags=\(flags) from \(who)")
                            reason = "sign as “\(namespace)” for \(who)"
                        case .userAuth(let auth):
                            let sameSession = bound.map { $0.sessionID == auth.sessionID }
                            let sameHost = auth.hostKey.flatMap { requested in bound.map { $0.hostKey == requested } }
                            log.write("sign userauth user=\(auth.user) method=\(auth.method) algorithm=\(auth.algorithm) bound=\(bound != nil) session-matches=\(sameSession.map(String.init) ?? "n/a") hostkey-matches=\(sameHost.map(String.init) ?? "n/a") flags=\(flags) from \(who)")
                            reason = "sign in as \(auth.user) for \(who)"
                        }
                    } catch {
                        log.write("refused sign of unrecognised data (\(error)) from \(who)")
                        try connection.writeFrame(SSHAgentResponse.failure)
                        continue
                    }
                    let started = Date()
                    func seconds() -> String { String(format: "%.1f", Date().timeIntervalSince(started)) }
                    do {
                        // A prompt appears only when this run asked for one.
                        var context = EnclaveKey.silent()
                        if presence {
                            let prompt = LAContext()
                            prompt.localizedReason = reason
                            context = prompt
                            if let timeout {
                                DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { prompt.invalidate() }
                            }
                        }
                        let signature = try key.sign(Data(data), context: context)
                        if presence { log.write("answered: signed after \(seconds()) s for \(who)") }
                        try connection.writeFrame(SSHAgentResponse.signature(SSHPublicKey.p384SignatureBlob(rawSignature: signature)))
                    } catch {
                        log.write("signature not made after \(seconds()) s (\(error)) for \(who)")
                        try connection.writeFrame(SSHAgentResponse.failure)
                    }
                case .refused(let what):
                    log.write("refused \(what) from \(who)")
                    try connection.writeFrame(SSHAgentResponse.failure)
                }
            }
        } catch {
            log.write("connection ended (\(error)) from \(who)")
        }
    }
}

/// Appends one line per request, in order, from any thread.
final class RequestLog: @unchecked Sendable {
    private let queue = DispatchQueue(label: "relocker.spike.log")
    private let handle: FileHandle?

    init(path: String) {
        FileManager.default.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600])
        handle = FileHandle(forWritingAtPath: path)
    }

    func write(_ line: String) {
        queue.sync {
            print(line)
            handle?.write(Data((line + "\n").utf8))
        }
    }
}
