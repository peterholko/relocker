import Darwin
import Foundation
import RelockerCore
import RelockerLeases

/// One message on the approvals and management sockets: the same four-byte length as the SSH
/// agent protocol uses, then a JSON object. Nothing secret is ever sent on either socket.
enum ControlMessage {
    static func read(_ connection: UnixConnection) throws -> [String: Any]? {
        guard let frame = try connection.readFrame() else { return nil }
        guard let object = try? JSONSerialization.jsonObject(with: Data(frame)) as? [String: Any] else {
            throw SocketError("The message isn't a JSON object.")
        }
        return object
    }

    static func write(_ connection: UnixConnection, _ object: [String: Any]) throws {
        try connection.writeFrame(Array(try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])))
    }

    static func failure(_ error: Error) -> [String: Any] {
        var answer: [String: Any] = ["ok": false, "error": "\(error)"]
        let reason = (error as? LeaseError)?.reason ?? (error as? SignRefusal)?.reason
        if let reason { answer["reason"] = reason.rawValue }
        return answer
    }

    static func status(_ status: LeaseStatus) -> [String: Any] {
        var object: [String: Any] = [
            "ok": true, "unlocked": status.isUnlocked, "linkHealthy": status.linkIsHealthy, "keepsUnlockedWithScreen": status.keepsUnlockedWithScreen
        ]
        if let seconds = status.secondsSinceCheckIn { object["secondsSinceCheckIn"] = seconds }
        if status.failedRevocations > 0 { object["failedRevocations"] = status.failedRevocations }
        if let lease = status.lease {
            object["lease"] = [
                "repositories": lease.repositories,
                "hosts": lease.hosts.map { ["name": $0.name, "user": $0.user, "fingerprint": $0.fingerprint, "key": $0.key] },
                "until": lease.end,
                "secondsLeft": status.secondsLeft ?? 0, "approvedBy": lease.approver.rawValue
            ] as [String: Any]
        }
        if let phone = status.phoneName {
            object["phone"] = phone
            object["phoneTakesRequests"] = status.phoneTakesRequests
        }
        return object
    }

    /// A list of strings, or nil when the field is absent. Anything else there is an error.
    static func strings(_ message: [String: Any], _ key: String) throws -> [String]? {
        guard let value = message[key], !(value is NSNull) else { return nil }
        guard let list = value as? [String] else { throw SocketError("\(key) must be a list of text.") }
        return list
    }

    static func seconds(_ message: [String: Any]) throws -> Int? {
        guard let value = message["seconds"], !(value is NSNull) else { return nil }
        // A JSON true would otherwise read as the number 1.
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(), number.doubleValue == Double(number.intValue) else {
            throw SocketError("seconds must be a whole number.")
        }
        let seconds = number.intValue
        guard seconds >= 0, seconds <= LeaseLimits.longest * 2 else {
            throw SocketError("seconds is out of range.")
        }
        return seconds
    }
}

/// `signing.sock`: the SSH agent protocol, and nothing else.
public enum SigningService {
    public static func serve(_ connection: UnixConnection, core: ServiceCore, caller: Caller) {
        var state = ConnectionState()
        while let frame = try? connection.readFrame() {
            let answer: [UInt8]
            switch try? SSHAgentRequest.parse(frame) {
            case .requestIdentities:
                answer = SSHAgentResponse.identities(core.visibleKeys().map { (blob: $0.publicBlob, comment: $0.name) })
            case let .sessionBind(bind):
                answer = state.bind(bind) ? SSHAgentResponse.success : SSHAgentResponse.failure
            case let .sign(keyBlob, data, flags):
                switch core.sign(keyBlob: keyBlob, data: data, flags: flags, connection: state, caller: caller) {
                case let .success(blob): answer = SSHAgentResponse.signature(blob)
                case .failure: answer = SSHAgentResponse.failure
                }
            case .refused, nil:
                // Adding or removing keys, locking, unknown extensions, and anything that doesn't
                // parse exactly: one answer, and nothing happens.
                answer = SSHAgentResponse.failure
            }
            guard (try? connection.writeFrame(answer)) != nil else { return }
        }
    }
}

/// `credentials.sock`: git's credential helper asks here, and nothing else does. The answer is a
/// one-hour token for the one repository asked about, and only during a lease that names it.
public enum CredentialsService {
    public static func serve(_ connection: UnixConnection, core: ServiceCore, caller: Caller) {
        while let message = try? ControlMessage.read(connection) {
            var answer: [String: Any]
            if message["op"] as? String == "get", let host = message["host"] as? String, let path = message["path"] as? String {
                switch core.credential(host: host, path: path, caller: caller) {
                case let .success(token): answer = ["ok": true, "username": "x-access-token", "password": token]
                case let .failure(refusal): answer = ControlMessage.failure(refusal)
                }
            } else {
                answer = ControlMessage.failure(SocketError("This socket only answers git's credential helper."))
            }
            guard (try? ControlMessage.write(connection, answer)) != nil else { return }
        }
    }
}

/// `approvals.sock`: asks for a lease for the iPhone to approve, takes the approval back, and
/// says what lease is running. It is allowed into the sandbox, so it can change nothing by
/// itself: a request is inert, and an approval is checked against the enrolled iPhone's key. The
/// service does the sending, so the sandbox needs no token and no way to your server.
public enum ApprovalsService {
    /// How the last request stands, for `relocker lease wait`.
    private static func progress(core: ServiceCore, courier: LeaseCourier?) -> [String: Any] {
        guard let last = core.lastRequest else { return ["ok": true, "unlocked": core.status().isUnlocked, "state": "none"] }
        var answer: [String: Any] = ["ok": true, "unlocked": true]
        switch last.standing {
        case let .waiting(seconds): (answer["state"], answer["secondsLeft"]) = ("waiting", seconds)
        case let .approved(until): (answer["state"], answer["until"]) = ("approved", until)
        case .declined: answer["state"] = "declined"
        case .ranOut: answer["state"] = "ranOut"
        case .dropped: answer["state"] = "dropped"
        }
        switch courier?.carriage(of: last.nonce) {
        case .sent?: answer["sent"] = true
        case let .failed(words)?: answer["failure"] = words
        case .notSent?, nil: answer["sent"] = false
        }
        return answer
    }

    public static func serve(_ connection: UnixConnection, core: ServiceCore, courier: LeaseCourier? = nil, caller: Caller) {
        while let message = try? ControlMessage.read(connection) {
            let answer: [String: Any]
            do {
                switch message["op"] as? String {
                case "status":
                    answer = ControlMessage.status(core.status())
                case "progress":
                    answer = progress(core: core, courier: courier)
                case "request":
                    let repositories = try ControlMessage.strings(message, "repositories"), hosts = try ControlMessage.strings(message, "hosts")
                    let request = try core.makeRequest(repositories: repositories, hostNames: hosts, seconds: try ControlMessage.seconds(message), caller: caller)
                    // The whole of what the iPhone will be asked, and what of it was carried
                    // forward from the last lease rather than named, so nothing rides along unseen.
                    var carried: [String] = []
                    if repositories == nil { carried.append("repositories") }
                    if hosts == nil { carried.append("hosts") }
                    var described: [String: Any] = [
                        "ok": true, "line": request.line, "until": request.until,
                        "repositories": request.repositories, "hosts": request.hosts.map { ["name": $0.name, "user": $0.user, "fingerprint": $0.fingerprint, "key": $0.key] },
                        "seconds": request.duration, "carriedForward": carried, "warnings": request.warnings
                    ]
                    // The line always comes back as well: whatever stops the sending, pasting works.
                    if let courier, message["send"] as? Bool == true {
                        switch courier.send(request) {
                        case .sent: described["delivery"] = "sent"
                        case .alreadyThere: described["delivery"] = "alreadyThere"
                        case let .notSent(why): described["notSent"] = why
                        }
                    }
                    // The same request asked for again has been waiting a while.
                    if case let .waiting(seconds) = core.standing(of: request.nonce) { described["validFor"] = seconds }
                    answer = described
                case "approve":
                    guard let line = message["line"] as? String else { throw SocketError("An approval needs its line.") }
                    let lease = try core.accept(approvalLine: line, caller: caller)
                    answer = ["ok": true, "until": lease.end]
                default:
                    throw SocketError("This socket only takes lease requests and approvals.")
                }
            } catch {
                answer = ControlMessage.failure(error)
            }
            guard (try? ControlMessage.write(connection, answer)) != nil else { return }
        }
    }
}

/// `management.sock`: everything that changes what the service will do. Never allowed into a
/// sandbox. Each change goes through a system prompt raised by an approval key.
public enum ManagementService {
    private static func text(_ message: [String: Any], _ key: String) throws -> String {
        guard let value = message[key] as? String, !value.isEmpty else { throw SocketError("The request needs \(key).") }
        return value
    }

    private static func describe(_ key: KeyRecord) -> [String: Any] {
        [
            "name": key.name, "kind": key.kind.rawValue,
            "publicKey": SSHPublicKey.line(type: SSHPublicKey.p384Type, blob: key.publicBlob, comment: key.name.replacingOccurrences(of: " ", with: "-")),
            "hosts": key.hosts.map { host -> [String: String] in
                var described = ["name": host.name, "fingerprint": host.fingerprint]
                if let user = host.user { described["user"] = user }
                return described
            }
        ]
    }

    /// What an AI agent is turned away from. Ending a lease and locking stay open to it: they
    /// only ever take access away, and are how you stop a lease through an agent when away.
    static let changes: Set<String> = ["unlock", "key-new", "key-remove", "host-add", "host-remove", "github-import", "lease-start", "phone-add", "phone-remove"]

    /// `agent` is the AI agent the request came through, when the service was told to turn those
    /// away. It is advice, not a wall: an agent that hides where it came from gets a prompt
    /// raised, and the approval keys behind the prompt are what actually decide.
    public static func serve(_ connection: UnixConnection, core: ServiceCore, manager: ServiceManaging?, caller: Caller, agent: ProcessStep? = nil) {
        // The code goes to the command before the prompt appears.
        let announce: (String) -> Void = { try? ControlMessage.write(connection, ["code": $0]) }
        while let message = try? ControlMessage.read(connection) {
            let answer: [String: Any]
            do {
                if let agent, changes.contains(message["op"] as? String ?? "") {
                    core.note("turned away \(caller): a change asked for by an AI agent")
                    throw SocketError(
                        "This was asked for by an AI agent (\(agent.name), pid \(agent.pid)). Changes to keys, servers and leases are yours to ask for: "
                            + "run the command yourself, in your own terminal. An agent can ask for a lease with `relocker lease renew`, for your iPhone to approve.")
                }
                switch message["op"] as? String {
                case "status":
                    var status = ControlMessage.status(core.status())
                    status["enclaveWaiting"] = EnclaveCalls.shared.waiting
                    if let mode = manager?.currentMode() { status["mode"] = mode.json }
                    if let link = manager?.linkSummary {
                        var described: [String: Any] = ["origin": link.origin, "linkedAt": link.linkedAt, "complete": link.isComplete]
                        if let last = link.lastCheckIn {
                            described["checkIn"] = last.result
                            described["checkInAt"] = last.at
                        }
                        status["link"] = described
                    }
                    answer = status
                case "keys":
                    answer = [
                        "ok": true, "keys": core.holdings.keys.map(describe), "repositories": core.holdings.repositories,
                        "servers": (manager?.servers() ?? []).map { ["name": $0.name, "address": $0.address, "port": $0.port, "user": $0.user ?? ""] as [String: Any] }
                    ]
                case "unlock", "key-new", "key-remove", "host-add", "host-remove", "github-import":
                    guard let manager else { throw SocketError("This is the demo service, which holds no real keys to manage.") }
                    switch message["op"] as? String {
                    case "unlock":
                        try manager.unlock(caller: caller, announce: announce)
                        answer = ["ok": true]
                    case "key-new":
                        guard let kind = KeyKind(rawValue: try text(message, "kind")) else { throw SocketError("The kind of key must be personal, agentSSH or agentSigning.") }
                        answer = ["ok": true, "key": describe(try manager.createKey(name: try text(message, "name"), kind: kind, caller: caller, announce: announce))]
                    case "key-remove":
                        try manager.removeKey(name: try text(message, "name"), caller: caller, announce: announce)
                        answer = ["ok": true]
                    case "github-import":
                        // The key travels as a file's path: the service reads the file itself.
                        try manager.importGitHubApp(
                            appID: try text(message, "appId"), installationID: try text(message, "installationId"), keyFile: try text(message, "keyFile"),
                            repositories: try ControlMessage.strings(message, "repositories") ?? [], caller: caller, announce: announce)
                        answer = ["ok": true]
                    case "host-add":
                        let added = try manager.addHost(
                            name: try text(message, "name"), address: try text(message, "address"), port: message["port"] as? Int ?? 22,
                            user: message["user"] as? String, hostKey: try text(message, "hostKey"), keyName: message["key"] as? String, caller: caller, announce: announce)
                        answer = ["ok": true, "key": added.key.name, "fingerprint": added.host.fingerprint]
                    default:
                        try manager.removeHost(name: try text(message, "name"), keyName: message["key"] as? String, caller: caller, announce: announce)
                        answer = ["ok": true]
                    }
                case "lease-start":
                    let lease = try core.startLease(
                        repositories: try ControlMessage.strings(message, "repositories") ?? [], hostNames: try ControlMessage.strings(message, "hosts") ?? [],
                        seconds: try ControlMessage.seconds(message), caller: caller, announce: announce,
                        notes: { try? ControlMessage.write(connection, ["notes": $0]) })
                    answer = ["ok": true, "until": lease.end]
                case "lease-end":
                    core.lock(because: .ended)
                    answer = ["ok": true]
                case "lock":
                    core.lock(because: .locked)
                    answer = ["ok": true]
                case "phone-add":
                    let name = message["name"] as? String ?? "iPhone"
                    let announce: (String, String) -> Void = { try? ControlMessage.write(connection, ["fingerprint": $0, "code": $1]) }
                    let fingerprint: String
                    if let typed = message["fingerprint"] as? String {
                        guard let manager else { throw SocketError("This is the demo service, which is linked to no server.") }
                        fingerprint = try manager.enrollPhone(fingerprint: typed, name: name, caller: caller, announce: announce)
                    } else {
                        guard let line = message["line"] as? String else { throw SocketError("Enrolling an iPhone needs its fingerprint, or its key line.") }
                        fingerprint = try core.enrollPhone(keyLine: line, name: name, caller: caller, announce: announce)
                    }
                    answer = ["ok": true, "fingerprint": fingerprint]
                case "phone-remove":
                    try core.removePhone(caller: caller, announce: { try? ControlMessage.write(connection, ["code": $0]) })
                    answer = ["ok": true]
                default:
                    throw SocketError("Unknown management request.")
                }
            } catch {
                answer = ControlMessage.failure(error)
            }
            guard (try? ControlMessage.write(connection, answer)) != nil else { return }
        }
    }
}

/// The service's listening sockets. Each has one job and refuses the others' requests, because
/// each speaks only its own protocol.
public final class SocketServer {
    public static let signing = "signing.sock"
    public static let approvals = "approvals.sock"
    public static let credentials = "credentials.sock"
    public static let management = "management.sock"
    /// More connections than this at once to one socket are turned away, so that a program
    /// opening sockets in a loop can't use the service up.
    static let connectionLimit = 64

    private let core: ServiceCore
    private var listeners: [(UnixListener, (UnixConnection, ServiceCore, Caller) -> Void)] = []
    private let lock = NSLock()
    private var open: [String: Int] = [:]
    private let ancestry: (pid_t) -> [ProcessStep]

    /// `directory` must belong to this user alone. The sockets are made inside it, each
    /// readable and writable by this user only. With `turnsAgentsAway`, changes that an AI agent
    /// asks for on the management socket are refused; the real service sets it, and the tests
    /// and the demo, which are themselves run by agents, don't.
    public init(
        directory: String, core: ServiceCore, manager: ServiceManaging? = nil, courier: LeaseCourier? = nil, turnsAgentsAway: Bool = false,
        ancestry: @escaping (pid_t) -> [ProcessStep] = Callers.ancestry
    ) throws {
        self.core = core
        self.ancestry = ancestry
        var info = stat()
        guard lstat(directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid(), info.st_mode & 0o077 == 0 else {
            throw SocketError("\(directory) must be a folder that only you can open.")
        }
        listeners = [
            (try UnixListener(path: directory + "/" + Self.signing), {
                $0.setTimeout(readSeconds: 300, writeSeconds: 15)
                SigningService.serve($0, core: $1, caller: $2)
            }),
            (try UnixListener(path: directory + "/" + Self.approvals), {
                $0.setTimeout(readSeconds: 10, writeSeconds: 10)
                ApprovalsService.serve($0, core: $1, courier: courier, caller: $2)
            }),
            (try UnixListener(path: directory + "/" + Self.credentials), {
                $0.setTimeout(readSeconds: 10, writeSeconds: 10)
                CredentialsService.serve($0, core: $1, caller: $2)
            }),
            (try UnixListener(path: directory + "/" + Self.management), {
                $0.setTimeout(readSeconds: 10, writeSeconds: 10)
                ManagementService.serve($0, core: $1, manager: manager, caller: $2, agent: turnsAgentsAway ? $2.agent : nil)
            })
        ]
    }

    public func start() {
        for (listener, serve) in listeners {
            Thread.detachNewThread { [self] in
                while let connection = try? listener.accept() {
                    guard enter(listener.path) else {
                        connection.close()
                        continue
                    }
                    Thread.detachNewThread { [self] in
                        defer {
                            connection.close()
                            leave(listener.path)
                        }
                        var peerUid: uid_t = 0
                        var peerGid: gid_t = 0
                        guard getpeereid(connection.fd, &peerUid, &peerGid) == 0, peerUid == getuid() else {
                            return
                        }
                        serve(connection, core, caller(of: connection))
                    }
                }
            }
        }
    }

    public func stop() {
        listeners.forEach { $0.0.close() }
    }

    private func enter(_ path: String) -> Bool {
        lock.withLock {
            guard open[path, default: 0] < Self.connectionLimit else { return false }
            open[path, default: 0] += 1
            return true
        }
    }

    private func leave(_ path: String) {
        lock.withLock { open[path, default: 1] -= 1 }
    }

    /// Who connected, and who ran them, for the log and for prompts. It decides nothing about
    /// keys: a process can be made to look like another, and the approval keys are the real gate.
    private func caller(of connection: UnixConnection) -> Caller {
        guard let token = try? PeerIdentity.auditToken(ofPeer: connection.fd) else { return Callers.caller(for: []) }
        // The fifth word of an audit token is the process ID.
        return Callers.caller(for: ancestry(pid_t(bitPattern: token.val.5)))
    }
}

/// What a command sends to the service. One request, and the answers until the final one.
/// The program on the other end of the service's socket isn't Relocker.
public struct ListenerMismatch: Error, CustomStringConvertible {
    public let description: String
}

public enum ServiceClient {
    /// Checks that the program listening is this same build of Relocker, by the running code's
    /// signature and not by its name or its file. Anything can put a socket file where the
    /// service's should be; this is how the command knows before it says anything.
    public static func checkListener(_ connection: UnixConnection) throws {
        guard let hash = (try? PeerIdentity.own())?.cdHash, !hash.isEmpty else {
            throw ListenerMismatch(description: "This build of Relocker has no code signature, so it can't check who is listening on the service's socket.")
        }
        let requirement = "cdhash H\"\(hash.map { String(format: "%02x", $0) }.joined())\""
        guard let token = try? PeerIdentity.auditToken(ofPeer: connection.fd), PeerIdentity.satisfies(token, requirement: requirement) else {
            throw ListenerMismatch(
                description: "The program listening on the service's socket isn't this build of Relocker, so nothing was sent to it. "
                    + "If Relocker was just updated, restart the service.")
        }
    }

    /// `checkingListener` is for the management socket: see `checkListener`.
    public static func send(
        _ request: [String: Any], to socketPath: String, checkingListener: Bool = false, interim: ([String: Any]) -> Void = { _ in }
    ) throws -> [String: Any] {
        let connection = try UnixConnection.connect(path: socketPath)
        defer { connection.close() }
        if checkingListener { try checkListener(connection) }
        try ControlMessage.write(connection, request)
        while let answer = try ControlMessage.read(connection) {
            if answer["ok"] != nil { return answer }
            interim(answer)
        }
        throw SocketError("The service closed the connection without answering.")
    }
}
