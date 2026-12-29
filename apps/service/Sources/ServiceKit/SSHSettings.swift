import Foundation

/// Where a server is, for `ssh`. None of this is secret, and none of it decides anything: a
/// server is still known by its host key, and the lease still names it. This is only what `ssh`
/// needs in order to get there.
public struct ServerEntry: Codable, Equatable {
    public var name: String
    public var address: String
    public var port: Int
    public var user: String?
    /// The server's public host key as its type and base64, the way `known_hosts` writes it.
    public var hostKey: String

    public init(name: String, address: String, port: Int = 22, user: String? = nil, hostKey: String) {
        self.name = name
        self.address = address
        self.port = port
        self.user = user
        self.hostKey = hostKey
    }
}

/// The settings `ssh` needs to reach the owner's servers through Relocker, written into the
/// service's own folder. `ssh -F <that file>` uses them, and `relocker ssh` is the same thing.
/// Relocker never edits `~/.ssh/config`.
public enum SSHSettings {
    public static let configFile = "ssh_config"
    public static let knownHostsFile = "known_hosts"
    public static let keysFolder = "keys"

    /// Names of keys and servers become file names and `Host` lines, so they are kept simple:
    /// letters, digits, dots, dashes and underscores, starting with a letter or digit.
    public static func isSimpleName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard (1...64).contains(bytes.count), let first = bytes.first, isAlphanumeric(first) else { return false }
        return bytes.allSatisfy { isAlphanumeric($0) || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: "_") }
    }

    public static func isAddress(_ address: String) -> Bool {
        let bytes = Array(address.utf8)
        return (1...253).contains(bytes.count)
            && bytes.allSatisfy { isAlphanumeric($0) || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: ":") }
            && isAlphanumeric(bytes[0])
    }

    private static func isAlphanumeric(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte)
            || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte)
    }

    /// How `ssh` and the server agree on the connection's keys. The first two pair a post-quantum
    /// exchange with X25519 and hold as long as either half does; the rest use P-384, P-521 or
    /// large classic groups. An exchange that rests on a 256-bit curve alone is left out.
    public static let keyExchanges = [
        "mlkem768x25519-sha256", "sntrup761x25519-sha512", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
        "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    ]

    public static func publicLine(_ key: KeyRecord) -> String {
        SSHPublicKey.line(type: SSHPublicKey.p384Type, blob: key.publicBlob, comment: key.name)
    }

    /// The files to write, by name relative to the folder. `relocker` is the path of this
    /// program, for the ProxyCommand that takes `ssh` through Claude Code's sandbox proxy; with
    /// no proxy set it connects directly, so the same settings work outside a sandbox.
    public static func files(folder: String, keys: [KeyRecord], servers: [ServerEntry], relocker: String?) -> [String: String] {
        var files: [String: String] = [:]
        for key in keys where key.purposes.contains(.login) {
            files["\(keysFolder)/\(key.name).pub"] = publicLine(key) + "\n"
        }
        var config = "# Written by Relocker's service. Changes here are overwritten.\n"
        var knownHosts = ""
        for server in servers.sorted(by: { $0.name < $1.name }) {
            // The keys that may sign in there: the ones that know this server by its host key.
            let fingerprint = Data(base64Encoded: String(server.hostKey.split(separator: " ").dropFirst().first ?? "")).map { HostKey.fingerprint(Array($0)) }
            let users = keys.filter { key in key.purposes.contains(.login) && key.hosts.contains { $0.name == server.name && $0.fingerprint == fingerprint } }
            guard !users.isEmpty else { continue }
            knownHosts += "\(server.name) \(server.hostKey)\n"
            config += "\nHost \(server.name)\n"
            config += "  HostName \(server.address)\n  Port \(server.port)\n"
            if let user = server.user { config += "  User \(user)\n" }
            // The server is recognised by the key Relocker was given for it, under its own name,
            // whatever address it is reached at. A changed host key is refused, not asked about.
            config += "  HostKeyAlias \(server.name)\n  UserKnownHostsFile \"\(folder)/\(knownHostsFile)\"\n  StrictHostKeyChecking yes\n"
            config += "  IdentityAgent \"\(folder)/\(SocketServer.signing)\"\n  IdentitiesOnly yes\n"
            for key in users { config += "  IdentityFile \"\(folder)/\(keysFolder)/\(key.name).pub\"\n" }
            // Nothing on a 256-bit curve: not the server's key, not the sign-in, not the key exchange alone.
            config += "  HostKeyAlgorithms \(HostKey.acceptedAlgorithms.joined(separator: ","))\n"
            config += "  PubkeyAcceptedAlgorithms \(SSHPublicKey.p384Type)\n"
            config += "  KexAlgorithms \(keyExchanges.joined(separator: ","))\n"
            // No agent forwarding, and no shared connection that would outlive a lease.
            config += "  ForwardAgent no\n  ControlPath none\n  PreferredAuthentications publickey\n"
            if let relocker, !relocker.contains(where: { $0.isNewline || $0 == "\0" }) {
                let quoted = "'" + relocker.replacingOccurrences(of: "'", with: "'\\''") + "'"
                config += "  ProxyCommand \(quoted) sandbox-connect %h %p\n"
            }
        }
        files[configFile] = config
        files[knownHostsFile] = knownHosts
        return files
    }

    private static func isSafeDirectory(_ path: String) -> Bool {
        var info = stat()
        guard lstat(path, &info) == 0 else { return false }
        return (info.st_mode & S_IFMT) == S_IFDIR && info.st_uid == getuid()
    }

    private static func writeRegularFile(_ contents: String, to path: String) throws {
        var info = stat()
        if lstat(path, &info) == 0, (info.st_mode & S_IFMT) != S_IFREG {
            throw SocketError("\(path) must be a regular file.")
        }
        let parent = (path as NSString).deletingLastPathComponent
        let temporary = "\(parent)/.\((path as NSString).lastPathComponent).\(UUID().uuidString)"
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw SocketError("Couldn't write \(path).") }
        var closed = false
        defer {
            if !closed { close(fd) }
            unlink(temporary)
        }
        let bytes = Array(contents.utf8)
        let written = bytes.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress, !bytes.isEmpty else { return 0 }
            var total = 0
            while total < bytes.count {
                let count = Darwin.write(fd, base.advanced(by: total), bytes.count - total)
                if count < 0 {
                    if errno == EINTR { continue }
                    return -1
                }
                total += count
            }
            return total
        }
        close(fd)
        closed = true
        guard written == bytes.count, rename(temporary, path) == 0 else {
            throw SocketError("Couldn't write \(path).")
        }
    }

    /// Writes the files, and removes public key files for keys that are gone.
    public static func write(folder: String, keys: [KeyRecord], servers: [ServerEntry], relocker: String?) throws {
        guard !folder.contains("\""), !folder.contains(where: { $0.isNewline || $0 == "\0" }) else {
            throw SocketError("The service folder path contains unsupported characters.")
        }
        let files = files(folder: folder, keys: keys, servers: servers, relocker: relocker)
        let keysPath = "\(folder)/\(keysFolder)"
        var keysInfo = stat()
        if lstat(keysPath, &keysInfo) == 0 {
            guard (keysInfo.st_mode & S_IFMT) == S_IFDIR, keysInfo.st_uid == getuid() else {
                throw SocketError("\(keysPath) must be a directory owned by you.")
            }
        } else {
            try FileManager.default.createDirectory(atPath: keysPath, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        }
        guard isSafeDirectory(keysPath) else { throw SocketError("\(keysPath) must be a directory owned by you.") }
        for stale in (try? FileManager.default.contentsOfDirectory(atPath: keysPath)) ?? [] where files["\(keysFolder)/\(stale)"] == nil {
            let stalePath = "\(keysPath)/\(stale)"
            var staleInfo = stat()
            if lstat(stalePath, &staleInfo) == 0, (staleInfo.st_mode & S_IFMT) == S_IFREG {
                try? FileManager.default.removeItem(atPath: stalePath)
            }
        }
        for (name, contents) in files {
            try writeRegularFile(contents, to: "\(folder)/\(name)")
        }
    }
}
