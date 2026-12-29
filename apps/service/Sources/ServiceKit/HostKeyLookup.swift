import Foundation

/// Finding a server's host key for `relocker host add`, so that the owner doesn't have to copy
/// it over by hand.
///
/// A key fetched over the network proves nothing by itself: whoever sits between this Mac and
/// the server could answer in its place. So the key is held against what the owner's own `ssh`
/// already knows that server by, in `~/.ssh/known_hosts`. A match means the key is the one they
/// have been trusting. A different key of the same kind is refused. With nothing to compare,
/// the owner is told so, and how to check the fingerprint on the server.
public enum HostKeyLookup {
    public struct Destination: Equatable {
        public let user: String?
        public let address: String
        public let port: Int
    }

    public enum Standing: Equatable {
        /// The owner's own ssh knows the server by this very key.
        case knownToSSH
        /// Nothing on this Mac vouches for it.
        case unseen
    }

    public struct Found: Equatable {
        /// The key as `known_hosts` writes it: its type and base64.
        public let line: String
        public let fingerprint: String
        /// "RSA, 3072 bits", "P-384" or "P-521".
        public let kind: String
        /// The file on a server that usually holds this key, for checking the fingerprint there.
        public let fileOnServer: String
        public let standing: Standing
    }

    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let description: String
    }

    /// Reads `user@address`, `address`, or either with `:port`. An IPv6 address has colons of
    /// its own and isn't read here: `--address` takes one.
    public static func destination(_ text: String) -> Destination? {
        var rest = text
        var user: String?
        if let at = rest.lastIndex(of: "@") {
            user = String(rest[..<at])
            rest = String(rest[rest.index(after: at)...])
        }
        var port = 22
        let parts = rest.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count == 2 {
            guard let number = Int(parts[1]), (1...65_535).contains(number) else { return nil }
            port = number
            rest = String(parts[0])
        } else if parts.count != 1 {
            return nil
        }
        guard SSHSettings.isAddress(rest), !rest.contains(":"), user.map(SSHSettings.isSimpleName) ?? true else { return nil }
        return Destination(user: user, address: rest, port: port)
    }

    /// The server's key, of the strongest kind Relocker knows a server by: P-384, then P-521, then
    /// RSA. Keys on a 256-bit curve are passed over.
    public static func find(address: String, port: Int = 22, around: DoctorSurroundings) throws -> Found {
        guard SSHSettings.isAddress(address), (1...65_535).contains(port) else { throw Failure(description: "That isn't an address ssh would accept.") }
        guard let scanned = around.run("/usr/bin/ssh-keyscan", ["-T", "5", "-p", String(port), "-t", "rsa,ecdsa,ed25519", address]) else {
            throw Failure(description: "ssh-keyscan couldn't be run to ask \(address) for its host key.")
        }
        let offered = keys(in: scanned.output)
        guard !offered.isEmpty else {
            throw Failure(description: "\(address) didn't answer on port \(port), so its host key couldn't be fetched. Check the address, or give the key yourself: relocker host add <name> <the key line> --address \(address)")
        }
        guard let chosen = HostKey.acceptedTypes.lazy.compactMap({ type in offered.first { $0.type == type } }).first else {
            throw Failure(description: "\(address) offers only host keys on a 256-bit curve (\(offered.map(\.type).joined(separator: ", "))), and Relocker doesn't know a server by one. Give the server an RSA or P-384 host key first: on the server, `ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_key`, then restart sshd.")
        }

        // What the owner's own ssh knows this server by, under the name it would look it up by.
        let name = port == 22 ? address : "[\(address)]:\(port)"
        let known = around.run("/usr/bin/ssh-keygen", ["-F", name, "-f", around.home + "/.ssh/known_hosts"]).map { keys(in: $0.output) } ?? []
        // Refuse immediately if ANY offered key conflicts with a same-type key in known_hosts
        // (prevents an attacker from offering a higher-priority key type to bypass a known mismatch).
        for offer in offered {
            let sameType = known.filter { $0.type == offer.type }
            if !sameType.isEmpty, !sameType.contains(where: { $0.blob == offer.blob }), let other = sameType.first {
                throw Failure(description: """
                    \(address) is showing a different host key than the one your own ssh knows it by.
                      Shown now:        \(HostKey.fingerprint(offer.blob))
                      Known to your ssh: \(HostKey.fingerprint(other.blob))
                    That is what a server being impersonated looks like, or a server that was rebuilt. Nothing was added.
                    If the server's key really changed, remove the old one (`ssh-keygen -R \(name)`) and run this again.
                    """)
            }
        }
        // Prefer an accepted key type that known_hosts already trusts; otherwise take the strongest accepted type.
        let matchingKnown = HostKey.acceptedTypes.lazy.compactMap { type in
            offered.first { offer in offer.type == type && known.contains { $0.type == type && $0.blob == offer.blob } }
        }.first
        let selected = matchingKnown ?? chosen
        let selectedFingerprint = HostKey.fingerprint(selected.blob)
        let standing: Standing = matchingKnown != nil ? .knownToSSH : .unseen

        let kind: String, file: String
        switch selected.type {
        case "ecdsa-sha2-nistp384": (kind, file) = ("P-384", "/etc/ssh/ssh_host_ecdsa_key.pub")
        case "ecdsa-sha2-nistp521": (kind, file) = ("P-521", "/etc/ssh/ssh_host_ecdsa_key.pub")
        default: (kind, file) = ("RSA, \(Doctor.rsaBits(selected.blob) ?? 0) bits", "/etc/ssh/ssh_host_rsa_key.pub")
        }
        return Found(line: "\(selected.type) \(Data(selected.blob).base64EncodedString())", fingerprint: selectedFingerprint, kind: kind, fileOnServer: file, standing: standing)
    }

    private static func keys(in output: String) -> [(type: String, blob: [UInt8])] {
        output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }.compactMap { Doctor.publicKey(inLine: $0) }
    }
}
