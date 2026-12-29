import ServiceKit
import CryptoKit
import Foundation

/// `relocker-harness serve-demo`: the real sockets and rules, with throwaway software keys in
/// memory where the Secure Enclave and the system prompts will be. It exists so that real `ssh`,
/// `git` and the commands can be run against the service's logic before the hardware side is
/// built. It approves its own prompts, so it protects nothing and must never hold a real key.
enum Demo {
    final class Software: KeySigner, MacApprover {
        var keys: [String: P384.Signing.PrivateKey] = [:]
        // The approval keys are ML-DSA-87, as the real ones in the Secure Enclave are.
        let watch = try! MLDSA87.PrivateKey()
        let password = try! MLDSA87.PrivateKey()

        func sign(with key: KeyRecord, data: [UInt8], reason: String?) throws -> [UInt8] {
            guard let secret = keys[key.id] else { throw SocketError("no such demo key") }
            return Array(try secret.signature(for: Data(data)).rawRepresentation)
        }

        func approve(_ bytes: Data, with approver: LeaseApprover, reason: String) throws -> [UInt8] {
            print("demo: a system prompt would ask you to \(reason)")
            return Array(try (approver == .macPassword ? password : watch).signature(for: bytes))
        }
    }

    static func option(_ name: String, in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: name), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }

    static func run(_ arguments: [String]) -> Int32 {
        guard let folder = option("--dir", in: arguments) else {
            print("serve-demo needs --dir <a folder only you can open>")
            return 64
        }
        do {
            let software = Software()
            // Servers are given as name=user@<path to the server's public host key file>: the
            // agent SSH key signs in there as that account only.
            var hosts: [PinnedHost] = []
            for (index, argument) in arguments.enumerated() where argument == "--host" && index + 1 < arguments.count {
                let parts = arguments[index + 1].split(separator: "=", maxSplits: 1).map(String.init)
                let place = parts.count == 2 ? parts[1].split(separator: "@", maxSplits: 1).map(String.init) : []
                guard place.count == 2, let fields = try? String(contentsOfFile: place[1], encoding: .utf8).split(whereSeparator: \.isWhitespace), fields.count >= 2,
                    let blob = Data(base64Encoded: String(fields[1]))
                else { throw SocketError("--host takes name=user@<public host key file>") }
                hosts.append(PinnedHost(name: parts[0], fingerprint: HostKey.fingerprint(Array(blob)), user: place[0]))
            }
            func make(_ id: String, _ name: String, _ kind: KeyKind, _ purposes: Set<KeyPurpose>, hosts: [PinnedHost] = []) throws -> KeyRecord {
                let secret = P384.Signing.PrivateKey()
                software.keys[id] = secret
                let blob = try SSHPublicKey.p384Blob(x963: Array(secret.publicKey.x963Representation))
                try (SSHPublicKey.line(type: SSHPublicKey.p384Type, blob: blob, comment: name.replacingOccurrences(of: " ", with: "-")) + "\n")
                    .write(toFile: "\(folder)/\(id).pub", atomically: true, encoding: .utf8)
                return try KeyRecord(id: id, name: name, kind: kind, purposes: purposes, publicBlob: blob, hosts: hosts)
            }
            let keys = [
                try make("agent-ssh", "demo agent SSH key", .agentSSH, [.login], hosts: hosts),
                try make("agent-signing", "demo agent signing key", .agentSigning, [.gitSigning])
            ]
            let core = ServiceCore(
                macName: Host.current().localizedName ?? "Mac", keys: keys,
                repositories: option("--repos", in: arguments).map { $0.split(separator: ",").map(String.init) } ?? [],
                approvalKeys: MacApprovalKeys(
                    watchOrPassword: Array(software.watch.publicKey.rawRepresentation), password: Array(software.password.publicKey.rawRepresentation)),
                phone: nil, signer: software, approver: software, log: { print("demo: \($0)") })
            let server = try SocketServer(directory: folder, core: core)
            server.start()
            core.unlock()
            print("demo: serving in \(folder) with throwaway keys. Nothing here is protected.")
            while true { sleep(3_600) }
        } catch {
            print("serve-demo: \(error)")
            return 1
        }
    }
}
