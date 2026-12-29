import CryptoKit
import Foundation
import Testing
@testable import ServiceKit

/// Runs `ssh-keygen`, so that host key checks are tested against OpenSSH and not only against
/// this code's own idea of the format.
private enum OpenSSH {
    struct Signed {
        let keyBlob: [UInt8]
        let signature: [UInt8]
        let data: [UInt8]
        let printedFingerprint: String
    }

    @discardableResult
    static func run(_ arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = Pipe()
        try process.run()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw SSHWireError("ssh-keygen \(arguments.joined(separator: " ")) failed") }
        return text
    }

    /// Makes a key of the given type, signs a message with it, and returns the pieces as SSH
    /// wrote them. The key lives in a temporary folder and is deleted afterwards.
    static func sign(type: String, bits: String?) throws -> Signed {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("relocker-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let key = folder.appendingPathComponent("key").path
        let message = folder.appendingPathComponent("message")
        try Data("what the server signs".utf8).write(to: message)
        try run(["-q", "-t", type] + (bits.map { ["-b", $0] } ?? []) + ["-N", "", "-f", key])
        try run(["-Y", "sign", "-f", key, "-n", "test", message.path])

        let publicLine = try String(contentsOfFile: key + ".pub", encoding: .utf8).split(separator: " ")
        let keyBlob = Array(Data(base64Encoded: String(publicLine[1]))!)
        let armored = try String(contentsOfFile: message.path + ".sig", encoding: .utf8)
            .split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        var reader = SSHReader(Array(Data(base64Encoded: armored)!))
        _ = try reader.bytes(6)
        _ = try reader.uint32()
        _ = try reader.string()
        let namespace = try reader.string()
        let reserved = try reader.string()
        let hashAlgorithm = try reader.string()
        let signature = try reader.string()
        try reader.finish()

        var signed = SSHWriter()
        signed.raw(Array("SSHSIG".utf8))
        signed.string(namespace)
        signed.string(reserved)
        signed.string(hashAlgorithm)
        #expect(String(decoding: hashAlgorithm, as: UTF8.self) == "sha512")
        signed.string(Array(SHA512.hash(data: try Data(contentsOf: message))))
        let printed = try run(["-lf", key + ".pub"]).split(separator: " ")[1]
        return Signed(keyBlob: keyBlob, signature: signature, data: signed.bytes, printedFingerprint: String(printed))
    }
}

@Suite struct HostKeyTests {
    /// A host key on a 256-bit curve is never one Relocker knows a server by, however well it signs.
    @Test(arguments: [("ed25519", nil), ("ecdsa", "256")] as [(String, String?)])
    func refusesKeysOn256BitCurves(type: String, bits: String?) throws {
        let signed = try OpenSSH.sign(type: type, bits: bits)
        #expect(HostKey.isOn256BitCurve(signed.keyBlob))
        #expect(!HostKey.isKnownType(signed.keyBlob))
        #expect(!HostKey.verify(keyBlob: signed.keyBlob, signature: signed.signature, data: signed.data))
    }

    @Test(arguments: [("ecdsa", "384"), ("ecdsa", "521"), ("rsa", "2048"), ("rsa", "3072"), ("rsa", "4096")] as [(String, String?)])
    func verifiesWhatOpenSSHSigns(type: String, bits: String?) throws {
        let known = try OpenSSH.sign(type: type, bits: bits)
        #expect(HostKey.isKnownType(known.keyBlob) && !HostKey.isOn256BitCurve(known.keyBlob))
        let signed = try OpenSSH.sign(type: type, bits: bits)
        #expect(HostKey.fingerprint(signed.keyBlob) == signed.printedFingerprint)
        #expect(HostKey.verify(keyBlob: signed.keyBlob, signature: signed.signature, data: signed.data))

        var otherData = signed.data
        otherData[otherData.count - 1] ^= 1
        #expect(!HostKey.verify(keyBlob: signed.keyBlob, signature: signed.signature, data: otherData))
        var otherSignature = signed.signature
        otherSignature[otherSignature.count - 1] ^= 1
        #expect(!HostKey.verify(keyBlob: signed.keyBlob, signature: otherSignature, data: signed.data))
        #expect(!HostKey.verify(keyBlob: signed.keyBlob, signature: signed.signature + [0], data: signed.data))
        #expect(!HostKey.verify(keyBlob: signed.keyBlob + [0], signature: signed.signature, data: signed.data))
        // Another key of the same type didn't make this signature.
        let other = try OpenSSH.sign(type: type, bits: bits)
        #expect(!HostKey.verify(keyBlob: other.keyBlob, signature: signed.signature, data: signed.data))
    }

    @Test func refusesSHA1AndMismatchedAlgorithms() throws {
        let rsa = try OpenSSH.sign(type: "rsa", bits: "2048")
        // Relabel the RSA signature as "ssh-rsa", which means SHA-1.
        var reader = SSHReader(rsa.signature)
        _ = try reader.string()
        let raw = try reader.string()
        var relabelled = SSHWriter()
        relabelled.string("ssh-rsa")
        relabelled.string(raw)
        #expect(!HostKey.verify(keyBlob: rsa.keyBlob, signature: relabelled.bytes, data: rsa.data))

        // One key's signature offered for another key, and a key type Relocker doesn't know.
        let server = TestServer(name: "one")
        let bind = server.bind(sessionID: sessionID(1))
        let other = TestKey()
        #expect(HostKey.verify(keyBlob: server.blob, signature: bind.signature, data: bind.sessionID))
        #expect(!HostKey.verify(keyBlob: other.blob, signature: bind.signature, data: bind.sessionID))
        // A P-384 signature relabelled as RSA, for an RSA key.
        var inner = SSHReader(bind.signature)
        _ = try inner.string()
        var asRSA = SSHWriter()
        asRSA.string("rsa-sha2-512")
        asRSA.string(try inner.string())
        #expect(!HostKey.verify(keyBlob: rsa.keyBlob, signature: asRSA.bytes, data: bind.sessionID))
        var unknown = SSHWriter()
        unknown.string("ssh-dss")
        unknown.string([1, 2, 3])
        #expect(!HostKey.verify(keyBlob: unknown.bytes, signature: bind.signature, data: bind.sessionID))
        #expect(!HostKey.verify(keyBlob: [], signature: [], data: []))
    }

    @Test func readsNumbersOneWayOnly() throws {
        func number(_ bytes: [UInt8]) -> SSHReader {
            var writer = SSHWriter()
            writer.string(bytes)
            return SSHReader(writer.bytes)
        }
        var plain = number([0x7f, 0x01])
        #expect(try plain.unsignedMpint() == [0x7f, 0x01])
        var padded = number([0x00, 0x80])
        #expect(try padded.unsignedMpint() == [0x80])
        var negative = number([0x80])
        #expect(throws: SSHWireError.self) { try negative.unsignedMpint() }
        var wasteful = number([0x00, 0x7f])
        #expect(throws: SSHWireError.self) { try wasteful.unsignedMpint() }
        var zero = number([])
        #expect(throws: SSHWireError.self) { try zero.unsignedMpint(size: 32) }
        var wide = number([UInt8](repeating: 1, count: 33))
        #expect(throws: SSHWireError.self) { try wide.unsignedMpint(size: 32) }
        var short = number([5])
        #expect(try short.unsignedMpint(size: 4) == [0, 0, 0, 5])
    }
}
