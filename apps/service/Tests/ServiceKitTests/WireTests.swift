import Foundation
import Testing
@testable import ServiceKit

private func frame(_ build: (inout SSHWriter) -> Void) -> [UInt8] {
    var writer = SSHWriter()
    build(&writer)
    return writer.bytes
}

@Suite struct WireTests {
    @Test func readsWhatItWrites() throws {
        let bytes = frame {
            $0.byte(7)
            $0.uint32(0xdead_beef)
            $0.string("hello")
            $0.bool(true)
        }
        var reader = SSHReader(bytes)
        #expect(try reader.byte() == 7)
        #expect(try reader.uint32() == 0xdead_beef)
        #expect(try reader.text() == "hello")
        #expect(try reader.bool())
        try reader.finish()
    }

    @Test func refusesFieldsLongerThanTheMessage() {
        var reader = SSHReader([0, 0, 0, 9, 1, 2])
        #expect(throws: SSHWireError.self) { try reader.string() }
        var huge = SSHReader([0xff, 0xff, 0xff, 0xff])
        #expect(throws: SSHWireError.self) { try huge.string() }
    }

    @Test func refusesTrailingBytesOddBooleansAndControlCharacters() {
        let extra = SSHReader([1])
        #expect(throws: SSHWireError.self) { try extra.finish() }
        var boolean = SSHReader([2])
        #expect(throws: SSHWireError.self) { try boolean.bool() }
        var text = SSHReader(frame { $0.string("line\nbreak") })
        #expect(throws: SSHWireError.self) { try text.text() }
        var invalid = SSHReader(frame { $0.string([0xff, 0xfe]) })
        #expect(throws: SSHWireError.self) { try invalid.text() }
    }

    @Test func writesMpintsTheWayOpenSSHDoes() {
        // RFC 4251's own examples.
        #expect(frame { $0.mpint([]) } == [0, 0, 0, 0])
        #expect(frame { $0.mpint([0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]) } == [0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7])
        #expect(frame { $0.mpint([0x80]) } == [0, 0, 0, 2, 0x00, 0x80])
        #expect(frame { $0.mpint([0x00, 0x00, 0x7f]) } == [0, 0, 0, 1, 0x7f])
    }
}

@Suite struct SSHAgentProtocolTests {
    @Test func parsesTheThreeRequestsItServes() throws {
        #expect(try SSHAgentRequest.parse([11]) == .requestIdentities)

        let sign = frame {
            $0.byte(13)
            $0.string([1, 2, 3])
            $0.string([4, 5])
            $0.uint32(0)
        }
        #expect(try SSHAgentRequest.parse(sign) == .sign(keyBlob: [1, 2, 3], data: [4, 5], flags: 0))

        let bind = frame {
            $0.byte(27)
            $0.string("session-bind@openssh.com")
            $0.string([9])
            $0.string([8, 8])
            $0.string([7])
            $0.bool(false)
        }
        #expect(try SSHAgentRequest.parse(bind) == .sessionBind(SessionBind(hostKey: [9], sessionID: [8, 8], signature: [7], isForwarding: false)))
    }

    @Test func refusesEverythingElse() throws {
        // Adding a key (17), removing all keys (19), locking (22), and an unknown extension.
        for type: UInt8 in [17, 18, 19, 22, 23, 25, 26, 200] {
            guard case .refused = try SSHAgentRequest.parse([type, 0, 0, 0, 0]) else {
                Issue.record("message type \(type) wasn't refused")
                continue
            }
        }
        let query = frame {
            $0.byte(27)
            $0.string("query")
        }
        guard case .refused = try SSHAgentRequest.parse(query) else {
            Issue.record("an unknown extension wasn't refused")
            return
        }
    }

    @Test func refusesRequestsThatDoNotParseExactly() {
        #expect(throws: SSHWireError.self) { try SSHAgentRequest.parse([]) }
        #expect(throws: SSHWireError.self) { try SSHAgentRequest.parse([11, 0]) }
        #expect(throws: SSHWireError.self) { try SSHAgentRequest.parse([13, 0, 0, 0, 1]) }
        let trailing = frame {
            $0.byte(13)
            $0.string([1])
            $0.string([2])
            $0.uint32(0)
            $0.byte(0)
        }
        #expect(throws: SSHWireError.self) { try SSHAgentRequest.parse(trailing) }
    }
}

@Suite struct SignPayloadTests {
    private func sshsig(namespace: String = "git", reserved: [UInt8] = [], algorithm: String = "sha512", hash: Int = 64) -> [UInt8] {
        Array("SSHSIG".utf8) + frame {
            $0.string(namespace)
            $0.string(reserved)
            $0.string(algorithm)
            $0.string([UInt8](repeating: 0xab, count: hash))
        }
    }

    private func userAuth(method: String = "publickey", service: String = "ssh-connection", hasSignature: Bool = true, hostKey: [UInt8]? = nil, sessionLength: Int = 32) -> [UInt8] {
        frame {
            $0.string([UInt8](repeating: 0x11, count: sessionLength))
            $0.byte(50)
            $0.string("git")
            $0.string(service)
            $0.string(method)
            $0.bool(hasSignature)
            $0.string("ecdsa-sha2-nistp384")
            $0.string([1, 2, 3])
            if let hostKey { $0.string(hostKey) }
        }
    }

    @Test func recognisesAGitSignature() throws {
        #expect(try SignPayload.classify(sshsig()) == .sshsig(namespace: "git", hashAlgorithm: "sha512", hash: [UInt8](repeating: 0xab, count: 64)))
        #expect(try SignPayload.classify(sshsig(algorithm: "sha256", hash: 32)) == .sshsig(namespace: "git", hashAlgorithm: "sha256", hash: [UInt8](repeating: 0xab, count: 32)))
    }

    @Test func refusesMalformedSignatures() {
        #expect(throws: SSHWireError.self) { try SignPayload.classify(sshsig(namespace: "")) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(sshsig(reserved: [1])) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(sshsig(algorithm: "sha1", hash: 20)) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(sshsig(algorithm: "sha512", hash: 32)) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(sshsig() + [0]) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(Array("SSHSIG".utf8)) }
    }

    @Test func recognisesBothKindsOfSignIn() throws {
        guard case .userAuth(let plain) = try SignPayload.classify(userAuth()) else {
            Issue.record("not a sign-in")
            return
        }
        #expect(plain.user == "git")
        #expect(plain.hostKey == nil)

        guard case .userAuth(let bound) = try SignPayload.classify(userAuth(method: UserAuthRequest.hostBoundMethod, hostKey: [9, 9])) else {
            Issue.record("not a host-bound sign-in")
            return
        }
        #expect(bound.hostKey == [9, 9])
    }

    @Test func refusesEverythingThatIsNotOneOfTheTwo() {
        #expect(throws: SSHWireError.self) { try SignPayload.classify([]) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify([UInt8](repeating: 0, count: 64)) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(userAuth(method: "hostbased")) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(userAuth(service: "ssh-userauth")) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(userAuth(hasSignature: false)) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(userAuth(hostKey: [9])) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(userAuth(method: UserAuthRequest.hostBoundMethod)) }
        #expect(throws: SSHWireError.self) { try SignPayload.classify(userAuth(sessionLength: 4)) }
    }
}

@Suite struct PublicKeyTests {
    /// The P-384 SSH public-key vector the TypeScript package checks against `ssh-keygen`.
    @Test func encodesTheSharedVector() throws {
        let path = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("packages/crypto/test-vectors/relocker-v1.json")
        let vectors = try JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: Any]
        let keys = vectors?["sshPublicKeys"] as? [[String: Any]] ?? []
        let p384 = try #require(keys.first { ($0["algorithm"] as? String) == "ecdsa-p384" })
        // The vectors use unpadded base64url.
        var encoded = try #require(p384["publicKey"] as? String).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        encoded += String(repeating: "=", count: (4 - encoded.count % 4) % 4)
        let point = Array(try #require(Data(base64Encoded: encoded)))
        let comment = try #require(p384["comment"] as? String)
        let blob = try SSHPublicKey.p384Blob(x963: point)
        #expect(SSHPublicKey.line(type: SSHPublicKey.p384Type, blob: blob, comment: comment) == p384["line"] as? String)
    }
}
