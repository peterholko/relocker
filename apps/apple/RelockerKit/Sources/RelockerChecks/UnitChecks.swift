import Foundation
import RelockerCore

enum UnitChecks {
    static func run(_ run: CheckRun) {
        run.check("JSON writes exactly as JSON.stringify") {
            let value = try JSONValue.parse(#"{"b":1,"a":[true,null,"x"],"s":"quote\" back\\ slash/ tab\t nl\n bell\u0007 é 😀","n":-0.5,"big":1e21}"#)
            try expectEqual(
                value.stringified(),
                #"{"b":1,"a":[true,null,"x"],"s":"quote\" back\\ slash/ tab\t nl\n bell\u0007 é 😀","n":-0.5,"big":1e+21}"#
            )
            try expectEqual(try JSONValue.parse(#"{"a":1,"b":2,"a":3}"#).stringified(), #"{"a":3,"b":2}"#, "repeated key")
            try expectEqual(try JSONValue.parse(#""😀""#), .string("😀"), "surrogate pair")
            for bad in [#"{"a":1,}"#, "[1 2]", #""\ud83d""#, "01", "1.", #"{"a" 1}"#, "nul", "\"\u{01}\"", "[] x"] {
                try expectThrows("parse \(bad)") { _ = try JSONValue.parse(bad) }
            }
        }

        run.check("a build says its version, its commit, and whether anything was changed on top") {
            let info = ["CFBundleShortVersionString": "1.2.3"]
            func stamp(_ body: String) -> Data { Data("<plist version=\"1.0\"><dict>\(body)</dict></plist>".utf8) }
            let clean = BuildStamp(info: info, stamp: stamp("<key>Commit</key><string>2150339</string><key>Changed</key><false/><key>Built</key><date>2026-12-26T23:05:00Z</date>"))
            try expectEqual(clean?.label, "1.2.3 (2150339)")
            try expectEqual(clean?.built, ISO8601DateFormatter().date(from: "2026-12-26T23:05:00Z"))
            try expectEqual(BuildStamp(info: info, stamp: stamp("<key>Commit</key><string>2150339</string><key>Changed</key><true/>"))?.label, "1.2.3 (2150339, with changes)")
            // Made outside a checkout, or with no stamp at all: the version is still there.
            try expectEqual(BuildStamp(info: info, stamp: stamp("<key>Commit</key><string></string><key>Changed</key><false/>"))?.label, "1.2.3")
            try expectEqual(BuildStamp(info: info, stamp: Data("not a plist".utf8))?.label, "1.2.3")
            try expectEqual(BuildStamp(info: info, stamp: nil)?.label, "1.2.3")
            try expect(BuildStamp(info: nil, stamp: nil) == nil, "no version, nothing to show")
        }

        run.check("TOTP matches RFC 6238's SHA-1 vectors") {
            let seed = Encoding.utf8("12345678901234567890")
            for (time, code) in [(59, "94287082"), (1_111_111_109, "07081804"), (1_234_567_890, "89005924"), (2_000_000_000, "69279037")] {
                try expectEqual(TOTP.code(seed: seed, step: time / 30, digits: 8), code, "T=\(time)")
            }
            try expectEqual(TOTP.parseSiteSeed("jbsw y3dp ehpk 3pxp"), try Encoding.fromBase32("JBSWY3DPEHPK3PXP"))
            try expect(TOTP.parseSiteSeed("not base32!") == nil, "garbage seed")
            try expect(TOTP.parseSiteSeed("ABCD") == nil, "too short")
        }

        run.check("host matching: exact, domain and lookalikes") {
            let rules = [HostRule(host: "example.com", match: "domain"), HostRule(host: "login.other.net", match: "exact")]
            try expectEqual(HostMatching.match(host: "example.com", rules: rules), "exact")
            try expectEqual(HostMatching.match(host: "Accounts.Example.com.", rules: rules), "domain")
            try expectEqual(HostMatching.match(host: "badexample.com", rules: rules), nil)
            try expectEqual(HostMatching.match(host: "example.com.evil.net", rules: rules), nil)
            try expectEqual(HostMatching.match(host: "x.login.other.net", rules: rules), nil)

            // A www host can be delegated separately. Exact rules never cross the label.
            let bare = [HostRule(host: "power.example", match: "exact")]
            try expectEqual(HostMatching.match(host: "www.power.example", rules: bare), nil)
            try expectEqual(HostMatching.match(host: "power.example", rules: bare), "exact")
            try expectEqual(HostMatching.match(host: "accounts.power.example", rules: bare), nil)
            try expectEqual(HostMatching.match(host: "www.accounts.power.example", rules: bare), nil)
            try expectEqual(HostMatching.match(host: "www.www.power.example", rules: bare), nil)
            try expectEqual(HostMatching.match(host: "wwwpower.example", rules: bare), nil)
            try expectEqual(HostMatching.match(host: "www.power.example.evil.net", rules: bare), nil)
            let withWww = [HostRule(host: "WWW.Example.org.", match: "exact")]
            try expectEqual(HostMatching.match(host: "www.example.org", rules: withWww), "exact")
            try expectEqual(HostMatching.match(host: "example.org", rules: withWww), nil)
            try expectEqual(HostMatching.match(host: "mail.example.org", rules: withWww), nil)
            let wwwDomain = [HostRule(host: "www.example.org", match: "domain")]
            try expectEqual(HostMatching.match(host: "www.example.org", rules: wwwDomain), "exact")
            try expectEqual(HostMatching.match(host: "example.org", rules: wwwDomain), nil)
            try expectEqual(HostMatching.match(host: "a.www.example.org", rules: wwwDomain), "domain")
            try expectEqual(HostMatching.match(host: "mail.example.org", rules: wwwDomain), nil)
            let shared = [HostRule(host: "alice.github.io", match: "exact")]
            try expectEqual(HostMatching.match(host: "www.alice.github.io", rules: shared), nil)
            try expectEqual(HostMatching.match(host: "evil.github.io", rules: shared), nil)
            try expectEqual(HostMatching.match(host: "com", rules: [HostRule(host: "www.com", match: "exact")]), nil)
            try expectEqual(HostMatching.host(of: URL(string: "https://user:pw@example.com/")!), nil)
            try expectEqual(HostMatching.host(of: URL(string: "ftp://example.com/")!), nil)
        }

        run.check("domain rules never span public suffixes or delegated tenant sites") {
            try expect(PublicSuffixes.isPublicSuffix("readthedocs.io"), "PRIVATE suffix missing from the bundled list")
            try expect(!PublicSuffixes.isPublicSuffix("alice.readthedocs.io"), "tenant should be registrable")
            try expect(PublicSuffixes.isPublicSuffix("tenant.kawasaki.jp"), "wildcard PSL rule was ignored")
            try expect(!PublicSuffixes.isPublicSuffix("city.kawasaki.jp"), "PSL exception was ignored")
            for unsafe in ["readthedocs.io", "kawasaki.jp", "amazonaws.com", "neocities.org", "glitch.me", "com", "127.0.0.1"] {
                try expect(!PublicSuffixes.isSafeDomainRule(unsafe), "unsafe domain rule accepted: \(unsafe)")
            }
            try expect(PublicSuffixes.isSafeDomainRule("alice.readthedocs.io"), "tenant rule was refused")
            try expectEqual(PublicSuffixes.canonicalHost("BÜCHER.DE."), "xn--bcher-kva.de")
            for invalid in ["evil.com/path", "evil.com:443", "evil.com@other.com", "a..example.com"] {
                try expect(PublicSuffixes.canonicalHost(invalid) == nil, "malformed host accepted: \(invalid)")
            }
            let broad = [HostRule(host: "readthedocs.io", match: "domain")]
            try expectEqual(HostMatching.match(host: "victim.readthedocs.io", rules: broad), nil)
            try expectEqual(HostMatching.match(host: "readthedocs.io", rules: broad), nil)
            try expectEqual(HostMatching.match(host: "readthedocs.io", rules: [HostRule(host: "readthedocs.io", match: "exact")]), "exact")
            let tenant = [HostRule(host: "victim.readthedocs.io", match: "domain")]
            try expectEqual(HostMatching.match(host: "login.victim.readthedocs.io", rules: tenant), "domain")
        }

        run.check("reads the web app's link code, and refuses another server's or a damaged one") {
            // The same example is written in apps/web/test/link-code.test.ts.
            let secretKey = "RLSK-6I6UY-6JWNC-FTDAP-NRMOD-II43Q-XBJXG-QOLZU-KKOZB-KTWB7-XMNXT-J654T-LQA"
            let base = "relocker-link:1?o=https%3A%2F%2Frelocker.example"
                + "&c=QQQQQQQQQQQQQQQQQQQQ_-zzzzzzzzzzzzzzzzzzzzz"
                + "&v=vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv%7E._"
            let origin = URL(string: "https://relocker.example")!
            let parsed = try LinkCode.parse(base + "&k=\(secretKey)", origin: origin)
            try expectEqual(parsed.code, "QQQQQQQQQQQQQQQQQQQQ_-zzzzzzzzzzzzzzzzzzzzz")
            try expectEqual(parsed.verifier, "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv~._")
            try expectEqual(parsed.secretKey, secretKey)
            try expectEqual(try LinkCode.parse(base, origin: URL(string: "https://Relocker.example/")!).secretKey, nil, "no key, slash")

            do {
                _ = try LinkCode.parse(base, origin: URL(string: "https://evil.example")!)
                throw CheckFailure(description: "another server's code was accepted")
            } catch LinkCode.Failure.otherServer {}
            let typo = secretKey.replacingOccurrences(of: "LQA", with: "LQB")
            for bad in [
                "https://relocker.example/devices",
                base.replacingOccurrences(of: "relocker-link:1?", with: "relocker-link:2?"),
                base + "&c=QQQQQQQQQQQQQQQQQQQQ_-zzzzzzzzzzzzzzzzzzzzz",
                base.replacingOccurrences(of: "&c=QQQQQQQQQQQQQQQQQQQQ_-", with: "&c=short"),
                base.replacingOccurrences(of: "&v=", with: "&v=%21"),
                base + "&k=\(typo)",
                "relocker-link:1?o=https%3A%2F%2Frelocker.example%2Fpath&c=QQQQQQQQQQQQQQQQQQQQ_-zzzzzzzzzzzzzzzzzzzzz&v=vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"
            ] {
                try expectThrows(bad) { _ = try LinkCode.parse(bad, origin: origin) }
            }
        }

        run.check("base64url refuses non-canonical spellings") {
            try expectEqual(try Encoding.fromBase64URL("AQID"), [1, 2, 3])
            for bad in ["AQID=", "AQJ", "AQ+D", "A", "AR"] {
                try expectThrows("decode \(bad)") { _ = try Encoding.fromBase64URL(bad) }
            }
        }

        run.check("ICU regex validators reject trailing newlines (M11)") {
            let uuid = Encoding.newUUID()
            try expect(Encoding.isUUIDv4(uuid), "valid UUID rejected")
            try expect(!Encoding.isUUIDv4(uuid + "\n"), "UUID with trailing newline accepted")
            try expect(!Encoding.isUUIDv4("\n" + uuid), "UUID with leading newline accepted")

            let goodFingerprint = "SHA256:" + String(repeating: "A", count: 43)
            let sshWithNewline: JSONValue = .object([
                ("v", .number(1)),
                ("type", .string("ssh_key")),
                ("title", .string("Key")),
                ("favorite", .bool(false)),
                ("archived", .bool(false)),
                ("algorithm", .string("ed25519")),
                ("publicKey", .string("ssh-ed25519 AAAA")),
                ("fingerprint", .string(goodFingerprint + "\n")),
                ("role", .string("personal")),
                ("purposes", .array([.string("login")])),
                ("storage", .string("vault")),
                ("privateKeyOpenSsh", .string("-----BEGIN OPENSSH PRIVATE KEY-----"))
            ])
            try expectThrows("SSH fingerprint with trailing newline") {
                try PayloadValidation.validate(sshWithNewline, collection: .agent)
            }

            let ghWithNewline: JSONValue = .object([
                ("v", .number(1)),
                ("type", .string("github_app")),
                ("title", .string("App")),
                ("favorite", .bool(false)),
                ("archived", .bool(false)),
                ("appId", .string("12345\n")),
                ("installationId", .string("67890")),
                ("privateKeyPem", .string("PEM")),
                ("repositories", .array([.string("owner/repo")])),
                ("permissions", .object([("contents", .string("read"))]))
            ])
            try expectThrows("GitHub appId with trailing newline") {
                try PayloadValidation.validate(ghWithNewline, collection: .agent)
            }
        }

        run.check("IPv6 matching, hex-IPv4 / numeric-TLD rejection, and single trailing dot (M12)") {
            try expectEqual(PublicSuffixes.canonicalHost("[::1]"), "[::1]")
            try expectEqual(PublicSuffixes.canonicalHost("[2001:0DB8:0000:0000:0000:0000:0000:0001]"), "[2001:db8::1]")
            try expectEqual(HostMatching.host(of: URL(string: "https://[::1]:8443/login")!), "[::1]")
            try expectEqual(HostMatching.match(host: "[::1]", rules: [HostRule(host: "[::1]", match: "exact")]), "exact")
            try expectEqual(HostMatching.match(host: "[::1]", rules: [HostRule(host: "[::1]", match: "domain")]), nil)
            try expect(!PublicSuffixes.isSafeDomainRule("[::1]"), "IPv6 must not allow domain rules")
            try expect(PublicSuffixes.canonicalHost("[example.com]") == nil, "bracketed non-IPv6 accepted")
            try expect(PublicSuffixes.canonicalHost("[::1]:8443") == nil, "bracketed IPv6 with port accepted")
            try expect(PublicSuffixes.canonicalHost("example.com..") == nil, "double trailing dot accepted")
            try expectEqual(PublicSuffixes.canonicalHost("example.com."), "example.com")

            for unsafe in ["0x7f.1", "127.0.0.0x1", "127.1", "0177.0.0.1", "example.123"] {
                try expect(!PublicSuffixes.isSafeDomainRule(unsafe), "unsafe numeric/IPv4 domain rule accepted: \(unsafe)")
            }
            try expectEqual(PublicSuffixes.canonicalHost("0x7f.1"), "127.0.0.1")
            try expect(PublicSuffixes.canonicalHost("example.123") == nil, "numeric TLD accepted")
        }

        run.check("key helpers enforce 32-byte key lengths (M13)") {
            for bad in [[], Bytes(repeating: 1, count: 16), Bytes(repeating: 1, count: 31), Bytes(repeating: 1, count: 33)] {
                try expectThrows("accountKeys \(bad.count)") { _ = try KeySchedule.accountKeys(rootKey: bad) }
                try expectThrows("authVerifier \(bad.count)") { _ = try KeySchedule.authVerifier(bad) }
                try expectThrows("writeProof \(bad.count)") { _ = try CollectionKeys.writeProof(bad) }
                try expectThrows("writeVerifier \(bad.count)") { _ = try CollectionKeys.writeVerifier(bad) }
            }
        }

        run.check("LinkCode normalizes HTTP scheme case, rejects userinfo/query/fragment/oversized QRs, and sanitizes errors (M17)") {
            let code = "QQQQQQQQQQQQQQQQQQQQ_-zzzzzzzzzzzzzzzzzzzzz"
            let verifier = "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"
            let upperHttp = "relocker-link:1?o=HTTP%3A%2F%2FLOCALHOST&c=\(code)&v=\(verifier)"
            let parsed = try LinkCode.parse(upperHttp, origin: URL(string: "http://localhost:80")!)
            try expectEqual(parsed.code, code)

            // Trailing newline on code/verifier (percent-encoded %0A) must be rejected.
            let nlCode = "relocker-link:1?o=https%3A%2F%2Frelocker.example&c=\(code)%0A&v=\(verifier)"
            try expectThrows("newline in code") { _ = try LinkCode.parse(nlCode, origin: URL(string: "https://relocker.example")!) }

            // Userinfo, query, fragment, and oversized payloads must fail as malformed (not otherServer with raw text).
            let origin = URL(string: "https://relocker.example")!
            for badOrigin in [
                "https%3A%2F%2Fuser%3Apass%40relocker.example",
                "https%3A%2F%2Frelocker.example%2F%3Fq%3D1",
                "https%3A%2F%2Frelocker.example%2F%23frag",
                "https%3A%2F%2Fevil.example%0ATap%20OK"
            ] {
                let text = "relocker-link:1?o=\(badOrigin)&c=\(code)&v=\(verifier)"
                do {
                    _ = try LinkCode.parse(text, origin: origin)
                    throw CheckFailure(description: "accepted bad origin: \(badOrigin)")
                } catch LinkCode.Failure.malformed {}
            }
            let huge = "relocker-link:1?o=https%3A%2F%2Frelocker.example&c=\(code)&v=\(verifier)&x=" + String(repeating: "a", count: 2_500)
            do {
                _ = try LinkCode.parse(huge, origin: origin)
                throw CheckFailure(description: "accepted oversized link code")
            } catch LinkCode.Failure.malformed {}

            // Valid other server reports only the canonical origin.
            do {
                _ = try LinkCode.parse("relocker-link:1?o=HTTPS%3A%2F%2FOther.Example%3A443%2F&c=\(code)&v=\(verifier)", origin: origin)
                throw CheckFailure(description: "accepted other server")
            } catch let LinkCode.Failure.otherServer(reported) {
                try expectEqual(reported, "https://other.example")
            }
        }
    }
}
