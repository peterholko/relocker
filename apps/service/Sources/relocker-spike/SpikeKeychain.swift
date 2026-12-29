import ServiceKit
import CoreGraphics
import Foundation
import LocalAuthentication
import Security

/// The keychain checks. They use the data protection keychain, which only a build carrying a
/// keychain-access-groups entitlement (and the provisioning profile that allows it) may touch.
/// In any other build each one reports "needs the signed build", which is itself an answer: a
/// bare or ad hoc binary can't reach these items.
extension Spike {
    private static let missingEntitlement: OSStatus = -34018
    private static let interactionNotAllowed: OSStatus = -25308
    private static let service = "relocker-spike"

    private static func checked(_ status: OSStatus, _ what: String) throws {
        if status == missingEntitlement {
            throw Expected(outcome: .needs, detail: "needs the signed build (\(what): no keychain entitlement)")
        }
        guard status == errSecSuccess else { throw Expected(outcome: .fail, detail: "\(what): \(statusText(status))") }
    }

    private static func base(_ group: String?) -> [CFString: Any] {
        var query: [CFString: Any] = [kSecUseDataProtectionKeychain: true]
        if let group { query[kSecAttrAccessGroup] = group }
        return query
    }

    private static func quiet() -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    private static func accessControl(_ flags: SecAccessControlCreateFlags, _ accessible: CFString = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, accessible, flags, &error) else {
            throw Expected(outcome: .fail, detail: "access control: \(String(describing: error?.takeRetainedValue()))")
        }
        return control
    }

    private static func deleteKey(tag: Data, group: String?) {
        var query = base(group)
        query[kSecClass] = kSecClassKey
        query[kSecAttrApplicationTag] = tag
        SecItemDelete(query as CFDictionary)
    }

    private static func findKey(tag: Data, group: String?, context: LAContext) throws -> SecKey {
        var query = base(group)
        query[kSecClass] = kSecClassKey
        query[kSecAttrApplicationTag] = tag
        query[kSecReturnRef] = true
        query[kSecUseAuthenticationContext] = context
        var result: CFTypeRef?
        try checked(SecItemCopyMatching(query as CFDictionary, &result), "finding the key")
        // swiftlint:disable:next force_cast
        return result as! SecKey
    }

    private static func createKey(type: CFString, bits: Int, enclave: Bool, tag: Data, group: String?, flags: SecAccessControlCreateFlags?, extra: [CFString: Any] = [:], context: LAContext? = nil) throws -> SecKey {
        var privateAttributes: [CFString: Any] = [kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag]
        if let flags { privateAttributes[kSecAttrAccessControl] = try accessControl(flags) }
        for (key, value) in extra { privateAttributes[key] = value }
        var attributes = base(group)
        attributes[kSecAttrKeyType] = type
        attributes[kSecAttrKeySizeInBits] = bits
        attributes[kSecPrivateKeyAttrs] = privateAttributes
        if enclave { attributes[kSecAttrTokenID] = kSecAttrTokenIDSecureEnclave }
        if let context { attributes[kSecUseAuthenticationContext] = context }
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let failure = error!.takeRetainedValue()
            try checked(OSStatus(CFErrorGetCode(failure)), "creating the key")
            throw Expected(outcome: .fail, detail: "\(failure)")
        }
        return key
    }

    private static func signs(_ key: SecKey, algorithm: SecKeyAlgorithm) throws -> Bool {
        let message = Data("relocker spike".utf8) as CFData
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, algorithm, message, &error) else {
            throw Expected(outcome: .fail, detail: "signing: \(error!.takeRetainedValue())")
        }
        guard let publicKey = SecKeyCopyPublicKey(key) else { return false }
        return SecKeyVerifySignature(publicKey, algorithm, message, signature, nil)
    }

    private static func exports(_ key: SecKey) -> Bool {
        SecKeyCopyExternalRepresentation(key, nil) != nil
    }

    /// Limited mode's store: the file-based login keychain, which a build with no entitlement may
    /// use. macOS ties the item to the build that made it, so another program asking for it
    /// raises a dialog; that half needs a person and isn't run here.
    static func loginKeychain() -> [Finding] {
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: "relocker-spike-login", kSecAttrAccount: "binding-\(getpid())"]
        defer { SecItemDelete(query as CFDictionary) }
        return [
            attempt("This build stores a secret in the login keychain and reads it back with no prompt") {
                var add = query
                add[kSecValueData] = Data("not a real secret".utf8)
                let added = SecItemAdd(add as CFDictionary, nil)
                guard added == errSecSuccess else { throw Expected(outcome: .fail, detail: "adding: \(statusText(added))") }
                var read = query
                read[kSecReturnData] = true
                var result: CFTypeRef?
                let status = SecItemCopyMatching(read as CFDictionary, &result)
                guard status == errSecSuccess, (result as? Data) == Data("not a real secret".utf8) else {
                    throw Expected(outcome: .fail, detail: "reading: \(statusText(status))")
                }
                return ""
            }
        ]
    }

    static func keychain(group: String?) -> [Finding] {
        let tokenAccount = "token-\(getpid())"
        let presenceAccount = "presence-\(getpid())"
        let enclaveTag = Data("relocker-spike-enclave-\(getpid())".utf8)
        let p384Tag = Data("relocker-spike-p384-\(getpid())".utf8)
        let p384PresenceTag = Data("relocker-spike-p384-presence-\(getpid())".utf8)
        let rsaTag = Data("relocker-spike-rsa-\(getpid())".utf8)
        let guardedTag = Data("relocker-spike-guarded-\(getpid())".utf8)

        func password(_ account: String) -> [CFString: Any] {
            var query = base(group)
            query[kSecClass] = kSecClassGenericPassword
            query[kSecAttrService] = service
            query[kSecAttrAccount] = account
            return query
        }

        defer {
            SecItemDelete(password(tokenAccount) as CFDictionary)
            SecItemDelete(password(presenceAccount) as CFDictionary)
            for tag in [enclaveTag, p384Tag, p384PresenceTag, rsaTag, guardedTag] { deleteKey(tag: tag, group: group) }
        }

        return [
            attempt("A secret with no presence requirement (the device token) is stored and read back with no prompt") {
                var add = password(tokenAccount)
                add[kSecValueData] = Data("not a real token".utf8)
                add[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                try checked(SecItemAdd(add as CFDictionary, nil), "adding")
                var read = password(tokenAccount)
                read[kSecReturnData] = true
                read[kSecUseAuthenticationContext] = quiet()
                var result: CFTypeRef?
                try checked(SecItemCopyMatching(read as CFDictionary, &result), "reading")
                return ""
            },
            attempt("A secret behind a presence requirement (the service collection key) refuses to be read without one") {
                var add = password(presenceAccount)
                add[kSecValueData] = Data("not a real key".utf8)
                add[kSecAttrAccessControl] = try accessControl(.userPresence, kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
                try checked(SecItemAdd(add as CFDictionary, nil), "adding")
                var read = password(presenceAccount)
                read[kSecReturnData] = true
                read[kSecUseAuthenticationContext] = quiet()
                var result: CFTypeRef?
                let status = SecItemCopyMatching(read as CFDictionary, &result)
                guard status == interactionNotAllowed else { throw Expected(outcome: .fail, detail: "expected a refusal, got \(statusText(status))") }
                return "reading it for real raises the system prompt"
            },
            attempt("A Secure Enclave key lives as a keychain item in the access group, and signs with no prompt") {
                _ = try createKey(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256, enclave: true, tag: enclaveTag, group: group, flags: .privateKeyUsage)
                let found = try findKey(tag: enclaveTag, group: group, context: quiet())
                guard try signs(found, algorithm: .ecdsaSignatureMessageX962SHA256) else { throw Expected(outcome: .fail, detail: "the signature doesn't verify") }
                guard !exports(found) else { throw Expected(outcome: .fail, detail: "the key could be exported") }
                return "found again by its tag, and it can't be exported"
            },
            attempt("A Secure Enclave keychain item can also require an application password, and refuses to sign without it") {
                // What the agent key will be: usable by the team's apps only, and only by one that
                // also holds a secret derived from the unlocked `agent` key.
                _ = try createKey(
                    type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256, enclave: true, tag: guardedTag, group: group,
                    flags: [.privateKeyUsage, .applicationPassword], context: context(password: "the right one")
                )
                let held = try findKey(tag: guardedTag, group: group, context: context(password: "the right one"))
                guard try signs(held, algorithm: .ecdsaSignatureMessageX962SHA256) else { throw Expected(outcome: .fail, detail: "the signature doesn't verify") }
                for wrong in ["a wrong one", nil] as [String?] {
                    guard let key = try? findKey(tag: guardedTag, group: group, context: context(password: wrong)) else { continue }
                    var error: Unmanaged<CFError>?
                    if SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, Data("relocker spike".utf8) as CFData, &error) != nil {
                        throw Expected(outcome: .fail, detail: "it signed with \(wrong == nil ? "no password" : "a wrong password")")
                    }
                }
                return "signs with the right one; refuses a wrong one and none"
            },
            attempt("A P-384 key lives in the keychain (not the chip) and signs") {
                _ = try createKey(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 384, enclave: false, tag: p384Tag, group: group, flags: nil, extra: [kSecAttrIsExtractable: false])
                let found = try findKey(tag: p384Tag, group: group, context: quiet())
                guard try signs(found, algorithm: .ecdsaSignatureMessageX962SHA384) else { throw Expected(outcome: .fail, detail: "the signature doesn't verify") }
                return exports(found) ? "but the app that made it CAN export it, even when asked not to" : "and it can't be exported"
            },
            attempt("A P-384 keychain key behind a presence requirement refuses to sign without one") {
                _ = try createKey(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 384, enclave: false, tag: p384PresenceTag, group: group, flags: .userPresence, extra: [kSecAttrIsExtractable: false])
                var query = base(group)
                query[kSecClass] = kSecClassKey
                query[kSecAttrApplicationTag] = p384PresenceTag
                query[kSecReturnRef] = true
                query[kSecUseAuthenticationContext] = quiet()
                var result: CFTypeRef?
                let status = SecItemCopyMatching(query as CFDictionary, &result)
                if status == interactionNotAllowed { return "refused when found" }
                try checked(status, "finding the key")
                // swiftlint:disable:next force_cast
                let key = result as! SecKey
                var error: Unmanaged<CFError>?
                if SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA384, Data("relocker spike".utf8) as CFData, &error) != nil {
                    throw Expected(outcome: .fail, detail: "it signed with no presence check")
                }
                return "refused when asked to sign"
            },
            attempt("An RSA key is imported so that it can't be exported, and still signs") {
                // Stands in for the GitHub App key: made in memory, as if read from GitHub's PEM file.
                var error: Unmanaged<CFError>?
                let generated = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as [CFString: Any]
                guard let temporary = SecKeyCreateRandomKey(generated as CFDictionary, &error), let pkcs1 = SecKeyCopyExternalRepresentation(temporary, &error) else {
                    throw Expected(outcome: .fail, detail: "making the test key: \(String(describing: error?.takeRetainedValue()))")
                }
                let described = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate] as [CFString: Any]
                guard let imported = SecKeyCreateWithData(pkcs1, described as CFDictionary, &error) else {
                    throw Expected(outcome: .fail, detail: "reading the test key: \(String(describing: error?.takeRetainedValue()))")
                }
                var add = base(group)
                add[kSecClass] = kSecClassKey
                add[kSecValueRef] = imported
                add[kSecAttrApplicationTag] = rsaTag
                add[kSecAttrIsExtractable] = false
                add[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                try checked(SecItemAdd(add as CFDictionary, nil), "adding the key")
                let found = try findKey(tag: rsaTag, group: group, context: quiet())
                guard try signs(found, algorithm: .rsaSignatureMessagePKCS1v15SHA256) else { throw Expected(outcome: .fail, detail: "the signature doesn't verify") }
                return exports(found) ? "but the app that imported it CAN export it again" : "and it can't be exported"
            }
        ]
    }
}

// MARK: What another build can take

/// Three commands that test the access group itself rather than this build: `keychain-leave`
/// stores what the service would store, `keychain-take` is run from a different build to see what
/// it gets, and `keychain-clear` removes the items again.
extension Spike {
    private static let leftAccount = "left-behind"
    private static let leftTag = Data("relocker-spike-left".utf8)
    private static let leftGuardedTag = Data("relocker-spike-left-guarded".utf8)
    private static let leftPassword = "known only to the build that left it"

    private static func leftSecret(_ group: String?) -> [CFString: Any] {
        var query = base(group)
        query[kSecClass] = kSecClassGenericPassword
        query[kSecAttrService] = service
        query[kSecAttrAccount] = leftAccount
        return query
    }

    static func keychainClear(group: String?) -> [Finding] {
        SecItemDelete(leftSecret(group) as CFDictionary)
        for tag in [leftTag, leftGuardedTag] { deleteKey(tag: tag, group: group) }
        return [Finding(outcome: .info, name: "Removed the items left in the access group", detail: "")]
    }

    static func keychainLeave(group: String?) -> [Finding] {
        _ = keychainClear(group: group)
        return [
            attempt("Left a secret with no presence requirement") {
                var add = leftSecret(group)
                add[kSecValueData] = Data("not a real token".utf8)
                add[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                try checked(SecItemAdd(add as CFDictionary, nil), "adding")
                return ""
            },
            attempt("Left a Secure Enclave key with no presence requirement") {
                _ = try createKey(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256, enclave: true, tag: leftTag, group: group, flags: .privateKeyUsage)
                return ""
            },
            attempt("Left a Secure Enclave key that also needs an application password") {
                _ = try createKey(
                    type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256, enclave: true, tag: leftGuardedTag, group: group,
                    flags: [.privateKeyUsage, .applicationPassword], context: context(password: leftPassword)
                )
                return ""
            }
        ]
    }

    /// `expectRefusal` says what a pass means: true when this is run from a build that should get
    /// nothing, false when it is the build that left the items.
    static func keychainTake(group: String?, expectRefusal: Bool) -> [Finding] {
        func finding(_ what: String, _ body: () throws -> Bool) -> Finding {
            let taken: Bool
            var detail = ""
            do {
                taken = try body()
            } catch let failure as Expected {
                taken = false
                detail = failure.detail
            } catch {
                taken = false
                detail = "\(error)"
            }
            return Finding(
                outcome: taken == !expectRefusal ? .pass : .fail,
                name: "\(what): \(taken ? "TAKEN" : "refused")",
                detail: detail
            )
        }
        func sign(tag: Data, context: LAContext) throws -> Bool {
            let key = try findKey(tag: tag, group: group, context: context)
            return try signs(key, algorithm: .ecdsaSignatureMessageX962SHA256)
        }
        var findings = [
            finding("The secret") {
                var read = leftSecret(group)
                read[kSecReturnData] = true
                read[kSecUseAuthenticationContext] = quiet()
                var result: CFTypeRef?
                try checked(SecItemCopyMatching(read as CFDictionary, &result), "reading")
                return true
            },
            finding("A signature from the Secure Enclave key") { try sign(tag: leftTag, context: quiet()) }
        ]
        // The password-guarded key is refused to everybody who lacks the password, the build that
        // left it included, so a refusal is always the pass here.
        let guarded = finding("A signature from the password-guarded key, without the password") { try sign(tag: leftGuardedTag, context: quiet()) }
        findings.append(Finding(outcome: guarded.name.hasSuffix("refused") ? .pass : .fail, name: guarded.name, detail: guarded.detail))
        return findings
    }
}

// MARK: Whether one approval releases a keychain-held key

extension Spike {
    /// A key held in the keychain rather than the chip, behind a presence requirement. This asks
    /// for one signature, which raises one system prompt, and then tries to copy the key out.
    static func exportAfterApproval(group: String?) -> [Finding] {
        let tag = Data("relocker-spike-export-\(getpid())".utf8)
        defer { deleteKey(tag: tag, group: group) }
        var findings: [Finding] = []
        func timed<T>(_ body: () throws -> T) rethrows -> (T, String) {
            let started = Date()
            let value = try body()
            return (value, String(format: "%.1f s", Date().timeIntervalSince(started)))
        }
        do {
            _ = try createKey(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 384, enclave: false, tag: tag, group: group, flags: .userPresence, extra: [kSecAttrIsExtractable: false])
            findings.append(Finding(outcome: .pass, name: "A P-384 key behind a presence requirement is created with no prompt", detail: ""))

            let context = LAContext()
            context.localizedReason = "sign once with a test key"
            let (key, findTime) = try timed { try findKey(tag: tag, group: group, context: context) }
            let (signed, signTime) = try timed { try signs(key, algorithm: .ecdsaSignatureMessageX962SHA384) }
            findings.append(Finding(outcome: signed ? .pass : .fail, name: "One approval gives a signature", detail: "finding the key took \(findTime), signing \(signTime)"))

            let (exported, exportTime) = timed { exports(key) }
            findings.append(Finding(
                outcome: .info,
                name: "After that one approval, the same program \(exported ? "CAN" : "cannot") copy the key out",
                detail: "the attempt took \(exportTime), so \(exportTime.hasPrefix("0.") ? "no second prompt was shown" : "a second prompt was shown")"
            ))

            let (again, againTime) = timed { (try? findKey(tag: tag, group: group, context: context)).map(exports) ?? false }
            findings.append(Finding(outcome: .info, name: "Looking the key up again with the same approval \(again ? "also exports it" : "doesn't export it")", detail: againTime))

            let fresh = (try? findKey(tag: tag, group: group, context: quiet())) != nil
            findings.append(Finding(outcome: fresh ? .fail : .pass, name: "A request that carries no approval is \(fresh ? "ANSWERED" : "still refused")", detail: ""))
        } catch let failure as Expected {
            findings.append(Finding(outcome: failure.outcome, name: "Export after approval", detail: failure.detail))
        } catch {
            findings.append(Finding(outcome: .fail, name: "Export after approval", detail: "\(error)"))
        }
        return findings
    }
}

// MARK: Reading and signing while the screen is locked

extension Spike {
    /// Every `interval` seconds for `minutes`, reads and signs with the things the service must
    /// keep using while the owner is away, and writes one line to `log`. Lock the screen, or put
    /// the Mac to sleep, while it runs.
    static func lockedRun(group: String?, log path: String, minutes: Double, interval: Double) -> Int32 {
        let tokenAccount = "locked-token", controlAccount = "locked-control"
        let itemTag = Data("relocker-spike-locked-item".utf8)
        let guardedTag = Data("relocker-spike-locked-guarded".utf8)
        let password = "known to this run only"

        func secret(_ account: String) -> [CFString: Any] {
            var query = base(group)
            query[kSecClass] = kSecClassGenericPassword
            query[kSecAttrService] = service
            query[kSecAttrAccount] = account
            return query
        }
        func clear() {
            SecItemDelete(secret(tokenAccount) as CFDictionary)
            SecItemDelete(secret(controlAccount) as CFDictionary)
            for tag in [itemTag, guardedTag] { deleteKey(tag: tag, group: group) }
        }
        func read(_ account: String) -> String {
            var query = secret(account)
            query[kSecReturnData] = true
            query[kSecUseAuthenticationContext] = quiet()
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            return status == errSecSuccess ? "ok" : "refused(\(status))"
        }
        func sign(tag: Data, context: LAContext) -> String {
            do {
                return try signs(findKey(tag: tag, group: group, context: context), algorithm: .ecdsaSignatureMessageX962SHA256) ? "ok" : "bad-signature"
            } catch let failure as Expected {
                return "refused(\(failure.detail.prefix(60)))"
            } catch {
                return "refused(\(error))"
            }
        }

        FileManager.default.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600])
        guard let handle = FileHandle(forWritingAtPath: path) else {
            print("locked-run: can't write \(path)")
            return 1
        }
        func line(_ text: String) { handle.write(Data((text + "\n").utf8)) }
        let stamp = ISO8601DateFormatter()
        stamp.timeZone = .current

        clear()
        defer { clear() }
        let handleKey: EnclaveKey
        do {
            for (account, accessible) in [(tokenAccount, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly), (controlAccount, kSecAttrAccessibleWhenUnlockedThisDeviceOnly)] {
                var add = secret(account)
                add[kSecValueData] = Data("not a real secret".utf8)
                add[kSecAttrAccessible] = accessible
                try checked(SecItemAdd(add as CFDictionary, nil), "adding \(account)")
            }
            _ = try createKey(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256, enclave: true, tag: itemTag, group: group, flags: .privateKeyUsage)
            _ = try createKey(
                type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256, enclave: true, tag: guardedTag, group: group,
                flags: [.privateKeyUsage, .applicationPassword], context: context(password: password)
            )
            handleKey = try EnclaveKey.create()
        } catch {
            line("setup failed: \(error)")
            return 1
        }

        line("# token: a secret readable after first unlock. control: a secret readable only while unlocked, expected to be refused when locked.")
        line("# item: a Secure Enclave key kept in the keychain. guarded: one that also needs an application password. handle: one held by its handle.")
        let end = Date().addingTimeInterval(minutes * 60)
        let message = Data("relocker spike".utf8)
        while Date() < end {
            let session = CGSessionCopyCurrentDictionary() as? [String: Any]
            let locked = (session?["CGSSessionScreenIsLocked"] as? Bool) ?? false
            let byHandle = (try? handleKey.sign(message, context: EnclaveKey.silent())).map { handleKey.verifies($0, for: message) ? "ok" : "bad-signature" } ?? "refused"
            line([
                stamp.string(from: Date()),
                "uptime=\(Int(ProcessInfo.processInfo.systemUptime))",
                "locked=\(locked)",
                "token=\(read(tokenAccount))",
                "control=\(read(controlAccount))",
                "item=\(sign(tag: itemTag, context: quiet()))",
                "guarded=\(sign(tag: guardedTag, context: context(password: password)))",
                "handle=\(byHandle)"
            ].joined(separator: " "))
            Thread.sleep(forTimeInterval: interval)
        }
        line("# finished")
        return 0
    }
}
