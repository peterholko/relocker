import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// `relocker spike presence-probe`: does a Secure Enclave key made to need the system prompt
/// really refuse to sign without one? Found necessary on 3 December 2026, when such a key signed
/// in a test with no prompt seen.
///
/// The last step of each row signs with no context at all, which is allowed to raise a prompt.
/// If one appears, DON'T approve it: the probe gives up after 12 seconds and the prompt goes away.
enum SpikePresence {
    static func control(_ flags: SecAccessControlCreateFlags, _ accessible: CFString) -> SecAccessControl {
        SecAccessControlCreateWithFlags(nil, accessible, flags.union(.privateKeyUsage), nil)!
    }

    /// Runs `body` on another thread and waits up to `limit` seconds for it.
    static func timed(_ limit: TimeInterval, _ body: @escaping () throws -> Void) -> String {
        let done = DispatchSemaphore(value: 0)
        var outcome = "?"
        let started = Date()
        Thread.detachNewThread {
            do {
                try body()
                outcome = "SIGNED"
            } catch {
                let error = error as NSError
                outcome = "refused (\(error.domain) \(error.code))"
            }
            done.signal()
        }
        guard done.wait(timeout: .now() + limit) == .success else { return String(format: "BLOCKED for %.0f s: a prompt is showing", limit) }
        return String(format: "%@ in %.3f s", outcome, Date().timeIntervalSince(started))
    }

    /// One key that needs the prompt, signed with no context, and left alone for 15 seconds.
    static func untouched() -> Int32 {
        guard SecureEnclave.isAvailable, let key = try? SecureEnclave.P256.Signing.PrivateKey(
            compactRepresentable: false, accessControl: control([.userPresence], kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly))
        else { return 1 }
        let handle = key.dataRepresentation
        let result = timed(15) {
            _ = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle).signature(for: Data("probe".utf8))
        }
        print("userPresence, no context, nothing typed:  " + result)
        return result.hasPrefix("BLOCKED") ? 3 : 0
    }

    static func run() -> Int32 {
        guard SecureEnclave.isAvailable else {
            print("No Secure Enclave here.")
            return 1
        }
        let message = Data("probe".utf8)
        let rows: [(String, SecAccessControlCreateFlags, CFString, Bool)] = [
            ("userPresence, after first unlock, made with a context", [.userPresence], kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, true),
            ("userPresence, after first unlock, made with no context", [.userPresence], kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, false),
            ("userPresence, when unlocked", [.userPresence], kSecAttrAccessibleWhenUnlockedThisDeviceOnly, false),
            ("userPresence, when passcode set", [.userPresence], kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, false),
            ("devicePasscode, after first unlock", [.devicePasscode], kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, false),
            ("devicePasscode, when passcode set", [.devicePasscode], kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, false)
        ]
        var blocked = false
        for (name, flags, accessible, withContext) in rows {
            print("== \(name)")
            do {
                let key = try SecureEnclave.P256.Signing.PrivateKey(
                    compactRepresentable: false, accessControl: control(flags, accessible), authenticationContext: withContext ? LAContext() : nil)
                let handle = key.dataRepresentation
                let silent = LAContext()
                silent.interactionNotAllowed = true
                print("   prompts forbidden:  " + timed(12) {
                    _ = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle, authenticationContext: silent).signature(for: message)
                })
                let result = timed(12) {
                    _ = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle).signature(for: message)
                }
                print("   no context at all:  " + result)
                if result.hasPrefix("BLOCKED") {
                    // One showing prompt is enough to answer the question, and leaving it up would
                    // stack the next ones behind it.
                    blocked = true
                    break
                }
            } catch {
                print("   the key couldn't be made: \(error)")
            }
        }
        // Leaving ends any prompt still showing.
        return blocked ? 3 : 0
    }
}
