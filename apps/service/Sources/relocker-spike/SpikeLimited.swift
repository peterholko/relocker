import Foundation
import LocalAuthentication
import Security

/// Limited mode's binding secret: an item in the login keychain, which macOS ties to the exact
/// build that made it. These commands are run from two different builds to see what the second
/// one is shown, and to try the handoff an update needs.
extension Spike {
    private static let loginService = "relocker-spike-login"
    private static let loginLeft = "binding-left"
    private static let loginSecret = Data("not a real binding secret".utf8)

    private static func loginItem(_ account: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: loginService, kSecAttrAccount: account]
    }

    private static func timed<T>(_ body: () -> T) -> (T, String) {
        let started = Date()
        let value = body()
        return (value, String(format: "%.2f s", Date().timeIntervalSince(started)))
    }

    private static func readLogin(_ account: String) -> (OSStatus, Data?) {
        var query = loginItem(account)
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result as? Data)
    }

    static func loginClear() -> [Finding] {
        let status = SecItemDelete(loginItem(loginLeft) as CFDictionary)
        return [Finding(outcome: .info, name: "Removed the item left in the login keychain", detail: status == errSecSuccess || status == errSecItemNotFound ? "" : statusText(status))]
    }

    static func loginLeave() -> [Finding] {
        SecItemDelete(loginItem(loginLeft) as CFDictionary)
        var add = loginItem(loginLeft)
        add[kSecValueData] = loginSecret
        let status = SecItemAdd(add as CFDictionary, nil)
        return [Finding(outcome: status == errSecSuccess ? .pass : .fail, name: "Left a secret in the login keychain", detail: status == errSecSuccess ? "" : statusText(status))]
    }

    /// `quiet` forbids the dialog, so the answer is what the program gets with nobody at the Mac.
    static func loginTake(quiet: Bool, expectRefusal: Bool) -> [Finding] {
        if quiet { SecKeychainSetUserInteractionAllowed(false) }
        let ((status, data), took) = timed { readLogin(loginLeft) }
        let taken = status == errSecSuccess && data == loginSecret
        return [Finding(
            outcome: taken == !expectRefusal ? .pass : .fail,
            name: "The login keychain secret\(quiet ? ", with dialogs forbidden" : ""): \(taken ? "TAKEN" : "refused")",
            detail: "\(taken ? "" : statusText(status) + ", ")after \(took)"
        )]
    }

    /// Run by the old build: reads its own secret, asks the owner once, and passes the secret to
    /// the new build, which stores it under its own identity.
    static func loginHandoff(to newBuild: String) -> [Finding] {
        var findings: [Finding] = []
        SecKeychainSetUserInteractionAllowed(false)
        let ((status, data), readTime) = timed { readLogin(loginLeft) }
        SecKeychainSetUserInteractionAllowed(true)
        guard status == errSecSuccess, let data else {
            return [Finding(outcome: .fail, name: "The old build reads its own secret with no dialog", detail: statusText(status))]
        }
        findings.append(Finding(outcome: .pass, name: "The old build reads its own secret with no dialog", detail: readTime))

        let context = LAContext()
        let done = DispatchSemaphore(value: 0)
        var approved = false
        var failure = ""
        let started = Date()
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "let the new Relocker build take over (a test)") { success, error in
            approved = success
            failure = error.map { "\($0.localizedDescription)" } ?? ""
            done.signal()
        }
        done.wait()
        findings.append(Finding(
            outcome: approved ? .pass : .fail,
            name: "The owner approves the handoff at one system prompt",
            detail: String(format: "%.1f s", Date().timeIntervalSince(started)) + (failure.isEmpty ? "" : ", \(failure)")
        ))
        guard approved else { return findings }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: newBuild)
        process.arguments = ["spike", "login-receive"]
        let input = Pipe(), output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        do {
            try process.run()
            input.fileHandleForWriting.write(data)
            input.fileHandleForWriting.closeFile()
            let said = String(data: output.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            process.waitUntilExit()
            findings.append(Finding(
                outcome: process.terminationStatus == 0 ? .pass : .fail,
                name: "The new build stores the secret as its own and reads it back",
                detail: said.trimmingCharacters(in: .whitespacesAndNewlines)
            ))
        } catch {
            findings.append(Finding(outcome: .fail, name: "The new build stores the secret as its own and reads it back", detail: "\(error)"))
        }
        SecItemDelete(loginItem(loginLeft) as CFDictionary)
        return findings
    }

    /// Run by the new build, with the secret on its standard input.
    static func loginReceive() -> Int32 {
        let secret = FileHandle.standardInput.readDataToEndOfFile()
        let account = "binding-received-\(getpid())"
        defer { SecItemDelete(loginItem(account) as CFDictionary) }
        // A dialog here would be a second prompt, so forbid one: the answer wanted is whether
        // the new build manages with none.
        SecKeychainSetUserInteractionAllowed(false)
        var add = loginItem(account)
        add[kSecValueData] = secret
        let (added, addTime) = timed { SecItemAdd(add as CFDictionary, nil) }
        guard added == errSecSuccess else {
            print("storing failed: \(statusText(added))")
            return 1
        }
        let ((status, data), readTime) = timed { readLogin(account) }
        guard status == errSecSuccess, data == secret else {
            print("reading back failed: \(statusText(status))")
            return 1
        }
        print("no dialog allowed, stored in \(addTime) and read back in \(readTime)")
        return 0
    }
}
