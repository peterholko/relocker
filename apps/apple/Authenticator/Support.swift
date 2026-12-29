import AuthenticatorCore
import Foundation
import LocalAuthentication
import RelockerCore
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// The key that seals the local store: random, in this app's own Keychain group (never Relocker's),
/// behind Face ID or the passcode, on this iPhone only and only while it has a passcode.
struct LocalKeychain {
    private let service = "relocker-authenticator"
    private let account = "local-store-key"

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    /// Reads the key behind one Face ID or passcode prompt that the Keychain asks for itself. A
    /// separate LocalAuthentication approval handed to the Keychain isn't accepted for this item on
    /// a real iPhone (errSecAuthFailed), though the simulator accepts it. Off the main thread: the
    /// read waits for the prompt. Nil when there's no key yet, without a prompt.
    func loadKey(reason: String) async throws -> Bytes? {
        let request = query
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let context = LAContext()
                context.localizedReason = reason
                var read = request
                read[kSecReturnData as String] = true
                read[kSecMatchLimit as String] = kSecMatchLimitOne
                read[kSecUseAuthenticationContext as String] = context
                var result: CFTypeRef?
                let status = SecItemCopyMatching(read as CFDictionary, &result)
                if status == errSecItemNotFound {
                    continuation.resume(returning: nil)
                } else if status == errSecSuccess, let data = result as? Data, data.count == 32 {
                    continuation.resume(returning: Bytes(data))
                } else {
                    continuation.resume(throwing: KeychainFailure(status: status))
                }
            }
        }
    }

    func createKey() throws -> Bytes {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, &error) else {
            throw KeychainFailure(status: errSecNotAvailable)
        }
        let key = Encoding.randomBytes(32)
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = Data(key)
        item[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainFailure(status: status) }
        return key
    }
}

/// A Keychain refusal, with its code so a report says exactly which step failed.
struct KeychainFailure: Error, LocalizedError {
    let status: OSStatus

    var errorDescription: String? {
        switch status {
        case errSecUserCanceled:
            return "Unlocking was cancelled. Tap Unlock to try again."
        case errSecAuthFailed:
            return "Face ID or the passcode didn't match (\(status)). Tap Unlock to try again."
        case errSecInteractionNotAllowed:
            return "The Keychain couldn't ask for Face ID just then (\(status)). Tap Unlock to try again."
        case errSecNotAvailable, errSecMissingEntitlement:
            return "This iPhone can't protect the accounts. Turn on a passcode in Settings, then try again (\(status))."
        default:
            let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error"
            return "\(message) (\(status))."
        }
    }
}

struct UnlockFailure: Error, LocalizedError {
    let errorDescription: String?
}

enum LocalAuth {
    /// One prompt: Face ID, falling back to the passcode.
    static func authenticate(reason: String) async throws -> LAContext {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            throw KeychainFailure(status: errSecNotAvailable)
        }
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) else {
                throw UnlockFailure(errorDescription: "Face ID didn't finish. Tap Unlock to try again.")
            }
        } catch let error as LAError {
            let code = error.code.rawValue
            switch error.code {
            case .userCancel:
                throw UnlockFailure(errorDescription: "Face ID was cancelled (\(code)). Tap Unlock to try again.")
            case .systemCancel, .appCancel:
                throw UnlockFailure(errorDescription: "iOS interrupted Face ID (\(code)). Tap Unlock to try again.")
            case .authenticationFailed:
                throw UnlockFailure(errorDescription: "Face ID didn't recognize you (\(code)). Tap Unlock to try again.")
            case .passcodeNotSet:
                throw KeychainFailure(status: errSecNotAvailable)
            default:
                throw UnlockFailure(errorDescription: "Face ID didn't finish (\(code)): \(error.localizedDescription)")
            }
        }
        return context
    }
}

/// Codes are copied to this iPhone only (never Universal Clipboard) and expire after a minute.
enum Clipboard {
    static let lifetime: TimeInterval = 60
    private static var changeCount: Int?

    static func copy(_ value: String) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(lifetime)]
        )
        changeCount = UIPasteboard.general.changeCount
    }

    /// Clears the clipboard only if it still holds the code this app put there.
    static func clearIfOurs() {
        guard let changeCount, UIPasteboard.general.changeCount == changeCount else { return }
        UIPasteboard.general.items = []
        self.changeCount = nil
    }
}

/// A build installed from Xcode stops opening when its provisioning profile expires; the accounts
/// stay, and reinstalling a fresh build from the same team brings them back.
enum BuildExpiry {
    static let date: Date? = {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex),
              let plist = try? PropertyListSerialization.propertyList(from: data[start.lowerBound..<end.upperBound], format: nil),
              let dictionary = plist as? [String: Any] else {
            return nil
        }
        return dictionary["ExpirationDate"] as? Date
    }()

    static var isSoon: Bool {
        guard let date else { return false }
        return date.timeIntervalSinceNow < 30 * 24 * 60 * 60
    }
}

extension UTType {
    /// Declared in Info.plist as PRODUCT_BUNDLE_IDENTIFIER.backup, with the .rlauth extension.
    static var authenticatorBackup: UTType {
        UTType(exportedAs: "\(Bundle.main.bundleIdentifier ?? "dev.relocker.authenticator").backup", conformingTo: .data)
    }
}

struct BackupFile: FileDocument {
    static var readableContentTypes: [UTType] { [.authenticatorBackup] }

    var data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

extension OTPAccount {
    /// "123 456", "1234 5678": easier to read and type.
    func groupedCode(at date: Date) -> String {
        let code = Array(code(at: date))
        let split = code.count == 8 ? 4 : 3
        return String(code[..<split]) + " " + String(code[split...])
    }
}

extension Date {
    var relativeDescription: String {
        formatted(.relative(presentation: .named))
    }
}
