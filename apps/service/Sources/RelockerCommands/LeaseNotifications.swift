import Foundation
import ServiceKit
import UserNotifications

/// The macOS notification a lease's start posts, so that a lease nobody expected doesn't start
/// unseen. Only the real service posts it (`relocker service`, inside Relocker Service.app); no test and no
/// other command does.
///
/// macOS asks once whether Relocker may send notifications, the first time a lease starts. If
/// you refuse, leases still start: the service's log records each one either way.
enum LeaseNotifications {
    /// UserNotifications works only for a program inside an app bundle. Anywhere else it would
    /// stop the process, so it isn't touched.
    static var isAvailable: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
    }

    static func post(_ lease: ActiveLease, log: @escaping (String) -> Void) {
        guard isAvailable else { return }
        let words = LeaseNotice.words(for: lease, now: Int(Date().timeIntervalSince1970))
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            switch settings.authorizationStatus {
            case .notDetermined:
                center.requestAuthorization(options: [.alert, .sound]) { granted, error in
                    if granted {
                        add(words, to: center, log: log)
                    } else {
                        log("notifications for lease starts are off\(error.map { " (\($0.localizedDescription))" } ?? ""); the log still records each lease")
                    }
                }
            case .denied:
                break
            default:
                add(words, to: center, log: log)
            }
        }
    }

    private static func add(_ words: (title: String, body: String), to center: UNUserNotificationCenter, log: @escaping (String) -> Void) {
        let content = UNMutableNotificationContent()
        content.title = words.title
        content.body = words.body
        content.sound = .default
        center.add(UNNotificationRequest(identifier: "lease-\(UUID().uuidString)", content: content, trigger: nil)) { error in
            if let error { log("the lease notification wasn't posted: \(error.localizedDescription)") }
        }
    }
}
