import Foundation
import ServiceKit

/// `relocker doctor`: looks, reports, and changes nothing.
enum DoctorCommand {
    /// What the running service says about itself. Whatever can't be asked stays at its default.
    static func serviceReport(paths: ServicePaths, around: DoctorSurroundings) -> ServiceReport {
        // Full mode's launch file is root's, in /Library; Limited mode's is yours.
        let launchFile = [LaunchAgent.systemPath, LaunchAgent.path(home: around.home)].first(where: around.exists)
        var report = ServiceReport(isSetUp: ServiceRuntime.isSetUp(paths), startsAtLogin: launchFile != nil)
        report.ownPath = Bundle.main.executableURL?.resolvingSymlinksInPath().path
        // The program the launch file starts. Read only: it is a property list.
        if let launchFile, let plist = NSDictionary(contentsOfFile: launchFile), let program = (plist["ProgramArguments"] as? [String])?.first {
            report.launchProgram = URL(fileURLWithPath: program).resolvingSymlinksInPath().path
        }
        let management = paths.sockets + "/" + SocketServer.management
        let status: [String: Any]
        do {
            status = try ServiceClient.send(["op": "status"], to: management, checkingListener: true)
        } catch is ListenerMismatch {
            report.otherBuildAnswers = true
            return report
        } catch {
            return report
        }
        guard status["ok"] as? Bool == true else { return report }
        report.isRunning = true
        report.isUnlocked = status["unlocked"] as? Bool ?? false
        report.leaseUntil = (status["lease"] as? [String: Any])?["until"] as? Int
        report.enclaveWaiting = status["enclaveWaiting"] as? Int ?? 0
        report.mode = (status["mode"] as? [String: Any]).flatMap(ModeSummary.init(json:))
        if let link = status["link"] as? [String: Any], let origin = link["origin"] as? String {
            report.link = ServiceReport.Link(
                origin: origin, isComplete: link["complete"] as? Bool ?? false, checkIn: link["checkIn"] as? String, checkInAt: link["checkInAt"] as? Int)
        }
        if let held = try? ServiceClient.send(["op": "keys"], to: management, checkingListener: true) {
            report.publicKeys = (held["keys"] as? [[String: Any]] ?? []).compactMap { $0["publicKey"] as? String }
            report.repositories = held["repositories"] as? [String] ?? []
        }
        return report
    }

    static func run() -> Int32 {
        let paths = ServicePaths.standard
        let around = LocalSurroundings()
        let sections = Doctor.report(
            own: try? PeerIdentity.own(), service: serviceReport(paths: paths, around: around), serviceFolder: paths.sockets, statePath: paths.state.path,
            around: around, now: Int(Date().timeIntervalSince1970))
        print(Doctor.render(sections))
        return 0
    }
}
