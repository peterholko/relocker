import Foundation

/// The file that has launchd start the service when you log in, and start it again if it stops.
/// (launchd calls such a per-user job a "launch agent"; it has nothing to do with AI agents.)
public enum LaunchAgent {
    /// The job's name in launchd. It is Relocker's, not a bundle identifier of yours.
    public static let label = "dev.relocker.service"

    /// Where Full mode's installer puts the launch file: root's, for every user's agents.
    public static let systemPath = "/Library/LaunchAgents/\(label).plist"

    /// The program a launch file starts, from the file's text. Nil if it can't be read as one.
    public static func program(in text: String) -> String? {
        let plist = try? PropertyListSerialization.propertyList(from: Data(text.utf8), options: [], format: nil) as? [String: Any]
        guard plist?["Program"] == nil else { return nil }
        return (plist?["ProgramArguments"] as? [String])?.first
    }

    public static func path(home: String, label: String = LaunchAgent.label) -> String {
        "\(home)/Library/LaunchAgents/\(label).plist"
    }

    public static func logFile(home: String) -> String {
        "\(home)/Library/Logs/Relocker/service.log"
    }

    private static func escaped(_ text: String) -> String {
        text.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    }

    /// `program` is the service's absolute path: launchd doesn't search for it, and nothing that
    /// changes PATH can make it start another program. `folders`, for tests only, moves the
    /// service's sockets and state.
    public static func file(program: String, log: String, label: String = LaunchAgent.label, folders: (sockets: String, state: String)? = nil) throws -> String {
        guard program.hasPrefix("/"), log.hasPrefix("/") else { throw SocketError("The launch file needs absolute paths.") }
        var environment = ""
        if let folders {
            environment = """

                  <key>EnvironmentVariables</key>
                  <dict>
                    <key>RELOCKER_SERVICE_DIR</key><string>\(escaped(folders.sockets))</string>
                    <key>RELOCKER_STATE_DIR</key><string>\(escaped(folders.state))</string>
                  </dict>
                """
        }
        return """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
              <key>Label</key><string>\(escaped(label))</string>
              <key>ProgramArguments</key>
              <array>
                <string>\(escaped(program))</string>
                <string>service</string>
              </array>
              <key>RunAtLoad</key><true/>
              <key>KeepAlive</key><true/>
              <key>LimitLoadToSessionType</key><string>Aqua</string>
              <key>ProcessType</key><string>Interactive</string>
              <key>Umask</key><integer>63</integer>
              <key>StandardOutPath</key><string>\(escaped(log))</string>
              <key>StandardErrorPath</key><string>\(escaped(log))</string>\(environment)
            </dict>
            </plist>

            """
    }
}
