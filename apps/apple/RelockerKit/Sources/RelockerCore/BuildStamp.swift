import Foundation

/// Which build this is: the version, the commit it was made from and when. The apps show it in
/// their settings. `scripts/stamp-build.sh` writes it before each build.
public struct BuildStamp: Equatable, Sendable {
    public var version: String
    /// Short, as `git log` shows it. Nil for a build made outside a checkout.
    public var commit: String?
    /// The checkout had changes that weren't committed.
    public var changed: Bool
    public var built: Date?

    public init(version: String, commit: String?, changed: Bool, built: Date?) {
        self.version = version
        self.commit = commit
        self.changed = changed
        self.built = built
    }

    /// Reads an app's own. Nil where there is no version, as in the checks' command line program.
    public init?(info: [String: Any]?, stamp: Data?) {
        guard let version = info?["CFBundleShortVersionString"] as? String, !version.isEmpty else { return nil }
        let values = stamp.flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) } as? [String: Any]
        let commit = values?["Commit"] as? String
        self.init(
            version: version,
            commit: commit?.isEmpty == false ? commit : nil,
            changed: values?["Changed"] as? Bool ?? false,
            built: values?["Built"] as? Date
        )
    }

    public static let current: BuildStamp? = BuildStamp(
        info: Bundle.main.infoDictionary,
        stamp: Bundle.main.path(forResource: "RelockerBuild", ofType: "plist").flatMap(FileManager.default.contents(atPath:))
    )

    /// `0.1.0 (2150339)`, the same as the web app and the extension show.
    public var label: String {
        guard let commit else { return version }
        return "\(version) (\(commit)\(changed ? ", with changes" : ""))"
    }
}
