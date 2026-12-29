import Foundation

/// Reads `--flag value` options from CLI arguments.
enum CLIOptions {
    static func option(_ name: String, in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: name), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }
}
