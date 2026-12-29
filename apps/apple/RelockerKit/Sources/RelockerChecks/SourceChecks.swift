import Foundation

/// Rules about the Relocker app's own source: what reaches the clipboard and what reaches the
/// network. They read the code itself, since neither shows up in a render. The code they cover is
/// what the Relocker app and its AutoFill extensions are built from: RelockerKit's modules and the
/// iOS and macOS app folders. Relocker OTP's own screens (`Authenticator/`) have their own rules.
enum SourceChecks {
    static func run(_ run: CheckRun) {
        run.check("only Clipboard writes to the clipboard: no other copy, drag, share or selectable text") {
            let patterns = [
                "NSPasteboard", "UIPasteboard", "NSItemProvider", "Transferable", "ShareLink",
                ".onDrag", ".draggable(", ".copyable(", "textSelection(.enabled)"
            ]
            let allowed: [String: Set<String>] = [
                // Clipboard itself: this Mac only, cleared after a minute, on Lock and on quit.
                "RelockerUI/AppModel.swift": ["NSPasteboard", "UIPasteboard"],
                // The iPhone's lease approval copies and shares a public key and lease lines,
                // neither of them secret.
                "RelockerLeasesUI/ApprovalsView.swift": ["UIPasteboard", "ShareLink"]
            ]
            let found = try uses(of: patterns, allowed: allowed) { file, line in
                // In AppModel.swift, only inside `enum Clipboard`, the file's last declaration.
                file != "RelockerUI/AppModel.swift" || line >= (clipboardStart ?? Int.max)
            }
            try expect(found.isEmpty, "outside Clipboard:\n\(found.joined(separator: "\n"))")
        }

        run.check("only the vault client reaches the network: no other request, web view or fetched image") {
            let patterns = [
                "URLSession", "URLRequest", "NWConnection", "WKWebView", "AsyncImage",
                "Data(contentsOf:", "String(contentsOf:", "NSImage(contentsOf:", "UIImage(contentsOf:", "favicon"
            ]
            let allowed: [String: Set<String>] = [
                // The vault client: no cookies, no cache, no redirects, and only the vault's origin.
                "RelockerCore/API.swift": ["URLSession", "URLRequest"],
                // Files on this device, not the network: the sealed copy of the vault, Relocker
                // OTP's store, and the Public Suffix List bundled with the package.
                "RelockerApple/CacheStore.swift": ["Data(contentsOf:"],
                "AuthenticatorCore/LocalStore.swift": ["Data(contentsOf:"],
                "RelockerCore/PublicSuffixes.swift": ["String(contentsOf:"]
            ]
            // Naming the vault client's transport, as the device does to make one, is using the client.
            let found = try uses(of: patterns, allowed: allowed, ignoring: ["URLSessionTransport"]) { _, _ in true }
            try expect(found.isEmpty, "outside the vault client:\n\(found.joined(separator: "\n"))")
        }
    }

    /// `apps/apple`, from this file's place in the source tree.
    private static var appleFolder: URL {
        var url = URL(fileURLWithPath: "\(#filePath)")
        // Sources/RelockerChecks/SourceChecks.swift -> apps/apple
        for _ in 0..<4 { url.deleteLastPathComponent() }
        return url
    }

    /// The line `enum Clipboard` starts on, in AppModel.swift.
    private static var clipboardStart: Int? {
        let url = appleFolder.appendingPathComponent("RelockerKit/Sources/RelockerUI/AppModel.swift")
        let lines = (try? String(contentsOf: url, encoding: .utf8))?.components(separatedBy: "\n") ?? []
        return lines.firstIndex { $0.contains("public enum Clipboard") }.map { $0 + 1 }
    }

    /// Every use of the patterns in the app's code, as "file:line: pattern", leaving out comment
    /// lines, the `ignoring` names, the allowed uses, and any `permitted` says may stay.
    private static func uses(
        of patterns: [String], allowed: [String: Set<String>], ignoring: [String] = [],
        permitted: (String, Int) -> Bool
    ) throws -> [String] {
        let sources = appleFolder.appendingPathComponent("RelockerKit/Sources")
        let roots: [(URL, String)] = try FileManager.default.contentsOfDirectory(atPath: sources.path)
            .filter { !["RelockerChecks", "relocker-checks"].contains($0) && !$0.hasPrefix(".") }
            .map { (sources.appendingPathComponent($0), $0) }
            + [(appleFolder.appendingPathComponent("iOS"), "iOS"), (appleFolder.appendingPathComponent("macOS"), "macOS")]
        var found: [String] = []
        var files = 0
        for (root, name) in roots {
            guard let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else { continue }
            for case let url as URL in walker where url.pathExtension == "swift" {
                files += 1
                let file = name + url.path.dropFirst(root.path.count)
                let text = try String(contentsOf: url, encoding: .utf8)
                for (index, whole) in text.components(separatedBy: "\n").enumerated() {
                    if whole.trimmingCharacters(in: .whitespaces).hasPrefix("//") { continue }
                    let line = ignoring.reduce(whole) { $0.replacingOccurrences(of: $1, with: "") }
                    for pattern in patterns where line.contains(pattern) {
                        if allowed[file]?.contains(pattern) == true, permitted(file, index + 1) { continue }
                        found.append("\(file):\(index + 1): \(pattern)")
                    }
                }
            }
        }
        // A wrong folder would find nothing and pass: make sure the app's code was read.
        try expect(files > 40, "only \(files) Swift files read under \(appleFolder.path)")
        return found
    }
}
