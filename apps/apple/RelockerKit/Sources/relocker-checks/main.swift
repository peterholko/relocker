import Foundation
import RelockerChecks

// `relocker-checks [vectors.json]` runs every RelockerKit check with only the
// Command Line Tools. `relocker-checks live` talks to a real Worker (see LiveCheck).
// `relocker-checks render-ui --out <folder>` draws the Mac app's screens into PNGs (see ScreenRenderer),
// and `render-icons --apps <apps/apple>` both apps' icons into their asset catalogs (see IconRenderer).
let arguments = Array(CommandLine.arguments.dropFirst())
if arguments.first == "live" {
    do {
        let output = try await LiveCheck.run(environment: ProcessInfo.processInfo.environment)
        print(String(decoding: try JSONEncoder().encode(output), as: UTF8.self))
        exit(0)
    } catch {
        FileHandle.standardError.write(Data("live check failed: \(error)\n".utf8))
        exit(1)
    }
}
if let command = arguments.first, command == "render-ui" || command == "render-icons" {
    #if os(macOS)
    let option = command == "render-ui" ? "--out" : "--apps"
    guard arguments.count == 3, arguments[1] == option else {
        let folder = command == "render-ui" ? "<folder>" : "<apps/apple>"
        FileHandle.standardError.write(Data("usage: relocker-checks \(command) \(option) \(folder)\n".utf8))
        exit(2)
    }
    let folder = URL(fileURLWithPath: arguments[2], isDirectory: true)
    do {
        let written: [URL]
        if command == "render-ui" {
            written = try await ScreenRenderer.renderAll(to: folder)
        } else {
            written = try IconRenderer.renderAll(apps: folder)
        }
        written.forEach { print($0.path) }
        exit(0)
    } catch {
        FileHandle.standardError.write(Data("\(command) failed: \(error)\n".utf8))
        exit(1)
    }
    #else
    FileHandle.standardError.write(Data("\(command) draws for the Mac app, so it runs on a Mac.\n".utf8))
    exit(2)
    #endif
}
let run = await Checks.runAll(vectorsPath: arguments.first)
print(run.report)
exit(run.failed.isEmpty ? 0 : 1)
