import Darwin
import Foundation

/// Relocker's window beside a prompt, drawn by a short-lived program of its own: the service's
/// own program, started again as `relocker prompt-window`. The service holds keys and runs for
/// days, so it draws nothing itself. It starts the program, writes it one line of JSON, and
/// closes the pipe when the prompt ends; the program leaves when its input does.
///
/// Nothing here can change how a prompt ends. A program that can't be started, dies early or
/// never reads costs one line in the log, and the prompt goes ahead as it would without it.
public struct WindowCompanion: PromptCompanion {
    let tool: URL
    let arguments: [String]
    let log: (String) -> Void

    public init(tool: URL, arguments: [String] = ["prompt-window"], log: @escaping (String) -> Void = { _ in }) {
        self.tool = tool
        self.arguments = arguments
        self.log = log
    }

    public func show(_ request: PromptRequest, seconds: Int) -> () -> Void {
        launch(request, seconds: seconds)?.close ?? {}
    }

    /// A started program, what ends it, and the queue that talks to it.
    struct Launched {
        let process: Process
        /// Closes the pipe, after the line has been written or has failed. Calling it again does nothing.
        let close: () -> Void
        let queue: DispatchQueue
    }

    /// Starts the program and hands it the request. Nil when it couldn't be started.
    func launch(_ request: PromptRequest, seconds: Int) -> Launched? {
        var line: Data
        do {
            line = try JSONEncoder().encode(PromptWindowMessage(request: request, seconds: seconds))
        } catch {
            log("the window beside the prompt wasn't shown: \(error)")
            return nil
        }
        line.append(0x0a)

        let input = Pipe()
        let writer = input.fileHandleForWriting
        // Writing to a program that has gone then fails with an error, instead of raising the
        // signal that ends a program by default. The service also ignores that signal.
        _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
        let process = Process()
        process.executableURL = tool
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        // Collected when it ends, so no finished window is left behind.
        process.terminationHandler = { _ in }
        do {
            // The program gets only its three standard files: the read end of this pipe and
            // /dev/null twice. Foundation closes this side's copy of the read end.
            try process.run()
        } catch {
            log("the window beside the prompt couldn't be started: \(error)")
            try? writer.close()
            return nil
        }

        // Written off the caller's thread, so a program that is slow to read can't hold the
        // prompt up. The pipe is closed on the same queue, so never in the middle of the line.
        let queue = DispatchQueue(label: "relocker.prompt-window")
        queue.async {
            do {
                try writer.write(contentsOf: line)
            } catch {
                log("the window beside the prompt couldn't be told what it is for: \(error)")
            }
        }
        var closed = false
        return Launched(
            process: process,
            close: {
                queue.async {
                    guard !closed else { return }
                    closed = true
                    try? writer.close()
                    // Kept until the pipe is closed; Foundation keeps it while the program runs.
                    withExtendedLifetime(process) {}
                }
            },
            queue: queue)
    }
}
