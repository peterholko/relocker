import Darwin
import Foundation

/// One program in the chain that led to a request: the command itself, the shell that ran it,
/// whatever ran the shell, and so on up.
public struct ProcessStep: Equatable {
    public let pid: pid_t
    public let name: String

    public init(pid: pid_t, name: String) {
        self.pid = pid
        self.name = name
    }
}

/// Who asked: for the log, for the words of a prompt, and for one advisory rule.
public struct Caller: Equatable, CustomStringConvertible, ExpressibleByStringLiteral {
    /// The long form, with process numbers, for the log.
    public let description: String
    /// The short form, for a prompt and the window beside it: "Asked from iTerm2".
    public let asked: String
    /// The nearest AI coding agent among the programs that led to the request, if there is one.
    public let agent: ProcessStep?

    public init(description: String, asked: String, agent: ProcessStep? = nil) {
        self.description = description
        self.asked = asked
        self.agent = agent
    }

    /// A caller named in code, such as a test or a check: "a test" is asked by "a test".
    public init(stringLiteral value: String) {
        self.init(description: value, asked: "Asked by \(value)")
    }
}

/// Working out who is behind a request. None of it decides what a key may do: a program can be
/// made to look like another, and the approval keys are the real gate. It is used for what the
/// owner is shown, and to turn away changes that an AI agent asks for.
public enum Callers {
    /// Command-line programs that run commands on a model's behalf. Apps with a terminal of the
    /// owner's own in them, such as an editor or the Claude app, are left out on purpose: a
    /// command typed there is the owner's.
    static let agentNames: Set<String> = ["claude", "codex", "gemini", "aider", "opencode", "goose", "amp", "cursor-agent"]

    /// A program's name as a prompt may show it. A file can be called anything, and these words
    /// end up in a system prompt and in the log, so a name that isn't a plain one isn't shown.
    static func shown(_ name: String) -> String {
        let plain = name.replacingOccurrences(of: " ", with: "-")
        let fits = (1...40).contains(plain.utf8.count) && plain.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte | 0x20 >= 0x61 && byte | 0x20 <= 0x7a) || byte == 0x2e || byte == 0x5f || byte == 0x2d
        }
        return fits ? plain : "a-program"
    }

    /// What a process was started as: the first words of its command line. An agent's program is
    /// often a link to a file named for its version, and only this still says `claude`.
    static func startedAs(_ pid: pid_t) -> [String] {
        var name = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&name, 3, nil, &size, nil, 0) == 0, size > 4, size <= 1 << 20 else { return [] }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&name, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return [] }
        // A count of arguments, the program's path, zeros, then the arguments, each ended by a zero.
        var index = 4
        while index < size, buffer[index] != 0 { index += 1 }
        while index < size, buffer[index] == 0 { index += 1 }
        var words: [String] = []
        while index < size, words.count < 2 {
            let start = index
            while index < size, buffer[index] != 0 { index += 1 }
            words.append(String(decoding: buffer[start..<index], as: UTF8.self))
            index += 1
        }
        return words
    }

    /// The name to go by: the program's file, unless it was started under an agent's name, or is
    /// a script runner started on an agent's script.
    static func name(file: String, startedAs words: [String]) -> String {
        func last(_ path: String) -> String { path.split(separator: "/").last.map(String.init) ?? path }
        if agentNames.contains(file) { return file }
        if let first = words.first.map(last), agentNames.contains(first) { return first }
        if ["node", "bun", "deno"].contains(file), words.count > 1, agentNames.contains(last(words[1])) { return last(words[1]) }
        return shown(file)
    }

    /// The chain from `pid` upwards, nearest first, stopping before launchd.
    public static func ancestry(of pid: pid_t) -> [ProcessStep] {
        var chain: [ProcessStep] = []
        var current = pid
        // A chain longer than this is a loop made by reused process IDs, not a real one.
        while current > 1, chain.count < 32 {
            // The short form is the one macOS gives for another user's process too, such as the
            // root-owned `login` between a terminal and its shell.
            var info = proc_bsdshortinfo()
            let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
            guard proc_pidinfo(current, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size else { break }
            var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
            let file: String
            if proc_pidpath(current, &path, UInt32(path.count)) > 0 {
                file = URL(fileURLWithPath: String(cString: path)).lastPathComponent
            } else {
                file = withUnsafeBytes(of: info.pbsi_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            }
            chain.append(ProcessStep(pid: current, name: name(file: file, startedAs: startedAs(current))))
            let parent = pid_t(info.pbsi_ppid)
            guard parent != current else { break }
            current = parent
        }
        return chain
    }

    /// The nearest known AI agent in the chain.
    public static func agent(in chain: [ProcessStep]) -> ProcessStep? {
        chain.first { agentNames.contains($0.name) }
    }

    /// In words: the program that connected, and who ran it. An agent is named before anything
    /// else; otherwise the outermost program, which is the terminal or app the owner used. The
    /// long form, for the log, gives process numbers; the short one, for a prompt, doesn't name
    /// `relocker` itself when it is only the command that carried the request.
    public static func caller(for chain: [ProcessStep]) -> Caller {
        guard let first = chain.first else { return Caller(description: "an unidentified program", asked: "Asked by an unidentified program") }
        let agent = agent(in: chain)
        let outermost = chain.last.flatMap { $0 != first ? $0 : nil }
        var words = "\(first.name) (pid \(first.pid))"
        let asked: String
        if let agent {
            if agent != first { words += ", run by the AI agent \(agent.name) (pid \(agent.pid))" }
            asked = agent == first || first.name == "relocker" ? "Asked by the AI agent \(agent.name)" : "Asked by the AI agent \(agent.name), through \(first.name)"
        } else if let outermost {
            words += ", run from \(outermost.name)"
            asked = first.name == "relocker" ? "Asked from \(outermost.name)" : "Asked by \(first.name), from \(outermost.name)"
        } else {
            asked = "Asked by \(first.name)"
        }
        return Caller(description: words, asked: asked, agent: agent)
    }
}
