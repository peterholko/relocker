import Foundation

/// Everything the owner is told about one approval. The sentence in the macOS password box and
/// Relocker's own window are both made from this one value, so they can't disagree.
public struct PromptRequest: Equatable, Codable {
    public enum Kind: String, Codable, CaseIterable { case unlock, link, change, lease, phone, keyUse }

    public struct Detail: Equatable, Codable {
        public var label: String
        public var value: String

        public init(_ label: String, _ value: String) {
            self.label = label
            self.value = value
        }
    }

    public var kind: Kind
    /// A title for the window: "Unlock Relocker".
    public var title: String
    /// The rest of the sentence "Relocker Service is trying to …": lower case, no full stop.
    public var action: String
    /// Labelled facts about the change: a server's address, a host key's fingerprint.
    public var details: [Detail]
    /// Six digits, or nil for a prompt that no terminal announces (using your personal key).
    public var code: String?
    /// Who asked, as a sentence without its full stop: "Asked from iTerm2".
    public var asked: String?
    /// Whether an AI agent is behind the request. The window marks it.
    public var fromAgent: Bool
    /// Things to check first, such as what GitHub says about a lease's repositories.
    public var notes: [String]
    /// Words the asker chose, which come last: an iPhone's name.
    public var trailing: String?

    public init(
        kind: Kind, title: String, action: String, details: [Detail] = [], code: String? = nil, asked: String? = nil, fromAgent: Bool = false,
        notes: [String] = [], trailing: String? = nil
    ) {
        self.kind = kind
        self.title = title
        self.action = action
        self.details = details
        self.code = code
        self.asked = asked
        self.fromAgent = fromAgent
        self.notes = notes
        self.trailing = trailing
    }

    /// Whether the details are written into the sentence. Only a change's are: its action is a
    /// summary that doesn't name them. Every other action already says its details in words, and
    /// the details are there for the window to lay out.
    public var detailsInSentence: Bool { kind == .change }

    /// The reason handed to macOS, which puts "Relocker Service is trying to" in front and a full stop
    /// after. The order is a rule: the action, then the details, then the code, then who asked,
    /// and only then anything long or anything the asker chose. A long list or a chosen name must
    /// never push the code out of view.
    public var reason: String {
        var parts: [String] = []
        var first = action
        var overflowDetails: [String] = []
        if detailsInSentence, !details.isEmpty {
            let formatted = details.map { "\($0.label): \($0.value)" }.joined(separator: "; ")
            if formatted.count <= 140 {
                first += " (" + formatted + ")"
            } else {
                overflowDetails.append(formatted)
            }
        }
        parts.append(first)
        if let code { parts.append("Code \(Self.grouped(code))") }
        if let asked { parts.append(asked) }
        if !overflowDetails.isEmpty { parts.append(overflowDetails.joined(separator: ". ")) }
        if !notes.isEmpty { parts.append("Check first: " + notes.joined(separator: " ")) }
        if let trailing { parts.append(trailing) }
        return Self.oneLine(parts.map(Self.withoutFullStop).filter { !$0.isEmpty }.joined(separator: ". "))
    }

    /// "434 771" from "434771". Anything that isn't six digits comes back unchanged.
    public static func grouped(_ code: String) -> String {
        let digits = Array(code.utf8)
        guard digits.count == 6, digits.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else { return code }
        return String(code.prefix(3)) + " " + String(code.suffix(3))
    }

    /// No part ends with its own full stop: the parts are joined with one, and macOS adds the last.
    static func withoutFullStop(_ text: String) -> String {
        var text = Substring(text)
        while let last = text.last, last == "." || last.isWhitespace { text = text.dropLast() }
        return String(text)
    }

    /// Whether macOS would draw a line break is unknown, so there are none: anything that breaks
    /// a line, or is a control/format/invisible character (such as BiDi overrides), is removed or
    /// replaced with a space.
    static func oneLine(_ text: String) -> String {
        var out = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            if scalar.properties.isDefaultIgnorableCodePoint { continue }
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator:
                out.append(" ")
            case .format:
                continue
            default:
                out.append(scalar)
            }
        }
        return String(out)
    }
}

// MARK: The six prompts

extension PromptRequest {
    /// `relocker unlock`: opens the service's key.
    public static func unlock(code: String, caller: Caller) -> PromptRequest {
        PromptRequest(kind: .unlock, title: "Unlock Relocker", action: "unlock itself", code: code, asked: caller.asked, fromAgent: caller.agent != nil)
    }

    /// `relocker link`: raised by the command itself, which has no caller to name.
    public static func link(host: String, code: String) -> PromptRequest {
        PromptRequest(kind: .link, title: "Link to your vault", action: "link itself to your vault at \(host)", code: code)
    }

    /// A change to keys, servers, the GitHub App or the iPhone. `summary` and `fields` are what the
    /// approval key signs, shown as they are.
    public static func change(title: String, summary: String, fields: [(String, String)], code: String, caller: Caller) -> PromptRequest {
        PromptRequest(
            kind: .change, title: title, action: summary, details: fields.map { Detail($0.0, $0.1) }, code: code, asked: caller.asked,
            fromAgent: caller.agent != nil)
    }

    /// A lease started at the Mac. `length` and `until` are already in words. Servers are given
    /// as `account@name`.
    public static func lease(length: String, until: String, repositories: [String], servers: [String], notes: [String], code: String, caller: Caller) -> PromptRequest {
        var covers: [String] = []
        var trailingParts: [String] = []
        if !repositories.isEmpty {
            let joined = repositories.joined(separator: ", ")
            if repositories.count <= 3 && joined.count <= 120 {
                covers.append(joined)
            } else {
                covers.append("\(repositories.count) repositories")
                trailingParts.append("Repositories: \(joined)")
            }
        }
        if !servers.isEmpty {
            let joined = servers.joined(separator: ", ")
            if servers.count <= 3 && joined.count <= 120 {
                covers.append("servers " + joined)
            } else {
                covers.append("\(servers.count) servers")
                trailingParts.append("Servers: \(joined)")
            }
        }
        var details = [Detail("Length", length), Detail("Until", until)]
        if !repositories.isEmpty { details.append(Detail("Repositories", repositories.joined(separator: ", "))) }
        if !servers.isEmpty { details.append(Detail("Servers", servers.joined(separator: ", "))) }
        // Approving means agents go on working after you walk away: the prompt says so.
        trailingParts.append("Agents keep working while the screen is locked")
        return PromptRequest(
            kind: .lease, title: "Start a lease", action: "start an agent lease for \(length), until \(until), for \(covers.joined(separator: " and "))",
            details: details, code: code, asked: caller.asked, fromAgent: caller.agent != nil, notes: notes,
            trailing: trailingParts.isEmpty ? nil : trailingParts.joined(separator: ". "))
    }

    /// Enrolling the iPhone that may approve leases. Its name, which the asker chose, comes last.
    public static func phone(fingerprint: String, name: String, code: String, caller: Caller) -> PromptRequest {
        PromptRequest(
            kind: .phone, title: "Let an iPhone approve leases", action: "let an iPhone approve agent leases. Its key's fingerprint is \(fingerprint)",
            details: [Detail("Fingerprint", fingerprint)], code: code, asked: caller.asked, fromAgent: caller.agent != nil,
            trailing: "The iPhone will be called \(name)")
    }

    /// A personal key about to be used. Its own access control raises the prompt, and no terminal
    /// announces a code for it.
    public static func keyUse(_ grant: SignGrant, caller: Caller) -> PromptRequest {
        var details = [Detail("Key", grant.key.name)]
        if case let .login(user, fingerprint, name, _) = grant.action {
            if let name {
                details.append(Detail("Server", name))
            } else if let fingerprint {
                details.append(Detail("Server's host key", fingerprint))
            }
            details.append(Detail("User", user))
        }
        return PromptRequest(
            kind: .keyUse, title: "Use your personal key", action: grant.summary, details: details, asked: caller.asked, fromAgent: caller.agent != nil)
    }
}

// MARK: Relocker's window beside the prompt

/// Shows the owner what a prompt is about, next to the macOS password box.
public protocol PromptCompanion {
    /// Starts showing `request`, and returns what to call when the prompt has ended.
    /// It never throws and never waits: a window that can't be shown changes nothing.
    func show(_ request: PromptRequest, seconds: Int) -> () -> Void
}

/// Shows nothing. Tests, and everything but the real service, use this.
public struct NoCompanion: PromptCompanion {
    public init() {}

    public func show(_ request: PromptRequest, seconds: Int) -> () -> Void { {} }
}

/// The one line the service writes to the window's program.
public struct PromptWindowMessage: Equatable, Codable {
    public var request: PromptRequest
    /// How long the prompt may stay up. The window's program leaves by itself a little after.
    public var seconds: Int

    public init(request: PromptRequest, seconds: Int) {
        self.request = request
        self.seconds = seconds
    }
}
