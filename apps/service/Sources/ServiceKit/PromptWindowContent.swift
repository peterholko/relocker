import Foundation

/// What Relocker's window beside a prompt shows: a request with every string made safe to draw
/// and cut to fit. The window's program draws this and nothing else. It has no AppKit in it, so
/// the limits can be tested without a window.
///
/// Every string is treated as untrusted, though the service has checked them: a program's name,
/// a user name in a sign-in or a note from GitHub can hold anything.
public struct PromptWindowContent: Equatable {
    public struct Row: Equatable {
        public let label: String
        public let value: String
        /// Drawn in a monospaced face: a host key's or an iPhone key's fingerprint.
        public let isFingerprint: Bool
    }

    /// The most characters of any one string.
    public static let valueLimit = 200
    /// The most details, and the most notes. A cut list ends with "and N more".
    public static let rowLimit = 12
    public static let noteLimit = 6

    public let title: String
    /// The action, with its first letter in upper case.
    public let action: String
    public let rows: [Row]
    /// "and 3 more" when details were left out.
    public let moreRows: String?
    /// "434 771", or nil for a prompt that has no code.
    public let code: String?
    public let asked: String?
    public let fromAgent: Bool
    public let notes: [String]
    public let moreNotes: String?
    public let trailing: String?

    /// How many rows and notes were left out, so that a smaller window can leave out more.
    private let rowsLeftOut: Int
    private let notesLeftOut: Int

    public init(_ request: PromptRequest) {
        let rows = request.details.map { Row(label: Self.capitalised(Self.cut($0.label)), value: Self.cut($0.value), isFingerprint: Self.looksLikeFingerprint($0.value)) }
        let notes = request.notes.map(Self.cut)
        self.init(
            title: Self.cut(request.title), action: Self.capitalised(Self.cut(request.action)), rows: rows, code: request.code.map { PromptRequest.grouped(Self.cut($0)) },
            asked: request.asked.map(Self.cut), fromAgent: request.fromAgent, notes: notes, trailing: request.trailing.map(Self.cut),
            rowCap: Self.rowLimit, noteCap: Self.noteLimit, rowsLeftOut: 0, notesLeftOut: 0)
    }

    private init(
        title: String, action: String, rows: [Row], code: String?, asked: String?, fromAgent: Bool, notes: [String], trailing: String?,
        rowCap: Int, noteCap: Int, rowsLeftOut: Int, notesLeftOut: Int
    ) {
        self.title = title
        self.action = action
        self.rows = Array(rows.prefix(max(0, rowCap)))
        self.rowsLeftOut = rowsLeftOut + rows.count - self.rows.count
        moreRows = Self.more(self.rowsLeftOut)
        self.code = code
        self.asked = asked
        self.fromAgent = fromAgent
        self.notes = Array(notes.prefix(max(0, noteCap)))
        self.notesLeftOut = notesLeftOut + notes.count - self.notes.count
        moreNotes = Self.more(self.notesLeftOut)
        self.trailing = trailing
    }

    /// The same, with at most `rows` details and `notes` notes: for a window with little room.
    public func trimmed(rows: Int, notes: Int) -> PromptWindowContent {
        PromptWindowContent(
            title: title, action: action, rows: self.rows, code: code, asked: asked, fromAgent: fromAgent, notes: self.notes, trailing: trailing,
            rowCap: rows, noteCap: notes, rowsLeftOut: rowsLeftOut, notesLeftOut: notesLeftOut)
    }

    static func more(_ count: Int) -> String? {
        count > 0 ? "and \(count) more" : nil
    }

    /// One line of plain text, at most `valueLimit` characters. Anything that breaks a line or is
    /// a control character becomes a space. Invisible characters, such as those that reverse the
    /// direction of text, are dropped: what is drawn reads as it is stored.
    static func cut(_ text: String) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator: scalars.append(" ")
            case .format: continue
            default: if !scalar.properties.isDefaultIgnorableCodePoint { scalars.append(scalar) }
            }
        }
        let clean = String(scalars).trimmingCharacters(in: .whitespaces)
        guard clean.count > valueLimit else { return clean }
        return String(clean.prefix(valueLimit - 1)) + "\u{2026}"
    }

    /// "Unlock itself" from "unlock itself". A word such as "iPhone" keeps its small letter.
    static func capitalised(_ text: String) -> String {
        guard let first = text.first, first.isLowercase else { return text }
        if text.dropFirst().first?.isUppercase == true { return text }
        return first.uppercased() + text.dropFirst()
    }

    /// Where a long string may break between lines. Text is drawn with hyphenation, which puts a
    /// hyphen into a run too long for its line: a hyphen that isn't in a fingerprint or an address.
    /// So no run between places where a line can break anyway (a space, "-" or "/") is longer than
    /// `breakEvery`: a zero-width space goes in. It adds no character that is seen.
    public static let breakEvery = 24

    public static func breakable(_ text: String) -> String {
        var result = ""
        var run = 0
        for character in text {
            if run == breakEvery {
                result.append("\u{200B}")
                run = 0
            }
            result.append(character)
            run = character.isWhitespace || character == "-" || character == "/" ? 0 : run + 1
        }
        return result
    }

    /// A host key's fingerprint ("SHA256:…") or groups of hex ("0a1b-2c3d-…").
    public static func looksLikeFingerprint(_ value: String) -> Bool {
        if value.hasPrefix("SHA256:") || value.hasPrefix("SHA512:") { return true }
        let groups = value.split(separator: "-", omittingEmptySubsequences: false)
        return groups.count >= 2 && groups.allSatisfy { group in group.count >= 2 && group.allSatisfy(\.isHexDigit) }
    }
}
