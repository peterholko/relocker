import Foundation

/// JSON with object key order preserved, written exactly as JavaScript's
/// `JSON.stringify` writes it. Item plaintext is JSON, so matching the
/// TypeScript client byte for byte lets the Swift core reproduce the shared
/// item vectors, and keeps fields it doesn't know about when it rewrites one.
/// Numbers are spelled as Number::toString spells them, and object keys are the
/// same only when their code points are. One limit is left: a Swift string can't
/// hold half of a surrogate pair, so an item with one doesn't parse here. The
/// Apple apps only create items (passkeys); they never rewrite one made elsewhere.
public indirect enum JSONValue: Equatable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([(String, JSONValue)])

    public static func == (left: JSONValue, right: JSONValue) -> Bool {
        switch (left, right) {
        case (.null, .null): return true
        case let (.bool(a), .bool(b)): return a == b
        case let (.number(a), .number(b)): return a == b
        case let (.string(a), .string(b)): return same(a, b)
        case let (.array(a), .array(b)): return a == b
        case let (.object(a), .object(b)):
            return a.count == b.count && zip(a, b).allSatisfy { same($0.0, $1.0) && $0.1 == $1.1 }
        default: return false
        }
    }

    /// Whether two strings are the same to JavaScript: the same code points. Swift's `==` also
    /// matches canonically equivalent spellings ("\u{E9}" and "e\u{301}"), which JavaScript keeps
    /// apart, so keys and values are compared this way.
    static func same(_ left: String, _ right: String) -> Bool {
        left.unicodeScalars.elementsEqual(right.unicodeScalars)
    }

    // MARK: Access

    public subscript(key: String) -> JSONValue? {
        guard case let .object(entries) = self else { return nil }
        return entries.first { JSONValue.same($0.0, key) }?.1
    }

    public var stringValue: String? {
        if case let .string(value) = self { return value }
        return nil
    }

    public var boolValue: Bool? {
        if case let .bool(value) = self { return value }
        return nil
    }

    public var numberValue: Double? {
        if case let .number(value) = self { return value }
        return nil
    }

    /// An integer a JavaScript number holds exactly.
    public var intValue: Int? {
        guard case let .number(value) = self, value.rounded() == value, abs(value) <= 9_007_199_254_740_991 else {
            return nil
        }
        return Int(value)
    }

    public var arrayValue: [JSONValue]? {
        if case let .array(value) = self { return value }
        return nil
    }

    public var objectEntries: [(String, JSONValue)]? {
        if case let .object(value) = self { return value }
        return nil
    }

    /// Sets a key, keeping its position if it exists (as assigning to a JS object does).
    public func setting(_ key: String, _ value: JSONValue?) -> JSONValue {
        guard case var .object(entries) = self else { return self }
        if let index = entries.firstIndex(where: { JSONValue.same($0.0, key) }) {
            if let value {
                entries[index].1 = value
            } else {
                entries.remove(at: index)
            }
        } else if let value {
            entries.append((key, value))
        }
        return .object(entries)
    }

    // MARK: Writing

    /// `JSON.stringify(value)`: no whitespace, keys in order, the same string escapes.
    public func stringified() -> String {
        var output = ""
        write(into: &output)
        return output
    }

    private func write(into output: inout String) {
        switch self {
        case .null:
            output += "null"
        case let .bool(value):
            output += value ? "true" : "false"
        case let .number(value):
            output += JSONValue.format(value)
        case let .string(value):
            JSONValue.quote(value, into: &output)
        case let .array(values):
            output += "["
            for (index, value) in values.enumerated() {
                if index > 0 { output += "," }
                value.write(into: &output)
            }
            output += "]"
        case let .object(entries):
            output += "{"
            for (index, entry) in entries.enumerated() {
                if index > 0 { output += "," }
                JSONValue.quote(entry.0, into: &output)
                output += ":"
                entry.1.write(into: &output)
            }
            output += "}"
        }
    }

    /// Number::toString (ECMA-262), as JSON.stringify writes numbers. Swift's `description` already
    /// gives the shortest digits that read back as the same double, as JavaScript does; only the
    /// layout differs (`1e-07` against `1e-7`, `-0` against `0`, and where the exponent starts).
    static func format(_ value: Double) -> String {
        guard value.isFinite else { return "null" }
        if value == 0 { return "0" }
        // value = 0.d1d2…dk × 10^n
        let spelled = abs(value).description
        let parts = spelled.split(separator: "e", maxSplits: 1)
        let mantissa = parts[0]
        let exponent = parts.count > 1 ? Int(parts[1]) ?? 0 : 0
        let point = mantissa.firstIndex(of: ".").map { mantissa.distance(from: mantissa.startIndex, to: $0) } ?? mantissa.count
        var digits = Array(mantissa.filter { $0 != "." })
        var n = point + exponent
        while digits.first == "0" {
            digits.removeFirst()
            n -= 1
        }
        while digits.last == "0" {
            digits.removeLast()
        }
        let k = digits.count
        let text: String
        if k <= n, n <= 21 {
            text = String(digits) + String(repeating: "0", count: n - k)
        } else if n > 0, n <= 21 {
            text = String(digits[..<n]) + "." + String(digits[n...])
        } else if n > -6, n <= 0 {
            text = "0." + String(repeating: "0", count: -n) + String(digits)
        } else {
            let e = n - 1
            let sign = e < 0 ? "-" : "+"
            let lead = k == 1 ? String(digits) : String(digits[0]) + "." + String(digits[1...])
            text = lead + "e" + sign + String(abs(e))
        }
        return value < 0 ? "-" + text : text
    }

    /// QuoteJSONString (ECMA-262): escapes `"`, `\`, and control characters only.
    private static func quote(_ text: String, into output: inout String) {
        output += "\""
        for unit in text.unicodeScalars {
            switch unit {
            case "\"": output += "\\\""
            case "\\": output += "\\\\"
            case "\u{08}": output += "\\b"
            case "\u{0C}": output += "\\f"
            case "\n": output += "\\n"
            case "\r": output += "\\r"
            case "\t": output += "\\t"
            default:
                if unit.value < 0x20 {
                    output += String(format: "\\u%04x", unit.value)
                } else {
                    output.unicodeScalars.append(unit)
                }
            }
        }
        output += "\""
    }

    // MARK: Parsing

    /// Parses like `JSON.parse`: RFC 8259, a repeated key keeps its first position and last value.
    public static func parse(_ text: String) throws -> JSONValue {
        var parser = Parser(scalars: Array(text.unicodeScalars))
        parser.skipWhitespace()
        let value = try parser.value(depth: 0)
        parser.skipWhitespace()
        guard parser.atEnd else {
            throw RelockerError.invalidFormat("Unexpected text after the JSON value.")
        }
        return value
    }

    public static func parse(_ bytes: Bytes) throws -> JSONValue {
        try parse(Encoding.fromUTF8(bytes))
    }

    private struct Parser {
        let scalars: [Unicode.Scalar]
        var index = 0

        var atEnd: Bool { index >= scalars.count }

        func fail(_ message: String = "Invalid JSON.") -> RelockerError {
            .invalidFormat(message)
        }

        mutating func skipWhitespace() {
            while index < scalars.count, [" ", "\t", "\n", "\r"].contains(scalars[index]) {
                index += 1
            }
        }

        mutating func expect(_ literal: String) throws {
            for scalar in literal.unicodeScalars {
                guard index < scalars.count, scalars[index] == scalar else { throw fail() }
                index += 1
            }
        }

        mutating func value(depth: Int) throws -> JSONValue {
            guard depth < 64 else { throw fail("The JSON is nested too deeply.") }
            guard index < scalars.count else { throw fail() }
            switch scalars[index] {
            case "{": return try object(depth: depth)
            case "[": return try array(depth: depth)
            case "\"": return .string(try string())
            case "t": try expect("true"); return .bool(true)
            case "f": try expect("false"); return .bool(false)
            case "n": try expect("null"); return .null
            default: return .number(try number())
            }
        }

        mutating func object(depth: Int) throws -> JSONValue {
            index += 1
            var entries: [(String, JSONValue)] = []
            skipWhitespace()
            if index < scalars.count, scalars[index] == "}" {
                index += 1
                return .object(entries)
            }
            while true {
                skipWhitespace()
                guard index < scalars.count, scalars[index] == "\"" else { throw fail() }
                let key = try string()
                skipWhitespace()
                try expect(":")
                skipWhitespace()
                let value = try value(depth: depth + 1)
                if let existing = entries.firstIndex(where: { JSONValue.same($0.0, key) }) {
                    entries[existing].1 = value
                } else {
                    entries.append((key, value))
                }
                skipWhitespace()
                guard index < scalars.count else { throw fail() }
                if scalars[index] == "," {
                    index += 1
                } else if scalars[index] == "}" {
                    index += 1
                    return .object(entries)
                } else {
                    throw fail()
                }
            }
        }

        mutating func array(depth: Int) throws -> JSONValue {
            index += 1
            var values: [JSONValue] = []
            skipWhitespace()
            if index < scalars.count, scalars[index] == "]" {
                index += 1
                return .array(values)
            }
            while true {
                skipWhitespace()
                values.append(try value(depth: depth + 1))
                skipWhitespace()
                guard index < scalars.count else { throw fail() }
                if scalars[index] == "," {
                    index += 1
                } else if scalars[index] == "]" {
                    index += 1
                    return .array(values)
                } else {
                    throw fail()
                }
            }
        }

        mutating func hex4() throws -> UInt32 {
            guard index + 4 <= scalars.count else { throw fail() }
            var value: UInt32 = 0
            for _ in 0..<4 {
                guard let digit = Int(String(scalars[index]), radix: 16) else { throw fail() }
                value = value * 16 + UInt32(digit)
                index += 1
            }
            return value
        }

        mutating func string() throws -> String {
            index += 1
            var result = String.UnicodeScalarView()
            while true {
                guard index < scalars.count else { throw fail("Unterminated string.") }
                let scalar = scalars[index]
                index += 1
                if scalar == "\"" {
                    return String(result)
                }
                if scalar.value < 0x20 {
                    throw fail("Control character in a string.")
                }
                guard scalar == "\\" else {
                    result.append(scalar)
                    continue
                }
                guard index < scalars.count else { throw fail() }
                let escape = scalars[index]
                index += 1
                switch escape {
                case "\"": result.append("\"")
                case "\\": result.append("\\")
                case "/": result.append("/")
                case "b": result.append("\u{08}")
                case "f": result.append("\u{0C}")
                case "n": result.append("\n")
                case "r": result.append("\r")
                case "t": result.append("\t")
                case "u":
                    let first = try hex4()
                    if (0xD800...0xDBFF).contains(first) {
                        // A surrogate pair; a lone surrogate can't be a Swift String.
                        guard index + 6 <= scalars.count, scalars[index] == "\\", scalars[index + 1] == "u" else {
                            throw fail("Unpaired surrogate.")
                        }
                        index += 2
                        let second = try hex4()
                        guard (0xDC00...0xDFFF).contains(second),
                              let combined = Unicode.Scalar(0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)) else {
                            throw fail("Unpaired surrogate.")
                        }
                        result.append(combined)
                    } else {
                        guard let decoded = Unicode.Scalar(first) else { throw fail("Unpaired surrogate.") }
                        result.append(decoded)
                    }
                default:
                    throw fail("Invalid escape.")
                }
            }
        }

        mutating func number() throws -> Double {
            let start = index
            if index < scalars.count, scalars[index] == "-" { index += 1 }
            guard index < scalars.count, scalars[index].properties.numericType != nil, scalars[index].isASCII else {
                throw fail()
            }
            if scalars[index] == "0" {
                index += 1
            } else {
                while index < scalars.count, ("0"..."9").contains(scalars[index]) { index += 1 }
            }
            if index < scalars.count, scalars[index] == "." {
                index += 1
                let digits = index
                while index < scalars.count, ("0"..."9").contains(scalars[index]) { index += 1 }
                guard index > digits else { throw fail() }
            }
            if index < scalars.count, scalars[index] == "e" || scalars[index] == "E" {
                index += 1
                if index < scalars.count, scalars[index] == "+" || scalars[index] == "-" { index += 1 }
                let digits = index
                while index < scalars.count, ("0"..."9").contains(scalars[index]) { index += 1 }
                guard index > digits else { throw fail() }
            }
            let text = String(String.UnicodeScalarView(scalars[start..<index]))
            guard let value = Double(text) else { throw fail() }
            return value
        }
    }
}

extension JSONValue: ExpressibleByStringLiteral, ExpressibleByBooleanLiteral, ExpressibleByIntegerLiteral {
    public init(stringLiteral value: String) { self = .string(value) }
    public init(booleanLiteral value: Bool) { self = .bool(value) }
    public init(integerLiteral value: Int) { self = .number(Double(value)) }
}
