import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// A snapshot of public_suffix_list.dat, including its PRIVATE section. A `domain` rule must not
/// cover sites that other people can register. The matching code follows the PSL's exact,
/// wildcard and exception rules; the same snapshot is used by the web app and Chrome extension.
public enum PublicSuffixes {
    private struct Rules {
        var exact: Set<String> = []
        var wildcardBases: Set<String> = []
        var exceptions: Set<String> = []
        var knownShared: Set<String> = []
        /// Parents of delegated suffixes are unsafe too: `amazonaws.com`, for example, covers
        /// tenant sites under deeper private PSL entries even though it is not itself a suffix.
        var delegatedAncestors: Set<String> = []
    }

    private static let rules: Rules? = {
        guard let url = Bundle.module.url(forResource: "public_suffix_list", withExtension: "dat"),
              let contents = try? String(contentsOf: url, encoding: .utf8),
              let supplementURL = Bundle.module.url(forResource: "known_shared_suffixes", withExtension: "txt"),
              let supplement = try? String(contentsOf: supplementURL, encoding: .utf8) else { return nil }
        var result = Rules()
        for rawLine in supplement.split(whereSeparator: \.isNewline) {
            let text = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if text.isEmpty || text.hasPrefix("#") { continue }
            guard let host = canonicalHost(text) else { return nil }
            result.knownShared.insert(host)
        }
        for rawLine in contents.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("//") { continue }
            // Per the PSL format spec, rules end at the first whitespace character.
            guard let token = trimmed.split(whereSeparator: \.isWhitespace).first else { continue }
            let line = String(token)
            if line.hasPrefix("!.") { return nil }
            let isException = line.hasPrefix("!")
            let isWildcard = line.hasPrefix("*.")
            let name = isException ? String(line.dropFirst()) : isWildcard ? String(line.dropFirst(2)) : line
            guard let host = canonicalHost(name) else { return nil }
            if isException { result.exceptions.insert(host) }
            else if isWildcard { result.wildcardBases.insert(host) }
            else { result.exact.insert(host) }
            var labels = host.split(separator: ".")
            while labels.count > 1 {
                labels.removeFirst()
                result.delegatedAncestors.insert(labels.joined(separator: "."))
            }
        }
        guard !result.exact.isEmpty else { return nil }
        return result
    }()

    /// Parses a bracketed IPv6 literal (`[::1]`) via `inet_pton`/`inet_ntop` and returns canonical bracketed lowercase.
    private static func canonicalIPv6(_ bracketed: String) -> String? {
        guard bracketed.hasPrefix("["), bracketed.hasSuffix("]") else { return nil }
        let inner = String(bracketed.dropFirst().dropLast())
        guard !inner.isEmpty, inner.unicodeScalars.allSatisfy(\.isASCII) else { return nil }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, inner, &addr) == 1 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
        return "[\(String(cString: buffer).lowercased())]"
    }

    /// WHATWG URL §3.5.3 "ends in a number" check: true when the final label is all decimal digits
    /// or `0x` followed by hex digits (matching `new URL()` in TypeScript).
    private static func endsInNumber(_ labels: [Substring]) -> Bool {
        guard let last = labels.last, !last.isEmpty else { return false }
        if last.utf8.allSatisfy({ (48...57).contains($0) }) { return true }
        if last.hasPrefix("0x") {
            return last.dropFirst(2).utf8.allSatisfy {
                (48...57).contains($0) || (97...102).contains($0)
            }
        }
        return false
    }

    private static func parseIPv4Part(_ part: Substring) -> UInt64? {
        guard !part.isEmpty else { return nil }
        var slice = part
        var radix: UInt64 = 10
        if slice.hasPrefix("0x") {
            slice = slice.dropFirst(2)
            radix = 16
            if slice.isEmpty { return 0 }
        } else if slice.count >= 2, slice.first == "0" {
            slice = slice.dropFirst()
            radix = 8
        }
        var value: UInt64 = 0
        for byte in slice.utf8 {
            let digit: UInt64
            if (48...57).contains(byte) {
                digit = UInt64(byte - 48)
            } else if (97...102).contains(byte) {
                digit = UInt64(byte - 87)
            } else {
                return nil
            }
            guard digit < radix else { return nil }
            let (mul, overflow1) = value.multipliedReportingOverflow(by: radix)
            let (sum, overflow2) = mul.addingReportingOverflow(digit)
            guard !overflow1, !overflow2, sum <= UInt64(UInt32.max) else { return nil }
            value = sum
        }
        return value
    }

    /// WHATWG URL IPv4 parser: accepts 1–4 decimal/octal/hex parts and returns canonical dotted quad.
    private static func canonicalIPv4(_ labels: [Substring]) -> String? {
        guard !labels.isEmpty, labels.count <= 4 else { return nil }
        var numbers: [UInt64] = []
        numbers.reserveCapacity(labels.count)
        for part in labels {
            guard let value = parseIPv4Part(part) else { return nil }
            numbers.append(value)
        }
        for value in numbers.dropLast() {
            guard value <= 255 else { return nil }
        }
        let last = numbers[numbers.count - 1]
        let shift = 8 * (5 - numbers.count)
        let limit: UInt64 = shift >= 32 ? (UInt64(1) << 32) : (UInt64(1) << shift)
        guard last < limit else { return nil }
        var ipv4 = last
        for (index, value) in numbers.dropLast().enumerated() {
            ipv4 += value << (8 * (3 - index))
        }
        return "\((ipv4 >> 24) & 0xFF).\((ipv4 >> 16) & 0xFF).\((ipv4 >> 8) & 0xFF).\(ipv4 & 0xFF)"
    }

    private static func isDottedQuadIPv4(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        return labels.count == 4 && labels.allSatisfy { !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } }
    }

    /// URL.host applies IDNA and returns ASCII. Reject a port, credentials, empty labels and
    /// malformed hosts so a saved rule and a visited host have one spelling for comparison.
    public static func canonicalHost(_ text: String) -> String? {
        var value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        // Strip at most one trailing dot, matching packages/crypto/src/hosts.ts.
        if value.hasSuffix(".") { value.removeLast() }
        guard !value.isEmpty, !value.contains(where: \.isWhitespace),
              !value.contains("/"), !value.contains("\\"), !value.contains("?"),
              !value.contains("#"), !value.contains("%"), !value.contains("@") else {
            return nil
        }
        if value.hasPrefix("[") || value.hasSuffix("]") || value.contains(":") {
            return canonicalIPv6(value)
        }
        guard let url = URL(string: "https://\(value)/"), url.user == nil, url.password == nil,
              url.port == nil, let host = url.host?.lowercased(), !host.isEmpty else { return nil }
        guard host.utf8.count <= 253 else { return nil }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.allSatisfy({ label in
            !label.isEmpty && label.utf8.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.utf8.allSatisfy { byte in (48...57).contains(byte) || (97...122).contains(byte) || byte == 45 }
        }) else { return nil }
        if endsInNumber(labels) {
            return canonicalIPv4(labels)
        }
        return host
    }

    /// The prevailing PSL rule has the most labels. An exception beats a wildcard and removes
    /// its leftmost label. With no listed rule, the PSL's implicit `*` makes one label a suffix.
    public static func isPublicSuffix(_ text: String) -> Bool {
        guard let host = canonicalHost(text), let rules else { return true } // Fail closed.
        if host.hasPrefix("[") || isDottedQuadIPv4(host) { return false }
        let labels = host.split(separator: ".").map(String.init)
        var matchLength = 1
        var exceptionLength = 0
        for index in labels.indices {
            let suffix = labels[index...].joined(separator: ".")
            let length = labels.count - index
            if rules.exceptions.contains(suffix) {
                exceptionLength = max(exceptionLength, length)
            }
            if rules.exact.contains(suffix) { matchLength = max(matchLength, length) }
            if index > 0, rules.wildcardBases.contains(suffix) {
                matchLength = max(matchLength, length + 1)
            }
        }
        let suffixLength = exceptionLength > 0 ? exceptionLength - 1 : matchLength
        return labels.count == suffixLength
    }

    /// An exact rule can still be used on any valid host. A domain rule is suppressed if it
    /// names a public suffix, a wildcard base, an ancestor of delegated suffixes, or an IP address.
    public static func isSafeDomainRule(_ text: String) -> Bool {
        guard let host = canonicalHost(text), let rules, host.contains("."),
              !host.hasPrefix("["), !isDottedQuadIPv4(host) else { return false }
        return !isPublicSuffix(host) && !rules.wildcardBases.contains(host)
            && !rules.delegatedAncestors.contains(host)
            && !rules.knownShared.contains(host)
    }
}
