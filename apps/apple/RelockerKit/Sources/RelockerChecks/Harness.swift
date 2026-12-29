import Foundation
import RelockerCore

/// A small assertion harness. The checks are plain functions, which
/// `swift run relocker-checks` runs with only the Command Line Tools. There's no
/// XCTest target: Package.swift says why.
public struct CheckFailure: Error, CustomStringConvertible {
    public let description: String
}

public final class CheckRun {
    public private(set) var passed: [String] = []
    public private(set) var failed: [(String, String)] = []
    /// Checks this system can't run, with why. They are named in the report, so that fewer
    /// checks passing never looks like all of them passing.
    public private(set) var leftOut: [String] = []

    public init() {}

    public func leaveOut(_ what: String) {
        leftOut.append(what)
    }

    public func check(_ name: String, _ body: () throws -> Void) {
        do {
            try body()
            passed.append(name)
        } catch {
            failed.append((name, "\(error)"))
        }
    }

    public func check(_ name: String, _ body: () async throws -> Void) async {
        do {
            try await body()
            passed.append(name)
        } catch {
            failed.append((name, "\(error)"))
        }
    }

    public var report: String {
        var lines = failed.map { "FAIL \($0.0): \($0.1)" }
        lines += leftOut.map { "LEFT OUT \($0)" }
        lines.append("\(passed.count) passed, \(failed.count) failed")
        return lines.joined(separator: "\n")
    }
}

public func expect(_ condition: Bool, _ message: @autoclosure () -> String, file: StaticString = #fileID, line: UInt = #line) throws {
    if !condition {
        throw CheckFailure(description: "\(message()) (\(file):\(line))")
    }
}

public func expectEqual<T: Equatable>(_ actual: T, _ expected: T, _ label: String = "", file: StaticString = #fileID, line: UInt = #line) throws {
    if actual != expected {
        throw CheckFailure(description: "\(label.isEmpty ? "" : label + ": ")expected \(expected), got \(actual) (\(file):\(line))")
    }
}

public func expectThrows(_ label: String, file: StaticString = #fileID, line: UInt = #line, _ body: () throws -> Void) throws {
    do {
        try body()
    } catch {
        return
    }
    throw CheckFailure(description: "\(label): expected an error (\(file):\(line))")
}

public func expectThrows(_ label: String, file: StaticString = #fileID, line: UInt = #line, _ body: () async throws -> Void) async throws {
    do {
        try await body()
    } catch {
        return
    }
    throw CheckFailure(description: "\(label): expected an error (\(file):\(line))")
}

public enum Checks {
    /// Every check. `vectorsPath` defaults to the repository's shared vectors.
    public static func runAll(vectorsPath: String? = nil) async -> CheckRun {
        let run = CheckRun()
        VectorChecks.run(run, path: vectorsPath ?? defaultVectorsPath)
        UnitChecks.run(run)
        await SyncChecks.run(run)
        PasskeyChecks.run(run)
        LogoChecks.run(run)
        SourceChecks.run(run)
        CacheChecks.run(run)
        AuthenticatorChecks.run(run)
        LeaseChecks.run(run)
        // These sign with an approval key, which systems before iOS 26 and macOS 26 can't.
        if #available(iOS 26.0, macOS 26.0, *) {
            await LeaseApprovalChecks.run(run)
            await LeaseRelayChecks.run(run)
            await LeaseArrivalChecks.run(run)
        } else {
            run.leaveOut("the lease approval flow and its relay: their keys are ML-DSA-87 and ML-KEM-1024, which need iOS 26 or macOS 26")
        }
        await ReviewChecks.run(run)
        await DeviceChecks.run(run)
        await WipeChecks.run(run)
        await SavePasswordChecks.run(run)
        await AppChecks.run(run)
        return run
    }

    public static var defaultVectorsPath: String {
        if let override = ProcessInfo.processInfo.environment["RELOCKER_VECTORS"] {
            return override
        }
        // Sources/RelockerChecks/Harness.swift -> repository root.
        var url = URL(fileURLWithPath: "\(#filePath)")
        for _ in 0..<6 { url.deleteLastPathComponent() }
        return url.appendingPathComponent("packages/crypto/test-vectors/relocker-v1.json").path
    }
}
