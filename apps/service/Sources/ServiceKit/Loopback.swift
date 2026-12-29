import Darwin
import Foundation

/// A listener on this Mac alone (127.0.0.1), for the one moment when the browser comes back from
/// approving a link. It speaks just enough HTTP to read the first line of a request and answer
/// with a short page.
public final class LoopbackListener {
    public let port: Int
    private let fd: Int32

    public init() throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketError.system("socket") }
        self.fd = fd
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        // Port 0: the system picks a free one. Loopback only, so nothing off this Mac can reach it.
        address.sin_port = 0
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0, listen(fd, 8) == 0 else {
            let error = SocketError.system("The listener for the browser couldn't be made")
            Darwin.close(fd)
            throw error
        }
        var actual = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &actual) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        guard named == 0 else {
            Darwin.close(fd)
            throw SocketError.system("getsockname")
        }
        port = Int(UInt16(bigEndian: actual.sin_port))
        // Never wait in accept: a connection that is gone again by then mustn't hold the wait up.
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
    }

    deinit { Darwin.close(fd) }

    private static func page(_ words: String) -> [UInt8] {
        let body = "<!doctype html><meta charset=\"utf-8\"><title>Relocker</title><p style=\"font:16px system-ui;margin:3em\">\(words)</p>"
        return Array("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(body.utf8.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n\(body)".utf8)
    }

    /// The first line of what a connection sends, if it arrives within `until`. One connection
    /// gets a few seconds in all, however slowly it talks: a program sending a byte now and then
    /// can't keep the browser's turn from coming.
    private static func firstLine(of connection: Int32, until: Date) -> String? {
        var bytes: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 2_048)
        // A request line longer than this isn't one the server made.
        while bytes.count < 8_192, !bytes.contains(0x0a) {
            let left = until.timeIntervalSinceNow
            guard left > 0 else { return nil }
            var waiting = pollfd(fd: connection, events: Int16(POLLIN), revents: 0)
            guard poll(&waiting, 1, Int32(left * 1_000) + 1) > 0 else { return nil }
            let count = read(connection, &buffer, buffer.count)
            guard count > 0 else { break }
            bytes += buffer[0..<count]
        }
        guard let end = bytes.firstIndex(of: 0x0a) else { return nil }
        return String(decoding: bytes[..<end], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Waits for the browser. Each request's first line goes to `read`: a code it returns ends
    /// the wait, nil means the request wasn't the one (it gets "not found" and the wait goes
    /// on), and an error it throws ends the wait with that error, after the browser is told.
    public func waitForCode(timeout: TimeInterval, _ read: (String) throws -> String?) throws -> String {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { throw VaultError("Nothing came back from the browser in time. Start the link again.") }
            var waiting = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&waiting, 1, Int32(min(left, 1) * 1_000)) > 0 else { continue }
            let connection = accept(fd, nil, nil)
            guard connection >= 0 else { continue }
            defer { Darwin.close(connection) }
            var on: Int32 = 1
            setsockopt(connection, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            // The listener doesn't wait, but a connection's own reads and writes do.
            _ = fcntl(connection, F_SETFL, fcntl(connection, F_GETFL) & ~O_NONBLOCK)
            // A program that connects and says nothing, or little, mustn't hold the wait up.
            guard let line = Self.firstLine(of: connection, until: min(deadline, Date().addingTimeInterval(3))) else { continue }
            func answer(_ bytes: [UInt8]) { _ = bytes.withUnsafeBytes { write(connection, $0.baseAddress, $0.count) } }
            do {
                if let code = try read(line) {
                    answer(Self.page("This Mac has the link. Go back to your terminal to finish: close this tab."))
                    return code
                }
                answer(Array("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
            } catch {
                answer(Self.page("Linking was refused. Nothing was linked."))
                throw error
            }
        }
    }
}
