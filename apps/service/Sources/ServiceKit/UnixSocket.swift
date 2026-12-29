import Darwin
import Foundation

public struct SocketError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) {
        self.description = description
    }

    static func system(_ what: String) -> SocketError {
        SocketError("\(what): \(String(cString: strerror(errno)))")
    }
}

private func address(for path: String) throws -> sockaddr_un {
    var address = sockaddr_un()
    let bytes = Array(path.utf8)
    // sun_path holds 104 bytes, one of them the terminating zero.
    guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
        throw SocketError("The socket path is too long (\(bytes.count) bytes).")
    }
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    return address
}

private func withSockaddr<T>(_ address: inout sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
}

private func newSocket() throws -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw SocketError.system("socket") }
    var on: Int32 = 1
    // A peer that goes away mid-answer must not kill the service with SIGPIPE.
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    return fd
}

/// A listening Unix socket that only this user can connect to.
public final class UnixListener {
    public let path: String
    private let fd: Int32

    public init(path: String) throws {
        self.path = path
        var address = try address(for: path)
        // Remove a socket left by an earlier run, and nothing else: a file or folder there is a
        // mistake to report, not something to delete.
        var existing = stat()
        if lstat(path, &existing) == 0 {
            guard existing.st_mode & S_IFMT == S_IFSOCK else { throw SocketError("\(path) exists and isn't a socket.") }
            unlink(path)
        }
        fd = try newSocket()
        // The socket is created with the right mode, never widened and then narrowed.
        let previous = umask(0o177)
        let bound = withSockaddr(&address) { bind(fd, $0, $1) }
        umask(previous)
        guard bound == 0 else {
            Darwin.close(fd)
            throw SocketError.system("bind \(path)")
        }
        guard listen(fd, 16) == 0 else {
            Darwin.close(fd)
            throw SocketError.system("listen")
        }
    }

    public func accept() throws -> UnixConnection {
        while true {
            let client = Darwin.accept(fd, nil, nil)
            if client >= 0 {
                var on: Int32 = 1
                setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
                return UnixConnection(fd: client)
            }
            if errno != EINTR { throw SocketError.system("accept") }
        }
    }

    public func close() {
        Darwin.close(fd)
        unlink(path)
    }
}

public final class UnixConnection {
    public let fd: Int32

    init(fd: Int32) {
        self.fd = fd
    }

    public static func connect(path: String) throws -> UnixConnection {
        var address = try address(for: path)
        let fd = try newSocket()
        guard withSockaddr(&address, { Darwin.connect(fd, $0, $1) }) == 0 else {
            Darwin.close(fd)
            throw SocketError.system("connect \(path)")
        }
        return UnixConnection(fd: fd)
    }

    /// Bounds how long a peer may stall on read or write, so idle connections can't starve sockets.
    public func setTimeout(readSeconds: Int, writeSeconds: Int) {
        var rcv = timeval(tv_sec: readSeconds, tv_usec: 0)
        var snd = timeval(tv_sec: writeSeconds, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, socklen_t(MemoryLayout<timeval>.size))
    }

    /// Reads exactly `count` bytes. Returns nil if the peer closed before the first byte.
    public func read(exactly count: Int) throws -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: count)
        var filled = 0
        while filled < count {
            let got = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + filled, count - filled) }
            if got > 0 {
                filled += got
            } else if got == 0 {
                if filled == 0 { return nil }
                throw SocketError("The peer closed in the middle of a message.")
            } else if errno != EINTR {
                throw SocketError.system("read")
            }
        }
        return buffer
    }

    public func write(_ bytes: [UInt8]) throws {
        var sent = 0
        while sent < bytes.count {
            let wrote = bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + sent, bytes.count - sent) }
            if wrote > 0 {
                sent += wrote
            } else if errno != EINTR {
                throw SocketError.system("write")
            }
        }
    }

    /// One SSH agent message: a four-byte length, then that many bytes. Nil when the peer has closed.
    public func readFrame() throws -> [UInt8]? {
        guard let header = try read(exactly: 4) else { return nil }
        let length = header.reduce(0) { ($0 << 8) | Int($1) }
        guard length >= 1, length <= SSHAgentMessage.maximumLength else { throw SocketError("A message of \(length) bytes is refused.") }
        guard let payload = try read(exactly: length) else { throw SocketError("The peer closed in the middle of a message.") }
        return payload
    }

    public func writeFrame(_ payload: [UInt8]) throws {
        var writer = SSHWriter()
        writer.string(payload)
        try write(writer.bytes)
    }

    public func close() {
        Darwin.close(fd)
    }
}
