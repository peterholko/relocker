import Darwin
import Foundation

/// `relocker sandbox-connect <host> <port>`: an `ssh` ProxyCommand.
///
/// Claude Code's sandbox gives commands no route to the network except its own proxy, which
/// plain `ssh` doesn't use. This opens the connection through that proxy (named in HTTPS_PROXY,
/// with the session's own credentials), so `ssh` reaches the servers the sandbox allows and no
/// others, and `ssh` itself never has to be let out of the sandbox. Outside a sandbox, with no
/// proxy set, it connects directly, so one `~/.ssh/config` works in both places.
enum SandboxConnect {
    static func fail(_ message: String) -> Int32 {
        FileHandle.standardError.write(Data("relocker sandbox-connect: \(message)\n".utf8))
        return 1
    }

    static func connect(host: String, port: String) -> Int32? {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var found: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, port, &hints, &found) == 0, let first = found else { return nil }
        defer { freeaddrinfo(found) }
        var next: UnsafeMutablePointer<addrinfo>? = first
        while let candidate = next {
            let fd = socket(candidate.pointee.ai_family, candidate.pointee.ai_socktype, candidate.pointee.ai_protocol)
            if fd >= 0 {
                if Darwin.connect(fd, candidate.pointee.ai_addr, candidate.pointee.ai_addrlen) == 0 { return fd }
                close(fd)
            }
            next = candidate.pointee.ai_next
        }
        return nil
    }

    static func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
        var sent = 0
        while sent < bytes.count {
            let wrote = bytes.withUnsafeBytes { write(fd, $0.baseAddress! + sent, bytes.count - sent) }
            if wrote > 0 { sent += wrote } else if errno != EINTR { return false }
        }
        return true
    }

    static func run(_ arguments: [String]) -> Int32 {
        guard arguments.count == 2, let portNumber = Int(arguments[1]), (1...65_535).contains(portNumber) else {
            return fail("use it as `ProxyCommand relocker sandbox-connect %h %p`")
        }
        let host = arguments[0]
        // The host goes into a request line, so only what a host name or address can hold is let through.
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:")
        guard !host.isEmpty, host.count <= 255, host.unicodeScalars.allSatisfy(allowed.contains) else { return fail("\(host.debugDescription) isn't a host name or address") }

        let environment = ProcessInfo.processInfo.environment
        let fd: Int32
        if let proxyText = environment["HTTPS_PROXY"] ?? environment["https_proxy"], !proxyText.isEmpty {
            guard let proxy = URLComponents(string: proxyText), let scheme = proxy.scheme?.lowercased(), scheme == "http",
                let proxyHost = proxy.host, let proxyPort = proxy.port else {
                return fail("HTTPS_PROXY must be an http:// proxy address")
            }
            guard let socket = connect(host: proxyHost, port: String(proxyPort)) else { return fail("the proxy at \(proxyHost):\(proxyPort) can't be reached") }
            let target = (host.contains(":") ? "[\(host)]" : host) + ":\(portNumber)"
            var request = "CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\n"
            if let user = proxy.user {
                request += "Proxy-Authorization: Basic " + Data("\(user):\(proxy.password ?? "")".utf8).base64EncodedString() + "\r\n"
            }
            guard writeAll(socket, Array((request + "\r\n").utf8)) else { return fail("the proxy closed the connection") }
            // Read the answer one byte at a time, with a 10-second timeout, so nothing meant for ssh is swallowed.
            var answer: [UInt8] = []
            var byte: UInt8 = 0
            let deadline = Date().addingTimeInterval(10)
            while !answer.suffix(4).elementsEqual([13, 10, 13, 10]) {
                let remaining = deadline.timeIntervalSinceNow
                guard remaining > 0 else { return fail("the proxy timed out") }
                var waiting = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
                let ready = poll(&waiting, 1, Int32(remaining * 1_000) + 1)
                if ready < 0 && errno == EINTR { continue }
                guard ready > 0, answer.count < 8_192 else { return fail("the proxy gave no answer") }
                let count = read(socket, &byte, 1)
                if count < 0 && errno == EINTR { continue }
                guard count == 1 else { return fail("the proxy gave no answer") }
                answer.append(byte)
            }
            let rawStatus = String(decoding: answer.prefix { $0 != 13 && $0 != 10 }, as: UTF8.self)
            let status = String(rawStatus.unicodeScalars.filter { $0.value >= 0x20 && $0.value <= 0x7e }.prefix(120))
            guard status.split(separator: " ").dropFirst().first == "200" else {
                return fail("the sandbox's proxy refused \(target) (\(status)). Is the server in sandbox.network.allowedDomains?")
            }
            fd = socket
        } else {
            guard let socket = connect(host: host, port: String(portNumber)) else { return fail("\(host):\(portNumber) can't be reached") }
            fd = socket
        }

        // Relay ssh's side (standard input and output) and the connection until either ends.
        var buffer = [UInt8](repeating: 0, count: 65_536)
        var inputOpen = true
        while true {
            var watched = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0), pollfd(fd: inputOpen ? STDIN_FILENO : -1, events: Int16(POLLIN), revents: 0)]
            guard poll(&watched, 2, -1) >= 0 || errno == EINTR else { return 1 }
            if watched[0].revents & Int16(POLLIN | POLLHUP | POLLERR) != 0 {
                let got = read(fd, &buffer, buffer.count)
                if got <= 0 { return 0 }
                guard writeAll(STDOUT_FILENO, Array(buffer[0..<got])) else { return 0 }
            }
            if inputOpen, watched[1].revents & Int16(POLLIN | POLLHUP | POLLERR) != 0 {
                let got = read(STDIN_FILENO, &buffer, buffer.count)
                if got <= 0 {
                    inputOpen = false
                    shutdown(fd, SHUT_WR)
                } else if !writeAll(fd, Array(buffer[0..<got])) {
                    return 0
                }
            }
        }
    }
}
