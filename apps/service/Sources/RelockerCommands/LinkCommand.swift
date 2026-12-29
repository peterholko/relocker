import AppKit
import Darwin
import Foundation
import ServiceKit

/// The terminal's settings from before echo was turned off, so that Ctrl-C puts them back.
private var savedTerminal: termios?

/// Reading a secret at the terminal without showing it.
enum Terminal {
    static func secret(_ prompt: String) throws -> String {
        FileHandle.standardError.write(Data(prompt.utf8))
        // Not a terminal: the secret comes on standard input, one line, as it is.
        guard isatty(STDIN_FILENO) != 0 else {
            guard let line = readLine() else { throw SocketError("Nothing was given.") }
            return line
        }
        var old = termios()
        guard tcgetattr(STDIN_FILENO, &old) == 0 else { throw SocketError("The terminal couldn't be set up to hide what you type.") }
        savedTerminal = old
        signal(SIGINT) { _ in
            if var saved = savedTerminal { tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved) }
            _exit(130)
        }
        var silent = old
        silent.c_lflag &= ~tcflag_t(ECHO)
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &silent)
        defer {
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &old)
            signal(SIGINT, SIG_DFL)
            savedTerminal = nil
            FileHandle.standardError.write(Data("\n".utf8))
        }
        guard let line = readLine() else { throw SocketError("Nothing was typed.") }
        return line
    }
}

/// `relocker link`: links this Mac's service to your Relocker server. Everything secret happens
/// here, in the command you typed: the system prompt that opens the service's key, the Secret
/// Key and the master password. None of it goes to the service over a socket; the service finds
/// the link in its sealed state the next time you unlock it.
enum LinkCommand {
    static func fail(_ words: String) -> Int32 {
        FileHandle.standardError.write(Data("Relocker: \(words)\n".utf8))
        return 1
    }

    static func status() -> Int32 {
        guard let answer = Commands.ask(SocketServer.management, ["op": "status"]) else { return 1 }
        guard answer["unlocked"] as? Bool == true else {
            print("Relocker is locked, so its link can't be read. Unlock it first.")
            return 0
        }
        guard let link = answer["link"] as? [String: Any], let origin = link["origin"] as? String else {
            print("This Mac isn't linked to a Relocker server. Link it with: relocker link https://<your server>")
            return 0
        }
        print("Linked to \(origin) since \(Commands.until(link["linkedAt"] as? Int ?? 0)).")
        if link["complete"] as? Bool != true { print("The link was never finished: run `relocker link \(origin)` again to give it the vault's key.") }
        if let result = link["checkIn"] as? String {
            print("Last check-in, \(Commands.until(link["checkInAt"] as? Int ?? 0)): \(result).")
        } else {
            print("It hasn't checked in since it was unlocked.")
        }
        return 0
    }

    static func run(_ arguments: [String]) -> Int32 {
        guard arguments.count >= 2, !arguments[1].hasPrefix("--") else { return status() }
        // An agent that ran this would be asking you to type your master password into something it started.
        if let agent = Callers.agent(in: Callers.ancestry(of: getpid())) {
            return fail("this was started by an AI agent (\(agent.name), pid \(agent.pid)). Linking asks for your master password and Secret Key: run it yourself, in your own terminal.")
        }
        let paths = ServicePaths.standard
        guard ServiceRuntime.isSetUp(paths) else { return fail("the service isn't set up on this Mac. Run `relocker setup` first.") }

        // The service must hold nothing while its sealed state is rewritten here.
        let management = paths.sockets + "/" + SocketServer.management
        // Running means something answers on the socket. Only nobody answering counts as not
        // running: a service that is there but didn't reply would write its own, older state
        // over the link later.
        var status: [String: Any]?
        if let probe = try? UnixConnection.connect(path: management) {
            probe.close()
            do {
                status = try ServiceClient.send(["op": "status"], to: management, checkingListener: true)
            } catch {
                return fail("the service is running but didn't answer (\(error)). Stop it, or try again. Nothing was linked.")
            }
            guard status?["ok"] as? Bool == true else { return fail("the service is running but refused to say how it stands. Nothing was linked.") }
        }
        if let status, status["ok"] as? Bool == true {
            if status["lease"] != nil {
                return fail("a lease is running, and linking locks the service, which would end it. End it with `relocker lease end`, or link when it is over.")
            }
            if status["unlocked"] as? Bool == true {
                guard (try? ServiceClient.send(["op": "lock"], to: management, checkingListener: true))?["ok"] as? Bool == true else {
                    return fail("the service couldn't be locked. Stop it, and link again.")
                }
                print("The service is locked while this Mac is linked. Unlock it again afterwards.")
            }
        }

        print("""
            Linking asks for your Secret Key and master password. Type them only into a command
            you started yourself, by its full path:
              \(Bundle.main.executableURL?.resolvingSymlinksInPath().path ?? "relocker")
            """)
        let opens = !arguments.contains("--no-browser")
        let steps = LinkSteps(
            open: { url in
                print("\nApprove this Mac in the web app\(opens ? ", which is opening in your browser" : ""):\n  \(url.absoluteString)\n")
                // Handed to the system directly: started as a command, the address and its
                // one-time state would be in a process list for anything on this Mac to read.
                if opens { NSWorkspace.shared.open(url) }
            },
            secretKey: { try Terminal.secret("Secret Key: ") },
            masterPassword: { try Terminal.secret("Master password: ") },
            say: { print($0) })
        do {
            let keychain = ServiceCommand.keychain(paths)
            let summary = try ServiceRuntime.link(
                origin: arguments[1], label: CLIOptions.option("--label", in: arguments) ?? Host.current().localizedName ?? "Mac", paths: paths, binding: keychain,
                anchor: keychain, protection: .standard, steps: steps,
                announce: { print("A system prompt will ask for your Mac password. Approve it only if it shows code \(PromptRequest.grouped($0)).") })
            print("\nLinked to \(summary.origin). Unlock the service with `relocker unlock`: it checks in with your server from then on.")
            return 0
        } catch {
            return fail("\(error)")
        }
    }
}
