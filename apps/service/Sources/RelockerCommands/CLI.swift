import Foundation

/// The `relocker` command: which subcommand runs, and the help. It is a library so that the
/// integration harness (`relocker-harness`, never bundled) can be one program with the demo
/// service it checks: a command talks only to a listener that is its own exact build.
public enum CLI {
    public static func run(_ arguments: [String]) -> Int32 {
        // Help is answered before anything else, so `relocker lease start --help` starts nothing.
        // Only before a `--`: what follows that belongs to the command `relocker exec` runs.
        let own = arguments.prefix { $0 != "--" }
        if arguments.first == "help" || own.contains("--help") || own.contains("-h") {
            let topic = arguments.first == "help" ? arguments.dropFirst().first : arguments.first
            print(topic.flatMap { topics[$0] } ?? help)
            return 0
        }
        switch arguments.first {
        case "ssh" where !["new", "list", "pub", "rm"].contains(arguments.dropFirst().first ?? ""):
            return Commands.ssh(Array(arguments.dropFirst()))
        case "git-credential":
            return Commands.gitCredential(Array(arguments.dropFirst()))
        case "exec":
            return Commands.exec(Array(arguments.dropFirst()))
        case "lease", "lock", "phone", "setup", "service", "unlock", "ssh", "host", "sandbox-config", "github-app", "doctor", "agent-instructions":
            let status = Commands.run(arguments)
            if status != Commands.unknown { return status }
        case "link":
            return LinkCommand.run(arguments)
        case "sandbox-connect":
            return SandboxConnect.run(Array(arguments.dropFirst()))
        case "prompt-window":
            // Not in the help: the service starts it beside each prompt. See PromptWindow.swift.
            return MainActor.assumeIsolated { PromptWindow.run(Array(arguments.dropFirst())) }
        default:
            break
        }
        print(help)
        return arguments.isEmpty ? 0 : 64
    }

    /// `relocker help <command>` and `relocker <command> --help`: what one command does, with examples.
    static let topics: [String: String] = [
        "lease": """
            relocker lease status [--json]
                What lease is running, until when, and how the link to your server stands. With --json, one
                object: "state" is locked, no_lease or active; nothing secret is in it. Exits 0 whatever it finds.
            relocker lease start [--repos owner/name,…] [--hosts name,…] [--for 1h | --until 2026-12-10T18:00]
                At the Mac: a system prompt approves exactly what is listed. One hour unless you say. Over 24
                hours needs the password and a Mac that is linked and checking in.
            relocker lease renew [--repos …] [--hosts …] [--for …] [--paste]
                A request for your iPhone. What you don't name is carried forward from the last lease, and the
                command says so. It goes to Relocker on the iPhone through your server, which can't read it:
                open the app there and approve with Face ID. Asking again for the same thing sends nothing new.
            relocker lease wait
                Waits up to 90 seconds for the answer. Exits 0 when the lease has started, 75 when there is no
                answer yet (run it again), and 77 when you declined it or Relocker is locked.
            relocker lease approve <approval line>
                For when a request can't be sent, or was made with --paste: `lease renew` prints a line to paste
                into Relocker on the iPhone, and this hands its approval back.
            relocker lease end
                Ends the lease and locks the service. The next lease needs the Mac.

            Examples:
              relocker lease start --hosts vps --for 1h
              relocker lease start --repos owner/project --for 1h
              relocker lease renew --hosts vps && relocker lease wait
              relocker lease status --json
            """,
        "ssh": """
            relocker ssh <server> [command]
                ssh with the settings the service wrote, signing in as the account the server was added with.
                Refused before ssh runs, with a reason, when the lease doesn't cover it.
            relocker ssh new <name> --kind personal | agent-ssh | agent-signing
            relocker ssh list | ssh pub <name> | ssh rm <name>

            Examples:
              relocker ssh vps uptime
              relocker ssh new deploy --kind agent-ssh
            """,
        "host": """
            relocker host add <name> <user>@<address>[:<port>] [--key <key name>]
                Fetches the server's host key, checks it against what your own ssh knows, and lets the agent SSH
                key sign in there as <user> and no other account. Use a limited account, such as deploy.
            relocker host add <name> <host key file or line> --address <host or IP> --user <name> [--port 22]
            relocker host rm <name> | host list

            Example:
              relocker host add vps deploy@vps.example.com
            """,
        "exec": """
            relocker exec --github --repo owner/name -- command [arguments]
                Runs one command with a one-hour token for that repository in GH_TOKEN and GITHUB_TOKEN. The
                token is real: the command and what it starts can use it until it expires or is revoked.

            Example:
              relocker exec --github --repo owner/project -- gh pr list --repo owner/project
            """,
        "phone": """
            relocker phone add [--name <name>]
                Enrolls the iPhone that may approve leases. It asks for the fingerprint on the iPhone's screen,
                fetches the iPhone's keys from your server, and refuses any others. Needs your Mac password.
            relocker phone add <key line> [--name <name>]
                The same with a key line you pasted, without your server. That iPhone approves by pasting too.
            relocker phone list | phone rm
            """,
        "agent-instructions": """
            relocker agent-instructions
                Prints four lines to put in a coding agent's own instructions. Relocker writes them nowhere.
            """
    ]

    static let help = """
        relocker: SSH keys with no key files, and leases for AI coding agents.

          relocker setup                   once: make the service's key and approval keys (no prompt)
          relocker service                 the background program; it starts locked
          relocker service launch-file [--program <path>]
                                           print the file that has macOS start it when you log in
          relocker doctor                  look over this Mac for what would weaken the service; changes nothing
          relocker unlock                  open the service's key, behind the system prompt
          relocker link https://<server>   link this Mac to your Relocker server (asks for your Secret
                                           Key and master password); `relocker link` says how it stands
          relocker ssh new <name> --kind personal | agent-ssh | agent-signing
          relocker ssh list | ssh pub <name> | ssh rm <name>
          relocker host add <name> <user>@<address>[:<port>] [--key <key name>]
                                           add a server: Relocker fetches its host key and holds it
                                           against what your own ssh knows. An agent SSH key signs in
                                           as that user only
          relocker host add <name> <host key file or line> --address <host or IP> --user <name> [--port] [--key]
                                           the same, with a host key you took from the server yourself
          relocker host rm <name> | host list
                                           the servers an agent SSH key may sign in to
          relocker ssh <server> [command]  ssh, with the settings the service wrote for your servers
          relocker sandbox-config          print what to put in Claude Code's settings
          relocker agent-instructions      print four lines for a coding agent's instructions
          relocker github-app import --app-id <n> --installation-id <n> --key <.pem> --repos owner/a,owner/b
          relocker git-credential get      git's credential helper: a one-hour token for one repository
          relocker exec --github --repo owner/name -- command …
                                           run one command with such a token, for tools like gh

          relocker lease status [--json]   what lease is running, how long is left, and the link's health
          relocker lease renew [--repos a/b,c/d] [--hosts name,name] [--for 1h | --until 2026-12-10T18:00]
                                           send your iPhone a request to approve (1 hour unless you say);
                                           with --paste, print it as a line to paste there instead
          relocker lease wait              wait up to 90 seconds for the iPhone's answer
          relocker lease approve <line>    hand a pasted approval to the service
          relocker lease start [--repos …] [--hosts …] [--for 1h | --until …]
                                           start a lease at the Mac, with its system prompt (1 hour unless you say)
          relocker lease end | relocker lock
          relocker phone add [--name <name>]
                                           enroll the iPhone that may approve leases
          relocker phone add <key line> [--name <name>] | phone list | phone rm
          relocker sandbox-connect %h %p   an ssh ProxyCommand that goes through Claude Code's
                                           sandbox proxy, so ssh reaches only the servers it allows

        A refused operation exits with 77 and prints "relocker: <reason>: …" on standard error, where the
        reason is locked, lease_required, scope_denied, declined or service_unavailable (which exits with 69).
        A command that ran keeps its own exit status.

        See docs/ssh-and-agent-credentials.md.
        """
}
