import Foundation
import RelockerCommands

// The integration harness for scripts/check-service.sh, never bundled into Relocker Service.app. One
// program is both the demo service and the `relocker` command it is checked with, because a
// command sends nothing to a listener that isn't its own exact build. That check stays on.
//
//   relocker-harness serve-demo --dir <folder> [--repos a/b] [--host name=user@<host key file>]
//   relocker-harness <any relocker command>
setvbuf(stdout, nil, _IOLBF, 0)

let arguments = Array(CommandLine.arguments.dropFirst())
if arguments.first == "serve-demo" {
    exit(Demo.run(Array(arguments.dropFirst())))
}
exit(CLI.run(arguments))
