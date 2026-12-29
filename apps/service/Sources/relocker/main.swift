import Foundation
import RelockerCommands

// Line-buffered output, so a script reading this program's output sees each line as it happens.
setvbuf(stdout, nil, _IOLBF, 0)

exit(CLI.run(Array(CommandLine.arguments.dropFirst())))
