import Foundation

setvbuf(stdout, nil, _IOLBF, 0)
let arguments = Array(CommandLine.arguments.dropFirst())
let subcommand = arguments.first == "spike" ? Array(arguments.dropFirst()) : arguments
exit(Spike.run(subcommand))
