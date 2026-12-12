import Foundation
import ShiSecretsClient

/// `hankod`: the hanko name for the daemon. It replaces itself with the core
/// binary beside it, so the core keeps its own code signature and Keychain access.
@main
struct HankoDaemonMain {
    static func main() {
        guard let own = Bundle.main.executableURL, let core = HankoDaemon.core(beside: own) else {
            fputs("hankod: no daemon core beside this binary (\(HankoDaemon.coreNames.joined(separator: " or ")))\n", stderr)
            exit(EX_UNAVAILABLE)
        }
        let argv = ([core.path] + CommandLine.arguments.dropFirst()).map { strdup($0) } + [nil]
        execv(core.path, argv)
        fputs("hankod: exec failed: \(String(cString: strerror(errno)))\n", stderr)
        exit(EX_OSERR)
    }
}
