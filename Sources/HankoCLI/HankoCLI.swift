import CoreKit
import Foundation
import ShiSecrets

/// `hanko <verb> [args]`: the same verbs as `shi secrets <verb>`.
@main
struct HankoCLI {
    static func main() async {
        _ = DI.configure(for: .production, assemblies: [CoreKitJSONCodecAssembly()])
        var arguments = Array(CommandLine.arguments.dropFirst())
        guard !arguments.isEmpty else {
            fputs("Usage: hanko <\(ShiSecretsPlugin.subVerbs.joined(separator: "|"))> [args]\n", stderr)
            exit(EX_USAGE)
        }
        let verb = arguments.removeFirst()
        do {
            exit(try await ShiSecretsPlugin.execute(subVerb: verb, args: arguments))
        } catch {
            fputs("ERROR: \(error.localizedDescription)\n", stderr)
            exit(EXIT_FAILURE)
        }
    }
}
