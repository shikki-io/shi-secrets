import Foundation
import ShiSecrets

/// `shi-secrets`: the executable every `commands[]` entry of `manifest.json` names.
///
/// shikki resolves a plugin verb to an executable and runs it out of process — that is the
/// manifest route, and without a binary here the plugin was a library the host could not
/// reach. The dispatch itself stays in ``ShiSecretsPlugin``, so the in-process route and
/// this one cannot drift: both enter at `execute(subVerb:args:)`.
///
/// `shi secrets <sub-verb> [args...]` arrives here as `shi-secrets <sub-verb> [args...]`.
@main
struct ShiSecretsExec {
    static func main() async {
        let arguments = Array(CommandLine.arguments.dropFirst())
        guard let subVerb = arguments.first else {
            FileHandle.standardError.write(Data(SecretsSubVerb.usageListing.utf8))
            exit(EX_USAGE)
        }
        do {
            exit(try await ShiSecretsPlugin.execute(subVerb: subVerb, args: Array(arguments.dropFirst())))
        } catch {
            FileHandle.standardError.write(Data("shi-secrets: \(error)\n".utf8))
            exit(1)
        }
    }

}
