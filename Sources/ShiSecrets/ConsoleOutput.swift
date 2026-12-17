import Foundation
import ShikkiPluginAPI

// MARK: - PluginOutput + shi-secrets

/// How `shi secrets` builds the one `PluginOutput` its verbs write through.
/// The plugin adds only the bare `--json` spelling, which resolves to an `OutputFormat`.
public extension PluginOutput {

    /// The output for one verb invocation: the form from the arguments, then the environment, then `text`.
    /// `environment` and `isTTY` are parameters so a test drives the resolution.
    static func shiSecrets(
        arguments: [String],
        environment: [String: String] = ProcessInfo.processInfo.environment,
        isTTY: Bool = isatty(STDOUT_FILENO) == 1
    ) -> PluginOutput {
        .standard(
            flag: outputFormatFlag(in: arguments),
            environment: environment,
            isTTY: isTTY
        )
    }

    /// The form `arguments` ask for, or `nil` when the environment should decide.
    /// `--format <value>` wins over `--json`; `OutputFormat.resolve` judges the spelling.
    static func outputFormatFlag(in arguments: [String]) -> String? {
        if let index = arguments.firstIndex(of: "--format"), index + 1 < arguments.count {
            return arguments[index + 1]
        }
        if arguments.contains("--json") {
            return OutputFormat.json.rawValue
        }
        return nil
    }
}
