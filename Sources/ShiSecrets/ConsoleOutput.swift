import Foundation
import ShikkiPluginAPI

// MARK: - PluginOutput + shi-secrets

/// How `shi secrets` builds the one output value its verbs write through.
///
/// No `ConsoleOutput` type is declared here, and that is the point of the file: `PluginOutput` already is the
/// fleet's output value, holding the two sinks, the resolved form and the renderer, so a second type beside it
/// would be the duplicate this seam exists to delete. What is genuinely this plugin's own is the flag spelling
/// its verbs accept — a bare `--json`, which every verb has taken since before `--format` existed — so the
/// translation from that spelling to an `OutputFormat` is all the plugin adds.
///
/// The value is built once, at the dispatch entry point, and passed to whatever writes; nothing here is a static
/// print surface and no verb reaches for the process streams itself.
public extension PluginOutput {

    /// The plugin's output for one verb invocation, resolved from that verb's own arguments.
    ///
    /// The real process streams, with the form taken from the arguments first, then the environment, then `text`.
    /// `environment` and `isTTY` are parameters rather than reads inside the body so a test drives the resolution
    /// without touching the process it runs in.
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

    /// The form `arguments` asks for, or `nil` when they ask for none and the environment should decide.
    ///
    /// `--format <value>` wins over the bare `--json`, so a caller that passes both gets what it spelled out in
    /// full. The value of `--format` is handed over unvalidated: `OutputFormat.resolve` is the one place that
    /// decides what a spelling means, and an unrecognised one falls through to the environment there rather than
    /// being rejected twice in two different ways.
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
