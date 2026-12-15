import Foundation

/// The usage line of each verb that takes a secret reference, printed by `<verb> --help`.
///
/// A reference is `shi-secret://<namespace>/<key>`, or a bare `<namespace>/<key>` or `<name>`.
enum VerbUsage: String, CaseIterable {
    case get
    case set
    case delete
    case toEnv = "to-env"
    case rotate

    var text: String {
        switch self {
        case .get:
            return "Usage: hanko get <ref> [--ephemeral] [--value] [--json] [--check-exists]"
        case .set:
            return "Usage: hanko set <ref>=<value> | <ref> --stdin | <ref> --from-file PATH [--json]"
        case .delete:
            return "Usage: hanko delete <ref>"
        case .toEnv:
            return "Usage: hanko to-env --secret KEY=<ref> [--secret KEY=<ref>]... -- <command...>"
        case .rotate:
            return "Usage: hanko rotate <ref> [--json]"
        }
    }

    /// The help to print when the first argument asks for it; nil for any other call.
    static func requested(subVerb: String, args: [String]) -> String? {
        guard let first = args.first, first == "--help" || first == "-h",
              let verb = VerbUsage(rawValue: subVerb) ?? (subVerb == "secrets-to-env" ? .toEnv : nil)
        else { return nil }
        return verb.text + "\n<ref> is shi-secret://<namespace>/<key>, or the same without the scheme (<namespace>/<key>, or a bare <name>)."
    }
}
