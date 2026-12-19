import Foundation

/// Every sub-verb `shi secrets` answers, with the one-line summary the plugin manifest
/// publishes for it.
///
/// A case, not a string in a list: the list held `"status"` twice and omitted `"vault"`
/// although `execute(subVerb:args:)` dispatched it, so the help under-reported the surface by
/// one verb and over-reported it by one line. Neither can happen to an enum — a duplicate
/// case does not compile, and `SecretsPluginManifestTests` holds the rest of the chain
/// together: every case dispatches, and every case has a `commands[]` entry in `manifest.json`.
public enum SecretsSubVerb: String, CaseIterable, Sendable {
    case audit
    case blastRadius = "blast-radius"
    case brokerd
    case cutover
    case delete
    case get
    case install
    case issue
    case list
    case login
    case logout
    case revoke
    case rotate
    case secretsToEnv = "secrets-to-env"
    case set
    case setup
    case status
    case toEnv = "to-env"
    case unlock
    case vault

    /// What the manifest tells `shi --help` this sub-verb does.
    public var summary: String {
        switch self {
        case .audit: "Read the broker's audit trail of secret access."
        case .blastRadius: "Show what a secret's compromise would reach, before it does."
        case .brokerd: "Inspect and control the secrets broker daemon."
        case .cutover: "Move a secret's consumers to a newly issued value."
        case .delete: "Remove a secret from the vault."
        case .get: "Read one secret's value from the broker."
        case .install: "Install the broker's launchd agent so the vault comes up at login."
        case .issue: "Mint a short-lived credential from a vendor driver."
        case .list: "List the secrets the caller is entitled to see."
        case .login: "Unlock the vault for this machine and cache the session."
        case .logout: "Drop the cached session and relock the vault."
        case .revoke: "Revoke an issued token before it expires."
        case .rotate: "Rotate a secret at its vendor and store the new value."
        case .secretsToEnv: "Render entitled secrets as environment assignments."
        case .set: "Write a secret into the vault."
        case .setup: "Bring a new machine's vault up, start to finish."
        case .status: "Report broker, vault, cache and rotation health."
        case .toEnv: "Alias of secrets-to-env, kept for callers that use it."
        case .unlock: "Unlock the vault with the master password."
        case .vault: "Operate on the vault itself rather than one secret."
        }
    }

    /// The name this sub-verb carries in `manifest.json`: `secrets <sub-verb>`.
    public var manifestCommandName: String { "\(ShiSecretsPlugin.verb) \(rawValue)" }

    /// The sub-verb listing `shi-secrets` prints with no arguments. It lives here rather than
    /// in the executable so a test can read it without linking one.
    public static var usageListing: String {
        let verbs = allCases
            .map { "  \($0.rawValue.padding(toLength: 16, withPad: " ", startingAt: 0))\($0.summary)" }
            .joined(separator: "\n")
        return "Usage: shi-secrets <sub-verb> [args...]\n\nSub-verbs:\n\(verbs)\n"
    }
}
