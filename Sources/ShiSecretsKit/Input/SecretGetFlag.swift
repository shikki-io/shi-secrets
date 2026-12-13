/// Flags of `get`, shared by the CLI and the plugin so the spelling lives once.
public enum SecretGetFlag: String, Sendable {
    /// Answers whether the entry exists by exit status alone; never reads or prints a value.
    case checkExists = "--check-exists"
}
