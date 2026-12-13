/// Flags of `get`, shared by the CLI and the plugin so the spelling lives once.
public enum SecretGetFlag {
    /// Answers whether the entry exists by exit status alone; never reads or prints a value.
    public static let checkExists = "--check-exists"
}
