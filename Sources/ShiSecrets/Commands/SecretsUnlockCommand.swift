import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// `shi secrets unlock [--email <email> [--password-stdin]]`
///
/// With no flag it unlocks the vault from the master password saved in the
/// Keychain (behind Touch ID). With `--email` it asks for the password with no
/// echo, or reads one line from stdin with `--password-stdin`. The password is
/// never printed and never an argument.
public struct SecretsUnlockCommand {

    public typealias Unlock = @Sendable (_ masterPassword: String, _ email: String) async throws -> Void

    public let email: String?
    public let fromStdin: Bool

    private let store: any MasterPasswordStore
    private let unlock: Unlock
    private let secretReader: () -> String?
    private let stdinReader: () -> String?

    public init(
        email: String?,
        fromStdin: Bool,
        store: any MasterPasswordStore,
        unlock: @escaping Unlock,
        secretReader: @escaping () -> String? = { SecretsSetupMasterPasswordCommand.readPasswordFromTTY() },
        stdinReader: @escaping () -> String? = { readLine(strippingNewline: true) }
    ) {
        self.email = email
        self.fromStdin = fromStdin
        self.store = store
        self.unlock = unlock
        self.secretReader = secretReader
        self.stdinReader = stdinReader
    }

    public func run() async -> Int32 {
        let entry: MasterPasswordEntry
        if let email {
            guard email.contains("@") else {
                fputs("ERROR: --email must be the vault account email address.\n", stderr)
                return 1
            }
            guard let password = fromStdin ? stdinReader() : secretReader(), !password.isEmpty else {
                fputs("ERROR: no master password provided.\n", stderr)
                return 1
            }
            entry = MasterPasswordEntry(email: email, password: password)
        } else {
            do throws(MasterPasswordStoreError) {
                guard let stored = try await store.read() else {
                    fputs("ERROR: no master password saved. Run: hanko setup master-password --email <email>\n", stderr)
                    return 1
                }
                entry = stored
            } catch {
                fputs("ERROR: could not read the saved master password: \(error)\n", stderr)
                return 1
            }
        }
        do {
            try await unlock(entry.password, entry.email)
        } catch {
            fputs("ERROR: the vault did not unlock: \(error)\n", stderr)
            return 1
        }
        print("Vault unlocked.")
        return 0
    }
}
