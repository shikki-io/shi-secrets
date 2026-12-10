import Foundation
import ShiSecretsKit

/// `shi secrets setup master-password --email <email> [--password-stdin]`
///
/// Saves the vault master password in the Keychain so the broker can unlock by
/// itself while the Mac is unlocked, behind Touch ID. The password is read with
/// no echo, never printed, and never passed as an argument.
public struct SecretsSetupMasterPasswordCommand {

    public let email: String
    public let fromStdin: Bool

    private let store: any MasterPasswordStore
    private let secretReader: () -> String?

    public init(email: String, fromStdin: Bool, store: any MasterPasswordStore) {
        self.email = email
        self.fromStdin = fromStdin
        self.store = store
        self.secretReader = { SecretsSetupMasterPasswordCommand.readPasswordFromTTY() }
    }

    /// Test seam: supplies the password without a TTY.
    public init(
        email: String,
        fromStdin: Bool,
        store: any MasterPasswordStore,
        secretReader: @escaping () -> String?
    ) {
        self.email = email
        self.fromStdin = fromStdin
        self.store = store
        self.secretReader = secretReader
    }

    public func run() async -> Int32 {
        guard email.contains("@") else {
            fputs("ERROR: --email must be the vault account email address.\n", stderr)
            return 1
        }
        let password: String?
        if fromStdin {
            password = readLine(strippingNewline: true)
        } else {
            password = secretReader()
        }
        guard let password, !password.isEmpty else {
            fputs("ERROR: no master password provided.\n", stderr)
            return 1
        }
        do {
            try await store.write(MasterPasswordEntry(email: email, password: password))
        } catch {
            fputs("ERROR: could not save the master password: \(error)\n", stderr)
            return 1
        }
        print("Master password saved for \(email). The broker unlocks from it behind Touch ID.")
        return 0
    }

    private static func readPasswordFromTTY() -> String? {
        guard let pointer = getpass("Vault master password: ") else { return nil }
        let value = String(cString: pointer)
        return value.isEmpty ? nil : value
    }
}
