// kagami-scope: ShiSecretsBrokerdTests
import Foundation
import ShiSecretsKit

/// Approves every presence check. Only `--dry-run` and `--dev-mode` use it, so a
/// process E2E test can issue agent tokens without a person at the Mac.
public struct AutoApprovingGate: BiometricGate {
    public init() {}
    public func authenticate(reason: String) async throws(MasterPasswordStoreError) {}
}

/// Refuses every presence check. Used where no biometric API exists (Linux),
/// so tokens cannot be issued without an explicit platform gate.
public struct DenyingPresenceGate: BiometricGate {
    public init() {}
    public func authenticate(reason: String) async throws(MasterPasswordStoreError) {
        throw MasterPasswordStoreError.gateDenied("no presence check available on this platform")
    }
}
