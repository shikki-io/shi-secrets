import Foundation
import Testing
@testable import ShiSecretsBrokerd
import ShiSecretsKit

/// KeychainAutoUnlockTests: the daemon unlocks from the Keychain master password
/// behind a biometric gate, and never leaks the password (R1, R8).
///
/// No test reaches the real Keychain or Touch ID: the store and the gate are
/// in-memory doubles.
private struct ApprovingGate: BiometricGate {
    func authenticate(reason: String) async throws(MasterPasswordStoreError) {}
}

private struct DenyingGate: BiometricGate {
    func authenticate(reason: String) async throws(MasterPasswordStoreError) {
        throw MasterPasswordStoreError.gateDenied("touch id cancelled")
    }
}

@Suite("Keychain master-password auto-unlock")
struct KeychainAutoUnlockTests {

    private let entry = MasterPasswordEntry(email: "a@b.c", password: "correct horse battery staple") // shi-doctor: secret-scan exempt — test fixture

    @Test("locked vault + stored password + approving gate: unlocks with zero typed password")
    func unlocks() async {
        let bw = InMemoryBWClient()
        let store = InMemoryMasterPasswordStore(entry: entry, gate: ApprovingGate())
        let outcome = await VaultAutoUnlocker(store: store, bw: bw).unlockIfLocked()
        #expect(outcome == .unlocked)
        #expect(await bw.isVaultUnlocked)
    }

    @Test("a refused gate leaves the vault locked and says why")
    func gateDenied() async {
        let bw = InMemoryBWClient()
        let store = InMemoryMasterPasswordStore(entry: entry, gate: DenyingGate())
        let outcome = await VaultAutoUnlocker(store: store, bw: bw).unlockIfLocked()
        #expect(outcome == .gateDenied("touch id cancelled"))
        #expect(await !bw.isVaultUnlocked)
    }

    @Test("nothing stored: stays locked and points at the setup verb")
    func nothingStored() async {
        let bw = InMemoryBWClient()
        let outcome = await VaultAutoUnlocker(store: InMemoryMasterPasswordStore(), bw: bw).unlockIfLocked()
        #expect(outcome == .noStoredPassword)
        #expect(outcome.logLine.contains("shi secrets setup master-password"))
    }

    @Test("already unlocked: the store is never read, so no Touch ID prompt")
    func alreadyUnlockedSkipsGate() async throws {
        let bw = InMemoryBWClient()
        try await bw.unlock(masterPassword: "x", email: "a@b.c")
        let store = InMemoryMasterPasswordStore(entry: entry, gate: DenyingGate())
        let outcome = await VaultAutoUnlocker(store: store, bw: bw).unlockIfLocked()
        #expect(outcome == .alreadyUnlocked)
        #expect(await store.readCount == 0)
    }

    @Test("a password the vault rejects is a failure that never echoes the password")
    func wrongPassword() async {
        let bw = InMemoryBWClient()
        let store = InMemoryMasterPasswordStore(entry: MasterPasswordEntry(email: "a@b.c", password: ""))
        let outcome = await VaultAutoUnlocker(store: store, bw: bw).unlockIfLocked()
        guard case .failed(let why) = outcome else {
            Issue.record("expected .failed, got \(outcome)")
            return
        }
        #expect(!why.contains("correct horse"))
        #expect(await !bw.isVaultUnlocked)
    }

    @Test("the entry never prints its password")
    func redacted() {
        #expect(!"\(entry)".contains("correct horse"))
        #expect("\(entry)".contains("<redacted>"))
    }
}
