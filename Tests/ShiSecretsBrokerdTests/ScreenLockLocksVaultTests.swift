import Foundation
import Testing
@testable import ShiSecretsBrokerd
import ShiSecretsKit

/// ScreenLockLocksVaultTests: a screen lock drops the vault key within 2 s (R2),
/// and a screen unlock brings it back from the Keychain master password.
@Suite("Screen lock locks the vault")
struct ScreenLockLocksVaultTests {

    private func waitUntil(timeout: TimeInterval = 2.0, _ condition: () async -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await condition() { return true }
            try? await Task.sleep(for: .milliseconds(20))
        }
        return await condition()
    }

    @Test("lock event: vault reports locked within 2 s")
    func lockWithinTwoSeconds() async throws {
        let bw = InMemoryBWClient()
        try await bw.unlock(masterPassword: "pw", email: "a@b.c")
        let source = ManualDeviceLockSignalSource()
        let observer = DeviceLockObserver(source: source, bwClient: bw)
        await observer.start()
        #expect(await bw.isVaultUnlocked)

        source.fireLock()

        #expect(await waitUntil { await !bw.isVaultUnlocked }, "vault must be locked within 2 s of the lock event")
        await observer.stop()
    }

    @Test("unlock event with a stored master password unlocks again, no typed password")
    func unlockFallsBackToKeychainPassword() async throws {
        let bw = InMemoryBWClient()
        try await bw.unlock(masterPassword: "pw", email: "a@b.c")
        let store = InMemoryMasterPasswordStore(entry: MasterPasswordEntry(email: "a@b.c", password: "pw"))
        let unlocker = VaultAutoUnlocker(store: store, bw: bw)
        let source = ManualDeviceLockSignalSource()
        let observer = DeviceLockObserver(source: source, bwClient: bw, autoUnlocker: unlocker)
        await observer.start()

        source.fireLock()
        #expect(await waitUntil { await !bw.isVaultUnlocked })
        source.fireUnlock()

        #expect(await waitUntil { await bw.isVaultUnlocked }, "screen unlock restores the vault without a prompt")
        #expect(await store.readCount == 1)
        await observer.stop()
    }

    @Test("unlock event without a stored password leaves the vault locked")
    func unlockWithoutStoredPassword() async throws {
        let bw = InMemoryBWClient()
        try await bw.unlock(masterPassword: "pw", email: "a@b.c")
        let unlocker = VaultAutoUnlocker(store: InMemoryMasterPasswordStore(), bw: bw)
        let source = ManualDeviceLockSignalSource()
        let observer = DeviceLockObserver(source: source, bwClient: bw, autoUnlocker: unlocker)
        await observer.start()

        source.fireLock()
        #expect(await waitUntil { await !bw.isVaultUnlocked })
        source.fireUnlock()
        try await Task.sleep(for: .milliseconds(200))

        #expect(await !bw.isVaultUnlocked)
        await observer.stop()
    }
}
