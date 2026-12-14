import Foundation
import Testing
@testable import ShiSecretsBrokerd
import ShiSecretsKit

@Suite("lock_on_screen_lock setting")
struct LockOnScreenLockSettingTests {

    @Test("absent, the broker keeps serving while the screen is locked")
    func defaultIsOff() throws {
        let settings = try BrokerdSettings.parse(toml: "[scope]\nallowlist = [\"**\"]\n")
        #expect(settings.lockOnScreenLock == false)
        #expect(BrokerdSettings(scopeAllowlist: [], vaultURL: nil).lockOnScreenLock == false)
    }

    @Test("[vault] lock_on_screen_lock = true is read")
    func parsesTrue() throws {
        let settings = try BrokerdSettings.parse(toml: "[vault]\nlock_on_screen_lock = true\n")
        #expect(settings.lockOnScreenLock)
    }

    @Test("a value that is not true or false is refused")
    func refusesGarbage() {
        #expect(throws: BrokerdSettingsError.self) {
            _ = try BrokerdSettings.parse(toml: "[vault]\nlock_on_screen_lock = \"yes\"\n")
        }
    }

    @Test("off: a screen lock leaves the vault unlocked")
    func offKeepsTheVaultOpen() async throws {
        let bw = InMemoryBWClient()
        try await bw.unlock(masterPassword: "pw", email: "a@b.c")
        let source = ManualDeviceLockSignalSource()
        let observer = DeviceLockObserver(source: source, bwClient: bw, lockOnScreenLock: false)
        await observer.start()

        source.fireLock()
        try await Task.sleep(for: .milliseconds(300))

        #expect(await bw.isVaultUnlocked)
        await observer.stop()
    }

    @Test("on: a screen lock drops the key as before")
    func onLocks() async throws {
        let bw = InMemoryBWClient()
        try await bw.unlock(masterPassword: "pw", email: "a@b.c")
        let source = ManualDeviceLockSignalSource()
        let observer = DeviceLockObserver(source: source, bwClient: bw, lockOnScreenLock: true)
        await observer.start()

        source.fireLock()
        for _ in 0..<100 {
            if await !bw.isVaultUnlocked { break }
            try await Task.sleep(for: .milliseconds(20))
        }

        #expect(await !bw.isVaultUnlocked)
        await observer.stop()
    }
}
