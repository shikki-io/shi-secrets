import Foundation
import Testing
@testable import ShiSecretsBrokerd
import ShiSecretsKit

private actor Latch {
    private var open = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    func wait() async {
        if open { return }
        await withCheckedContinuation { waiters.append($0) }
    }
    func release() {
        open = true
        waiters.forEach { $0.resume() }
        waiters = []
    }
}

private struct WaitingGate: BiometricGate {
    let latch: Latch
    func authenticate(reason: String) async throws(MasterPasswordStoreError) { await latch.wait() }
}

private actor Lines {
    private(set) var all: [String] = []
    func add(_ line: String) { all.append(line) }
    func contains(_ text: String) -> Bool { all.contains { $0.contains(text) } }
}

@Suite("Background auto-unlock")
struct BackgroundAutoUnlockTests {

    private let entry = MasterPasswordEntry(email: "a@b.c", password: "pw-for-test") // shi-doctor: secret-scan e

    private func eventually(_ lines: Lines, _ text: String) async -> Bool {
        for _ in 0..<200 {
            if await lines.contains(text) { return true }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return false
    }

    @Test("start returns at once while the Keychain read is waiting for the user")
    func startDoesNotBlock() async {
        let latch = Latch()
        let bw = InMemoryBWClient()
        let store = InMemoryMasterPasswordStore(entry: entry, gate: WaitingGate(latch: latch))
        let lines = Lines()
        BackgroundAutoUnlock.start(
            unlocker: VaultAutoUnlocker(store: store, bw: bw),
            waitingNotice: .milliseconds(20), deadline: .milliseconds(60),
            log: { line in Task { await lines.add(line) } }
        )
        #expect(await bw.isVaultUnlocked == false)
        #expect(await eventually(lines, BackgroundAutoUnlock.waitingLine))
        #expect(await eventually(lines, "still waiting in the background"))
        await latch.release()
    }

    @Test("a late answer still unlocks the vault and logs the outcome")
    func lateAnswerUnlocks() async {
        let latch = Latch()
        let bw = InMemoryBWClient()
        let store = InMemoryMasterPasswordStore(entry: entry, gate: WaitingGate(latch: latch))
        let lines = Lines()
        let task = BackgroundAutoUnlock.start(
            unlocker: VaultAutoUnlocker(store: store, bw: bw),
            waitingNotice: .milliseconds(20), deadline: .milliseconds(60),
            log: { line in Task { await lines.add(line) } }
        )
        await latch.release()
        await task.value
        #expect(await bw.isVaultUnlocked)
        #expect(await eventually(lines, "unlocked from the Keychain master password"))
    }

    @Test("an immediate answer logs no waiting line")
    func fastAnswerIsQuiet() async {
        let latch = Latch()
        await latch.release()
        let store = InMemoryMasterPasswordStore(entry: entry, gate: WaitingGate(latch: latch))
        let lines = Lines()
        let task = BackgroundAutoUnlock.start(
            unlocker: VaultAutoUnlocker(store: store, bw: InMemoryBWClient()),
            waitingNotice: .seconds(5), deadline: .seconds(10),
            log: { line in Task { await lines.add(line) } }
        )
        await task.value
        #expect(await eventually(lines, "unlocked from the Keychain master password"))
        #expect(await lines.contains(BackgroundAutoUnlock.waitingLine) == false)
    }
}
