// SealedExitTests: a sealed daemon (missing or malformed Keychain credentials)
// waits and retries instead of exiting, so launchd KeepAlive=true never spins.
//
// Tests never touch the real Keychain: every input is a synthetic BootstrapError.

import CoreKitTestSupport
import Foundation
import Testing
@testable import ShiSecretsBrokerd
import ShiSecretsKit

private actor CallLog {
    private(set) var lines: [String] = []
    private(set) var sleeps: [TimeInterval] = []
    private(set) var attempts = 0
    func line(_ text: String) { lines.append(text) }
    func slept(_ seconds: TimeInterval) { sleeps.append(seconds) }
    func attempt() -> Int { attempts += 1; return attempts }
}

private final class StopFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set() { lock.lock(); value = true; lock.unlock() }
    func get() -> Bool { lock.lock(); defer { lock.unlock() }; return value }
}

@Suite("Sealed wait: missing Keychain credentials never exit the daemon")
struct SealedExitTests {

    private func stateURL() throws -> URL {
        try TestScratch.forPackage().makeScratchDir(scope: "sealed-wait")
            .appendingPathComponent("secrets-brokerd.sealed")
    }

    @Test("keychainCredentialsMissing and keychainCredentialsMalformed are sealed")
    func sealedErrors() {
        #expect(isSealedBootstrapError(BootstrapError.keychainCredentialsMissing))
        #expect(isSealedBootstrapError(BootstrapError.keychainCredentialsMalformed))
    }

    @Test("transient and unrelated errors are not sealed (launchd restarts them)")
    func transientErrors() {
        struct Unrelated: Error {}
        #expect(!isSealedBootstrapError(BootstrapError.vaultwardenConnectFailed(message: "timeout")))
        #expect(!isSealedBootstrapError(BootstrapError.keychainOSError(status: -25300)))
        #expect(!isSealedBootstrapError(Unrelated()))
    }

    @Test("sealed messages name the remedy and promise a self-retry")
    func messages() {
        let missing = sealedWaitMessage(for: BootstrapError.keychainCredentialsMissing)
        #expect(missing?.contains("shi secrets setup vault-credentials") == true)
        #expect(missing?.contains("retries on its own") == true)
        let malformed = sealedWaitMessage(for: BootstrapError.keychainCredentialsMalformed)
        #expect(malformed?.contains("--force") == true)
        #expect(sealedWaitMessage(for: BootstrapError.vaultwardenConnectFailed(message: "x")) == nil)
    }

    @Test("sealed for N attempts then seeded: succeeds, logs the reason once, clears the state file")
    func retriesUntilSeeded() async throws {
        let url = try stateURL()
        let log = CallLog()
        let value: Int? = try await awaitUnseal(
            retryInterval: 5,
            stateURL: url,
            shouldStop: { false },
            sleep: { await log.slept($0) },
            log: { line in Task { await log.line(line) } },
            attempt: {
                let n = await log.attempt()
                if n < 4 { throw BootstrapError.keychainCredentialsMissing }
                return n
            }
        )
        #expect(value == 4)
        #expect(await log.sleeps == [5, 5, 5], "waits between sealed attempts, never spins")
        try await Task.sleep(for: .milliseconds(50))
        let sealedLines = await log.lines.filter { $0.contains("sealed, vault credentials not seeded") }
        #expect(sealedLines.count == 1, "the same sealed reason is logged once, not once per retry")
        #expect(!FileManager.default.fileExists(atPath: url.path), "state file is removed once unsealed")
    }

    @Test("while sealed the state file records reason, since and attempts for `shi secrets status`")
    func writesState() async throws {
        let url = try stateURL()
        let stop = StopFlag()
        let log = CallLog()
        let value: Int? = try await awaitUnseal(
            retryInterval: 1,
            stateURL: url,
            shouldStop: { stop.get() },
            sleep: { _ in
                if await log.attempts >= 2 { stop.set() }
            },
            log: { _ in },
            attempt: {
                _ = await log.attempt()
                throw BootstrapError.keychainCredentialsMalformed
            }
        )
        #expect(value == nil, "a stop request while sealed returns nil instead of hanging")
        let state = SealedState.read(from: url)
        #expect(state?.attempts == 2)
        #expect(state?.reason.contains("malformed") == true)
    }

    @Test("a non-sealed error is rethrown unchanged and never retried")
    func rethrowsTransient() async throws {
        let url = try stateURL()
        let log = CallLog()
        await #expect(throws: BootstrapError.self) {
            let _: Int? = try await awaitUnseal(
                retryInterval: 5,
                stateURL: url,
                shouldStop: { false },
                sleep: { await log.slept($0) },
                log: { _ in },
                attempt: {
                    _ = await log.attempt()
                    throw BootstrapError.vaultwardenConnectFailed(message: "offline")
                }
            )
        }
        #expect(await log.attempts == 1)
        #expect(await log.sleeps.isEmpty)
    }

    @Test("stop requested before the first attempt returns nil without calling bootstrap")
    func stopsBeforeFirstAttempt() async throws {
        let log = CallLog()
        let value: Int? = try await awaitUnseal(
            retryInterval: 5,
            stateURL: try stateURL(),
            shouldStop: { true },
            sleep: { _ in },
            log: { _ in },
            attempt: { await log.attempt() }
        )
        #expect(value == nil)
        #expect(await log.attempts == 0)
    }
}
