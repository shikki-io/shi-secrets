// kagami-scope: ShiSecretsBrokerdTests
import Foundation
import ShiSecretsKit

/// True for the bootstrap failures that only an operator action can resolve.
///
/// A missing or malformed Keychain credential does not heal by restarting the
/// process. The daemon therefore stays alive and waits instead of exiting, so
/// `KeepAlive` can be a plain `true` and a sealed daemon never spins launchd.
internal func isSealedBootstrapError(_ error: Error) -> Bool {
    switch error {
    case BootstrapError.keychainCredentialsMissing: return true
    case BootstrapError.keychainCredentialsMalformed: return true
    default: return false
    }
}

/// Operator message for a sealed bootstrap error, pointing at the remedy.
/// Nil for errors that are not sealed.
internal func sealedWaitMessage(for error: Error) -> String? {
    switch error {
    case BootstrapError.keychainCredentialsMissing:
        return
            "shikki-secrets-brokerd: sealed, vault credentials not seeded. " +
            "Run `shi secrets setup vault-credentials --server-url <vw-url> " +
            "--client-id <user.UUID>`; the daemon retries on its own, no restart needed."
    case BootstrapError.keychainCredentialsMalformed:
        return
            "shikki-secrets-brokerd: sealed, vault credentials malformed in the Keychain. " +
            "Run `shi secrets setup vault-credentials --server-url <vw-url> " +
            "--client-id <user.UUID> --force`; the daemon retries on its own."
    default:
        return nil
    }
}

/// Runs `attempt` until it succeeds, waiting out sealed failures.
///
/// - A sealed failure is logged once, recorded in the sealed state file, and
///   retried every `retryInterval` seconds, so the operator fixing the Keychain
///   needs no kickstart and launchd never sees an exit.
/// - Any other failure is rethrown unchanged (launchd restarts on non-zero).
/// - Returns nil when `shouldStop` turns true while waiting (SIGTERM).
internal func awaitUnseal<T>(
    retryInterval: TimeInterval,
    stateURL: URL,
    now: @Sendable () -> Date = { Date() },
    shouldStop: @Sendable () async -> Bool,
    sleep: @Sendable (TimeInterval) async -> Void,
    log: @Sendable (String) -> Void,
    attempt: @Sendable () async throws -> T
) async throws -> T? {
    var attempts = 0
    var since: Date?
    var lastReason: String?
    while true {
        if await shouldStop() { return nil }
        do {
            let value = try await attempt()
            SealedState.clear(at: stateURL)
            if attempts > 0 { log("shikki-secrets-brokerd: unsealed after \(attempts) sealed attempt(s)") }
            return value
        } catch {
            guard isSealedBootstrapError(error), let message = sealedWaitMessage(for: error) else {
                throw error
            }
            attempts += 1
            let started = since ?? now()
            since = started
            if message != lastReason {
                log(message)
                lastReason = message
            }
            BrokerWarning.ifFails("sealed state not recorded, `shi secrets status` cannot show why") {
                try SealedState(reason: message, since: started, attempts: attempts).write(to: stateURL)
            }
            await sleep(retryInterval)
        }
    }
}
