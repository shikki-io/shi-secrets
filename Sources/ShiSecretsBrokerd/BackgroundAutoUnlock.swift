import Foundation

/// Runs the Keychain auto-unlock off the startup path, so the socket binds
/// first and every call answers "vault locked" until the unlock lands.
///
/// The Keychain read behind Touch ID waits for the user and cannot be
/// cancelled, so a deadline cannot abort it. At the deadline the broker says
/// it is still waiting, and the unlock still completes if the user answers late.
public enum BackgroundAutoUnlock {

    public static let defaultWaitingNotice: Duration = .seconds(3)
    public static let defaultDeadline: Duration = .seconds(120)

    public static let waitingLine =
        "auto-unlock: waiting for user presence (Touch ID); the vault answers locked until then"

    public static func deadlineLine(_ deadline: Duration) -> String {
        "auto-unlock: no answer after \(deadline.components.seconds)s; still waiting in the background, "
            + "the vault stays locked. Unlock now with: hanko unlock"
    }

    /// Returns at once. The outcome is logged when it arrives.
    @discardableResult
    public static func start(
        unlocker: VaultAutoUnlocker,
        waitingNotice: Duration = defaultWaitingNotice,
        deadline: Duration = defaultDeadline,
        log: @escaping @Sendable (String) -> Void
    ) -> Task<Void, Never> {
        let finished = Finished()
        let watcher = Task {
            try? await Task.sleep(for: waitingNotice)
            if !(await finished.value) { log("shikki-secrets-brokerd: \(waitingLine)") }
            try? await Task.sleep(for: deadline - waitingNotice)
            if !(await finished.value) { log("shikki-secrets-brokerd: \(deadlineLine(deadline))") }
        }
        return Task {
            let outcome = await unlocker.unlockIfLocked()
            await finished.set()
            watcher.cancel()
            log("shikki-secrets-brokerd: \(outcome.logLine)")
        }
    }

    private actor Finished {
        private(set) var value = false
        func set() { value = true }
    }
}
