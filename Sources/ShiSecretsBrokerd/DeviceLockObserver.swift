import CoreKit
import Foundation
import ShiSecretsKit

// MARK: - DeviceLockSignalSource

/// Protocol for the event source that notifies the observer of screen-lock changes.
///
/// Allows both the real macOS notification backend and an injected test seam
/// to implement the same interface.
public protocol DeviceLockSignalSource: Sendable {
    /// Start delivering events. The callbacks are invoked on an internal
    /// thread; they are expected to dispatch async work onto the observer's
    /// actor rather than blocking.
    ///
    /// `lock` is fired when the screen becomes locked (or the screensaver activates).
    /// `unlock` is fired when the screen is unlocked (password/biometric accepted).
    func start(
        onLock: @escaping @Sendable () -> Void,
        onUnlock: @escaping @Sendable () -> Void
    )

    /// Stop delivering events and release any OS-level registrations.
    func stop()
}

// MARK: - ManualDeviceLockSignalSource (injectable test seam)

/// Test seam: fires lock and unlock events on demand.
///
/// No OS calls. Used by DeviceLockE2ETests via the wire-protocol simulation
/// verbs (`vault.simulate.device_lock` / `vault.simulate.device_unlock`)
/// which are only available in --dry-run mode.
public final class ManualDeviceLockSignalSource: DeviceLockSignalSource {

    private struct Callbacks: Sendable {
        var lock: (@Sendable () -> Void)?
        var unlock: (@Sendable () -> Void)?
    }

    private let callbacks = LockedState(Callbacks())

    public init() {}

    public func start(
        onLock: @escaping @Sendable () -> Void,
        onUnlock: @escaping @Sendable () -> Void
    ) {
        callbacks.withLock { $0 = Callbacks(lock: onLock, unlock: onUnlock) }
    }

    public func stop() {
        callbacks.withLock { $0 = Callbacks() }
    }

    /// Fire a simulated screen-lock event (callable from the wire dispatcher).
    public func fireLock() {
        callbacks.withLock { $0.lock }?()
    }

    /// Fire a simulated screen-unlock event (callable from the wire dispatcher).
    public func fireUnlock() {
        callbacks.withLock { $0.unlock }?()
    }
}

// MARK: - SystemDeviceLockSignalSource (real macOS impl)

#if os(macOS)
import AppKit

/// Real macOS impl: listens to com.apple.screenIsLocked /
/// com.apple.screenIsUnlocked distributed notifications, and to
/// NSWorkspace.screensDidSleepNotification / screensDidWakeNotification.
///
/// Sleeps also fire the lock callback because a sleeping display leaves the
/// vault key exposed. On wake, we rely on the unlock callback (the unlock
/// notification fires when the user authenticates, not when the display wakes).
public final class SystemDeviceLockSignalSource: DeviceLockSignalSource {

    private struct Callbacks: Sendable {
        var lock: (@Sendable () -> Void)?
        var unlock: (@Sendable () -> Void)?
    }

    private let callbacks = LockedState(Callbacks())
    /// Observer handles are not Sendable. Only `start` and `stop` touch them,
    /// both called by the one `DeviceLockObserver` actor that owns this source.
    private nonisolated(unsafe) var tokens: [any NSObjectProtocol] = []

    public init() {}

    public func start(
        onLock: @escaping @Sendable () -> Void,
        onUnlock: @escaping @Sendable () -> Void
    ) {
        callbacks.withLock { $0 = Callbacks(lock: onLock, unlock: onUnlock) }

        let dnc = DistributedNotificationCenter.default()
        tokens.append(dnc.addObserver(
            forName: NSNotification.Name("com.apple.screenIsLocked"),
            object: nil, queue: nil
        ) { [callbacks] _ in callbacks.withLock { $0.lock }?() })

        tokens.append(dnc.addObserver(
            forName: NSNotification.Name("com.apple.screenIsUnlocked"),
            object: nil, queue: nil
        ) { [callbacks] _ in callbacks.withLock { $0.unlock }?() })

        let nc = NSWorkspace.shared.notificationCenter
        tokens.append(nc.addObserver(
            forName: NSWorkspace.screensDidSleepNotification,
            object: nil, queue: nil
        ) { [callbacks] _ in callbacks.withLock { $0.lock }?() })

        tokens.append(nc.addObserver(
            forName: NSWorkspace.screensDidWakeNotification,
            object: nil, queue: nil
        ) { [callbacks] _ in callbacks.withLock { $0.unlock }?() })
    }

    public func stop() {
        let dnc = DistributedNotificationCenter.default()
        let nc  = NSWorkspace.shared.notificationCenter
        for token in tokens {
            dnc.removeObserver(token)
            nc.removeObserver(token)
            NotificationCenter.default.removeObserver(token)
        }
        tokens = []
        callbacks.withLock { $0 = Callbacks() }
    }
}

#else

/// Linux/other-platform stub — no screen-lock concept; never fires events.
public final class SystemDeviceLockSignalSource: DeviceLockSignalSource {
    public init() {}
    public func start(onLock: @escaping @Sendable () -> Void, onUnlock: @escaping @Sendable () -> Void) {}
    public func stop() {}
}

#endif

// MARK: - DeviceLockObserver

/// Wires a DeviceLockSignalSource to a BWClient.
///
/// On lock:   calls bwClient.lock() — drops vault key from memory + custody.
/// On unlock: calls vaultwardenClient.restoreFromCustody() if a custody store
///            is available — restores the key without a master-password prompt.
///
/// The observer is started during broker bootstrap (after unseal) and stopped
/// on broker shutdown. In --dry-run (E2E) mode, a ManualDeviceLockSignalSource
/// is used so tests can fire lock/unlock events via the wire protocol.
public actor DeviceLockObserver {

    private let source: any DeviceLockSignalSource
    private let bwClient: any BWClient
    private let autoUnlocker: VaultAutoUnlocker?
    private let lockOnScreenLock: Bool
    private var isRunning = false

    /// `autoUnlocker` is the fallback when the custody restore leaves the
    /// vault locked: it reads the Keychain master password behind Touch ID.
    public init(
        source: any DeviceLockSignalSource,
        bwClient: any BWClient,
        autoUnlocker: VaultAutoUnlocker? = nil,
        lockOnScreenLock: Bool = true
    ) {
        self.source   = source
        self.bwClient = bwClient
        self.autoUnlocker = autoUnlocker
        self.lockOnScreenLock = lockOnScreenLock
    }

    /// Start observing. Idempotent.
    public func start() {
        guard !isRunning else { return }
        isRunning = true
        source.start(
            onLock: { [self] in
                Task { await self.handleLock() }
            },
            onUnlock: { [self] in
                Task { await self.handleUnlock() }
            }
        )
    }

    /// Stop observing and release OS resources. Idempotent.
    public func stop() {
        guard isRunning else { return }
        isRunning = false
        source.stop()
    }

    // MARK: - Event handlers

    /// Screen locked — drop the vault key from memory ONLY.
    /// The custody store is preserved so device-unlock can restore the key
    /// without a master-password prompt.
    private func handleLock() async {
        guard lockOnScreenLock else { return }
        do {
            try await bwClient.lockMemoryOnly()
        } catch {
            BrokerWarning.emit("the screen locked but the vault key was NOT dropped: \(error)")
        }
    }

    /// Screen unlocked — try to restore the key from custody.
    ///
    /// On macOS: AppleKeychainCustody makes the key inaccessible while the
    /// screen is locked, so restoreFromCustody() will succeed once unlocked.
    /// No-op if the vault was not persisted or the custody load fails.
    private func handleUnlock() async {
        if let prod = bwClient as? ProductionBWClient {
            await prod.restorePersistedKey()
        }
        if let autoUnlocker {
            await autoUnlocker.unlockIfLocked()
        }
    }
}
