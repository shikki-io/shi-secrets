// kagami-scope: ShiSecretsBrokerdTests
import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Records which signal asked the daemon to stop and which process sent it.
///
/// The log used to say only "accept loop exited", so nobody could tell a
/// `launchctl bootout` from a logout from a rebuild script. The handler is
/// installed with `SA_SIGINFO` so the kernel hands over the sender pid.
public enum StopSignal {

    /// What the handler saw. Written from the signal handler, read once at stop.
    public struct Record: Sendable, Equatable {
        public let signal: Int32
        public let senderPid: Int32
    }

    private struct Slot: @unchecked Sendable {
        var signal: Int32 = 0
        var senderPid: Int32 = 0
    }

    private nonisolated(unsafe) static var slot = Slot()

    /// The recorded stop request, if any signal arrived.
    public static var recorded: Record? {
        slot.signal == 0 ? nil : Record(signal: slot.signal, senderPid: slot.senderPid)
    }

    /// Clears the record. Tests only.
    public static func reset() { slot = Slot() }

    /// Installs SIGTERM and SIGINT handlers that record the sender, then call
    /// `onStop` on an unstructured task.
    public static func install(onStop: @escaping @Sendable () -> Void) {
        stopCallback = onStop
        for sig in [SIGTERM, SIGINT] {
            var action = sigaction()
            action.__sigaction_u.__sa_sigaction = { signal, info, _ in
                StopSignal.slot.signal = signal
                StopSignal.slot.senderPid = info?.pointee.si_pid ?? 0
                StopSignal.stopCallback?()
            }
            action.sa_flags = SA_SIGINFO
            sigemptyset(&action.sa_mask)
            sigaction(sig, &action, nil)
        }
    }

    private nonisolated(unsafe) static var stopCallback: (@Sendable () -> Void)?

    /// One log line naming the signal, the sender pid and the sender's program.
    public static func describe(
        _ record: Record?,
        processName: (Int32) -> String? = StopSignal.liveProcessName
    ) -> String {
        guard let record else {
            return "shikki-secrets-brokerd: stop requested without a signal (accept loop ended on its own)"
        }
        let name = signalName(record.signal)
        if record.senderPid <= 0 {
            return "shikki-secrets-brokerd: stop requested by \(name), sender unknown (kernel or same process)"
        }
        let program = processName(record.senderPid) ?? "unknown program"
        return "shikki-secrets-brokerd: stop requested by \(name) from pid \(record.senderPid) (\(program))"
    }

    public static func signalName(_ signal: Int32) -> String {
        switch signal {
        case SIGTERM: return "SIGTERM"
        case SIGINT: return "SIGINT"
        default: return "signal \(signal)"
        }
    }

    /// Path of a live process, or nil when it is gone or unreadable.
    public static func liveProcessName(_ pid: Int32) -> String? {
        #if canImport(Darwin)
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
        #else
        return nil
        #endif
    }
}
