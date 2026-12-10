// SecretsBrokerdCommand — `shi secrets brokerd <start|stop|status>`
//
// Bug 3 fix: v0.1.0 had `brokerd start` attempting `swift build --product
// shikki-secrets-brokerd` which always failed ("no product named") because the
// product doesn't exist inside the plugin's standalone SPM package.
//
// CORRECT behavior (production):
//   start  — check ~/.shikki/bin/shikki-secrets-brokerd; if present, bootstrap the
//             launchd plist via `launchctl bootstrap gui/<uid> <plist>`. NEVER call swift build.
//             If the binary is missing, surface "binary missing — reinstall via
//             `shi pickup shi-secrets`" and exit 1.
//   stop   — `launchctl bootout gui/<uid>/io.shikki.secrets-brokerd`
//   status — `launchctl list io.shikki.secrets-brokerd`
//
// Canonical label: io.shikki.secrets-brokerd (product domain, operator mandate 2026-06-24).
// Supersedes: eu.fj-studios.shikki.secrets-brokerd (deprecated org-namespace label).
//
// The ONE canonical plist is the one launchd actually loads and the shikki
// installer renders (LaunchAgentManager.plistURL):
//   ~/Library/LaunchAgents/io.shikki.secrets-brokerd.plist   (macOS)
// A copy under ~/.shikki/LaunchAgents/ is stale and is retired on start: it
// carried the old KeepAlive and reverted the live fix whenever it was loaded.
//   ~/.config/systemd/user/shikki-secrets-brokerd.service    (Linux)
//
// NEVER call `swift build` — that is a dev-pipeline concern. The pre-built
// binary is installed by `shi pickup shi-secrets` into ~/.shikki/bin/.

import ShiSecretsKit
import CoreKit
import Foundation

public struct SecretsBrokerdCommand {

    public let action: String

    public init(action: String) {
        self.action = action
    }

    // MARK: - Constants

    private var binaryPath: String {
        "\(NSHomeDirectory())/.shikki/bin/shikki-secrets-brokerd"
    }

    private var activeLabel: String { BrokerdLaunchPlan.activeLabel(home: NSHomeDirectory()) }

    private var plistPath: String { BrokerdLaunchPlan.canonicalPlist(home: NSHomeDirectory(), label: activeLabel) }

    // MARK: - run()

    public func run() async throws -> Int32 {
        switch action {
        case "start":
            return runStart()
        case "stop":
            return runStop()
        case "status":
            return runStatus()
        default:
            fputs("Unknown brokerd action: \(action). Try: start, stop, status\n", stderr)
            return 1
        }
    }

    // MARK: - start

    private func runStart() -> Int32 {
        // NEVER call swift build — that's the dev-pipeline, not production.
        // Binary must have been installed by `shi pickup shi-secrets`.
        guard FileManager.default.fileExists(atPath: binaryPath) else {
            fputs(
                """
                ERROR: shikki-secrets-brokerd binary not found at \(binaryPath)
                Reinstall via: shi pickup shi-secrets
                (Do NOT attempt `swift build` — the pre-built binary ships via shi pickup.)
                """,
                stderr
            )
            return 1
        }

        guard FileManager.default.fileExists(atPath: plistPath) else {
            fputs(
                """
                ERROR: launchd plist not found at \(plistPath)
                Run `shi secrets setup install` first to register the daemon.
                """,
                stderr
            )
            return 1
        }

        if let retired = BrokerdLaunchPlan.retireStaleCopy(home: NSHomeDirectory()) {
            print("Retired the stale plist copy: \(retired)")
        }
        var result = shell("launchctl", "bootstrap", BrokerdLaunchPlan.domain(uid: getuid()), plistPath)
        if result != 0 {
            // Already bootstrapped: start the loaded job instead.
            result = shell("launchctl", "kickstart", BrokerdLaunchPlan.target(uid: getuid(), label: activeLabel))
        }
        if result == 0 {
            print("shikki-secrets-brokerd started (launchd plist bootstrapped).")
        } else {
            fputs("ERROR: launchctl bootstrap failed (exit \(result)). Check Console.app for details.\n", stderr)
        }
        return result
    }

    // MARK: - stop

    private func runStop() -> Int32 {
        guard FileManager.default.fileExists(atPath: plistPath) else {
            fputs("ERROR: launchd plist not found at \(plistPath). Nothing to stop.\n", stderr)
            return 1
        }
        let result = shell("launchctl", "bootout", BrokerdLaunchPlan.target(uid: getuid(), label: activeLabel))
        if result == 0 {
            print("shikki-secrets-brokerd stopped (operator stop; the daemon logs this launchctl as the sender).")
        } else {
            fputs("ERROR: launchctl bootout failed (exit \(result)).\n", stderr)
        }
        return result
    }

    // MARK: - status

    private func runStatus() -> Int32 {
        let result = shell("launchctl", "list", activeLabel)
        // launchctl list exits 0 if job is loaded (running or stopped),
        // non-zero if not known to launchd.
        if result != 0 {
            fputs("shikki-secrets-brokerd is NOT loaded in launchd.\n", stderr)
            fputs("Run `shi secrets brokerd start` to start it.\n", stderr)
        }
        return result
    }

    // MARK: - Helpers

    /// Runs a shell command with a timeout (default 30s) and returns its exit code.
    /// QG-fix: wraps Process() in a Task with timeout watchdog instead of bare
    /// waitUntilExit() (which can block indefinitely).
    @discardableResult
    private func shell(_ args: String..., timeoutSeconds: TimeInterval = 30) -> Int32 {
        let proc = Process() // shi-doctor: process-bypass exempt — manual deadline-poll watchdog for launchctl/env; no TimedShell equivalent for system daemon management
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        proc.arguments = Array(args)
        do {
            try proc.run()
        } catch {
            fputs("ERROR: Failed to start \(args.joined(separator: " ")): \(error)\n", stderr)
            return 127
        }
        // Timeout watchdog via a background thread — avoids indefinite block.
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while proc.isRunning {
            if Date() > deadline {
                proc.terminate()
                fputs("ERROR: \(args.joined(separator: " ")) timed out after \(Int(timeoutSeconds))s\n", stderr)
                return 1
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return proc.terminationStatus
    }
}

// MARK: - BrokerdLaunchPlan

/// The launchd paths and targets `brokerd start` and `stop` use, as pure
/// functions so a test can pin them without touching launchd.
public enum BrokerdLaunchPlan {

    public static let label = "io.shikki.secrets-brokerd"

    /// `~/Library/LaunchAgents/io.shikki.secrets-brokerd.plist`, the only
    /// directory launchd loads user agents from.
    public static func canonicalPlist(home: String, label: String = BrokerdLaunchPlan.label) -> String {
        URL(filePath: home).appending(components: "Library", "LaunchAgents", "\(label).plist").path
    }

    /// `io.shikki.hankod` once `hanko cutover` has written its plist, else the legacy label.
    public static func activeLabel(home: String, fileManager: FileManager = .default) -> String {
        fileManager.fileExists(atPath: canonicalPlist(home: home, label: HankoCutover.label))
            ? HankoCutover.label
            : label
    }

    /// `~/.shikki/LaunchAgents/io.shikki.secrets-brokerd.plist`, a copy launchd
    /// never loads on its own and that carries a stale KeepAlive.
    public static func staleCopy(home: String) -> String {
        SecretsPaths.launchAgents(home: home).appending(component: "\(label).plist").path
    }

    public static func domain(uid: uid_t) -> String { ["gui", String(uid)].joined(separator: PathVocabulary.wireSeparator) }

    public static func target(uid: uid_t, label: String = BrokerdLaunchPlan.label) -> String {
        [domain(uid: uid), label].joined(separator: PathVocabulary.wireSeparator)
    }

    /// Renames the stale copy to `.RETIRED-<yyyyMMdd>` when it exists. Returns
    /// the new path, or nil when there was nothing to retire.
    @discardableResult
    public static func retireStaleCopy(
        home: String,
        now: Date = Date(),
        fileManager: FileManager = .default
    ) -> String? {
        let stale = staleCopy(home: home)
        guard fileManager.fileExists(atPath: stale) else { return nil }
        let stamp = DateFormatter()
        stamp.dateFormat = "yyyyMMdd"
        stamp.locale = Locale(identifier: "en_US_POSIX")
        let retired = "\(stale).RETIRED-\(stamp.string(from: now))"
        try? fileManager.removeItem(atPath: retired)
        do {
            try fileManager.moveItem(atPath: stale, toPath: retired)
            return retired
        } catch {
            return nil
        }
    }
}
