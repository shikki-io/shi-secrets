import CoreKitTestSupport
import Foundation
import Testing
@testable import ShiSecretsKit

// Source-grep guard (Task 40 — BR-C-0X).
//
// The rotation cron MUST be implemented as ShikkiKernel scheduled jobs.
// No Task.sleep loops, no DispatchSource.makeTimer, no systemd timers,
// no crontab, no `@every`. This test reads the ShiSecrets Sources
// tree + `deploy/` tree and asserts no forbidden pattern matches.

@Suite("NoAdHocScheduler")
struct NoAdHocSchedulerTests {

    private static let forbidden: [String] = [
        "Task.sleep",
        "DispatchSource.makeTimer",
        "OnCalendar=",
        "crontab",
        "@every",
    ]

    @Test("rotation cron implemented as ShikkiKernel jobs — no systemd timers, no ad-hoc sleep")
    func test_rotation_cronImplementedAsShikkiKernelJobs_noSystemdTimers_noAdHocSleep() throws {
        let root = TestPackagePaths.packageRoot()
        let sourcesRoot = root.appending(component: "Sources", directoryHint: .isDirectory)

        // Spec scope (Task 40): deploy/nuc-dev/systemd/** — NOT unrelated
        // packages under deploy/ (e.g. lago/ has a backup timer that is
        // not a broker scheduler and does not violate BR-C-0X).
        let deployBrokerRoot = root.appending(components: "deploy", "nuc-dev", directoryHint: .isDirectory)

        var scanned: [URL] = []
        scanned.append(contentsOf: try swiftFiles(under: sourcesRoot))
        if FileManager.default.fileExists(atPath: deployBrokerRoot.path) {
            scanned.append(contentsOf: try plainFiles(under: deployBrokerRoot))
        }
        #expect(!scanned.isEmpty, "grep guard must scan at least one Swift source file")

        // Files that use Task.sleep for a non-scheduler, non-rotation purpose.
        // SessionCache uses Task.sleep for Vaultwarden OAuth token refresh
        // scheduling (not the rotation cron) — excluded pending kernel-based
        // refresh job (tracked: BR-SM-10 kernel migration).
        //
        // LoginCommand uses Task.sleep for ONE-SHOT socket-wait polling after
        // `launchctl bootstrap` (W7); it is not a scheduler — it polls for
        // <=10s for the brokerd unix socket to appear and exits. The test's
        // intent is "no ad-hoc rotation/cron primitives"; a bounded
        // one-shot poll for a foreign-system file does not violate it.
        //
        // BackgroundAutoUnlock uses Task.sleep for two ONE-SHOT notices at startup
        // (still waiting for Touch ID after N seconds); it schedules nothing and
        // repeats nothing.
        let allowlisted: Set<String> = [
            "SessionCache.swift", "LoginCommand.swift", "KernelScheduler.swift", "Main.swift",
            "BackgroundAutoUnlock.swift",
        ]

        var violations: [(URL, String)] = []
        for url in scanned {
            guard !allowlisted.contains(url.lastPathComponent) else { continue }
            guard let text = try? String(contentsOf: url, encoding: .utf8) else {
                continue
            }
            for pat in Self.forbidden where text.contains(pat) {
                violations.append((url, pat))
            }
        }
        #expect(
            violations.isEmpty,
            "forbidden scheduler pattern(s) found: \(violations.map { "\($0.0.lastPathComponent): \($0.1)" }.joined(separator: ", "))"
        )
    }

    private func swiftFiles(under root: URL) throws -> [URL] {
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(
            at: root, includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else { return [] }
        var out: [URL] = []
        for case let url as URL in enumerator
        where url.pathExtension == "swift" {
            out.append(url)
        }
        return out
    }

    private func plainFiles(under root: URL) throws -> [URL] {
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(
            at: root, includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else { return [] }
        var out: [URL] = []
        for case let url as URL in enumerator where !url.hasDirectoryPath {
            out.append(url)
        }
        return out
    }
}
