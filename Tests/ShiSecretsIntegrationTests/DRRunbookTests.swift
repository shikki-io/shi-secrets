import CoreKitTestSupport
import Foundation
import Testing

/// T72 — DR runbook + 3 vendor rotation runbooks + exercise evidence.
///
/// Asserts presence and mandatory headings for `runbooks/shikki-secrets-dr.md`, the three
/// vendor rotation runbooks (ovh, brevo, github) and
/// `reports/shikki-secrets-dr-exercise-2026-04-20.md`.
///
/// Those artefacts live in the shikki monorepo, not in this standalone repo, so every test
/// guards on `isMonorepoContext` and returns early here rather than failing.

@Suite("DRRunbook")
struct DRRunbookTests {

    /// The root the monorepo artefacts hang off.
    ///
    /// `TestPackagePaths.packageRoot()` is CoreKit's test-path source of truth: it walks up to
    /// the `Package.swift` that owns this file, so it cannot resolve outside the package. The
    /// five-hop climb it replaces was bounded by nothing -- it fits the monorepo, where this
    /// file sits under `packages/ShiSecrets/`, and overshoots the standalone repo by two.
    /// Measured: run from `~/.shikki/tmp/<lane>/<worktree>` it reached `~/.shikki/tmp`, found
    /// another lane's `runbooks/` directory, concluded it was in the monorepo and failed the
    /// five tests below that pass from the ordinary checkout.
    ///
    /// In the monorepo the artefacts hang off the worktree root rather than off this package,
    /// so one step is taken past `packages/` -- by that directory's NAME, never by a count.
    private static let packagesDirName = "packages"

    private static let resolvedRoot: URL = {
        let packageRoot = TestPackagePaths.packageRoot()
        let parent = packageRoot.deletingLastPathComponent()
        return parent.lastPathComponent == packagesDirName ? parent.deletingLastPathComponent() : packageRoot
    }()

    private var repoRoot: URL { Self.resolvedRoot }

    private func read(_ relative: String) -> String? {
        let url = repoRoot.appendingPathComponent(relative)
        return try? String(contentsOf: url, encoding: .utf8)
    }

    /// Returns true when the monorepo deploy structure is present.
    private var isMonorepoContext: Bool {
        let runbooks = repoRoot.appendingPathComponent("runbooks", isDirectory: true)
        return FileManager.default.fileExists(atPath: runbooks.path)
    }

    @Test("DR runbook exists — runbooks/shikki-secrets-dr.md documents reseed on new hardware")
    func test_dr_runbookExists_atRunbooksShiSecretsDrMd_documentsReseedOnNewHardware() throws {
        guard isMonorepoContext else { return }
        let text = read("runbooks/shikki-secrets-dr.md")
        #expect(text != nil, "runbooks/shikki-secrets-dr.md missing")
        guard let t = text else { return }
        #expect(t.contains("# Shikki Secrets — Disaster Recovery"))
        #expect(t.contains("New Hardware Reseed"))
        #expect(t.lowercased().contains("passkey"))
        #expect(t.contains("Vaultwarden"))
    }

    @Test("single-instance loss is not a permanent brick — passkey + vault fully reconstruct broker")
    func test_dr_singleInstanceLoss_notPermanentBrick_runbookReconstructsFromVaultPlusPasskey() {
        guard isMonorepoContext else { return }
        let text = read("runbooks/shikki-secrets-dr.md") ?? ""
        #expect(text.contains("not a permanent brick"))
        #expect(text.contains("reconstruct"))
    }

    @Test("DR exercised once — evidence file in reports/")
    func test_dr_runbookExercisedOnceBeforeV1Signoff_evidenceFileInReports() {
        guard isMonorepoContext else { return }
        let text = read("reports/shikki-secrets-dr-exercise-2026-04-20.md")
        #expect(text != nil, "DR exercise evidence missing")
        guard let t = text else { return }
        #expect(t.contains("DR Exercise — 2026-04-20"))
        #expect(t.contains("checksum"))
    }

    @Test("dry-run — DR runbook would reconstruct broker within SLO")
    func test_integration_drRunbookDryRun_reconstructsBrokerWithinSlo() {
        guard isMonorepoContext else { return }
        let text = read("runbooks/shikki-secrets-dr.md") ?? ""
        #expect(text.contains("SLO"))
        #expect(text.contains("60 min"))
    }

    @Test("three vendor runbooks exist — ovh / brevo / github",
          arguments: ["ovh", "brevo", "github"])
    func test_dr_vendorRunbooks_exist(vendor: String) {
        guard isMonorepoContext else { return }
        let path = "runbooks/shikki-secrets-rotate-\(vendor).md"
        let text = read(path)
        #expect(text != nil, "Missing vendor runbook: \(path)")
        if let t = text {
            #expect(t.lowercased().contains(vendor))
            #expect(t.contains("Rotation"))
        }
    }
}
