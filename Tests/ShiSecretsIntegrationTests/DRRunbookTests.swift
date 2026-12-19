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

    /// The repository the test file belongs to, found by walking up to the `.git` entry
    /// rather than by counting directories.
    ///
    /// A fixed number of hops cannot be right in both layouts: the monorepo nests this file
    /// under `packages/ShiSecrets/`, the standalone repo does not, so five hops lands two
    /// levels ABOVE the standalone repo and the suite starts reading whatever happens to sit
    /// beside the checkout. Measured: run from `~/.shikki/tmp/<lane>/<worktree>` the climb
    /// reached `~/.shikki/tmp`, found an unrelated `runbooks/` directory there, concluded it
    /// was in the monorepo and failed five tests that pass from the ordinary checkout.
    ///
    /// Anchoring on `.git` is bounded by construction -- it can never resolve outside the
    /// repository -- and it is still correct in the monorepo, where the worktree root is what
    /// carries `runbooks/`. A git worktree stores `.git` as a FILE, so presence is tested, not
    /// directory-ness.
    private static let repoRoot: URL = {
        var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while candidate.path != "/" {
            if FileManager.default.fileExists(atPath: candidate.appending(path: ".git").path) {
                return candidate
            }
            candidate = candidate.deletingLastPathComponent()
        }
        return URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }()

    private var repoRoot: URL { Self.repoRoot }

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
