import CoreKit
import CoreKitTestSupport
import Foundation
import Testing
import ShiSecretsKit

/// StatusReportsLockAndLastExitTests: `shi secrets status` says whether the vault
/// is locked and why, why the daemon last stopped, and whether rotation has run.
@Suite("shi secrets status report")
struct StatusReportsLockAndLastExitTests {

    private let epoch = Date(timeIntervalSince1970: 1_800_000_000)

    private func report(
        locked: Bool? = false,
        reason: String? = nil,
        sealed: SealedState? = nil,
        lastExit: LastExit? = nil,
        rotation: RotationHeartbeat? = nil
    ) -> SecretsStatusReport {
        SecretsStatusReport(
            brokerSocket: "/run/x.sock", brokerReachable: true, backendReachable: true,
            locked: locked, lockReason: reason, custodyBackend: "macOS Keychain",
            sealed: sealed, lastExit: lastExit, rotation: rotation
        )
    }

    @Test("locked vault prints LOCKED with the reason")
    func locked() {
        let text = report(locked: true, reason: "screen locked").lines().joined(separator: "\n")
        #expect(text.contains("Vault         : LOCKED (screen locked)"))
    }

    @Test("unlocked vault names the custody backend")
    func unlocked() {
        #expect(report(locked: false).lines().contains("Vault         : unlocked via macOS Keychain"))
    }

    @Test("an unreachable broker prints unknown, not a guess")
    func unknown() {
        let text = report(locked: nil, rotation: nil).lines().joined(separator: "\n")
        #expect(text.contains("Vault         : unknown"))
        #expect(text.contains("Rotation      : unknown"))
    }

    @Test("last exit shows the sender line and the time")
    func lastExit() {
        let exit = LastExit(at: epoch, summary: "stop requested by SIGTERM from pid 1 (/sbin/launchd)")
        let text = report(lastExit: exit).lines().joined(separator: "\n")
        #expect(text.contains("Last exit     : stop requested by SIGTERM from pid 1 (/sbin/launchd) at"))
        #expect(report(lastExit: nil).lines().contains("Last exit     : none recorded"))
    }

    @Test("sealed state is shown with its attempts and reason")
    func sealed() {
        let state = SealedState(reason: "vault credentials not seeded", since: epoch, attempts: 7)
        let text = report(sealed: state).lines().joined(separator: "\n")
        #expect(text.contains("Sealed        : since"))
        #expect(text.contains("7 attempt(s): vault credentials not seeded"))
    }

    @Test("rotation: never run, ran ok, and ran failed")
    func rotation() {
        let never = report(rotation: RotationHeartbeat(scheduledJobs: 4, lastRun: nil, lastOk: nil, lastError: nil))
        #expect(never.lines().contains("Rotation      : 4 job(s) on a clock, never run yet"))
        let ok = report(rotation: RotationHeartbeat(scheduledJobs: 4, lastRun: epoch, lastOk: true, lastError: nil))
        #expect(ok.lines().joined(separator: "\n").contains("last run 2027-01-15T08:00:00Z ok"))
        let bad = report(rotation: RotationHeartbeat(scheduledJobs: 4, lastRun: epoch, lastOk: false, lastError: "boom"))
        #expect(bad.lines().joined(separator: "\n").contains("FAILED: boom"))
    }

    @Test("--json is stable snake_case with sorted keys and carries the same facts")
    func json() throws {
        let text = try report(
            locked: true, reason: "screen locked",
            lastExit: LastExit(at: epoch, summary: "x"),
            rotation: RotationHeartbeat(scheduledJobs: 4, lastRun: epoch, lastOk: true, lastError: nil)
        ).json()
        let decoded = try JSONCodec(flavour: .snakeCase).decode(SecretsStatusReport.self, from: Data(text.utf8))
        #expect(decoded.brokerReachable)
        #expect(decoded.lockReason == "screen locked")
        #expect(decoded.rotation?.scheduledJobs == 4)
        let keys = text.components(separatedBy: "\n").compactMap { $0.split(separator: "\"").dropFirst().first.map(String.init) }
        #expect(keys.prefix(3) == ["backend_reachable", "broker_reachable", "broker_socket"])
    }

    @Test("the report never carries a secret-shaped field")
    func noSecrets() throws {
        let text = try report(locked: true).json().lowercased()
        #expect(!text.contains("password"))
        #expect(!text.contains("token"))
    }

    @Test("run-state files round-trip through disk")
    func roundTrip() throws {
        let dir = try TestScratch.forPackage().makeScratchDir(scope: "status-roundtrip")
        let url = dir.appending(component: "lastexit")
        try LastExit(at: epoch, summary: "s").write(to: url)
        #expect(LastExit.read(from: url) == LastExit(at: epoch, summary: "s"))
        #expect(SealedState.read(from: dir.appending(component: "missing")) == nil)
    }
}
