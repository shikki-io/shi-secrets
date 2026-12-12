import CoreKit
import CoreKitTestSupport
import Foundation
import Testing
import ShiSecrets
import ShiSecretsKit

/// CanonicalPlistPathTests: `brokerd start` and `stop` use the ONE plist launchd
/// loads (~/Library/LaunchAgents) and retire the stale ~/.shikki copy.
@Suite("brokerd canonical plist path")
struct CanonicalPlistPathTests {

    private let home = URL(filePath: PathVocabulary.filesystemRoot).appending(components: "Users", "x")
    private let plist = "io.shikki.secrets-brokerd.plist"

    @Test("canonical plist is the LaunchAgents one launchd loads")
    func canonical() {
        #expect(BrokerdLaunchPlan.canonicalPlist(home: home.path)
            == home.appending(components: "Library", "LaunchAgents", plist).path)
    }

    @Test("the stale copy lives under the shikki home and is a different path")
    func stale() {
        #expect(BrokerdLaunchPlan.staleCopy(home: home.path)
            == SecretsPaths.launchAgents(home: home.path).appending(component: plist).path)
        #expect(BrokerdLaunchPlan.staleCopy(home: home.path) != BrokerdLaunchPlan.canonicalPlist(home: home.path))
    }

    @Test("start and stop target the gui domain, not the deprecated load/unload")
    func domains() {
        #expect(BrokerdLaunchPlan.domain(uid: 501) == "gui/501")
        #expect(BrokerdLaunchPlan.target(uid: 501) == "gui/501/io.shikki.secrets-brokerd")
    }

    @Test("retiring renames the stale copy, keeps its bytes, and reports the new path")
    func retiresStale() throws {
        let home = try TestScratch.forPackage().makeScratchDir(scope: "canonical-plist")
        let staleDir = SecretsPaths.launchAgents(home: home.path)
        try FileManager.default.createDirectory(at: staleDir, withIntermediateDirectories: true)
        let stale = BrokerdLaunchPlan.staleCopy(home: home.path)
        try Data("stale".utf8).write(to: URL(fileURLWithPath: stale))

        let moved = BrokerdLaunchPlan.retireStaleCopy(home: home.path, now: Date(timeIntervalSince1970: 0))

        #expect(moved?.contains(".RETIRED-") == true)
        #expect(!FileManager.default.fileExists(atPath: stale))
        let kept = try Data(contentsOf: URL(fileURLWithPath: try #require(moved)))
        #expect(kept == Data("stale".utf8))
    }

    @Test("nothing to retire when no stale copy exists")
    func nothingToRetire() throws {
        let home = try TestScratch.forPackage().makeScratchDir(scope: "canonical-plist-none")
        #expect(BrokerdLaunchPlan.retireStaleCopy(home: home.path) == nil)
    }
}
