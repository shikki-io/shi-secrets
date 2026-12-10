// HankoCutoverTests: the move from the legacy launchd job to hankod, against a
// scratch home and a recording launchctl. launchd itself is never touched.
//
// kagami-scope: ShiSecretsE2ETests

import CoreKit
import CoreKitTestSupport
import Foundation
import ShiSecrets
import Testing

@Suite("hanko cut-over")
struct HankoCutoverTests {

    private struct Fixture {
        let home: URL
        let hankod: URL
        let legacy: String
        let hankoPlist: String
        let calls = LockedState<[[String]]>([])

        func cutover(serving: Bool) -> HankoCutover {
            HankoCutover(
                home: home.path, hankod: hankod.path, uid: 501,
                launchctl: { [calls] arguments in
                    calls.withLock { $0.append(arguments) }
                    return 0
                },
                isServing: { serving }
            )
        }
    }

    private func fixture() throws -> Fixture {
        let home = try TestScratch.forPackage().makeScratchDir(scope: "cutover")
        let legacy = BrokerdLaunchPlan.canonicalPlist(home: home.path)
        try FileManager.default.createDirectory(
            at: URL(filePath: legacy).deletingLastPathComponent(), withIntermediateDirectories: true)
        let job = HankoCutover.Job(
            label: BrokerdLaunchPlan.label,
            programArguments: ["core", "--socket", "the-socket"],
            environmentVariables: nil, keepAlive: true, runAtLoad: true, throttleInterval: 60,
            standardOutPath: nil, standardErrorPath: nil
        )
        try PropertyListEncoder().encode(job).write(to: URL(filePath: legacy))
        let hankod = home.appending(component: "hankod")
        FileManager.default.createFile(atPath: hankod.path, contents: Data(), attributes: [.posixPermissions: 0o755])
        return Fixture(
            home: home, hankod: hankod, legacy: legacy,
            hankoPlist: BrokerdLaunchPlan.canonicalPlist(home: home.path, label: HankoCutover.label)
        )
    }

    @Test("the new job keeps the socket argument and is KeepAlive; planning writes nothing")
    func plan() throws {
        let f = try fixture()
        let job = try f.cutover(serving: true).job()
        #expect(job.programArguments == [f.hankod.path, "--socket", "the-socket"])
        #expect(job.keepAlive)
        _ = try f.cutover(serving: true).plan()
        #expect(!FileManager.default.fileExists(atPath: f.hankoPlist))
        #expect(f.calls.withLock { $0 }.isEmpty)
    }

    @Test("when hankod answers, the legacy plist is retired, not deleted")
    func applies() async throws {
        let f = try fixture()
        let retired = try await f.cutover(serving: true).apply()
        #expect(FileManager.default.fileExists(atPath: retired))
        #expect(!FileManager.default.fileExists(atPath: f.legacy))
        #expect(FileManager.default.fileExists(atPath: f.hankoPlist))
        #expect(f.calls.withLock { $0.map(\.first) } == ["bootout", "bootstrap"])
    }

    @Test("when hankod does not answer, the legacy job is loaded again and nothing is retired")
    func rollsBack() async throws {
        let f = try fixture()
        await #expect(throws: HankoCutover.Failure.rolledBack("hankod did not answer")) {
            _ = try await f.cutover(serving: false).apply()
        }
        #expect(FileManager.default.fileExists(atPath: f.legacy))
        #expect(!FileManager.default.fileExists(atPath: f.hankoPlist))
        #expect(f.calls.withLock { $0.last }?.last == f.legacy)
    }

    @Test("without hankod installed nothing is changed")
    func missingBinary() async throws {
        let f = try fixture()
        try FileManager.default.removeItem(at: f.hankod)
        await #expect(throws: HankoCutover.Failure.self) { _ = try await f.cutover(serving: true).apply() }
        #expect(f.calls.withLock { $0 }.isEmpty)
    }
}
