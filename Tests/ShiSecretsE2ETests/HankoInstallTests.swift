// kagami-scope: ShiSecretsE2ETests

import CoreKitTestSupport
import Foundation
import ShiSecrets
import ShiSecretsKit
import Testing

@Suite("hanko install")
struct HankoInstallTests {

    private struct Fixture {
        let home: URL
        let build: URL
        var install: HankoInstall { HankoInstall(source: build, home: home.path) }
        func installed(_ name: String) -> URL { SecretsPaths.installedBinary(name, home: home.path) }
    }

    private func executable(at url: URL, contents: String) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(contents.utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    private func fixture(withCore: Bool = true) throws -> Fixture {
        let root = try TestScratch.forPackage().makeScratchDir(scope: "hanko-install")
        let fixture = Fixture(home: root.appending(component: "home"), build: root.appending(component: "build"))
        for name in HankoInstall.binaries {
            try executable(at: fixture.build.appending(component: name), contents: "new \(name)")
        }
        if withCore {
            try executable(at: fixture.installed("shikki-secrets-brokerd"), contents: "live core")
        }
        return fixture
    }

    @Test("planning writes nothing")
    func plan() throws {
        let f = try fixture()
        #expect(try f.install.plan().map(\.destination) == HankoInstall.binaries.map(f.installed))
        #expect(!FileManager.default.fileExists(atPath: f.installed("hankod").path))
    }

    @Test("apply installs executables, replaces an older one, and leaves the daemon core alone")
    func apply() throws {
        let f = try fixture()
        try executable(at: f.installed("hankod"), contents: "old hankod")

        try f.install.apply()

        for name in HankoInstall.binaries {
            #expect(try Data(contentsOf: f.installed(name)) == Data("new \(name)".utf8))
            #expect(FileManager.default.isExecutableFile(atPath: f.installed(name).path))
        }
        #expect(try Data(contentsOf: f.installed("shikki-secrets-brokerd")) == Data("live core".utf8))
    }

    @Test("a missing build product changes nothing")
    func notBuilt() throws {
        let f = try fixture()
        let missing = f.build.appending(component: "hanko-mcp")
        try FileManager.default.removeItem(at: missing)

        #expect(throws: HankoInstall.Failure.notBuilt(missing.path)) { try f.install.apply() }
        #expect(!FileManager.default.fileExists(atPath: f.installed("hankod").path))
    }

    @Test("without a daemon core hankod would not start, so nothing is installed")
    func noCore() throws {
        let f = try fixture(withCore: false)

        #expect(throws: HankoInstall.Failure.self) { try f.install.apply() }
        #expect(!FileManager.default.fileExists(atPath: f.installed("hankod").path))
    }

    @Test("the verb is a dry run unless told to apply")
    func verbDefaultsToDryRun() throws {
        let f = try fixture()

        #expect(HankoInstall.runCommand(arguments: ["--from", f.build.path], home: f.home.path) == 0)
        #expect(!FileManager.default.fileExists(atPath: f.installed("hankod").path))
        #expect(HankoInstall.runCommand(arguments: ["--from", f.build.path, "--apply"], home: f.home.path) == 0)
        #expect(FileManager.default.fileExists(atPath: f.installed("hankod").path))
    }
}
