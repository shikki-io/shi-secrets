// kagami-scope: ShiSecretsE2ETests

import Foundation
import ShellKit
import ShiSecretsClient
import Testing

/// ReEncryptLegacyE2ETests: a vault holding legacy plaintext items comes out of
/// the safe re-encrypt with plaintext=0 and errors=0, and the items decrypt (R6).
/// Real broker binary against FakeVaultwardenServer.
@Suite("ReEncryptLegacyE2ETests", .serialized, .timeLimit(.minutes(4)))
struct ReEncryptLegacyE2ETests {

    static let password = "LegacyMasterPw99!" // shi-doctor: secret-scan exempt — test fixture
    static let email = "legacy@e2e.local"

    @Test("audit, dry run, apply: plaintext 3 to 0, errors 0, items read back, backup kept in the broker's HOME")
    func legacyVaultComesOutClean() async throws {
        let sandbox = try BrokerSandbox(scope: "reencrypt-legacy")
        defer { sandbox.cleanUp() }
        let socketPath = sandbox.makeSocketPath()

        let server = try FakeVaultwardenServer(
            clientID: "e2e-legacy-id", clientSecret: "e2e-legacy-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            masterPassword: Self.password, email: Self.email
        )
        try await server.start()
        defer { server.stop() }
        for i in 1...3 { _ = server.seedPlaintextCipher(name: "legacy-\(i)", notes: "legacy-value-\(i)") }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        let env = sandbox.brokerEnvironment(
            clientID: "e2e-legacy-id", clientSecret: "e2e-legacy-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            vaultPort: server.port, socketPath: socketPath
        )
        let broker = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: env)
        defer { _ = broker.terminate() }
        try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 15)

        let client = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath), agentToken: nil)
        try await client.vaultUnlock(masterPassword: Self.password, email: Self.email)

        let before = try await client.vaultAudit()
        #expect(before.overall.total == 3)
        #expect(before.overall.plaintext == 3)

        let dry = try await client.vaultReencryptSafe(apply: false)
        #expect(dry.reencrypted == 3)
        #expect(dry.expectedFailures == 0)
        let untouched = try await client.vaultAudit()
        #expect(untouched.overall == before.overall, "a dry run writes nothing")

        let applied = try await client.vaultReencryptSafe(apply: true)
        #expect(applied.succeeded)
        #expect(applied.backupVerified && applied.restoreTestedOnCopy)

        let after = try await client.vaultAudit()
        #expect(after.overall.plaintext == 0)
        #expect(after.overall.errors == 0)
        #expect(after.overall.encrypted == 3)
        try server.assertCiphersAreEncrypted()
        let value = try await client.get(name: "legacy-2")
        #expect(value == "legacy-value-2")

        let backup = try #require(applied.backupPath)
        #expect(backup.hasPrefix(sandbox.home), "test runs never write backups into the real home")
    }

    @Test("--help lists --rehearse-copy and exits without starting a daemon")
    func help() async throws {
        let sandbox = try BrokerSandbox(scope: "brokerd-help")
        defer { sandbox.cleanUp() }
        let socketPath = sandbox.makeSocketPath()
        let output = sandbox.directory.appending(component: "help.out")
        let process = try DetachedProcess(
            [try await VaultCustodyE2ETests.resolveBinary(), "--help", "--dry-run", "--socket", socketPath],
            environment: ["HOME": sandbox.home],
            output: .file(output)
        )
        defer { _ = process.terminate() }
        let deadline = Date().addingTimeInterval(20)
        while process.isRunning, Date() < deadline {
            try await Task.sleep(for: .milliseconds(100))
        }
        try #require(!process.isRunning, "--help must exit, not serve")
        #expect(await process.exitCode() == 0)
        #expect(try String(contentsOf: output, encoding: .utf8).contains("--rehearse-copy"))
        #expect(!FileManager.default.fileExists(atPath: socketPath))
    }

    @Test("--rehearse-copy reports counts from a copy and leaves the server untouched")
    func rehearsalNeverWritesTheServer() async throws {
        let sandbox = try BrokerSandbox(scope: "rehearse-copy")
        defer { sandbox.cleanUp() }
        let output = sandbox.directory.appending(component: "rehearsal.out")
        let passwordFile = sandbox.directory.appending(component: "pw")
        try Self.password.write(to: passwordFile, atomically: true, encoding: .utf8)

        let server = try FakeVaultwardenServer(
            clientID: "e2e-copy-id", clientSecret: "e2e-copy-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            masterPassword: Self.password, email: Self.email
        )
        try await server.start()
        defer { server.stop() }
        for i in 1...2 { _ = server.seedPlaintextCipher(name: "copy-name-\(i)", notes: "copy-value-\(i)") }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        let env = sandbox.brokerEnvironment(
            clientID: "e2e-copy-id", clientSecret: "e2e-copy-secret-xxxx", vaultPort: server.port // shi-doctor: secret-scan exempt — test fixture
        )
        let process = try DetachedProcess(
            ["sh", "-c", "\"$0\" --rehearse-copy --dry-run --email \"$1\" --password-stdin < \"$2\"",
             binaryPath, Self.email, passwordFile.path],
            environment: env,
            output: .file(output)
        )
        let code = await process.exitCode()
        let text = try String(contentsOf: output, encoding: .utf8)

        #expect(code == 0, "output: \(text)")
        #expect(text.contains("all: total=2 plaintext=2 encrypted=0 errors=0"))
        #expect(text.contains("all: total=2 plaintext=0 encrypted=2 errors=0"))
        #expect(!text.contains("copy-name") && !text.contains("copy-value"))
        #expect(throws: (any Error).self, "the server still holds the plaintext items") {
            try server.assertCiphersAreEncrypted()
        }
    }
}
