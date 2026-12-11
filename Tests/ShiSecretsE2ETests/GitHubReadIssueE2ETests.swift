import Foundation
import ShellKit
import ShiSecretsClient
import Testing

/// The real `hanko` binary against a real broker, as a CI step runs it. GitHub is never reached:
/// both cases fail before the request leaves the broker.
@Suite("hanko issue github-read E2E", .serialized, .timeLimit(.minutes(4)))
struct GitHubReadIssueE2ETests {

    private static let clientID = "user.hanko-issue-e2e"
    private static let clientSecret = "hanko-issue-secret" // shi-doctor: secret-scan exempt — a fake server's fixture
    private static let password = "hanko-issue-master-password" // shi-doctor: secret-scan exempt — a fake server's fixture
    private static let email = "hanko-issue@example.invalid"

    private static func hankoBinary() async throws -> String {
        let cwd = FileManager.default.currentDirectoryPath
        _ = try await TimedShellExecutor().run(
            ["swift", "build", "--product", "hanko"], cwd: cwd, env: nil, timeout: 900, stdin: nil
        )
        let path = URL(filePath: cwd).appending(components: ".build", "debug", "hanko").path
        try #require(FileManager.default.fileExists(atPath: path), "hanko was not built")
        return path
    }

    @Test("a failure exits 1 with the reason on stderr and nothing on stdout")
    func failuresLeaveStdoutEmpty() async throws {
        let hanko = try await Self.hankoBinary()
        let broker = try await VaultCustodyE2ETests.resolveBinary()
        let sandbox = try BrokerSandbox(scope: "hanko-issue")
        defer { sandbox.cleanUp() }
        let server = try FakeVaultwardenServer(
            clientID: Self.clientID, clientSecret: Self.clientSecret,
            masterPassword: Self.password, email: Self.email
        )
        try await server.start()
        defer { server.stop() }
        let socketPath = sandbox.makeSocketPath()
        let environment = sandbox.brokerEnvironment(
            clientID: Self.clientID, clientSecret: Self.clientSecret,
            vaultPort: server.port, socketPath: socketPath
        )
        let process = try sandbox.launchBroker(binaryPath: broker, socketPath: socketPath, environment: environment)
        defer { _ = process.terminate() }
        try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 15)
        let argv = [hanko, "issue", "github-read", "--org", "shikki-io", "--repo", "shikki-plugin-api"]

        let whileLocked = try await TimedShellExecutor().run(argv, cwd: nil, env: environment, timeout: 60, stdin: nil)
        try await ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))
            .vaultUnlock(masterPassword: Self.password, email: Self.email)
        let withoutAppKey = try await TimedShellExecutor().run(argv, cwd: nil, env: environment, timeout: 60, stdin: nil)

        #expect(whileLocked.exitCode == 1)
        #expect(whileLocked.stdout.isEmpty)
        #expect(String(decoding: whileLocked.stderr, as: UTF8.self).contains("the vault is locked"))
        #expect(withoutAppKey.exitCode == 1)
        #expect(withoutAppKey.stdout.isEmpty)
        #expect(String(decoding: withoutAppKey.stderr, as: UTF8.self).contains("shikki-bot-app-id"))
    }
}
