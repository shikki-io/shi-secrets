// kagami-scope: ShiSecretsE2ETests

import Foundation
import ShellKit
import Testing

/// BrokerStopSenderE2ETests: a real broker process names the sender of a stop
/// request in its log (R3). The log used to say only "accept loop exited".
///
/// Harness: real shikki-secrets-brokerd binary, --dry-run, FakeVaultwardenServer.
/// launchd's restart on a non-requested exit is the plist's KeepAlive=true and is
/// pinned by shikki's LaunchdKeepAliveParsedPlistTests; a test cannot restart a
/// process under launchd.
@Suite("BrokerStopSenderE2ETests", .serialized, .timeLimit(.minutes(4)))
struct BrokerStopSenderE2ETests {

    static let clientID = "e2e-stop-id"
    static let clientSecret = "e2e-stop-secret-xxxxxxx" // shi-doctor: secret-scan exempt — test fixture
    static let password = "StopSenderMasterPw99!" // shi-doctor: secret-scan exempt — test fixture
    static let email = "stop@e2e.local"

    @Test("SIGTERM from this process is logged with its pid, and the broker exits 0")
    func sigtermNamesTheSender() async throws {
        let sandbox = try BrokerSandbox(scope: "stop-sender")
        defer { sandbox.cleanUp() }
        let socketPath = sandbox.makeSocketPath()
        let logFile = sandbox.directory.appending(component: "broker.log")

        let server = try FakeVaultwardenServer(
            clientID: Self.clientID,
            clientSecret: Self.clientSecret,
            masterPassword: Self.password,
            email: Self.email
        )
        try await server.start()
        defer { server.stop() }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        let env = sandbox.brokerEnvironment(
            clientID: Self.clientID,
            clientSecret: Self.clientSecret,
            vaultPort: server.port,
            socketPath: socketPath
        )
        let broker = try DetachedProcess(
            [binaryPath, "--dry-run", "--socket", socketPath],
            environment: env,
            output: .file(logFile)
        )
        defer { _ = broker.terminate() }
        try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 15)

        let me = getpid()
        #expect(kill(broker.processIdentifier, SIGTERM) == 0)
        let exit = await broker.exitCode()

        let log = try String(contentsOf: logFile, encoding: .utf8)
        #expect(exit == 0, "a requested stop is a clean exit")
        #expect(log.contains("stop requested by SIGTERM from pid \(me)"), "log was: \(log)")
        #expect(log.contains("accept loop exited"))
    }
}
