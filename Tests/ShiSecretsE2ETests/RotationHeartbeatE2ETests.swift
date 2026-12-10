// kagami-scope: ShiSecretsE2ETests

import ShiSecretsKit
import Foundation
import ShellKit
import ShiSecretsClient
import Testing

/// RotationHeartbeatE2ETests: a running broker reports a rotation run through
/// vault.status after a tick (R5). Real binary; --dry-run caps the scheduler's
/// sleep so the 300 s hot interval elapses in a second.
@Suite("RotationHeartbeatE2ETests", .serialized, .timeLimit(.minutes(4)))
struct RotationHeartbeatE2ETests {

    @Test("after a tick, vault.status carries the scheduled rotation jobs and a last_run")
    func lastRunVisibleAfterTick() async throws {
        let sandbox = try BrokerSandbox(scope: "rotation-heartbeat")
        defer { sandbox.cleanUp() }
        let socketPath = sandbox.makeSocketPath()

        let server = try FakeVaultwardenServer(
            clientID: "e2e-beat-id", clientSecret: "e2e-beat-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            masterPassword: "BeatMasterPw99!", email: "beat@e2e.local" // shi-doctor: secret-scan exempt — test fixture
        )
        try await server.start()
        defer { server.stop() }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        var env = sandbox.brokerEnvironment(
            clientID: "e2e-beat-id", clientSecret: "e2e-beat-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            vaultPort: server.port, socketPath: socketPath
        )
        env["SHIKKI_E2E_ROTATION_TICK_SECONDS"] = "1"
        let started = Date().addingTimeInterval(-2)
        let broker = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: env)
        defer { _ = broker.terminate() }
        try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 15)

        let client = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath), agentToken: nil)
        var heartbeat = try await client.vaultStatus().rotation
        let deadline = Date().addingTimeInterval(30)
        while heartbeat?.lastRun == nil, Date() < deadline {
            try await Task.sleep(for: .milliseconds(250))
            heartbeat = try await client.vaultStatus().rotation
        }

        #expect(heartbeat?.scheduledJobs == 4, "hot, warm, cool, external")
        let lastRun = try #require(heartbeat?.lastRun, "no rotation run within 30 s")
        #expect(lastRun >= started)
        #expect(heartbeat?.lastOk == true)
        let history = SecretsPaths.run("secrets-job-history.json", home: sandbox.home)
        #expect(FileManager.default.fileExists(atPath: history.path), "the run is persisted under the broker's HOME")
    }
}
