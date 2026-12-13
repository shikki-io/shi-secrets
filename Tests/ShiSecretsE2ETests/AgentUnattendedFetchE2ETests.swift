// kagami-scope: ShiSecretsE2ETests

import Foundation
import ShellKit
import ShiSecretsClient
import ShiSecretsKit
import Testing

/// AgentUnattendedFetchE2ETests: an agent with a scoped token fetches a secret
/// with no operator action while the vault is unlocked, and the broker holds an
/// audit row for it (R7). Real binary with [rbac] mode = "enforce".
@Suite("AgentUnattendedFetchE2ETests", .serialized, .timeLimit(.minutes(4)))
struct AgentUnattendedFetchE2ETests {

    static let password = "AgentMasterPw99!" // shi-doctor: secret-scan exempt — test fixture
    static let email = "agent@e2e.local"

    @Test("scoped token reads in scope with zero operator action, is denied outside it, and every read is audited")
    func unattendedFetch() async throws {
        let sandbox = try BrokerSandbox(scope: "agent-fetch")
        defer { sandbox.cleanUp() }
        let socketPath = sandbox.makeSocketPath()

        let settings = SecretsPaths.settings(home: sandbox.home)
        try FileManager.default.createDirectory(at: settings.deletingLastPathComponent(), withIntermediateDirectories: true)
        try """
        [scope]
        allowlist = ["**"]

        [rbac]
        mode = "enforce"
        """.write(to: settings, atomically: true, encoding: .utf8)

        let agentsFile = sandbox.directory.appending(component: "agents.json")
        let seed = AgentRegistry(url: agentsFile)
        let owner = try await seed.add(name: "operator", role: .owner, scopes: ["**"], ttl: 600)
        let agent = try await seed.add(name: "ci-bot", scopes: ["ci/**"], ttl: 600)

        let server = try FakeVaultwardenServer(
            clientID: "e2e-agent-id", clientSecret: "e2e-agent-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            masterPassword: Self.password, email: Self.email
        )
        try await server.start()
        defer { server.stop() }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        var env = sandbox.brokerEnvironment(
            clientID: "e2e-agent-id", clientSecret: "e2e-agent-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            vaultPort: server.port, socketPath: socketPath
        )
        env["SHIKKI_E2E_AGENTS_FILE"] = agentsFile.path
        let broker = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: env)
        defer { _ = broker.terminate() }
        try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 15)

        let connection = SocketConnection(socketPath: socketPath)
        let operatorClient = ProductionBrokerClient(socket: connection, agentToken: owner.token)
        try await operatorClient.vaultUnlock(masterPassword: Self.password, email: Self.email)
        try await operatorClient.set(name: "ci/x", value: "value-for-ci")
        try await operatorClient.set(name: "prod/db", value: "value-for-prod")

        let agentClient = ProductionBrokerClient(socket: connection, agentToken: agent.token)
        let value = try await agentClient.get(name: "ci/x")
        #expect(value == "value-for-ci")

        await #expect(throws: BrokerClientError.self) { _ = try await agentClient.get(name: "prod/db") }
        let anonymous = ProductionBrokerClient(socket: connection, agentToken: nil)
        await #expect(throws: BrokerClientError.self) { _ = try await anonymous.get(name: "ci/x") }

        let rows = try await operatorClient.auditRecent()
        #expect(rows.contains { $0.secretName == "ci/x" && $0.allow == "allow" }, "the agent's read has an audit row")
        #expect(rows.contains { $0.secretName == "prod/db" && $0.allow == "deny" }, "the refused read has one too")
    }
}
