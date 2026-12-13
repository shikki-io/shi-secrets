import Foundation
import ShiSecretsClient
import ShiSecretsKit
import Testing

// kagami-scope: ShiSecretsE2ETests

/// VaultReencryptE2ETests — process-level E2E for vault status reason and reencrypt count.
///
/// Harness: real shi-secrets-brokerd binary, FakeVaultwardenServer,
///          --dry-run, file-backed custody (SHIKKI_E2E_CUSTODY_FILE).
///
/// Tests:
/// corruptedCustodyReportsReasonInStatus
/// reencryptReturnsEntryCount
///
/// No real Keychain; no real broker; no vw.obyw.one.
/// KAGAMI SCOPE: ShiSecretsE2ETests
@Suite("VaultReencryptE2ETests", .serialized, .timeLimit(.minutes(4)))
struct VaultReencryptE2ETests {

    // MARK: - Fixtures

    static let fixtureClientID     = "e2e-reencrypt-id"
    static let fixtureClientSecret = "e2e-reencrypt-secret-xxxxxxx" // shi-doctor: secret-scan exempt — test fixture
    static let fixturePassword     = "ReencryptMasterPw99!" // shi-doctor: secret-scan exempt — test fixture
    static let fixtureEmail        = "reencrypt@e2e.local"

    // MARK: - T-04: corrupted custody file → vault.status carries lockReason (BR-08)

    @Test("T-04: corrupted custody file is reported as lockReason in vault.status")
    func test_T04_corruptedCustodyReportsReasonInStatus() async throws {
        let sandbox = try BrokerSandbox()
        defer { sandbox.cleanUp() }
        let custodyFile = sandbox.custodyFile
        let socketPath1 = sandbox.makeSocketPath()
        let socketPath2 = sandbox.makeSocketPath()

        let server = try FakeVaultwardenServer(
            clientID:       Self.fixtureClientID,
            clientSecret:   Self.fixtureClientSecret,
            masterPassword: Self.fixturePassword,
            email:          Self.fixtureEmail
        )
        try await server.start()
        defer { server.stop() }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        let baseEnv = sandbox.brokerEnvironment(clientID: Self.fixtureClientID, clientSecret: Self.fixtureClientSecret, vaultPort: server.port)

        var env1 = baseEnv
        env1["SHIKKI_BROKER_SOCKET"] = socketPath1

        let broker1 = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath1, environment: env1)
        defer {
            broker1.terminate()
            try? FileManager.default.removeItem(atPath: socketPath1)
        }
        try await waitForSocket(socketPath1, timeout: 15)

        let client1 = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath1))
        try await client1.vaultUnlock(
            masterPassword: Self.fixturePassword,
            email: Self.fixtureEmail
        )
        #expect(
            FileManager.default.fileExists(atPath: custodyFile),
            "custody file must exist after unlock"
        )
        broker1.terminate()
        try await Task.sleep(nanoseconds: 200_000_000)

        let garbage = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0xAB, 0xCD])
        try garbage.write(to: URL(fileURLWithPath: custodyFile))

        var env2 = baseEnv
        env2["SHIKKI_BROKER_SOCKET"] = socketPath2

        let broker2 = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath2, environment: env2)
        defer {
            broker2.terminate()
            try? FileManager.default.removeItem(atPath: socketPath2)
        }
        try await waitForSocket(socketPath2, timeout: 15)

        try await Task.sleep(nanoseconds: 500_000_000)

        let client2 = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath2))

        let status = try await client2.vaultStatus()
        #expect(status.locked == true, "vault must be locked after corrupted custody")
        #expect(
            status.reason != nil && !(status.reason ?? "").isEmpty,
            "BR-08: vault.status must carry a lockReason when custody read fails; got: \(String(describing: status.reason))"
        )
    }

    // MARK: - T-07: vault.reencrypt re-encrypts plaintext entries and asserts ciphertext (BR-10)

    @Test("T-07: vault.reencrypt re-encrypts plaintext entries and server stores ciphertext")
    func test_T07_reencryptWritesCiphertextOnServer() async throws {
        let sandbox = try BrokerSandbox()
        defer { sandbox.cleanUp() }
        let custodyFile = sandbox.custodyFile
        let socketPath  = sandbox.makeSocketPath()

        let server = try FakeVaultwardenServer(
            clientID:       Self.fixtureClientID,
            clientSecret:   Self.fixtureClientSecret,
            masterPassword: Self.fixturePassword,
            email:          Self.fixtureEmail
        )
        try await server.start()
        defer { server.stop() }

        let plainCount = 3
        for i in 1...plainCount {
            _ = server.seedPlaintextCipher(name: "legacy-secret-\(i)", notes: "plainvalue-\(i)")
        }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        let env = sandbox.brokerEnvironment(clientID: Self.fixtureClientID, clientSecret: Self.fixtureClientSecret, vaultPort: server.port, socketPath: socketPath)

        let broker = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: env)
        defer {
            broker.terminate()
            try? FileManager.default.removeItem(atPath: socketPath)
        }
        try await waitForSocket(socketPath, timeout: 15)

        let client = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))

        try await client.vaultUnlock(
            masterPassword: Self.fixturePassword,
            email: Self.fixtureEmail
        )

        let result = try await client.vaultReencrypt()
        #expect(
            result.count == plainCount,
            "BR-10: vault.reencrypt must re-encrypt \(plainCount) plaintext items, got count=\(result.count)"
        )
        #expect(
            result.failures.isEmpty,
            "BR-10: vault.reencrypt must succeed for all items, failures=\(result.failures)"
        )

        try server.assertCiphersAreEncrypted()
    }

    // MARK: - Helpers

    private func waitForSocket(_ path: String, timeout: TimeInterval) async throws {
        try await E2ESupport.waitForBrokerSocket(path, timeout: timeout)
    }
}
