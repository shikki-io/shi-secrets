import Foundation
import ShiSecretsClient
import ShellKit
import ShiSecretsKit
import Testing

// kagami-scope: ShiSecretsE2ETests

/// VaultCustodyE2ETests — process-level E2E for vault key custody.
///
/// Harness: real shi-secrets-brokerd binary, FakeVaultwardenServer,
///          --dry-run, file-backed custody (SHIKKI_E2E_CUSTODY_FILE).
///
/// Tests:
/// unlockPersistsKeyThenRestartOpensWithoutPassword
/// lockClearsMemoryAndStore
/// masterPasswordIsNeverWritten
///
/// KAGAMI SCOPE: ShiSecretsE2ETests
/// All tests run through FakeVaultwardenServer; no real Keychain; no vw.obyw.one.
@Suite("VaultCustodyE2ETests", .serialized, .timeLimit(.minutes(4)))
struct VaultCustodyE2ETests {

    // MARK: - Fixtures (same as ShiSecretsBrokerProcessE2E)

    static let fixtureClientID     = "e2e-custody-id"
    static let fixtureClientSecret = "e2e-custody-secret-xxxxxxx" // shi-doctor: secret-scan exempt — test fixture
    static let fixturePassword     = "CustodyMasterPw99!" // shi-doctor: secret-scan exempt — test fixture
    static let fixtureEmail        = "custody@e2e.local"

    // MARK: - T-01: unlock persists key; restart opens without password (BR-04)

    @Test("T-01: unlock persists key; broker restart opens without master password")
    func test_T01_unlockPersistsKey_restartOpensWithoutPassword() async throws {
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

        let binaryPath = try await Self.resolveBinary()
        let baseEnv = sandbox.brokerEnvironment(clientID: Self.fixtureClientID, clientSecret: Self.fixtureClientSecret, vaultPort: server.port, socketPath: socketPath)

        let broker1 = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: baseEnv)
        try await waitForSocket(socketPath, timeout: 15)

        let client1 = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))

        let s1 = try await client1.vaultStatus()
        #expect(s1.locked == true, "vault must start locked before unlock")

        try await client1.vaultUnlock(
            masterPassword: Self.fixturePassword,
            email: Self.fixtureEmail
        )
        let s2 = try await client1.vaultStatus()
        #expect(s2.locked == false, "vault must be unlocked after unlock")

        #expect(
            FileManager.default.fileExists(atPath: custodyFile),
            "custody file must exist after unlock"
        )

        broker1.terminate()
        try await waitForSocketGone(socketPath, timeout: 5)
        try? FileManager.default.removeItem(atPath: socketPath)

        let broker2 = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: baseEnv)
        defer { broker2.terminate() }
        try await waitForSocket(socketPath, timeout: 15)

        let client2 = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))

        let s3 = try await client2.vaultStatus()
        #expect(
            s3.locked == false,
            "vault must open unlocked after restart when custody file holds the key (BR-04)"
        )
    }

    // MARK: - T-03: lock clears memory AND store (BR-06)

    @Test("T-03: vault.lock clears memory and custody file; restart sees locked vault")
    func test_T03_lockClearsMemoryAndStore() async throws {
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

        let binaryPath = try await Self.resolveBinary()
        let env = sandbox.brokerEnvironment(clientID: Self.fixtureClientID, clientSecret: Self.fixtureClientSecret, vaultPort: server.port, socketPath: socketPath)

        let broker1 = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: env)
        try await waitForSocket(socketPath, timeout: 15)
        defer { broker1.terminate() }

        let client = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))

        try await client.vaultUnlock(
            masterPassword: Self.fixturePassword,
            email: Self.fixtureEmail
        )
        let afterUnlock = try await client.vaultStatus()
        #expect(afterUnlock.locked == false, "vault must be unlocked before lock test")

        #expect(
            FileManager.default.fileExists(atPath: custodyFile),
            "custody file must exist after unlock"
        )

        try await client.vaultLock()

        let afterLock = try await client.vaultStatus()
        #expect(afterLock.locked == true, "vault must be locked after vault.lock")

        #expect(
            !FileManager.default.fileExists(atPath: custodyFile),
            "custody file must be deleted after vault.lock (BR-06)"
        )

        broker1.terminate()
        try await waitForSocketGone(socketPath, timeout: 5)
        try? FileManager.default.removeItem(atPath: socketPath)

        let broker2 = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: env)
        defer { broker2.terminate() }
        try await waitForSocket(socketPath, timeout: 15)

        let client2 = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))
        let afterRestart = try await client2.vaultStatus()
        #expect(
            afterRestart.locked == true,
            "vault must stay locked after restart — custody was cleared (BR-06)"
        )
    }

    // MARK: - T-06: master password never written (BR-01)

    @Test("T-06: master password is never written to any file in the test directory")
    func test_T06_masterPasswordIsNeverWritten() async throws {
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

        let binaryPath = try await Self.resolveBinary()
        let env = sandbox.brokerEnvironment(clientID: Self.fixtureClientID, clientSecret: Self.fixtureClientSecret, vaultPort: server.port, socketPath: socketPath)

        let broker = try sandbox.launchBroker(binaryPath: binaryPath, socketPath: socketPath, environment: env)
        try await waitForSocket(socketPath, timeout: 15)
        defer { broker.terminate() }

        let client = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))
        try await client.vaultUnlock(
            masterPassword: Self.fixturePassword,
            email: Self.fixtureEmail
        )

        let password = Self.fixturePassword
        var violatingPaths: [String] = []
        let enumerator = FileManager.default.enumerator(atPath: sandbox.home)
        while let name = enumerator?.nextObject() as? String {
            let path = sandbox.directory.appending(path: name).path
            var isDir: ObjCBool = false
            FileManager.default.fileExists(atPath: path, isDirectory: &isDir)
            guard !isDir.boolValue else { continue }
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else { continue }
            if let text = String(data: data, encoding: .utf8), text.contains(password) {
                violatingPaths.append(path)
            }
        }
        if FileManager.default.fileExists(atPath: custodyFile),
           let custodyData = try? Data(contentsOf: URL(fileURLWithPath: custodyFile)),
           let text = String(data: custodyData, encoding: .utf8),
           text.contains(password) {
            violatingPaths.append(custodyFile + " (custody)")
        }

        #expect(
            violatingPaths.isEmpty,
            "BR-01: master password found in files: \(violatingPaths)"
        )
    }

    // MARK: - Helpers

    private func waitForSocket(_ path: String, timeout: TimeInterval) async throws {
        try await E2ESupport.waitForBrokerSocket(path, timeout: timeout)
    }

    private func waitForSocketGone(_ path: String, timeout: TimeInterval) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if !FileManager.default.fileExists(atPath: path) { return }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    static func resolveBinary() async throws -> String {
        let cwd = FileManager.default.currentDirectoryPath
        let path = URL(filePath: cwd).appending(components: ".build", "debug", "shi-secrets-brokerd").path
        if !FileManager.default.fileExists(atPath: path) {
            _ = try await TimedShellExecutor().run(
                ["swift", "build", "--product", "shi-secrets-brokerd"],
                cwd: cwd, env: nil, timeout: 900, stdin: nil
            )
        }
        guard FileManager.default.fileExists(atPath: path) else {
            throw CustodyE2EError.binaryMissing(path)
        }
        return path
    }

    enum CustodyE2EError: Error, CustomStringConvertible {
        case binaryMissing(String)
        case socketTimeout(String)
        var description: String {
            switch self {
            case .binaryMissing(let p):
                return "shi-secrets-brokerd not found at \(p)"
            case .socketTimeout(let p):
                return "socket did not appear at \(p)"
            }
        }
    }
}
