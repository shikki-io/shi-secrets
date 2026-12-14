// kagami-scope: ShiSecretsE2ETests

import CoreKit
import Foundation
import ShellKit
import ShiSecretsClient
import ShiSecretsKit
import Testing

/// ParityR1ToR8E2ETests: the spec's acceptance table, run against a real `hankod`
/// process (--dry-run, fake vault server). The legacy daemon is not retired until
/// this passes.
///
/// Not proven here, because no test may touch them: the real Touch ID prompt, the
/// real screen-lock notification, and the real Keychain item's attributes.
@Suite("Parity R1 to R8 against hankod", .serialized, .timeLimit(.minutes(5)))
struct ParityR1ToR8E2ETests {

    static let password = "ParityMasterPw99!" // shi-doctor: secret-scan exempt — test fixture
    static let email = "parity@e2e.local"
    static let clientID = "e2e-parity-id"
    static let clientSecret = "e2e-parity-secret-xxxx" // shi-doctor: secret-scan exempt — test fixture

    private struct Daemon {
        let sandbox: BrokerSandbox
        let server: FakeVaultwardenServer
        let process: DetachedProcess
        let socketPath: String
        let logFile: URL

        func client(token: String? = nil) -> ProductionBrokerClient {
            ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath), agentToken: token)
        }

        func log() throws -> String { try String(contentsOf: logFile, encoding: .utf8) }

        func stop() {
            _ = process.terminate()
            server.stop()
            sandbox.cleanUp()
        }
    }

    private static func hankodBinary() async throws -> String {
        _ = try await VaultCustodyE2ETests.resolveBinary()
        let cwd = FileManager.default.currentDirectoryPath
        let path = URL(filePath: cwd).appending(components: ".build", "debug", "hankod").path
        if !FileManager.default.fileExists(atPath: path) {
            _ = try await TimedShellExecutor().run(
                ["swift", "build", "--product", "hankod"], cwd: cwd, env: nil, timeout: 900, stdin: nil
            )
        }
        try #require(FileManager.default.fileExists(atPath: path), "hankod was not built")
        return path
    }

    private func start(
        _ scope: String,
        environment extra: [String: String] = [:],
        prepare: (BrokerSandbox, FakeVaultwardenServer) async throws -> [String: String] = { _, _ in [:] }
    ) async throws -> Daemon {
        let sandbox = try BrokerSandbox(scope: scope)
        let server = try FakeVaultwardenServer(
            clientID: Self.clientID, clientSecret: Self.clientSecret,
            masterPassword: Self.password, email: Self.email
        )
        try await server.start()
        let socketPath = sandbox.makeSocketPath()
        var environment = sandbox.brokerEnvironment(
            clientID: Self.clientID, clientSecret: Self.clientSecret,
            vaultPort: server.port, socketPath: socketPath
        )
        environment.merge(extra) { _, new in new }
        environment.merge(try await prepare(sandbox, server)) { _, new in new }
        let logFile = sandbox.directory.appending(component: "hankod.log")
        let process = try DetachedProcess(
            [try await Self.hankodBinary(), "--dry-run", "--socket", socketPath],
            environment: environment,
            output: .file(logFile)
        )
        try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 15)
        return Daemon(sandbox: sandbox, server: server, process: process, socketPath: socketPath, logFile: logFile)
    }

    private var storedPassword: [String: String] {
        [
            SecretsEnvKey.e2eStoredMasterEmail.rawValue: Self.email,
            SecretsEnvKey.e2eStoredMasterPassword.rawValue: Self.password,
        ]
    }

    private func waitUntilLocked(_ expected: Bool, _ client: ProductionBrokerClient, within seconds: TimeInterval) async throws -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if try await client.vaultStatus().locked == expected { return true }
            try await Task.sleep(for: .milliseconds(100))
        }
        return false
    }

    @Test("R1: one approval unlocks at start, no password typed")
    func r1() async throws {
        let daemon = try await start("parity-r1", environment: storedPassword)
        defer { daemon.stop() }
        #expect(try await daemon.client().vaultStatus().locked == false)
        #expect(try daemon.log().contains("auto-unlock: unlocked from the Keychain master password"))
    }

    @Test("R2b: by default a screen lock leaves the vault open, so a locked Mac keeps serving")
    func r2bDefaultKeepsServing() async throws {
        let daemon = try await start("parity-r2b", environment: storedPassword)
        defer { daemon.stop() }
        let client = daemon.client()
        try await client.simulateDeviceLock()
        try await Task.sleep(for: .seconds(2))
        #expect(try await client.vaultStatus().locked == false)
        #expect(try daemon.log().contains("lock_on_screen_lock = false"))
    }

    @Test("R2: locks within 2 s of a screen lock, and unlocks again with the screen")
    func r2() async throws {
        let daemon = try await start("parity-r2", environment: storedPassword) { sandbox, _ in
            try sandbox.writeSettings(lockOnScreenLock: true)
            return [:]
        }
        defer { daemon.stop() }
        let client = daemon.client()
        try await client.simulateDeviceLock()
        #expect(try await waitUntilLocked(true, client, within: 2))
        try await client.simulateDeviceUnlock()
        #expect(try await waitUntilLocked(false, client, within: 10))
    }

    @Test("R3: a requested stop is logged with its sender")
    func r3() async throws {
        let daemon = try await start("parity-r3")
        defer { daemon.stop() }
        let me = getpid()
        #expect(kill(daemon.process.processIdentifier, SIGTERM) == 0)
        _ = await daemon.process.exitCode()
        #expect(try daemon.log().contains("stop requested by SIGTERM from pid \(me)"))
    }

    @Test("R4 and R7: an agent reads in scope unattended, is denied outside it and once revoked, and is audited")
    func r4r7() async throws {
        var ownerToken = ""
        var agentToken = ""
        var agentID = ""
        let daemon = try await start("parity-r4") { sandbox, _ in
            let settings = SecretsPaths.settings(home: sandbox.home)
            try FileManager.default.createDirectory(at: settings.deletingLastPathComponent(), withIntermediateDirectories: true)
            try """
            [scope]
            allowlist = ["**"]

            [rbac]
            mode = "enforce"
            """.write(to: settings, atomically: true, encoding: .utf8)
            let agents = sandbox.directory.appending(component: "agents.json")
            let registry = AgentRegistry(url: agents)
            ownerToken = try await registry.add(name: "operator", role: .owner, scopes: ["**"], ttl: 600).token
            let agent = try await registry.add(name: "ci-bot", scopes: ["ci/**"], ttl: 600)
            agentToken = agent.token
            agentID = agent.identity.name
            return [SecretsEnvKey.e2eAgentsFile.rawValue: agents.path]
        }
        defer { daemon.stop() }
        let owner = daemon.client(token: ownerToken)
        try await owner.vaultUnlock(masterPassword: Self.password, email: Self.email)
        try await owner.set(name: "ci/x", value: "for-ci")
        try await owner.set(name: "prod/db", value: "for-prod")

        let agent = daemon.client(token: agentToken)
        #expect(try await agent.get(name: "ci/x") == "for-ci")
        await #expect(throws: BrokerClientError.self) { _ = try await agent.get(name: "prod/db") }
        await #expect(throws: BrokerClientError.self) { _ = try await daemon.client().get(name: "ci/x") }
        let rows = try await owner.auditRecent()
        #expect(rows.contains { $0.secretName == "ci/x" && $0.allow == "allow" })

        #expect(try await owner.revokeAgent(name: agentID))
        await #expect(throws: BrokerClientError.self) { _ = try await agent.get(name: "ci/x") }
    }

    @Test("R5: rotation runs on the clock and status shows the heartbeat")
    func r5() async throws {
        let daemon = try await start("parity-r5", environment: [SecretsEnvKey.e2eRotationTickSeconds.rawValue: "1"])
        defer { daemon.stop() }
        let client = daemon.client()
        var lastRun: Date?
        let deadline = Date().addingTimeInterval(30)
        while lastRun == nil, Date() < deadline {
            try await Task.sleep(for: .milliseconds(250))
            lastRun = try await client.vaultStatus().rotation?.lastRun
        }
        #expect(lastRun != nil)
    }

    @Test("R6: after the safe re-encrypt the vault has 0 plaintext and 0 error entries")
    func r6() async throws {
        let daemon = try await start("parity-r6") { _, server in
            for i in 1...2 { _ = server.seedPlaintextCipher(name: "legacy-\(i)", notes: "value-\(i)") }
            return [:]
        }
        defer { daemon.stop() }
        let client = daemon.client()
        try await client.vaultUnlock(masterPassword: Self.password, email: Self.email)
        #expect(try await client.vaultReencryptSafe(apply: true).succeeded)
        let after = try await client.vaultAudit()
        #expect(after.overall.plaintext == 0)
        #expect(after.overall.errors == 0)
        #expect(try await client.get(name: "legacy-1") == "value-1")
    }

    @Test("R8: the master password is in no file the daemon wrote, and in no log line")
    func r8() async throws {
        let daemon = try await start("parity-r8", environment: storedPassword)
        defer { daemon.stop() }
        try await daemon.client().vaultLock()
        try await daemon.client().vaultUnlock(masterPassword: Self.password, email: Self.email)
        let needle = Data(Self.password.utf8)
        var offenders: [String] = []
        var scanned = 0
        let files = FileManager.default.enumerator(atPath: daemon.sandbox.home)
        while let name = files?.nextObject() as? String {
            guard let data = FileManager.default.contents(atPath: daemon.sandbox.directory.appending(path: name).path) else { continue }
            scanned += 1
            if data.range(of: needle) != nil { offenders.append(name) }
        }
        #expect(scanned > 0, "the scan saw the daemon's files")
        #expect(offenders.isEmpty, "found in: \(offenders)")
    }
}
