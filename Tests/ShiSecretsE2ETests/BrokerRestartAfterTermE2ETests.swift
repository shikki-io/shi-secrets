// kagami-scope: ShiSecretsE2ETests

#if os(macOS)
import CoreKit
import Foundation
import ShellKit
import Testing

/// BrokerRestartAfterTermE2ETests: a SIGTERM that launchd did not send does not
/// leave the broker dead (R3). Real launchd, real broker binary: the job is
/// bootstrapped under a throwaway label with KeepAlive=true, killed by this
/// process, and must come back with a new pid within the throttle, with the stop
/// and its sender in the log.
///
/// The live io.shikki.secrets-brokerd job is never touched.
@Suite("BrokerRestartAfterTermE2ETests", .serialized, .timeLimit(.minutes(4)))
struct BrokerRestartAfterTermE2ETests {

    private static let throttle = 10

    private struct LaunchdJob: Encodable {
        let label: String
        let programArguments: [String]
        let environmentVariables: [String: String]
        let keepAlive: Bool
        let runAtLoad: Bool
        let throttleInterval: Int
        let standardErrorPath: String

        enum CodingKeys: String, CodingKey {
            case label = "Label"
            case programArguments = "ProgramArguments"
            case environmentVariables = "EnvironmentVariables"
            case keepAlive = "KeepAlive"
            case runAtLoad = "RunAtLoad"
            case throttleInterval = "ThrottleInterval"
            case standardErrorPath = "StandardErrorPath"
        }
    }

    /// One output file per call: reading a reused file would return an earlier answer.
    private func launchctl(_ arguments: [String], output base: URL) async throws -> (code: Int32, text: String) {
        let output = base.appendingPathExtension(String(UUID().uuidString.prefix(8)))
        let process = try DetachedProcess(
            ["launchctl"] + arguments,
            environment: ["PATH": "/usr/bin:/bin"],
            output: .file(output)
        )
        let code = await process.exitCode()
        return (code, try String(contentsOf: output, encoding: .utf8))
    }

    private func runningPid(target: String, output: URL) async throws -> pid_t? {
        let printed = try await launchctl(["print", target], output: output)
        for line in printed.text.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("pid = ") { return pid_t(trimmed.dropFirst("pid = ".count)) }
        }
        return nil
    }

    @Test("SIGTERM from a non-launchd process: launchd restarts the broker within the throttle and the log names the sender")
    func restartsAfterTerm() async throws {
        let sandbox = try BrokerSandbox(scope: "restart-after-term")
        defer { sandbox.cleanUp() }
        let socketPath = sandbox.makeSocketPath()
        let logFile = sandbox.directory.appending(component: "broker.log")
        let ctlOutput = sandbox.directory.appending(component: "launchctl.out")
        let plistURL = sandbox.directory.appending(component: "job.plist")
        let label = "io.shikki.test.brokerd-restart.\(UUID().uuidString.prefix(8))"
        let domain = ["gui", String(getuid())].joined(separator: PathVocabulary.wireSeparator)
        let target = [domain, label].joined(separator: PathVocabulary.wireSeparator)

        let server = try FakeVaultwardenServer(
            clientID: "e2e-restart-id", clientSecret: "e2e-restart-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
            masterPassword: "RestartMasterPw99!", email: "restart@e2e.local" // shi-doctor: secret-scan exempt — test fixture
        )
        try await server.start()
        defer { server.stop() }

        let binaryPath = try await VaultCustodyE2ETests.resolveBinary()
        let job = LaunchdJob(
            label: label,
            programArguments: [binaryPath, "--dry-run", "--socket", socketPath],
            environmentVariables: sandbox.brokerEnvironment(
                clientID: "e2e-restart-id", clientSecret: "e2e-restart-secret-xxxx", // shi-doctor: secret-scan exempt — test fixture
                vaultPort: server.port, socketPath: socketPath
            ),
            keepAlive: true,
            runAtLoad: true,
            throttleInterval: Self.throttle,
            standardErrorPath: logFile.path
        )
        try PropertyListEncoder().encode(job).write(to: plistURL)

        let loaded = try await launchctl(["bootstrap", domain, plistURL.path], output: ctlOutput)
        try #require(loaded.code == 0, "launchctl bootstrap failed: \(loaded.text)")

        do {
            try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 20)
            let first = try #require(try await runningPid(target: target, output: ctlOutput))
            let me = getpid()
            let killedAt = Date()
            #expect(kill(first, SIGTERM) == 0)

            var second: pid_t?
            while Date().timeIntervalSince(killedAt) < 60 {
                if let pid = try await runningPid(target: target, output: ctlOutput), pid != first {
                    second = pid
                    break
                }
                try await Task.sleep(for: .milliseconds(500))
            }
            let afterWait = try await launchctl(["print", target], output: ctlOutput).text
            #expect(second != nil, "launchd did not restart the broker within 60 s; first pid \(first); launchctl print: \(afterWait)")
            try await E2ESupport.waitForBrokerSocket(socketPath, timeout: 20)

            let log = try String(contentsOf: logFile, encoding: .utf8)
            #expect(log.contains("stop requested by SIGTERM from pid \(me)"), "log was: \(log)")
        } catch {
            _ = try? await launchctl(["bootout", target], output: ctlOutput)
            throw error
        }
        _ = try await launchctl(["bootout", target], output: ctlOutput)
    }
}
#endif
