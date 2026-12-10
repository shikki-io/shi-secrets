// The rehearsal asks for the master password once, logs in with it, and says
// which step failed. Runs the real command in-process against the fake server so
// the prompt can be counted.
//
// kagami-scope: ShiSecretsE2ETests

import CoreKit
import Foundation
import ShiSecretsKit
import Testing
@testable import ShiSecretsBrokerd

@Suite("Rehearsal: one prompt, named steps", .serialized, .timeLimit(.minutes(4)))
struct RehearsalOnePromptE2ETests {

    static let password = "OnePromptMasterPw99!"
    static let email = "one-prompt@e2e.local"

    private struct Run {
        let code: Int32
        let output: String
        let prompts: Int
        let grants: [String]
    }

    private func rehearse(typing: String, brokenAccountKey: Bool = false) async throws -> Run {
        let sandbox = try BrokerSandbox(scope: "one-prompt")
        defer { sandbox.cleanUp() }
        let server = try FakeVaultwardenServer(
            clientID: "unused", clientSecret: "unused", masterPassword: Self.password, email: Self.email
        )
        if brokenAccountKey { try server.breakAccountKey() }
        try await server.start()
        defer { server.stop() }
        _ = server.seedPlaintextCipher(name: "prompt-item-name", notes: "prompt-item-value")

        let prompts = LockedState(0)
        let lines = LockedState<[String]>([])
        let code = await RehearseCopy.run(
            arguments: ["--rehearse-copy", "--dry-run", "--email", Self.email,
                        "--server", "http://127.0.0.1:\(server.port)"],
            home: sandbox.home,
            prompt: { _ in
                prompts.withLock { $0 += 1 }
                return typing
            },
            print: { line in lines.withLock { $0.append(line) } }
        )
        return Run(
            code: code,
            output: lines.withLock { $0 }.joined(separator: "\n"),
            prompts: prompts.withLock { $0 },
            grants: server.grantTypes
        )
    }

    @Test("one prompt, a password grant only, counts printed")
    func onePrompt() async throws {
        let run = try await rehearse(typing: Self.password)
        #expect(run.code == 0, "output: \(run.output)")
        #expect(run.prompts == 1)
        #expect(run.grants == ["password"])
        #expect(run.output.contains("all: total=1 plaintext=1 encrypted=0 errors=0"))
        #expect(run.output.contains("all: total=1 plaintext=0 encrypted=1 errors=0"))
        #expect(!run.output.contains(Self.password))
        #expect(!run.output.contains("prompt-item"))
    }

    @Test("a wrong master password fails at step login, without echoing it")
    func wrongPassword() async throws {
        let run = try await rehearse(typing: "not-the-password-42")
        #expect(run.code == 1)
        #expect(run.prompts == 1)
        #expect(run.output.contains("step login failed"), "output: \(run.output)")
        #expect(!run.output.contains("not-the-password-42"))
    }

    @Test("an accepted login with an account key that will not open fails at step unwrap-account-key")
    func badAccountKey() async throws {
        let run = try await rehearse(typing: Self.password, brokenAccountKey: true)
        #expect(run.code == 1)
        #expect(run.output.contains("step unwrap-account-key failed"), "output: \(run.output)")
        #expect(!run.output.contains(Self.password))
    }
}
