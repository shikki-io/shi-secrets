// kagami-scope: ShiSecretsE2ETests

import CoreKit
import Foundation
import ShiSecretsKit
import Testing
@testable import ShiSecretsBrokerd

/// The rehearsal asks for the master password once, logs in with it, and says
/// which step failed. Runs the real command in-process against the fake server so
/// the prompt can be counted.
@Suite("Rehearsal: one prompt, named steps", .serialized, .timeLimit(.minutes(4)))
struct RehearsalOnePromptE2ETests {

    static let password = "OnePromptMasterPw99!" // shi-doctor: secret-scan exempt — test fixture
    static let email = "one-prompt@e2e.local"

    private struct Run {
        let code: Int32
        let output: String
        let prompts: Int
        let grants: [String]
        let usernames: [String]
        let asked: [String]
    }

    private func rehearse(
        typing: String,
        accountEmail: String = Self.email,
        typedEmail: String = Self.email,
        authenticatorCode: String? = nil,
        brokenAccountKey: Bool = false
    ) async throws -> Run {
        let sandbox = try BrokerSandbox(scope: "one-prompt")
        defer { sandbox.cleanUp() }
        let server = try FakeVaultwardenServer(
            clientID: "unused", clientSecret: "unused", masterPassword: Self.password, email: accountEmail
        )
        if let authenticatorCode { server.requireAuthenticatorCode(authenticatorCode) }
        if brokenAccountKey { try server.breakAccountKey() }
        try await server.start()
        defer { server.stop() }
        _ = server.seedPlaintextCipher(name: "prompt-item-name", notes: "prompt-item-value")

        let asked = LockedState<[String]>([])
        let lines = LockedState<[String]>([])
        let code = await RehearseCopy.run(
            arguments: ["--rehearse-copy", "--dry-run", "--email", typedEmail,
                        "--server", "http://127.0.0.1:\(server.port)"],
            home: sandbox.home,
            prompt: { question in
                asked.withLock { $0.append(question) }
                return question.hasPrefix("Authenticator") ? authenticatorCode : typing
            },
            print: { line in lines.withLock { $0.append(line) } }
        )
        return Run(
            code: code,
            output: lines.withLock { $0 }.joined(separator: "\n"),
            prompts: asked.withLock { $0 }.count,
            grants: server.grantTypes,
            usernames: server.usernames,
            asked: asked.withLock { $0 }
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
        #expect(run.output.contains("Username or password is incorrect. Try again"))
        #expect(!run.output.contains("not-the-password-42"))
    }

    @Test("an email typed with capitals and spaces opens the lowercase account")
    func capitalisedEmail() async throws {
        let run = try await rehearse(
            typing: Self.password,
            accountEmail: "fr0zen.capitals@e2e.local",
            typedEmail: "  Fr0zen.Capitals@E2E.Local "
        )
        #expect(run.code == 0, "output: \(run.output)")
        #expect(run.usernames == ["fr0zen.capitals@e2e.local"])
    }

    @Test("a second-factor challenge asks for the code instead of failing")
    func authenticatorCode() async throws {
        let run = try await rehearse(typing: Self.password, authenticatorCode: "123456")
        #expect(run.code == 0, "output: \(run.output)")
        #expect(run.asked.count == 2)
        #expect(run.asked.last == "Authenticator code: ")
        #expect(run.grants == ["password", "password"])
        #expect(!run.output.contains("123456"))
    }

    @Test("an accepted login with an account key that will not open fails at step unwrap-account-key")
    func badAccountKey() async throws {
        let run = try await rehearse(typing: Self.password, brokenAccountKey: true)
        #expect(run.code == 1)
        #expect(run.output.contains("step unwrap-account-key failed"), "output: \(run.output)")
        #expect(!run.output.contains(Self.password))
    }
}
