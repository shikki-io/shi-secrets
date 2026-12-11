import CoreKitTestSupport
import Crypto
import Foundation
import ShiSecretsClient
import ShiSecretsKit
import Testing
@testable import ShiSecretsBrokerd

@Suite("A failure below a boundary arrives as that boundary's error")
struct ErrorMappingTests {

    private func unwritableFile(_ scope: String) throws -> URL {
        let blocker = try TestScratch.forPackage().makeScratchDir(scope: scope).appending(component: "not-a-directory")
        try Data().write(to: blocker)
        return blocker.appending(component: "file")
    }

    @Test("a custody file that cannot be written is storageFailed")
    func custody() async throws {
        let custody = FileBackedVaultKeyCustody(fileURL: try unwritableFile("custody-unwritable"))
        let keys = SymmetricKeyPair(encKey: SymmetricKey(size: .bits256), macKey: SymmetricKey(size: .bits256))

        do {
            try await custody.store(keys)
            Issue.record("the store should have failed")
        } catch {
            guard case .storageFailed = error else {
                Issue.record("expected storageFailed, got \(error)")
                return
            }
        }
    }

    @Test("an agent registry that cannot be written is notSaved")
    func registry() async throws {
        let registry = AgentRegistry(url: try unwritableFile("registry-unwritable"))

        do {
            _ = try await registry.add(name: "ci-bot", scopes: ["ci/**"], ttl: 60)
            Issue.record("the add should have failed")
        } catch {
            guard case .notSaved = error else {
                Issue.record("expected notSaved, got \(error)")
                return
            }
        }
    }

    @Test("a vault failure keeps its own text inside BWClientError")
    func vaultClient() async {
        let client = InMemoryBWClient()

        await #expect(throws: BWClientError.vault(reason: "\(VaultReencryptError.notWired)")) {
            _ = try await client.vaultAudit()
        }
    }

    @Test("a locked or logged-out vault stays a named vault state through the mapping")
    func vaultAuthStatesSurvive() {
        let locked = BWClientError.wrapping(VaultUnlockError.locked)
        let loggedOut = BWClientError.wrapping(VaultwardenClientError.notAuthenticated)
        let genuine = BWClientError.wrapping(VaultReencryptError.notWired)

        #expect(locked == .authRequired(.locked))
        #expect(loggedOut == .authRequired(.sessionExpired))
        #expect(VaultAuthRequired.classifyBroker(locked) == .locked)
        #expect(VaultAuthRequired.classifyBroker(loggedOut) == .sessionExpired)
        #expect(VaultAuthRequired.classifyBroker(genuine) == nil)
    }

    @Test("reading through an any BWClient keeps the vault state typed")
    func fieldsKeepsAuthState() async {
        let client: any BWClient = FailingBWClient(failure: VaultUnlockError.locked)

        let outcome = await client.fields(named: "anything")

        guard case let .failure(error) = outcome else {
            Issue.record("a locked vault cannot answer a read")
            return
        }
        #expect(error == .authRequired(.locked))
    }

    @Test("a missing broker socket is socketUnavailable")
    func brokerClient() async throws {
        let missing = try TestScratch.forPackage().makeScratchDir(scope: "no-broker").appending(component: "s")
        let client = ProductionBrokerClient(socket: SocketConnection(socketPath: missing.path), agentToken: nil)

        do {
            _ = try await client.list(filter: nil)
            Issue.record("there is no broker to answer")
        } catch {
            guard case .socketUnavailable = error else {
                Issue.record("expected socketUnavailable, got \(error)")
                return
            }
        }
    }
}
