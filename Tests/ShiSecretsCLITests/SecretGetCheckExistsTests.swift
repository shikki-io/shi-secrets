import Foundation
@testable import ShiSecretsCLI
import ShiSecretsClient
import ShiSecretsKit
import Testing

@Suite("shi secret get --check-exists answers by exit status and never reads a value")
struct SecretGetCheckExistsTests {

    private func entry(_ name: String) -> VaultEntryRef {
        VaultEntryRef(name: name, scope: "\(name)", tier: .warm, usageState: .warm,
                      lastRotated: Date(timeIntervalSince1970: 0),
                      rotationDue: Date(timeIntervalSince1970: 3600))
    }

    @Test("a present name prints nothing and reads nothing")
    func present() async throws {
        let client = RecordingBrokerClient()
        await client.seedListings([entry("hanko/broker-signing-key")])
        let cmd = SecretCommand(client: client) { _ in nil }

        let out = try await cmd.run(subcommand: .get, args: ["hanko/broker-signing-key", SecretGetFlag.checkExists.rawValue])

        #expect(out.stdout.isEmpty)
        #expect(out.stderr.isEmpty)
        #expect(await client.getCalls.isEmpty)
    }

    @Test("an absent name throws, even when a longer name shares its prefix")
    func absent() async throws {
        let client = RecordingBrokerClient()
        await client.seedListings([entry("hanko/broker-signing-key-old")])
        let cmd = SecretCommand(client: client) { _ in nil }

        await #expect(throws: SecretCommandError.absent(name: "hanko/broker-signing-key")) {
            _ = try await cmd.run(subcommand: .get, args: [SecretGetFlag.checkExists.rawValue, "hanko/broker-signing-key"])
        }
        #expect(await client.getCalls.isEmpty)
    }

    @Test("--field reaches the broker with the name")
    func fieldIsForwarded() async throws {
        let client = RecordingBrokerClient()
        let cmd = SecretCommand(client: client) { _ in nil }

        _ = try await cmd.run(subcommand: .get, args: ["idmsa.apple.com", "--field", "username"])

        #expect(await client.getCalls == [.init(name: "idmsa.apple.com", field: "username")])
    }
}
