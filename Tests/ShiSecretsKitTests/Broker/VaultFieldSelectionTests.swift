import Foundation
@testable import ShiSecretsKit
import Testing

@Suite("VaultFieldSelection picks a part of a vault item and names what is missing")
struct VaultFieldSelectionTests {

    private let login: [String: String] = [
        VaultFieldSelection.typeKey: "login",
        "username": "user-fixture",
        "password": "pw-fixture",
        "uri": "https://example.test",
    ]

    @Test("nothing in the vault under that name is not found")
    func notFound() {
        #expect(VaultFieldSelection.select(from: [:], field: nil) == .notFound)
    }

    @Test("a login answers its password unless a field is named")
    func loginDefault() {
        #expect(VaultFieldSelection.select(from: login, field: nil) == .value("pw-fixture"))
        #expect(VaultFieldSelection.select(from: login, field: "uri") == .value("https://example.test"))
    }

    @Test("an item with no kind keeps answering its value, as entries written before the kind existed do")
    func legacyValue() {
        #expect(VaultFieldSelection.select(from: ["value": "v-fixture"], field: nil) == .value("v-fixture"))
    }

    @Test("an absent field and an empty one are different reasons")
    func absentVersusEmpty() {
        let emptyPassword = login.merging(["password": ""]) { $1 }
        guard case let .unavailable(empty) = VaultFieldSelection.select(from: emptyPassword, field: nil),
              case let .unavailable(absent) = VaultFieldSelection.select(from: login, field: "totp") else {
            Issue.record("both must be unavailable")
            return
        }
        #expect(empty.isEmpty)
        #expect(!absent.isEmpty)
        #expect(absent.available == ["password", "uri", "username"])
        #expect(absent.kind == .login)
    }

    @Test("the reason carries names only")
    func messageHasNoValues() {
        guard case let .unavailable(reason) = VaultFieldSelection.select(from: login, field: "totp") else {
            Issue.record("expected unavailable")
            return
        }
        let message = reason.message(for: "the-name")
        #expect(message.contains("a login item"))
        #expect(!message.contains("pw-fixture"))
        #expect(!message.contains("user-fixture"))
        #expect(!message.contains(VaultFieldSelection.typeKey))
    }

    @Test("get's arguments: name, --field in both spellings, --check-exists in any position")
    func arguments() throws {
        #expect(try SecretGetArguments.parse(["n"]) == SecretGetArguments(name: "n", field: nil, checkExists: false))
        #expect(try SecretGetArguments.parse(["n", "--field", "username"]).field == "username")
        #expect(try SecretGetArguments.parse(["--field=uri", "n"]).field == "uri")
        #expect(try SecretGetArguments.parse(["--check-exists", "n"]).checkExists)
        #expect(throws: SecretGetArguments.Failure.missingName) { _ = try SecretGetArguments.parse(["--field", "x"]) }
        #expect(throws: SecretGetArguments.Failure.missingFieldValue) { _ = try SecretGetArguments.parse(["n", "--field"]) }
    }
}
