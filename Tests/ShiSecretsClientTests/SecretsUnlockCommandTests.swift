import Foundation
import ShiSecrets
import ShiSecretsKit
import Testing

private actor Sent {
    private(set) var pairs: [[String]] = []
    func record(_ password: String, _ email: String) { pairs.append([email, password]) }
}

@Suite("SecretsUnlockCommand")
struct SecretsUnlockCommandTests {

    @Test("with no flag the saved Keychain entry is sent to the broker")
    func unlocksFromTheSavedEntry() async {
        let sent = Sent()
        let store = InMemoryMasterPasswordStore(entry: MasterPasswordEntry(email: "a@b.c", password: "pw"))
        let code = await SecretsUnlockCommand(
            email: nil, fromStdin: false, store: store,
            unlock: { password, email in await sent.record(password, email) }
        ).run()
        #expect(code == 0)
        #expect(await sent.pairs == [["a@b.c", "pw"]])
    }

    @Test("with no flag and nothing saved it fails without calling the broker")
    func failsWhenNothingIsSaved() async {
        let sent = Sent()
        let code = await SecretsUnlockCommand(
            email: nil, fromStdin: false, store: InMemoryMasterPasswordStore(),
            unlock: { password, email in await sent.record(password, email) }
        ).run()
        #expect(code == 1)
        #expect(await sent.pairs.isEmpty)
    }

    @Test("with --email the typed password is sent, not the saved one")
    func unlocksFromTypedPassword() async {
        let sent = Sent()
        let store = InMemoryMasterPasswordStore(entry: MasterPasswordEntry(email: "saved@b.c", password: "saved"))
        let code = await SecretsUnlockCommand(
            email: "me@b.c", fromStdin: false, store: store,
            unlock: { password, email in await sent.record(password, email) },
            secretReader: { "typed" }
        ).run()
        #expect(code == 0)
        #expect(await sent.pairs == [["me@b.c", "typed"]])
    }

    @Test("--password-stdin reads the password from stdin")
    func unlocksFromStdin() async {
        let sent = Sent()
        let code = await SecretsUnlockCommand(
            email: "me@b.c", fromStdin: true, store: InMemoryMasterPasswordStore(),
            unlock: { password, email in await sent.record(password, email) },
            stdinReader: { "piped" }
        ).run()
        #expect(code == 0)
        #expect(await sent.pairs == [["me@b.c", "piped"]])
    }

    @Test("a broker refusal is exit 1")
    func brokerRefusal() async {
        struct Refused: Error {}
        let code = await SecretsUnlockCommand(
            email: "me@b.c", fromStdin: false, store: InMemoryMasterPasswordStore(),
            unlock: { _, _ in throw Refused() },
            secretReader: { "pw" }
        ).run()
        #expect(code == 1)
    }

    @Test("unlock is a registered sub-verb")
    func isRegistered() {
        #expect(ShiSecretsPlugin.subVerbs.contains("unlock"))
    }
}
