import struct CoreKit.JSONCodec
import CoreKitTestSupport
import Crypto
import Foundation
import Testing
@testable import ShiSecretsKit

/// SafeReencryptTests: the re-encrypt is backed up, dry-runnable and reversible.
/// Every vault here is an in-memory double; no real vault, Keychain or Touch ID.
private actor FlakyVault: CipherVault {
    private let inner: InMemoryCipherVault
    private let failPutOn: String?
    private let corruptOn: String?
    private var puts = 0

    init(_ ciphers: [RawCipher], failPutOn: String? = nil, corruptOn: String? = nil) {
        inner = InMemoryCipherVault(ciphers)
        self.failPutOn = failPutOn
        self.corruptOn = corruptOn
    }

    var putCount: Int { puts }

    func listRaw() async throws -> [RawCipher] { try await inner.listRaw() }

    func putRaw(_ cipher: RawCipher) async throws {
        puts += 1
        struct Boom: Error {}
        if cipher.id == failPutOn, EncString.looksEncrypted(cipher.name ?? "") { throw Boom() }
        if cipher.id == corruptOn, EncString.looksEncrypted(cipher.name ?? "") {
            let bad = cipher.replacing(name: "2.AAAA|BBBB|CCCC", notes: nil) ?? cipher
            try await inner.putRaw(bad)
            return
        }
        try await inner.putRaw(cipher)
    }
}

@Suite("Safe re-encrypt")
struct SafeReencryptTests {

    private let keys = SymmetricKeyPair(encKey: SymmetricKey(size: .bits256), macKey: SymmetricKey(size: .bits256))

    private func cipher(_ id: String, name: String, notes: String? = nil) -> RawCipher {
        var object: [String: JSONValue] = [
            "id": .string(id), "name": .string(name), "type": .int(1),
            "login": .object(["username": .string("u-\(id)")]),
        ]
        if let notes { object["notes"] = .string(notes) }
        return RawCipher(id: id, json: try! JSONCodec.numericDates.encode(JSONValue.object(object)))
    }

    private func encrypted(_ id: String, _ plain: String) throws -> RawCipher {
        cipher(id, name: try BitwardenCrypto.encrypt(plain, using: keys).serialized)
    }

    private func fixture() throws -> [RawCipher] {
        [
            cipher("p1", name: "alpha-name", notes: "alpha-notes"),
            cipher("p2", name: "beta-name"),
            try encrypted("e1", "gamma-name"),
            cipher("p3", name: "delta-name", notes: "delta-notes"),
        ]
    }

    private func backupURL(_ scope: String) throws -> URL {
        try TestScratch.forPackage().makeScratchDir(scope: scope).appending(component: "vault.svb")
    }

    @Test("dry run reports counts, expects 0 failures, and writes nothing")
    func dryRun() async throws {
        let vault = FlakyVault(try fixture())

        let report = try await SafeReencrypt(vault: vault, keys: keys).dryRun()

        #expect(report.mode == .dryRun)
        #expect(report.before == ReencryptCounts(total: 4, plaintext: 3, encrypted: 1))
        #expect(report.after == report.before)
        #expect(report.reencrypted == 3)
        #expect(report.expectedFailures == 0)
        #expect(report.backupPath == nil)
        #expect(await vault.putCount == 0)
    }

    @Test("apply backs up, verifies the backup, restores it on a copy, then rewrites every plaintext cipher")
    func applyHappyPath() async throws {
        let original = try fixture()
        let vault = FlakyVault(original)
        let url = try backupURL("safe-reencrypt-happy")

        let report = try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: url)

        #expect(report.succeeded)
        #expect(report.before.plaintext == 3)
        #expect(report.after == ReencryptCounts(total: 4, plaintext: 0, encrypted: 4))
        #expect(report.backupVerified && report.restoreTestedOnCopy && !report.rolledBack)
        #expect(report.failures.isEmpty)
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        let now = try await vault.listRaw()
        let first = try #require(now.first { $0.id == "p1" })
        let name = try BitwardenCrypto.decrypt(try EncString.parse(try #require(first.name)), using: keys)
        #expect(name == "alpha-name")
        let object = try #require(first.object)
        #expect(object["login"] == .object(["username": .string("u-p1")]), "fields other than name and notes survive")
        #expect(object["type"] == .int(1))
    }

    @Test("the backup file is encrypted: no name or note appears in it, and it opens only with the key")
    func backupIsEncrypted() async throws {
        let vault = FlakyVault(try fixture())
        let url = try backupURL("safe-reencrypt-enc")
        _ = try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: url)

        let raw = try Data(contentsOf: url)
        let text = String(decoding: raw, as: UTF8.self)
        #expect(!text.contains("alpha-name") && !text.contains("alpha-notes") && !text.contains("u-p1"))
        let opened = try VaultBackup.open(raw, keys: keys)
        #expect(opened.count == 4)
        let other = SymmetricKeyPair(encKey: SymmetricKey(size: .bits256), macKey: SymmetricKey(size: .bits256))
        #expect(throws: VaultBackupError.decryptFailed) { try VaultBackup.open(raw, keys: other) }
        #expect(throws: VaultBackupError.badFormat) { try VaultBackup.open(Data("nope".utf8), keys: keys) }
    }

    @Test("a write failure rolls every cipher back to its original bytes and says so")
    func rollbackOnWriteFailure() async throws {
        let original = try fixture()
        let vault = FlakyVault(original, failPutOn: "p2")

        let report = try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: try backupURL("safe-reencrypt-rb1"))

        #expect(report.rolledBack && report.rollbackVerified)
        #expect(!report.succeeded)
        #expect(report.after == report.before)
        #expect(report.failures.count == 1)
        let digests = try await vault.listRaw().map(\.digest)
        #expect(digests == original.map(\.digest))
    }

    @Test("a cipher that does not decrypt back after the write triggers a rollback")
    func rollbackOnVerifyFailure() async throws {
        let original = try fixture()
        let vault = FlakyVault(original, corruptOn: "p3")

        let report = try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: try backupURL("safe-reencrypt-rb2"))

        #expect(report.rolledBack && report.rollbackVerified)
        #expect(try await vault.listRaw().map(\.digest) == original.map(\.digest))
        #expect(report.after.plaintext == 3)
    }

    @Test("a cipher that cannot be encrypted stops the run before any write or backup")
    func preflightRefuses() async throws {
        let bad = RawCipher(id: "x", json: try JSONCodec.numericDates.encode(JSONValue.object(["id": .string("x"), "type": .int(1)])))
        let vault = FlakyVault([bad, cipher("p1", name: "n")])
        let url = try backupURL("safe-reencrypt-pre")

        await #expect(throws: SafeReencryptError.expectedFailures(1)) {
            try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: url)
        }
        #expect(await vault.putCount == 0)
        #expect(!FileManager.default.fileExists(atPath: url.path))
        let dry = try await SafeReencrypt(vault: vault, keys: keys).dryRun()
        #expect(dry.expectedFailures == 1)
    }

    @Test("a report never contains an item name, value or note")
    func reportIsOpaque() async throws {
        let vault = FlakyVault(try fixture(), failPutOn: "p1")
        let report = try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: try backupURL("safe-reencrypt-opaque"))

        let text = (report.lines().joined(separator: "\n") + String(decoding: try JSONCodec.numericDates.encode(report), as: UTF8.self)).lowercased()
        for secret in ["alpha-name", "alpha-notes", "beta-name", "delta-name", "u-p1"] { #expect(!text.contains(secret)) }
        #expect(report.failures.keys.allSatisfy { $0.count == 8 })
    }

    @Test("an already-encrypted vault is a no-op: nothing to rewrite, nothing written")
    func nothingToDo() async throws {
        let vault = FlakyVault([try encrypted("e1", "one"), try encrypted("e2", "two")])
        let report = try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: try backupURL("safe-reencrypt-noop"))
        #expect(report.succeeded && report.reencrypted == 0)
        #expect(await vault.putCount == 0)
    }
}
