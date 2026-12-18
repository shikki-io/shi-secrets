import struct CoreKit.JSONCodec
import CoreKitTestSupport
import Crypto
import Foundation
import Testing
@testable import ShiSecretsKit

/// VaultAuditTests: the audit counts by type and by plaintext / encrypted / error,
/// and never carries an item name or a value.
@Suite("Vault audit")
struct VaultAuditTests {

    private let keys = SymmetricKeyPair(encKey: SymmetricKey(size: .bits256), macKey: SymmetricKey(size: .bits256))
    private let otherKeys = SymmetricKeyPair(encKey: SymmetricKey(size: .bits256), macKey: SymmetricKey(size: .bits256))

    private func cipher(_ id: String, type: Int, name: String?, notes: String? = nil) throws -> RawCipher {
        var object: [String: JSONValue] = ["id": .string(id), "type": .int(Int64(type))]
        if let name { object["name"] = .string(name) }
        if let notes { object["notes"] = .string(notes) }
        return RawCipher(id: id, json: try JSONCodec.numericDates.encode(JSONValue.object(object)))
    }

    private func enc(_ text: String, _ pair: SymmetricKeyPair? = nil) throws -> String {
        try BitwardenCrypto.encrypt(text, using: pair ?? keys).serialized
    }

    private func fixture() throws -> InMemoryCipherVault {
        InMemoryCipherVault([
            try cipher("1", type: 1, name: try enc("visible-name-1")),
            try cipher("2", type: 1, name: "plain-name-2", notes: "plain-value-2"),
            try cipher("3", type: 2, name: try enc("visible-name-3"), notes: "plain-value-3"),
            try cipher("4", type: 2, name: try enc("visible-name-4", otherKeys)),
            try cipher("5", type: 3, name: nil),
        ])
    }

    @Test("counts split by plaintext, encrypted and error, overall and per type")
    func counts() async throws {
        let report = try await VaultAudit.run(vault: try fixture(), keys: keys)

        #expect(report.overall == VaultAuditCounts(total: 5, plaintext: 2, encrypted: 1, errors: 2))
        #expect(report.byType["login"] == VaultAuditCounts(total: 2, plaintext: 1, encrypted: 1, errors: 0))
        #expect(report.byType["secure-note"] == VaultAuditCounts(total: 2, plaintext: 1, encrypted: 0, errors: 1))
        #expect(report.byType["card"] == VaultAuditCounts(total: 1, plaintext: 0, encrypted: 0, errors: 1))
    }

    @Test("neither the text nor the JSON carries a name or a value")
    func noNames() async throws {
        let report = try await VaultAudit.run(vault: try fixture(), keys: keys)
        let text = report.lines().joined(separator: "\n")
            + String(decoding: try JSONCodec.numericDates.encode(report), as: UTF8.self)

        for secret in ["visible-name", "plain-name", "plain-value"] { #expect(!text.contains(secret)) }
    }

    @Test("after a safe re-encrypt the audit shows no plaintext")
    func cleanAfterReencrypt() async throws {
        let vault = InMemoryCipherVault([try cipher("1", type: 2, name: "n", notes: "v")])
        let url = try TestScratch.forPackage().makeScratchDir(scope: "vault-audit").appending(component: "vault.svb")

        _ = try await SafeReencrypt(vault: vault, keys: keys).apply(backupURL: url)
        let report = try await VaultAudit.run(vault: vault, keys: keys)

        #expect(report.overall == VaultAuditCounts(total: 1, plaintext: 0, encrypted: 1, errors: 0))
    }
}
