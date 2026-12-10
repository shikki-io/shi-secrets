import Crypto
import Foundation

// SafeReencrypt: re-encrypting a live vault with a backup, a dry run and a rollback.
//
// The plain re-encrypt rewrites every plaintext cipher in place
// and has no way back. This wraps it:
//
//   1. back up every cipher, encrypted with a key derived from the vault key;
//   2. verify the backup by decrypting it and comparing digests, then restore it
//      into an in-memory COPY of the vault and compare again;
//   3. dry run: count what would change, and what is expected to fail (0);
//   4. apply: rewrite plaintext ciphers, then check that every rewritten cipher
//      decrypts back to what it was and that no other cipher moved; on any
//      mismatch or write error, restore every written cipher from the backup and
//      verify the restore.
//
// Nothing here prints or returns a secret or an item name. Ciphers are named by
// an opaque id: the first 8 hex chars of sha256(cipher id).

// MARK: - Vault seam

/// One cipher exactly as the server returned it.
public struct RawCipher: Sendable, Equatable {
    public let id: String
    public let json: Data

    public init(id: String, json: Data) {
        self.id = id
        self.json = json
    }

    var object: [String: JSONValue]? {
        guard case let .object(fields)? = try? JSONDecoder().decode(JSONValue.self, from: json) else { return nil }
        return fields
    }

    private func text(_ field: String) -> String? {
        guard case let .string(value)? = object?[field] else { return nil }
        return value
    }

    public var name: String? { text("name") }
    public var notes: String? { text("notes") }

    /// The JSON with keys sorted, so a re-serialisation compares equal.
    static func canonical(_ fields: [String: JSONValue]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(JSONValue.object(fields))
    }

    /// sha256 of the canonical JSON.
    public var digest: String {
        guard let object, let data = try? Self.canonical(object) else { return SHA256.hash(data: json).hex }
        return SHA256.hash(data: data).hex
    }

    /// Opaque, stable, safe to print.
    public var opaqueId: String { String(SHA256.hash(data: Data(id.utf8)).hex.prefix(8)) }

    func replacing(name: String, notes: String?) -> RawCipher? {
        guard var object else { return nil }
        object["name"] = .string(name)
        if let notes { object["notes"] = .string(notes) }
        guard let data = try? Self.canonical(object) else { return nil }
        return RawCipher(id: id, json: data)
    }
}

/// The part of a Vaultwarden vault the re-encrypt needs.
public protocol CipherVault: Sendable {
    func listRaw() async throws -> [RawCipher]
    /// Overwrites the cipher with this exact JSON body.
    func putRaw(_ cipher: RawCipher) async throws
}

/// An in-memory vault: the copy a backup is restored into, and the fake in tests.
public actor InMemoryCipherVault: CipherVault {
    private var ciphers: [String: RawCipher] = [:]
    private var order: [String] = []

    public init(_ initial: [RawCipher] = []) {
        for cipher in initial { ciphers[cipher.id] = cipher; order.append(cipher.id) }
    }

    public func listRaw() async throws -> [RawCipher] { order.compactMap { ciphers[$0] } }

    public func putRaw(_ cipher: RawCipher) async throws {
        if ciphers[cipher.id] == nil { order.append(cipher.id) }
        ciphers[cipher.id] = cipher
    }
}

// MARK: - Backup

public enum VaultBackupError: Error, Equatable, CustomStringConvertible {
    case badFormat
    case decryptFailed

    public var description: String {
        switch self {
        case .badFormat: return "vault backup: unrecognised file"
        case .decryptFailed: return "vault backup: could not decrypt (wrong key or corrupted file)"
        }
    }
}

/// An encrypted snapshot of every cipher. AES-256-GCM, key derived with HKDF from
/// the vault key, so the backup opens whenever the vault itself can be unlocked.
public enum VaultBackup {

    private static let magic = Data("SVB1".utf8)

    private struct Payload: Codable {
        struct Item: Codable { let id: String; let json: Data }
        let createdAt: Date
        let items: [Item]
    }

    private static func key(from keys: SymmetricKeyPair) -> SymmetricKey {
        let enc = keys.encKey.withUnsafeBytes { Data($0) }
        let mac = keys.macKey.withUnsafeBytes { Data($0) }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: enc),
            salt: mac,
            info: Data("shikki-vault-backup-v1".utf8),
            outputByteCount: 32
        )
    }

    public static func seal(_ ciphers: [RawCipher], keys: SymmetricKeyPair, at date: Date = Date()) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let plain = try encoder.encode(Payload(createdAt: date, items: ciphers.map { .init(id: $0.id, json: $0.json) }))
        let box = try AES.GCM.seal(plain, using: key(from: keys))
        guard let combined = box.combined else { throw VaultBackupError.badFormat }
        return magic + combined
    }

    public static func open(_ data: Data, keys: SymmetricKeyPair) throws -> [RawCipher] {
        guard data.count > magic.count, data.prefix(magic.count) == magic else { throw VaultBackupError.badFormat }
        let plain: Data
        do {
            let box = try AES.GCM.SealedBox(combined: data.dropFirst(magic.count))
            plain = try AES.GCM.open(box, using: key(from: keys))
        } catch {
            throw VaultBackupError.decryptFailed
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let payload = try? decoder.decode(Payload.self, from: plain) else { throw VaultBackupError.badFormat }
        return payload.items.map { RawCipher(id: $0.id, json: $0.json) }
    }
}

// MARK: - Report

public struct ReencryptCounts: Sendable, Codable, Equatable {
    public let total: Int
    public let plaintext: Int
    public let encrypted: Int

    public init(total: Int, plaintext: Int, encrypted: Int) {
        self.total = total
        self.plaintext = plaintext
        self.encrypted = encrypted
    }
}

public struct SafeReencryptReport: Sendable, Codable, Equatable {
    public enum Mode: String, Sendable, Codable { case dryRun = "dry-run", apply }

    public let mode: Mode
    public let before: ReencryptCounts
    /// Counts re-read from the vault after the run. Equal to `before` on a dry run or a rollback.
    public let after: ReencryptCounts
    /// Ciphers that would be (dry run) or were (apply) re-encrypted.
    public let reencrypted: Int
    /// Ciphers a dry run expects to fail. Must be 0 for an apply to start.
    public let expectedFailures: Int
    public let backupPath: String?
    public let backupVerified: Bool
    public let restoreTestedOnCopy: Bool
    public let rolledBack: Bool
    public let rollbackVerified: Bool
    /// opaque id → reason. Never a name.
    public let failures: [String: String]

    public var succeeded: Bool {
        failures.isEmpty && !rolledBack && (mode == .dryRun ? expectedFailures == 0 : after.plaintext == 0)
    }

    public init(
        mode: Mode, before: ReencryptCounts, after: ReencryptCounts, reencrypted: Int,
        expectedFailures: Int, backupPath: String?, backupVerified: Bool, restoreTestedOnCopy: Bool,
        rolledBack: Bool, rollbackVerified: Bool, failures: [String: String]
    ) {
        self.mode = mode
        self.before = before
        self.after = after
        self.reencrypted = reencrypted
        self.expectedFailures = expectedFailures
        self.backupPath = backupPath
        self.backupVerified = backupVerified
        self.restoreTestedOnCopy = restoreTestedOnCopy
        self.rolledBack = rolledBack
        self.rollbackVerified = rollbackVerified
        self.failures = failures
    }

    /// Plain text for the CLI and the PR. Counts and opaque ids only.
    public func lines() -> [String] {
        var out = ["Mode            : \(mode.rawValue)"]
        out.append("Before          : \(before.total) ciphers, \(before.plaintext) plaintext, \(before.encrypted) encrypted")
        out.append("After           : \(after.total) ciphers, \(after.plaintext) plaintext, \(after.encrypted) encrypted")
        out.append("Re-encrypted    : \(reencrypted)\(mode == .dryRun ? " (would be)" : "")")
        out.append("Expected failures: \(expectedFailures)")
        if let backupPath {
            out.append("Backup          : \(backupPath) (verified: \(backupVerified), restore tested on a copy: \(restoreTestedOnCopy))")
        }
        if rolledBack { out.append("ROLLED BACK     : restore verified: \(rollbackVerified)") }
        for (id, reason) in failures.sorted(by: { $0.key < $1.key }) { out.append("Failure         : \(id): \(reason)") }
        return out
    }
}

public enum SafeReencryptError: Error, Equatable, CustomStringConvertible {
    case backupVerificationFailed(String)
    case expectedFailures(Int)

    public var description: String {
        switch self {
        case .backupVerificationFailed(let why): return "re-encrypt refused: backup not verified (\(why)); nothing was written"
        case .expectedFailures(let n): return "re-encrypt refused: the dry run expects \(n) failure(s); nothing was written"
        }
    }
}

// MARK: - Runner

public struct SafeReencrypt: Sendable {

    private let vault: any CipherVault
    private let keys: SymmetricKeyPair

    public init(vault: any CipherVault, keys: SymmetricKeyPair) {
        self.vault = vault
        self.keys = keys
    }

    private static func counts(_ ciphers: [RawCipher]) -> ReencryptCounts {
        let encrypted = ciphers.filter { EncString.looksEncrypted($0.name ?? "") }.count
        return ReencryptCounts(total: ciphers.count, plaintext: ciphers.count - encrypted, encrypted: encrypted)
    }

    /// What encrypting this cipher would produce, or why it cannot be done.
    private func prepare(_ cipher: RawCipher) -> Result<RawCipher, Error> {
        guard let name = cipher.name else { return .failure(PrepareError.noName) }
        do {
            let encName = try BitwardenCrypto.encrypt(name, using: keys).serialized
            var encNotes: String?
            if let notes = cipher.notes, !EncString.looksEncrypted(notes) {
                encNotes = try BitwardenCrypto.encrypt(notes, using: keys).serialized
            }
            guard let rewritten = cipher.replacing(name: encName, notes: encNotes) else { return .failure(PrepareError.noBody) }
            return .success(rewritten)
        } catch {
            return .failure(error)
        }
    }

    private enum PrepareError: Error, CustomStringConvertible {
        case noName, noBody
        var description: String { self == .noName ? "cipher has no name field" : "cipher body is not a JSON object" }
    }

    /// Dry run: counts only, nothing written, no backup file.
    public func dryRun() async throws -> SafeReencryptReport {
        let ciphers = try await vault.listRaw()
        let before = Self.counts(ciphers)
        let plaintext = ciphers.filter { !EncString.looksEncrypted($0.name ?? "") }
        var failures: [String: String] = [:]
        for cipher in plaintext {
            if case .failure(let error) = prepare(cipher) { failures[cipher.opaqueId] = String(describing: error) }
        }
        return SafeReencryptReport(
            mode: .dryRun, before: before, after: before, reencrypted: plaintext.count - failures.count,
            expectedFailures: failures.count, backupPath: nil, backupVerified: false, restoreTestedOnCopy: false,
            rolledBack: false, rollbackVerified: false, failures: failures
        )
    }

    /// Backup, verify, restore-test on a copy, rewrite, verify, roll back on any problem.
    public func apply(backupURL: URL) async throws -> SafeReencryptReport {
        let originals = try await vault.listRaw()
        let before = Self.counts(originals)
        let plaintext = originals.filter { !EncString.looksEncrypted($0.name ?? "") }

        // 1. Preflight: every cipher must be encryptable before anything is written.
        var prepared: [(original: RawCipher, rewritten: RawCipher)] = []
        var expected: [String: String] = [:]
        for cipher in plaintext {
            switch prepare(cipher) {
            case .success(let rewritten): prepared.append((cipher, rewritten))
            case .failure(let error): expected[cipher.opaqueId] = String(describing: error)
            }
        }
        if !expected.isEmpty { throw SafeReencryptError.expectedFailures(expected.count) }

        // 2. Encrypted backup, written 0600.
        let sealed = try VaultBackup.seal(originals, keys: keys)
        try FileManager.default.createDirectory(at: backupURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try sealed.write(to: backupURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: backupURL.path)

        // 3. Verify: read the file back, decrypt, compare digests.
        let reread: [RawCipher]
        do { reread = try VaultBackup.open(try Data(contentsOf: backupURL), keys: keys) }
        catch { throw SafeReencryptError.backupVerificationFailed(String(describing: error)) }
        guard Self.sameDigests(reread, originals) else { throw SafeReencryptError.backupVerificationFailed("digests differ") }

        // 4. Restore test on a copy: an empty vault restored from the backup must equal the original.
        let copy = InMemoryCipherVault()
        for cipher in reread { try await copy.putRaw(cipher) }
        guard Self.sameDigests(try await copy.listRaw(), originals) else {
            throw SafeReencryptError.backupVerificationFailed("restore into a copy differs")
        }

        // 5. Rewrite.
        var failures: [String: String] = [:]
        var written: [RawCipher] = []
        for pair in prepared {
            do {
                try await vault.putRaw(pair.rewritten)
                written.append(pair.original)
            } catch {
                failures[pair.original.opaqueId] = String(describing: error)
                break
            }
        }

        // 6. Verify what was written, and that nothing else moved.
        if failures.isEmpty { failures = try await verifyAfterWrite(prepared: prepared, originals: originals) }

        // 7. Roll back on any problem.
        if !failures.isEmpty {
            var rollbackFailures = failures
            let toRestore = written + prepared.map(\.original).filter { o in !written.contains { $0.id == o.id } }
            for original in toRestore {
                do { try await vault.putRaw(original) }
                catch { rollbackFailures[original.opaqueId] = "rollback write failed: \(error)" }
            }
            let afterRollback = try await vault.listRaw()
            let restored = Self.sameDigests(afterRollback, originals)
            return SafeReencryptReport(
                mode: .apply, before: before, after: Self.counts(afterRollback), reencrypted: 0,
                expectedFailures: 0, backupPath: backupURL.path, backupVerified: true, restoreTestedOnCopy: true,
                rolledBack: true, rollbackVerified: restored, failures: rollbackFailures
            )
        }

        let after = try await vault.listRaw()
        return SafeReencryptReport(
            mode: .apply, before: before, after: Self.counts(after), reencrypted: prepared.count,
            expectedFailures: 0, backupPath: backupURL.path, backupVerified: true, restoreTestedOnCopy: true,
            rolledBack: false, rollbackVerified: false, failures: [:]
        )
    }

    private func verifyAfterWrite(
        prepared: [(original: RawCipher, rewritten: RawCipher)], originals: [RawCipher]
    ) async throws -> [String: String] {
        let now = Dictionary(uniqueKeysWithValues: try await vault.listRaw().map { ($0.id, $0) })
        var failures: [String: String] = [:]
        let rewrittenIds = Set(prepared.map(\.original.id))
        for pair in prepared {
            guard let current = now[pair.original.id] else { failures[pair.original.opaqueId] = "missing after write"; continue }
            guard let name = current.name, EncString.looksEncrypted(name),
                  let enc = try? EncString.parse(name),
                  let plain = try? BitwardenCrypto.decrypt(enc, using: keys), plain == pair.original.name else {
                failures[pair.original.opaqueId] = "name does not decrypt back to the original"
                continue
            }
            if let originalNotes = pair.original.notes, !EncString.looksEncrypted(originalNotes) {
                guard let notes = current.notes, let encNotes = try? EncString.parse(notes),
                      let plainNotes = try? BitwardenCrypto.decrypt(encNotes, using: keys), plainNotes == originalNotes else {
                    failures[pair.original.opaqueId] = "notes do not decrypt back to the original"
                    continue
                }
            }
        }
        for original in originals where !rewrittenIds.contains(original.id) {
            if now[original.id]?.digest != original.digest { failures[original.opaqueId] = "untouched cipher changed" }
        }
        if now.count != originals.count { failures["vault"] = "cipher count changed from \(originals.count) to \(now.count)" }
        return failures
    }

    private static func sameDigests(_ lhs: [RawCipher], _ rhs: [RawCipher]) -> Bool {
        lhs.count == rhs.count
            && Dictionary(uniqueKeysWithValues: lhs.map { ($0.id, $0.digest) })
            == Dictionary(uniqueKeysWithValues: rhs.map { ($0.id, $0.digest) })
    }
}

private extension Digest {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
