import Foundation

/// Counts of one group of ciphers. `errors` are ciphers that claim to be
/// encrypted but do not decrypt with the vault key, or have no name at all.
public struct VaultAuditCounts: Sendable, Codable, Equatable {
    public var total = 0
    public var plaintext = 0
    public var encrypted = 0
    public var errors = 0

    public init(total: Int = 0, plaintext: Int = 0, encrypted: Int = 0, errors: Int = 0) {
        self.total = total
        self.plaintext = plaintext
        self.encrypted = encrypted
        self.errors = errors
    }
}

/// Read-only picture of the vault: counts overall and by cipher type.
/// Carries no item name, value or id.
public struct VaultAuditReport: Sendable, Codable, Equatable {
    public let overall: VaultAuditCounts
    public let byType: [String: VaultAuditCounts]

    public init(overall: VaultAuditCounts, byType: [String: VaultAuditCounts]) {
        self.overall = overall
        self.byType = byType
    }

    public func lines() -> [String] {
        func row(_ label: String, _ c: VaultAuditCounts) -> String {
            "\(label): total=\(c.total) plaintext=\(c.plaintext) encrypted=\(c.encrypted) errors=\(c.errors)"
        }
        return [row("all", overall)] + byType.sorted { $0.key < $1.key }.map { row($0.key, $0.value) }
    }
}

public enum VaultAudit {

    private static func typeLabel(_ cipher: RawCipher) -> String {
        guard case let .int(type)? = cipher.object?["type"] else { return "unknown" }
        switch type {
        case 1: return "login"
        case 2: return "secure-note"
        case 3: return "card"
        case 4: return "identity"
        default: return "unknown"
        }
    }

    private enum State { case plaintext, encrypted, error }

    private static func state(of cipher: RawCipher, keys: SymmetricKeyPair) -> State {
        guard let name = cipher.name else { return .error }
        guard EncString.looksEncrypted(name) else { return .plaintext }
        for field in [name, cipher.notes].compactMap({ $0 }) where EncString.looksEncrypted(field) {
            guard let enc = try? EncString.parse(field),
                  (try? BitwardenCrypto.decryptToData(enc, using: keys)) != nil else { return .error }
        }
        if let notes = cipher.notes, !notes.isEmpty, !EncString.looksEncrypted(notes) { return .plaintext }
        return .encrypted
    }

    public static func run(vault: any CipherVault, keys: SymmetricKeyPair) async throws -> VaultAuditReport {
        var overall = VaultAuditCounts()
        var byType: [String: VaultAuditCounts] = [:]
        for cipher in try await vault.listRaw() {
            let result = state(of: cipher, keys: keys)
            var group = byType[typeLabel(cipher)] ?? VaultAuditCounts()
            for keyPath in [\VaultAuditCounts.total, counter(for: result)] {
                overall[keyPath: keyPath] += 1
                group[keyPath: keyPath] += 1
            }
            byType[typeLabel(cipher)] = group
        }
        return VaultAuditReport(overall: overall, byType: byType)
    }

    private static func counter(for state: State) -> WritableKeyPath<VaultAuditCounts, Int> {
        switch state {
        case .plaintext: return \.plaintext
        case .encrypted: return \.encrypted
        case .error: return \.errors
        }
    }
}

/// The re-encrypt rehearsed on an in-memory copy of the vault. The server is
/// only ever read.
public struct VaultRehearsalReport: Sendable, Codable, Equatable {
    public let before: VaultAuditReport
    public let dryRun: SafeReencryptReport
    public let applied: SafeReencryptReport
    public let after: VaultAuditReport

    public var succeeded: Bool {
        dryRun.expectedFailures == 0 && applied.succeeded && after.overall.plaintext == 0
            && after.overall.errors == before.overall.errors
    }

    /// Counts only.
    public func lines() -> [String] {
        ["Rehearsal on an in-memory copy. Nothing was written to the vault server.", "", "Before:"]
            + before.lines().map { "  " + $0 }
            + ["", "Dry run: would re-encrypt \(dryRun.reencrypted), expected failures \(dryRun.expectedFailures)",
               "Apply on the copy: re-encrypted \(applied.reencrypted), failures \(applied.failures.count), rolled back \(applied.rolledBack)",
               "Backup verified \(applied.backupVerified), restore tested on a copy \(applied.restoreTestedOnCopy)",
               "", "After (copy):"]
            + after.lines().map { "  " + $0 }
            + ["", "Result: \(succeeded ? "OK" : "NOT OK")"]
    }

    public static func run(copyOf vault: any CipherVault, keys: SymmetricKeyPair, backupURL: URL) async throws -> VaultRehearsalReport {
        let copy = InMemoryCipherVault(try await vault.listRaw())
        let runner = SafeReencrypt(vault: copy, keys: keys)
        let before = try await VaultAudit.run(vault: copy, keys: keys)
        let dryRun = try await runner.dryRun()
        let applied = try await runner.apply(backupURL: backupURL)
        let after = try await VaultAudit.run(vault: copy, keys: keys)
        return VaultRehearsalReport(before: before, dryRun: dryRun, applied: applied, after: after)
    }
}
