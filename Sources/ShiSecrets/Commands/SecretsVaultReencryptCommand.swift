import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// `shi secrets vault reencrypt [--apply] [--json]`.
///
/// Without `--apply` it only counts. With it the broker backs the vault up,
/// proves the backup restores, rewrites, verifies, and rolls back on any failure.
/// Output is counts and opaque ids, never an item name or a value.
public struct SecretsVaultReencryptCommand {
    public let apply: Bool
    public let json: Bool

    public init(apply: Bool, json: Bool) {
        self.apply = apply
        self.json = json
    }

    public func run() async -> Int32 {
        let client = ProductionBrokerClient(socket: SocketConnection())
        do {
            let status = try await client.vaultStatus()
            if status.locked {
                fputs("The vault is locked\(status.reason.map { " (\($0))" } ?? ""). It unlocks with Touch ID when the screen unlocks (needs `shi secrets setup master-password` done once)\n", stderr)
                return 2
            }
            let report = try await client.vaultReencryptSafe(apply: apply)
            if json {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
                if let data = try? encoder.encode(report), let text = String(data: data, encoding: .utf8) { print(text) }
            } else {
                for line in report.lines() { print(line) }
                if !apply { print("Dry run only. Re-run with --apply to back up, re-encrypt and verify.") }
            }
            return report.succeeded ? 0 : 1
        } catch {
            fputs("vault reencrypt failed: \(error)\n", stderr)
            return 1
        }
    }
}

/// `shi secrets vault audit [--json]`: read-only counts, never an item name.
public struct SecretsVaultAuditCommand {
    public let json: Bool

    public init(json: Bool) { self.json = json }

    public func run() async -> Int32 {
        let client = ProductionBrokerClient(socket: SocketConnection())
        do {
            let status = try await client.vaultStatus()
            if status.locked {
                fputs("The vault is locked\(status.reason.map { " (\($0))" } ?? "").\n", stderr)
                return 2
            }
            let report = try await client.vaultAudit()
            if json {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
                if let data = try? encoder.encode(report), let text = String(data: data, encoding: .utf8) { print(text) }
            } else {
                for line in report.lines() { print(line) }
            }
            return 0
        } catch {
            fputs("vault audit failed: \(error)\n", stderr)
            return 1
        }
    }
}
