import Foundation
import ShiSecretsKit
import ShiSecretsClient

// SecretCommand — the `shi secret …` subcommand surface (T57 + T58).
//
// Subcommands:
//   get <name>       — fetch plaintext + render inline footer on stderr
//   fetch <name>     — alias for `get` (operator muscle-memory parity with gh/bw)
//   list             — list vault entries the caller is entitled to
//   set  <name> <v>  — write a vault entry. The value is also read from
//                      `<name>=<v>`, `--stdin` or `--from-file PATH`; a value is
//                      never printed back, not even in an error.
//   rotate <name>    — force-rotate one entry (two-channel confirm)
//   revoke <jti>     — revoke a single token by jti
//
// BR coverage:
//   BR-A-06  get's footer uses `dies in`; NEVER `expires_at`
//   BR-B-03  rotate delegates over the broker socket + two-channel confirm
//
// Wave 5 pass: this is *plumbing* — every subcommand delegates into a
// `BrokerClient` protocol. The production client (Unix socket JSON-RPC)
// lives in the `ShiSecretsBrokerd` target and is injected at main()
// time. Tests supply an in-process recording client so the CLI layer can
// be unit-tested end-to-end without a live broker.

// BrokerClient protocol + RotationResult / RevokeAllBotsResult /
// BlastRadiusReport moved to ShiSecretsClient target (Phase 0.2,
// BR-G-03 of features/shikkisecrets-broker-completion.md). Imported via
// `import ShiSecretsClient` above — types stay source-compatible for
// existing consumers.

/// Transcript the CLI writes during a single run. Useful for tests +
/// AppLog wiring.
public struct CLIOutput: Sendable, Equatable {
    public var stdout: String = ""
    public var stderr: String = ""
    public init() {}

    public mutating func out(_ s: String) { stdout += s }
    public mutating func err(_ s: String) { stderr += s }
    public mutating func outln(_ s: String) { stdout += s + "\n" }
    public mutating func errln(_ s: String) { stderr += s + "\n" }
}

public enum SecretCommandError: Swift.Error, Sendable, Equatable {
    case missingArgument(name: String)
    /// `get --check-exists` found no entry with that exact name.
    case absent(name: String)
    case unknownSubcommand(String)
    case brokerDenied(reason: String)
    /// The `set` call or its value was refused; the text never carries the value.
    case invalidInput(String)
    /// The broker could not store the value; the text never carries the value.
    case setFailed(String)
}

public enum SecretSubcommand: String, Sendable, Equatable, CaseIterable {
    case get
    /// Alias for `get` — operator muscle-memory parity with `gh secret fetch` + `bw fetch`.
    case fetch
    case list
    case set
    case rotate
    case revoke
}

public struct SecretCommand: Sendable {

    public let client: any BrokerClient
    /// Context provider for the footer — the CLI assembles the context
    /// from whatever data the broker returns + local timestamps. Tests
    /// inject a deterministic provider.
    public let footerContextProvider: @Sendable (_ name: String) async -> InlineFooterContext?
    /// Where `set --stdin` and `set NAME=-` read from. Tests inject bytes.
    public let standardInput: @Sendable () -> Data
    /// Where `set --from-file` reads from. Tests inject bytes.
    public let readFile: @Sendable (String) throws -> Data

    public init(
        client: any BrokerClient,
        footerContextProvider: @escaping @Sendable (_ name: String) async -> InlineFooterContext?,
        standardInput: @escaping @Sendable () -> Data = { FileHandle.standardInput.readDataToEndOfFile() },
        readFile: @escaping @Sendable (String) throws -> Data = { try Data(contentsOf: URL(filePath: $0)) }
    ) {
        self.client = client
        self.footerContextProvider = footerContextProvider
        self.standardInput = standardInput
        self.readFile = readFile
    }

    /// Dispatch. Returns the full transcript so tests can assert both
    /// stdout + stderr shape.
    public func run(subcommand: SecretSubcommand, args: [String]) async throws -> CLIOutput {
        var out = CLIOutput()
        switch subcommand {
        case .get, .fetch:
            // `.fetch` is a transparent alias for `.get` — identical behaviour.
            let get: SecretGetArguments
            do {
                get = try SecretGetArguments.parse(args)
            } catch {
                throw SecretCommandError.missingArgument(name: error == .missingFieldValue ? "field" : "name")
            }
            let name = get.name
            if get.checkExists {
                let entries = try await client.list(filter: name)
                guard entries.contains(where: { $0.name == name }) else {
                    throw SecretCommandError.absent(name: name)
                }
                break
            }
            let plaintext = try await client.get(name: name, field: get.field)
            out.outln(plaintext)
            if let ctx = await footerContextProvider(name) {
                out.errln(InlineFooter.render(ctx))
            }
        case .list:
            let filter = args.first
            let entries = try await client.list(filter: filter)
            for e in entries {
                out.outln("\(e.name)\t\(e.scope)\t\(e.tier.rawValue)\t\(e.usageState.rawValue)")
            }
        case .set:
            let input: SecretSetInput
            let value: String
            do {
                input = try SecretSetInput.parse(args: args, positionalValue: true)
                value = try SecretSetInput.value(from: input.source, standardInput: standardInput, readFile: readFile)
            } catch {
                throw SecretCommandError.invalidInput("\(error)")
            }
            do {
                try await client.set(name: input.target, value: value)
            } catch let error as BrokerClientError where error.vaultAuthRequired != nil {
                throw error
            } catch {
                throw SecretCommandError.setFailed(SecretSetInput.scrub(error.localizedDescription, secret: value))
            }
            out.outln("set \(input.target) OK (\(value.utf8.count) bytes)")
        case .rotate:
            guard let name = args.first else {
                throw SecretCommandError.missingArgument(name: "name")
            }
            let result = try await client.rotate(name: name)
            let confirm = TwoChannelConfirm.renderTerminalPair(for: result, timeZone: "CET")
            out.outln(confirm)
        case .revoke:
            guard let jti = args.first else {
                throw SecretCommandError.missingArgument(name: "jti")
            }
            try await client.revoke(jti: jti)
            out.outln("revoked \(jti)")
        }
        return out
    }
}

/// Convenience — list the five subcommand names so `apps/shi` registry
/// tests can assert the plumbing is complete.
public enum SecretCommandRegistry {
    public static var subcommandNames: [String] {
        SecretSubcommand.allCases.map(\.rawValue).sorted()
    }
}
