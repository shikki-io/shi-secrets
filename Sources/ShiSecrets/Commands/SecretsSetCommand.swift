import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// `shi secrets set`: `<uri>=<value>`, `<uri>=-`, `<uri> --stdin` or `<uri> --from-file PATH`.
///
/// Writes through the broker. A value is never printed back, not even in an error:
/// only the name and its size.
public struct SecretsSetCommand {

    public typealias Source = SecretSetInput.Source
    public typealias Refusal = SecretSetInput.Refusal

    public let uri: String
    public let source: Source
    public let json: Bool

    public init(uri: String, source: Source, json: Bool = false) {
        self.uri = uri
        self.source = source
        self.json = json
    }

    /// The command a `set` call asks for. `args` are the words after `set`.
    public static func parse(args: [String]) throws(Refusal) -> SecretsSetCommand {
        let input = try SecretSetInput.parse(args: args)
        return SecretsSetCommand(uri: input.target, source: input.source, json: input.json)
    }

    public static func value(
        from source: Source,
        standardInput: () -> Data = { FileHandle.standardInput.readDataToEndOfFile() },
        readFile: (String) throws -> Data = { try Data(contentsOf: URL(filePath: $0)) }
    ) throws(Refusal) -> String {
        try SecretSetInput.value(from: source, standardInput: standardInput, readFile: readFile)
    }

    /// `message` with every occurrence of `secret` replaced by its size.
    public static func scrub(_ message: String, secret: String) -> String {
        SecretSetInput.scrub(message, secret: secret)
    }

    public func run(brokerSocket: String) async throws -> Int32 {
        let resolvedValue: String
        do {
            resolvedValue = try Self.value(from: source)
        } catch {
            fputs("ERROR: \(error)\n", stderr)
            return 1
        }

        let parsedURI: ShiSecretURI
        do {
            parsedURI = try ShiSecretURI.parse(uri)
        } catch {
            fputs("ERROR: \(Self.scrub(error.localizedDescription, secret: resolvedValue))\n", stderr)
            return 1
        }

        let client = ShiSecretsAPIClient(socket: brokerSocket)
        do {
            try await client.set(uri: parsedURI, value: resolvedValue)
            if json {
                print("{\"uri\":\"\(uri)\",\"status\":\"ok\"}")
            } else {
                fputs("set \(uri) OK (\(resolvedValue.utf8.count) bytes)\n", stderr)
            }
            return 0
        } catch {
            if let code = reportVaultAuthRequired(error, json: json) { return code }
            fputs("ERROR: \(Self.scrub(error.localizedDescription, secret: resolvedValue))\n", stderr)
            return 1
        }
    }
}
