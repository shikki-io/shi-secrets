import Foundation
import ShiSecretsKit

/// `shi secrets delete <uri>`
public struct SecretsDeleteCommand {

    public let uri: String

    public init(uri: String) {
        self.uri = uri
    }

    public func run(brokerSocket: String) async throws -> Int32 {
        do {
            let parsed = try ShiSecretURI.parse(uri)
            try await ShiSecretsAPIClient(socket: brokerSocket).delete(uri: parsed)
            fputs("deleted \(uri)\n", stderr)
            return 0
        } catch {
            fputs("ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }
}
