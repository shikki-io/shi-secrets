import CoreKit
import HankoMCPKit
import Logging
import ShiSecretsClient
import ShiSecretsKit

/// `hanko-mcp`: stdio MCP server over the hanko interface.
@main
struct HankoMCPMain {
    static func main() async throws {
        _ = DI.configure(for: .production, assemblies: [CoreKitJSONCodecAssembly()])
        /// stdout carries the protocol, so every log line goes to stderr.
        LoggingSystem.bootstrap { StreamLogHandler.standardError(label: $0) }
        let server = try await HankoMCPServer.make(
            hanko: Hanko(socketPath: BrokerSocketPath.resolve()),
            hasAgentToken: SecretsEnvKey.value(.agentToken) != nil
        )
        await server.run(transport: .stdio)
    }
}
