import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// `hanko-mcp`: stdio MCP server over the hanko interface.
@main
struct HankoMCPMain {
    static func main() async {
        let server = HankoMCPServer(
            hanko: Hanko(socketPath: BrokerSocketPath.resolve()),
            hasAgentToken: SecretsEnvKey.value(.agentToken) != nil
        )
        while let line = readLine(strippingNewline: true) {
            guard let reply = await server.handle(line) else { continue }
            print(reply)
            fflush(stdout)
        }
    }
}
