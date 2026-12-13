import ShiSecretsClient
import SwiftMCPServer

/// The MCP face of `Hanko`: a SwiftMCP server with the hanko tools registered.
public enum HankoMCPServer {

    private static let name = "hanko-mcp"
    private static let version = "1"

    /// A server ready to run; without an agent token it lists its tools and refuses every call.
    public static func make(hanko: Hanko, hasAgentToken: Bool) async throws -> MCPServer {
        let access = HankoAccess(hanko: hanko, hasAgentToken: hasAgentToken)
        let server = MCPServer(name: name, version: version)
        try await server.register(HankoListTool(access: access))
        try await server.register(HankoGetTool(access: access))
        try await server.register(HankoSetTool(access: access))
        try await server.register(HankoDeleteTool(access: access))
        return server
    }
}
