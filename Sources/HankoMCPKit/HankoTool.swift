import Foundation
import ShiSecretsClient
import ShiSecretsKit
import SwiftMCPCore

/// Who a tool may act for. What an MCP tool returns lands in a model's context, so nothing is
/// served on the operator's ambient access: without an agent token every tool refuses. The daemon
/// enforces the token's scope.
struct HankoAccess: Sendable {
    let hanko: Hanko
    let hasAgentToken: Bool
}

/// One hanko tool: typed arguments in, text out. The protocol envelope is SwiftMCP's.
protocol HankoTool: MCPTool {
    associatedtype Arguments: Decodable & Sendable

    static var toolName: HankoToolName { get }
    var access: HankoAccess { get }

    func run(_ arguments: Arguments) async throws -> String
}

extension HankoTool {
    static var name: String { toolName.rawValue }
    static var description: String { toolName.summary }
    static var inputSchema: SwiftMCPCore.JSONValue { ToolInputSchema(toolName.arguments).published }

    func handle(_ params: SwiftMCPCore.JSONValue?, context: MCPContext) async throws -> SwiftMCPCore.JSONValue {
        guard access.hasAgentToken else {
            return ToolResultBuilder.error("refused: set \(SecretsEnvKey.agentToken.rawValue) to a scoped agent token")
        }
        do {
            return ToolResultBuilder.success(try await run(try decodeArguments(params)))
        } catch let DecodingError.keyNotFound(key, _) {
            return ToolResultBuilder.error("missing argument: \(key.stringValue)")
        } catch {
            return ToolResultBuilder.error(error.localizedDescription)
        }
    }

    private func decodeArguments(_ params: SwiftMCPCore.JSONValue?) throws -> Arguments {
        let given = try params.map { try JSONEncoder.mcp.encode($0) } ?? Data("{}".utf8)
        return try JSONDecoder.mcp.decode(Arguments.self, from: given)
    }
}
