import Foundation
import ShiSecretsKit

/// The MCP face of `Hanko`: newline-delimited JSON-RPC, one request per line.
///
/// Every tool call needs an agent token: what an MCP tool returns lands in a
/// model's context, so it is never served on the operator's ambient access.
/// The daemon enforces the token's scope.
public struct HankoMCPServer: Sendable {

    public enum Tool: String, CaseIterable, Sendable {
        case list = "hanko_list"
        case get = "hanko_get"
        case set = "hanko_set"
        case delete = "hanko_delete"

        var summary: String {
            switch self {
            case .list: "List secret URIs in the token's scope. Never returns values."
            case .get: "Read one secret value by shi-secret:// URI."
            case .set: "Write one secret value."
            case .delete: "Delete one secret."
            }
        }

        var arguments: [String] {
            switch self {
            case .list: []
            case .get, .delete: ["uri"]
            case .set: ["uri", "value"]
            }
        }
    }

    private struct Failure: Error {
        let message: String
    }

    private static let protocolVersion = "2024-11-05"
    private static let methodNotFound: Int64 = -32601

    private let hanko: Hanko
    private let hasAgentToken: Bool

    public init(hanko: Hanko, hasAgentToken: Bool) {
        self.hanko = hanko
        self.hasAgentToken = hasAgentToken
    }

    /// The reply line, or nil for a notification or an unreadable line.
    public func handle(_ line: String) async -> String? {
        guard case let .object(request)? = try? JSONDecoder().decode(JSONValue.self, from: Data(line.utf8)),
              let id = request["id"],
              case let .string(method)? = request["method"] else { return nil }
        switch method {
        case "initialize":
            return reply(id, result: .object([
                "protocolVersion": .string(Self.protocolVersion),
                "capabilities": .object(["tools": .object([:])]),
                "serverInfo": .object(["name": .string("hanko-mcp"), "version": .string("1")]),
            ]))
        case "tools/list":
            return reply(id, result: .object(["tools": .array(Tool.allCases.map(describe))]))
        case "tools/call":
            return reply(id, result: await call(request["params"]))
        default:
            return encode([
                "jsonrpc": .string("2.0"), "id": id,
                "error": .object(["code": .int(Self.methodNotFound), "message": .string("unknown method")]),
            ])
        }
    }

    private func describe(_ tool: Tool) -> JSONValue {
        let properties = tool.arguments.map { ($0, JSONValue.object(["type": .string("string")])) }
        return .object([
            "name": .string(tool.rawValue),
            "description": .string(tool.summary),
            "inputSchema": .object([
                "type": .string("object"),
                "properties": .object(Dictionary(uniqueKeysWithValues: properties)),
                "required": .array(tool.arguments.map { .string($0) }),
            ]),
        ])
    }

    private func call(_ params: JSONValue?) async -> JSONValue {
        do {
            return content(try await run(params), isError: false)
        } catch let failure as Failure {
            return content(failure.message, isError: true)
        } catch {
            return content(error.localizedDescription, isError: true)
        }
    }

    private func run(_ params: JSONValue?) async throws -> String {
        guard case let .object(fields)? = params, case let .string(name)? = fields["name"],
              let tool = Tool(rawValue: name) else { throw Failure(message: "unknown tool") }
        guard hasAgentToken else {
            throw Failure(message: "refused: set \(SecretsEnvKey.agentToken.rawValue) to a scoped agent token")
        }
        var arguments: [String: JSONValue] = [:]
        if case let .object(given)? = fields["arguments"] { arguments = given }
        func argument(_ key: String) throws -> String {
            guard case let .string(value)? = arguments[key] else { throw Failure(message: "missing argument: \(key)") }
            return value
        }
        switch tool {
        case .list:
            return try await hanko.list(namespace: nil).joined(separator: "\n")
        case .get:
            return try await hanko.get(ShiSecretURI.parse(argument("uri")))
        case .set:
            try await hanko.set(ShiSecretURI.parse(argument("uri")), value: argument("value"))
            return "ok"
        case .delete:
            try await hanko.delete(ShiSecretURI.parse(argument("uri")))
            return "ok"
        }
    }

    private func content(_ text: String, isError: Bool) -> JSONValue {
        .object([
            "content": .array([.object(["type": .string("text"), "text": .string(text)])]),
            "isError": .bool(isError),
        ])
    }

    private func reply(_ id: JSONValue, result: JSONValue) -> String? {
        encode(["jsonrpc": .string("2.0"), "id": id, "result": result])
    }

    private func encode(_ message: [String: JSONValue]) -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(JSONValue.object(message)) else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
