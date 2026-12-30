import enum CoreKit.JSONValue
import struct CoreKit.JSONCodec
import Foundation
import SwiftMCPCore

/// The JSON Schema of a tool whose arguments are all required strings.
struct ToolInputSchema: Encodable {

    private struct Property: Encodable {
        let type = "string"
    }

    private let type = "object"
    private let properties: [String: Property]
    private let required: [String]

    init(_ arguments: [HankoToolArgument]) {
        properties = Dictionary(uniqueKeysWithValues: arguments.map { ($0.rawValue, Property()) })
        required = arguments.map(\.rawValue)
    }

    /// The schema in the form `MCPTool` publishes it.
    var published: JSONValue {
        do {
            let codec = JSONCodec()
            return try codec.decode(JSONValue.self, from: codec.encode(self))
        } catch {
            preconditionFailure("a schema of strings always encodes: \(error)")
        }
    }
}
