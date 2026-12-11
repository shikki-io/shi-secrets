import ShiSecretsKit

/// Arguments of a tool that takes none.
struct NoArguments: Decodable, Sendable {}

/// Arguments of a tool that names one secret.
struct SecretArguments: Decodable, Sendable {
    let uri: String
}

/// Arguments of a tool that writes one secret.
struct SecretValueArguments: Decodable, Sendable {
    let uri: String
    let value: String
}

struct HankoListTool: HankoTool {
    static let toolName = HankoToolName.list
    let access: HankoAccess

    func run(_ arguments: NoArguments) async throws -> String {
        try await access.hanko.list(namespace: nil).joined(separator: "\n")
    }
}

struct HankoGetTool: HankoTool {
    static let toolName = HankoToolName.get
    let access: HankoAccess

    func run(_ arguments: SecretArguments) async throws -> String {
        try await access.hanko.get(ShiSecretURI.parse(arguments.uri))
    }
}

struct HankoSetTool: HankoTool {
    static let toolName = HankoToolName.set
    let access: HankoAccess

    func run(_ arguments: SecretValueArguments) async throws -> String {
        try await access.hanko.set(ShiSecretURI.parse(arguments.uri), value: arguments.value)
        return "ok"
    }
}

struct HankoDeleteTool: HankoTool {
    static let toolName = HankoToolName.delete
    let access: HankoAccess

    func run(_ arguments: SecretArguments) async throws -> String {
        try await access.hanko.delete(ShiSecretURI.parse(arguments.uri))
        return "ok"
    }
}
