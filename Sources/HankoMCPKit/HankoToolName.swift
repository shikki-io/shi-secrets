/// The tools `hanko-mcp` offers.
public enum HankoToolName: String, CaseIterable, Sendable {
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

    var arguments: [HankoToolArgument] {
        switch self {
        case .list: []
        case .get, .delete: [.uri]
        case .set: [.uri, .value]
        }
    }
}

/// The string arguments the tools take, by their wire names.
enum HankoToolArgument: String, CodingKey, CaseIterable {
    case uri
    case value
}
