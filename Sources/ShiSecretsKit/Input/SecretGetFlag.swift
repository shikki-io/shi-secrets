/// Flags of `get`, shared by the CLI and the plugin so the spelling lives once.
public enum SecretGetFlag: String, Sendable {
    /// Answers whether the entry exists by exit status alone; never reads or prints a value.
    case checkExists = "--check-exists"
    /// Names the part of the item to answer: `username`, `password`, `totp`, `uri`, `notes` or a custom field.
    case field = "--field"
}

/// The arguments of `get`: one name, and optionally a field or an existence check.
public struct SecretGetArguments: Equatable, Sendable {

    public enum Failure: Error, Equatable, Sendable {
        case missingName
        case missingFieldValue
    }

    public let name: String
    public let field: String?
    public let checkExists: Bool

    public static func parse(_ args: [String]) throws(Failure) -> SecretGetArguments {
        var name: String?
        var field: String?
        var checkExists = false
        var index = 0
        while index < args.count {
            let argument = args[index]
            index += 1
            if argument == SecretGetFlag.checkExists.rawValue {
                checkExists = true
            } else if argument == SecretGetFlag.field.rawValue {
                guard index < args.count else { throw .missingFieldValue }
                field = args[index]
                index += 1
            } else if argument.hasPrefix(SecretGetFlag.field.rawValue + "="),
                      case let value = String(argument.dropFirst(SecretGetFlag.field.rawValue.count + 1)),
                      !value.isEmpty {
                field = value
            } else if name == nil {
                name = argument
            }
        }
        guard let name else { throw .missingName }
        return SecretGetArguments(name: name, field: field, checkExists: checkExists)
    }
}
