import Foundation

/// Which part of a vault item a name-only `get` returns, and the reason when there is none.
///
/// A vault item is flattened to a name-to-text map. The map carries the item's kind under
/// ``typeKey`` so the default field can follow it: a login item answers its password, a note
/// answers its text. Nothing here ever puts a value into a message.
public enum VaultFieldSelection {

    /// Reserved key in the flattened map; the leading `@` cannot start a custom field a person types.
    public static var typeKey: String { Field.type.rawValue }

    public enum ItemKind: String, Sendable, Equatable {
        case login
        case secureNote = "secure note"
        case card
        case identity

        public init?(cipherType: Int) {
            switch cipherType {
            case 1: self = .login
            case 2: self = .secureNote
            case 3: self = .card
            case 4: self = .identity
            default: return nil
            }
        }

        /// What `get NAME` answers when no field is named.
        public var defaultField: String {
            switch self {
            case .login: Field.password.rawValue
            case .secureNote, .card, .identity: Field.value.rawValue
            }
        }
    }

    /// The names the flattened map and `--field` share, plus the reserved kind key.
    public enum Field: String, Sendable {
        case type = "@type"
        case value
        case username
        case password
        case totp
        case uri
        case notes
    }

    /// Why a field could not be answered. Field names only, never values.
    public struct Unavailable: Equatable, Sendable {
        public let kind: ItemKind?
        public let requested: String
        /// `true` when the item has the field but it holds nothing; `false` when the item has no such field.
        public let isEmpty: Bool
        public let available: [String]

        public func message(for name: String) -> String {
            let what = kind.map { "a \($0.rawValue) item" } ?? "an item"
            let state = isEmpty ? "is empty" : "does not exist"
            let have = available.isEmpty ? "none" : available.joined(separator: ", ")
            return "'\(name)' is \(what); field '\(requested)' \(state). Fields it has: \(have)"
        }
    }

    public enum Outcome: Equatable, Sendable {
        case value(String)
        case notFound
        case unavailable(Unavailable)
    }

    /// Picks `field` from a flattened item, or its default field when `field` is nil.
    public static func select(from fields: [String: String], field: String?) -> Outcome {
        let present = fields.filter { $0.key != typeKey }
        guard !fields.isEmpty else { return .notFound }
        let kind = fields[typeKey].flatMap(ItemKind.init(rawValue:))
        let requested = field ?? kind?.defaultField ?? Field.value.rawValue
        let key = present.keys.first { $0 == requested }
            ?? present.keys.first { $0.caseInsensitiveCompare(requested) == .orderedSame }
        if let key, let text = present[key], !text.isEmpty { return .value(text) }
        return .unavailable(Unavailable(
            kind: kind, requested: requested, isEmpty: key != nil, available: present.keys.sorted()
        ))
    }
}
