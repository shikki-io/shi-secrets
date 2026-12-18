import Foundation

/// The JSON codecs of this package. A new setup is added here, never configured
/// at a call site.
extension JSONDecoder {
    /// Wire and API payloads, with Foundation's defaults.
    public static var secrets: JSONDecoder { JSONDecoder() }

    /// Reads what `JSONEncoder.secretsSnakeCase` writes.
    public static var secretsSnakeCase: JSONDecoder {
        let decoder = secretsISO8601
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }

    /// Documents whose dates are ISO-8601 strings.
    public static var secretsISO8601: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

extension JSONEncoder {
    /// Wire and API payloads, with Foundation's defaults.
    public static var secrets: JSONEncoder { JSONEncoder() }

    /// Dates as ISO-8601 strings.
    public static var secretsISO8601: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    /// Stable key order, for bytes that are compared or hashed.
    public static var secretsSorted: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    /// Broker wire frames: slashes left as they are.
    public static var secretsWire: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        return encoder
    }

    /// One line per message, keys sorted, slashes left as they are.
    public static var secretsLine: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }

    /// Reports printed for a person.
    public static var secretsPretty: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        return encoder
    }

    /// State files a person may open: readable, dated in ISO-8601.
    public static var secretsISO8601Pretty: JSONEncoder {
        let encoder = secretsPretty
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    /// Stable key order with ISO-8601 dates: fixtures compared byte for byte.
    public static var secretsISO8601Sorted: JSONEncoder {
        let encoder = secretsSorted
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    /// Run-state files read by other tools, which expect snake_case keys.
    public static var secretsSnakeCase: JSONEncoder {
        let encoder = secretsISO8601Pretty
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return encoder
    }
}
