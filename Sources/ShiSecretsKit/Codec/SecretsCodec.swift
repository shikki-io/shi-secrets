import CoreKit
import Foundation

/// The two encoders this package still configures by hand, and the reason each one must.
///
/// Every other JSON site in shi-secrets goes through CoreKit's ``JSONCoding`` — the fleet
/// source of truth — resolved from the DI container (`JSONCodec.resolved()`) or named by
/// flavour (`JSONCodec.numericDates`, `.humanReadable`, `JSONCodec(flavour: .canonical)`).
/// These two are the gap between the flavours CoreKit ships today and the bytes this
/// package already has in circulation. obyw-one/CoreKit#72 adds both flavours; this type is
/// deleted when shi-secrets takes the version that carries them.
public enum FleetCodecGap {

    /// The Ed25519 signing input for a ``ShikkiSBT``: sorted keys with Foundation's numeric
    /// dates, which is the shape every token already in circulation was signed over.
    ///
    /// No ``JSONCodec/Flavour`` produces it. `canonical` sorts the keys but rewrites the
    /// dates as ISO-8601, and `numericDates` keeps the dates but leaves key order to the
    /// declaration order of the type, which is not a guarantee a signature may rest on.
    /// Either one changes the signed bytes, so every unexpired token fails to verify and the
    /// broker rejects its own clients. CoreKit#72 adds `numericDatesSorted`.
    public static var tokenSigning: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    /// `hanko status --json`: sorted keys, snake_case, ISO-8601 dates — and pretty-printed,
    /// which is the part CoreKit's `snakeCase` does not carry.
    ///
    /// The line breaks are load-bearing: a consumer reads the keys a line at a time, so a
    /// compact encoder changes a documented CLI contract rather than only its looks.
    /// CoreKit#72 adds `snakeCasePretty`.
    public static var runStateJSON: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        encoder.dateEncodingStrategy = .iso8601
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return encoder
    }
}
