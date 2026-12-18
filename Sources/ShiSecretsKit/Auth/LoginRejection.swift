import CoreKit
import Foundation

/// Why the identity endpoint refused a login, in the server's own words.
///
/// Vaultwarden puts the reason in `errorModel.message` and leaves
/// `error_description` empty; the Bitwarden server does the reverse.
enum LoginRejection {

    private struct Body: Decodable {
        struct Model: Decodable {
            let message: String?
            let Message: String?
        }
        let errorModel: Model?
        let ErrorModel: Model?
        let message: String?
        let error_description: String?
        let error: String?

        var reasons: [String?] {
            [errorModel?.message, errorModel?.Message, ErrorModel?.Message, ErrorModel?.message,
             message, error_description, error]
        }
    }

    private static let maximumLength = 300
    private static let sameAnswerForUnknownEmail = "Username or password is incorrect"

    /// One printable line. Every value in `redacting` is removed from it.
    static func reason(body: Data, status: Int, server: String, redacting secrets: [String]) -> String {
        let said: String?
        do {
            said = try JSONCodec.resolved().decode(Body.self, from: body).reasons.compactMap { $0 }.first { !$0.isEmpty }
        } catch {
            said = nil
        }
        guard var text = said else {
            return "the server refused the login without giving a reason (HTTP \(status))"
        }
        for secret in secrets where !secret.isEmpty {
            text = text.replacingOccurrences(of: secret, with: "[redacted]")
        }
        let printable = String(String.UnicodeScalarView(text.unicodeScalars.filter { !$0.properties.isNoncharacterCodePoint && $0.properties.generalCategory != .control }))
        var line = "the server says \"\(printable.prefix(maximumLength))\" (HTTP \(status))"
        if printable.contains(sameAnswerForUnknownEmail) {
            line += ". It answers this both for an unknown email and for a wrong password: check that the same pair signs in at \(server)"
        }
        return line
    }
}
