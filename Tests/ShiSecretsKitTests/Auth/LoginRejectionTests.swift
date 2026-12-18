import CoreKit
import Foundation
@testable import ShiSecretsKit
import Testing

@Suite("A refused login says what the server said")
struct LoginRejectionTests {

    private struct Body: Encodable {
        struct Model: Encodable { let message: String }
        var errorModel: Model?
        var message: String?
        var error: String?
        var error_description: String?
    }

    private func reason(_ body: Body, redacting: [String] = []) throws -> String {
        reason(raw: try JSONCodec.numericDates.encode(body), redacting: redacting)
    }

    private func reason(raw: Data, redacting: [String] = []) -> String {
        LoginRejection.reason(body: raw, status: 400, server: "https://vault.example", redacting: redacting)
    }

    @Test("Vaultwarden's errorModel message is used when error_description is empty")
    func vaultwardenShape() throws {
        let text = try reason(Body(errorModel: .init(message: "This user has been disabled"), error: "", error_description: ""))
        #expect(text == "the server says \"This user has been disabled\" (HTTP 400)")
    }

    @Test("error_description is used when there is no error model")
    func bitwardenShape() throws {
        #expect(try reason(Body(error: "invalid_grant", error_description: "new device verification required"))
            .contains("new device verification required"))
    }

    @Test("a secret echoed by the server and control characters never reach the terminal")
    func redacted() throws {
        let text = try reason(Body(message: "bad hunter2-secret \u{1B}[2J"), redacting: ["hunter2-secret"])
        #expect(text.contains("bad [redacted]"))
        #expect(!text.contains("hunter2-secret"))
        #expect(!text.contains("\u{1B}"))
    }

    @Test("a body that is not JSON is not echoed")
    func notJSON() {
        #expect(reason(raw: Data("<html>proxy error</html>".utf8)) == "the server refused the login without giving a reason (HTTP 400)")
    }
}
