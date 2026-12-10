import Foundation
@testable import ShiSecretsKit
import Testing

@Suite("A refused login says what the server said")
struct LoginRejectionTests {

    private func reason(_ body: String, redacting: [String] = []) -> String {
        LoginRejection.reason(body: Data(body.utf8), status: 400, server: "https://vault.example", redacting: redacting)
    }

    @Test("Vaultwarden's errorModel message is used when error_description is empty")
    func vaultwardenShape() {
        let text = reason(#"{"errorModel":{"message":"This user has been disabled"},"error":"","error_description":""}"#)
        #expect(text == "the server says \"This user has been disabled\" (HTTP 400)")
    }

    @Test("error_description is used when there is no error model")
    func bitwardenShape() {
        #expect(reason(#"{"error":"invalid_grant","error_description":"new device verification required"}"#)
            .contains("new device verification required"))
    }

    @Test("a secret echoed by the server and control characters never reach the terminal")
    func redacted() {
        let text = reason(#"{"message":"bad hunter2-secret \u001b[2J"}"#, redacting: ["hunter2-secret"])
        #expect(text.contains("bad [redacted]"))
        #expect(!text.contains("hunter2-secret"))
        #expect(!text.contains("\u{1B}"))
    }

    @Test("a body that is not JSON is not echoed")
    func notJSON() {
        #expect(reason("<html>proxy error</html>") == "the server refused the login without giving a reason (HTTP 400)")
    }
}
