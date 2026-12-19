import CoreKit
import Crypto
import CryptoExtras
import Foundation
import ShiSecretsKit
import Testing
@testable import ShiSecretsDrivers

@Suite("GitHubAppTokenIssuer")
struct GitHubAppTokenIssuerTests {

    private static let granted = #"{"token":"installation-token-under-test","expires_at":"2027-01-01T00:00:00Z"}"#
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func transport(status: Int, body: String) async -> RecordingTransport {
        let transport = RecordingTransport()
        await transport.setDefaultResponse(DriverHTTPResponse(status: status, body: Data(body.utf8)))
        return transport
    }

    private struct SentBody: Decodable {
        let permissions: [String: String]
        let repositories: [String]?
    }

    private struct SentClaims: Decodable {
        let iat: Int
        let exp: Int
        let iss: String
    }

    private func request(_ repositories: [String] = ["shikki-plugin-api"]) throws -> GitHubReadRequest {
        try GitHubReadRequest(org: "shikki-io", repositories: repositories, allRepositories: repositories.isEmpty)
    }

    private func decodeBase64URL(_ text: Substring) throws -> Data {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "\u{2F}")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return try #require(Data(base64Encoded: base64))
    }

    @Test("asks for read permissions on the named repositories with a JWT the app key signed")
    func asksForReadOnly() async throws {
        let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let http = await transport(status: 201, body: Self.granted)
        let sut = GitHubAppTokenIssuer(transport: http, clock: { now })

        let token = try await sut.issue(
            try request(),
            credentials: GitHubAppCredentials(appID: "123", privateKeyPEM: key.pemRepresentation, installationID: "456\n")
        )

        #expect(token.expiresAt == "2027-01-01T00:00:00Z")
        let sent = try #require(await http.requests().first)
        #expect(sent.method == "POST")
        #expect(sent.url.hasSuffix("/app/installations/456/access_tokens"))
        let body = try JSONCodec.numericDates.decode(SentBody.self, from: try #require(sent.body))
        #expect(body.permissions == ["contents": "read", "metadata": "read"])
        #expect(body.repositories == ["shikki-plugin-api"])

        let jwt = try #require(sent.headers["Authorization"]).dropFirst("Bearer ".count)
        let parts = jwt.split(separator: ".")
        try #require(parts.count == 3)
        let signature = _RSA.Signing.RSASignature(rawRepresentation: try decodeBase64URL(parts[2]))
        #expect(key.publicKey.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8), padding: .insecurePKCS1v1_5))
        let claims = try JSONCodec.numericDates.decode(SentClaims.self, from: try decodeBase64URL(parts[1]))
        #expect(claims.iss == "123")
        #expect(claims.iat == 1_800_000_000 - 60)
        #expect(claims.exp - claims.iat <= 600)
    }

    @Test("asking for every repository sends no repository list")
    func allRepositories() async throws {
        let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let http = await transport(status: 201, body: Self.granted)
        let sut = GitHubAppTokenIssuer(transport: http)

        _ = try await sut.issue(
            try request([]),
            credentials: GitHubAppCredentials(appID: "123", privateKeyPEM: key.pemRepresentation, installationID: "456")
        )

        let body = try JSONCodec.numericDates.decode(SentBody.self, from: try #require(await http.requests().first?.body))
        #expect(body.repositories == nil)
    }

    @Test("a refusal carries GitHub's status and reason")
    func refusal() async throws {
        let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let sut = GitHubAppTokenIssuer(transport: await transport(status: 422, body: #"{"message":"no such repository"}"#))
        let credentials = GitHubAppCredentials(appID: "123", privateKeyPEM: key.pemRepresentation, installationID: "456")

        await #expect(throws: GitHubAppTokenError.rejected(status: 422, message: "no such repository")) {
            try await sut.issue(try request(), credentials: credentials)
        }
    }

    @Test("an unusable key sends nothing")
    func badKey() async throws {
        let http = await transport(status: 201, body: Self.granted)
        let sut = GitHubAppTokenIssuer(transport: http)

        await #expect(throws: GitHubAppTokenError.badPrivateKey) {
            try await sut.issue(
                try request(),
                credentials: GitHubAppCredentials(appID: "123", privateKeyPEM: "not a key", installationID: "456")
            )
        }
        #expect(await http.requests().isEmpty)
    }

    @Test("neither the token nor the key shows up in a description")
    func redaction() {
        let token = GitHubReadToken(token: "installation-token-under-test", expiresAt: "later")
        let credentials = GitHubAppCredentials(appID: "123", privateKeyPEM: "key-material-under-test", installationID: "456")

        #expect(!"\(token)".contains("installation-token-under-test"))
        #expect(!"\(credentials)".contains("key-material-under-test"))
    }
}
