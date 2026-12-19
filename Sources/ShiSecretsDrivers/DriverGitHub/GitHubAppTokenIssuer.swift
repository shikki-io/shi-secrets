import CoreKit
import Crypto
import CryptoExtras
import Foundation
import ShiSecretsKit
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// What it takes to act as the shikki-bot app on one installation.
///
/// The key never appears in `description`.
public struct GitHubAppCredentials: Sendable, CustomStringConvertible {
    public let appID: String
    public let privateKeyPEM: String
    public let installationID: String

    public init(appID: String, privateKeyPEM: String, installationID: String) {
        self.appID = appID
        self.privateKeyPEM = privateKeyPEM
        self.installationID = installationID
    }

    public var description: String { "GitHubAppCredentials(appID: \(appID), privateKeyPEM: <redacted>)" }
}

public enum GitHubAppTokenError: LocalizedError, Sendable, Equatable, CustomStringConvertible {
    case badPrivateKey
    case badInstallationID
    case unreachable(String)
    case rejected(status: Int, message: String)
    case malformedResponse

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .badPrivateKey: return "the app private key is not a usable RSA key in PEM form"
        case .badInstallationID: return "the installation id is not a number"
        case .unreachable(let reason): return "GitHub could not be reached: \(reason)"
        case .rejected(let status, let message): return "GitHub refused the token (HTTP \(status)): \(message)"
        case .malformedResponse: return "GitHub answered without a token"
        }
    }
}

public protocol GitHubTokenIssuing: Sendable {
    func issue(
        _ request: GitHubReadRequest, credentials: GitHubAppCredentials
    ) async throws(GitHubAppTokenError) -> GitHubReadToken
}

/// Mints read-only installation tokens: signs an app JWT, then trades it for a token
/// narrowed to `contents: read` and `metadata: read`.
public struct GitHubAppTokenIssuer: GitHubTokenIssuing {

    private static let apiBase = "https://api.github.com"
    /// GitHub allows ten minutes at most; the minute in the past absorbs clock drift.
    private static let jwtBackdate: TimeInterval = 60
    private static let jwtLifetime: TimeInterval = 540
    /// The solidus of the base64 alphabet, which base64url replaces.
    private static let base64Slash = "\u{2F}"

    private let transport: any DriverHTTPTransport
    private let clock: @Sendable () -> Date

    public init(
        transport: any DriverHTTPTransport = URLSessionDriverTransport(),
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.transport = transport
        self.clock = clock
    }

    private struct Header: Encodable {
        let alg = "RS256"
        let typ = "JWT"
    }

    private struct Claims: Encodable {
        let iat: Int
        let exp: Int
        let iss: String
    }

    private struct TokenBody: Encodable {
        let permissions = GitHubReadRequest.permissions
        let repositories: [String]?
    }

    private struct Refusal: Decodable {
        let message: String
    }

    public func issue(
        _ request: GitHubReadRequest, credentials: GitHubAppCredentials
    ) async throws(GitHubAppTokenError) -> GitHubReadToken {
        let installation = credentials.installationID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !installation.isEmpty, installation.allSatisfy(\.isNumber) else { throw .badInstallationID }
        let jwt = try appJWT(credentials)
        guard let api = URL(string: Self.apiBase) else { throw .unreachable("bad API address") }
        let endpoint = api.appending(components: "app", "installations", installation, "access_tokens")
        let response: DriverHTTPResponse
        do {
            response = try await transport.send(DriverHTTPRequest(
                method: "POST",
                url: endpoint.absoluteString,
                headers: [
                    "Authorization": "Bearer \(jwt)",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "hanko",
                ],
                body: try JSONCodec.resolved().encode(TokenBody(repositories: request.repositories))
            ))
        } catch {
            throw .unreachable(error.localizedDescription)
        }
        guard response.status == 201 else {
            let refusal = try? JSONCodec.resolved().decode(Refusal.self, from: response.body)
            throw .rejected(status: response.status, message: refusal?.message ?? "no reason given")
        }
        guard let token = try? JSONCodec.resolved().decode(GitHubReadToken.self, from: response.body),
              !token.token.isEmpty
        else { throw .malformedResponse }
        return token
    }

    private func appJWT(_ credentials: GitHubAppCredentials) throws(GitHubAppTokenError) -> String {
        let now = clock()
        let claims = Claims(
            iat: Int(now.addingTimeInterval(-Self.jwtBackdate).timeIntervalSince1970),
            exp: Int(now.addingTimeInterval(Self.jwtLifetime).timeIntervalSince1970),
            iss: credentials.appID.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        do {
            let key = try _RSA.Signing.PrivateKey(pemRepresentation: credentials.privateKeyPEM)
            let signed = try Self.base64URL(JSONCodec.resolved().encode(Header()))
                + "." + Self.base64URL(JSONCodec.resolved().encode(claims))
            let signature = try key.signature(for: Data(signed.utf8), padding: .insecurePKCS1v1_5)
            return signed + "." + Self.base64URL(signature.rawRepresentation)
        } catch {
            throw .badPrivateKey
        }
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: base64Slash, with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// `DriverHTTPTransport` over an ephemeral `URLSession`: nothing is cached or written to disk.
public struct URLSessionDriverTransport: DriverHTTPTransport {
    private static let timeout: TimeInterval = 20

    public init() {}

    public func send(_ request: DriverHTTPRequest) async throws -> DriverHTTPResponse {
        guard let url = URL(string: request.url) else {
            throw DriverHTTPError.transportFailed(message: "not a URL")
        }
        var wire = URLRequest(url: url, timeoutInterval: Self.timeout)
        wire.httpMethod = request.method
        wire.httpBody = request.body
        for (name, value) in request.headers { wire.setValue(value, forHTTPHeaderField: name) }
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        let (body, response) = try await session.data(for: wire)
        guard let http = response as? HTTPURLResponse else {
            throw DriverHTTPError.transportFailed(message: "not an HTTP response")
        }
        return DriverHTTPResponse(status: http.statusCode, body: body)
    }
}
