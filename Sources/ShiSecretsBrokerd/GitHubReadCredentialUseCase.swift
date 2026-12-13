import Foundation
import ShiSecretsDrivers
import ShiSecretsKit

public enum GitHubReadUseCaseError: LocalizedError, Sendable, Equatable, CustomStringConvertible {
    case vaultLocked(String?)
    case missingVaultEntry(String)
    case github(GitHubAppTokenError)

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .vaultLocked(let reason): return "the vault is locked\(reason.map { " (\($0))" } ?? "")"
        case .missingVaultEntry(let name): return "the vault has no readable entry '\(name)'"
        case .github(let error): return error.description
        }
    }
}

/// Issues a read token from the app key held in the vault. The key stays in this process.
struct GitHubReadCredentialUseCase: Sendable {
    let vault: any BWClient
    let issuer: any GitHubTokenIssuing

    func issue(_ request: GitHubReadRequest) async throws(GitHubReadUseCaseError) -> GitHubReadToken {
        guard await vault.isVaultUnlocked else { throw .vaultLocked(await vault.lockReason) }
        let credentials = GitHubAppCredentials(
            appID: try await value(of: GitHubAppVaultEntry.appID.rawValue),
            privateKeyPEM: try await value(of: GitHubAppVaultEntry.privateKey.rawValue),
            installationID: try await value(of: request.org.installationEntry)
        )
        do {
            return try await issuer.issue(request, credentials: credentials)
        } catch {
            throw .github(error)
        }
    }

    private func value(of entry: String) async throws(GitHubReadUseCaseError) -> String {
        let fields: [String: String]
        do {
            fields = try await vault.get(name: entry)
        } catch {
            throw .missingVaultEntry(entry)
        }
        guard let value = fields["value"], !value.isEmpty else { throw .missingVaultEntry(entry) }
        return value
    }
}
