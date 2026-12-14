import Foundation

/// A fleet GitHub organisation the shikki-bot app is installed on.
public enum GitHubOrg: String, Codable, Sendable, Equatable, CaseIterable {
    case shikki = "shikki-io"
    case obyw = "obyw-one"
    case fjStudios = "FJ-Studios"

    /// The vault entry that holds the app's installation id for this organisation.
    public var installationEntry: String {
        switch self {
        case .shikki: return "shikki-bot-install-shikkiio"
        case .obyw: return "shikki-bot-install-obyw"
        case .fjStudios: return "shikki-bot-install-fj"
        }
    }
}

/// The vault entries that identify the shikki-bot app.
public enum GitHubAppVaultEntry: String, Sendable, CaseIterable {
    case appID = "shikki-bot-app-id"
    case privateKey = "shikki-bot-app-pem" // shi-doctor: secret-scan exempt — a vault entry's name, not its value
}

public enum GitHubReadRequestError: LocalizedError, Sendable, Equatable, CustomStringConvertible {
    case unknownOrg(String)
    case noRepository
    case repositoriesAndAll
    case invalidRepository(String)

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .unknownOrg(let org):
            return "unknown organisation '\(org)': use \(GitHubOrg.allCases.map(\.rawValue).joined(separator: ", "))"
        case .noRepository: return "name at least one --repo, or ask for the whole organisation with --all-repos"
        case .repositoriesAndAll: return "--repo and --all-repos cannot be combined"
        case .invalidRepository(let name): return "invalid repository name '\(name)': give the bare name, without the owner"
        }
    }
}

/// A request for a read-only token on one organisation.
public struct GitHubReadRequest: Codable, Sendable, Equatable {

    /// The wire method, also the verb the agent registry authorizes.
    public static let wireMethod = "credential.github-read"

    public let org: GitHubOrg
    /// The repositories the token may read; nil means every repository of the installation.
    public let repositories: [String]?

    public init(org: String, repositories: [String], allRepositories: Bool) throws(GitHubReadRequestError) {
        guard let org = GitHubOrg(rawValue: org) else { throw .unknownOrg(org) }
        if allRepositories {
            guard repositories.isEmpty else { throw .repositoriesAndAll }
            self.repositories = nil
        } else {
            guard !repositories.isEmpty else { throw .noRepository }
            for name in repositories where !Self.isValidRepository(name) { throw .invalidRepository(name) }
            self.repositories = repositories
        }
        self.org = org
    }

    /// The names an agent identity needs in its scopes, one per repository asked for.
    public var scopeNames: [String] {
        (repositories ?? [Self.allRepositoriesName]).map {
            NSString.path(withComponents: ["issue", "github-read", org.rawValue, $0])
        }
    }

    /// The permissions every github-read token is narrowed to.
    public static let permissions: [String: String] = ["contents": "read", "metadata": "read"]

    /// GitHub expires an installation token this long after issue.
    public static let tokenLifetimeSeconds = 3600

    /// What `hanko issue github-read --dry-run` prints: the token this request would mint. Mints nothing.
    public var dryRunSummary: String {
        let repositoryList = repositories.map { $0.joined(separator: ", ") } ?? "all repositories of the installation"
        let permissionList = Self.permissions.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }.joined(separator: ", ")
        return """
        dry run: nothing is minted
        org:          \(org.rawValue)
        repositories: \(repositoryList)
        permissions:  \(permissionList)
        ttl:          \(Self.tokenLifetimeSeconds)s
        agent scopes: \(scopeNames.joined(separator: ", "))
        """
    }

    private static let allRepositoriesName = "all-repositories"

    private static func isValidRepository(_ name: String) -> Bool {
        !name.isEmpty && name.count <= 100 && name != "." && name != ".."
            && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) }
    }
}

/// A GitHub App installation token. GitHub expires it one hour after issue.
///
/// The value never appears in `description`.
public struct GitHubReadToken: Codable, Sendable, Equatable, CustomStringConvertible {
    public let token: String
    public let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case token
        case expiresAt = "expires_at"
    }

    public init(token: String, expiresAt: String) {
        self.token = token
        self.expiresAt = expiresAt
    }

    public var description: String { "GitHubReadToken(token: <redacted>, expiresAt: \(expiresAt))" }
}
