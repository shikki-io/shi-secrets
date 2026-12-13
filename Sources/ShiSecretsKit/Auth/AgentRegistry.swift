import Crypto
import Foundation

/// How the broker treats a `secret.*` request that carries no agent token.
public enum RBACMode: String, Codable, Sendable, Equatable {
    /// Legacy: a request from the owner's uid needs no token. Any process of the
    /// operator's uid is trusted. Kept as the default until the operator flips it.
    case ownerAmbient = "owner-ambient"
    /// Every `secret.*` request needs a valid, unexpired, unrevoked token whose
    /// scopes cover the secret. No token, no access, even for the owner's uid.
    case enforce
}

/// What an identity may do.
public enum AgentRole: String, Codable, Sendable, Equatable {
    /// `secret.get` and `credential.github-read` on the identity's scopes, nothing else.
    case agent
    /// Every `secret.*` verb; scopes may be `**`.
    case owner
}

/// One agent identity. The bearer token itself is never stored, only its hash.
public struct AgentIdentity: Codable, Sendable, Equatable {
    public let name: String
    public let role: AgentRole
    public let scopes: [String]
    public let createdAt: Date
    public let expiresAt: Date
    public var revokedAt: Date?
    public let tokenHash: String

    public init(
        name: String, role: AgentRole, scopes: [String],
        createdAt: Date, expiresAt: Date, revokedAt: Date? = nil, tokenHash: String
    ) {
        self.name = name
        self.role = role
        self.scopes = scopes
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.revokedAt = revokedAt
        self.tokenHash = tokenHash
    }
}

/// The outcome of checking one request against the registry.
public enum AgentDecision: Sendable, Equatable {
    /// `agent` is the identity name, nil for the legacy owner-ambient path.
    case allow(agent: String?)
    case deny(reason: AuditRow.DenyReason, detail: String)
}

public enum AgentRegistryError: LocalizedError, Sendable, Equatable, CustomStringConvertible {
    case invalidName(String)
    case noScopes
    case wildcardNeedsOwnerRole
    case duplicateName(String)
    case invalidTTL
    case invalidScope(String)
    /// The registry file could not be written.
    case notSaved(String)

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .invalidName(let name): return "invalid agent name '\(name)': use a-z, 0-9, '.', '_' or '-', up to 63 characters"
        case .noScopes: return "an agent needs at least one scope"
        case .wildcardNeedsOwnerRole: return "scope '**' is only allowed for the owner role"
        case .duplicateName(let name): return "an active agent named '\(name)' already exists; revoke it first"
        case .invalidTTL: return "ttl must be positive"
        case .invalidScope(let scope): return "invalid scope '\(scope)'"
        case .notSaved(let detail): return "the agent registry could not be saved: \(detail)"
        }
    }
}

/// Agent identities and the scoped, short-lived, revocable tokens that name them.
///
/// Persisted as JSON (hashes only) so identities and revocations survive a
/// daemon restart. Every check is a pure function of the file's contents and the
/// clock.
public actor AgentRegistry {

    public static let tokenPrefix = "sat_"

    /// The wire methods the `agent` role may call.
    private static let agentVerbs: Set<String> = ["secret.get", GitHubReadRequest.wireMethod]

    private let url: URL?
    private let clock: @Sendable () -> Date
    private var identities: [AgentIdentity] = []

    public init(url: URL?, clock: @escaping @Sendable () -> Date = { Date() }) {
        self.url = url
        self.clock = clock
        guard let url, FileManager.default.fileExists(atPath: url.path) else { return }
        do {
            identities = try JSONDecoder.secretsISO8601.decode([AgentIdentity].self, from: Data(contentsOf: url))
        } catch {
            let aside = url.appendingPathExtension("unreadable")
            BrokerWarning.emit("agent registry unreadable, every agent token is refused; moving it to \(aside.lastPathComponent): \(error)")
            BrokerWarning.ifFails("could not move the unreadable agent registry aside") {
                try FileManager.default.moveItem(at: url, to: aside)
            }
        }
    }

    /// `~/.shikki/secrets-agents.json`.
    public static func defaultURL(home: String = BrokerHome.path()) -> URL {
        SecretsPaths.agents(home: home)
    }

    // MARK: - Issue / revoke / list

    /// Creates an identity and returns its bearer token, shown exactly once.
    public func add(
        name: String,
        role: AgentRole = .agent,
        scopes: [String],
        ttl: TimeInterval
    ) throws(AgentRegistryError) -> (identity: AgentIdentity, token: String) {
        guard Self.isValidName(name) else { throw AgentRegistryError.invalidName(name) }
        guard !scopes.isEmpty else { throw AgentRegistryError.noScopes }
        guard ttl > 0 else { throw AgentRegistryError.invalidTTL }
        for scope in scopes {
            if scope == "**", role != .owner { throw AgentRegistryError.wildcardNeedsOwnerRole }
            do { _ = try ScopeValidator(allowlist: [scope]) } catch { throw AgentRegistryError.invalidScope(scope) }
        }
        let now = clock()
        if identities.contains(where: { $0.name == name && $0.revokedAt == nil && $0.expiresAt > now }) {
            throw AgentRegistryError.duplicateName(name)
        }
        let token = Self.mintToken()
        let identity = AgentIdentity(
            name: name, role: role, scopes: scopes,
            createdAt: now, expiresAt: now.addingTimeInterval(ttl),
            tokenHash: Self.hash(token)
        )
        identities.append(identity)
        do throws(AgentRegistryError) {
            try persist()
        } catch {
            identities.removeLast()
            throw error
        }
        return (identity, token)
    }

    /// Revokes every active identity with this name. Returns whether one existed.
    /// Throws when the revocation could not be saved: it holds until restart only.
    @discardableResult
    public func revoke(name: String) throws(AgentRegistryError) -> Bool {
        let now = clock()
        var found = false
        for index in identities.indices where identities[index].name == name && identities[index].revokedAt == nil {
            identities[index].revokedAt = now
            found = true
        }
        if found { try persist() }
        return found
    }

    /// Identities for display. Hashes are left out of the wire form by the caller.
    public func list() -> [AgentIdentity] { identities }

    // MARK: - Authorize

    /// Decides one request.
    ///
    /// - Parameters:
    ///   - token: the bearer token the request carried, if any.
    ///   - verb: the wire method, e.g. `secret.get`.
    ///   - secretName: the secret the request names; nil for verbs without one.
    ///   - mode: the broker's RBAC mode.
    public func authorize(token: String?, verb: String, secretName: String?, mode: RBACMode) -> AgentDecision {
        guard let token, !token.isEmpty else {
            switch mode {
            case .ownerAmbient: return .allow(agent: nil)
            case .enforce: return .deny(reason: .scopeDenied, detail: "no agent token (rbac enforce)")
            }
        }
        let hash = Self.hash(token)
        guard let identity = identities.first(where: { $0.tokenHash == hash }) else {
            return .deny(reason: .badSignature, detail: "unknown agent token")
        }
        if identity.revokedAt != nil { return .deny(reason: .tokenRevoked, detail: "agent '\(identity.name)' was revoked") }
        if identity.expiresAt <= clock() { return .deny(reason: .tokenExpired, detail: "agent '\(identity.name)' token expired") }
        if identity.role == .agent, !Self.agentVerbs.contains(verb) {
            return .deny(reason: .scopeDenied, detail: "agent '\(identity.name)' may only read (\(verb) refused)")
        }
        if let secretName {
            do {
                try ScopeValidator(allowlist: identity.scopes).validate(pattern: secretName)
            } catch {
                return .deny(reason: .scopeDenied, detail: "agent '\(identity.name)' has no scope for this secret")
            }
        } else if identity.role == .agent {
            return .deny(reason: .scopeDenied, detail: "agent '\(identity.name)' request names no secret")
        }
        return .allow(agent: identity.name)
    }

    // MARK: - Helpers

    static func isValidName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 63, let first = name.first, first.isLetter || first.isNumber else { return false }
        return name.allSatisfy { ($0.isASCII && ($0.isLowercase || $0.isNumber)) || "._-".contains($0) }
    }

    static func mintToken() -> String {
        let bytes = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        return tokenPrefix + bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func hash(_ token: String) -> String {
        SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func persist() throws(AgentRegistryError) {
        guard let url else { return }
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder.secretsISO8601Pretty.encode(identities).write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw .notSaved("\(error)")
        }
    }
}
