import struct CoreKit.JSONCodec
import Foundation

/// The params and results of the broker's wire methods: one type per shape,
/// shared by the daemon and its client.
public enum BrokerWire {

    public struct NoParams: Codable, Sendable {
        public init() {}
    }

    public struct NameParams: Codable, Sendable {
        public let name: String
        /// A part of the item to answer; nil means the item's default field.
        public let field: String?
        public init(name: String, field: String? = nil) {
            self.name = name
            self.field = field
        }
    }

    public struct SetSecretParams: Codable, Sendable {
        public let name: String
        public let value: String
        public init(name: String, value: String) {
            self.name = name
            self.value = value
        }
    }

    public struct ListParams: Codable, Sendable {
        public let filter: String?
        public init(filter: String?) { self.filter = filter }
    }

    public struct TokenIDParams: Codable, Sendable {
        public let jti: String
        public init(jti: String) { self.jti = jti }
    }

    public struct RevokeAllBotsParams: Codable, Sendable {
        public let dryRun: Bool
        public let force: Bool
        public init(dryRun: Bool, force: Bool) {
            self.dryRun = dryRun
            self.force = force
        }
    }

    public struct SignedActionParams: Codable, Sendable {
        public let signed: SignedAdminAction
        public init(signed: SignedAdminAction) { self.signed = signed }
    }

    public struct RecentAuditParams: Codable, Sendable {
        public let hours: Int
        public init(hours: Int) { self.hours = hours }
    }

    public struct UnlockParams: Codable, Sendable {
        public let masterPassword: String
        public let email: String
        public init(masterPassword: String, email: String) {
            self.masterPassword = masterPassword
            self.email = email
        }
    }

    public struct ReencryptParams: Codable, Sendable {
        /// Anything but `apply` is a dry run.
        public enum Mode: String, Sendable {
            case dryRun = "dry-run"
            case apply
        }

        public let mode: String
        public init(mode: Mode) { self.mode = mode.rawValue }
    }

    public struct AgentAddParams: Codable, Sendable {
        public let name: String
        public let scopes: [String]
        public let ttlSeconds: Int?
        public let role: String?

        enum CodingKeys: String, CodingKey {
            case name, scopes, role
            case ttlSeconds = "ttl_seconds"
        }
    }

    /// The bearer token a request may carry.
    public struct AgentTokenField: Codable, Sendable {
        public let agentToken: String

        enum CodingKeys: String, CodingKey {
            case agentToken = "agent_token"
        }
    }

    public struct ScopeField: Codable, Sendable {
        public let scope: String
    }

    /// `allRepositories` is sent only when no repository is named.
    public struct GitHubReadParams: Codable, Sendable {
        public let org: String
        public let repositories: [String]?
        public let allRepositories: Bool?

        public init(org: String, repositories: [String]?, allRepositories: Bool?) {
            self.org = org
            self.repositories = repositories
            self.allRepositories = allRepositories
        }

        enum CodingKeys: String, CodingKey {
            case org, repositories
            case allRepositories = "all_repositories"
        }
    }

    public struct Acknowledgement: Codable, Sendable {
        public let ok: Bool
        public init(ok: Bool = true) { self.ok = ok }
    }

    /// The reply to `agent.add`, the only time the token leaves the broker.
    public struct IssuedAgent: Codable, Sendable {
        public let name: String
        public let role: String
        public let scopes: [String]
        public let expiresAt: Date
        public let token: String

        public init(name: String, role: String, scopes: [String], expiresAt: Date, token: String) {
            self.name = name
            self.role = role
            self.scopes = scopes
            self.expiresAt = expiresAt
            self.token = token
        }

        enum CodingKeys: String, CodingKey {
            case name, role, scopes, token
            case expiresAt = "expires_at"
        }
    }

    public struct Agent: Codable, Sendable {
        public let name: String
        public let role: String
        public let scopes: [String]
        public let expiresAt: Date
        public let active: Bool

        public init(name: String, role: String, scopes: [String], expiresAt: Date, active: Bool) {
            self.name = name
            self.role = role
            self.scopes = scopes
            self.expiresAt = expiresAt
            self.active = active
        }

        enum CodingKeys: String, CodingKey {
            case name, role, scopes, active
            case expiresAt = "expires_at"
        }
    }

    public struct AgentList: Codable, Sendable {
        public let mode: String
        public let agents: [Agent]
        public init(mode: String, agents: [Agent]) {
            self.mode = mode
            self.agents = agents
        }
    }

    public struct Revocation: Codable, Sendable {
        public let revoked: Bool
        public init(revoked: Bool) { self.revoked = revoked }
    }

    public struct AuditEntry: Codable, Sendable {
        public let ts: Date
        public let secretName: String
        public let allow: String
        public let tokenJti: String
        public let reason: String?

        public init(ts: Date, secretName: String, allow: String, tokenJti: String, reason: String?) {
            self.ts = ts
            self.secretName = secretName
            self.allow = allow
            self.tokenJti = tokenJti
            self.reason = reason
        }

        enum CodingKeys: String, CodingKey {
            case ts, allow, reason
            case secretName = "secret_name"
            case tokenJti = "token_jti"
        }
    }

    public struct AuditEntries: Codable, Sendable {
        public let rows: [AuditEntry]
        public init(rows: [AuditEntry]) { self.rows = rows }
    }

    public struct Rotation: Codable, Sendable {
        public let scheduledJobs: Int
        public let lastRun: Date?
        public let lastOk: Bool?
        public let lastError: String?

        public init(_ heartbeat: RotationHeartbeat) {
            scheduledJobs = heartbeat.scheduledJobs
            lastRun = heartbeat.lastRun
            lastOk = heartbeat.lastOk
            lastError = heartbeat.lastError
        }

        public var heartbeat: RotationHeartbeat {
            RotationHeartbeat(scheduledJobs: scheduledJobs, lastRun: lastRun, lastOk: lastOk, lastError: lastError)
        }

        enum CodingKeys: String, CodingKey {
            case scheduledJobs = "scheduled_jobs"
            case lastRun = "last_run"
            case lastOk = "last_ok"
            case lastError = "last_error"
        }
    }

    public struct Status: Codable, Sendable {
        public let locked: Bool
        public let reason: String?
        public let backend: String?
        /// Absent from a broker that predates the heartbeat.
        public let rotation: Rotation?

        public init(locked: Bool, reason: String?, backend: String?, rotation: Rotation?) {
            self.locked = locked
            self.reason = reason
            self.backend = backend
            self.rotation = rotation
        }
    }
}

extension JSONValue {
    /// The wire form of a typed payload, dates as ISO-8601 strings.
    public init(encoding value: some Encodable) throws {
        self = try JSONCodec(flavour: .canonical).decode(JSONValue.self, from: JSONCodec(flavour: .canonical).encode(value))
    }

    /// Reads this value as a typed payload.
    public func decoded<T: Decodable>(as type: T.Type) throws -> T {
        try JSONCodec(flavour: .canonical).decode(type, from: JSONCodec(flavour: .canonical).encode(self))
    }
}
