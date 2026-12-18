import Foundation
import ShiSecretsKit

// BrokerClient — protocol layer between callers (CLI, future Vapor app
// servers, future iOS clients) and the broker daemon.
//
// Phase 0.2 of features/shikkisecrets-broker-completion.md (BR-G-03).
// Promoted out of ShiSecretsCLI into its own library target so any
// consumer can `import ShiSecretsClient` without taking a dep on the
// CLI surface.
//
// Tests inject `RecordingBrokerClient` (in test support); production
// callers inject `ProductionBrokerClient` from this target.

/// Any caller that needs to talk to the broker over the local socket.
/// All methods are async — production impl performs blocking socket IO
/// on a private actor; test impls return canned data immediately.
public protocol BrokerClient: Sendable {
    /// `field` names a part of the item (`username`, `password`, `totp`, `uri`, `notes`, or a custom field);
    /// nil answers the item's default field.
    func get(name: String, field: String?) async throws(BrokerClientError) -> String
    func list(filter: String?) async throws(BrokerClientError) -> [VaultEntryRef]
    func set(name: String, value: String) async throws(BrokerClientError)
    /// Remove a vault entry by name. Idempotent (no error if name does not exist).
    /// Wire method: `secret.delete` (dispatched by `BrokerWireDispatcher` since W3).
    func delete(name: String) async throws(BrokerClientError)
    /// Rotate the value of a vault entry in-place.
    /// Wire method: `secret.rotate` — Phase 0.5, not yet dispatched by the broker.
    /// `ProductionBrokerClient.rotate` throws `.methodNotImplemented` until Phase 0.5 ships.
    func rotate(name: String) async throws(BrokerClientError) -> RotationResult
    func revoke(jti: String) async throws(BrokerClientError)
    func revokeAllBots(dryRun: Bool, force: Bool) async throws(BrokerClientError) -> RevokeAllBotsResult
    /// Item #9 — passkey-signed `revokeAllBots` variant.
    func revokeAllBotsSigned(_ signed: SignedAdminAction) async throws(BrokerClientError) -> RevokeAllBotsResult
    func blastRadius(jti: String) async throws(BrokerClientError) -> BlastRadiusReport
    func recentAudit(hours: Int) async throws(BrokerClientError) -> [AuditRow]
    func seamsRows() async throws(BrokerClientError) -> [SeamsWriter.Row]

    // MARK: - vault.* (feat/vault-unlock-2026-11-01 + spec 7c2e9a14 W0)
    /// Derive the vault session key from the master password. Never stored.
    func vaultUnlock(masterPassword: String, email: String) async throws(BrokerClientError)
    /// Query the daemon's locked/unlocked state (no secret material returned).
    func vaultStatus() async throws(BrokerClientError) -> VaultStatus
    /// Drop the vault key from memory and custody store.
    func vaultLock() async throws(BrokerClientError)

    // MARK: - Simulation (spec 7c2e9a14 W2, --dry-run / test only)

    /// Fire a simulated screen-lock event. Only works against a --dry-run broker.
    /// In production the daemon returns a "denied" error.
    func simulateDeviceLock() async throws(BrokerClientError)
    /// Fire a simulated screen-unlock event. Only works against a --dry-run broker.
    func simulateDeviceUnlock() async throws(BrokerClientError)

    // MARK: - Re-encryption (spec 7c2e9a14 W4, BR-10)

    /// List plaintext vault entries and return their count.
    /// Does not re-encrypt values — flags them for operator rotation.
    func vaultReencrypt() async throws(BrokerClientError) -> VaultReencryptResult
}

extension BrokerClient {
    public func get(name: String) async throws(BrokerClientError) -> String {
        try await get(name: name, field: nil)
    }
}

/// Result from vault.status. True means locked; data operations will fail.
/// reason and backend are present when the broker surfaces BR-07/BR-08 context.
public struct VaultStatus: Sendable, Equatable {
    public let locked: Bool
    public let reason: String?
    public let backend: String?
    /// Rotation heartbeat: scheduled jobs and the newest run. Nil from a broker
    /// that predates it.
    public let rotation: RotationHeartbeat?
    public init(
        locked: Bool,
        reason: String? = nil,
        backend: String? = nil,
        rotation: RotationHeartbeat? = nil
    ) {
        self.locked = locked
        self.reason = reason
        self.backend = backend
        self.rotation = rotation
    }
}

// MARK: - Result types

public struct RotationResult: Sendable, Equatable, Codable {
    public let secretName: String
    public let oldJtiSuffix: String   // last 4 chars of prior jti (display only)
    public let invalidAt: Date
    /// Non-nil when the rotation succeeded but the previous credential could
    /// not be explicitly invalidated (e.g. revoke API call failed). The old
    /// credential may still be live — revoke manually using the vendor console.
    public let invalidationWarning: String?
    public init(
        secretName: String,
        oldJtiSuffix: String,
        invalidAt: Date,
        invalidationWarning: String? = nil
    ) {
        self.secretName = secretName
        self.oldJtiSuffix = oldJtiSuffix
        self.invalidAt = invalidAt
        self.invalidationWarning = invalidationWarning
    }
}

public struct RevokeAllBotsResult: Sendable, Equatable, Codable {
    public let revokedCount: Int
    public let passkeyPreservedCount: Int
    public init(revokedCount: Int, passkeyPreservedCount: Int) {
        self.revokedCount = revokedCount
        self.passkeyPreservedCount = passkeyPreservedCount
    }
}

public struct BlastRadiusReport: Sendable, Equatable, Codable {
    public let rootJti: String
    public let sub: String
    public let scope: String
    public let dependents: [Dependent]
    public struct Dependent: Sendable, Equatable, Codable {
        public let jti: String
        public let scope: String
        public init(jti: String, scope: String) {
            self.jti = jti
            self.scope = scope
        }
    }
    public init(rootJti: String, sub: String, scope: String, dependents: [Dependent]) {
        self.rootJti = rootJti
        self.sub = sub
        self.scope = scope
        self.dependents = dependents
    }
}

// MARK: - Errors

public enum BrokerClientError: LocalizedError, Sendable, Equatable {
    /// Could not connect to the broker socket.
    case socketUnavailable(path: String, errno: Int32)
    /// Broker returned a JSON-RPC error.
    case brokerError(code: Int, message: String)
    /// Local encode/decode of wire payload failed.
    case wireDecodeFailed(String)
    /// Method not yet implemented in the client. Phase 0.2 ships the
    /// framework; some method paths still throw this until their
    /// daemon-side handlers wire up (Phase 0.3 / 0.4).
    case methodNotImplemented(String)
    /// Caller denied (server-side policy reject mapped from
    /// `BrokerResponse.deny(.reason)`).
    case denied(reason: String)
    /// Connection closed before a full response arrived.
    case connectionClosed
    /// The vault is logged out or locked: an expected state with a named
    /// reason and the command that fixes it (never an internal error).
    case vaultAuthRequired(VaultAuthRequired)

    public var errorDescription: String? {
        switch self {
        case let .socketUnavailable(path, code): return "cannot reach the broker at \(path) (errno \(code))"
        case let .brokerError(code, message): return "the broker answered with an error \(code): \(message)"
        case let .wireDecodeFailed(detail): return "unreadable exchange with the broker: \(detail)"
        case let .methodNotImplemented(detail): return detail
        case let .denied(reason): return "the broker refused: \(reason)"
        case .connectionClosed: return "the broker closed the connection before answering"
        case let .vaultAuthRequired(auth): return auth.message
        }
    }
}

extension BrokerClientError {
    /// The expected vault state behind this error, if it is one.
    public var vaultAuthRequired: VaultAuthRequired? {
        if case let .vaultAuthRequired(a) = self { return a }
        return nil
    }
}

/// CLI rendering for an expected vault state, shared by every `shi secrets`
/// verb so they all say the same thing. Human text goes to stderr; with
/// `json` the same reason and remedy go to stdout as one JSON object.
/// Returns the process exit code (3 locked, 4 not logged in), or nil when
/// the error is not a vault-auth state and the caller keeps its own handling.
public func reportVaultAuthRequired(_ error: Swift.Error, json: Bool) -> Int32? {
    let auth: VaultAuthRequired
    if let e = error as? BrokerClientError, let a = e.vaultAuthRequired {
        auth = a
    } else if let a = error as? VaultAuthRequired {
        auth = a
    } else {
        return nil
    }
    var failure: String?
    if json {
        do {
            print(try auth.jsonString)
        } catch {
            failure = String(describing: error)
        }
    } else {
        failure = auth.message
    }
    if let failure {
        FileHandle.standardError.write(Data(("ERROR: " + failure + "\n").utf8))
    }
    return auth.exitCode
}
