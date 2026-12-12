import Foundation
import ShiSecretsKit

// ProductionBrokerClient — wire-protocol-bridged `BrokerClient` impl.
//
// Phase 0.2 (BR-G-03) of features/shikkisecrets-broker-completion.md.
// Each protocol method builds a `WireRequest`, round-trips via
// `SocketConnection`, parses the `WireResponse`, and returns the typed
// result or throws `BrokerClientError`.
//
// JSON-RPC method namespace mapping (operator-stable; daemon side must
// register these in its handler dispatch table):
//
//   secret.get                    → BrokerClient.get(name:)           ✓ dispatched W3
//   secret.list                   → BrokerClient.list(filter:)        ✓ dispatched W3
//   secret.set                    → BrokerClient.set(name:value:)     ✓ dispatched W3
//   secret.delete                 → BrokerClient.delete(name:)        ✓ dispatched W3 (added 2026-11-02)
//   secret.rotate                 → BrokerClient.rotate(name:)        ✗ Phase 0.5 — not dispatched; throws .methodNotImplemented
//   token.revoke                  → BrokerClient.revoke(jti:)         ✗ Phase 0.5 — not dispatched
//   token.revokeAllBots           → BrokerClient.revokeAllBots(dryRun:force:)        ✗ Phase 0.5
//   token.revokeAllBotsSigned     → BrokerClient.revokeAllBotsSigned(_:)             ✗ Phase 0.5
//   audit.blastRadius             → BrokerClient.blastRadius(jti:)    ✗ Phase 0.6
//   audit.recent                  → BrokerClient.recentAudit(hours:)  ✗ Phase 0.6
//   audit.seams                   → BrokerClient.seamsRows()          ✗ Phase 0.6
//
// Each request id is a freshly-minted UUID string (caller can mismatch
// match-anti-pattern is irrelevant at single-frame transport).

public actor ProductionBrokerClient: BrokerClient {

    public let socket: SocketConnection
    private let agentToken: String?

    /// - Parameter agentToken: sent with every `secret.*`, `agent.*` and `audit.recent`
    ///   request. Defaults to `$SHIKKI_AGENT_TOKEN`, so an agent process needs no
    ///   code change and no operator action.
    public init(
        socket: SocketConnection = SocketConnection(),
        agentToken: String? = SecretsEnvKey.value(.agentToken)
    ) {
        self.socket = socket
        self.agentToken = agentToken
    }

    /// One audit row as the broker reports it.
    public struct AuditEntry: Sendable, Equatable {
        public let secretName: String
        public let allow: String
        public let reason: String?
    }

    /// The newest audit rows (owner only).
    public func auditRecent() async throws -> [AuditEntry] {
        let result = try await call(method: "audit.recent", params: BrokerWire.NoParams())
        return try decodeResult(result, as: BrokerWire.AuditEntries.self).rows.map {
            AuditEntry(secretName: $0.secretName, allow: $0.allow, reason: $0.reason)
        }
    }

    /// Revokes an agent identity (owner only). False when no live identity has that name.
    @discardableResult
    public func revokeAgent(name: String) async throws -> Bool {
        let result = try await call(method: "agent.revoke", params: BrokerWire.NameParams(name: name))
        return try decodeResult(result, as: BrokerWire.Revocation.self).revoked
    }

    /// Read-only vault counts (vault.audit).
    public func vaultAudit() async throws -> VaultAuditReport {
        let result = try await call(method: "vault.audit", params: BrokerWire.NoParams())
        let data = try JSONEncoder.secrets.encode(result)
        do {
            return try JSONDecoder.secrets.decode(VaultAuditReport.self, from: data)
        } catch {
            throw BrokerClientError.wireDecodeFailed("vault.audit expected a VaultAuditReport: \(error)")
        }
    }

    // MARK: - secret.*

    public func get(name: String) async throws -> String {
        let result = try await call(method: "secret.get", params: BrokerWire.NameParams(name: name))
        guard case let .string(value) = result else {
            throw BrokerClientError.wireDecodeFailed("secret.get expected string, got \(result)")
        }
        return value
    }

    public func list(filter: String?) async throws -> [VaultEntryRef] {
        let result = try await call(method: "secret.list", params: BrokerWire.ListParams(filter: filter))
        return try decodeResult(result, as: [VaultEntryRef].self)
    }

    public func set(name: String, value: String) async throws {
        _ = try await call(method: "secret.set", params: BrokerWire.SetSecretParams(name: name, value: value))
    }

    public func delete(name: String) async throws {
        _ = try await call(method: "secret.delete", params: BrokerWire.NameParams(name: name))
    }

    /// Phase 0.5 placeholder. `secret.rotate` is not yet handled by the
    /// broker dispatcher — calling this method throws `.methodNotImplemented`
    /// rather than forwarding the unhandled wire frame (which would return
    /// -32601 Method not found from the dispatcher's default arm).
    public func rotate(name: String) async throws -> RotationResult {
        throw BrokerClientError.methodNotImplemented(
            "secret.rotate is not yet dispatched by the broker (Phase 0.5)"
        )
    }

    // MARK: - token.*

    public func revoke(jti: String) async throws {
        _ = try await call(method: "token.revoke", params: BrokerWire.TokenIDParams(jti: jti))
    }

    public func revokeAllBots(dryRun: Bool, force: Bool) async throws -> RevokeAllBotsResult {
        let params = BrokerWire.RevokeAllBotsParams(dryRun: dryRun, force: force)
        let result = try await call(method: "token.revokeAllBots", params: params)
        return try decodeResult(result, as: RevokeAllBotsResult.self)
    }

    public func revokeAllBotsSigned(_ signed: SignedAdminAction) async throws -> RevokeAllBotsResult {
        let params = BrokerWire.SignedActionParams(signed: signed)
        let result = try await call(method: "token.revokeAllBotsSigned", params: params)
        return try decodeResult(result, as: RevokeAllBotsResult.self)
    }

    // MARK: - audit.*

    public func blastRadius(jti: String) async throws -> BlastRadiusReport {
        let params = BrokerWire.TokenIDParams(jti: jti)
        let result = try await call(method: "audit.blastRadius", params: params)
        return try decodeResult(result, as: BlastRadiusReport.self)
    }

    public func recentAudit(hours: Int) async throws -> [AuditRow] {
        let params = BrokerWire.RecentAuditParams(hours: hours)
        let result = try await call(method: "audit.recent", params: params)
        guard case let .array(items) = result else {
            throw BrokerClientError.wireDecodeFailed("audit.recent expected array")
        }
        return try items.map { try decodeResult($0, as: AuditRow.self) }
    }

    public func seamsRows() async throws -> [SeamsWriter.Row] {
        let result = try await call(method: "audit.seams", params: BrokerWire.NoParams())
        guard case let .array(items) = result else {
            throw BrokerClientError.wireDecodeFailed("audit.seams expected array")
        }
        return try items.map { try decodeResult($0, as: SeamsWriter.Row.self) }
    }

    // MARK: - vault.* (feat/vault-unlock-2026-11-01)

    /// Send vault.unlock to the broker. The master password travels over the
    /// 0600 Unix socket — local process-to-process only, never over the network.
    public func vaultUnlock(masterPassword: String, email: String) async throws {
        let params = BrokerWire.UnlockParams(masterPassword: masterPassword, email: email)
        _ = try await call(method: "vault.unlock", params: params)
    }

    /// Query locked/unlocked state from the broker (vault.status).
    /// returns locked flag plus optional reason and backend.
    public func vaultStatus() async throws -> VaultStatus {
        let result = try await call(method: "vault.status", params: BrokerWire.NoParams())
        let status = try decodeResult(result, as: BrokerWire.Status.self)
        return VaultStatus(
            locked: status.locked, reason: status.reason, backend: status.backend,
            rotation: status.rotation?.heartbeat
        )
    }

    /// Drop the vault key from memory and custody store (vault.lock).
    public func vaultLock() async throws {
        _ = try await call(method: "vault.lock", params: BrokerWire.NoParams())
    }

    /// Fire a simulated device-lock event (--dry-run only). spec 7c2e9a14 W2.
    public func simulateDeviceLock() async throws {
        _ = try await call(method: "vault.simulate.device_lock", params: BrokerWire.NoParams())
    }

    /// Fire a simulated device-unlock event (--dry-run only). spec 7c2e9a14 W2.
    public func simulateDeviceUnlock() async throws {
        _ = try await call(method: "vault.simulate.device_unlock", params: BrokerWire.NoParams())
    }

    /// Re-encrypt legacy plaintext vault entries.
    ///
    /// Always the safe path: encrypted backup, verification, rollback on failure.
    /// `count` is the number of ciphers rewritten; `failures` is keyed by opaque id.
    public func vaultReencrypt() async throws -> VaultReencryptResult {
        let report = try await vaultReencryptSafe(apply: true)
        return VaultReencryptResult(count: report.reencrypted, failures: report.failures)
    }

    /// Safe re-encrypt. `apply == false` is a dry run: counts only.
    public func vaultReencryptSafe(apply: Bool) async throws -> SafeReencryptReport {
        let result = try await call(method: "vault.reencrypt", params: BrokerWire.ReencryptParams(mode: apply ? .apply : .dryRun))
        let data = try JSONEncoder.secrets.encode(result)
        do {
            return try JSONDecoder.secrets.decode(SafeReencryptReport.self, from: data)
        } catch {
            throw BrokerClientError.wireDecodeFailed("vault.reencrypt expected a SafeReencryptReport: \(error)")
        }
    }

    // MARK: - Internals

    private func call(method: String, params payload: some Encodable) async throws -> JSONValue {
        let id = UUID().uuidString
        var params = try JSONValue(encoding: payload)
        if let agentToken, !agentToken.isEmpty, method.hasPrefix("secret.") || method.hasPrefix("agent.") || method == "audit.recent",
           case var .object(object) = params {
            object["agent_token"] = .string(agentToken)
            params = .object(object)
        }
        let req = WireRequest(method: method, params: params, id: id)
        let resp = try await socket.roundTrip(req)
        if let err = resp.error {
            // Map deny code to denied-error variant for caller UX
            if err.code == WireErrorCode.denied {
                throw BrokerClientError.denied(reason: err.message)
            }
            if let auth = VaultAuthRequired(wireError: err) {
                throw BrokerClientError.vaultAuthRequired(auth)
            }
            throw BrokerClientError.brokerError(code: err.code, message: err.message)
        }
        guard let result = resp.result else {
            throw BrokerClientError.wireDecodeFailed("response missing result")
        }
        return result
    }

    private func decodeResult<T: Decodable>(_ value: JSONValue, as type: T.Type) throws -> T {
        do {
            return try value.decoded(as: type)
        } catch {
            throw BrokerClientError.wireDecodeFailed("expected \(type): \(error)")
        }
    }
}
