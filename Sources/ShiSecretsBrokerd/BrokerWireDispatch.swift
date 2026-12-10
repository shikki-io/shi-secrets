import Foundation
import ShiSecretsKit

// BrokerWireDispatch — routes JSON-RPC `WireRequest` frames to the
// corresponding `BrokerDaemon` handler.
//
// Phase 0.3c (BR-G-04 decoder half) of features/shikkisecrets-broker-completion.md.
//
// Wire shape:
//   WireRequest (NDJSON) → method-named arm → BrokerRequest →
//     BrokerDaemon.handleRequest → BrokerResponse → toWireResponse(id:)
//
// W3 (2026-05-26): secret.{set,list,delete} wired to BWClient.{set,list,delete}.
// The W3 write path uses Vaultwarden's API-key plaintext path (no client-side
// encryption — see decision @db shikki.secrets.W3-encryption-decision).
//
// Lives in ShiSecretsBrokerd because it needs `BrokerDaemon` +
// `MCPBridge` types that are private to the daemon target.

public actor BrokerWireDispatcher {

    private let daemon: BrokerDaemon
    private let bridge: MCPBridge
    /// CRIT-2: the UID that owns this broker instance. Mutations (set/list/delete)
    /// are only permitted when peerUid == ownerUid.
    private let ownerUid: UInt32
    /// Agent identities, scoped tokens and the presence gate. Nil keeps the
    /// legacy owner-uid-only behaviour (tests, dev mode).
    private let rbac: RBACPolicy?

    public init(
        daemon: BrokerDaemon,
        bridge: MCPBridge,
        ownerUid: UInt32 = UInt32(getuid()),
        rbac: RBACPolicy? = nil
    ) {
        self.daemon = daemon
        self.bridge = bridge
        self.ownerUid = ownerUid
        self.rbac = rbac
    }

    /// The `secret.*` verbs the agent registry guards.
    private static let rbacGuardedMethods: Set<String> = [
        "secret.get", "secret.set", "secret.delete", "secret.list", "secret.rotate", "audit.recent",
    ]

    /// Decode a `WireRequest` and route it to the matching handler. The
    /// `peerUid` is captured from `SO_PEERCRED` at accept(2) time
    /// and carried into the audit row and auth check.
    public func dispatch(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        var agent: String?
        if let rbac, Self.rbacGuardedMethods.contains(request.method) {
            let decision = await rbac.registry.authorize(
                token: Self.agentToken(in: request.params),
                verb: request.method,
                secretName: Self.secretName(in: request.params),
                mode: rbac.mode
            )
            switch decision {
            case .allow(let name):
                agent = name
            case .deny(let reason, let detail):
                do {
                    _ = try await daemon.audit.append(.init(
                    ts: Date(),
                    tokenJti: "rbac-\(request.method)-denied",
                    callerUid: Int32(bitPattern: peerUid),
                    callerTransport: .unix,
                    secretName: Self.secretName(in: request.params) ?? "(wire:\(request.method))",
                    op: .read,
                    allow: .deny,
                    reason: reason,
                    llmTouched: false
                    ))
                } catch {
                    BrokerWarning.emit("a refused request was not written to the audit log: \(error)")
                }
                return WireResponse(id: request.id, error: WireError(
                    code: WireErrorCode.denied,
                    message: "Denied: \(detail)"
                ))
            }
        }
        switch request.method {

        case "audit.recent":
            return await dispatchAuditRecent(request, peerUid: peerUid)

        case "vault.audit":
            return await dispatchVaultAudit(request, peerUid: peerUid)

        case "agent.add":
            return await dispatchAgentAdd(request, peerUid: peerUid)

        case "agent.list":
            return await dispatchAgentList(request, peerUid: peerUid)

        case "agent.revoke":
            return await dispatchAgentRevoke(request, peerUid: peerUid)

        case "secret.get":
            return await dispatchSecretGet(request, peerUid: peerUid, agent: agent)

        case "secret.set":
            return await dispatchSecretSet(request, peerUid: peerUid)

        case "secret.list":
            return await dispatchSecretList(request, peerUid: peerUid)

        case "secret.delete":
            return await dispatchSecretDelete(request, peerUid: peerUid)

        // feat/vault-unlock-2026-11-01 — vault key lifecycle surface.
        // vault.unlock: typed once by the operator; derives the SymmetricKeyPair
        //   and holds it in memory only. Never logged, never stored.
        // vault.status: reports { "locked": Bool } — safe to call unauthenticated
        //   (no secret material is present in the response).
        case "vault.unlock":
            return await dispatchVaultUnlock(request, peerUid: peerUid)

        case "vault.status":
            return await dispatchVaultStatus(request, peerUid: peerUid)

        case "vault.lock":
            return await dispatchVaultLock(request, peerUid: peerUid)

        case "vault.reencrypt":
            return await dispatchVaultReencrypt(request, peerUid: peerUid)

        case "vault.simulate.device_lock":
            return await dispatchSimulateDeviceLock(request, peerUid: peerUid)

        case "vault.simulate.device_unlock":
            return await dispatchSimulateDeviceUnlock(request, peerUid: peerUid)

        // Phase 0.5+: token.{revoke, revokeAllBots, revokeAllBotsSigned}.
        // Phase 0.6+: audit.{blastRadius, recent, seams}.
        default:
            return WireResponse.methodNotFound(id: request.id, method: request.method)
        }
    }

    private func dispatchSecretGet(_ request: WireRequest, peerUid: UInt32, agent: String? = nil) async -> WireResponse {
        // Bug 1 fix: accept BOTH wire shapes for backward-compatibility.
        //
        // Shape A (canonical broker form):
        //   { sub: String, scope: String, op: "read"|"rotate", ttl: Int, toolName?: String }
        //
        // Shape B (client shorthand — ProductionBrokerClient.get(name:) sends this):
        //   { name: String }
        //
        // When Shape B is received, translate to Shape A using defaults:
        //   sub   = current process username ($USER env or NSUserName())
        //   scope = <name>   (the secret name IS the scope path)
        //   op    = "read"
        //   ttl   = 300
        let params: SecretGetParams
        do {
            // Try Shape A first (full canonical params).
            if let canonical = try? decodeParams(SecretGetParams.self, from: request.params) {
                // v0.4.2 @sensei HIGH fix: even Shape A's `sub` field is
                // attacker-controlled JSON. Override with kernel-peer-uid
                // resolution so audit rows always reflect the actual caller.
                let trustedSub = agent.map { "agent:\($0)" } ?? Self.usernameFromPeerUid(peerUid)
                params = SecretGetParams(
                    sub: trustedSub,
                    scope: canonical.scope,
                    op: canonical.op,
                    ttl: canonical.ttl,
                    toolName: canonical.toolName,
                    name: canonical.name
                )
            } else {
                // Try Shape B: { name: String } — translate to canonical form.
                struct NameOnlyParams: Decodable { let name: String }
                let nameParams = try decodeParams(NameOnlyParams.self, from: request.params)
                // HIGH-5 fix (@security panel): derive `sub` from the kernel-
                // reported peer credentials (uid + getpwuid), NOT from the
                // attacker-controlled USER environment variable. Mismatched
                // env spoofs the audit row's `sub` while uid remains correct;
                // this closes that audit-log spoofing vector.
                let subFromPeer = agent.map { "agent:\($0)" } ?? Self.usernameFromPeerUid(peerUid)
                params = SecretGetParams(
                    sub: subFromPeer,
                    scope: nameParams.name,
                    op: .read,
                    ttl: 300,
                    toolName: nil,
                    name: nameParams.name
                )
            }
        } catch {
            return WireResponse(
                id: request.id,
                error: WireError(
                    code: WireErrorCode.invalidParams,
                    message: "Invalid params for secret.get: \(error)"
                )
            )
        }

        let brokerRequest = BrokerRequest(
            sub: params.sub,
            scope: params.scope,
            op: params.op,
            ttl: params.ttl,
            toolName: params.toolName
        )

        // Build the WrappedRequest with the original JSON payload so audit
        // rows preserve the raw caller bytes.
        let payload: Data
        do {
            payload = try JSONEncoder.secrets.encode(request)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: "the request could not be recorded for audit: \(error)"
            ))
        }
        let wrapped = await bridge.wrapUnixRequest(payload: payload, peerUid: peerUid)

        let response = await daemon.handleRequest(brokerRequest, wrapped: wrapped)

        // W4.2 — local-unix callers receive .boundPlaintext. The existing
        // ProductionBrokerClient.get() expects result: .string(value) (not
        // an object envelope). Emit the plaintext directly so the client
        // decode path succeeds without cross-repo changes.
        //
        // All other response cases use the standard toWireResponse() encoder.
        if case let .boundPlaintext(_, plaintext) = response {
            return WireResponse(id: request.id, result: .string(plaintext))
        }

        do {
            return try response.toWireResponse(id: request.id)
        } catch {
            return WireResponse(
                id: request.id,
                error: WireError(
                    code: WireErrorCode.internalError,
                    message: "Failed to encode broker response: \(error)"
                )
            )
        }
    }

    // MARK: - RBAC helpers

    /// The bearer token a request carried in `params.agent_token`, if any.
    static func agentToken(in params: JSONValue?) -> String? {
        guard case let .object(obj)? = params, case let .string(token)? = obj["agent_token"] else { return nil }
        return token
    }

    /// The secret a request names: `params.name`, else `params.scope`.
    static func secretName(in params: JSONValue?) -> String? {
        guard case let .object(obj)? = params else { return nil }
        if case let .string(name)? = obj["name"] { return name }
        if case let .string(scope)? = obj["scope"] { return scope }
        return nil
    }

    // MARK: - agent.add / agent.list / agent.revoke

    /// Issues an agent identity and returns its token once.
    ///
    /// Owner uid AND a presence check: a process of the operator's uid cannot mint
    /// itself a token, because the gate (Touch ID) needs the person at the Mac.
    private func dispatchAgentAdd(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        guard let rbac else { return WireResponse.methodNotFound(id: request.id, method: request.method) }
        guard case let .object(obj)? = request.params, case let .string(name)? = obj["name"],
              case let .array(rawScopes)? = obj["scopes"] else {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams, message: "agent.add needs name, scopes, ttl_seconds"
            ))
        }
        let scopes = rawScopes.compactMap { value -> String? in
            if case let .string(scope) = value { return scope }
            return nil
        }
        var ttl: TimeInterval = 3600
        if case let .int(seconds)? = obj["ttl_seconds"] { ttl = TimeInterval(seconds) }
        var role: AgentRole = .agent
        if case let .string(raw)? = obj["role"], let parsed = AgentRole(rawValue: raw) { role = parsed }
        do {
            try await rbac.presenceGate.authenticate(reason: "Create shikki \(role.rawValue) '\(name)'")
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied, message: "Denied: presence check failed (\(error))"
            ))
        }
        do {
            let issued = try await rbac.registry.add(name: name, role: role, scopes: scopes, ttl: ttl)
            return WireResponse(id: request.id, result: .object([
                "name": .string(issued.identity.name),
                "role": .string(issued.identity.role.rawValue),
                "scopes": .array(issued.identity.scopes.map { .string($0) }),
                "expires_at": .string(ISO8601DateFormatter().string(from: issued.identity.expiresAt)),
                "token": .string(issued.token),
            ]))
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams, message: "\(error)"
            ))
        }
    }

    /// Lists identities. Never returns a token or a hash.
    private func dispatchAgentList(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        guard let rbac else { return WireResponse.methodNotFound(id: request.id, method: request.method) }
        let now = Date()
        let rows = await rbac.registry.list().map { identity -> JSONValue in
            .object([
                "name": .string(identity.name),
                "role": .string(identity.role.rawValue),
                "scopes": .array(identity.scopes.map { .string($0) }),
                "expires_at": .string(ISO8601DateFormatter().string(from: identity.expiresAt)),
                "active": .bool(identity.revokedAt == nil && identity.expiresAt > now),
            ])
        }
        return WireResponse(id: request.id, result: .object([
            "mode": .string(rbac.mode.rawValue),
            "agents": .array(rows),
        ]))
    }

    private func dispatchAgentRevoke(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        guard let rbac else { return WireResponse.methodNotFound(id: request.id, method: request.method) }
        guard case let .object(obj)? = request.params, case let .string(name)? = obj["name"] else {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams, message: "agent.revoke needs name"
            ))
        }
        do {
            try await rbac.presenceGate.authenticate(reason: "Revoke shikki agent '\(name)'")
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied, message: "Denied: presence check failed (\(error))"
            ))
        }
        do {
            let revoked = try await rbac.registry.revoke(name: name)
            return WireResponse(id: request.id, result: .object(["revoked": .bool(revoked)]))
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "agent '\(name)' is revoked until the broker restarts, but the revocation was NOT saved: \(error)"
            ))
        }
    }

    // MARK: - audit.recent / vault.audit

    /// The newest audit rows (at most 100). Owner uid, and an owner token under
    /// rbac enforce. Rows hold reference names only, never a value.
    private func dispatchAuditRecent(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        let rows = await daemon.audit.all().suffix(100).map { row -> JSONValue in
            var object: [String: JSONValue] = [
                "ts": .string(ISO8601DateFormatter().string(from: row.ts)),
                "secret_name": .string(row.secretName),
                "allow": .string(row.allow.rawValue),
                "token_jti": .string(row.tokenJti),
            ]
            if let reason = row.reason { object["reason"] = .string(reason.rawValue) }
            return .object(object)
        }
        return WireResponse(id: request.id, result: .object(["rows": .array(Array(rows))]))
    }

    /// Read-only vault counts. Never an item name.
    private func dispatchVaultAudit(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        do {
            let data = try JSONEncoder.secrets.encode(try await daemon.bwClient.vaultAudit())
            return WireResponse(id: request.id, result: try JSONDecoder.secrets.decode(JSONValue.self, from: data))
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: "vault.audit failed: \(error)"
            ))
        }
    }

    // MARK: - Auth gate (CRIT-2)

    /// Returns an authorization-denied WireResponse when peerUid ≠ ownerUid,
    /// also emitting an audit row for the rejected attempt.
    private func requireOwner(_ request: WireRequest, peerUid: UInt32) async -> WireResponse? {
        guard peerUid == ownerUid else {
            // Emit audit row for rejected mutation attempt (deny, no reason = write op rejection).
            _ = try? await daemon.audit.append(.init(
                ts: Date(),
                tokenJti: "wire-\(request.method)-denied",
                callerUid: Int32(bitPattern: peerUid),
                callerTransport: .unix,
                secretName: "(wire:\(request.method))",
                op: .read,
                allow: .deny,
                reason: .scopePatternDenied,
                llmTouched: false
            ))
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied,
                message: "Unauthorized: peerUid \(peerUid) != ownerUid \(ownerUid)"
            ))
        }
        return nil
    }

    // MARK: - secret.set (W3 — wired to BWClient.set)

    private func dispatchSecretSet(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        // CRIT-2: gate on owner identity before any mutation.
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }

        struct SetParams: Decodable {
            let name: String
            let value: String
        }
        let params: SetParams
        do {
            params = try decodeParams(SetParams.self, from: request.params)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "Invalid params for secret.set: \(error)"
            ))
        }
        // v0.4.2 @ronin FINDING-1 fix: enforce ScopePolicy on write paths
        // (secret.set bypassed BrokerDaemon.handleRequest where v0.4.1 wired
        // the policy). Without this check a local-uid peer could write keys
        // under another system's blast-radius scope.
        if let policy = daemon.systemScopePolicy, !policy.canRead(path: params.name) {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "secret.set denied — path outside this system's blast-radius scope (W6.5c F-PSA-3)"
            ))
        }
        do {
            try await daemon.bwClient.set(name: params.name, value: params.value)
            // CRIT-2: audit every mutation.
            _ = try? await daemon.audit.append(.init(
                ts: Date(),
                tokenJti: "wire-set-\(UUID().uuidString.prefix(8))",
                callerUid: Int32(bitPattern: peerUid),
                callerTransport: .unix,
                secretName: String(params.name.prefix(AuditWriter.maxSecretNameLength)),
                op: .rotate,
                allow: .allow,
                reason: nil,
                llmTouched: false
            ))
            return WireResponse(id: request.id, result: .object(["ok": .bool(true)]))
        } catch {
            // Locked / logged-out is an expected state: named code + remedy.
            if let auth = VaultAuthRequired.classifyBroker(error) {
                return WireResponse(id: request.id, error: auth.wireError())
            }
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "secret.set failed: \(error)"
            ))
        }
    }

    // MARK: - secret.list (W3 — wired to BWClient.list)

    private func dispatchSecretList(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        // CRIT-2: gate on owner identity — listing is a read op but exposes all names.
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }

        struct ListParams: Decodable {
            let filter: String?
        }
        // params is optional for list — default to no filter.
        let filter: String?
        if let p = request.params {
            filter = (try? decodeParams(ListParams.self, from: p))?.filter
        } else {
            filter = nil
        }
        do {
            let names = try await daemon.bwClient.list()
            // Apply optional prefix glob filter (v1: prefix match).
            var filtered: [String]
            if let f = filter, !f.isEmpty {
                let prefix = f.hasSuffix("*") ? String(f.dropLast()) : f
                filtered = names.filter { $0.hasPrefix(prefix) }
            } else {
                filtered = names
            }
            // v0.4.2 @ronin FINDING-1 fix: enforce ScopePolicy on the list
            // response. Without this filter a local-uid peer could enumerate
            // every collection name in the vault, leaking which keys other
            // systems hold under their blast-radius scopes.
            if let policy = daemon.systemScopePolicy {
                filtered = filtered.filter { policy.canRead(path: $0) }
            }
            // Bug 2 fix: return [VaultEntryRef] shaped objects instead of raw
            // [String] names. ProductionBrokerClient.list() decodes [VaultEntryRef]
            // — returning bare strings causes DecodingError.typeMismatch.
            //
            // Synthetic defaults for metadata fields not yet tracked by BWClient.list():
            //   scope        = "default"
            //   tier         = .warm
            //   usageState   = .warm
            //   lastRotated  = epoch (unknown — broker does not store rotation history yet)
            //   rotationDue  = +7 days (warm tier baseline)
            let now = Date()
            let sevenDaysFromNow = now.addingTimeInterval(7 * 24 * 3600)
            let encoder = JSONEncoder.secretsISO8601
            let items: [JSONValue] = try filtered.map { name in
                let ref = VaultEntryRef(
                    name: name,
                    scope: "default",
                    tier: .warm,
                    usageState: .warm,
                    lastRotated: Date(timeIntervalSince1970: 0),
                    rotationDue: sevenDaysFromNow
                )
                let data = try encoder.encode(ref)
                return try JSONDecoder.secrets.decode(JSONValue.self, from: data)
            }
            // CRIT-2: audit list access.
            _ = try? await daemon.audit.append(.init(
                ts: Date(),
                tokenJti: "wire-list-\(UUID().uuidString.prefix(8))",
                callerUid: Int32(bitPattern: peerUid),
                callerTransport: .unix,
                secretName: "(list)",
                op: .read,
                allow: .allow,
                reason: nil,
                llmTouched: false
            ))
            return WireResponse(id: request.id, result: .array(items))
        } catch {
            // Locked / logged-out is an expected state: named code + remedy.
            if let auth = VaultAuthRequired.classifyBroker(error) {
                return WireResponse(id: request.id, error: auth.wireError())
            }
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "secret.list failed: \(error)"
            ))
        }
    }

    // MARK: - secret.delete (W3 — wired to BWClient.delete)

    private func dispatchSecretDelete(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        // CRIT-2: gate on owner identity before any mutation.
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }

        struct DeleteParams: Decodable {
            let name: String
        }
        let params: DeleteParams
        do {
            params = try decodeParams(DeleteParams.self, from: request.params)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "Invalid params for secret.delete: \(error)"
            ))
        }
        // v0.4.2 @ronin FINDING-1 fix: enforce ScopePolicy on delete paths.
        if let policy = daemon.systemScopePolicy, !policy.canRead(path: params.name) {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "secret.delete denied — path outside this system's blast-radius scope (W6.5c F-PSA-3)"
            ))
        }
        do {
            try await daemon.bwClient.delete(name: params.name)
            // CRIT-2: audit every mutation.
            _ = try? await daemon.audit.append(.init(
                ts: Date(),
                tokenJti: "wire-delete-\(UUID().uuidString.prefix(8))",
                callerUid: Int32(bitPattern: peerUid),
                callerTransport: .unix,
                secretName: String(params.name.prefix(AuditWriter.maxSecretNameLength)),
                op: .rotate,
                allow: .allow,
                reason: nil,
                llmTouched: false
            ))
            return WireResponse(id: request.id, result: .object(["ok": .bool(true)]))
        } catch {
            // Locked / logged-out is an expected state: named code + remedy.
            if let auth = VaultAuthRequired.classifyBroker(error) {
                return WireResponse(id: request.id, error: auth.wireError())
            }
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "secret.delete failed: \(error)"
            ))
        }
    }

    // MARK: - Params

    /// Decoded params for `secret.get`.
    ///
    /// Bug 1 fix: `name` is the shorthand field emitted by
    /// `ProductionBrokerClient.get(name:)` — `{name: "x"}`. When present
    /// and the canonical fields (`sub`, `scope`, `op`, `ttl`) are absent, the
    /// dispatcher fills in safe defaults (see `dispatchSecretGet`).
    private struct SecretGetParams: Decodable {
        let sub: String
        let scope: String
        let op: ShikkiSBT.Op
        let ttl: Int
        let toolName: String?
        /// Shorthand name field (Shape B — client shorthand form).
        let name: String?

        init(sub: String, scope: String, op: ShikkiSBT.Op, ttl: Int, toolName: String?, name: String? = nil) {
            self.sub = sub
            self.scope = scope
            self.op = op
            self.ttl = ttl
            self.toolName = toolName
            self.name = name
        }
    }

    /// HIGH-5 helper (@security panel): resolve a username from a kernel-
    /// reported peer UID via `getpwuid_r(3)` (reentrant variant).
    /// v0.4.2 fixes:
    /// - @tech-expert: replaced `getpwuid` (POSIX static buffer) with
    ///   `getpwuid_r` for thread-safety in actor concurrency.
    /// - @ronin FINDING-4: bound returned name to 64 bytes + strip
    ///   non-printable characters to prevent audit-log injection via
    ///   crafted passwd entries.
    static func usernameFromPeerUid(_ uid: UInt32) -> String {
        var pwd = passwd()
        var buf = [CChar](repeating: 0, count: 1024)
        var result: UnsafeMutablePointer<passwd>? = nil
        let rc = buf.withUnsafeMutableBufferPointer { ptr -> Int32 in
            getpwuid_r(uid_t(uid), &pwd, ptr.baseAddress, ptr.count, &result)
        }
        guard rc == 0, result != nil else { return "uid:\(uid)" }
        let raw = String(cString: pwd.pw_name)
        // Strip non-printable + cap at 64 bytes for safe audit rendering.
        let sanitized = raw.unicodeScalars
            .filter { $0.value >= 0x20 && $0.value < 0x7F }
            .prefix(64)
            .map { String($0) }
            .joined()
        return sanitized.isEmpty ? "uid:\(uid)" : sanitized
    }

    // MARK: - vault.unlock (feat/vault-unlock-2026-11-01)

    /// Derives the vault session key from the master password and holds it
    /// in memory only. The password itself is never logged or stored.
    ///
    /// Wire params: `{ "masterPassword": String, "email": String }`
    /// Wire result on success: `{ "ok": true }`
    /// Wire error on wrong password or missing account key:
    ///   code: -32000 (denied), message: human-readable failure reason.
    ///
    /// Security: vault.unlock is gated to the ownerUid — only the
    /// interactive operator can unlock the vault, never a remote peer.
    private func dispatchVaultUnlock(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        // Gate: only the broker owner may unlock the vault.
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }

        struct UnlockParams: Decodable {
            let masterPassword: String
            let email: String
        }
        let params: UnlockParams
        do {
            params = try decodeParams(UnlockParams.self, from: request.params)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "vault.unlock requires {masterPassword, email}: \(error)"
            ))
        }

        do {
            try await daemon.bwClient.unlock(masterPassword: params.masterPassword, email: params.email)
            // Verification probe: perform a list() call to confirm the session is
            // genuinely usable before reporting success. unlock() derives the vault
            // key in memory, but a stale / empty session cache means every
            // subsequent API call would throw notAuthenticated — this probe
            // surfaces that failure HERE rather than letting the CLI print
            // "Vault unlocked." while later calls silently fail.
            _ = try await daemon.bwClient.list()
            return WireResponse(id: request.id, result: .object(["ok": .bool(true)]))
        } catch {
            // Surface the failure clearly; do NOT echo the password back.
            if let auth = VaultAuthRequired.classifyBroker(error), auth.kind == .notLoggedIn,
               auth.remedy != VaultAuthRequired.unlockCommand {
                return WireResponse(id: request.id, error: auth.wireError())
            }
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied,
                message: "vault.unlock failed: \(error)"
            ))
        }
    }

    // MARK: - vault.lock (spec 7c2e9a14 W0, BR-06)

    /// Drop the vault key from memory and custody. Only the owner may lock.
    ///
    /// Wire params: none.
    /// Wire result on success: `{ "ok": true }`
    private func dispatchVaultLock(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        do {
            try await daemon.bwClient.lock()
            return WireResponse(id: request.id, result: .object(["ok": .bool(true)]))
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "vault.lock failed: \(error)"
            ))
        }
    }

    // MARK: - vault.simulate.device_lock / vault.simulate.device_unlock (spec 7c2e9a14 W2)

    /// Fire a simulated screen-lock event. Only available when a
    /// ManualDeviceLockSignalSource was wired (--dry-run mode). In production
    /// this verb is denied because simulationLockSource is nil.
    private func dispatchSimulateDeviceLock(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        guard let src = await daemon.simulationLockSource else {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied,
                message: "vault.simulate.device_lock: not available in production mode"
            ))
        }
        src.fireLock()
        return WireResponse(id: request.id, result: .object(["ok": .bool(true)]))
    }

    /// Fire a simulated screen-unlock event. Only available in --dry-run mode.
    private func dispatchSimulateDeviceUnlock(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        guard let src = await daemon.simulationLockSource else {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied,
                message: "vault.simulate.device_unlock: not available in production mode"
            ))
        }
        src.fireUnlock()
        return WireResponse(id: request.id, result: .object(["ok": .bool(true)]))
    }

    // MARK: - vault.status (feat/vault-unlock-2026-11-01)

    /// Reports the current locked/unlocked state. Safe to call without
    /// owner auth — reveals no secret material.
    ///
    /// Wire params: none required.
    /// Wire result: `{ "locked": Bool }`
    private func dispatchVaultStatus(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        let unlocked = await daemon.bwClient.isVaultUnlocked
        let reason  = await daemon.bwClient.lockReason
        let backend = await daemon.bwClient.custodyBackend
        var result: [String: JSONValue] = ["locked": .bool(!unlocked)]
        if let reason  { result["reason"]  = .string(reason) }
        if let backend { result["backend"] = .string(backend) }
        let heartbeat = await daemon.kernel.rotationHeartbeat()
        var rotation: [String: JSONValue] = ["scheduled_jobs": .int(Int64(heartbeat.scheduledJobs))]
        if let lastRun = heartbeat.lastRun { rotation["last_run"] = .string(ISO8601DateFormatter().string(from: lastRun)) }
        if let lastOk = heartbeat.lastOk { rotation["last_ok"] = .bool(lastOk) }
        if let lastError = heartbeat.lastError { rotation["last_error"] = .string(lastError) }
        result["rotation"] = .object(rotation)
        return WireResponse(id: request.id, result: .object(result))
    }

    /// Re-encrypt legacy plaintext vault ciphers, safely.
    ///
    /// `params.mode` is `"dry-run"` (the default: counts only, no write, no backup)
    /// or `"apply"`: encrypted backup, backup verified and restore-tested on a copy,
    /// rewrite, verify, automatic rollback on any failure. The reply carries counts
    /// and opaque ids only, never an item name or a value.
    private func dispatchVaultReencrypt(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        var apply = false
        if case let .object(obj)? = request.params, case let .string(mode)? = obj["mode"] { apply = mode == "apply" }
        do {
            let report = try await daemon.bwClient.safeReencrypt(apply: apply)
            let data = try JSONEncoder.secrets.encode(report)
            let json = try JSONDecoder.secrets.decode(JSONValue.self, from: data)
            if !report.succeeded {
                return WireResponse(id: request.id, error: WireError(
                    code: WireErrorCode.internalError,
                    message: "vault.reencrypt \(report.rolledBack ? "rolled back" : "failed"): \(report.failures.count) failure(s)"
                ))
            }
            return WireResponse(id: request.id, result: json)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "vault.reencrypt failed: \(error)"
            ))
        }
    }

    // MARK: - Helpers

    /// Decode a typed params struct from a JSONValue tree by re-encoding
    /// through JSON. Avoids ad-hoc per-method JSON walking.
    private func decodeParams<T: Decodable>(_ type: T.Type, from value: JSONValue?) throws -> T {
        guard let value else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: [], debugDescription: "params required")
            )
        }
        let data = try JSONEncoder.secrets.encode(value)
        return try JSONDecoder.secrets.decode(T.self, from: data)
    }
}

/// Agent identities, the broker's RBAC mode, and the presence check that guards
/// issuing and revoking tokens.
public struct RBACPolicy: Sendable {
    public let mode: RBACMode
    public let registry: AgentRegistry
    public let presenceGate: any BiometricGate

    public init(mode: RBACMode, registry: AgentRegistry, presenceGate: any BiometricGate) {
        self.mode = mode
        self.registry = registry
        self.presenceGate = presenceGate
    }
}
