import Foundation
import ShiSecretsDrivers
import ShiSecretsKit

public actor BrokerWireDispatcher {

    private let daemon: BrokerDaemon
    private let bridge: MCPBridge
    /// CRIT-2: the UID that owns this broker instance. Mutations (set/list/delete)
    /// are only permitted when peerUid == ownerUid.
    private let ownerUid: UInt32
    /// Agent identities, scoped tokens and the presence gate. Nil keeps the
    /// legacy owner-uid-only behaviour (tests, dev mode).
    private let rbac: RBACPolicy?
    private let githubTokens: any GitHubTokenIssuing

    public init(
        daemon: BrokerDaemon,
        bridge: MCPBridge,
        ownerUid: UInt32 = UInt32(getuid()),
        rbac: RBACPolicy? = nil,
        githubTokens: any GitHubTokenIssuing = GitHubAppTokenIssuer()
    ) {
        self.daemon = daemon
        self.bridge = bridge
        self.ownerUid = ownerUid
        self.rbac = rbac
        self.githubTokens = githubTokens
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

        case GitHubReadRequest.wireMethod:
            return await dispatchGitHubRead(request, peerUid: peerUid)

        case "secret.get":
            return await dispatchSecretGet(request, peerUid: peerUid, agent: agent)

        case "secret.set":
            return await dispatchSecretSet(request, peerUid: peerUid)

        case "secret.list":
            return await dispatchSecretList(request, peerUid: peerUid)

        case "secret.delete":
            return await dispatchSecretDelete(request, peerUid: peerUid)

        case "secret.rotate":
            return await dispatchSecretRotate(request, peerUid: peerUid)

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

    /// What a name-only `get` answers once the broker has allowed it: the chosen field's text, or a
    /// reason that says whether the item is missing or only the field is, by name and never by value.
    private func nameOnlyAnswer(_ id: String?, name: String, field: String?) async -> WireResponse {
        let fetched = await daemon.bwClient.fields(named: name)
        guard case let .success(fields) = fetched else {
            return WireResponse(id: id, error: WireError(
                code: WireErrorCode.internalError,
                message: "the vault could not be read for '\(name)': \(fetched.failureDescription)"
            ))
        }
        switch VaultFieldSelection.select(from: fields, field: field) {
        case let .value(text):
            return WireResponse(id: id, result: .string(text))
        case .notFound:
            return WireResponse(id: id, error: WireError(
                code: WireErrorCode.secretNotFound, message: "no secret named '\(name)' in the vault"
            ))
        case let .unavailable(reason):
            return WireResponse(id: id, error: WireError(
                code: WireErrorCode.secretFieldUnavailable, message: reason.message(for: name)
            ))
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
        var asksForValue = false
        var requestedField: String?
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
                struct NameOnlyParams: Decodable { let name: String; let field: String? }
                let nameParams = try decodeParams(NameOnlyParams.self, from: request.params)
                asksForValue = true
                requestedField = nameParams.field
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

        if asksForValue {
            switch response {
            case .deny:
                break
            default:
                return await nameOnlyAnswer(request.id, name: params.name ?? params.scope, field: requestedField)
            }
        }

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

    // MARK: - credential.github-read

    /// Issues a read-only GitHub token to the owner uid, within the caller's scopes.
    ///
    /// One audit row per repository asked for, and none holds the token. A token
    /// that cannot be audited is not handed out.
    private func dispatchGitHubRead(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        let wanted: GitHubReadRequest
        do {
            wanted = try Self.gitHubReadRequest(in: request.params)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams, message: error.description
            ))
        }
        var caller = Self.usernameFromPeerUid(peerUid)
        if let rbac {
            for scope in wanted.scopeNames {
                let decision = await rbac.registry.authorize(
                    token: Self.agentToken(in: request.params),
                    verb: request.method, secretName: scope, mode: rbac.mode
                )
                switch decision {
                case .allow(let agent):
                    if let agent { caller = "agent:\(agent)" }
                case .deny(let reason, let detail):
                    await auditGitHubRead(wanted, peerUid: peerUid, note: "\(caller) refused", denied: reason)
                    return WireResponse(id: request.id, error: WireError(
                        code: WireErrorCode.denied, message: "Denied: \(detail)"
                    ))
                }
            }
        }
        let issued: GitHubReadToken
        do {
            issued = try await GitHubReadCredentialUseCase(vault: daemon.bwClient, issuer: githubTokens).issue(wanted)
        } catch {
            await auditGitHubRead(wanted, peerUid: peerUid, note: "\(caller) failed", denied: .internalError)
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: error.description
            ))
        }
        guard await auditGitHubRead(wanted, peerUid: peerUid, note: "\(caller) until \(issued.expiresAt)", denied: nil) else {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: "the token was not handed out: it could not be audited"
            ))
        }
        return WireResponse(id: request.id, result: .object([
            "token": .string(issued.token), "expires_at": .string(issued.expiresAt),
        ]))
    }

    @discardableResult
    private func auditGitHubRead(
        _ wanted: GitHubReadRequest, peerUid: UInt32, note: String, denied: AuditRow.DenyReason?
    ) async -> Bool {
        do {
            for scope in wanted.scopeNames {
                try await daemon.audit.append(.init(
                    ts: Date(),
                    tokenJti: note,
                    callerUid: Int32(bitPattern: peerUid),
                    callerTransport: .unix,
                    secretName: String(scope.prefix(AuditWriter.maxSecretNameLength)),
                    op: .read,
                    allow: denied == nil ? .allow : .deny,
                    reason: denied,
                    llmTouched: false
                ))
            }
            return true
        } catch {
            BrokerWarning.emit("a GitHub token request was not written to the audit log: \(error)")
            return false
        }
    }

    private static func gitHubReadRequest(in params: JSONValue?) throws(GitHubReadRequestError) -> GitHubReadRequest {
        guard case let .object(object)? = params, case let .string(org)? = object["org"] else {
            throw .unknownOrg("")
        }
        var repositories: [String] = []
        if case let .array(values)? = object["repositories"] {
            for value in values {
                guard case let .string(name) = value else { throw .invalidRepository("(not a string)") }
                repositories.append(name)
            }
        }
        var all = false
        if case let .bool(flag)? = object["all_repositories"] { all = flag }
        return try GitHubReadRequest(org: org, repositories: repositories, allRepositories: all)
    }

    // MARK: - RBAC helpers

    /// The bearer token a request carried in `params.agent_token`, if any.
    static func agentToken(in params: JSONValue?) -> String? {
        (try? params?.decoded(as: BrokerWire.AgentTokenField.self))?.agentToken
    }

    /// The secret a request names: `params.name`, else `params.scope`.
    static func secretName(in params: JSONValue?) -> String? {
        if let named = try? params?.decoded(as: BrokerWire.NameParams.self) { return named.name }
        return (try? params?.decoded(as: BrokerWire.ScopeField.self))?.scope
    }

    // MARK: - agent.add / agent.list / agent.revoke

    /// Issues an agent identity and returns its token once.
    ///
    /// Owner uid AND a presence check: a process of the operator's uid cannot mint
    /// itself a token, because the gate (Touch ID) needs the person at the Mac.
    private func dispatchAgentAdd(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        guard let rbac else { return WireResponse.methodNotFound(id: request.id, method: request.method) }
        let params: BrokerWire.AgentAddParams
        do {
            params = try decodeParams(BrokerWire.AgentAddParams.self, from: request.params)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams, message: "agent.add needs name, scopes, ttl_seconds: \(error)"
            ))
        }
        let name = params.name
        let ttl = TimeInterval(params.ttlSeconds ?? 3600)
        let role = params.role.flatMap(AgentRole.init(rawValue:)) ?? .agent
        do {
            try await rbac.presenceGate.authenticate(reason: "Create shikki \(role.rawValue) '\(name)'")
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied, message: "Denied: presence check failed (\(error))"
            ))
        }
        do {
            let issued = try await rbac.registry.add(name: name, role: role, scopes: params.scopes, ttl: ttl)
            return try reply(request, BrokerWire.IssuedAgent(
                name: issued.identity.name,
                role: issued.identity.role.rawValue,
                scopes: issued.identity.scopes,
                expiresAt: issued.identity.expiresAt,
                token: issued.token
            ))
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
        let agents = await rbac.registry.list().map { identity in
            BrokerWire.Agent(
                name: identity.name,
                role: identity.role.rawValue,
                scopes: identity.scopes,
                expiresAt: identity.expiresAt,
                active: identity.revokedAt == nil && identity.expiresAt > now
            )
        }
        do {
            return try reply(request, BrokerWire.AgentList(mode: rbac.mode.rawValue, agents: agents))
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: "agent.list failed: \(error)"
            ))
        }
    }

    private func dispatchAgentRevoke(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        guard let rbac else { return WireResponse.methodNotFound(id: request.id, method: request.method) }
        let name: String
        do {
            name = try decodeParams(BrokerWire.NameParams.self, from: request.params).name
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams, message: "agent.revoke needs name: \(error)"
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
            return try reply(request, BrokerWire.Revocation(revoked: revoked))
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
        let rows = await daemon.audit.all().suffix(100).map { row in
            BrokerWire.AuditEntry(
                ts: row.ts,
                secretName: row.secretName,
                allow: row.allow.rawValue,
                tokenJti: row.tokenJti,
                reason: row.reason?.rawValue
            )
        }
        do {
            return try reply(request, BrokerWire.AuditEntries(rows: rows))
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: "audit.recent failed: \(error)"
            ))
        }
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

        let params: BrokerWire.SetSecretParams
        do {
            params = try decodeParams(BrokerWire.SetSecretParams.self, from: request.params)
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
            return acknowledge(request)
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

        // params is optional for list — default to no filter.
        let filter: String?
        if let p = request.params {
            filter = (try? decodeParams(BrokerWire.ListParams.self, from: p))?.filter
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
            let refs = filtered.map { name in
                VaultEntryRef(
                    name: name,
                    scope: "default",
                    tier: .warm,
                    usageState: .warm,
                    lastRotated: Date(timeIntervalSince1970: 0),
                    rotationDue: sevenDaysFromNow
                )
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
            return try reply(request, refs)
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

        let params: BrokerWire.NameParams
        do {
            params = try decodeParams(BrokerWire.NameParams.self, from: request.params)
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
            return acknowledge(request)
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

    // MARK: - secret.rotate

    /// Dispatches `secret.rotate` to the `RotationEngine`.
    ///
    /// Protocol:
    ///   1. Peer-UID gate (mutation requires owner).
    ///   2. Params decode: `{ name: String }`.
    ///   3. ScopePolicy blast-radius check.
    ///   4. Entry lookup in the engine's in-memory registry.
    ///   5. Vendor resolution + driver lookup.
    ///   6. Driver call with `.manual(op: "secret.rotate")` trigger.
    ///   7. `RotationOutcome` mapped exhaustively — no `default:` arm.
    ///   8. Audit row on success; `handleFailure` + error on driver failure.
    ///
    /// Wire response on success: JSON-encoded `RotationResult`.
    ///   - `secretName`    : name of the rotated entry.
    ///   - `oldJtiSuffix`  : last 4 hex chars of the rotation-event UUID
    ///                       (display-only; the engine has no per-entry JTI).
    ///   - `invalidAt`     : ISO 8601 timestamp when the old credential was
    ///                       replaced (`lastRotated` of the post-rotation entry).
    private func dispatchSecretRotate(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        // CRIT-2: gate on owner identity before any mutation.
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }

        struct RotateParams: Decodable {
            let name: String
        }
        let params: RotateParams
        do {
            params = try decodeParams(RotateParams.self, from: request.params)
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "Invalid params for secret.rotate: \(error)"
            ))
        }

        // v0.4.2 @ronin FINDING-1 fix: enforce ScopePolicy on rotate path.
        if let policy = daemon.systemScopePolicy, !policy.canRead(path: params.name) {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "secret.rotate denied — path outside this system's blast-radius scope"
            ))
        }

        // Vault must be unlocked before any rotation can proceed.
        let vaultUnlocked = await daemon.bwClient.isVaultUnlocked
        guard vaultUnlocked else {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "secret.rotate: vault is locked — run vault.unlock first"
            ))
        }

        // Look up the vault entry via the live BWClient rather than the
        // in-memory engine registry, so the production path works without
        // requiring a separate seed step (engine.seed is test-only).
        let fetched = await daemon.bwClient.fields(named: params.name)
        guard case let .success(vaultFields) = fetched else {
            let failure = fetched.failureDescription
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "secret.rotate: vault.get('\(params.name)') threw \(failure)"
            ))
        }
        guard !vaultFields.isEmpty else {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.invalidParams,
                message: "secret.rotate: no secret named '\(params.name)' in vault"
            ))
        }
        // Build VaultEntryRef from vault fields. The "scope" field identifies
        // the vendor (e.g. "brevo/BREVO_API_KEY"); fall back to the secret name
        // when the entry has no explicit scope stored.
        let scope = vaultFields["scope"] ?? params.name
        let entry = VaultEntryRef(
            name: params.name,
            scope: scope,
            tier: .warm,
            usageState: .warm,
            lastRotated: Date(timeIntervalSince1970: 0),
            rotationDue: Date()
        )

        // Resolve vendor from scope (e.g. "ovh/OVH_APP_KEY" → "ovh").
        let vendorName = RotationEngine.vendor(from: entry.scope)

        // A secret with no driver for its vendor is a clear refusal — not a fake success.
        guard let driver = await daemon.drivers.resolve(vendor: vendorName) else {
            // Surface an actionable hint when the entry has no `scope` field — the most
            // common operator mistake. The fallback `scope = params.name` produces a
            // vendor name that matches no registered driver.
            let noScopeHint: String
            if vaultFields["scope"] == nil {
                noScopeHint = " The vault entry '\(params.name)' has no 'scope' field. " +
                              "Add a 'scope' field with the vendor prefix, " +
                              "e.g. \"brevo/\(params.name)\" or \"github/\(params.name)\", then retry."
            } else {
                noScopeHint = " This secret cannot be rotated automatically."
            }
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.denied,
                message: "secret.rotate: no driver registered for vendor '\(vendorName)' " +
                         "(scope '\(entry.scope)').\(noScopeHint)"
            ))
        }

        // Drive the rotation with a manual trigger.
        let outcome = await driver.rotate(entry: entry, trigger: .manual(op: "secret.rotate"))
        let rotationId = UUID().uuidString

        // Exhaustive outcome mapping — no default arm so a new case is a compile error.
        switch outcome {
        case .rotated:
            do {
                let rotated = try await daemon.engine.applyRotation(entry: entry)
                // oldJtiSuffix: last 4 hex chars of the rotation-event UUID (display only).
                // The engine has no per-entry JTI; this gives the CLI a unique display token.
                let suffix = String(rotationId.replacingOccurrences(of: "-", with: "").prefix(4))
                let invalidAtFormatter = ISO8601DateFormatter()
                invalidAtFormatter.formatOptions = [.withInternetDateTime]

                // Attempt explicit invalidation of the previous credential.
                // A failure here is not a rotation failure — the new credential is already
                // live and written to the vault. Surface a warning so the operator can
                // manually clean up the stale credential via the vendor console.
                var invalidationWarning: String? = nil
                do {
                    try await driver.invalidate(previous: entry)
                } catch {
                    invalidationWarning = "rotated at vendor but old credential NOT invalidated — " +
                                          "old credential may still be live. Revoke it manually via " +
                                          "the vendor console. Invalidation error: \(error)"
                    _ = try? await daemon.audit.append(.init(
                        ts: Date(),
                        tokenJti: "wire-invalidate-\(rotationId.prefix(8))",
                        callerUid: Int32(bitPattern: peerUid),
                        callerTransport: .unix,
                        secretName: String(params.name.prefix(AuditWriter.maxSecretNameLength)),
                        op: .rotate,
                        allow: .deny,
                        reason: .rotationFailed,
                        llmTouched: false
                    ))
                }

                // RotationResult lives in ShiSecretsClient (not imported here by design).
                // Build the wire payload as a JSONValue object that ProductionBrokerClient
                // will decode with decodeResult(_:as:RotationResult.self) on its side.
                // Field names must match RotationResult's CodingKeys exactly.
                var resultObj: [String: JSONValue] = [
                    "secretName":   .string(rotated.name),
                    "oldJtiSuffix": .string(suffix),
                    "invalidAt":    .string(invalidAtFormatter.string(from: rotated.lastRotated)),
                ]
                if let warning = invalidationWarning {
                    resultObj["invalidationWarning"] = .string(warning)
                }
                let resultJSON: JSONValue = .object(resultObj)

                // CRIT-2: audit every mutation.
                _ = try? await daemon.audit.append(.init(
                    ts: Date(),
                    tokenJti: "wire-rotate-\(rotationId.prefix(8))",
                    callerUid: Int32(bitPattern: peerUid),
                    callerTransport: .unix,
                    secretName: String(params.name.prefix(AuditWriter.maxSecretNameLength)),
                    op: .rotate,
                    allow: .allow,
                    reason: nil,
                    llmTouched: false
                ))
                return WireResponse(id: request.id, result: resultJSON)
            } catch {
                return WireResponse(id: request.id, error: WireError(
                    code: WireErrorCode.internalError,
                    message: "secret.rotate: applyRotation failed: \(error)"
                ))
            }

        case .failed(let reason):
            _ = try? await daemon.engine.handleFailure(entry: entry, reason: reason)
            _ = try? await daemon.audit.append(.init(
                ts: Date(),
                tokenJti: "wire-rotate-\(rotationId.prefix(8))",
                callerUid: Int32(bitPattern: peerUid),
                callerTransport: .unix,
                secretName: String(params.name.prefix(AuditWriter.maxSecretNameLength)),
                op: .rotate,
                allow: .deny,
                reason: .rotationFailed,
                llmTouched: false
            ))
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError,
                message: "secret.rotate: driver '\(vendorName)' reported failure: \(reason)"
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

        let params: BrokerWire.UnlockParams
        do {
            params = try decodeParams(BrokerWire.UnlockParams.self, from: request.params)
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
            return acknowledge(request)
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
            return acknowledge(request)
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
        return acknowledge(request)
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
        return acknowledge(request)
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
        let heartbeat = await daemon.kernel.rotationHeartbeat()
        do {
            return try reply(request, BrokerWire.Status(
                locked: !unlocked,
                reason: reason,
                backend: backend,
                rotation: BrokerWire.Rotation(heartbeat)
            ))
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: "vault.status failed: \(error)"
            ))
        }
    }

    /// Re-encrypt legacy plaintext vault ciphers, safely.
    ///
    /// `params.mode` is `"dry-run"` (the default: counts only, no write, no backup)
    /// or `"apply"`: encrypted backup, backup verified and restore-tested on a copy,
    /// rewrite, verify, automatic rollback on any failure. The reply carries counts
    /// and opaque ids only, never an item name or a value.
    private func dispatchVaultReencrypt(_ request: WireRequest, peerUid: UInt32) async -> WireResponse {
        if let denied = await requireOwner(request, peerUid: peerUid) { return denied }
        let requested = (try? request.params?.decoded(as: BrokerWire.ReencryptParams.self))?.mode
        let apply = requested == BrokerWire.ReencryptParams.Mode.apply.rawValue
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

    private func reply(_ request: WireRequest, _ payload: some Encodable) throws -> WireResponse {
        WireResponse(id: request.id, result: try JSONValue(encoding: payload))
    }

    private func acknowledge(_ request: WireRequest) -> WireResponse {
        do {
            return try reply(request, BrokerWire.Acknowledgement())
        } catch {
            return WireResponse(id: request.id, error: WireError(
                code: WireErrorCode.internalError, message: "the reply could not be encoded: \(error)"
            ))
        }
    }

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

private extension Result {
    /// The failure's text, or an empty string for a success.
    var failureDescription: String {
        if case let .failure(error) = self { return "\(error)" }
        return ""
    }
}
