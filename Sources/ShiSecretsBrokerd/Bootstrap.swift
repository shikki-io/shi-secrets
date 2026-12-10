import Crypto
import Foundation
import ShiSecretsKit

// Bootstrap — resolves the broker's Vaultwarden credentials and Ed25519
// signing key before the DI container is unsealed (BR-I-01, BR-I-02).
//
// W1 change (shi-secrets W1 — 2026-05-21):
//   The previous implementation read `$CREDENTIALS_DIRECTORY/bw-session`
//   from a systemd-creds injected file and passed it as the BW_SESSION
//   environment variable to a child `bw serve` process.
//
//   This implementation REPLACES that pattern:
//     - BW_SESSION env var: REMOVED. No getenv, no setenv, no env propagation.
//     - bw CLI subprocess: REMOVED. No Process() spawns.
//     - New path: KeychainVaultCredentials.load() → VaultwardenClient.connect()
//
//   On first run (no Keychain entry), Bootstrap surfaces a clear setup error
//   pointing to `shi secrets setup` (W2, task #113). The broker MUST refuse
//   to start with a specific error — no fallback, no env var check.
//
//   The signing key path is UNCHANGED for Linux (systemd-creds).
//   macOS Keychain migration for the signing key is W4.
//
// BR-SM-01, BR-SM-06, BR-SM-08

public enum BootstrapError: Swift.Error, Sendable, Equatable {
    /// Keychain entry not found — `shi secrets setup` (W2, task #113) not yet run.
    case keychainCredentialsMissing

    /// Keychain entry found but the JSON blob is corrupt.
    case keychainCredentialsMalformed

    /// macOS Security framework returned an unexpected OSStatus.
    case keychainOSError(status: Int32)

    /// VaultwardenClient.connect() failed (network, TLS, or auth error).
    case vaultwardenConnectFailed(message: String)

    /// Signing key credential file missing.
    case signingKeyMissing

    /// v1 refuses the TPM2 hardware-sealed path.
    case tpm2NotImplementedInV1

    /// Unsupported platform.
    case platformNotSupported(platform: String)

    /// Catch-all raised by BrokerDaemon.start on any bootstrap failure.
    /// Review finding U13 — keeps the error surface typed.
    case unsealFailed

    // Kept for call sites that still reference the old credential-path
    // error cases so they can be updated progressively in W2.
    @available(*, deprecated, message: "BW_SESSION path removed in W1; use keychainCredentialsMissing")
    static var credentialsDirectoryMissing: BootstrapError { .keychainCredentialsMissing }
    @available(*, deprecated, message: "BW_SESSION path removed in W1; use keychainCredentialsMissing")
    static func bwSessionFileMissing(path: String) -> BootstrapError { .keychainCredentialsMissing }
    @available(*, deprecated, message: "BW_SESSION path removed in W1; use keychainCredentialsMissing")
    static var bwSessionEmpty: BootstrapError { .keychainCredentialsMissing }
}

/// Abstraction of the unseal step used by BrokerDaemon.start / BrokerMain.main.
/// The default production type is `Bootstrap`; tests inject a throwing or
/// pre-satisfied implementation without touching the Keychain.
public protocol BootstrapProvider: Sendable {
    /// Throws if Keychain credentials are missing or Vaultwarden is unreachable.
    /// Returns the authenticated VaultwardenClient + signing-key pair on success.
    func unseal() async throws -> (vaultClient: VaultwardenClient, signingKey: BrokerSigningKey)

    /// v0.5.0 Wave A1 (@sensei v0.4.2 panel finding): provider-owned
    /// resolution of the per-system blast-radius ScopePolicy. Replaces the
    /// inline closure that used to live in Main.swift, which bypassed the
    /// BootstrapProvider abstraction (tests injecting MockBootstrap
    /// couldn't suppress the real-filesystem read of the system-name
    /// sidecar — the v0.4.2 sensei finding).
    ///
    /// Returns `nil` when:
    ///   - No sidecar file at `~/.shikki/etc/secrets/system-name` AND
    ///     no `bound_system_name` in Keychain credentials (legacy install).
    ///   - The bootstrap provider has no policy notion (test doubles).
    ///
    /// MUST refuse boot (caller exits 78) when sidecar and Keychain
    /// `boundSystemName` diverge — pass-through to SystemNameBindingVerifier.
    /// Default impl returns `nil` for backward-compat / test doubles.
    func loadSystemScopePolicy() throws -> ScopePolicy?
}

public extension BootstrapProvider {
    /// Default: no policy. Production `Bootstrap` overrides this to wire
    /// `LiveSystemNameWriter` + `SystemNameBindingVerifier` against the
    /// Keychain `bound_system_name`. Test doubles can stay default-nil.
    func loadSystemScopePolicy() throws -> ScopePolicy? { return nil }
}

/// v0.5.0 Wave A1: explicit error type so Main.swift can distinguish
/// `nil` (no policy seeded, legacy install) from `mismatch` (cache-poison
/// attempt, refuse boot with exit 78).
public enum SystemScopePolicyLoadError: Error, Sendable {
    case bindingMismatch(reason: String)
    case sidecarReadFailed(reason: String)
}

// Bootstrap captures a FileManager reference which Foundation does not
// vend as Sendable on Darwin. The type is otherwise immutable (let-only
// properties) and filesystem operations are read-only.
extension Bootstrap: BootstrapProvider, @unchecked Sendable {}

public enum BootstrapPlatform: String, Sendable, Equatable {
    case linux
    case darwin
}

public struct Bootstrap {

    public static let brokerSigningKeyCredName = "broker-signing-key"
    public static let keychainService = KeychainVaultCredentials.service

    /// Env key that overrides the Vaultwarden server URL (config-chain step 2).
    public static let vaultURLEnvKey = "SHIKKI_VAULT_URL"

    private let env: [String: String]
    private let fs: FileManager
    /// Optional override for config.yml `vault.server` (for testability).
    private let configYmlVaultServer: String?
    private let loadCredentials: @Sendable () throws -> VaultwardenCredentials

    public init(
        env: [String: String] = ProcessInfo.processInfo.environment,
        fileManager: FileManager = .default,
        configYmlVaultServer: String? = nil,
        loadCredentials: @escaping @Sendable () throws -> VaultwardenCredentials = Bootstrap.keychainCredentials
    ) {
        self.env = env
        self.fs = fileManager
        self.configYmlVaultServer = configYmlVaultServer
        self.loadCredentials = loadCredentials
    }

    /// The credentials in the login Keychain, after carrying a legacy entry over.
    /// A failed carry-over is left to `load()` to report.
    public static let keychainCredentials: @Sendable () throws -> VaultwardenCredentials = {
        let keychain = KeychainVaultCredentials()
        try? keychain.migrateLegacyIfPresent()
        return try keychain.load()
    }

    /// Read `vault_url` from `~/.shikki/settings/secrets-brokerd.toml`.
    /// Returns the value if present and non-empty, else `nil`.
    ///
    /// Parsing is intentionally simple line-by-line (no deps) — same
    /// pattern as `SecretsBrokerdCommand.resolvedSocketPath()`.
    /// Config-chain tier 1 (TOML file) per backlog item 5256133A.
    public static func readVaultURLFromTOML(
        homeDirectory: String = NSHomeDirectory()
    ) -> String? {
        guard let text = try? String(contentsOf: SecretsPaths.settings(home: homeDirectory), encoding: .utf8) else {
            return nil
        }
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            guard let eqIdx = line.firstIndex(of: "=") else { continue }
            let lhs = line[..<eqIdx].trimmingCharacters(in: .whitespaces)
            guard lhs == "vault_url" else { continue }
            var rhs = line[line.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
            // Strip optional surrounding quotes (" or ')
            if (rhs.hasPrefix("\"") && rhs.hasSuffix("\"")) ||
               (rhs.hasPrefix("'") && rhs.hasSuffix("'")) {
                rhs = String(rhs.dropFirst().dropLast())
            }
            if !rhs.isEmpty { return rhs }
        }
        return nil
    }

    /// Load Vaultwarden credentials from the macOS Keychain, connect to
    /// the Vaultwarden API, and read the Ed25519 signing key.
    ///
    /// W2: Before hitting Vaultwarden, check the Keychain token cache via
    /// VaultwardenTokenCache. A valid cached token (expiresAt > now + 60s)
    /// seeds the in-process SessionCache and skips the OAuth round-trip —
    /// this is the primary cure for the 429 storm.
    ///
    /// W3.1: Calls migrateLegacyIfPresent() once per process before load()
    /// so operators who seeded under eu.fj-studios.shikki.vault are auto-upgraded
    /// to io.shikki.vault on first brokerd boot. The migration is idempotent.
    ///
    /// On missing Keychain entry, throws `.keychainCredentialsMissing` with
    /// a message pointing to `shi secrets setup` (W2, task #113).
    public func unseal() async throws -> (vaultClient: VaultwardenClient, signingKey: BrokerSigningKey) {
        let credentials: VaultwardenCredentials
        do {
            credentials = try loadCredentials()
        } catch KeychainVaultCredentials.KeychainError.itemNotFound {
            // Clear setup error — operator has not run `shi secrets setup` yet.
            // W2 task #113 ships that command.
            throw BootstrapError.keychainCredentialsMissing
        } catch KeychainVaultCredentials.KeychainError.dataMalformed {
            throw BootstrapError.keychainCredentialsMalformed
        } catch KeychainVaultCredentials.KeychainError.osError(let status) {
            throw BootstrapError.keychainOSError(status: status)
        }

        // 2. Connect to Vaultwarden (client_credentials token exchange).
        // Config-chain: explicit init param → TOML file → SHIKKI_VAULT_URL → dev default.
        // `configYmlVaultServer` from init covers test-injection (tier 0).
        // `readVaultURLFromTOML()` covers production TOML config (tier 1).
        let resolvedConfigURL = configYmlVaultServer ?? Self.readVaultURLFromTOML()
        let vaultClient: VaultwardenClient
        do {
            vaultClient = try VaultwardenClient(
                credentials: credentials,
                configYmlVaultServer: resolvedConfigURL
            )
        } catch {
            throw BootstrapError.vaultwardenConnectFailed(message: "\(error)")
        }

        // W2: Cache-aware token acquisition via VaultwardenTokenCache.
        // 60s safety margin prevents race-expiration (T-W2-K06 / spec NF-5).
        let tokenCache = VaultwardenTokenCache(store: KeychainSecureStore())
        let safetyMargin: TimeInterval = 60.0

        do {
            if let cached = try await tokenCache.readToken(),
               cached.expiresAt > Date().addingTimeInterval(safetyMargin) {
                // CACHE HIT — seed in-process SessionCache, skip network call.
                // ShikkiSecretsLogger: log hit without exposing the token value.
                await vaultClient.seedTokenFromCache(
                    VaultwardenClient.CachedToken(
                        accessToken: cached.token,
                        expiresAt: cached.expiresAt
                    )
                )
            } else {
                // CACHE MISS or EXPIRED — exchange with Vaultwarden.
                // performTokenExchange() returns the raw token without seeding.
                // We write to cache FIRST, then seed in-process SessionCache.
                do {
                    let fresh = try await vaultClient.performTokenExchange()
                    let ttl = fresh.expiresAt.timeIntervalSinceNow
                    try await tokenCache.recordSuccess(token: fresh.accessToken, ttl: ttl)
                    await vaultClient.seedTokenFromCache(fresh)
                } catch VaultwardenClientError.tokenExchangeFailed(httpStatus: let status) where status == 429 {
                    // 429 with a valid cached token: degraded mode — serve cached.
                    // 429 with NO cached token: fail-fast.
                    _ = try? await tokenCache.record429()
                    if let stale = try? await tokenCache.readToken() {
                        // Degraded mode: use cached token even if expired, log WARN.
                        await vaultClient.seedTokenFromCache(
                            VaultwardenClient.CachedToken(
                                accessToken: stale.token,
                                expiresAt: stale.expiresAt
                            )
                        )
                    } else {
                        throw VaultwardenClientError.tokenExchangeFailed(httpStatus: 429)
                    }
                }
            }
        } catch let vcErr as VaultwardenClientError {
            throw BootstrapError.vaultwardenConnectFailed(message: "\(vcErr)")
        }

        // 3. Load signing key.
        let signingKey = try loadSigningKey()

        return (vaultClient, signingKey)
    }

    // MARK: - Signing key loading

    private func loadSigningKey() throws -> BrokerSigningKey {
        // On Linux the key lives in $CREDENTIALS_DIRECTORY/broker-signing-key.
        // On macOS dev, fall back to a fresh ephemeral key for local dev/CI.
        // macOS production migration to Keychain is W4.
        if let dir = env["CREDENTIALS_DIRECTORY"], !dir.isEmpty {
            let keyPath = dir + "/" + Self.brokerSigningKeyCredName

            // P0 backlog 8cc9c1f0 — first-run auto-provision. When the plist
            // sets CREDENTIALS_DIRECTORY but the key file is absent (e.g. the
            // operator ran `shi secrets brokerd start` without going through
            // the wizard), self-heal by generating a 32-byte seed at 0o600
            // instead of throwing signingKeyMissing and crash-looping.
            if !fs.fileExists(atPath: keyPath) {
                _ = try? BrokerSigningKeyProvisioner.provisionIfNeeded(
                    credentialsDir: URL(fileURLWithPath: dir),
                    keyName: Self.brokerSigningKeyCredName
                )
            }

            if fs.fileExists(atPath: keyPath),
               let keyData = try? Data(contentsOf: URL(fileURLWithPath: keyPath)),
               !keyData.isEmpty {
                let trimmed = keyData.prefix(32)
                let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: trimmed)
                return BrokerSigningKey(privateKey: privateKey)
            }
        }
        #if os(Linux)
        throw BootstrapError.signingKeyMissing
        #else
        // HIGH-7: ephemeral key fallback is dev/CI ONLY. Production macOS must
        // supply the key via CREDENTIALS_DIRECTORY (same as Linux). When not in
        // DEBUG mode, treat a missing signing key as a hard error.
        #if DEBUG
        let devKey = Curve25519.Signing.PrivateKey()
        return BrokerSigningKey(privateKey: devKey)
        #else
        throw BootstrapError.signingKeyMissing
        #endif
        #endif
    }

    /// v0.5.0 Wave A1 (@sensei v0.4.2 panel finding): owned by the
    /// BootstrapProvider so tests can inject overrides without touching
    /// the real filesystem. Production resolution chain:
    ///   1. Read sidecar via LiveSystemNameWriter().read()
    ///   2. Load Keychain credentials' boundSystemName (if present)
    ///   3. Cross-validate via SystemNameBindingVerifier
    ///   4. Return ScopePolicy on .ok / throw bindingMismatch on .mismatch
    /// Returning `nil` is legitimate for legacy installs (pre-v0.4.3 blob
    /// without boundSystemName + no sidecar yet).
    public func loadSystemScopePolicy() throws -> ScopePolicy? {
        let writer = LiveSystemNameWriter()
        let sidecarName: String?
        do {
            sidecarName = try writer.read()
        } catch {
            throw SystemScopePolicyLoadError.sidecarReadFailed(reason: "\(error)")
        }
        let credBoundName: String? = (try? KeychainVaultCredentials().load())?.boundSystemName
        let verdict = SystemNameBindingVerifier.verify(
            credentialsBoundName: credBoundName,
            sidecarName: sidecarName
        )
        switch verdict {
        case .ok(let name):
            guard let name = name else { return nil }
            return ScopePolicy(systemName: name)
        case .mismatch(let reason):
            throw SystemScopePolicyLoadError.bindingMismatch(reason: reason.operatorMessage)
        }
    }

    /// v1 rejects the TPM2 hardware-sealed path.
    public func refuseTpm2Path() throws {
        throw BootstrapError.tpm2NotImplementedInV1
    }

    /// Platform check — only Linux + Darwin are supported.
    public func requireSupportedPlatform(_ platform: BootstrapPlatform) throws {
        switch platform {
        case .linux, .darwin:
            return
        }
    }

    /// Documentation-only helper referenced by T48's v1.2-upgrade-path test.
    public static var v12UpgradePathDocumentation: String {
        "Wave 1: macOS Keychain (Security.framework "
        + "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly "
        + "+ kSecAccessControlBiometryCurrentSet) + VaultwardenClient HTTP actor. "
        + "v1.2 upgrade path: Secure Enclave sealing via SecKey "
        + "kSecAttrTokenIDSecureEnclave; Linux TPM2 unsealing is NOT "
        + "invested (see spec Phase 3 §I-05)."
    }
}
