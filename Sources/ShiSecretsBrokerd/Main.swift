// kagami-scope: ShiSecretsBrokerdTests
import CoreKit
import Crypto
import Foundation
import ShiSecretsDrivers
import ShiSecretsKit

// shikki-secrets-brokerd — Wave 5 standalone daemon entrypoint.
//
// Bootstrap → BrokerDaemon.start() → runAcceptLoop until SIGTERM.
//
// macOS LaunchAgent (or direct invocation) enters here. No ShikkiKernel
// supervisor required — the daemon manages its own lifecycle.
//
//
// Signal handling: SIGTERM / SIGINT cancel the watchdog task, which calls
// socket.shutdown() so accept() returns EBADF and runAcceptLoop exits.

// MARK: - URLSessionHTTPTransport (production DriverHTTPTransport)

/// URLSession-backed implementation of `DriverHTTPTransport`. Production
/// wire for `allV1Drivers`; tests inject `RecordingTransport` instead.
struct URLSessionHTTPTransport: DriverHTTPTransport {
    func send(_ request: DriverHTTPRequest) async throws -> DriverHTTPResponse {
        guard let url = URL(string: request.url) else {
            throw DriverHTTPError.transportFailed(message: "invalid URL: \(request.url)")
        }
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body
        for (key, value) in request.headers {
            urlRequest.setValue(value, forHTTPHeaderField: key)
        }
        let (data, response) = try await URLSession.shared.data(for: urlRequest)
        let httpResponse = response as? HTTPURLResponse
        let status = httpResponse?.statusCode ?? 0
        let headers = (httpResponse?.allHeaderFields as? [String: String]) ?? [:]
        return DriverHTTPResponse(status: status, headers: headers, body: data)
    }
}

// MARK: - Shutdown coordinator (actor-isolated)

/// bootstrap.unseal is the first runtime action. A missing or malformed
/// Keychain credential is a permanent config gap, so the daemon does NOT exit:
/// it stays alive, records why in ~/.shikki/run/secrets-brokerd.sealed and retries
/// every few seconds (see SealedWait.swift). That lets the plist use a plain
/// KeepAlive=true without a launchd restart loop. Any other bootstrap error exits
/// non-zero and launchd restarts it.
private actor ShutdownCoordinator {
    private var shutdownContinuation: CheckedContinuation<Void, Never>?
    private var triggered = false

    func waitForShutdown() async {
        if triggered { return }
        await withCheckedContinuation { cont in
            shutdownContinuation = cont
        }
    }

    var isTriggered: Bool { triggered }

    func triggerShutdown() {
        guard !triggered else { return }
        triggered = true
        shutdownContinuation?.resume()
        shutdownContinuation = nil
    }
}

private let shutdownCoordinator = ShutdownCoordinator()

// MARK: - Entry point

@main
struct BrokerMain {

    /// A socket directly under the system temp root, for the dev and dry-run modes.
    private static func temporarySocket(_ name: String) -> String {
        URL(filePath: PathVocabulary.filesystemRoot).appending(components: "tmp", name).path
    }

    /// Installed before bootstrap so a SIGTERM while sealed is honoured and its sender recorded.
    static func main() async throws {
        nonisolated(unsafe) let stderr = FileHandle.standardError
        @Sendable func log(_ msg: String) {
            try? stderr.write(contentsOf: Data((msg + "\n").utf8))
        }

        // ── 0. --dev-mode arg parse (spec RC-3) ───────────────────────────
        let cliArgs = Array(CommandLine.arguments.dropFirst())
        let devArgs = DevModeArgs.parse(cliArgs)

        if cliArgs.contains("--help") || cliArgs.contains("-h") {
            print(RehearseCopy.help)
            exit(EXIT_SUCCESS)
        }

        if cliArgs.contains("--rehearse-copy") {
            exit(await RehearseCopy.run(arguments: cliArgs))
        }

        StopSignal.install {
            Task { await shutdownCoordinator.triggerShutdown() }
        }

        // ── 1. Bootstrap — production OR dev-mode ─────────────────────────
        let bwClient: any BWClient
        let signingKey: BrokerSigningKey
        let prodVaultClient: VaultwardenClient?
        let resolvedSocketPath: String
        var autoUnlocker: VaultAutoUnlocker?

        // Used by BrokerDaemon init below; dev-mode constructs a no-op
        // Bootstrap (won't be exercised after the in-memory bw is wired).
        /// Without the keychain-access-groups entitlement this is a no-op and the key stays in memory.
        let bootstrap = Bootstrap()

        if devArgs.enabled {
            // Dev-mode path — no vaultwarden contact, in-memory seeded vault.
            // Socket path comes from --socket arg or SHIKKI_BROKER_SOCKET env;
            // production paths are refused.
            let devSocket = devArgs.socketPath
                ?? SecretsEnvKey.value(.brokerSocket)
                ?? Self.temporarySocket("shi-secrets-dev-\(getuid()).sock")
            let devConfig = DevModeConfig(
                socketPath: devSocket,
                seedCredentials: DevModeConfig.defaultSeed
            )
            let devBootstrap = DevModeBootstrap(config: devConfig)
            do {
                let (bw, sk) = try await devBootstrap.unseal()
                bwClient = bw
                signingKey = sk
                prodVaultClient = nil
                resolvedSocketPath = devSocket
                log("shikki-secrets-brokerd: --dev-mode ACTIVE — seeded \(devConfig.seedCredentials.count) dev-* creds, socket=\(devSocket)")
            } catch {
                log("shikki-secrets-brokerd: dev-mode refused — \(error)")
                throw error
            }
        } else if devArgs.dryRun {
            // E2E dry-run: ProductionBWClient → loopback VaultwardenClient.
            // Used exclusively in process-level tests. Token exchange deferred
            // to vault.unlock — this is intentional to prove the v0.8.0
            // session-seeding regression at the process level.
            let drySocket = devArgs.socketPath
                ?? SecretsEnvKey.value(.brokerSocket)
                ?? Self.temporarySocket("shi-secrets-dryrun-\(getuid()).sock")
            let dryBootstrap = DryRunBootstrap()
            do {
                let (bw, sk) = try await dryBootstrap.unseal()
                bwClient = bw
                signingKey = sk
                prodVaultClient = nil
                resolvedSocketPath = drySocket
                log("shikki-secrets-brokerd: --dry-run E2E mode ACTIVE — socket=\(drySocket)")
                if let email = SecretsEnvKey.value(.e2eStoredMasterEmail),
                   let password = SecretsEnvKey.value(.e2eStoredMasterPassword) {
                    let unlocker = VaultAutoUnlocker(
                        store: InMemoryMasterPasswordStore(
                            entry: MasterPasswordEntry(email: email, password: password),
                            gate: AutoApprovingGate()
                        ),
                        bw: bw
                    )
                    autoUnlocker = unlocker
                    log("shikki-secrets-brokerd: \(await unlocker.unlockIfLocked().logLine)")
                }
            } catch {
                log("shikki-secrets-brokerd: dry-run refused — \(error)")
                throw error
            }
        } else {
            // Production path — vaultwarden contact, hardened keychain.
            let bootstrap = Bootstrap()
            let unsealed: (VaultwardenClient, BrokerSigningKey)?
            do {
                unsealed = try await awaitUnseal(
                    retryInterval: 5,
                    stateURL: SealedState.defaultURL(),
                    shouldStop: { await shutdownCoordinator.isTriggered },
                    sleep: { interval in _ = try? await Task.sleep(for: .seconds(interval)) },
                    log: { log($0) },
                    attempt: { try await bootstrap.unseal() }
                )
            } catch {
                log("shikki-secrets-brokerd: bootstrap.unseal failed, refusing to start: \(error)")
                throw BootstrapError.unsealFailed
            }
            guard let (prodVault, unsealedKey) = unsealed else {
                let stopLine = StopSignal.describe(StopSignal.recorded)
                BrokerWarning.ifFails("last exit not recorded") {
                    try LastExit(at: Date(), summary: stopLine).write(to: LastExit.defaultURL())
                }
                log(stopLine)
                log("shikki-secrets-brokerd: stopped while sealed.")
                return
            }
            signingKey = unsealedKey
            let prod = ProductionBWClient()
            await prod.wire(client: prodVault)
            let keychainContainer = DIContainer()
            ShiSecretsModule().register(into: keychainContainer)
            let keychainCustody = AppleKeychainCustody(
                keychain: try keychainContainer.resolve((any KeychainStore).self)
            )
            await prod.wireCustody(keychainCustody)
            await prod.restorePersistedKey()
            #if canImport(Security) && os(macOS)
            let unlocker = VaultAutoUnlocker(
                store: SecItemMasterPasswordStore(),
                bw: prod
            )
            autoUnlocker = unlocker
            #endif
            bwClient = prod
            prodVaultClient = prodVault
            // Resolution order (production):
            //   1. --socket <path> CLI arg (passed by LaunchAgent plist — honors XDG install path)
            //   2. BrokerSocketPath.resolve() — env override + XDG default, shared with
            //      the client library (single source of truth per policy_dry_single_source_of_truth).
            resolvedSocketPath = devArgs.socketPath ?? BrokerSocketPath.resolve()
        }
        _ = prodVaultClient  // suppress unused warning when dev-mode

        // ── 2. Wire collaborators ──────────────────────────────────────────
        let kernel    = ShikkiKernel()
        let audit     = AuditWriter()
        let seams     = SeamsWriter()
        let registry  = TokenRegistry()
        let transport = URLSessionHTTPTransport()
        let drivers   = DriverRegistry(
            drivers: allV1Drivers(transport: transport, bwClient: bwClient)
        )
        let engine    = RotationEngine(
            drivers: drivers, audit: audit, seams: seams, registry: registry
        )

        // ManifestStore: no signed manifest injected in standalone dev mode
        // (BR-H-02/e applies to MCP-manifest preload, not standalone socket
        //  access). manifestSource = nil disables the preload; the store
        //  starts empty and accepts a HUP reload from ops later.
        let verifier      = ManifestVerifier(pinnedPublicKey: signingKey.privateKey.publicKey)
        let manifestStore = ManifestStore(verifier: verifier, seams: seams)

        // ScopeValidator: load allowlist from ~/.shikki/settings/secrets-brokerd.toml
        // [scope].allowlist. On first boot, if the config is absent, a dev-friendly
        // default ["**"] is seeded and a WARN is emitted.
        //
        // secret.list / secret.set bypass handleRequest and work regardless of the
        // allowlist. Only secret.get is gated.
        let brokerdSettings = BrokerdSettings.loadOrDefault()
        do {
            try BrokerdSettings.writeDefaultIfMissing(at: SecretsPaths.settings())
        } catch {
            log("shikki-secrets-brokerd: WARN could not write the default settings file: \(error)")
        }
        if brokerdSettings.isWildcardAllowlist {
            log("shikki-secrets-brokerd: WARN scope allowlist is \"**\" — DEV ONLY. Configure \(SecretsPaths.settings().path) [scope].allowlist for production (e.g. allowlist = [\"shi/**\", \"ci/**\"])")
        }
        // HIGH-6 fix: refuse start with empty allowlist (silent DoS fingerprint).
        // v0.4.2 @kintsugi UX-F fix: the error message now provides the
        // exact TOML stanza an operator should paste, not just a hint.
        if brokerdSettings.scopeAllowlist.isEmpty {
            FileHandle.standardError.write(Data(
                """
                shikki-secrets-brokerd: ERROR scope allowlist is empty — refusing to start.
                Edit ~/.shikki/settings/secrets-brokerd.toml and add:

                    [scope]
                    allowlist = ["shi/**"]

                Then re-run `shi secrets login`.

                """.utf8
            ))
            exit(78)
        }
        let scopeValidator = try ScopeValidator(allowlist: brokerdSettings.scopeAllowlist)

        // v0.5.0 Wave A1 (@sensei v0.4.2 panel finding): delegate to the
        // BootstrapProvider — Main.swift becomes pure wiring. Tests
        // injecting a mock BootstrapProvider can return nil (or a fixed
        // ScopePolicy) without touching the real filesystem.
        //
        // Composes the prior v0.4.3 HIGH-2 (cross-validate via
        // SystemNameBindingVerifier) + tech-expert MED (explicit error
        // path for IO failures + sidecar/Keychain mismatch).
        let systemScopePolicy: ScopePolicy?
        do {
            if devArgs.isIsolatedFromRealKeychain {
                log("shikki-secrets-brokerd: isolated mode — per-system ScopePolicy skipped (real Keychain not consulted)")
                systemScopePolicy = nil
            } else {
                systemScopePolicy = try bootstrap.loadSystemScopePolicy()
            }
            if let policy = systemScopePolicy {
                log("shikki-secrets-brokerd: per-system ScopePolicy active for systemName=\(policy.systemName)")
            }
        } catch SystemScopePolicyLoadError.bindingMismatch(let reason) {
            FileHandle.standardError.write(Data(
                "shikki-secrets-brokerd: ERROR system-name binding verification FAILED: \(reason)\n".utf8
            ))
            exit(78)
        } catch SystemScopePolicyLoadError.sidecarReadFailed(let reason) {
            FileHandle.standardError.write(Data(
                "shikki-secrets-brokerd: ERROR system-name sidecar read failed: \(reason). Blast-radius isolation DISABLED.\n".utf8
            ))
            systemScopePolicy = nil
        } catch {
            FileHandle.standardError.write(Data(
                "shikki-secrets-brokerd: ERROR loadSystemScopePolicy unexpected: \(error). Blast-radius isolation DISABLED.\n".utf8
            ))
            systemScopePolicy = nil
        }

        let bridge = MCPBridge()

        // Socket: dev-mode resolved its own socketPath; production resolves
        // from --socket arg / SHIKKI_BROKER_SOCKET env / legacy default.
        // (bwClient was assigned in dev or prod branch above.)
        let socketPath = resolvedSocketPath
        // HIGH-6: suppress SIGPIPE — writes to closed sockets return EPIPE instead of killing the process.
        signal(SIGPIPE, SIG_IGN)
        // BR-H-04 (spec c4e9a1f7 W3): the caller's CODE identity, on top of
        // its uid. Off unless `[peer] require_team_id` is configured, and the
        // boot line says which it is — an operator must never have to guess
        // whether a security check is armed. See PeerCodeIdentity.swift for
        // why it is not armed by default.
        let peerPolicy = brokerdSettings.peerCodePolicy()
        switch peerPolicy {
        case .off:
            log("shikki-secrets-brokerd: peer code-identity check OFF — any same-user process may connect. Arm it with [peer] require_team_id = \"SH7MZH647S\" in ~/.shikki/settings/secrets-brokerd.toml (a locally built `shi` is ad-hoc signed and WILL be refused once armed).")
        case .observe(let teamID):
            log("shikki-secrets-brokerd: WARN peer code-identity check in OBSERVE mode for team \(teamID) — verdicts are logged, nobody is refused (SHI_SECRETS_PEER_CHECK=observe). Unset it to enforce.")
        case .enforce(let teamID):
            log("shikki-secrets-brokerd: peer code-identity check ENFORCED — callers must be signed by team \(teamID)")
        }
        let socketConfig = UnixSocketConfig(
            socketPath: socketPath,
            expectedMode: 0o600,
            expectedUid: UInt32(getuid()),
            peerCodePolicy: peerPolicy
        )
        let socket = UnixSocketServer(config: socketConfig)

        // Ensure the run directory exists.
        let runDir = URL(fileURLWithPath: socketPath).deletingLastPathComponent().path
        try? FileManager.default.createDirectory(
            atPath: runDir, withIntermediateDirectories: true
        )

        let minter = TokenMinter(
            registry: registry,
            signingKey: signingKey.privateKey,
            toolManifest: []
        )

        // Wave A4: wire RequestGateway before BrokerDaemon so pre-mint
        // scope/session checks are owned by the gateway, not the daemon.
        let gateway = RequestGateway(
            scopeValidator: scopeValidator,
            systemScopePolicy: systemScopePolicy,
            bwClient: bwClient,
            audit: audit
        )

        let daemon = BrokerDaemon(
            kernel: kernel,
            audit: audit,
            seams: seams,
            registry: registry,
            drivers: drivers,
            engine: engine,
            manifestStore: manifestStore,
            gateway: gateway,
            systemScopePolicy: systemScopePolicy,
            bridge: bridge,
            socket: socket,
            bwClient: bwClient,
            minter: minter,
            bootstrap: bootstrap,
            manifestSource: nil,   // standalone: no pre-signed manifest
            devMode: devArgs.enabled || devArgs.dryRun
        )

        let lockSignalSource: any DeviceLockSignalSource
        let manualLockSource: ManualDeviceLockSignalSource?
        if devArgs.dryRun || devArgs.enabled {
            let manual = ManualDeviceLockSignalSource()
            lockSignalSource = manual
            manualLockSource = manual
        } else {
            lockSignalSource = SystemDeviceLockSignalSource()
            manualLockSource = nil
        }
        let lockObserver = DeviceLockObserver(
            source: lockSignalSource, bwClient: bwClient, autoUnlocker: autoUnlocker,
            lockOnScreenLock: brokerdSettings.lockOnScreenLock
        )
        log("shikki-secrets-brokerd: vault lock_on_screen_lock = \(brokerdSettings.lockOnScreenLock) — "
            + (brokerdSettings.lockOnScreenLock
                ? "the vault key is dropped when the screen locks or the Mac sleeps"
                : "the broker keeps serving while the screen is locked; the key is dropped when the broker stops"))
        await daemon.wireDeviceLock(lockObserver, simulationSource: manualLockSource)

        // ── 3. start() — preflight: socket bind + kernel job registration ─
        do {
            try await daemon.start()
        } catch {
            log("shikki-secrets-brokerd: daemon.start() failed — \(error)")
            throw error
        }

        log("shikki-secrets-brokerd ready — socket: \(socketPath)")

        // After start(): an unlock that lands earlier is lost, because the daemon's
        // start resets the vault client's session (measured: the log said unlocked
        // while status said LOCKED, on every restart with no Touch ID to wait for).
        if let autoUnlocker, !devArgs.enabled, !devArgs.dryRun {
            BackgroundAutoUnlock.start(unlocker: autoUnlocker, log: { log($0) })
        }

        var kernelClock: any KernelClock = SystemKernelClock()
        if devArgs.dryRun,
           let raw = SecretsEnvKey.value(.e2eRotationTickSeconds),
           let cap = TimeInterval(raw), cap > 0 {
            try await daemon.registerKernelJobs()
            kernelClock = CappedKernelClock(cap: cap)
        }
        await kernel.start(clock: kernelClock, history: JobHistoryStore(url: JobHistoryStore.defaultURL()))

        // ── 4. Signal handling for graceful shutdown ───────────────────────
        // Signal handlers are nonisolated C functions; they hand off to the
        // actor-isolated coordinator via an unstructured Task so Swift
        // concurrency invariants are respected.

        // Spawn the shutdown watcher. When triggered, interrupt accept() and
        // remove the socket file. Uses the nonisolated requestShutdownAndInterrupt()
        // instead of actor-isolated shutdown() because the daemon may be blocked
        // inside accept(2) when the signal arrives — shutdown() would deadlock
        // waiting for the actor to become free. After the interrupt, accept()
        // returns EBADF and runAcceptLoop exits, releasing the actor, at which
        // point the process terminates.
        let watchTask = Task.detached {
            await shutdownCoordinator.waitForShutdown()
            socket.requestShutdownAndInterrupt()
        }

        // ── 5. Accept loop — runs forever until shutdown ───────────────────
        // CRIT-1: peerUid is now threaded per-connection from peerCredentials(fd:)
        // inside runAcceptLoop. The static uid local var is no longer used here.
        let presenceGate: any BiometricGate
        if devArgs.dryRun || devArgs.enabled {
            presenceGate = AutoApprovingGate()
        } else {
            #if canImport(LocalAuthentication)
            presenceGate = TouchIDGate()
            #else
            presenceGate = DenyingPresenceGate()
            #endif
        }
        let agentsURL = devArgs.dryRun || devArgs.enabled
            ? SecretsEnvKey.value(.e2eAgentsFile).map { URL(filePath: $0) }
            : AgentRegistry.defaultURL()
        if brokerdSettings.rbacMode == .ownerAmbient {
            log("shikki-secrets-brokerd: WARN rbac mode is owner-ambient: any process of this uid reads secrets without a token. Set [rbac] mode = \"enforce\" in \(SecretsPaths.settings().path) once agent tokens are issued.")
        }
        let rbac = RBACPolicy(
            mode: brokerdSettings.rbacMode,
            registry: AgentRegistry(url: agentsURL),
            presenceGate: presenceGate
        )
        let dispatcher = BrokerWireDispatcher(daemon: daemon, bridge: bridge, rbac: rbac)
        await socket.runAcceptLoop { wireRequest, peerUid in
            await dispatcher.dispatch(wireRequest, peerUid: peerUid)
        }

        watchTask.cancel()
        await kernel.stop()
        let stopLine = StopSignal.describe(StopSignal.recorded)
        BrokerWarning.ifFails("last exit not recorded") {
            try LastExit(at: Date(), summary: stopLine).write(to: LastExit.defaultURL())
        }
        log(stopLine)
        log("shikki-secrets-brokerd: accept loop exited — daemon stopped.")
    }
}
