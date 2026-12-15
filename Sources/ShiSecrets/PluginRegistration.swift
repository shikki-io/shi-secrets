// PluginRegistration — ShiSecretsPlugin: PluginCLISurface conformance.
//
// Registers `secrets` verb + 9 sub-verbs with shikki-cli at plugin install time.
// Also registers VaultUriDeprecatedCheck via PluginDoctorRegistrar.
//
// BR-SSEC-06: plugin conforms to PluginCLISurface from shikki-plugin-api v0.1.3+.
// §3.5 of features/shi-secrets-uri-scheme-and-plugin-extraction-2026-05-31.md.

import Foundation
import ShiSecretsClient
import ShiSecretsKit
import ShikkiPluginAPI

/// ShiSecretsPlugin — registers `shi secrets` verb and its 11 sub-verbs with shikki-cli.
public struct ShiSecretsPlugin: PluginCLISurface {

    public static let verb = "secrets"

    public static let subVerbs: [String] = [
        "list",
        "get",
        "issue",
        "set",
        "status",
        "secrets-to-env",
        "to-env",
        "delete",
        "cutover",
        "install",
        "rotate",
        "blast-radius",
        "revoke",
        "audit",
        "brokerd",
        "setup",
        "unlock",
        "login",
        "logout",
        "status",
    ]

    /// Dispatch entry-point called by shikki-cli for `shi secrets <subVerb> [args...]`.
    public static func execute(subVerb: String, args: [String]) async throws -> Int32 {
        let socketPath = SecretsEnvKey.value(.brokerSocket)
            ?? BrokerSocketPath.resolve()

        if let usage = VerbUsage.requested(subVerb: subVerb, args: args) {
            print(usage)
            return 0
        }

        switch subVerb {
        case "list":
            var ns: String? = nil
            var jsonFlag = false
            var i = 0
            while i < args.count {
                switch args[i] {
                case "--namespace":
                    i += 1; if i < args.count { ns = args[i] }
                case "--json":
                    jsonFlag = true
                default: break
                }
                i += 1
            }
            return try await SecretsListCommand(namespace: ns, json: jsonFlag).run(brokerSocket: socketPath)

        case "get":
            guard let uri = args.first(where: { $0 != SecretGetFlag.checkExists.rawValue }) else {
                fputs("Usage: shi secrets get <uri> [--ephemeral] [--value] [--json] [--check-exists]\n", stderr)
                return 1
            }
            let ephemeral = args.contains("--ephemeral")
            let valueFlag = args.contains("--value")
            let jsonFlag = args.contains("--json")
            return try await SecretsGetCommand(uri: uri, ephemeral: ephemeral, value: valueFlag, json: jsonFlag,
                                          checkExists: args.contains(SecretGetFlag.checkExists.rawValue))
                .run(brokerSocket: socketPath)

        case "issue":
            return await SecretsIssueCommand.run(args: args, brokerSocket: socketPath)

        case "set":
            let command: SecretsSetCommand
            do {
                command = try SecretsSetCommand.parse(args: args)
            } catch {
                fputs("ERROR: \(error)\nUsage: shi secrets set <uri>=<value> | <uri> --stdin | <uri> --from-file PATH [--json]\n", stderr)
                return 1
            }
            return try await command.run(brokerSocket: socketPath)

        case "status":
            let jsonFlag = args.contains("--json")
            return try await SecretsStatusCommand(json: jsonFlag).run(brokerSocket: socketPath)

        case "install":
            return HankoInstall.runCommand(arguments: args)

        case "cutover":
            return await HankoCutover.runCommand(apply: args.contains("--apply"), brokerSocket: socketPath)

        case "delete":
            guard let uri = args.first else {
                fputs("Usage: shi secrets delete <uri>\n", stderr)
                return 1
            }
            return try await SecretsDeleteCommand(uri: uri).run(brokerSocket: socketPath)

        case "secrets-to-env", "to-env":
            // Parse: --secret KEY=<uri> [--secret KEY2=<uri2>] -- <cmd...>
            var secrets: [(envKey: String, uri: String)] = []
            var cmd: [String] = []
            var i = 0
            var pastSeparator = false
            while i < args.count {
                if pastSeparator {
                    cmd.append(args[i])
                } else if args[i] == "--" {
                    pastSeparator = true
                } else if args[i] == "--secret", i + 1 < args.count {
                    i += 1
                    let pair = args[i]
                    if let eqIdx = pair.firstIndex(of: "=") {
                        let k = String(pair[pair.startIndex..<eqIdx])
                        let v = String(pair[pair.index(after: eqIdx)...])
                        secrets.append((envKey: k, uri: v))
                    }
                }
                i += 1
            }
            return try await SecretsToEnvCommand(secrets: secrets, command: cmd)
                .run(brokerSocket: socketPath)

        case "rotate":
            guard let uri = args.first else {
                fputs("Usage: shi secrets rotate <uri> [--json]\n", stderr)
                return 1
            }
            let jsonFlag = args.contains("--json")
            return try await SecretsRotateCommand(uri: uri, json: jsonFlag).run(brokerSocket: socketPath)

        case "blast-radius":
            guard let token = args.first else {
                fputs("Usage: shi secrets blast-radius <token> [--json]\n", stderr)
                return 1
            }
            let jsonFlag = args.contains("--json")
            return try await SecretsBlastRadiusCommand(token: token, json: jsonFlag)
                .run(brokerSocket: socketPath)

        case "revoke":
            let allBots = args.contains("--all-bots")
            let dryRun = args.contains("--dry-run")
            let confirm = args.contains("--i-know-what-im-doing")
            let jsonFlag = args.contains("--json")
            return try await SecretsRevokeCommand(
                allBots: allBots, dryRun: dryRun, iKnowWhatImDoing: confirm, json: jsonFlag
            ).run(brokerSocket: socketPath)

        case "audit":
            var since: String? = nil
            var caller: String? = nil
            var namespace: String? = nil
            var jsonFlag = false
            var i = 0
            while i < args.count {
                switch args[i] {
                case "--since": i += 1; if i < args.count { since = args[i] }
                case "--caller": i += 1; if i < args.count { caller = args[i] }
                case "--namespace": i += 1; if i < args.count { namespace = args[i] }
                case "--json": jsonFlag = true
                default: break
                }
                i += 1
            }
            return try await SecretsAuditCommand(since: since, caller: caller, namespace: namespace, json: jsonFlag)
                .run(brokerSocket: socketPath)

        case "brokerd":
            // Bug 3 fix: `shi secrets brokerd start` must NEVER call `swift build`.
            // The pre-built binary ships via `shi pickup shi-secrets` into
            // ~/.shikki/bin/shikki-secrets-brokerd. If it exists, use launchctl
            // to load the plist. If missing, surface a clear reinstall hint.
            guard let action = args.first else {
                fputs("Usage: shi secrets brokerd <start|stop|status>\n", stderr)
                return 1
            }
            return try await SecretsBrokerdCommand(action: action).run()

        case "unlock":
            return await runUnlock(args: args, socketPath: socketPath)
        case "login":
            return await runLogin(args: args)
        case "logout":
            return runLogout(args: args)
        case "status":
            return runStatus(args: args)

        case "vault":
            return await runVault(args: args)

        case "setup":
            // `shi secrets setup wizard [flags]`            — W6 one-click bootstrap
            // `shi secrets setup vault-credentials [flags]` — W3.1 seed-only verb
            // `shi secrets setup install` — install launchd plist (referenced in error messages)
            guard let subAction = args.first else {
                fputs("Usage: shi secrets setup <wizard|vault-credentials|master-password|install> [flags]\n", stderr)
                return 1
            }
            switch subAction {
            case "wizard":
                return await runSetupWizard(args: Array(args.dropFirst()))
            case "vault-credentials":
                return await runSetupVaultCredentials(args: Array(args.dropFirst()))
            case "master-password":
                return await runSetupMasterPassword(args: Array(args.dropFirst()))
            case "install":
                fputs(
                    """
                    shi secrets setup install: superseded by `shi secrets setup wizard`.
                    The wizard handles plist bootstrap + Keychain seed + socket-wait + smoke
                    end-to-end. Re-run as: shi secrets setup wizard
                    """,
                    stderr
                )
                return 1
            default:
                fputs("Unknown setup sub-action: \(subAction). Try: wizard, vault-credentials, master-password, install\n", stderr)
                return 1
            }

        default:
            fputs("Unknown secrets sub-verb: \(subVerb). Try: \(subVerbs.joined(separator: ", "))\n", stderr)
            return 1
        }
    }

    // MARK: - setup vault-credentials helper

    private static func runSetupVaultCredentials(args: [String]) async -> Int32 {
        // Parse flags manually (no ArgumentParser dep in ShiSecrets target).
        var clientID: String? = nil
        var serverURL: String? = nil
        var clientSecretArg: String? = nil
        var force = false
        var noVerify = false

        var i = 0
        while i < args.count {
            switch args[i] {
            case "--client-id":
                i += 1; if i < args.count { clientID = args[i] }
            case "--server-url":
                i += 1; if i < args.count { serverURL = args[i] }
            case "--client-secret":
                i += 1; if i < args.count { clientSecretArg = args[i] }
            case "--force":
                force = true
            case "--no-verify":
                noVerify = true
            case "--help", "-h":
                printSetupVaultCredentialsHelp()
                return 0
            default:
                fputs("Unknown flag: \(args[i])\n", stderr)
                printSetupVaultCredentialsHelp()
                return 1
            }
            i += 1
        }

        guard let resolvedClientID = clientID, !resolvedClientID.isEmpty else {
            fputs("ERROR: --client-id is required.\n", stderr)
            printSetupVaultCredentialsHelp()
            return 1
        }
        guard let resolvedServerURL = serverURL, !resolvedServerURL.isEmpty else {
            fputs("ERROR: --server-url is required.\n", stderr)
            printSetupVaultCredentialsHelp()
            return 1
        }

        let cmd = SecretsSetupVaultCredentialsCommand(
            clientID: resolvedClientID,
            serverURL: resolvedServerURL,
            clientSecretArg: clientSecretArg,
            force: force,
            noVerify: noVerify
        )
        return await cmd.run()
    }

    /// `shi secrets vault reencrypt [--apply] [--json]`: dry run unless `--apply`.
    private static func runVault(args: [String]) async -> Int32 {
        let rest = Array(args.dropFirst())
        if rest.first == "audit", Set(rest.dropFirst()).isSubset(of: ["--json"]) {
            return await SecretsVaultAuditCommand(json: rest.contains("--json")).run()
        }
        guard rest.first == "reencrypt" else {
            fputs("Usage: shi secrets vault <audit [--json] | reencrypt [--apply] [--json]>\n", stderr)
            return rest.first == "--help" || rest.first == "-h" ? 0 : 1
        }
        let flags = Set(rest.dropFirst())
        guard flags.isSubset(of: ["--apply", "--json"]) else {
            fputs("Usage: shi secrets vault reencrypt [--apply] [--json]\n", stderr)
            return 1
        }
        return await SecretsVaultReencryptCommand(apply: flags.contains("--apply"), json: flags.contains("--json")).run()
    }

    private static func runUnlock(args: [String], socketPath: String) async -> Int32 {
        var email: String? = nil
        var fromStdin = false
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--email", "-e":
                i += 1; if i < args.count { email = args[i] }
            case "--password-stdin":
                fromStdin = true
            default:
                fputs("Usage: hanko unlock [--email <email> [--password-stdin]]\n", stderr)
                return args[i] == "--help" || args[i] == "-h" ? 0 : 1
            }
            i += 1
        }
        #if canImport(Security) && os(macOS)
        let store: any MasterPasswordStore = SecItemMasterPasswordStore()
        #else
        let store: any MasterPasswordStore = InMemoryMasterPasswordStore()
        #endif
        let client = ProductionBrokerClient(socket: SocketConnection(socketPath: socketPath))
        return await SecretsUnlockCommand(
            email: email,
            fromStdin: fromStdin,
            store: store,
            unlock: { password, email in try await client.vaultUnlock(masterPassword: password, email: email) }
        ).run()
    }

    private static func runSetupMasterPassword(args: [String]) async -> Int32 {
        var email: String? = nil
        var fromStdin = false
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--email", "-e":
                i += 1; if i < args.count { email = args[i] }
            case "--password-stdin":
                fromStdin = true
            default:
                fputs("Usage: shi secrets setup master-password --email <email> [--password-stdin]\n", stderr)
                return args[i] == "--help" || args[i] == "-h" ? 0 : 1
            }
            i += 1
        }
        guard let email, !email.isEmpty else {
            fputs("ERROR: --email is required.\n", stderr)
            return 1
        }
        #if canImport(Security) && os(macOS)
        let store: any MasterPasswordStore = SecItemMasterPasswordStore(
            trustedApplicationPaths: MasterPasswordReaders.paths()
        )
        #else
        fputs("ERROR: the Keychain master password is macOS only.\n", stderr)
        return 1
        #endif
        #if canImport(Security) && os(macOS)
        return await SecretsSetupMasterPasswordCommand(email: email, fromStdin: fromStdin, store: store).run()
        #endif
    }

    private static func printSetupVaultCredentialsHelp() {
        fputs(
            """
            OVERVIEW: Seed Vaultwarden OAuth credentials (client_id, client_secret, server_url)
            into the macOS Keychain. First-time setup, after Keychain wipe, or after
            Bitwarden API key rotation.

            Get client_id + client_secret from your Bitwarden account at
            Settings → Security → Keys → API Key.

            USAGE: shi secrets setup vault-credentials --client-id <id> --server-url <url> [flags]

            FLAGS:
              --client-id <user.UUID>      Required. Bitwarden client_id (must start with "user.").
              --server-url <https://...>   Required. Vaultwarden server URL.
              --client-secret <secret>     Optional. Prompted with no-echo if omitted.
                                           Pass "-" to read a single line from stdin.
              --force                      Overwrite an existing Keychain entry.
              --no-verify                  Skip the OAuth round-trip verification.
              --help                       Show this help.

            """,
            stderr
        )
    }

    // MARK: - setup wizard helper (W6 — one-click bootstrap)

    private static func runSetupWizard(args: [String]) async -> Int32 {
        var clientID: String? = nil
        var serverURL: String = "https://vw.obyw.one"
        var clientSecretArg: String? = nil
        var force = false
        var socketWaitSeconds: Int = 30
        var skipSmoke = false

        var i = 0
        while i < args.count {
            switch args[i] {
            case "--client-id":
                i += 1; if i < args.count { clientID = args[i] }
            case "--server-url":
                i += 1; if i < args.count { serverURL = args[i] }
            case "--client-secret":
                i += 1; if i < args.count { clientSecretArg = args[i] }
            case "--force":
                force = true
            case "--socket-wait":
                i += 1; if i < args.count, let n = Int(args[i]) { socketWaitSeconds = n }
            case "--skip-smoke":
                skipSmoke = true
            case "--help", "-h":
                printSetupWizardHelp()
                return 0
            default:
                fputs("Unknown flag: \(args[i])\n", stderr)
                printSetupWizardHelp()
                return 1
            }
            i += 1
        }

        let cmd = SecretsSetupWizardCommand(
            clientID: clientID,
            serverURL: serverURL,
            clientSecretArg: clientSecretArg,
            force: force,
            socketWaitSeconds: socketWaitSeconds,
            skipSmoke: skipSmoke
        )
        return await cmd.run()
    }

    private static func printSetupWizardHelp() {
        fputs(
            """
            OVERVIEW: One-click vault setup — collect credentials, seed Keychain, bootstrap
            launchd plist, wait for socket, smoke-test set/get round-trip. Wraps the
            full bash-bootstrap pipeline in a single typed command.

            USAGE: shi secrets setup wizard [flags]

            FLAGS:
              --client-id <user.UUID>      Optional. Prompted if omitted.
              --server-url <https://...>   Optional. Defaults to https://vw.obyw.one.
              --client-secret <secret>     Optional. Prompted with no-echo if omitted.
                                           Pass "-" to read a single line from stdin.
              --force                      Overwrite an existing Keychain entry.
              --socket-wait <seconds>      Seconds to wait for brokerd socket. Default: 30.
              --skip-smoke                 Skip the set/get round-trip after launchd bootstrap.
              --help                       Show this help.

            """,
            stderr
        )
    }

    // MARK: - login / logout helpers (W7)

    private static func runLogin(args: [String]) async -> Int32 {
        if args.contains("--help") || args.contains("-h") {
            fputs(
                """
                OVERVIEW: Bootstrap the canonical io.shikki.secrets-brokerd launchd plist.
                Refuses an adhoc-signed brokerd binary; requires OBYW.ONE TeamID
                (SH7MZH647S). Idempotent — no-op if the socket is already up.

                USAGE: shi secrets login [--socket-wait <seconds>]

                """,
                stderr
            )
            return 0
        }
        var socketWait = 10
        var i = 0
        while i < args.count {
            if args[i] == "--socket-wait", i + 1 < args.count, let n = Int(args[i + 1]) {
                socketWait = n; i += 2; continue
            }
            i += 1
        }
        let cmd = LoginCommand(socketWaitSeconds: socketWait)
        let outcome = await cmd.run()
        fputs("\(outcome.operatorMessage)\n", outcome.exitCode == 0 ? stdout : stderr)
        return outcome.exitCode
    }

    // MARK: - W8 status

    private static func runStatus(args: [String]) -> Int32 {
        if args.contains("--help") || args.contains("-h") {
            fputs(
                """
                OVERVIEW: One-line vault-system health. Exit 0 (green) / 1 (yellow) / 2 (red).

                USAGE: shi secrets status [--json]

                """,
                stderr
            )
            return 0
        }
        let probe: BrokerdProbing = LiveBrokerdProbe()
        let cmd = StatusCommand(probe: probe)
        let s = cmd.snapshot()
        if args.contains("--json") {
            print(StatusCommand.renderJSON(s))
        } else {
            print(StatusCommand.render(s))
        }
        return s.overall.exitCode
    }

    private static func runLogout(args: [String]) -> Int32 {
        if args.contains("--help") || args.contains("-h") {
            fputs(
                """
                OVERVIEW: Bootout the canonical brokerd launchd label + any legacy labels
                (eu.fj-studios.shikki.secrets-brokerd, one.obyw.shikki.secrets-brokerd).
                Archives any stale plists at non-canonical paths under
                ~/.shikki/LaunchAgents/ or ~/.local/share/shikki/LaunchAgents/.

                USAGE: shi secrets logout

                """,
                stderr
            )
            return 0
        }
        let outcome = LogoutCommand().run()
        if case .completed(let attempts, let archived, let spawnErrors) = outcome {
            for (label, code) in attempts {
                print("bootout \(label): exit \(code)")
            }
            for path in archived {
                print("archived stale: \(path)")
            }
            for err in spawnErrors {
                fputs("spawn error: \(err)\n", stderr)
            }
        }
        return outcome.exitCode
    }
}
