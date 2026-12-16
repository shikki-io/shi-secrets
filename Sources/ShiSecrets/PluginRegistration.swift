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
    ///
    /// The plugin's one ``PluginOutput`` is built here, from this invocation's own arguments, and handed to
    /// whatever writes. It is the only place in the plugin that may decide what the output value is.
    public static func execute(subVerb: String, args: [String]) async throws -> Int32 {
        let socketPath = SecretsEnvKey.value(.brokerSocket)
            ?? BrokerSocketPath.resolve()
        let output = PluginOutput.shiSecrets(arguments: args)

        if let usage = VerbUsage.requested(subVerb: subVerb, args: args) {
            try output.result(usage)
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
                output.diagnostic("Usage: shi secrets get <uri> [--ephemeral] [--value] [--json] [--check-exists]")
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
                output.diagnostic("ERROR: \(error)\nUsage: shi secrets set <uri>=<value> | <uri> --stdin | <uri> --from-file PATH [--json]")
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
                output.diagnostic("Usage: shi secrets delete <uri>")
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
                output.diagnostic("Usage: shi secrets rotate <uri> [--json]")
                return 1
            }
            let jsonFlag = args.contains("--json")
            return try await SecretsRotateCommand(uri: uri, json: jsonFlag).run(brokerSocket: socketPath)

        case "blast-radius":
            guard let token = args.first else {
                output.diagnostic("Usage: shi secrets blast-radius <token> [--json]")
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
                output.diagnostic("Usage: shi secrets brokerd <start|stop|status>")
                return 1
            }
            return try await SecretsBrokerdCommand(action: action).run()

        case "unlock":
            return await runUnlock(args: args, socketPath: socketPath, output: output)
        case "login":
            return try await runLogin(args: args, output: output)
        case "logout":
            return try runLogout(args: args, output: output)
        case "status":
            return try runStatus(args: args, output: output)

        case "vault":
            return await runVault(args: args, output: output)

        case "setup":
            // `shi secrets setup wizard [flags]`            — W6 one-click bootstrap
            // `shi secrets setup vault-credentials [flags]` — W3.1 seed-only verb
            // `shi secrets setup install` — install launchd plist (referenced in error messages)
            guard let subAction = args.first else {
                output.diagnostic("Usage: shi secrets setup <wizard|vault-credentials|master-password|install> [flags]")
                return 1
            }
            switch subAction {
            case "wizard":
                return try await runSetupWizard(args: Array(args.dropFirst()), output: output)
            case "vault-credentials":
                return try await runSetupVaultCredentials(args: Array(args.dropFirst()), output: output)
            case "master-password":
                return try await runSetupMasterPassword(args: Array(args.dropFirst()), output: output)
            case "install":
                output.diagnostic(
                    """
                    shi secrets setup install: superseded by `shi secrets setup wizard`.
                    The wizard handles plist bootstrap + Keychain seed + socket-wait + smoke
                    end-to-end. Re-run as: shi secrets setup wizard
                    """
                )
                return 1
            default:
                output.diagnostic("Unknown setup sub-action: \(subAction). Try: wizard, vault-credentials, master-password, install")
                return 1
            }

        default:
            output.diagnostic("Unknown secrets sub-verb: \(subVerb). Try: \(subVerbs.joined(separator: ", "))")
            return 1
        }
    }

    // MARK: - setup vault-credentials helper

    /// `shi secrets setup vault-credentials`: the flags, then the command.
    ///
    /// The usage document is a value rather than a print, so the same text can be the answer when `--help` asked
    /// for it and commentary when a bad invocation forced it out; the two streams never carry it at once.
    private static func runSetupVaultCredentials(args: [String], output: PluginOutput) async throws -> Int32 {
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
                try output.result(setupVaultCredentialsUsage)
                return 0
            default:
                output.diagnostic("Unknown flag: \(args[i])")
                output.diagnostic(setupVaultCredentialsUsage)
                return 1
            }
            i += 1
        }

        guard let resolvedClientID = clientID, !resolvedClientID.isEmpty else {
            output.diagnostic("ERROR: --client-id is required.")
            output.diagnostic(setupVaultCredentialsUsage)
            return 1
        }
        guard let resolvedServerURL = serverURL, !resolvedServerURL.isEmpty else {
            output.diagnostic("ERROR: --server-url is required.")
            output.diagnostic(setupVaultCredentialsUsage)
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
    private static func runVault(args: [String], output: PluginOutput) async -> Int32 {
        let rest = Array(args.dropFirst())
        if rest.first == "audit", Set(rest.dropFirst()).isSubset(of: ["--json"]) {
            return await SecretsVaultAuditCommand(json: rest.contains("--json")).run()
        }
        guard rest.first == "reencrypt" else {
            output.diagnostic("Usage: shi secrets vault <audit [--json] | reencrypt [--apply] [--json]>")
            return rest.first == "--help" || rest.first == "-h" ? 0 : 1
        }
        let flags = Set(rest.dropFirst())
        guard flags.isSubset(of: ["--apply", "--json"]) else {
            output.diagnostic("Usage: shi secrets vault reencrypt [--apply] [--json]")
            return 1
        }
        return await SecretsVaultReencryptCommand(apply: flags.contains("--apply"), json: flags.contains("--json")).run()
    }

    private static func runUnlock(args: [String], socketPath: String, output: PluginOutput) async -> Int32 {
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
                output.diagnostic("Usage: hanko unlock [--email <email> [--password-stdin]]")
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

    private static func runSetupMasterPassword(args: [String], output: PluginOutput) async -> Int32 {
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
                output.diagnostic("Usage: shi secrets setup master-password --email <email> [--password-stdin]")
                return args[i] == "--help" || args[i] == "-h" ? 0 : 1
            }
            i += 1
        }
        guard let email, !email.isEmpty else {
            output.diagnostic("ERROR: --email is required.")
            return 1
        }
        #if canImport(Security) && os(macOS)
        let store: any MasterPasswordStore = SecItemMasterPasswordStore(
            trustedApplicationPaths: MasterPasswordReaders.paths()
        )
        #else
        output.diagnostic("ERROR: the Keychain master password is macOS only.")
        return 1
        #endif
        #if canImport(Security) && os(macOS)
        return await SecretsSetupMasterPasswordCommand(email: email, fromStdin: fromStdin, store: store).run()
        #endif
    }

    /// What `shi secrets setup vault-credentials --help` answers.
    private static let setupVaultCredentialsUsage = """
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
        """

    // MARK: - setup wizard helper

    /// `shi secrets setup wizard`: the flags, then the one-click bootstrap command.
    private static func runSetupWizard(args: [String], output: PluginOutput) async throws -> Int32 {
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
                try output.result(setupWizardUsage)
                return 0
            default:
                output.diagnostic("Unknown flag: \(args[i])")
                output.diagnostic(setupWizardUsage)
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

    /// What `shi secrets setup wizard --help` answers.
    private static let setupWizardUsage = """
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
        """

    // MARK: - login / logout helpers

    /// `shi secrets login`: bootstraps the canonical launchd plist.
    ///
    /// The command's own message is the answer when it succeeded and commentary when it did not, which is the
    /// stream split the single `fputs` that chose between `stdout` and `stderr` used to make by hand.
    private static func runLogin(args: [String], output: PluginOutput) async throws -> Int32 {
        if args.contains("--help") || args.contains("-h") {
            try output.result(loginUsage)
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
        if outcome.exitCode == 0 {
            try output.result(outcome.operatorMessage)
        } else {
            output.diagnostic(outcome.operatorMessage)
        }
        return outcome.exitCode
    }

    /// What `shi secrets login --help` answers.
    private static let loginUsage = """
        OVERVIEW: Bootstrap the canonical io.shikki.secrets-brokerd launchd plist.
        Refuses an adhoc-signed brokerd binary; requires OBYW.ONE TeamID
        (SH7MZH647S). Idempotent — no-op if the socket is already up.

        USAGE: shi secrets login [--socket-wait <seconds>]
        """

    /// `shi secrets logout`: boots out every brokerd label and archives stale plists.
    private static func runLogout(args: [String], output: PluginOutput) throws -> Int32 {
        if args.contains("--help") || args.contains("-h") {
            try output.result(logoutUsage)
            return 0
        }
        let outcome = LogoutCommand().run()
        if case .completed(let attempts, let archived, let spawnErrors) = outcome {
            for (label, code) in attempts {
                try output.result("bootout \(label): exit \(code)")
            }
            for path in archived {
                try output.result("archived stale: \(path)")
            }
            for err in spawnErrors {
                output.diagnostic("spawn error: \(err)")
            }
        }
        return outcome.exitCode
    }

    /// What `shi secrets logout --help` answers.
    private static let logoutUsage = """
        OVERVIEW: Bootout the canonical brokerd launchd label + any legacy labels
        (eu.fj-studios.shikki.secrets-brokerd, one.obyw.shikki.secrets-brokerd).
        Archives any stale plists at non-canonical paths under
        ~/.shikki/LaunchAgents/ or ~/.local/share/shikki/LaunchAgents/.

        USAGE: shi secrets logout
        """

    // MARK: - status

    /// `shi secrets status`: one line of vault-system health, or its JSON form.
    ///
    /// The form comes from the resolved output rather than from a second reading of `--json`, so the verb cannot
    /// disagree with the value built at the entry point about what it was asked for. The rendering is still the
    /// command's own: folding ``StatusSnapshot`` into an `OutputPresentable` changes the JSON its consumers
    /// already parse, and that belongs with the wave that re-pins those consumers.
    private static func runStatus(args: [String], output: PluginOutput) throws -> Int32 {
        if args.contains("--help") || args.contains("-h") {
            try output.result(statusUsage)
            return 0
        }
        let probe: BrokerdProbing = LiveBrokerdProbe()
        let cmd = StatusCommand(probe: probe)
        let snapshot = cmd.snapshot()
        let rendered = output.format == .json
            ? StatusCommand.renderJSON(snapshot)
            : StatusCommand.render(snapshot)
        output.resultSink.write(rendered + "\n")
        return snapshot.overall.exitCode
    }

    /// What `shi secrets status --help` answers.
    private static let statusUsage = """
        OVERVIEW: One-line vault-system health. Exit 0 (green) / 1 (yellow) / 2 (red).

        USAGE: shi secrets status [--json]
        """
}
