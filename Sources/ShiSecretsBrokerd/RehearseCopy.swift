import Foundation
import ShiSecretsKit

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// `shikki-secrets-brokerd --rehearse-copy --email <email>`
///
/// Asks for the master password once, logs in as that email with it, reads the
/// vault into memory and runs audit, dry run and re-encrypt on that copy. It
/// reads no Keychain item, binds no socket, touches no running daemon, writes
/// nothing to the vault server, and prints counts only.
enum RehearseCopy {

    /// `--help` output. It exits before anything starts.
    static let help = """
    shikki-secrets-brokerd: the shikki secrets daemon.

      --socket <path>   run the daemon on this unix socket
      --dry-run         run against the loopback test server (tests only)
      --dev-mode        run with an in-memory seeded vault (development)
      --rehearse-copy --email <email> [--server <url>] [--password-stdin]
                        ask for the master password once, read the vault into
                        memory, re-encrypt that COPY and print counts.
                        No Keychain, no socket, no write to the vault server.
      --help, -h        print this and exit
    """

    private static let usage = "Usage: shikki-secrets-brokerd --rehearse-copy --email <email> [--server <url>] [--password-stdin]"

    static func run(
        arguments: [String],
        home: String = BrokerHome.path(),
        prompt: @Sendable (String) -> String? = RehearseCopy.askOnTerminal,
        print emit: @Sendable (String) -> Void = { Swift.print($0) }
    ) async -> Int32 {
        func value(after flag: String) -> String? {
            guard let index = arguments.firstIndex(of: flag), index + 1 < arguments.count else { return nil }
            return arguments[index + 1]
        }
        guard let email = value(after: "--email") else {
            emit(usage)
            return EX_USAGE
        }
        let dryRun = arguments.contains("--dry-run")
        let server = value(after: "--server")
            ?? (dryRun ? SecretsEnvKey.value(.e2eVaultURL) : Bootstrap.readVaultURLFromTOML())
        do {
            let client = try VaultwardenClient.forPasswordLogin(server: server, allowHTTPLoopback: dryRun)
            emit("Server: \(await client.serverAddress)")
            let typed = arguments.contains("--password-stdin")
                ? readLine(strippingNewline: true)
                : prompt("Vault master password for \(email) (not stored): ")
            guard let password = typed, !password.isEmpty else {
                emit("rehearsal failed: no password was entered")
                return EXIT_FAILURE
            }
            try await client.unlockByPassword(
                masterPassword: password,
                email: email,
                secondFactorCode: { prompt("Authenticator code: ") }
            )
            let backup = SecretsPaths.vaultBackups(home: home)
                .appending(component: "rehearsal-\(Int(Date().timeIntervalSince1970)).svb")
            let report = try await client.rehearseOnCopy(backupURL: backup)
            report.lines().forEach(emit)
            return report.succeeded ? EXIT_SUCCESS : EXIT_FAILURE
        } catch {
            emit("rehearsal failed: \(error)")
            return EXIT_FAILURE
        }
    }

    /// Reads one line from the terminal with echo off. Nil without a terminal.
    @Sendable static func askOnTerminal(_ text: String) -> String? {
        var buffer = [CChar](repeating: 0, count: 1024)
        defer { buffer.withUnsafeMutableBytes { _ = memset($0.baseAddress, 0, $0.count) } }
        #if canImport(Darwin)
        guard readpassphrase(text, &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else { return nil }
        #else
        guard let typed = getpass(text) else { return nil }
        strncpy(&buffer, typed, buffer.count - 1)
        #endif
        return String(decoding: buffer.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }
}
