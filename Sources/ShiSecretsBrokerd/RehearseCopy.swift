import Foundation
import ShiSecretsKit

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// `shikki-secrets-brokerd --rehearse-copy --email <email> [--password-stdin]`
///
/// Reads the vault once into memory and runs audit, dry run and re-encrypt on
/// that copy. It binds no socket, touches no running daemon, writes nothing to
/// the vault server, and prints counts only. `--dry-run` points it at the
/// loopback test server instead of the real one.
enum RehearseCopy {

    /// `--help` output. It exits before anything starts.
    static let help = """
    shikki-secrets-brokerd: the shikki secrets daemon.

      --socket <path>   run the daemon on this unix socket
      --dry-run         run against the loopback test server (tests only)
      --dev-mode        run with an in-memory seeded vault (development)
      --rehearse-copy --email <email> [--password-stdin]
                        read the vault once into memory, re-encrypt that COPY and
                        print counts. No socket, no write to the vault server.
      --help, -h        print this and exit
    """

    static func run(arguments: [String]) async -> Int32 {
        guard let index = arguments.firstIndex(of: "--email"), index + 1 < arguments.count else {
            fputs("Usage: shikki-secrets-brokerd --rehearse-copy --email <email> [--password-stdin]\n", stderr)
            return 64
        }
        let email = arguments[index + 1]
        do {
            let bw: any BWClient
            if arguments.contains("--dry-run") {
                bw = try await DryRunBootstrap().unseal().bwClient
            } else {
                let (client, _) = try await Bootstrap().unseal()
                let production = ProductionBWClient()
                await production.wire(client: client)
                bw = production
            }
            let password: String
            if arguments.contains("--password-stdin") {
                password = readLine(strippingNewline: true) ?? ""
            } else {
                password = String(cString: getpass("Master password (not stored): "))
            }
            try await bw.unlock(masterPassword: password, email: email)
            let backup = SecretsPaths.vaultBackups()
                .appending(component: "rehearsal-\(Int(Date().timeIntervalSince1970)).svb")
            let report = try await bw.rehearseOnCopy(backupURL: backup)
            for line in report.lines() { print(line) }
            return report.succeeded ? 0 : 1
        } catch {
            fputs("rehearsal failed: \(error)\n", stderr)
            return 1
        }
    }
}
