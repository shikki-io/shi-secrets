import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// `hanko issue github-read --org <org> (--repo <name>... | --all-repos)`
///
/// stdout carries the token and a newline, nothing else, so a script can capture it.
/// Every failure goes to stderr with exit 1 and leaves stdout empty.
/// The CI contract is in `docs/ci-github-read.md`.
public enum SecretsIssueCommand {

    enum Flag: String {
        case dryRun = "--dry-run"
    }

    private static let kind = "github-read"
    static let usage = "Usage: hanko issue github-read --org <org> (--repo <name> [--repo <name>]... | --all-repos) [--dry-run]"

    /// Parses the arguments; nil for anything the usage line does not allow.
    static func request(from args: [String]) throws(GitHubReadRequestError) -> GitHubReadRequest? {
        var rest = args.filter { $0 != Flag.dryRun.rawValue }[...]
        guard rest.popFirst() == kind else { return nil }
        var org: String?
        var repositories: [String] = []
        var all = false
        while let flag = rest.popFirst() {
            switch flag {
            case "--org":
                guard let value = rest.popFirst() else { return nil }
                org = value
            case "--repo":
                guard let value = rest.popFirst() else { return nil }
                repositories.append(value)
            case "--all-repos":
                all = true
            default:
                return nil
            }
        }
        guard let org else { return nil }
        return try GitHubReadRequest(org: org, repositories: repositories, allRepositories: all)
    }

    static func run(args: [String], brokerSocket: String) async -> Int32 {
        do {
            guard let wanted = try request(from: args) else {
                fputs(usage + "\n", stderr)
                return 1
            }
            if args.contains(Flag.dryRun.rawValue) {
                print(wanted.dryRunSummary)
                return 0
            }
            let client = ProductionBrokerClient(socket: SocketConnection(socketPath: brokerSocket))
            print(try await client.issueGitHubReadToken(wanted).token)
            return 0
        } catch {
            fputs("ERROR: \(error.localizedDescription)\n", stderr)
            return 1
        }
    }
}
