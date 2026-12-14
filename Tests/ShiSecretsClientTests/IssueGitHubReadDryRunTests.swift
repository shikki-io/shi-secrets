import Foundation
import Testing
@testable import ShiSecrets
import ShiSecretsKit

@Suite("hanko issue github-read --dry-run")
struct IssueGitHubReadDryRunTests {

    @Test("the flag is accepted anywhere and the request is the same")
    func flagDoesNotChangeTheRequest() throws {
        let plain = try SecretsIssueCommand.request(from: ["github-read", "--org", "shikki-io", "--repo", "shi-secrets"])
        let dry = try SecretsIssueCommand.request(from: ["github-read", "--dry-run", "--org", "shikki-io", "--repo", "shi-secrets"])
        #expect(plain != nil)
        #expect(plain == dry)
    }

    @Test("a dry run succeeds with no broker to reach, so it mints nothing")
    func dryRunNeverTouchesTheBroker() async {
        let code = await SecretsIssueCommand.run(
            args: ["github-read", "--org", "shikki-io", "--repo", "shi-secrets", "--dry-run"],
            brokerSocket: "/nonexistent/no-broker.sock"
        )
        #expect(code == 0)
    }

    @Test("without the flag the broker is contacted, so no broker means failure")
    func realRunNeedsTheBroker() async {
        let code = await SecretsIssueCommand.run(
            args: ["github-read", "--org", "shikki-io", "--repo", "shi-secrets"],
            brokerSocket: "/nonexistent/no-broker.sock"
        )
        #expect(code == 1)
    }

    @Test("the summary names org, repositories, permissions, ttl and agent scopes")
    func summaryContent() throws {
        let request = try #require(try SecretsIssueCommand.request(
            from: ["github-read", "--org", "shikki-io", "--repo", "shi-secrets", "--repo", "shikki"]
        ))
        let summary = request.dryRunSummary
        #expect(summary.contains("nothing is minted"))
        #expect(summary.contains("shi-secrets, shikki"))
        #expect(summary.contains("contents: read, metadata: read"))
        #expect(summary.contains("3600s"))
        #expect(summary.contains("issue/github-read/shikki-io/shi-secrets"))
    }

    @Test("--all-repos says every repository of the installation")
    func allRepositories() throws {
        let request = try #require(try SecretsIssueCommand.request(from: ["github-read", "--org", "shikki-io", "--all-repos"]))
        #expect(request.dryRunSummary.contains("all repositories of the installation"))
    }
}
