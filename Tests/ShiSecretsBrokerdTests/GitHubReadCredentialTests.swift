import Crypto
import Foundation
import ShiSecretsDrivers
import ShiSecretsKit
import Testing
@testable import ShiSecretsBrokerd

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

private let issuedValue = "installation-token-under-test"

private struct StubTokenIssuer: GitHubTokenIssuing {
    func issue(
        _ request: GitHubReadRequest, credentials: GitHubAppCredentials
    ) async throws(GitHubAppTokenError) -> GitHubReadToken {
        GitHubReadToken(token: issuedValue, expiresAt: "2027-01-01T00:00:00Z")
    }
}

@Suite("credential.github-read")
struct GitHubReadCredentialTests {

    private struct SUT {
        let dispatcher: BrokerWireDispatcher
        let audit: AuditWriter
        let registry: AgentRegistry
    }

    private func makeSUT(mode: RBACMode = .enforce, unlocked: Bool = true, seeded: Bool = true) async throws -> SUT {
        let kernel = ShikkiKernel()
        let audit = AuditWriter()
        let seams = SeamsWriter()
        let tokens = TokenRegistry()
        let drivers = DriverRegistry()
        let vault = InMemoryBWClient()
        await vault.activate()
        if unlocked { try await vault.unlock(masterPassword: "fixture", email: "fixture@example.invalid") }
        if seeded {
            for entry in [GitHubAppVaultEntry.appID.rawValue, GitHubAppVaultEntry.privateKey.rawValue, GitHubOrg.shikki.installationEntry] {
                await vault.seedFakeEntry(name: entry, fields: ["value": "1"])
            }
        }
        let bridge = MCPBridge(bearerAllowlist: [])
        let daemon = BrokerDaemon(
            kernel: kernel, audit: audit, seams: seams, registry: tokens,
            drivers: drivers, engine: RotationEngine(drivers: drivers, audit: audit, seams: seams, registry: tokens),
            manifestStore: ManifestStore(
                verifier: ManifestVerifier(pinnedPublicKey: Curve25519.Signing.PrivateKey().publicKey), seams: seams
            ),
            gateway: RequestGateway(scopeValidator: try ScopeValidator(allowlist: ["**"]), bwClient: vault, audit: audit),
            bridge: bridge,
            socket: UnixSocketServer(config: UnixSocketConfig(socketPath: "unused", expectedMode: 0o600, expectedUid: geteuid())),
            bwClient: vault,
            minter: TokenMinter(registry: tokens, signingKey: Curve25519.Signing.PrivateKey(), toolManifest: []),
            bootstrap: StubBootstrapProvider()
        )
        let registry = AgentRegistry(url: nil)
        let rbac = RBACPolicy(mode: mode, registry: registry, presenceGate: AutoApprovingGate())
        let dispatcher = BrokerWireDispatcher(daemon: daemon, bridge: bridge, rbac: rbac, githubTokens: StubTokenIssuer())
        return SUT(dispatcher: dispatcher, audit: audit, registry: registry)
    }

    private func ciToken(_ sut: SUT) async throws -> String {
        try await sut.registry.add(
            name: "ci-woodpecker", scopes: ["issue/github-read/shikki-io/shikki-plugin-api"], ttl: 600
        ).token
    }

    private func call(
        _ sut: SUT, method: String = GitHubReadRequest.wireMethod, repo: String = "shikki-plugin-api",
        token: String?, peerUid: UInt32 = UInt32(getuid())
    ) async -> WireResponse {
        var params: [String: JSONValue] = ["org": .string("shikki-io"), "repositories": .array([.string(repo)])]
        if method == "secret.get" { params = ["name": .string(GitHubAppVaultEntry.privateKey.rawValue)] }
        if let token { params["agent_token"] = .string(token) }
        return await sut.dispatcher.dispatch(WireRequest(method: method, params: .object(params), id: "1"), peerUid: peerUid)
    }

    @Test("an agent scoped to one repository gets a token, and the audit row does not hold it")
    func issuesWithinScope() async throws {
        let sut = try await makeSUT()

        let response = await call(sut, token: try await ciToken(sut))

        guard case let .object(result)? = response.result else { Issue.record("expected a result: \(String(describing: response.error))"); return }
        #expect(result["token"] == .string(issuedValue))
        let rows = await sut.audit.all()
        #expect(rows.map(\.allow) == [.allow])
        #expect(rows.first?.tokenJti == "agent:ci-woodpecker until 2027-01-01T00:00:00Z")
        #expect(!String(describing: rows).contains(issuedValue))
    }

    @Test("the same agent is refused another repository, and cannot read the app key")
    func refusesOutsideScope() async throws {
        let sut = try await makeSUT()
        let token = try await ciToken(sut)

        let otherRepository = await call(sut, repo: "shikki", token: token)
        let appKey = await call(sut, method: "secret.get", token: token)

        #expect(otherRepository.error?.code == WireErrorCode.denied)
        #expect(appKey.error?.code == WireErrorCode.denied)
        #expect(await sut.audit.all().allSatisfy { $0.allow == .deny })
    }

    @Test("enforce mode refuses a request with no agent token; owner-ambient serves it")
    func tokenRequirementFollowsMode() async throws {
        let enforced = await call(try await makeSUT(mode: .enforce), token: nil)
        let ambient = await call(try await makeSUT(mode: .ownerAmbient), token: nil)

        #expect(enforced.error?.code == WireErrorCode.denied)
        #expect(ambient.error == nil)
    }

    @Test("another uid is refused even in owner-ambient mode")
    func refusesOtherUid() async throws {
        let response = await call(try await makeSUT(mode: .ownerAmbient), token: nil, peerUid: UInt32(getuid()) + 1)

        #expect(response.error?.code == WireErrorCode.denied)
    }

    @Test("a locked vault is named in the error")
    func lockedVault() async throws {
        let response = await call(try await makeSUT(mode: .ownerAmbient, unlocked: false), token: nil)

        #expect(response.result == nil)
        #expect(response.error?.message == "the vault is locked")
    }

    @Test("a missing vault entry is named in the error")
    func missingEntry() async throws {
        let response = await call(try await makeSUT(mode: .ownerAmbient, seeded: false), token: nil)

        #expect(response.error?.message.contains(GitHubAppVaultEntry.appID.rawValue) == true)
    }

    @Test("a request names its repositories or asks for all of them, never both or neither")
    func requestValidation() throws {
        #expect(throws: GitHubReadRequestError.noRepository) {
            try GitHubReadRequest(org: "shikki-io", repositories: [], allRepositories: false)
        }
        #expect(throws: GitHubReadRequestError.repositoriesAndAll) {
            try GitHubReadRequest(org: "shikki-io", repositories: ["a"], allRepositories: true)
        }
        #expect(throws: GitHubReadRequestError.invalidRepository("shikki-io/shikki")) {
            try GitHubReadRequest(org: "shikki-io", repositories: ["shikki-io/shikki"], allRepositories: false)
        }
        #expect(throws: GitHubReadRequestError.unknownOrg("someone")) {
            try GitHubReadRequest(org: "someone", repositories: ["a"], allRepositories: false)
        }
        let all = try GitHubReadRequest(org: "obyw-one", repositories: [], allRepositories: true)
        #expect(all.scopeNames == ["issue/github-read/obyw-one/all-repositories"])
    }
}
