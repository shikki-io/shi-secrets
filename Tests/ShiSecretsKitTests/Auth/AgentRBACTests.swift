import CoreKitTestSupport
import Foundation
import Testing
@testable import ShiSecretsKit

// AgentRBACTests: agents get scoped, short-lived, revocable access, and a
// request with no token is refused when the broker enforces RBAC (default deny).

@Suite("Agent RBAC")
struct AgentRBACTests {

    private final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var date: Date
        init(_ date: Date) { self.date = date }
        var now: Date { lock.lock(); defer { lock.unlock() }; return date }
        func advance(_ seconds: TimeInterval) { lock.lock(); date = date.addingTimeInterval(seconds); lock.unlock() }
    }

    private let epoch = Date(timeIntervalSince1970: 1_800_000_000)

    private func registry(_ box: Box, url: URL? = nil) -> AgentRegistry {
        AgentRegistry(url: url, clock: { box.now })
    }

    @Test("an agent reads inside its scope and is denied outside it")
    func scoped() async throws {
        let reg = registry(Box(epoch))
        let issued = try await reg.add(name: "ci-bot", scopes: ["ovh/*"], ttl: 600)

        let inside = await reg.authorize(token: issued.token, verb: "secret.get", secretName: "ovh/app", mode: .enforce)
        let outside = await reg.authorize(token: issued.token, verb: "secret.get", secretName: "brevo/key", mode: .enforce)

        #expect(inside == .allow(agent: "ci-bot"))
        guard case .deny(let reason, _) = outside else { Issue.record("expected deny"); return }
        #expect(reason == .scopeDenied)
    }

    @Test("an agent cannot write, delete, list or rotate")
    func readOnly() async throws {
        let reg = registry(Box(epoch))
        let issued = try await reg.add(name: "ci-bot", scopes: ["ovh/*"], ttl: 600)
        for verb in ["secret.set", "secret.delete", "secret.list", "secret.rotate"] {
            let decision = await reg.authorize(token: issued.token, verb: verb, secretName: "ovh/app", mode: .enforce)
            guard case .deny = decision else { Issue.record("\(verb) must be denied"); return }
        }
    }

    @Test("default deny: enforce mode refuses a request with no token, owner-ambient does not")
    func defaultDeny() async {
        let reg = registry(Box(epoch))
        let enforced = await reg.authorize(token: nil, verb: "secret.get", secretName: "ovh/app", mode: .enforce)
        guard case .deny(let reason, _) = enforced else { Issue.record("expected deny"); return }
        #expect(reason == .scopeDenied)
        let ambient = await reg.authorize(token: nil, verb: "secret.get", secretName: "ovh/app", mode: .ownerAmbient)
        #expect(ambient == .allow(agent: nil))
    }

    @Test("a token expires at its TTL")
    func expiry() async throws {
        let box = Box(epoch)
        let reg = registry(box)
        let issued = try await reg.add(name: "ci-bot", scopes: ["ovh/*"], ttl: 60)
        let before = await reg.authorize(token: issued.token, verb: "secret.get", secretName: "ovh/a", mode: .enforce)
        #expect(before == .allow(agent: "ci-bot"))

        box.advance(61)

        let after = await reg.authorize(token: issued.token, verb: "secret.get", secretName: "ovh/a", mode: .enforce)
        guard case .deny(let reason, _) = after else { Issue.record("expected deny"); return }
        #expect(reason == .tokenExpired)
    }

    @Test("revocation takes effect at once and survives a restart")
    func revoke() async throws {
        let box = Box(epoch)
        let url = try TestScratch.forPackage().makeScratchDir(scope: "agent-rbac-revoke").appendingPathComponent("agents.json")
        let reg = registry(box, url: url)
        let issued = try await reg.add(name: "ci-bot", scopes: ["ovh/*"], ttl: 600)
        #expect(await reg.revoke(name: "ci-bot"))

        let reopened = registry(box, url: url)
        let decision = await reopened.authorize(token: issued.token, verb: "secret.get", secretName: "ovh/a", mode: .enforce)
        guard case .deny(let reason, _) = decision else { Issue.record("expected deny"); return }
        #expect(reason == .tokenRevoked)
    }

    @Test("an unknown token is refused and the file holds only a hash, never the token")
    func hashOnly() async throws {
        let url = try TestScratch.forPackage().makeScratchDir(scope: "agent-rbac-hash").appendingPathComponent("agents.json")
        let reg = registry(Box(epoch), url: url)
        let issued = try await reg.add(name: "ci-bot", scopes: ["ovh/*"], ttl: 600)

        let stored = try String(contentsOf: url, encoding: .utf8)
        #expect(!stored.contains(issued.token))
        #expect(issued.token.hasPrefix("sat_"))
        let forged = await reg.authorize(token: "sat_forged", verb: "secret.get", secretName: "ovh/a", mode: .enforce)
        guard case .deny(let reason, _) = forged else { Issue.record("expected deny"); return }
        #expect(reason == .badSignature)
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
    }

    @Test("validation: wildcard needs owner role, names and ttl are checked, duplicates refused")
    func validation() async throws {
        let reg = registry(Box(epoch))
        await #expect(throws: AgentRegistryError.wildcardNeedsOwnerRole) { try await reg.add(name: "a", scopes: ["**"], ttl: 60) }
        await #expect(throws: AgentRegistryError.noScopes) { try await reg.add(name: "a", scopes: [], ttl: 60) }
        await #expect(throws: AgentRegistryError.invalidTTL) { try await reg.add(name: "a", scopes: ["x/*"], ttl: 0) }
        await #expect(throws: AgentRegistryError.invalidName("Bad Name")) { try await reg.add(name: "Bad Name", scopes: ["x/*"], ttl: 60) }
        _ = try await reg.add(name: "a", scopes: ["x/*"], ttl: 60)
        await #expect(throws: AgentRegistryError.duplicateName("a")) { try await reg.add(name: "a", scopes: ["x/*"], ttl: 60) }
        let owner = try await reg.add(name: "root", role: .owner, scopes: ["**"], ttl: 60)
        let decision = await reg.authorize(token: owner.token, verb: "secret.set", secretName: "anything", mode: .enforce)
        #expect(decision == .allow(agent: "root"))
    }
}
