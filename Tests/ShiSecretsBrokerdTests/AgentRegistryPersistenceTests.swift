import CoreKitTestSupport
import Foundation
import ShiSecretsKit
import Testing

@Suite("An agent registry that cannot be saved says so")
struct AgentRegistryPersistenceTests {

    @Test("adding an agent fails, and leaves no usable identity")
    func addFailsWhenUnwritable() async throws {
        let root = try TestScratch.forPackage().makeScratchDir(scope: "agent-registry-unwritable")
        let blocker = root.appending(component: "not-a-directory")
        try Data().write(to: blocker)
        let registry = AgentRegistry(url: blocker.appending(component: "agents.json"))

        await #expect(throws: (any Error).self) {
            try await registry.add(name: "ci-bot", scopes: ["ci/**"], ttl: 60)
        }
        #expect(await registry.list().isEmpty)
    }
}
