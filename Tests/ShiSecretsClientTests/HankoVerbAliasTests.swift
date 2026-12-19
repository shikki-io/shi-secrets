import CoreKit
import Foundation
import HankoMCPKit
import ShiSecrets
import ShiSecretsClient
import ShiSecretsKit
import Testing

private actor RecordingBackend: HankoBackend {
    private(set) var calls: [String] = []
    private var values: [String: String] = [:]

    func get(name: String) async throws -> String {
        calls.append("get \(name)")
        return values[name] ?? ""
    }

    func set(name: String, value: String) async throws {
        calls.append("set \(name)")
        values[name] = value
    }

    func list(filter: String?) async throws -> [VaultEntryRef] {
        calls.append("list \(filter ?? "-")")
        return values.keys.sorted().map {
            VaultEntryRef(
                name: $0, scope: "ci", tier: .hot, usageState: .hot,
                lastRotated: Date(timeIntervalSince1970: 0), rotationDue: Date(timeIntervalSince1970: 0)
            )
        }
    }

    func delete(name: String) async throws {
        calls.append("delete \(name)")
        values[name] = nil
    }
}

@Suite("hanko shell: shi secrets verbs resolve through the hanko interface")
struct HankoShellTests {

    @Test("get, set, list, delete and to-env are hanko verbs, under both spellings of to-env")
    func verbs() {
        for verb in ["get", "set", "list", "delete", "to-env"] {
            #expect(HankoVerb(secretsSubVerb: verb) != nil, "\(verb)")
            #expect(ShiSecretsPlugin.subVerbs.contains(verb), "shi secrets \(verb) is registered")
        }
        #expect(HankoVerb(secretsSubVerb: "secrets-to-env") == .toEnv)
        #expect(HankoVerb(secretsSubVerb: "rotate") == nil)
    }

    @Test("the client behind shi secrets sends set, get, list and delete through hanko, same names as before")
    func clientGoesThroughHanko() async throws {
        let backend = RecordingBackend()
        let client = ShiSecretsAPIClient(hanko: Hanko(backend: backend))
        let uri = try ShiSecretURI.parse("shi-secret://ci/token")

        try await client.set(uri: uri, value: "v1")
        #expect(try await client.resolveValue(uri: uri) == "v1")
        #expect(try await client.listURIs(namespace: "ci") == ["shi-secret://ci/token"])
        try await client.delete(uri: uri)
        #expect(try await client.listURIs(namespace: nil) == [])

        #expect(await backend.calls == ["set ci/token", "get ci/token", "list ci/*", "delete ci/token", "list -"])
    }

    @Test("MCP refuses every tool without an agent token and never reaches the backend")
    func mcpNeedsToken() async throws {
        let backend = RecordingBackend()
        let server = try await HankoMCPServer.make(hanko: Hanko(backend: backend), hasAgentToken: false)
        let reply = try #require(await server.handleMessage(try MCPRequest.getSecret(id: 1).line()))
        let decoded = try JSONCodec.numericDates.decode(MCPReply.self, from: Data(reply.utf8))
        #expect(decoded.result?.isError == true)
        #expect(await backend.calls.isEmpty)
    }

    @Test("MCP with a token lists the four tools and reads through hanko")
    func mcpReads() async throws {
        let backend = RecordingBackend()
        try await backend.set(name: "ci/token", value: "from-backend")
        let server = try await HankoMCPServer.make(hanko: Hanko(backend: backend), hasAgentToken: true)

        let tools = try #require(await server.handleMessage(try MCPRequest(id: 1, method: "tools/list").line()))
        for tool in HankoToolName.allCases { #expect(tools.contains(tool.rawValue)) }

        let reply = try #require(await server.handleMessage(try MCPRequest.getSecret(id: 2).line()))
        #expect(reply.contains("from-backend"))
        #expect(await server.handleMessage(try MCPRequest(id: nil, method: "notifications/initialized").line()) == nil)
    }

    @Test("hankod runs the core binary beside it, under the build or the installed name")
    func daemonCore() {
        let hankod = URL(filePath: PathVocabulary.filesystemRoot).appending(components: "opt", "hankod")
        let installed = hankod.deletingLastPathComponent().appending(component: "shikki-secrets-brokerd")
        #expect(HankoDaemon.core(beside: hankod, isExecutable: { $0 == installed.path }) == installed)
        #expect(HankoDaemon.core(beside: hankod, isExecutable: { _ in false }) == nil)
    }
}

private struct MCPRequest: Encodable {
    struct Params: Encodable {
        let name: String
        let arguments: [String: String]
    }

    let jsonrpc = "2.0"
    let id: Int?
    let method: String
    var params: Params?

    static func getSecret(id: Int) -> MCPRequest {
        MCPRequest(id: id, method: "tools/call", params: Params(name: "hanko_get", arguments: ["uri": "shi-secret://ci/token"]))
    }

    func line() throws -> String {
        String(decoding: try JSONCodec(flavour: .canonical).encode(self), as: UTF8.self)
    }
}

private struct MCPReply: Decodable {
    struct Result: Decodable { let isError: Bool? }
    let result: Result?
}
