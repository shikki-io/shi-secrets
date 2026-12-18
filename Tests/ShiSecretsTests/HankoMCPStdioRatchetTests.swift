import CoreKit
import CoreKitTestSupport
import Foundation
import ShikkiPluginAPI
import Testing

@Suite("hanko-mcp holds no raw output")
struct HankoMCPStdioRatchetTests {

    static let servers = ["HankoMCP", "HankoMCPKit"]

    private static func report(of module: String) throws -> StdioServerRatchet.Report {
        let root = TestPackagePaths.sourcesRoot(ofModule: module)
        guard let walk = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else {
            throw CocoaError(.fileReadNoSuchFile)
        }
        var sources: [StdioServerRatchet.SourceFile] = []
        for case let file as URL in walk where file.pathExtension == "swift" {
            let name = file.pathComponents.dropFirst(root.pathComponents.count).joined(separator: PathVocabulary.wireSeparator)
            sources.append(.init(name: name, text: try String(contentsOf: file, encoding: .utf8)))
        }
        #expect(!sources.isEmpty, "\(module) has no Swift sources, so a clean report would prove nothing")
        return StdioServerRatchet.rawWrites(in: sources)
    }

    @Test("neither hanko-mcp target writes to the transport's stream")
    func noTargetWritesStdout() throws {
        for module in Self.servers {
            let report = try Self.report(of: module)
            #expect(report.violations.isEmpty, "\(module) writes where the JSON-RPC channel is:\n\(report.violations)")
        }
    }

    @Test("neither hanko-mcp target writes a raw diagnostic either")
    func noTargetWritesStderr() throws {
        for module in Self.servers {
            let report = try Self.report(of: module)
            #expect(report.diagnosticSites.isEmpty, "\(module) holds raw diagnostics:\n\(report.diagnosticSites)")
        }
    }

    @Test("a stray print in a server fails the gate")
    func aStrayPrintIsCaught() {
        let fixture = StdioServerRatchet.SourceFile(name: "Fixture.swift", text: "func run() { print(\"x\") }\n")
        let report = StdioServerRatchet.rawWrites(in: [fixture])
        #expect(!report.isClean)
        #expect(report.violations.count == 1)
    }

    @Test("a server with only its pinned writer passes, and an unspent allowance is stale")
    func theAllowanceIsExact() {
        let fixture = StdioServerRatchet.SourceFile(name: "Writer.swift", text: "func send() { print(\"frame\") }\n")
        let pinned = StdioServerRatchet.Allowance(file: "Writer.swift", count: 1, reason: "the transport writer")
        #expect(StdioServerRatchet.rawWrites(in: [fixture], allowing: [pinned]).isClean)
        let unspent = StdioServerRatchet.Allowance(file: "Writer.swift", count: 2, reason: "the transport writer")
        #expect(!StdioServerRatchet.rawWrites(in: [fixture], allowing: [unspent]).isClean)
    }
}
