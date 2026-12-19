import CoreKit
import Crypto
import CoreKitTestSupport
import Foundation
import ShikkiPluginAPI
import Testing

@testable import ShiSecrets

/// T-29 and T-32 of wave W7: shi-secrets ships a plugin, not just a library.
///
/// The chain this holds together is declaration → dispatch → manifest. Before W7 it was
/// broken at both ends: `subVerbs` listed `status` twice, and `vault` dispatched without
/// being declared at all, so the surface the host could see and the surface the code answered
/// were two different sets and nothing said so.
@Suite("Secrets plugin manifest")
struct SecretsPluginManifestTests {

    private static let registration = "Sources/ShiSecrets/PluginRegistration.swift"

    /// Decoded with the fleet's own ``PluginManifest``, not a private copy of its shape: the
    /// question this suite answers is whether shikki can install the file, and only the real
    /// type knows which fields it requires. A private struct that omits `checksum` or
    /// `entryPoint` passes while the plugin fails to install. `JSONCodec()` is the fleet codec:
    /// ISO-8601 dates, which is what the manifest carries.
    private static func manifest() throws -> PluginManifest {
        let url = TestPackagePaths.packageRoot().appending(path: "manifest.json")
        return try JSONCodec().decode(PluginManifest.self, from: Data(contentsOf: url))
    }

    private static func source(_ relativePath: String) throws -> String {
        let url = TestPackagePaths.packageRoot().appending(path: relativePath)
        return try String(contentsOf: url, encoding: .utf8)
    }

    /// The sub-verbs the top-level dispatch switch of `execute(subVerb:args:)` answers.
    ///
    /// Read from the body of that function only, and only at the indentation of its own
    /// cases: the file is full of nested switches over flags and sub-sub-verbs (`--json`,
    /// `wizard`, `vault-credentials`), and a scan of the whole file reports those as the
    /// plugin's surface. A case may carry several patterns — `case "secrets-to-env",
    /// "to-env":` is one dispatch of two names — so every literal on the line counts.
    private static func dispatchedSubVerbs() throws -> Set<String> {
        let source = try Self.source(Self.registration)
        guard let start = source.range(of: "public static func execute(subVerb:"),
              let end = source.range(of: "\n    }\n", range: start.upperBound..<source.endIndex)
        else {
            Issue.record("execute(subVerb:args:) not found in \(Self.registration)")
            return []
        }
        var answered: Set<String> = []
        for line in source[start.lowerBound..<end.lowerBound].split(separator: "\n") {
            guard line.hasPrefix("        case \""), line.hasSuffix(":") else { continue }
            answered.formUnion(line.split(separator: "\"").enumerated().compactMap { $0.offset.isMultiple(of: 2) ? nil : String($0.element) })
        }
        return answered
    }

    // MARK: - T-32: the manifest and the vocabulary are the same set

    @Test("T-32: every sub-verb has a commands[] entry")
    func everySubVerbIsPublished() throws {
        let published = Set(try Self.manifest().commands.map(\.name))
        let missing = SecretsSubVerb.allCases
            .filter { !published.contains($0.manifestCommandName) }
            .map(\.rawValue)
        #expect(missing.isEmpty, "not in manifest.json: \(missing.joined(separator: ", "))")
    }

    @Test("T-32: every commands[] entry is a sub-verb, and the bare verb")
    func everyPublishedCommandExists() throws {
        let known = Set(SecretsSubVerb.allCases.map(\.manifestCommandName)).union([ShiSecretsPlugin.verb])
        let orphans = try Self.manifest().commands.map(\.name).filter { !known.contains($0) }
        #expect(orphans.isEmpty, "in manifest.json but not a sub-verb: \(orphans.joined(separator: ", "))")
    }

    @Test("T-32: every command names the executable this package builds")
    func everyCommandNamesTheShippedExecutable() throws {
        let manifest = try Self.manifest()
        let wrong = manifest.commands.filter { $0.executable != "shi-secrets" }.map(\.name)
        #expect(wrong.isEmpty, "command names an executable this package does not build: \(wrong)")
        let package = try Self.source("Package.swift")
        #expect(package.contains("\"shi-secrets\", targets: [\"ShiSecretsExec\"]"))
        #expect(manifest.id.rawValue == "shikki-io/shi-secrets")
        #expect(manifest.entryPoint == "shi-secrets")
    }

    @Test("T-32: no command is published twice")
    func noCommandIsPublishedTwice() throws {
        let names = try Self.manifest().commands.map(\.name)
        let duplicates = Set(names.filter { name in names.filter { $0 == name }.count > 1 })
        #expect(duplicates.isEmpty, "published twice: \(duplicates.sorted().joined(separator: ", "))")
    }

    /// The decoder requires a `checksum` and nothing in the plugin API verifies one, so rather
    /// than carry a fabricated digest the manifest hashes the surface it publishes: the
    /// `name\tdescription` of every command, sorted, newline-joined. A sub-verb added without
    /// regenerating the manifest does not match.
    @Test("T-32: the checksum is the digest of the surface the manifest publishes")
    func theChecksumMatchesThePublishedSurface() throws {
        let manifest = try Self.manifest()
        let surface = manifest.commands
            .map { "\($0.name)\t\($0.description ?? "")" }
            .sorted()
            .joined(separator: "\n")
        let digest = SHA256.hash(data: Data(surface.utf8)).map { String(format: "%02x", $0) }.joined()
        #expect(manifest.checksum == "sha256:\(digest)")
    }

    // MARK: - T-29: the surface the host sees is the surface the code answers

    @Test("T-29: the sub-verb listing names every sub-verb, each with a summary")
    func theListingIsComplete() {
        let listing = SecretsSubVerb.usageListing
        let missing = SecretsSubVerb.allCases.filter { !listing.contains($0.rawValue) }.map(\.rawValue)
        #expect(missing.isEmpty, "absent from the listing: \(missing.joined(separator: ", "))")
        #expect(SecretsSubVerb.allCases.allSatisfy { !$0.summary.isEmpty })
    }

    @Test("T-29: the declared surface carries no duplicate")
    func theDeclaredSurfaceHasNoDuplicate() {
        let declared = ShiSecretsPlugin.subVerbs
        #expect(declared.count == Set(declared).count, "declared twice in subVerbs: \(declared)")
        #expect(declared == SecretsSubVerb.allCases.map(\.rawValue))
    }

    @Test("T-29: every declared sub-verb is one the dispatcher answers")
    func everyDeclaredSubVerbDispatches() throws {
        let answered = try Self.dispatchedSubVerbs()
        let undispatched = SecretsSubVerb.allCases.filter { !answered.contains($0.rawValue) }.map(\.rawValue)
        #expect(undispatched.isEmpty, "declared but never dispatched: \(undispatched.joined(separator: ", "))")
    }

    @Test("T-29: every sub-verb the dispatcher answers is declared")
    func everyDispatchedSubVerbIsDeclared() throws {
        let declared = Set(SecretsSubVerb.allCases.map(\.rawValue))
        let undeclared = try Self.dispatchedSubVerbs().filter { !declared.contains($0) }.sorted()
        #expect(undeclared.isEmpty, "dispatched but not declared: \(undeclared.joined(separator: ", "))")
    }
}
