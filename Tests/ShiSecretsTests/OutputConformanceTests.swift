import CoreKit
import CoreKitTestSupport
import Foundation
import ShikkiPluginAPI
import Testing

@testable import ShiSecrets

// MARK: - OutputConformanceTests

/// The conformance ratchet: raw output sites in the plugin's sources can only fall.
/// Counted with the plugin API's `StdioServerRatchet`, so one scanner measures and enforces.
@Suite("Output conformance")
struct OutputConformanceTests {

    // MARK: - The ratchet

    /// The most raw output sites each target may still hold; every number is a measurement.
    /// The suite fails when a count rises above its pin and when a pin sits above the real count.
    /// `ShiSecretsExec` carries two: a usage line and an error line, both to stderr, because it
    /// is the process boundary itself — there is no `PluginOutput` above it to carry them.
    static let baseline: [String: Int] = [
        "AdminKeyCeremony": 6,
        "ShiSecrets": 119,
        "ShiSecretsBrokerd": 11,
        "ShiSecretsCLI": 18,
        "ShiSecretsExec": 2,
        "ShiSecretsClient": 2,
        "ShiSecretsDrivers": 0,
        "ShiSecretsKit": 3,
        "HankoCLI": 2,
        "HankoDaemonExec": 2,
        "HankoMCP": 0,
        "HankoMCPKit": 0,
    
    ]

    @Test("no target writes more raw output than its pin")
    func rawOutputSitesNeverRise() throws {
        let measured = try Self.measuredSites()
        var risen: [String] = []
        for (target, sites) in measured.sorted(by: { $0.key < $1.key }) {
            guard let pin = Self.baseline[target] else { continue }
            if sites.count > pin {
                let added = sites.dropFirst(pin).map(\.description).joined(separator: "\n  ")
                risen.append("\(target): \(sites.count) raw sites, pinned at \(pin)\n  \(added)")
            }
        }
        #expect(risen.isEmpty, "the ratchet only turns one way:\n\(risen.joined(separator: "\n"))")
    }

    @Test("every target the plugin ships is pinned")
    func everyTargetIsPinned() throws {
        let measured = try Self.measuredSites()
        let unpinned = measured.keys.filter { Self.baseline[$0] == nil }.sorted()
        #expect(
            unpinned.isEmpty,
            "a new target is not exempt — pin it in `baseline`: \(unpinned.joined(separator: ", "))"
        )
    }

    @Test("no pin sits above the sites it counts")
    func pinsAreNotSlack() throws {
        let measured = try Self.measuredSites()
        var slack: [String] = []
        for (target, pin) in Self.baseline.sorted(by: { $0.key < $1.key }) {
            let count = measured[target]?.count ?? 0
            if count < pin { slack.append("\(target): pinned at \(pin), measures \(count)") }
        }
        #expect(slack.isEmpty, "lower the pin to what the code now does:\n\(slack.joined(separator: "\n"))")
    }

    @Test("the plugin's dispatch entry point holds no raw write")
    func theEntryPointIsConverted() throws {
        let name = "PluginRegistration.swift"
        let file = TestPackagePaths.sourcesRoot(ofModule: "ShiSecrets").appending(path: name)
        let text = try String(contentsOf: file, encoding: .utf8)
        let sites = StdioServerRatchet.sites(in: text, file: name)
        #expect(sites.isEmpty, "the entry point builds the output; it does not bypass it:\n\(sites)")
    }

    // MARK: - The seam

    @Test("the answer and the commentary never share a stream")
    func resultAndDiagnosticNeverCross() throws {
        let result = BufferedSink()
        let diagnostic = BufferedSink()
        let output = PluginOutput(result: result, diagnostic: diagnostic, format: .text)

        try output.result("the answer")
        output.diagnostic("about the run")

        #expect(result.text == "the answer\n")
        #expect(diagnostic.text == "about the run\n")
    }

    @Test("a verb's own flags choose the form", arguments: [
        ([String](), nil as String?),
        (["--json"], "json"),
        (["--format", "table"], "table"),
        (["--format", "json", "--json"], "json"),
        (["--json", "--format", "text"], "text"),
        (["--format"], nil as String?),
    ])
    func theFormatComesFromTheVerbsOwnFlags(arguments: [String], expected: String?) {
        #expect(PluginOutput.outputFormatFlag(in: arguments) == expected)
    }

    @Test("the bare --json the verbs have always taken resolves to the JSON form")
    func bareJSONFlagResolves() {
        let output = PluginOutput.shiSecrets(arguments: ["--json"], environment: [:], isTTY: false)
        #expect(output.format == .json)
    }

    @Test("no flag leaves the environment to decide, and then text")
    func noFlagFallsThroughToTheEnvironment() {
        let plain = PluginOutput.shiSecrets(arguments: [], environment: [:], isTTY: false)
        #expect(plain.format == .text)

        let declared = PluginOutput.shiSecrets(
            arguments: [],
            environment: [PluginAPIEnvKey.outputFormat.rawValue: "json"],
            isTTY: false
        )
        #expect(declared.format == .json)
    }

    @Test("a flag outranks the environment")
    func theFlagOutranksTheEnvironment() {
        let output = PluginOutput.shiSecrets(
            arguments: ["--format", "text"],
            environment: [PluginAPIEnvKey.outputFormat.rawValue: "json"],
            isTTY: false
        )
        #expect(output.format == .text)
    }

    // MARK: - Measurement

    /// `Sources/`, resolved by the manifest walk every fleet test shares, so the suite measures the checkout it
    /// was compiled from however the runner was invoked and a moved test file cannot silently retarget it.
    static let sourcesRoot: URL = TestPackagePaths.sourcesRoot()

    /// The one scan the suite runs, kept so three assertions over the same tree walk it once; the failure is
    /// carried rather than swallowed, because an unreadable tree that measures zero would pass the ratchet.
    private static let scan = Result { try scanSources() }

    /// Every raw output site under `Sources/`, charged to the target whose folder holds it, in line order.
    static func measuredSites() throws -> [String: [StdioServerRatchet.Site]] {
        try scan.get()
    }

    private static func scanSources() throws -> [String: [StdioServerRatchet.Site]] {
        let manager = FileManager.default
        let targets = try manager.contentsOfDirectory(
            at: sourcesRoot, includingPropertiesForKeys: [.isDirectoryKey]
        )
        .filter { (try? $0.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true }

        var measured: [String: [StdioServerRatchet.Site]] = [:]
        for target in targets {
            var sources: [StdioServerRatchet.SourceFile] = []
            guard let walk = manager.enumerator(at: target, includingPropertiesForKeys: nil) else { continue }
            for case let file as URL in walk where file.pathExtension == "swift" {
                let name = file.pathComponents
                    .dropFirst(sourcesRoot.pathComponents.count)
                    .joined(separator: PathSeparator.posix.rawValue)
                sources.append(.init(name: name, text: try String(contentsOf: file, encoding: .utf8)))
            }
            let report = StdioServerRatchet.rawWrites(in: sources)
            measured[target.lastPathComponent] =
                (report.violations + report.allowed + report.diagnosticSites)
                .sorted { ($0.file, $0.line) < ($1.file, $1.line) }
        }
        return measured
    }
}
