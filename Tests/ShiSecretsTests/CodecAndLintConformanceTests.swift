import CoreKit
import CoreKitTestSupport
import Foundation
import ShikkiPluginAPI
import ShiSecretsKit
import Testing

/// Three ratchets over the whole checkout: the JSON codec comes from CoreKit, the two encoders this package
/// still configures by hand stay exactly two, and nothing silences the fleet lint. Each only turns one way, so
/// a cleared class of finding cannot come back one call site at a time.
@Suite("Codec and lint conformance")
struct CodecAndLintConformanceTests {

    /// How many JSON codecs this package may build by hand: none. CoreKit's ``JSONCoding`` is the
    /// fleet source of truth and, since 0.24.0, carries every flavour shi-secrets needs —
    /// `numericDatesSorted` for the SBT signing bytes and `snakeCasePretty` for `hanko status --json`
    /// (obyw-one/CoreKit#72). The file that held the last two, `Codec/SecretsCodec.swift`, is deleted.
    ///
    /// This is a floor, not a ratchet to be nudged: a shape CoreKit cannot express belongs in CoreKit as
    /// a new ``JSONCodec/Flavour``, so raising this number is the thing it exists to prevent.
    static let handBuiltCodecPin = 0

    /// Files that may still silence a fleet rule, with the count each may hold. `SecretsPaths` declares the
    /// shikki home for a daemon that deliberately does not link ``ShikkiPluginAPI``, so the name is spelled
    /// once there and `shikkiFolderMatchesTheFleetTree` proves it has not drifted from the fleet's own tree.
    static let lintSilencePins: [String: Int] = [
        "Sources/ShiSecretsKit/Paths/SecretsPaths.swift": 1,
    ]

    @Test("no file in this package builds a JSON codec by hand")
    func theHandBuiltCodecCountIsZero() throws {
        let built = try Self.scan { line in
            line.contains("JSONEncoder" + "()") || line.contains("JSONDecoder" + "()")
        }
        let report = "this package builds \(built.count) JSON codecs by hand, pinned at "
            + "\(Self.handBuiltCodecPin). A shape CoreKit cannot express belongs in CoreKit as a "
            + "JSONCodec.Flavour, not here:\n" + built.map(\.description).joined(separator: "\n")
        #expect(built.count == Self.handBuiltCodecPin, "\(report)")
    }

    @Test("no file silences more fleet rules than its pin")
    func lintSilenceNeverRises() throws {
        let found = try Self.scan { $0.contains("swiftlint" + ":disable") }
        var risen: [String] = []
        for (file, hits) in Dictionary(grouping: found, by: \.file).sorted(by: { $0.key < $1.key }) {
            let pin = Self.lintSilencePins[file] ?? 0
            if hits.count > pin {
                risen.append("\(file): \(hits.count) silenced, pinned at \(pin)")
            }
        }
        #expect(risen.isEmpty, "fix the finding instead of silencing the rule:\n\(risen.joined(separator: "\n"))")
    }

    @Test("no pin sits above the silences it counts")
    func lintSilencePinsAreNotSlack() throws {
        let found = try Self.scan { $0.contains("swiftlint" + ":disable") }
        let counted = Dictionary(grouping: found, by: \.file).mapValues(\.count)
        var slack: [String] = []
        for (file, pin) in Self.lintSilencePins.sorted(by: { $0.key < $1.key }) where (counted[file] ?? 0) < pin {
            slack.append("\(file): pinned at \(pin), holds \(counted[file] ?? 0)")
        }
        #expect(slack.isEmpty, "lower the pin to what the code now does:\n\(slack.joined(separator: "\n"))")
    }

    @Test("the spelled shikki folder is the fleet tree's own name")
    func shikkiFolderMatchesTheFleetTree() {
        #expect(SecretsPaths.shikkiFolder == ShikkiTree.homeDirectoryName.rawValue)
    }

    // MARK: - Measurement

    /// One hit: the repository-relative path and the 1-based line it sits on.
    struct Hit: CustomStringConvertible, Sendable {
        let file: String
        let line: Int
        var description: String { "\(file):\(line)" }
    }

    /// This file carries both needles as text, so it is read out of its own measurement; splitting the needles
    /// keeps them out of a grep of the tree as well.
    private static let selfName = "CodecAndLintConformanceTests.swift"

    private static let root = TestPackagePaths.packageRoot()

    /// Every line of every Swift file under `Sources/` and `Tests/` that `matches`, this file excepted.
    static func scan(_ matches: (String) -> Bool) throws -> [Hit] {
        var hits: [Hit] = []
        for tree in ["Sources", "Tests"] {
            let base = root.appending(path: tree)
            guard let walk = FileManager.default.enumerator(at: base, includingPropertiesForKeys: nil) else {
                throw CocoaError(.fileReadNoSuchFile)
            }
            for case let url as URL in walk where url.pathExtension == "swift" {
                guard url.lastPathComponent != selfName else { continue }
                let relative = url.pathComponents.dropFirst(root.pathComponents.count)
                    .joined(separator: PathVocabulary.wireSeparator)
                for (index, line) in try String(contentsOf: url, encoding: .utf8)
                    .components(separatedBy: "\n").enumerated() where matches(line) {
                    hits.append(Hit(file: relative, line: index + 1))
                }
            }
        }
        return hits
    }
}
