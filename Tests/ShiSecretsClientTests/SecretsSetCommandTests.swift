import Foundation
import Testing
@testable import ShiSecrets

/// `shi secrets set` reads the value whole, from stdin or a file, and never prints it back.
@Suite("shi secrets set: the value")
struct SecretsSetCommandTests {

    /// Built from parts so no scanner mistakes the fixture for a key.
    private static let pem: String = {
        let edge = String(repeating: "-", count: 5)
        let kind = "RSA " + "PRIVATE " + "KEY"
        return (["\(edge)BEGIN \(kind)\(edge)"] + (1...8).map { "line\($0)notakeyAAAA" } + ["\(edge)END \(kind)\(edge)"])
            .joined(separator: "\n")
    }()

    @Test("<uri>=<value> keeps a value that starts with dashes")
    func inlineDashValue() throws {
        let command = try SecretsSetCommand.parse(args: ["shi-secret://ci/key=\(Self.pem)"])

        #expect(command.uri == "shi-secret://ci/key")
        #expect(command.source == .inline(Self.pem))
    }

    @Test("--stdin, <uri>=- and --from-file choose their source")
    func sources() throws {
        #expect(try SecretsSetCommand.parse(args: ["u", "--stdin"]).source == .standardInput)
        #expect(try SecretsSetCommand.parse(args: ["u=-"]).source == .standardInput)
        #expect(try SecretsSetCommand.parse(args: ["u=-", "--stdin"]).source == .standardInput)
        #expect(try SecretsSetCommand.parse(args: ["u", "--from-file", "/k.pem"]).source == .file("/k.pem"))
        #expect(try SecretsSetCommand.parse(args: ["--json", "u=v"]).json)
    }

    @Test("a call with no value, two values or no path is refused")
    func refusals() {
        #expect(throws: SecretsSetCommand.Refusal.noURI) { try SecretsSetCommand.parse(args: []) }
        #expect(throws: SecretsSetCommand.Refusal.noValue) { try SecretsSetCommand.parse(args: ["u"]) }
        #expect(throws: SecretsSetCommand.Refusal.severalSources) { try SecretsSetCommand.parse(args: ["u=v", "--stdin"]) }
        #expect(throws: SecretsSetCommand.Refusal.fromFileNeedsPath) { try SecretsSetCommand.parse(args: ["u", "--from-file"]) }
        #expect(throws: SecretsSetCommand.Refusal.unexpectedArguments(count: 1)) {
            try SecretsSetCommand.parse(args: ["u=v", Self.pem])
        }
    }

    @Test("standard input is read whole: every line of a PEM, minus the final newline")
    func stdinKeepsEveryLine() throws {
        let value = try SecretsSetCommand.value(from: .standardInput, standardInput: { Data((Self.pem + "\n").utf8) })

        #expect(value == Self.pem)
        #expect(value.split(separator: "\n").count == 10)
    }

    @Test("a file is read whole, and a CRLF ending is removed once")
    func fileAndCRLF() throws {
        let file = try SecretsSetCommand.value(from: .file("/k"), readFile: { _ in Data((Self.pem + "\n").utf8) })
        let crlf = try SecretsSetCommand.value(from: .standardInput, standardInput: { Data("a\r\nb\r\n".utf8) })

        #expect(file == Self.pem)
        #expect(crlf == "a\r\nb")
    }

    @Test("an empty value, an unreadable file and binary input are refused")
    func badValues() {
        #expect(throws: SecretsSetCommand.Refusal.empty) { try SecretsSetCommand.value(from: .standardInput, standardInput: { Data("\n".utf8) }) }
        #expect(throws: SecretsSetCommand.Refusal.empty) { try SecretsSetCommand.value(from: .inline("")) }
        #expect(throws: SecretsSetCommand.Refusal.unreadable(path: "/missing")) {
            try SecretsSetCommand.value(from: .file("/missing"), readFile: { _ in throw CocoaError(.fileNoSuchFile) })
        }
        #expect(throws: SecretsSetCommand.Refusal.notText(bytes: 2)) {
            try SecretsSetCommand.value(from: .standardInput, standardInput: { Data([0xFF, 0xFE]) })
        }
    }

    @Test("no refusal and no scrubbed message carries the value")
    func nothingEchoed() {
        let refusals: [SecretsSetCommand.Refusal] = [
            .noURI, .noValue, .severalSources, .fromFileNeedsPath, .unexpectedArguments(count: 2),
            .empty, .unreadable(path: "/k.pem"), .notText(bytes: 3),
        ]
        for refusal in refusals {
            #expect(!refusal.description.contains("BEGIN"))
        }

        let scrubbed = SecretsSetCommand.scrub("rejected \(Self.pem) by the broker", secret: Self.pem)

        #expect(!scrubbed.contains("BEGIN"))
        #expect(scrubbed.contains("<\(Self.pem.utf8.count) bytes>"))
    }
}
