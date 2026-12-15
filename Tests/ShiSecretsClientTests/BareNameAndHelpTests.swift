import Foundation
import Testing
@testable import ShiSecrets
import ShiSecretsKit

@Suite("Bare names and --help")
struct BareNameAndHelpTests {

    @Test("a bare name is a name-only reference with no namespace")
    func bareNameOnly() throws {
        let uri = try ShiSecretURI.parse("ci-woodpecker-agent-secret")
        #expect(uri.namespace == nil)
        #expect(uri.key == "ci-woodpecker-agent-secret")
        #expect(uri.qualifiedKey == "ci-woodpecker-agent-secret")
        #expect(uri.description == "shi-secret://ci-woodpecker-agent-secret")
    }

    @Test("a bare name with a dot stays one name")
    func bareNameWithDots() throws {
        #expect(try ShiSecretURI.parse("idmsa.apple.com").qualifiedKey == "idmsa.apple.com")
    }

    @Test("a bare namespace/key is the same reference as its shi-secret:// form")
    func bareNamespaceKey() throws {
        let bare = try ShiSecretURI.parse("backup/restic-nuc-dev")
        let full = try ShiSecretURI.parse("shi-secret://backup/restic-nuc-dev")
        #expect(bare == full)
        #expect(bare.namespace == "backup")
        #expect(bare.qualifiedKey == "backup/restic-nuc-dev")
    }

    @Test("shi-secret://<name> with no slash is a name-only reference")
    func schemeWithName() throws {
        let uri = try ShiSecretURI.parse("shi-secret://ci-token")
        #expect(uri.namespace == nil)
        #expect(uri.qualifiedKey == "ci-token")
    }

    @Test("a flag is never a name")
    func flagIsNotAName() {
        #expect(throws: ShiSecretURI.ParseError.malformedURI(raw: "--help")) { _ = try ShiSecretURI.parse("--help") }
        #expect(throws: ShiSecretURI.ParseError.malformedURI(raw: "-h")) { _ = try ShiSecretURI.parse("-h") }
    }

    @Test("other schemes and vault:// are still refused, and so are empties")
    func stillRefused() {
        #expect(throws: ShiSecretURI.ParseError.unsupportedScheme(scheme: "https")) { _ = try ShiSecretURI.parse("https://x/y") }
        #expect(throws: ShiSecretURI.ParseError.self) { _ = try ShiSecretURI.parse("vault://a/b") }
        #expect(throws: ShiSecretURI.ParseError.emptyNamespace) { _ = try ShiSecretURI.parse("") }
        #expect(throws: ShiSecretURI.ParseError.emptyNamespace) { _ = try ShiSecretURI.parse("shi-secret://") }
        #expect(throws: ShiSecretURI.ParseError.emptyKey) { _ = try ShiSecretURI.parse("ns/") }
    }

    @Test("--help prints the usage for each reference verb and is not parsed as a reference")
    func helpPerVerb() {
        for verb in VerbUsage.allCases {
            let text = VerbUsage.requested(subVerb: verb.rawValue, args: ["--help"])
            #expect(text?.hasPrefix("Usage: hanko \(verb.rawValue)") == true)
            #expect(VerbUsage.requested(subVerb: verb.rawValue, args: ["-h"]) == text)
        }
        #expect(VerbUsage.requested(subVerb: "secrets-to-env", args: ["--help"])?.contains("to-env") == true)
    }

    @Test("a normal call and other verbs get no help text")
    func noHelpOtherwise() {
        #expect(VerbUsage.requested(subVerb: "get", args: ["backup/x"]) == nil)
        #expect(VerbUsage.requested(subVerb: "get", args: []) == nil)
        #expect(VerbUsage.requested(subVerb: "list", args: ["--help"]) == nil)
    }

    @Test("execute prints help and exits 0 without a broker")
    func executeHelp() async throws {
        let code = try await ShiSecretsPlugin.execute(subVerb: "set", args: ["--help"])
        #expect(code == 0)
    }
}
