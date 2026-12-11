import Foundation
@testable import ShiSecretsCLI
import ShiSecretsClient
import ShiSecretsKit
import Testing

@Suite("shi secret set reads its value whole and never prints it")
struct SecretSetValueInputTests {

    /// A multi-line PEM built from pieces so no key-shaped literal sits in the source.
    private static let pem: String = {
        let edge = String(repeating: "-", count: 5)
        let kind = ["PRIVATE", "KEY"].joined(separator: " ")
        return (["\(edge)BEGIN \(kind)\(edge)"] + (1...6).map { "line\($0)notakeyAAAA" } + ["\(edge)END \(kind)\(edge)"])
            .joined(separator: "\n")
    }()

    private func command(
        _ client: RecordingBrokerClient,
        standardInput: @escaping @Sendable () -> Data = { Data() },
        readFile: @escaping @Sendable (String) throws -> Data = { _ in Data() }
    ) -> SecretCommand {
        SecretCommand(client: client, footerContextProvider: { _ in nil }, standardInput: standardInput, readFile: readFile)
    }

    @Test("a value that starts with dashes is a value, in both argument forms")
    func dashValues() async throws {
        let client = RecordingBrokerClient()
        let cmd = command(client)

        _ = try await cmd.run(subcommand: .set, args: ["A", "-----BEGIN"])
        _ = try await cmd.run(subcommand: .set, args: ["B=--not-an-option"])

        let calls = await client.setCalls
        #expect(calls.map(\.name) == ["A", "B"])
        #expect(calls.map(\.value) == ["-----BEGIN", "--not-an-option"])
    }

    @Test("--stdin keeps every line of a PEM and loses only the final newline")
    func stdinPEM() async throws {
        let client = RecordingBrokerClient()
        let pem = Self.pem
        let cmd = command(client, standardInput: { Data((pem + "\n").utf8) })

        let out = try await cmd.run(subcommand: .set, args: ["KEY", "--stdin"])

        #expect(await client.setCalls.first?.value == pem)
        #expect(out.stdout == "set KEY OK (\(pem.utf8.count) bytes)\n")
    }

    @Test("NAME=- reads standard input too")
    func dashMeansStdin() async throws {
        let client = RecordingBrokerClient()
        let cmd = command(client, standardInput: { Data("from-stdin\n".utf8) })

        _ = try await cmd.run(subcommand: .set, args: ["KEY=-"])

        #expect(await client.setCalls.first?.value == "from-stdin")
    }

    @Test("--from-file keeps a PEM whole and a CRLF ending is removed once")
    func fromFilePEM() async throws {
        let client = RecordingBrokerClient()
        let pem = Self.pem
        let cmd = command(client, readFile: { path in
            #expect(path == "/k.pem")
            return Data((pem + "\r\n").utf8)
        })

        _ = try await cmd.run(subcommand: .set, args: ["KEY", "--from-file", "/k.pem"])

        #expect(await client.setCalls.first?.value == pem)
    }

    @Test("a refused call names the problem and carries no value")
    func refusalsCarryNoValue() async {
        let client = RecordingBrokerClient()
        let pem = Self.pem
        let cmd = command(client)

        for args in [["KEY"], ["KEY", pem, "extra"], ["KEY=\(pem)", "--stdin"], ["KEY", "--from-file"]] {
            do {
                _ = try await cmd.run(subcommand: .set, args: args)
                Issue.record("\(args.count) words should have been refused")
            } catch {
                #expect(!"\(error)".contains("line1notakey"))
                guard case SecretCommandError.invalidInput = error else {
                    Issue.record("expected invalidInput, got \(error)")
                    continue
                }
            }
        }
        #expect(await client.setCalls.isEmpty)
    }

    @Test("an empty value and an unreadable file are refused and nothing is stored")
    func emptyAndUnreadable() async {
        let client = RecordingBrokerClient()
        let cmd = command(client, standardInput: { Data("\n".utf8) }, readFile: { _ in throw CocoaError(.fileNoSuchFile) })

        for args in [["KEY", "--stdin"], ["KEY", "--from-file", "/missing"]] {
            do {
                _ = try await cmd.run(subcommand: .set, args: args)
                Issue.record("should have been refused")
            } catch {
                guard case SecretCommandError.invalidInput = error else {
                    Issue.record("expected invalidInput, got \(error)")
                    continue
                }
            }
        }
        #expect(await client.setCalls.isEmpty)
    }

    @Test("a broker failure that echoes the value is scrubbed down to its size")
    func brokerErrorIsScrubbed() async {
        let client = RecordingBrokerClient()
        let pem = Self.pem
        await client.failSets(with: .brokerError(code: -32603, message: "cannot store \(pem) here"))
        let cmd = command(client, standardInput: { Data(pem.utf8) })

        do {
            _ = try await cmd.run(subcommand: .set, args: ["KEY", "--stdin"])
            Issue.record("the broker refused")
        } catch let SecretCommandError.setFailed(message) {
            #expect(!message.contains("line1notakey"))
            #expect(message.contains("<\(pem.utf8.count) bytes>"))
        } catch {
            Issue.record("expected setFailed, got \(error)")
        }
    }

    @Test("a locked or logged-out vault keeps its named state")
    func vaultAuthStateSurvives() async {
        let client = RecordingBrokerClient()
        await client.failSets(with: .vaultAuthRequired(.locked))
        let cmd = command(client)

        do {
            _ = try await cmd.run(subcommand: .set, args: ["KEY=value"])
            Issue.record("the vault is locked")
        } catch let error as BrokerClientError {
            #expect(error.vaultAuthRequired == .locked)
        } catch {
            Issue.record("expected the vault-auth error, got \(error)")
        }
    }

    @Test("scrub also removes the value as a debug print escapes it")
    func scrubRemovesTheEscapedForm() {
        let pem = Self.pem
        let printed = "\(BrokerClientError.brokerError(code: 1, message: pem))"
        #expect(printed.contains("line1notakey"))

        let scrubbed = SecretSetInput.scrub(printed, secret: pem)

        #expect(!scrubbed.contains("line1notakey"))
        #expect(scrubbed.contains("<\(pem.utf8.count) bytes>"))
    }
}
