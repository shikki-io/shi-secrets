import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// `shi secrets set`: `<uri>=<value>`, `<uri>=-`, `<uri> --stdin` or `<uri> --from-file PATH`.
///
/// Writes through the broker. A value is never printed back, not even in an error:
/// only the name and its size.
public struct SecretsSetCommand {

    public enum Source: Equatable, Sendable {
        case inline(String)
        case standardInput
        case file(String)
    }

    /// Why a call or its value was refused. A description never carries the value.
    public enum Refusal: Error, Equatable, CustomStringConvertible {
        case noURI
        case noValue
        case severalSources
        case fromFileNeedsPath
        case unexpectedArguments(count: Int)
        case empty
        case unreadable(path: String)
        case notText(bytes: Int)

        public var description: String {
            switch self {
            case .noURI:
                return "no secret given: use <uri>=<value>, <uri> --stdin or <uri> --from-file PATH."
            case .noValue:
                return "no value given: use <uri>=<value>, --stdin or --from-file PATH."
            case .severalSources:
                return "give the value one way only: <uri>=<value>, --stdin or --from-file."
            case .fromFileNeedsPath:
                return "--from-file needs a path."
            case .unexpectedArguments(let count):
                return "\(count) unexpected argument(s); values are never printed."
            case .empty:
                return "the value is empty (0 bytes)."
            case .unreadable(let path):
                return "cannot read \(path)."
            case .notText(let bytes):
                return "the value is \(bytes) bytes and not UTF-8 text."
            }
        }
    }

    public let uri: String
    public let source: Source
    public let json: Bool

    public init(uri: String, source: Source, json: Bool = false) {
        self.uri = uri
        self.source = source
        self.json = json
    }

    /// The command a `set` call asks for. `args` are the words after `set`.
    public static func parse(args: [String]) throws(Refusal) -> SecretsSetCommand {
        var words: [String] = []
        var json = false
        var readsStandardInput = false
        var file: String?
        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--json":
                json = true
            case "--stdin":
                readsStandardInput = true
            case "--from-file":
                guard index + 1 < args.count else { throw .fromFileNeedsPath }
                index += 1
                file = args[index]
            default:
                words.append(arg)
            }
            index += 1
        }
        guard let word = words.first else { throw .noURI }
        guard words.count == 1 else { throw .unexpectedArguments(count: words.count - 1) }

        let uri: String
        var inline: String?
        if let equals = word.firstIndex(of: "=") {
            uri = String(word[..<equals])
            inline = String(word[word.index(after: equals)...])
        } else {
            uri = word
        }
        var sources: [Source] = []
        for source in [inline.map { $0 == "-" ? Source.standardInput : .inline($0) },
                       readsStandardInput ? .standardInput : nil,
                       file.map { .file($0) }] {
            if let source, !sources.contains(source) { sources.append(source) }
        }
        switch sources.count {
        case 0: throw .noValue
        case 1: return SecretsSetCommand(uri: uri, source: sources[0], json: json)
        default: throw .severalSources
        }
    }

    /// The value, whole. Standard input and files lose their one final newline and
    /// nothing else, so a multi-line key keeps every line.
    public static func value(
        from source: Source,
        standardInput: () -> Data = { FileHandle.standardInput.readDataToEndOfFile() },
        readFile: (String) throws -> Data = { try Data(contentsOf: URL(filePath: $0)) }
    ) throws(Refusal) -> String {
        let data: Data
        switch source {
        case .inline(let text):
            guard !text.isEmpty else { throw .empty }
            return text
        case .standardInput:
            data = standardInput()
        case .file(let path):
            do {
                data = try readFile(path)
            } catch {
                throw .unreadable(path: path)
            }
        }
        var bytes = Array(data)
        if bytes.suffix(2) == [13, 10] {
            bytes.removeLast(2)
        } else if bytes.last == 10 {
            bytes.removeLast()
        }
        guard let text = String(bytes: bytes, encoding: .utf8) else { throw .notText(bytes: bytes.count) }
        guard !text.isEmpty else { throw .empty }
        return text
    }

    /// `message` with every occurrence of `secret` replaced by its size.
    public static func scrub(_ message: String, secret: String) -> String {
        guard !secret.isEmpty else { return message }
        return message.replacingOccurrences(of: secret, with: "<\(secret.utf8.count) bytes>")
    }

    public func run(brokerSocket: String) async throws -> Int32 {
        let resolvedValue: String
        do {
            resolvedValue = try Self.value(from: source)
        } catch {
            fputs("ERROR: \(error)\n", stderr)
            return 1
        }

        let parsedURI: ShiSecretURI
        do {
            parsedURI = try ShiSecretURI.parse(uri)
        } catch {
            fputs("ERROR: \(Self.scrub(error.localizedDescription, secret: resolvedValue))\n", stderr)
            return 1
        }

        let client = ShiSecretsAPIClient(socket: brokerSocket)
        do {
            try await client.set(uri: parsedURI, value: resolvedValue)
            if json {
                print("{\"uri\":\"\(uri)\",\"status\":\"ok\"}")
            } else {
                fputs("set \(uri) OK (\(resolvedValue.utf8.count) bytes)\n", stderr)
            }
            return 0
        } catch {
            if let code = reportVaultAuthRequired(error, json: json) { return code }
            fputs("ERROR: \(Self.scrub(error.localizedDescription, secret: resolvedValue))\n", stderr)
            return 1
        }
    }
}
