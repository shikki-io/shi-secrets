import Foundation

/// What a `set` call asks for: a target, and where its value comes from.
///
/// The one reader behind every `set` surface (the `shi secrets` plugin and the
/// `shi secret` CLI). A value is never put in an error: a refusal names the
/// problem and the size, `scrub` removes the value from any message built
/// elsewhere.
public struct SecretSetInput: Equatable, Sendable {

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

    public let target: String
    public let source: Source
    public let json: Bool

    public init(target: String, source: Source, json: Bool = false) {
        self.target = target
        self.source = source
        self.json = json
    }

    /// The input a `set` call asks for. `args` are the words after `set`.
    ///
    /// `positionalValue` also accepts `<target> <value>` as two words, the form the
    /// `shi secret` CLI has always taken. A value after `--` or starting with dashes
    /// is a value, never an option.
    public static func parse(args: [String], positionalValue: Bool = false) throws(Refusal) -> SecretSetInput {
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
        let extraWords = words.count - 1
        let positional: String? = positionalValue && extraWords == 1 ? words[1] : nil
        guard extraWords == 0 || positional != nil else { throw .unexpectedArguments(count: extraWords) }

        let target: String
        var inline: String?
        if let equals = word.firstIndex(of: "=") {
            target = String(word[..<equals])
            inline = String(word[word.index(after: equals)...])
        } else {
            target = word
        }
        if positional != nil, inline != nil { throw .severalSources }
        inline = inline ?? positional
        var sources: [Source] = []
        for source in [inline.map { $0 == "-" ? Source.standardInput : .inline($0) },
                       readsStandardInput ? .standardInput : nil,
                       file.map { .file($0) }] {
            if let source, !sources.contains(source) { sources.append(source) }
        }
        switch sources.count {
        case 0: throw .noValue
        case 1: return SecretSetInput(target: target, source: sources[0], json: json)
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

    /// `message` with every occurrence of `secret` replaced by its size. The value is
    /// also removed in the form a debug print gives it, newlines and quotes escaped, so a
    /// multi-line key cannot slip through inside an error's payload.
    public static func scrub(_ message: String, secret: String) -> String {
        guard !secret.isEmpty else { return message }
        let placeholder = "<\(secret.utf8.count) bytes>"
        let escaped = secret
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
            .replacingOccurrences(of: "\t", with: "\\t")
        var scrubbed = message.replacingOccurrences(of: secret, with: placeholder)
        if escaped != secret {
            scrubbed = scrubbed.replacingOccurrences(of: escaped, with: placeholder)
        }
        return scrubbed
    }
}
