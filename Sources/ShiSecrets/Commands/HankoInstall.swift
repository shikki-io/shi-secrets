import Foundation
import ShiSecretsClient
import ShiSecretsKit

/// Puts the hanko binaries into `~/.shikki/bin`, where `hanko cutover` looks for them.
///
/// The daemon core is not copied: it is the running daemon, and the shikki
/// installer owns it. `hankod` only needs to find it beside itself.
public struct HankoInstall: Sendable {

    public static let binaries = ["hankod", "hanko", "hanko-mcp"]

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case notBuilt(String)
        case noDaemonCore(String)
        case alreadyInPlace(String)
        case copyFailed(String)

        public var description: String {
            switch self {
            case .notBuilt(let path):
                "no executable at \(path); build it first, or pass --from <build directory>. Nothing was changed"
            case .noDaemonCore(let directory):
                "no daemon core in \(directory) (\(HankoDaemon.coreNames.joined(separator: " or "))); "
                    + "install the broker first. Nothing was changed"
            case .alreadyInPlace(let directory):
                "the source is the install directory \(directory); pass --from <build directory>"
            case .copyFailed(let detail):
                "install stopped: \(detail)"
            }
        }
    }

    public struct Step: Sendable, Equatable {
        public let source: URL
        public let destination: URL
    }

    private let source: URL
    private let home: String

    public init(source: URL, home: String) {
        self.source = source
        self.home = home
    }

    /// The copies `apply` would make. Reads, writes nothing.
    public func plan() throws(Failure) -> [Step] {
        let steps = Self.binaries.map { name in
            Step(source: source.appending(component: name), destination: SecretsPaths.installedBinary(name, home: home))
        }
        let installDirectory = SecretsPaths.installedBinary(Self.binaries[0], home: home).deletingLastPathComponent()
        guard source.standardizedFileURL.path != installDirectory.standardizedFileURL.path else {
            throw .alreadyInPlace(installDirectory.path)
        }
        if let missing = steps.first(where: { !FileManager.default.isExecutableFile(atPath: $0.source.path) }) {
            throw .notBuilt(missing.source.path)
        }
        guard HankoDaemon.core(beside: steps[0].destination) != nil else {
            throw .noDaemonCore(installDirectory.path)
        }
        return steps
    }

    /// Copies each binary atomically, replacing an earlier install.
    @discardableResult
    public func apply() throws(Failure) -> [Step] {
        let steps = try plan()
        for step in steps {
            do {
                try Data(contentsOf: step.source).write(to: step.destination, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: step.destination.path)
            } catch {
                throw .copyFailed("\(step.destination.path): \(error)")
            }
        }
        return steps
    }

    /// `hanko install [--from <directory>] [--apply]`.
    public static func runCommand(arguments: [String], home: String = NSHomeDirectory()) -> Int32 {
        let from: URL
        if let flag = arguments.firstIndex(of: "--from") {
            guard arguments.indices.contains(flag + 1) else {
                fputs("Usage: hanko install [--from <build directory>] [--apply]\n", stderr)
                return 1
            }
            from = URL(filePath: arguments[flag + 1])
        } else if let own = Bundle.main.executableURL {
            from = own.deletingLastPathComponent()
        } else {
            fputs("ERROR: cannot tell where this binary is; pass --from <build directory>\n", stderr)
            return 1
        }
        let install = HankoInstall(source: from, home: home)
        let apply = arguments.contains("--apply")
        do {
            let steps = apply ? try install.apply() : try install.plan()
            print(apply ? "installed:" : "dry run, nothing changed. `hanko install --apply` would copy:")
            steps.forEach { print("  \($0.source.path) -> \($0.destination.path)") }
            return 0
        } catch {
            fputs("ERROR: \(error)\n", stderr)
            return 1
        }
    }
}
