import CoreKit
import Foundation
import ShellKit
import ShiSecretsClient
import ShiSecretsKit

/// Moves the Mac's daemon from the legacy launchd job to `io.shikki.hankod`.
///
/// The new job keeps the legacy arguments, so the socket path does not change and
/// no client needs reconfiguring. If the new daemon does not answer, the legacy
/// job is loaded again and its plist is left where it was.
public struct HankoCutover: Sendable {

    public static let label = "io.shikki.hankod"

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case legacyPlistMissing(String)
        case hankodMissing(String)
        case rolledBack(String)
        case rollbackFailed(String)

        public var description: String {
            switch self {
            case .legacyPlistMissing(let path): "nothing to cut over: no legacy plist at \(path)"
            case .hankodMissing(let path): "hankod is not installed at \(path); nothing was changed"
            case .rolledBack(let why): "cut-over undone, the legacy daemon is loaded again: \(why)"
            case .rollbackFailed(let why): "cut-over failed AND the legacy daemon did not load again: \(why)"
            }
        }
    }

    private struct LegacyJob: Decodable {
        let programArguments: [String]
        let environmentVariables: [String: String]?
        let standardOutPath: String?
        let standardErrorPath: String?

        enum CodingKeys: String, CodingKey {
            case programArguments = "ProgramArguments"
            case environmentVariables = "EnvironmentVariables"
            case standardOutPath = "StandardOutPath"
            case standardErrorPath = "StandardErrorPath"
        }
    }

    public struct Job: Codable, Sendable, Equatable {
        public let label: String
        public let programArguments: [String]
        public let environmentVariables: [String: String]?
        public let keepAlive: Bool
        public let runAtLoad: Bool
        public let throttleInterval: Int
        public let standardOutPath: String?
        public let standardErrorPath: String?

        public init(
            label: String,
            programArguments: [String],
            environmentVariables: [String: String]?,
            keepAlive: Bool,
            runAtLoad: Bool,
            throttleInterval: Int,
            standardOutPath: String?,
            standardErrorPath: String?
        ) {
            self.label = label
            self.programArguments = programArguments
            self.environmentVariables = environmentVariables
            self.keepAlive = keepAlive
            self.runAtLoad = runAtLoad
            self.throttleInterval = throttleInterval
            self.standardOutPath = standardOutPath
            self.standardErrorPath = standardErrorPath
        }

        enum CodingKeys: String, CodingKey {
            case label = "Label"
            case programArguments = "ProgramArguments"
            case environmentVariables = "EnvironmentVariables"
            case keepAlive = "KeepAlive"
            case runAtLoad = "RunAtLoad"
            case throttleInterval = "ThrottleInterval"
            case standardOutPath = "StandardOutPath"
            case standardErrorPath = "StandardErrorPath"
        }
    }

    public typealias Launchctl = @Sendable ([String]) async -> Int32

    private let home: String
    private let hankod: String
    private let uid: uid_t
    private let launchctl: Launchctl
    private let isServing: @Sendable () async -> Bool

    public init(
        home: String,
        hankod: String,
        uid: uid_t,
        launchctl: @escaping Launchctl,
        isServing: @escaping @Sendable () async -> Bool
    ) {
        self.home = home
        self.hankod = hankod
        self.uid = uid
        self.launchctl = launchctl
        self.isServing = isServing
    }

    private var legacyPlist: String { BrokerdLaunchPlan.canonicalPlist(home: home) }
    private var newPlist: String { BrokerdLaunchPlan.canonicalPlist(home: home, label: Self.label) }

    /// The job that replaces the legacy one. Reads, writes nothing.
    public func job() throws -> Job {
        guard let data = FileManager.default.contents(atPath: legacyPlist) else {
            throw Failure.legacyPlistMissing(legacyPlist)
        }
        guard FileManager.default.isExecutableFile(atPath: hankod) else {
            throw Failure.hankodMissing(hankod)
        }
        let legacy = try PropertyListDecoder().decode(LegacyJob.self, from: data)
        return Job(
            label: Self.label,
            programArguments: [hankod] + legacy.programArguments.dropFirst(),
            environmentVariables: legacy.environmentVariables,
            keepAlive: true,
            runAtLoad: true,
            throttleInterval: 10,
            standardOutPath: legacy.standardOutPath,
            standardErrorPath: legacy.standardErrorPath
        )
    }

    /// What `apply` would do, for the dry run.
    public func plan() throws -> [String] {
        let job = try job()
        return [
            "write \(newPlist) running: \(job.programArguments.joined(separator: " "))",
            "unload \(BrokerdLaunchPlan.label)",
            "load \(Self.label) and wait for it to answer; on failure load the legacy job again",
            "rename \(legacyPlist) to a .RETIRED copy",
        ]
    }

    /// Returns the path the legacy plist was renamed to.
    public func apply(now: Date = Date()) async throws -> String {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .xml
        let target = URL(filePath: newPlist)
        try encoder.encode(try job()).write(to: target, options: .atomic)

        let domain = BrokerdLaunchPlan.domain(uid: uid)
        _ = await launchctl(["bootout", BrokerdLaunchPlan.target(uid: uid)])
        let loaded = await launchctl(["bootstrap", domain, newPlist])
        var serving = false
        if loaded == 0 { serving = await isServing() }
        guard serving else {
            let why = loaded == 0 ? "hankod did not answer" : "launchctl bootstrap exited \(loaded)"
            _ = await launchctl(["bootout", BrokerdLaunchPlan.target(uid: uid, label: Self.label)])
            try? FileManager.default.removeItem(at: target)
            guard await launchctl(["bootstrap", domain, legacyPlist]) == 0 else {
                throw Failure.rollbackFailed(why)
            }
            throw Failure.rolledBack(why)
        }

        BrokerdLaunchPlan.retireStaleCopy(home: home, now: now)
        let retired = legacyPlist + ".RETIRED-\(Int(now.timeIntervalSince1970))"
        try FileManager.default.moveItem(atPath: legacyPlist, toPath: retired)
        return retired
    }

    /// `hanko cutover [--apply]` against this Mac.
    public static func runCommand(apply: Bool, brokerSocket: String) async -> Int32 {
        let cutover = HankoCutover(
            home: NSHomeDirectory(),
            hankod: SecretsPaths.installedBinary("hankod", home: NSHomeDirectory()).path,
            uid: getuid(),
            launchctl: { arguments in
                guard let process = try? DetachedProcess(["launchctl"] + arguments) else { return 127 }
                return await process.exitCode()
            },
            isServing: {
                let client = ProductionBrokerClient(socket: SocketConnection(socketPath: brokerSocket))
                for _ in 0..<60 {
                    if (try? await client.vaultStatus()) != nil { return true }
                    try? await SystemKernelClock().sleep(for: 0.5)
                }
                return false
            }
        )
        do {
            guard apply else {
                print("dry run, nothing changed. `hanko cutover --apply` would:")
                try cutover.plan().forEach { print("  - \($0)") }
                return 0
            }
            let retired = try await cutover.apply()
            print("cut over to \(label); legacy plist kept as \(retired)")
            return 0
        } catch {
            fputs("ERROR: \(error)\n", stderr)
            return 1
        }
    }
}
