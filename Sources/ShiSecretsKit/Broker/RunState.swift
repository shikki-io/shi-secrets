import Foundation

/// The home directory the broker keeps its files under.
///
/// `$HOME` first: on macOS `NSHomeDirectory()` ignores it, so a test broker
/// launched with a sandbox `HOME` would otherwise write into the real one.
public enum BrokerHome {
    public static func path(environment: [String: String] = ProcessInfo.processInfo.environment) -> String {
        if let home = environment["HOME"], !home.isEmpty { return home }
        return NSHomeDirectory()
    }
}

/// Persisted record of why the daemon is sealed, read by `shi secrets status`.
public struct SealedState: Codable, Equatable, Sendable {
    public let reason: String
    public let since: Date
    public let attempts: Int

    public init(reason: String, since: Date, attempts: Int) {
        self.reason = reason
        self.since = since
        self.attempts = attempts
    }

    /// `~/.shikki/run/secrets-brokerd.sealed`.
    public static func defaultURL(home: String = BrokerHome.path()) -> URL {
        URL(fileURLWithPath: home).appendingPathComponent(".shikki/run/secrets-brokerd.sealed")
    }

    public func write(to url: URL) throws { try RunStateFile.write(self, to: url) }
    public static func read(from url: URL) -> SealedState? { RunStateFile.read(SealedState.self, from: url) }
    public static func clear(at url: URL) { try? FileManager.default.removeItem(at: url) }
}

/// Why and when the daemon last stopped, written on every shutdown.
public struct LastExit: Codable, Equatable, Sendable {
    public let at: Date
    /// The sender line the daemon logged, e.g. "stop requested by SIGTERM from pid 1 (/sbin/launchd)".
    public let summary: String

    public init(at: Date, summary: String) {
        self.at = at
        self.summary = summary
    }

    /// `~/.shikki/run/secrets-brokerd.lastexit`.
    public static func defaultURL(home: String = BrokerHome.path()) -> URL {
        URL(fileURLWithPath: home).appendingPathComponent(".shikki/run/secrets-brokerd.lastexit")
    }

    public func write(to url: URL) throws { try RunStateFile.write(self, to: url) }
    public static func read(from url: URL) -> LastExit? { RunStateFile.read(LastExit.self, from: url) }
}

enum RunStateFile {
    static func write<T: Encodable>(_ value: T, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(value).write(to: url, options: .atomic)
    }

    static func read<T: Decodable>(_ type: T.Type, from url: URL) -> T? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(type, from: data)
    }
}

/// Everything `shi secrets status` prints, as data, so the text and the JSON
/// come from one value and a test can pin both.
public struct SecretsStatusReport: Codable, Equatable, Sendable {
    public let brokerSocket: String
    public let brokerReachable: Bool
    public let backendReachable: Bool
    /// nil when the broker could not be asked.
    public let locked: Bool?
    public let lockReason: String?
    public let custodyBackend: String?
    public let sealed: SealedState?
    public let lastExit: LastExit?
    public let rotation: RotationHeartbeat?

    public init(
        brokerSocket: String,
        brokerReachable: Bool,
        backendReachable: Bool,
        locked: Bool?,
        lockReason: String?,
        custodyBackend: String?,
        sealed: SealedState?,
        lastExit: LastExit?,
        rotation: RotationHeartbeat?
    ) {
        self.brokerSocket = brokerSocket
        self.brokerReachable = brokerReachable
        self.backendReachable = backendReachable
        self.locked = locked
        self.lockReason = lockReason
        self.custodyBackend = custodyBackend
        self.sealed = sealed
        self.lastExit = lastExit
        self.rotation = rotation
    }

    private static func stamp(_ date: Date) -> String { ISO8601DateFormatter().string(from: date) }

    /// Human text, one fact per line. Never contains a secret.
    public func lines() -> [String] {
        var out: [String] = []
        out.append("Broker socket : \(brokerSocket)")
        out.append("Broker        : \(brokerReachable ? "reachable" : "UNREACHABLE")")
        out.append("Backend       : \(backendReachable ? "reachable" : "UNREACHABLE")")
        switch locked {
        case .some(true):
            let why = lockReason.map { " (\($0))" } ?? ""
            out.append("Vault         : LOCKED\(why)")
        case .some(false):
            out.append("Vault         : unlocked\(custodyBackend.map { " via \($0)" } ?? "")")
        case .none:
            out.append("Vault         : unknown (broker not answering)")
        }
        if let sealed {
            out.append("Sealed        : since \(Self.stamp(sealed.since)), \(sealed.attempts) attempt(s): \(sealed.reason)")
        }
        if let lastExit {
            out.append("Last exit     : \(lastExit.summary) at \(Self.stamp(lastExit.at))")
        } else {
            out.append("Last exit     : none recorded")
        }
        if let rotation {
            if let lastRun = rotation.lastRun {
                let result = rotation.lastOk == true ? "ok" : "FAILED\(rotation.lastError.map { ": \($0)" } ?? "")"
                out.append("Rotation      : \(rotation.scheduledJobs) job(s) on a clock, last run \(Self.stamp(lastRun)) \(result)")
            } else {
                out.append("Rotation      : \(rotation.scheduledJobs) job(s) on a clock, never run yet")
            }
        } else {
            out.append("Rotation      : unknown (broker not answering)")
        }
        return out
    }

    /// Stable JSON for `--json`: sorted keys, snake_case, ISO-8601 dates.
    public func json() -> String {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        guard let data = try? encoder.encode(self), let text = String(data: data, encoding: .utf8) else { return "{}" }
        return text
    }
}
