import Foundation

/// The clock the kernel scheduler sleeps on. Production uses the system clock;
/// a test advances a `ManualKernelClock` instead of waiting.
public protocol KernelClock: Sendable {
    func now() async -> Date
    /// Returns after `seconds` have passed on this clock, or throws on cancel.
    func sleep(for seconds: TimeInterval) async throws
}

public struct SystemKernelClock: KernelClock {
    public init() {}
    public func now() async -> Date { Date() }
    public func sleep(for seconds: TimeInterval) async throws {
        try await Task.sleep(for: .seconds(seconds))
    }
}

/// The system clock with every sleep cut to at most `cap`. Only the broker's
/// `--dry-run` mode uses it, so a process test sees a real tick in seconds
/// instead of waiting for the 300 s hot interval.
public struct CappedKernelClock: KernelClock {
    private let cap: TimeInterval
    public init(cap: TimeInterval) { self.cap = cap }
    public func now() async -> Date { Date() }
    public func sleep(for seconds: TimeInterval) async throws {
        try await Task.sleep(for: .seconds(min(seconds, cap)))
    }
}

/// A clock that only moves when told to. `advance(by:)` wakes every sleeper
/// whose deadline has passed, in deadline order.
public actor ManualKernelClock: KernelClock {

    private struct Sleeper {
        let id: Int
        let deadline: Date
        let continuation: CheckedContinuation<Void, Error>
    }

    private var current: Date
    private var sleepers: [Sleeper] = []
    private var nextID = 0

    public init(start: Date = Date(timeIntervalSince1970: 1_800_000_000)) {
        self.current = start
    }

    public func now() async -> Date { current }

    public func sleep(for seconds: TimeInterval) async throws {
        let id = nextID
        nextID += 1
        let deadline = current.addingTimeInterval(seconds)
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                sleepers.append(Sleeper(id: id, deadline: deadline, continuation: continuation))
            }
        } onCancel: {
            Task { await self.cancelSleeper(id) }
        }
    }

    private func cancelSleeper(_ id: Int) {
        guard let index = sleepers.firstIndex(where: { $0.id == id }) else { return }
        sleepers.remove(at: index).continuation.resume(throwing: CancellationError())
    }

    /// Number of tasks currently waiting on this clock.
    public var sleeperCount: Int { sleepers.count }

    /// Moves time forward and releases every sleeper that is now due.
    public func advance(by seconds: TimeInterval) async {
        current = current.addingTimeInterval(seconds)
        let due = sleepers.filter { $0.deadline <= current }.sorted { $0.deadline < $1.deadline }
        sleepers.removeAll { sleeper in due.contains { $0.id == sleeper.id } }
        for sleeper in due {
            sleeper.continuation.resume()
            await Task.yield()
        }
    }
}

/// One execution of a scheduled job.
public struct JobRunRecord: Codable, Sendable, Equatable {
    public let jobId: String
    public let startedAt: Date
    public let finishedAt: Date
    public let ok: Bool
    public let error: String?

    public init(jobId: String, startedAt: Date, finishedAt: Date, ok: Bool, error: String?) {
        self.jobId = jobId
        self.startedAt = startedAt
        self.finishedAt = finishedAt
        self.ok = ok
        self.error = error
    }
}

/// What `vault.status` and `shi secrets status` show about rotation.
public struct RotationHeartbeat: Codable, Sendable, Equatable {
    /// Rotation jobs the scheduler runs on a clock.
    public let scheduledJobs: Int
    /// The most recent rotation job run, nil until one has run.
    public let lastRun: Date?
    public let lastOk: Bool?
    public let lastError: String?

    public init(scheduledJobs: Int, lastRun: Date?, lastOk: Bool?, lastError: String?) {
        self.scheduledJobs = scheduledJobs
        self.lastRun = lastRun
        self.lastOk = lastOk
        self.lastError = lastError
    }
}

/// Job run history, persisted as JSON so the heartbeat survives a restart.
public actor JobHistoryStore {

    public static let keepPerJob = 50

    private let url: URL?
    private var records: [JobRunRecord] = []

    /// `url` nil keeps the history in memory only.
    public init(url: URL?) {
        self.url = url
        if let url, let data = try? Data(contentsOf: url) {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            do {
                records = try decoder.decode([JobRunRecord].self, from: data)
            } catch {
                FileHandle.standardError.write(Data("job history unreadable, starting empty: \(error)\n".utf8))
            }
        }
    }

    /// `~/.shikki/run/secrets-job-history.json`.
    public static func defaultURL(home: String = BrokerHome.path()) -> URL {
        SecretsPaths.run("secrets-job-history.json", home: home)
    }

    public func record(_ run: JobRunRecord) {
        records.append(run)
        let ofJob = records.filter { $0.jobId == run.jobId }
        if ofJob.count > Self.keepPerJob {
            let drop = ofJob.count - Self.keepPerJob
            var dropped = 0
            records.removeAll { record in
                guard record.jobId == run.jobId, dropped < drop else { return false }
                dropped += 1
                return true
            }
        }
        persist()
    }

    public func all() -> [JobRunRecord] { records }

    public func last(jobId: String) -> JobRunRecord? {
        records.last { $0.jobId == jobId }
    }

    /// The newest run of any job whose id starts with `prefix`.
    public func last(jobIdPrefix prefix: String) -> JobRunRecord? {
        records.filter { $0.jobId.hasPrefix(prefix) }.max { $0.finishedAt < $1.finishedAt }
    }

    private func persist() {
        guard let url else { return }
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(records) {
            try? data.write(to: url, options: .atomic)
        }
    }
}
