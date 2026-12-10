// KernelStubs — minimal re-declarations of ShikkiCore kernel types needed
// by ShiSecretsKit when building as a standalone plugin outside the
// shikki monorepo.
//
// Source of truth for these types remains
// packages/ShikkiCore/Sources/ShikkiCore/Kernel/*.swift in the monorepo.
// These stubs exist ONLY to break the direct monorepo dependency while
// preserving the same protocol/enum shapes.
//
// W3 of features/shi-secrets-uri-scheme-and-plugin-extraction-2026-05-31.md.

import Foundation

/// A job the kernel can dispatch. Minimal protocol shape — extension
/// points (health, cancel) live in the full ShikkiCore version.
public protocol ShikkiKernelJob: Sendable {
    func run() async throws
}

/// Kernel scheduling primitives — interval or named event channel.
public enum Schedule: Sendable, Equatable {
    case interval(TimeInterval)
    case onEvent(String)
}

/// Per-service QoS cgroup classification.
public enum QoSTrack: String, Codable, Sendable, CaseIterable, Equatable {
    case hot
    case warm
    case cool
    case external
}

/// A registered job entry in the kernel table.
public struct JobRegistration: Sendable {
    public let id: String
    public let schedule: Schedule
    public let qos: QoSTrack
    public let job: any ShikkiKernelJob

    public init(id: String, schedule: Schedule, qos: QoSTrack, job: any ShikkiKernelJob) {
        self.id = id
        self.schedule = schedule
        self.qos = qos
        self.job = job
    }
}

/// The in-process kernel: a job registry plus a clock scheduler.
///
/// `register` only records a job. `start` is what makes interval jobs run: one
/// task per `.interval` job sleeps on the injected clock, runs the job, and
/// records the run in the history store. Event jobs (`.onEvent`) have no bus
/// in this standalone kernel and are not clocked.
public actor ShikkiKernel {

    public enum RegistrationError: Swift.Error, Sendable, Equatable {
        case duplicateId(String)
    }

    private var registry: [String: JobRegistration] = [:]
    private var tasks: [String: Task<Void, Never>] = [:]
    private var history: JobHistoryStore?

    public init() {}

    public func register(
        id: String,
        job: any ShikkiKernelJob,
        schedule: Schedule,
        qos: QoSTrack
    ) throws {
        if registry[id] != nil {
            throw RegistrationError.duplicateId(id)
        }
        registry[id] = JobRegistration(id: id, schedule: schedule, qos: qos, job: job)
    }

    public func registrations() -> [JobRegistration] {
        Array(registry.values)
    }

    public func registration(id: String) -> JobRegistration? {
        registry[id]
    }

    // MARK: - Scheduling

    /// Starts one task per interval job. Idempotent.
    public func start(clock: any KernelClock, history: JobHistoryStore) {
        guard tasks.isEmpty else { return }
        self.history = history
        for registration in registry.values {
            guard case .interval(let seconds) = registration.schedule else { continue }
            let id = registration.id
            let job = registration.job
            tasks[id] = Task {
                while !Task.isCancelled {
                    do { try await clock.sleep(for: seconds) } catch { return }
                    let started = await clock.now()
                    var failure: String?
                    do { try await job.run() } catch { failure = String(describing: error) }
                    let finished = await clock.now()
                    await history.record(JobRunRecord(
                        jobId: id, startedAt: started, finishedAt: finished,
                        ok: failure == nil, error: failure
                    ))
                }
            }
        }
    }

    /// Cancels every scheduled task.
    public func stop() {
        for task in tasks.values { task.cancel() }
        tasks = [:]
    }

    /// Number of interval jobs the scheduler is running.
    public func scheduledJobCount() -> Int { tasks.count }

    /// The rotation heartbeat: clocked rotation jobs plus the newest run.
    public func rotationHeartbeat() async -> RotationHeartbeat {
        let scheduled = tasks.keys.filter { $0.hasPrefix("secrets.rotation.") }.count
        let last = await history?.last(jobIdPrefix: "secrets.rotation.")
        return RotationHeartbeat(
            scheduledJobs: scheduled,
            lastRun: last?.finishedAt,
            lastOk: last?.ok,
            lastError: last?.error
        )
    }
}
