import CoreKitTestSupport
import Foundation
import Testing
@testable import ShiSecretsKit

/// RotationSchedulerTests: rotation is proven by a clock, not assumed (R5).
///
/// A ManualKernelClock stands in for time, so one "interval" costs no waiting.
/// The vendor driver is a counting stub: the proof is that a clock tick reaches
/// the driver, writes a history row, and survives a restart.
private struct CountingDriver: SecretRotationDriver {
    let vendor: String
    let counter = Counter()
    let outcome: RotationOutcome

    init(vendor: String, outcome: RotationOutcome = .rotated) {
        self.vendor = vendor
        self.outcome = outcome
    }

    func rotate(entry: VaultEntryRef, trigger: RotationTrigger) async -> RotationOutcome {
        await counter.bump()
        return outcome
    }
}

private struct CountingJob: ShikkiKernelJob {
    let counter: Counter
    func run() async throws { await counter.bump() }
}

private actor Counter {
    private(set) var value = 0
    func bump() { value += 1 }
}

private struct FailingJob: ShikkiKernelJob {
    struct Boom: Error {}
    func run() async throws { throw Boom() }
}

@Suite("Rotation scheduler (fake clock)")
struct RotationSchedulerTests {

    private func waitFor(_ timeout: TimeInterval = 2, _ condition: () async -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await condition() { return true }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return await condition()
    }

    private func historyURL(_ scope: String) throws -> URL {
        try TestScratch.forPackage().makeScratchDir(scope: scope).appending(component: "history.json")
    }

    private let epoch = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("a tick reaches the vendor driver once, writes a history row, and cadence stops a second call")
    func tickCallsDriverOnce() async throws {
        let driver = CountingDriver(vendor: "ovh")
        let engine = RotationEngine(
            clock: RotationClock(now: { epoch }),
            drivers: DriverRegistry(drivers: [driver]),
            audit: AuditWriter(),
            seams: SeamsWriter(),
            registry: TokenRegistry()
        )
        await engine.seed(entry: VaultEntryRef(
            name: "OVH_APP_KEY", scope: "ovh/app", tier: .hot, usageState: .hot,
            lastRotated: epoch.addingTimeInterval(-86_400 * 30),
            rotationDue: epoch.addingTimeInterval(-60)
        ))
        let kernel = ShikkiKernel()
        try await kernel.register(
            id: "secrets.rotation.hot",
            job: RotationTickJob(track: .hot, engine: engine),
            schedule: .interval(300),
            qos: .hot
        )
        let clock = ManualKernelClock(start: epoch)
        let history = JobHistoryStore(url: try historyURL("rotation-scheduler-tick"))
        await kernel.start(clock: clock, history: history)
        #expect(await waitFor { await clock.sleeperCount == 1 })
        #expect((await driver.counter.value) == 0, "nothing runs before the interval elapses")

        await clock.advance(by: 300)

        #expect(await waitFor { await history.all().count == 1 })
        #expect((await driver.counter.value) == 1, "one interval, one driver call")
        let row = await history.last(jobId: "secrets.rotation.hot")
        #expect(row?.ok == true)
        #expect(row?.finishedAt == epoch.addingTimeInterval(300))
        let rotated = await engine.entry(name: "OVH_APP_KEY")
        #expect(rotated?.lastRotated == epoch, "applyRotation ran after the driver succeeded")

        #expect(await waitFor { await clock.sleeperCount == 1 })
        await clock.advance(by: 300)
        #expect(await waitFor { await history.all().count == 2 })
        #expect((await driver.counter.value) == 1, "the entry is no longer due, so the second tick does not call the vendor again")
        await kernel.stop()
    }

    @Test("a driver failure is recorded as a failed rotation and retried later, never a silent success")
    func failureIsVisible() async throws {
        let driver = CountingDriver(vendor: "ovh", outcome: .failed(reason: "vendor said no"))
        let audit = AuditWriter()
        let engine = RotationEngine(
            clock: RotationClock(now: { epoch }),
            drivers: DriverRegistry(drivers: [driver]),
            audit: audit,
            seams: SeamsWriter(),
            registry: TokenRegistry()
        )
        let before = VaultEntryRef(
            name: "OVH_APP_KEY", scope: "ovh/app", tier: .hot, usageState: .hot,
            lastRotated: epoch.addingTimeInterval(-86_400), rotationDue: epoch.addingTimeInterval(-60)
        )
        await engine.seed(entry: before)

        try await RotationTickJob(track: .hot, engine: engine).run()

        #expect((await driver.counter.value) == 1)
        #expect(await engine.entry(name: "OVH_APP_KEY")?.lastRotated == before.lastRotated, "a failed rotation leaves last_rotated alone")
        let denies = await audit.all().filter { $0.allow == .deny && $0.reason == .rotationFailed }
        #expect(denies.count == 1)
    }

    @Test("a vendor with no registered driver is a failed rotation with a seam row")
    func noDriver() async throws {
        let seams = SeamsWriter()
        let engine = RotationEngine(
            clock: RotationClock(now: { epoch }),
            drivers: DriverRegistry(),
            audit: AuditWriter(),
            seams: seams,
            registry: TokenRegistry()
        )
        await engine.seed(entry: VaultEntryRef(
            name: "BREVO_KEY", scope: "brevo/key", tier: .hot, usageState: .hot,
            lastRotated: epoch.addingTimeInterval(-86_400), rotationDue: epoch.addingTimeInterval(-60)
        ))

        try await RotationTickJob(track: .hot, engine: engine).run()

        let rows = await seams.all()
        #expect(rows.count == 1)
        #expect(rows.first?.outcome == .failed)
    }

    @Test("last_run survives a restart: a new store on the same file sees the previous run")
    func heartbeatPersists() async throws {
        let url = try historyURL("rotation-scheduler-persist")
        let first = JobHistoryStore(url: url)
        await first.record(JobRunRecord(
            jobId: "secrets.rotation.warm", startedAt: epoch, finishedAt: epoch.addingTimeInterval(2),
            ok: true, error: nil
        ))

        let reopened = JobHistoryStore(url: url)
        let last = await reopened.last(jobIdPrefix: "secrets.rotation.")

        #expect(last?.jobId == "secrets.rotation.warm")
        #expect(last?.finishedAt == epoch.addingTimeInterval(2))
    }

    @Test("a failing job is recorded as failed and the scheduler keeps going")
    func failingJobKeepsScheduling() async throws {
        let kernel = ShikkiKernel()
        try await kernel.register(id: "secrets.rotation.cool", job: FailingJob(), schedule: .interval(60), qos: .cool)
        let clock = ManualKernelClock(start: epoch)
        let history = JobHistoryStore(url: nil)
        await kernel.start(clock: clock, history: history)
        #expect(await waitFor { await clock.sleeperCount == 1 })

        await clock.advance(by: 60)
        #expect(await waitFor { await history.all().count == 1 })
        #expect(await waitFor { await clock.sleeperCount == 1 }, "the loop sleeps again after a failure")
        await clock.advance(by: 60)

        #expect(await waitFor { await history.all().count == 2 })
        let rows = await history.all()
        #expect(rows.allSatisfy { !$0.ok && $0.error != nil })
        let beat = await kernel.rotationHeartbeat()
        #expect(beat.lastOk == false)
        #expect(beat.scheduledJobs == 1)
        await kernel.stop()
    }

    @Test("event jobs are not clocked and stop() cancels every interval task")
    func eventJobsAndStop() async throws {
        let counter = Counter()
        let kernel = ShikkiKernel()
        try await kernel.register(id: "secrets.anomaly.listener", job: CountingJob(counter: counter), schedule: .onEvent("x"), qos: .hot)
        try await kernel.register(id: "secrets.rotation.hot", job: CountingJob(counter: counter), schedule: .interval(10), qos: .hot)
        let clock = ManualKernelClock(start: epoch)
        await kernel.start(clock: clock, history: JobHistoryStore(url: nil))
        #expect(await kernel.scheduledJobCount() == 1, "only the interval job gets a task")

        await kernel.stop()

        #expect(await kernel.scheduledJobCount() == 0)
        #expect(await waitFor { await clock.sleeperCount == 0 })
        #expect(await counter.value == 0)
    }

    @Test("no run yet: the heartbeat reports the scheduled jobs and a nil last_run")
    func neverRun() async throws {
        let kernel = ShikkiKernel()
        try await kernel.register(id: "secrets.rotation.hot", job: CountingJob(counter: Counter()), schedule: .interval(300), qos: .hot)
        let clock = ManualKernelClock(start: epoch)
        await kernel.start(clock: clock, history: JobHistoryStore(url: nil))
        let beat = await kernel.rotationHeartbeat()
        #expect(beat.scheduledJobs == 1)
        #expect(beat.lastRun == nil)
        await kernel.stop()
    }
}
