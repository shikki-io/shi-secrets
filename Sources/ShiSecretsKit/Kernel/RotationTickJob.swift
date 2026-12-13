import Foundation

// RotationTickJob — one per tier × QoS-track (Task 37 — BR-C-0X).
//
// The kernel fires each track at its declared interval; the job thin-wraps

/// `engine.tick(track:)` and, for each due secret name, calls
/// `engine.rotateScheduled`, which resolves the vendor driver, calls it, and
/// applies `applyRotation` / `handleFailure` from its outcome.
public struct RotationTickJob: ShikkiKernelJob {

    public let track: QoSTrackTier
    public let engine: RotationEngine

    public init(track: QoSTrackTier, engine: RotationEngine) {
        self.track = track
        self.engine = engine
    }

    /// Kernel entrypoint. Enumerates candidates for the track and
    /// dispatches each through the engine. Errors from individual
    /// entries are caught so one bad vendor doesn't take down the
    /// tick — the engine audits each failure row, and a failure in the
    /// audit-of-failure itself now surfaces as a seam (review finding
    /// U20 — `try?` was hiding a double-failure path).
    public func run() async throws {
        let candidates = await engine.tick(track: track)
        for name in candidates {
            guard let entry = await engine.entry(name: name) else { continue }
            do {
                try await engine.rotateScheduled(entry: entry, track: track)
            } catch let rotateError {
                do {
                    try await engine.handleFailure(entry: entry, reason: String(describing: rotateError))
                } catch let doubleFail {
                    await engine.seamRotationHandlerDoubleFailure(
                        secretName: entry.name,
                        primary: String(describing: rotateError),
                        secondary: String(describing: doubleFail)
                    )
                }
            }
        }
    }

    /// The kernel-registered id for this job.
    public var jobId: String { "secrets.rotation.\(track.rawValue)" }

    /// The QoS track this job occupies on the kernel.
    public var qos: QoSTrack {
        switch track {
        case .hot:      return .hot
        case .warm:     return .warm
        case .cool:     return .cool
        case .external: return .external
        }
    }

    /// The tick interval for this track, locked in
    /// `features/shikki-secrets-broker.md` Phase 3 §4:
    ///   hot=300s, warm=1800s, cool=7200s, external=21600s.
    public var schedule: Schedule {
        switch track {
        case .hot:      return .interval(300)
        case .warm:     return .interval(1800)
        case .cool:     return .interval(7200)
        case .external: return .interval(21600)
        }
    }
}
